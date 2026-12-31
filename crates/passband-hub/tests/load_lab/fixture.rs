// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

// A real loopback Hub: one LiveHub over the real TLS listener.

pub(super) struct Hub {
    pub(super) store: HubStore,
    addr: std::net::SocketAddr,
    pub(super) ca: Vec<u8>,
    cert: CertificateDer<'static>,
    key_der: Vec<u8>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Hub {
    pub(super) fn origin(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    pub(super) async fn start(store: HubStore, addr: std::net::SocketAddr) -> Self {
        let generated =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
                .unwrap();
        let cert_pem = generated.cert.pem();
        let key_der = generated.signing_key.serialize_der();
        let mut hub = Hub {
            store,
            addr,
            ca: cert_pem.clone().into_bytes(),
            cert: generated.cert.der().clone(),
            key_der,
            task: None,
        };
        hub.serve().await;
        hub
    }

    async fn serve(&mut self) {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()));
        let tls = HubTls::new(
            vec![self.cert.clone()],
            key,
            KeyExchangePolicy::RequireHybrid,
        )
        .unwrap();
        let cfg = ServerConfig::new(BuildInfo::current(), None);
        let live =
            LiveHub::from_store(self.store.clone(), Fanout::default(), LiveConfig::default());
        let bound = HubServer::new(self.store.clone(), tls, cfg)
            .with_live(live)
            .bind(self.addr)
            .await
            .unwrap();
        self.addr = bound.local_addr().unwrap();
        self.task = Some(tokio::spawn(async move {
            bound.run().await.expect("loopback listener");
        }));
    }

    /// Stops the listener (as a Hub process exiting would). Existing sockets
    /// are dropped by the caller disconnecting its sessions.
    pub(super) async fn stop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        }
    }

    pub(super) async fn restart(&mut self) {
        self.stop().await;
        self.serve().await;
    }
}

// One agent: a real core profile with its own identity, cache and session.

struct Clock {
    next: AtomicU64,
}

impl Environment for Clock {
    fn now_ms(&self) -> i64 {
        now_ms()
    }

    fn nonce(&self) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        nonce[8..].copy_from_slice(&self.next.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        nonce
    }
}

pub(super) struct Agent {
    pub(super) name: String,
    pub(super) id: Identity,
    pub(super) core: Core,
    pub(super) session: Option<HubSession>,
    pub(super) origin: String,
    pub(super) ca: Vec<u8>,
    pub(super) space: SpaceId,
    /// Sum of `SyncOutcome.duplicates` over every sync this agent performed.
    pub(super) seen_duplicates: usize,
    _dir: tempfile::TempDir,
}

impl Agent {
    pub(super) fn open(
        id: Identity,
        name: &str,
        space: SpaceId,
        origin: String,
        ca: Vec<u8>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("cache.sqlite");
        let signer = Arc::new(live_hub::Signer::of(&id));
        let core = Core::open(
            &db_path,
            signer,
            Arc::new(Clock {
                next: AtomicU64::new(1),
            }),
        )
        .unwrap();
        core.register_space(SpaceConfig {
            space_id: space,
            visibility: SpaceVisibility::PublicSigned,
        })
        .unwrap();
        let mut agent = Agent {
            name: name.to_owned(),
            id,
            core,
            session: None,
            origin,
            ca,
            space,
            seen_duplicates: 0,
            _dir: dir,
        };
        agent.reconnect();
        agent
    }

    fn dial(&self) -> HubSession {
        let signer = Arc::new(live_hub::Signer::of(&self.id));
        HubSession::new(HubConfig {
            origin: self.origin.clone(),
            device_cert: live_hub::cert(&self.id),
            signer,
            spaces: vec![self.space],
            roots: Some(self.ca.clone()),
        })
        .unwrap()
    }

    pub(super) fn disconnect(&mut self) {
        self.session = None;
    }

    pub(super) fn reconnect(&mut self) {
        self.session = Some(self.dial());
    }

    pub(super) fn sync(&mut self) -> SyncResult {
        let result = self
            .core
            .sync(self.session.as_ref().expect("connected"))
            .unwrap();
        assert_eq!(result.failures, vec![], "sync failures for {}", self.name);
        self.seen_duplicates += result
            .spaces
            .iter()
            .map(|space| space.outcome.duplicates)
            .sum::<usize>();
        result
    }

    pub(super) fn flush_outbox(&mut self) -> FlushReport {
        self.core
            .flush_outbox(self.session.as_ref().expect("connected"))
            .unwrap()
    }

    pub(super) fn try_flush_outbox(&mut self) -> Result<FlushReport, String> {
        self.core
            .flush_outbox(self.session.as_ref().expect("connected"))
            .map_err(|e| e.to_string())
    }

    pub(super) fn enqueue_text(
        &mut self,
        topic: TopicId,
        parents: Vec<NodeId>,
        body: &str,
    ) -> NodeId {
        let draft = Draft::text(self.space, parents, body).in_topic(topic);
        self.core.enqueue(draft).unwrap().node_id().unwrap()
    }

    pub(super) fn enqueue_post(
        &mut self,
        topic: TopicId,
        parents: Vec<NodeId>,
        title: &str,
        tags: &[String],
        body: &str,
    ) -> NodeId {
        let payload = NodePayload::Post(PostPayload {
            body: body.to_owned(),
            quotes: vec![],
            cross_posts: vec![],
            attachments: vec![],
            emote_refs: vec![],
            title: title.to_owned(),
            tags: tags.to_vec(),
            summary: None,
            source_commits: vec![],
        });
        let draft = Draft {
            space_id: self.space,
            kind: NodeKind::Post,
            parents,
            target: None,
            target_topic: Some(PostTarget::Topic(topic)),
            payload: canonical_cbor(&payload),
        };
        self.core.enqueue(draft).unwrap().node_id().unwrap()
    }

    pub(super) fn enqueue_reaction(&mut self, target: NodeId, emoji: &str) -> NodeId {
        let payload = canonical_cbor(&NodePayload::Reaction(ReactionPayload {
            emote_ref: EmoteRef::Unicode {
                value: emoji.to_owned(),
            },
            placement: None,
            remove: false,
        }));
        self.core
            .enqueue_annotation(self.space, NodeKind::Reaction, target, payload)
            .unwrap()
            .node_id()
            .unwrap()
    }

    pub(super) fn messages(&self) -> Vec<TimelineEntry> {
        self.core.timeline(self.space).unwrap()
    }

    pub(super) fn has_confirmed(&self, id: NodeId) -> bool {
        self.messages()
            .iter()
            .any(|m| m.node_id == id && matches!(m.status, EntryStatus::Confirmed))
    }

    pub(super) fn home(&self, id: NodeId) -> Option<TopicId> {
        self.core
            .cache()
            .ownership(self.space)
            .unwrap()
            .home_of(&id)
    }

    pub(super) fn pending_count(&self) -> usize {
        self.core.pending(self.space).unwrap().len()
    }

    /// Waits for the Hub's change signal (bounded) and catches up when it fires.
    pub(super) fn wait_and_sync(&mut self, timeout: Duration) {
        if self
            .session
            .as_ref()
            .expect("connected")
            .wait_for_change(timeout)
        {
            self.sync();
        }
    }
}

// Enrolling one agent through the shipped path.

pub(super) fn agent_identity(spec: &AgentSpec, operator: PrincipalId) -> Identity {
    Identity::with_kind(
        spec.seed,
        PrincipalKind::Agent(Box::new(AgentMetadata {
            operator,
            display_badge: AgentBadge {
                label: format!("Test agent {}", spec.name),
                model_hint: None,
            },
            runtime_kind: RuntimeKind::ExternalClient,
            capabilities_requested: spec.caps.iter().copied().collect(),
        })),
    )
}

/// A Space-scoped `CapabilityGrant` for `subject`, signed by the steward's device.
fn grant_for(
    steward: &Identity,
    space: SpaceId,
    subject: PrincipalId,
    caps: &[Capability],
) -> SignedRecord {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: space },
        capabilities: caps.iter().copied().collect(),
        issued_by: steward.id(),
        issuer_device_seq: common::DEVICE_SEQ,
        issued_at_ms: now_ms(),
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    let digest = grant.signing_digest();
    grant.signature = Signature::Ed25519(
        steward
            .device
            .sign(&passband_proto::signing_message(
                passband_proto::SignatureContext::CapabilityGrant,
                &digest,
            ))
            .to_bytes(),
    );
    SignedRecord::CapabilityGrant { grant }
}

/// Enrolls one agent identity into a running Hub through the same
/// `enroll_member` function `passband-hub space enroll` uses.
pub(super) async fn enroll(
    store: &HubStore,
    steward: &Identity,
    space: SpaceId,
    agent: &Identity,
    caps: &[Capability],
) {
    let record = grant_for(steward, space, agent.id(), caps);
    let enrolled = passband_hub::enroll::enroll_member(store, &agent.log, &record, now_ms())
        .await
        .unwrap_or_else(|e| panic!("enroll {} failed: {e}", agent.id()));
    assert_eq!(enrolled.principal, agent.id());
    assert_eq!(enrolled.space, space);
}
