//! The client engine a native shell drives (RFC 000 §3, RFC 003 §2.3).
//!
//! [`Core`] ties the pieces together without adding a second copy of any rule:
//!
//! * **Drafts are signed once.** [`Core::enqueue`] builds the envelope, signs it
//!   with the injected [`NodeSigner`], and stores the signed bytes in the
//!   outbox in one SQLite write. Every later retry submits those exact bytes,
//!   so a resubmission after a crash can only ever be the same `NodeId`, which
//!   the Hub dedupes (`REQ-SYN-01`) instead of refusing as a nonce reuse.
//! * **Rendering does not wait for the Hub.** [`Core::timeline`] shows confirmed
//!   nodes in causal order followed by pending drafts, so a send is on screen
//!   as soon as `enqueue` returns (`REQ-SYN-03`'s 50 ms budget).
//! * **The mirror only holds what the Hub holds.** A draft enters the DAG cache
//!   when the Hub acknowledges it, never before; a refused draft stays in the
//!   outbox marked refused. A cache that had optimistically ingested a node the
//!   Hub later refused would no longer match a continuously synced client
//!   (`REQ-SYN-02`).
//! * **Sync is the Hub's plan, checked.** Deltas must cover the gap exactly; a
//!   frontier diff is ordered causally and applied through the same
//!   [`crate::sync::apply_log`] the replay tests use.
//!
//! Clocks, randomness, and keys come in through [`Environment`] and
//! [`NodeSigner`], never from globals (AGENTS.md rule 5), so every test is
//! deterministic.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use passband_dag::ownership::{leaves_for, resolve};
use passband_proto::{
    Frame, Node, NodeId, NodeKind, PROTOCOL_VERSION, PrincipalId, RefusalCode, Signature,
    SignedObject, SpaceId, SpaceVisibility, StreamCursor, TopicId, WireNode, canonical_cbor,
    node_id, payload_digest,
};

use crate::error::CoreError;
use crate::outbox::PendingWrite;
use crate::search::SearchHit;
use crate::sync::{FrameLog, SyncOutcome, apply_log, causal_order};
use crate::transport::{FrontierRequest, HubTransport, SubmitOutcome, SyncReply, TransportError};
use crate::{SpaceCache, SpaceConfig};

/// How many frontier exchanges one sync may take before it gives up. A
/// healthy Hub needs two (send what is missing, confirm nothing is), plus one
/// per concurrent writer that lands during the exchange.
const MAX_FRONTIER_ROUNDS: usize = 8;

/// The device key that signs drafts.
///
/// A shell implements this over its keystore (the Keychain on Apple
/// platforms); tests implement it over a fixed seed.
pub trait NodeSigner: Send + Sync {
    /// Principal the device belongs to.
    fn author(&self) -> PrincipalId;
    /// This device's sequence number in the principal's key log.
    fn device_seq(&self) -> u32;
    /// Signs `message`, which is already the full `ctx || d` input of
    /// RFC 002 §2.5.1 for a `Node`.
    ///
    /// # Errors
    /// A human-readable reason when the key is unavailable (a locked
    /// keychain, a revoked device); the draft is then not queued.
    fn sign(&self, message: &[u8]) -> Result<Signature, String>;
}

/// Wall clock and randomness, injected so tests are deterministic.
pub trait Environment: Send + Sync {
    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> i64;
    /// A fresh 16-byte idempotency nonce. Must not repeat for one author.
    fn nonce(&self) -> [u8; 16];
}

/// The real clock and the OS CSPRNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
            })
    }

    fn nonce(&self) -> [u8; 16] {
        let mut nonce = [0_u8; 16];
        // The OS RNG failing is not a condition a chat client can recover
        // from, and a predictable nonce would be worse than stopping.
        getrandom::fill(&mut nonce).expect("the OS random source is unavailable");
        nonce
    }
}

/// Something a user wants to post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    /// Target Space.
    pub space_id: SpaceId,
    /// Node kind.
    pub kind: NodeKind,
    /// Nodes this one replies to (empty for a root post).
    pub parents: Vec<NodeId>,
    /// Annotation target; required exactly for annotation kinds.
    pub target: Option<NodeId>,
    /// Body bytes (canonical CBOR text for messages).
    pub payload: Vec<u8>,
}

impl Draft {
    /// A plain text message.
    ///
    /// `payload` is canonical CBOR of `NodePayload::Message` (RFC 001 §2.2) —
    /// not a bare string. A Hub decodes the payload as a `NodePayload` and
    /// refuses the node when the variant does not match the envelope's kind.
    #[must_use]
    pub fn text(space_id: SpaceId, parents: Vec<NodeId>, body: &str) -> Self {
        Self {
            space_id,
            kind: NodeKind::Message,
            parents,
            target: None,
            payload: canonical_cbor(&passband_proto::NodePayload::Message(
                passband_proto::MessagePayload {
                    body: body.to_owned(),
                    quotes: Vec::new(),
                    cross_posts: Vec::new(),
                    attachments: Vec::new(),
                    emote_refs: Vec::new(),
                },
            )),
        }
    }
}

/// Where a timeline entry stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryStatus {
    /// Stored by the Hub and mirrored locally.
    Confirmed,
    /// Signed and queued; not acknowledged yet.
    Pending {
        /// Failed delivery attempts so far.
        attempts: u32,
    },
    /// The Hub refused it; it will not be retried.
    Refused(RefusalCode),
}

/// One renderable row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEntry {
    /// Content address.
    pub node_id: NodeId,
    /// Author principal.
    pub author: PrincipalId,
    /// Author-asserted time.
    pub authored_at_ms: i64,
    /// Node kind.
    pub kind: NodeKind,
    /// Body, when present (absent after a purge).
    pub payload: Option<Vec<u8>>,
    /// Delivery state.
    pub status: EntryStatus,
}

/// One acknowledged write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ack {
    /// Space written to.
    pub space_id: SpaceId,
    /// Idempotency key that was acknowledged.
    pub client_nonce: [u8; 16],
    /// Node the Hub stored.
    pub node_id: NodeId,
    /// Stream sequence, when the transport reported it.
    pub seq: Option<u64>,
}

/// What one [`Core::flush_outbox`] pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Writes the Hub now holds, in submission order.
    pub acked: Vec<Ack>,
    /// Writes the Hub refused, by nonce.
    pub refused: Vec<([u8; 16], RefusalCode)>,
}

/// Which recovery path a Space took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPath {
    /// Nothing to fetch.
    UpToDate,
    /// Exact missed frames (`hub.seq - client.seq <= DELTA_WINDOW`).
    Deltas,
    /// Leaf-based reconciliation (epoch change or a gap past the window).
    FrontierDiff,
}

/// Result of syncing one Space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceSync {
    /// The Space.
    pub space_id: SpaceId,
    /// Path the Hub chose.
    pub path: SyncPath,
    /// What was applied.
    pub outcome: SyncOutcome,
    /// Cursor recorded afterwards.
    pub cursor: Option<StreamCursor>,
    /// Local leaves the Hub never stored; candidates for a `HealPush`
    /// (RFC 003 §1.4). Reported, not pushed: `HealPush` is not a client
    /// download frame.
    pub heal_candidates: Vec<NodeId>,
}

/// Result of [`Core::sync`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncResult {
    /// Spaces that synced, in id order.
    pub spaces: Vec<SpaceSync>,
    /// E2EE Spaces have no Hub-visible DAG; their catch-up runs on the MLS
    /// ciphertext sequence in `passband-crypto` (RFC 003 §2.3), not here.
    pub skipped_e2ee: Vec<SpaceId>,
    /// Spaces that failed, with the reason. One broken Space does not stop
    /// the others: a Space that fails deterministically (a parent the Hub no
    /// longer serves, an adapter bug) would otherwise starve every Space
    /// behind it on every retry.
    pub failures: Vec<(SpaceId, String)>,
}

/// The client engine.
pub struct Core {
    cache: SpaceCache,
    signer: Arc<dyn NodeSigner>,
    env: Arc<dyn Environment>,
}

impl Core {
    /// Opens (or creates) the database at `path` and runs migrations.
    ///
    /// # Errors
    /// As [`SpaceCache::open`].
    pub fn open(
        path: &Path,
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            cache: SpaceCache::open(path)?,
            signer,
            env,
        })
    }

    /// A throwaway in-memory engine.
    ///
    /// # Errors
    /// As [`SpaceCache::open_in_memory`].
    pub fn open_in_memory(
        signer: Arc<dyn NodeSigner>,
        env: Arc<dyn Environment>,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            cache: SpaceCache::open_in_memory()?,
            signer,
            env,
        })
    }

    /// The underlying cache, for reads the engine does not wrap.
    #[must_use]
    pub fn cache(&self) -> &SpaceCache {
        &self.cache
    }

    /// Registers a Space. Idempotent.
    ///
    /// # Errors
    /// As [`SpaceCache::register_space`].
    pub fn register_space(&self, cfg: SpaceConfig) -> Result<(), CoreError> {
        self.cache.register_space(cfg)
    }

    /// Signs a draft and queues it. The returned write is already visible in
    /// [`Core::timeline`].
    ///
    /// # Errors
    /// - [`CoreError::UnknownSpace`] for an unregistered Space.
    /// - [`CoreError::E2eeSpace`] for an E2EE Space (those go through MLS).
    /// - [`CoreError::InvalidDraft`] for a target/kind mismatch, a duplicate
    ///   parent, a parent that is neither mirrored nor a queued draft, or any
    ///   envelope the wire decoder would refuse (more than `MAX_PARENTS`, an
    ///   encoded node above `MAX_NODE_BYTES`, ...).
    // r[impl req-syn-03] Optimistic render: one local write, no network wait.
    // r[impl req-dag-09] No node is ever stored before it passed admission.
    pub fn enqueue(&mut self, draft: Draft) -> Result<PendingWrite, CoreError> {
        let space = draft.space_id;
        match self.cache.visibility(space)? {
            None => return Err(CoreError::UnknownSpace(space)),
            Some(SpaceVisibility::E2eePrivate) => return Err(CoreError::E2eeSpace(space)),
            Some(_) => {},
        }
        if draft.kind.is_annotation() != draft.target.is_some() {
            return Err(CoreError::InvalidDraft(format!(
                "{:?} {} a target",
                draft.kind,
                if draft.kind.is_annotation() {
                    "requires"
                } else {
                    "must not carry"
                }
            )));
        }
        let unique: BTreeSet<NodeId> = draft.parents.iter().copied().collect();
        if unique.len() != draft.parents.len() {
            return Err(CoreError::InvalidDraft("duplicate parent".to_owned()));
        }
        let queued: BTreeSet<NodeId> = self
            .cache
            .outbox()?
            .iter()
            .filter(|write| write.space_id == space && write.refusal.is_none())
            .filter_map(PendingWrite::node_id)
            .collect();
        for parent in &draft.parents {
            if !queued.contains(parent) && self.cache.node(space, *parent)?.is_none() {
                return Err(CoreError::InvalidDraft(format!(
                    "parent {parent} is neither mirrored nor queued"
                )));
            }
        }
        if let Ok(payload) =
            passband_proto::canonical_decode::<passband_proto::NodePayload>(&draft.payload)
            && payload.kind() != draft.kind
        {
            return Err(CoreError::InvalidDraft(format!(
                "payload is a {:?} but the draft is a {:?}",
                payload.kind(),
                draft.kind
            )));
        }
        let payload_len = u32::try_from(draft.payload.len())
            .map_err(|_| CoreError::InvalidDraft("payload exceeds u32".to_owned()))?;

        let author = self.signer.author();
        let client_nonce = self.env.nonce();
        let authored_at_ms = self.env.now_ms();
        let mut envelope = Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            parents: draft.parents.clone(),
            author,
            device_seq: self.signer.device_seq(),
            authored_at_ms,
            kind: draft.kind,
            target: draft.target,
            payload_digest: payload_digest(&draft.payload),
            payload_len,
            client_nonce,
            signature: Signature::Ed25519([0; 64]),
        };
        // Validate with the decoder's own function, before anything is signed
        // or written (#94). `Node::validate` is exactly what `Node::decode`
        // calls, so the outbox can never hold a draft the wire refuses:
        // `MAX_PARENTS`, a duplicate parent, a negative timestamp, or an
        // annotation whose parents/target disagree. Doing it before signing
        // also keeps a refused draft away from the device key.
        envelope
            .validate()
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        // The signed digest is the content address, which excludes the
        // signature, so signing over the placeholder is signing the node.
        envelope.signature = self
            .signer
            .sign(&envelope.signing_message())
            .map_err(CoreError::Signer)?;
        let wire = WireNode {
            envelope,
            payload: Some(draft.payload.clone()),
        };
        // `MAX_NODE_BYTES` bounds the encoded node, not the payload, and the
        // decoder enforces it on the wire bytes (RFC 001 §2.5 rule 4). The
        // signature's width is only known now (Ed25519 or hybrid), so the size
        // check runs on the exact bytes the outbox would persist and every
        // retry would resubmit — decoded by the same function a Hub and the
        // cache's own read path use.
        passband_proto::decode_wire_node(&canonical_cbor(&wire))
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        let write = PendingWrite::new(space, author, client_nonce, draft.parents).with_body(
            draft.kind,
            draft.target,
            draft.payload,
            authored_at_ms,
        );
        let write = PendingWrite {
            wire: Some(wire),
            ..write
        };
        if !self.cache.enqueue(&write)? {
            // A repeated nonce from the environment would alias two drafts.
            return Err(CoreError::Corrupt(
                "the environment returned a client nonce already queued".to_owned(),
            ));
        }
        Ok(write)
    }

    /// Confirmed nodes in causal order, then queued and refused drafts in
    /// authoring order.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad cache.
    pub fn timeline(&self, space: SpaceId) -> Result<Vec<TimelineEntry>, CoreError> {
        let order = self.cache.linear_stream(space)?;
        let mut rows = self.cache.nodes(space)?;
        let mut out = Vec::with_capacity(order.len());
        for id in order {
            let Some(wire) = rows.remove(&id) else {
                return Err(CoreError::Corrupt(format!("ordered node {id} has no row")));
            };
            out.push(entry(id, wire, EntryStatus::Confirmed));
        }
        let confirmed: std::collections::BTreeSet<NodeId> =
            out.iter().map(|entry| entry.node_id).collect();
        for pending in self.pending(space)? {
            // Acknowledged but not yet dropped (a crash between the two
            // writes): the confirmed row already renders it.
            if confirmed.contains(&pending.node_id) {
                continue;
            }
            out.push(pending);
        }
        Ok(out)
    }

    /// Only the queued and refused drafts of a Space, in authoring order.
    ///
    /// This is the optimistic-render query: it reads the outbox alone, so its
    /// cost does not grow with the size of the mirrored history.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad row.
    pub fn pending(&self, space: SpaceId) -> Result<Vec<TimelineEntry>, CoreError> {
        let mut out = Vec::new();
        for write in self.cache.outbox()? {
            if write.space_id != space {
                continue;
            }
            let (Some(id), Some(wire)) = (write.node_id(), write.wire) else {
                continue;
            };
            let status = match write.refusal {
                Some(code) => EntryStatus::Refused(code),
                None => EntryStatus::Pending {
                    attempts: write.attempts,
                },
            };
            out.push(entry(id, wire, status));
        }
        Ok(out)
    }

    /// Nodes homed in `topic`, every parent before its children
    /// (RFC 001 §4.2). Detached annotations ride their target's topic.
    ///
    /// # Errors
    /// [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad cache.
    pub fn linear_stream(&self, space: SpaceId, topic: TopicId) -> Result<Vec<NodeId>, CoreError> {
        let ownership = self.cache.ownership(space)?;
        Ok(self
            .cache
            .linear_stream(space)?
            .into_iter()
            .filter(|id| ownership.home_of(id) == Some(topic))
            .collect())
    }

    /// Nodes the local mirror cannot place in any topic, with the reason.
    ///
    /// The one that happens in practice is [`passband_dag::ownership::OwnershipDefect::SplitWithoutMergeHome`]:
    /// a node whose parents span two topics is placed by the anchor the
    /// posting client chose, and that choice is not on the wire (the Hub
    /// stores it at post time; the sync contract carries naming ops only —
    /// see #88). The engine reports the defect instead of guessing a
    /// topic, so a shell can show an unplaced message rather than lose it.
    ///
    /// # Errors
    /// [`CoreError`] from a failed cache read.
    pub fn ownership_defects(
        &self,
        space: SpaceId,
    ) -> Result<Vec<passband_dag::ownership::OwnershipDefect>, CoreError> {
        let state = self.cache.space_state(space)?;
        Ok(passband_dag::ownership::resolve_with_defects(&state).defects)
    }

    /// Full-text search over mirrored public bodies (`REQ-ECO-09`).
    ///
    /// # Errors
    /// As [`SpaceCache::search`].
    pub fn search(&self, space: SpaceId, q: &str, limit: u32) -> Result<Vec<SearchHit>, CoreError> {
        self.cache.search(space, q, limit)
    }

    /// Submits every queued, unrefused draft in authoring order.
    ///
    /// An acknowledged draft is mirrored into the DAG cache and then dropped
    /// from the outbox. A refused draft is marked refused and kept. The first
    /// transport failure stops the pass with [`CoreError::Transport`]; the
    /// failed row's attempt count goes up, and everything acknowledged before
    /// it is already durable, so calling `flush_outbox` again is always safe.
    ///
    /// # Errors
    /// [`CoreError::Transport`] on a transport failure or an acknowledgement
    /// for a different `NodeId` than the one submitted (`REQ-SYN-07`: a Hub
    /// must never ack a nonce with somebody else's node). Cache errors as
    /// usual.
    pub fn flush_outbox(&mut self, transport: &dyn HubTransport) -> Result<FlushReport, CoreError> {
        let mut report = FlushReport::default();
        for write in self.cache.outbox()? {
            if write.refusal.is_some() {
                continue;
            }
            // A bare draft queued through `SpaceCache::enqueue` was never
            // signed and cannot be submitted.
            let Some(wire) = &write.wire else {
                continue;
            };
            let expected = node_id(&wire.envelope);
            let (space, author, nonce) = write.key();
            match transport.submit(wire) {
                Ok(SubmitOutcome::Accepted { node_id, seq }) if node_id == expected => {
                    // Mirror first, then drop the row. A crash in between
                    // leaves a row whose node is already mirrored: the
                    // timeline hides it, and the next flush resubmits the same
                    // bytes, which the Hub dedupes.
                    if let Err(error) = self.cache.ingest_node(wire) {
                        // The Hub holds it but the mirror cannot store it
                        // yet: leave the row (the next flush retries the same
                        // bytes), but count the failure so the shell shows
                        // something instead of a silent stall.
                        self.cache.record_attempt(space, author, nonce)?;
                        return Err(error);
                    }
                    self.cache.acknowledge(space, author, nonce)?;
                    report.acked.push(Ack {
                        space_id: space,
                        client_nonce: nonce,
                        node_id,
                        seq,
                    });
                },
                Ok(SubmitOutcome::Accepted { node_id, .. }) => {
                    self.cache.record_attempt(space, author, nonce)?;
                    return Err(TransportError::Protocol(format!(
                        "hub acknowledged {expected} as {node_id}"
                    ))
                    .into());
                },
                Ok(SubmitOutcome::Refused(code)) => {
                    self.cache.refuse(space, author, nonce, &code)?;
                    report.refused.push((nonce, code));
                },
                Err(error) => {
                    self.cache.record_attempt(space, author, nonce)?;
                    return Err(error.into());
                },
            }
        }
        Ok(report)
    }

    /// Syncs every registered public Space.
    ///
    /// # Errors
    /// The first Space that fails stops the pass; Spaces synced before it keep
    /// their new cursors.
    pub fn sync(&mut self, transport: &dyn HubTransport) -> Result<SyncResult, CoreError> {
        let mut result = SyncResult::default();
        for cfg in self.cache.spaces()? {
            if cfg.visibility == SpaceVisibility::E2eePrivate {
                result.skipped_e2ee.push(cfg.space_id);
                continue;
            }
            match self.sync_space(transport, cfg.space_id) {
                Ok(synced) => result.spaces.push(synced),
                Err(error) => result.failures.push((cfg.space_id, error.to_string())),
            }
        }
        Ok(result)
    }

    /// Runs one Space through the Hub's recovery plan (RFC 003 §2.3).
    ///
    /// The frames and the cursor that covers them commit in one savepoint, so
    /// a crash leaves either the old state and old cursor or the new state and
    /// new cursor, never a prefix.
    ///
    /// # Errors
    /// [`CoreError::Transport`] for a failed request or a reply outside the
    /// protocol (a delta batch that does not cover the gap exactly, a cursor
    /// that moves backwards); cache errors when a frame cannot be applied.
    // r[impl req-syn-02] Exact deltas or a causal frontier diff, one apply path.
    pub fn sync_space(
        &mut self,
        transport: &dyn HubTransport,
        space: SpaceId,
    ) -> Result<SpaceSync, CoreError> {
        if self.cache.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        let cursor = self.cache.cursor(space)?;
        match transport.plan_sync(space, cursor.clone())? {
            SyncReply::UpToDate => Ok(SpaceSync {
                space_id: space,
                path: SyncPath::UpToDate,
                outcome: SyncOutcome {
                    cursor: cursor.clone(),
                    ..SyncOutcome::default()
                },
                cursor,
                heal_candidates: Vec::new(),
            }),
            SyncReply::Deltas { frames, current } => {
                let Some(from) = cursor else {
                    return Err(protocol("deltas offered to a client with no cursor"));
                };
                if from.epoch != current.epoch || current.seq < from.seq {
                    return Err(protocol("delta cursor does not extend the client cursor"));
                }
                // Exactness: one frame per missed sequence number. A batch
                // short by one would leave a silent hole a later delta can
                // never fill, since the cursor would already be past it.
                if u64::try_from(frames.len()).ok() != Some(current.seq - from.seq) {
                    return Err(protocol("delta batch does not cover the gap exactly"));
                }
                let log = FrameLog {
                    space: Some(space),
                    frames,
                    cursor: Some(current.clone()),
                };
                let outcome = self.cache.atomically(|cache| {
                    let outcome = apply_log(cache, &log)?;
                    cache.set_cursor(space, current.clone())?;
                    Ok(outcome)
                })?;
                Ok(SpaceSync {
                    space_id: space,
                    path: SyncPath::Deltas,
                    outcome,
                    cursor: Some(current),
                    heal_candidates: Vec::new(),
                })
            },
            SyncReply::FrontierDiff { current } => {
                // A frontier reply says what the Hub believes the client is
                // missing. That belief can be wrong or truncated (a partial
                // batch, a bug in a shell's adapter), and `apply_log` cannot
                // tell a short batch from a complete one because the nodes it
                // does contain apply cleanly. So the cursor is recorded only
                // after an exchange comes back with nothing left to send; and
                // a reply that keeps sending is a protocol error, not a sync.
                let mut cursor = current;
                let mut outcome = SyncOutcome::default();
                let mut heal_candidates = Vec::new();
                let mut rounds = 0;
                loop {
                    rounds += 1;
                    let request = FrontierRequest {
                        client_leaves: self.client_leaves(space)?,
                    };
                    let reply = transport.frontier(space, &request)?;
                    if reply.current.epoch != cursor.epoch || reply.current.seq < cursor.seq {
                        return Err(protocol("frontier cursor is older than the plan's"));
                    }
                    heal_candidates.extend(reply.missing_from_hub.iter().copied());
                    let mut frames: Vec<Frame> = reply
                        .missing_from_client
                        .iter()
                        .cloned()
                        .map(Frame::Node)
                        .collect();
                    frames.extend(reply.naming_ops.iter().cloned().map(Frame::NamingOp));
                    cursor = reply.current;
                    if frames.is_empty() {
                        break;
                    }
                    let log = FrameLog {
                        space: Some(space),
                        frames: causal_order(&self.cache, &frames)?,
                        cursor: None,
                    };
                    let applied = self.cache.atomically(|cache| {
                        let applied = apply_log(cache, &log)?;
                        Ok(applied)
                    })?;
                    // A reply that inserts nothing new has nothing left to
                    // teach us: the Hub re-sends the full naming log every
                    // time, and it can legitimately keep offering nodes that
                    // are outside the client's leaf closure (a post not yet
                    // named into a topic) which we already mirror. "Nothing
                    // new" — not "nothing sent" — is what ends the exchange,
                    // otherwise the loop could never converge.
                    let progress = applied.nodes + applied.naming_ops;
                    let shrunk = applied.duplicates + applied.skipped_ops;
                    merge_outcome(&mut outcome, applied);
                    if progress == 0 && shrunk > 0 {
                        break;
                    }
                    if rounds >= MAX_FRONTIER_ROUNDS {
                        return Err(protocol(
                            "the frontier diff never converged: the Hub keeps sending nodes it already sent",
                        ));
                    }
                }
                // Everything the Hub has is mirrored, so the cursor may move.
                self.cache.set_cursor(space, cursor.clone())?;
                outcome.cursor = Some(cursor.clone());
                Ok(SpaceSync {
                    space_id: space,
                    path: SyncPath::FrontierDiff,
                    outcome,
                    cursor: Some(cursor),
                    heal_candidates,
                })
            },
        }
    }

    /// Applies a recorded frame log (an archive, a test capture, a peer's
    /// export) through the same path a delta sync uses.
    ///
    /// The frames and, when the log carries one, its cursor commit in one
    /// savepoint, exactly as in [`Core::sync_space`], so a replayed engine and
    /// a synced engine hold the same rows (`REQ-SYN-02`).
    ///
    /// # Errors
    /// [`CoreError::InvalidDraft`] when the log names no Space (a cursor
    /// without a Space has nowhere to be recorded), [`CoreError::UnknownSpace`]
    /// for an unregistered Space, and the errors of [`apply_log`].
    pub fn replay(&mut self, log: &FrameLog) -> Result<SyncOutcome, CoreError> {
        let Some(space) = log.space else {
            return Err(CoreError::InvalidDraft(
                "a replayed log must name its Space".to_owned(),
            ));
        };
        if self.cache.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        // Parents before children and nodes before the ops that name them:
        // an archive's frame order is whatever the exporter wrote, and this is
        // the same ordering the frontier path applies.
        let frames = causal_order(&self.cache, &log.frames)?;
        let log = FrameLog {
            frames,
            ..log.clone()
        };
        self.cache.atomically(|cache| {
            let outcome = apply_log(cache, &log)?;
            if let Some(cursor) = &log.cursor {
                cache.set_cursor(space, cursor.clone())?;
            }
            Ok(outcome)
        })
    }

    /// `(topic, leaf)` pairs for every named topic, from the pure resolver.
    fn client_leaves(&self, space: SpaceId) -> Result<Vec<(TopicId, NodeId)>, CoreError> {
        let state = self.cache.space_state(space)?;
        let ownership = resolve(&state);
        let mut out = Vec::new();
        for topic in state.topics.keys() {
            for leaf in leaves_for(&ownership, *topic, &state) {
                out.push((*topic, leaf));
            }
        }
        Ok(out)
    }
}

/// Adds one applied batch's counts to a sync's running totals.
fn merge_outcome(total: &mut SyncOutcome, applied: SyncOutcome) {
    total.nodes += applied.nodes;
    total.duplicates += applied.duplicates;
    total.naming_ops += applied.naming_ops;
    total.skipped_ops += applied.skipped_ops;
    total.cursor = applied.cursor;
}

fn protocol(message: &str) -> CoreError {
    CoreError::Transport(TransportError::Protocol(message.to_owned()))
}

fn entry(node_id: NodeId, wire: WireNode, status: EntryStatus) -> TimelineEntry {
    TimelineEntry {
        node_id,
        author: wire.envelope.author,
        authored_at_ms: wire.envelope.authored_at_ms,
        kind: wire.envelope.kind,
        payload: wire.payload,
        status,
    }
}
