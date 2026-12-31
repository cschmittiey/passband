// SPDX-License-Identifier: AGPL-3.0-only

//! The live Hub: admission, planning, write dispatch, and the ordered fan-out
//! (RFC 003 §2.3, §3.2; RFC 008 §4.1, §8).
//!
//! [`LiveHub`] is the one place where a transport meets the store, so the WS and
//! WebTransport listeners share every decision. It implements
//! [`crate::pump::FrameService`] (what a socket needs) and
//! [`crate::session::SessionHost`] (what the session state machine needs).
//!
//! # Writes
//!
//! An inbound `Node` is verified, stored, and *then* announced to the Space's
//! ordered reader ([`crate::writer`]). The fan-out frame reaches this session and
//! every other one from the committed event log, in commit order. Publishing
//! straight from the dispatching task would put *call* order on the wire, which
//! is the review finding this design fixes.
//!
//! # Where a write ack comes from
//!
//! Every accepted write is answered by a `WriteVerdict` (RFC 003 §2.3.2) carrying
//! the governance head the Hub believed current when it wrote, and a refused one
//! by a `Refusal`. Both are written before the session reads its next message, so
//! a client matches them to its writes in order. The verdict is what makes
//! `REQ-SYN-09` fencing checkable per write.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use passband_proto::{Frame, Hello, PrincipalId, RefusalCode, SpaceId};

use crate::admission::{ClaimedDevice, NonceStore, verify_claim, verify_possession};
use crate::fanout::{Fanout, GuestAdmission, GuestGate};
use crate::live_governance::Verified;
use crate::pump::CapacityPermit;
pub use crate::pump::FrameService;
use crate::ratelimit::AttemptLimiter;
use crate::seed::{
    BlobSink, GrantAdmission, HubMode, ImportOutcome, NoBlobs, TargetAuthor, accept_import,
};
use crate::session::{DeliveryStream, GuestDenial, Reaction, Session, SessionHost};
use crate::store::{HubStore, StoreError, VerifiedNode};
use crate::sync::{SyncDirective, accept_heal_push, plan_sync};
use crate::writer::SpaceWriter;
use crate::{DEFAULT_DELTA_WINDOW, StreamCursor};

/// Where a `HealPush`/`ImportSeed` gets its live-write admission, its authorship
/// index and its blob storage (RFC 003 §1.4, `REQ-SYN-10`).
///
/// A trait, not the store, because the membership tables (`capability_grants`,
/// handles, operator attestations) do not exist in this schema yet — that is
/// #78's slice. Until they do, [`NoAdmissions`] is the default: a Hub with no
/// grant view refuses every healed object rather than merging objects nobody is
/// known to be allowed to write.
pub trait SeedSource: Send + Sync {
    /// Today's grants for `space`, or `None` when this Hub holds no membership
    /// view for it (which refuses).
    fn grants(&self, space: SpaceId) -> Option<&crate::agents::GrantBook>;

    /// The authorship index the `Edit`/`Redact` rules resolve targets through
    /// (RFC 001 §2.3), or `None` when this Hub cannot answer.
    fn authors(&self, space: SpaceId) -> Option<&dyn TargetAuthor>;

    /// Where recovered blob bytes go. The default keeps nothing.
    fn blobs(&self) -> &dyn BlobSink {
        &NoBlobs
    }
}

/// A Hub with no membership view: refuses every healed object.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAdmissions;

impl SeedSource for NoAdmissions {
    fn grants(&self, _space: SpaceId) -> Option<&crate::agents::GrantBook> {
        None
    }

    fn authors(&self, _space: SpaceId) -> Option<&dyn TargetAuthor> {
        None
    }
}

/// Hub configuration for live sessions. Everything is passed in, so a test can
/// run several Hubs side by side.
#[derive(Clone, Copy)]
pub struct LiveConfig {
    /// How many missed events are replayed before a frontier diff is required
    /// (RFC 003 §2.3 `DELTA_WINDOW`).
    pub delta_window: u64,
    /// Per-IP attempt limits (RFC 008 §4.1).
    pub limits: crate::ratelimit::AttemptLimits,
    /// Guest stream caps.
    pub guests: crate::fanout::GuestConfig,
    /// A pinned Hub clock, for tests that need a deterministic admission time.
    ///
    /// `None` is the real clock ([`clock_ms`]). A test sets this to prove a
    /// boundary exactly — a grant expiring at `E` and a verdict at `E - 1` — which
    /// no real clock can reproduce reliably. Production never sets it.
    pub now_ms: Option<i64>,
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            delta_window: DEFAULT_DELTA_WINDOW,
            limits: crate::ratelimit::AttemptLimits::default(),
            guests: crate::fanout::GuestConfig::default(),
            now_ms: None,
        }
    }
}

/// Resolves the certified device a `Hello` claims.
///
/// Separate from [`SignatureVerifier`] because a `Hello` needs the public key
/// itself (it must check a signature over a digest the store never sees), while
/// a node signature only needs a yes/no answer.
pub trait DeviceResolver: Send + Sync {
    /// The certified keys for `(principal, device_seq)`.
    fn resolve(&self, principal: PrincipalId, device_seq: u32) -> Option<ClaimedDevice>;
}

/// A resolver over a fixed table, for a caller that already holds one. `serve`
/// reads the stored key logs instead ([`LiveHub::from_store`]).
#[derive(Default)]
pub struct StaticDevices {
    devices: BTreeMap<(PrincipalId, u32), ClaimedDevice>,
}

impl StaticDevices {
    /// Adds one certified device.
    pub fn insert(&mut self, device: ClaimedDevice) {
        self.devices
            .insert((device.principal, device.device_seq), device);
    }

    /// Whether any device is known. A Hub with none cannot admit a member, and
    /// saying so at startup is better than failing every `Hello` in silence.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

impl DeviceResolver for StaticDevices {
    fn resolve(&self, principal: PrincipalId, device_seq: u32) -> Option<ClaimedDevice> {
        self.devices.get(&(principal, device_seq)).cloned()
    }
}

/// Where a live Hub's certified devices come from.
#[derive(Clone)]
pub(crate) enum DeviceSource {
    /// The signed key logs in the store, read again for every verdict. A device
    /// registered or revoked while the Hub runs takes effect on the next frame.
    KeyLog,
    /// A table the caller supplied. It carries no expiry or revocation marks.
    Fixed(Arc<dyn DeviceResolver>),
}

/// A live Hub: the store, the fan-out, and one ordered reader per Space.
#[derive(Clone)]
pub struct LiveHub {
    pub(crate) store: HubStore,
    fanout: Fanout,
    config: LiveConfig,
    limits: AttemptLimiter,
    gate: GuestGate,
    nonces: NonceStore,
    writers: Arc<Mutex<BTreeMap<SpaceId, Arc<SpaceWriter>>>>,
    devices: DeviceSource,
    seeds: Arc<dyn SeedSource>,
    mode: HubMode,
    /// Execution ops waiting for the decision that names them, keyed by
    /// `(Space, proposal)` (see [`crate::live_governance`]).
    ///
    /// Memory-only on purpose: a restart loses a held op, so after one a decision
    /// that needs its execution is refused rather than committed without it.
    pub(crate) pending_naming:
        Arc<Mutex<BTreeMap<(SpaceId, passband_proto::NodeId), passband_proto::SignedNamingOp>>>,
}

impl LiveHub {
    /// Builds a Hub over an existing store, fan-out, and device table.
    #[must_use]
    pub fn new(
        store: HubStore,
        fanout: Fanout,
        config: LiveConfig,
        devices: Arc<dyn DeviceResolver>,
    ) -> Self {
        Self::build(store, fanout, config, DeviceSource::Fixed(devices))
    }

    /// Builds the Hub `serve` runs: every device is resolved from the signed key
    /// logs this Hub stores (RFC 002 §2.5.3), so no device table is configured
    /// and none can go stale.
    #[must_use]
    pub fn from_store(store: HubStore, fanout: Fanout, config: LiveConfig) -> Self {
        Self::build(store, fanout, config, DeviceSource::KeyLog)
    }

    fn build(store: HubStore, fanout: Fanout, config: LiveConfig, devices: DeviceSource) -> Self {
        let limits = AttemptLimiter::new(config.limits);
        let gate = GuestGate::new(config.guests);
        Self {
            store,
            fanout,
            config,
            limits,
            gate,
            nonces: NonceStore::default(),
            writers: Arc::default(),
            devices,
            seeds: Arc::new(NoAdmissions),
            mode: HubMode::Live,
            pending_naming: Arc::default(),
        }
    }

    /// Builds a Hub over a fixed device table.
    #[must_use]
    pub fn with_devices(
        store: HubStore,
        fanout: Fanout,
        config: LiveConfig,
        devices: StaticDevices,
    ) -> Self {
        Self::new(store, fanout, config, Arc::new(devices))
    }

    /// Plugs in the membership view a `HealPush`/`ImportSeed` is admitted
    /// against. Without one every healed object is refused.
    #[must_use]
    pub fn with_seeds(mut self, seeds: Arc<dyn SeedSource>) -> Self {
        self.seeds = seeds;
        self
    }

    /// Puts the Hub in `mode` (RFC 003 §1.4: a replacement Hub starts in
    /// `ImportSeed` and only then becomes `Live`).
    #[must_use]
    pub const fn with_mode(mut self, mode: HubMode) -> Self {
        self.mode = mode;
        self
    }

    /// The mode this Hub is in.
    #[must_use]
    pub const fn mode(&self) -> HubMode {
        self.mode
    }

    /// The store this Hub writes to.
    #[must_use]
    pub fn store(&self) -> &HubStore {
        &self.store
    }

    /// The fan-out every session reads from.
    #[must_use]
    pub fn fanout(&self) -> &Fanout {
        &self.fanout
    }

    /// The per-IP attempt limiter, so a listener can consult it before it even
    /// upgrades a connection (RFC 008 §4.1).
    #[must_use]
    pub fn limits(&self) -> &AttemptLimiter {
        &self.limits
    }

    /// Issues a `Hello` nonce bound to a connection's TLS exporter
    /// (RFC 003 §2.3 step 1).
    #[must_use]
    pub fn issue_nonce(&self, exporter: &[u8]) -> [u8; 32] {
        self.nonces.issue(exporter)
    }

    /// Whether an execution op is held for a proposal. Exists so a test can
    /// assert a committed decision cleared the hold; not part of the wire API.
    #[doc(hidden)]
    #[must_use]
    pub fn held_execution_ops(&self, space: SpaceId, proposal: passband_proto::NodeId) -> bool {
        self.pending_naming
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&(space, proposal))
    }

    /// The device table a verdict taken now has to use.
    ///
    /// # Errors
    /// A stored key log that no longer replays, or a database failure.
    pub(crate) async fn verifier(&self) -> Result<Verified, StoreError> {
        Ok(match &self.devices {
            DeviceSource::Fixed(devices) => Verified::Fixed(devices.clone()),
            DeviceSource::KeyLog => Verified::KeyLog {
                devices: Arc::new(self.store.device_table().await?),
                now_ms: self.now_ms(),
            },
        })
    }

    /// The governance head this Hub currently believes for `space` (RFC 003
    /// §1.3, `REQ-SYN-09`). `None` before any head is recorded.
    pub(crate) async fn head_of(
        &self,
        space: SpaceId,
    ) -> Result<Option<passband_proto::NodeId>, StoreError> {
        Ok(self
            .store
            .governance_head(space)
            .await?
            .map(|head| head.node_id))
    }

    /// The ordered reader for `space`, started on first use.
    ///
    /// One per Space per Hub: two readers would interleave two independent cursor
    /// walks into the same fan-out and reintroduce the ordering bug this design
    /// removes.
    fn writer(&self, space: SpaceId, start: StreamCursor) -> Arc<SpaceWriter> {
        let mut writers = self.writers.lock().unwrap_or_else(PoisonError::into_inner);
        writers
            .entry(space)
            .or_insert_with(|| {
                Arc::new(SpaceWriter::spawn(
                    Arc::new(self.store.clone()),
                    self.fanout.clone(),
                    space,
                    start,
                ))
            })
            .clone()
    }

    /// Wakes the Space's reader after a governance write committed.
    ///
    /// Async only because the governance path is: `notify_reader` is not, and this
    /// wrapper keeps the call sites in `live_governance` reading the same.
    pub(crate) async fn announce(&self, space: SpaceId) {
        self.notify_reader(space);
    }

    /// Wakes the Space's reader, if one exists.
    ///
    /// Deliberately not `writer(...)`: a reader exists because somebody subscribed.
    /// One created here would start after the commit it is meant to announce, and
    /// skip it.
    fn notify_reader(&self, space: SpaceId) {
        let writers = self.writers.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(writer) = writers.get(&space) {
            writer.committed();
        }
    }

    /// The live stream for one Space, starting from the Space's current cursor.
    ///
    /// The cursor is read here, before the subscription is registered, so a write
    /// that commits in between is published rather than lost. That is also why
    /// this is async and fallible: a Space whose cursor cannot be read has no
    /// honest starting point, and a guess would silently skip its history.
    async fn stream(&self, space: SpaceId) -> Result<DeliveryStream, RefusalCode> {
        let start = self.store.space_cursor(space).await.map_err(plan_refusal)?;
        // The reader is started at the cursor read *before* the subscription, so
        // every frame this subscriber is owed is strictly after it. Nothing is
        // published on a new subscription: history up to `start` is the client's
        // delta plan's job, and replaying it here would double-send.
        let _ = self.writer(space, start);
        Ok(DeliveryStream::from_subscription(
            self.fanout.subscribe_member(space),
        ))
    }

    /// Merges one `HealPush`: Layer 1 plus the Layer 2 log it carries.
    ///
    /// The two halves are separate because they answer different questions. The
    /// push's nodes are merged first through the ordinary admission path; the
    /// naming ops are then replayed against the *complete* log
    /// ([`HubStore::seed_naming`]), because a `CreateTopic` names a root and
    /// replay refuses a root it cannot see. Packing them differently would make
    /// the outcome depend on the order the client happened to build the arrays in.
    async fn heal(&self, session: &Session, push: &passband_proto::HealPush) -> Reaction {
        let space = push
            .nodes
            .first()
            .map(|wire| wire.envelope.space_id)
            .or_else(|| push.naming_ops.first().map(|op| op.space_id));
        let Some(space) = space else {
            // An empty push asks for nothing; answering with nothing is right.
            return Reaction::default();
        };
        if !session.reads(space) {
            return Reaction::refuse(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Invite,
            });
        }
        let (Some(grants), Some(authors)) = (self.seeds.grants(space), self.seeds.authors(space))
        else {
            return Reaction::refuse(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Post,
            });
        };
        let admission = GrantAdmission::new(grants, authors, clock_ms());
        let devices = match self.verifier().await {
            Ok(devices) => devices,
            Err(error) => return refusal(error),
        };
        let ack = match accept_heal_push(&self.store, space, &devices, &admission, push).await {
            Ok(ack) => ack,
            Err(error) => return refusal(error),
        };
        // Reconcile Layer 2 whenever anything was merged, not only when the push
        // carried naming ops: a cache of replies heals into a Space whose topics
        // already exist, and those nodes still have to be placed (REQ-DAG-03).
        if (!ack.accepted.is_empty() || !ack.naming_ops.is_empty())
            && let Err(error) = self.store.seed_naming(space, &ack.naming_ops).await
        {
            return refusal(error);
        }
        if !ack.accepted.is_empty() || !ack.naming_ops.is_empty() {
            // Only after the commit, so the reader cannot see a segment that is
            // not durable yet.
            self.notify_reader(space);
        }
        if ack.accepted.is_empty() && ack.naming_ops.is_empty() {
            // A per-object verdict has no frame in v1 (issue #69); a wholly
            // refused push is a `Refusal`, and silence would be the dishonest
            // option.
            return Reaction::refuse(RefusalCode::DisconnectedRun);
        }
        Reaction::default()
    }

    /// Applies one `ImportSeed`'s Layer 2 and wakes the Space's reader.
    ///
    /// The seeded nodes are already durable by the time this runs; what is left is
    /// the naming log, which [`HubStore::seed_naming`] replays into the partition.
    /// A client on the stream then receives the recovered history as ordinary
    /// frames, which is what makes a resurrection indistinguishable from a
    /// reconnect.
    async fn imported(&self, space: SpaceId, outcome: ImportOutcome) -> Reaction {
        if (!outcome.history.accepted.is_empty() || !outcome.history.naming_ops.is_empty())
            && let Err(error) = self
                .store
                .seed_naming(space, &outcome.history.naming_ops)
                .await
        {
            return refusal(error);
        }
        if !outcome.history.accepted.is_empty() || !outcome.history.naming_ops.is_empty() {
            self.notify_reader(space);
        }
        if outcome.is_clean() {
            Reaction::default()
        } else {
            // Some objects were refused. v1 has no per-object seed ack, so the
            // frame is refused and the seeder can name what failed from the Hub's
            // log; claiming success would be worse.
            Reaction::refuse(RefusalCode::DisconnectedRun)
        }
    }
}

impl SessionHost for LiveHub {
    async fn plan(
        &self,
        space: SpaceId,
        cursor: StreamCursor,
    ) -> Result<SyncDirective, RefusalCode> {
        plan_sync(&self.store, space, cursor, self.config.delta_window)
            .await
            .map_err(plan_refusal)
    }

    async fn admit_member(
        &self,
        hello: &Hello,
        exporter: Option<&[u8]>,
        now_ms: i64,
    ) -> Result<Vec<SpaceId>, RefusalCode> {
        let denied = || RefusalCode::PermissionDenied {
            capability: passband_proto::Capability::Post,
        };
        match &self.devices {
            DeviceSource::Fixed(devices) => {
                verify_possession(hello, exporter, &self.nonces, now_ms, |principal, seq| {
                    devices.resolve(principal, seq)
                })
                .map_err(|_| denied())?;
            },
            DeviceSource::KeyLog => {
                // Possession first: it costs one signature check, so a stranger
                // cannot make the Hub replay key logs.
                let cert =
                    verify_claim(hello, exporter, &self.nonces, now_ms).map_err(|_| denied())?;
                // The certificate in a `Hello` is unsigned (RFC 002 §2.5.1). Every
                // field, expiry included, has to be the one the root signed, and a
                // known revocation refuses whatever time it carries (§2.5.4).
                let state = self
                    .store
                    .key_log_state(cert.principal)
                    .await
                    .map_err(|_| denied())?;
                state
                    .as_ref()
                    .and_then(|state| state.device(cert.device_seq))
                    .filter(|device| device.cert() == cert && device.revoked_at_ms().is_none())
                    .ok_or_else(denied)?;
            },
        }
        let Hello::Authenticated { space_cursors, .. } = hello else {
            return Err(denied());
        };
        if space_cursors.len() > crate::fanout::MAX_MEMBER_SPACES {
            return Err(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Invite,
            });
        }
        // Possession of a device key proves who is connected, not which Spaces
        // they may read. `UnlistedAuthGated` requires current membership, and
        // this slice has no membership view wired into the live path, so a
        // non-public Space fails closed: the same refusal a guest gets, which
        // also does not reveal whether the Space exists. `PublicSigned` is
        // readable by anyone signed in (RFC 008 §2).
        let mut allowed = Vec::with_capacity(space_cursors.len());
        for (space, _) in space_cursors {
            match self.store.space_visibility(*space).await {
                Ok(passband_proto::SpaceVisibility::PublicSigned) => allowed.push(*space),
                Ok(_) | Err(StoreError::UnknownSpace(_)) => {
                    return Err(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Invite,
                    });
                },
                Err(_) => return Err(RefusalCode::DisconnectedRun),
            }
        }
        Ok(allowed)
    }

    async fn admit_guest(
        &self,
        peer: IpAddr,
        hello: &Hello,
    ) -> Result<GuestAdmission, GuestDenial> {
        // The per-IP attempt limiter runs *before* any store work, so a flood
        // costs a hash-map lookup instead of a `space_visibility` query
        // (RFC 008 §4.1). `admit_guest_session` then keeps the per-IP and global
        // stream caps, and hands the permit back so the session holds it: this is
        // the attempt rate, which is the cheaper gate.
        if let Err(shed) = self.limits.attempt(peer) {
            return Err(GuestDenial::Shed {
                retry_after_s: shed.retry_after_s,
            });
        }
        crate::fanout::admit_guest_session(&self.store, &self.gate, peer, hello)
            .await
            .map_err(GuestDenial::from)
    }

    fn subscribe(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<DeliveryStream, RefusalCode>> + Send {
        self.stream(space)
    }
}

impl FrameService for LiveHub {
    fn issue_nonce(&self, exporter: &[u8]) -> [u8; 32] {
        LiveHub::issue_nonce(self, exporter)
    }

    async fn hello(
        &self,
        peer: IpAddr,
        hello: &Hello,
        exporter: Option<&[u8]>,
    ) -> Result<(Session, Reaction), Reaction> {
        Session::hello(self, peer, hello, exporter, self.now_ms()).await
    }

    async fn dispatch(&self, session: &mut Session, frame: Frame) -> Reaction {
        match frame {
            Frame::Node(wire) => {
                let space = wire.envelope.space_id;
                if !self.mode.accepts_writes() {
                    // Resurrection is not authorship: a Hub in seed mode takes
                    // history, and a live Post is new history (RFC 003 §1.4).
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Post,
                    });
                }
                if !session.reads(space) {
                    // A write into a Space this session never subscribed to is
                    // not a write this session may make.
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Post,
                    });
                }
                let devices = match self.verifier().await {
                    Ok(devices) => devices,
                    Err(error) => return refusal(error),
                };
                let bytes = passband_proto::canonical_cbor(&wire);
                let verified = match VerifiedNode::verify(&bytes, &devices) {
                    Ok(verified) => verified,
                    Err(StoreError::UnverifiedSignature) => {
                        // A bad signature is a forgery, not a protocol error.
                        return Reaction::refuse(RefusalCode::PermissionDenied {
                            capability: passband_proto::Capability::Post,
                        });
                    },
                    Err(error) => return refusal(error),
                };
                // A `Proposal`, a `Vote` and a `ProposalDecision` are Layer 1 nodes
                // whose admission is the governance engine's, not a Post's placement
                // (RFC 005 §4). They are dispatched before the Post path because a
                // decision's execution commits several objects in one transaction,
                // which a Post cannot express.
                if matches!(
                    verified.wire().envelope.kind,
                    passband_proto::NodeKind::Proposal
                        | passband_proto::NodeKind::Vote
                        | passband_proto::NodeKind::ProposalDecision
                ) {
                    return self.dispatch_governance(space, &verified).await;
                }
                // Kind and authorship rules a Post must not skip (RFC 001 §2.3).
                if let Err(code) = self.live_kind_rules(space, &verified).await {
                    return Reaction::refuse(code);
                }
                self.dispatch_post(session, space, &verified, &devices)
                    .await
            },
            Frame::Hello(_) | Frame::HelloAck(_) => Reaction {
                frames: Vec::new(),
                close: Some(crate::session::CloseReason::ProtocolViolation),
            },
            // In seed mode a naming op is history being uploaded, not authored, so
            // it stays refused here: `ImportSeed`/`HealPush` carry those.
            Frame::NamingOp(_) if !self.mode.accepts_writes() => {
                Reaction::refuse(RefusalCode::PermissionDenied {
                    capability: passband_proto::Capability::NameTopic,
                })
            },
            // A live naming op is a real write now: its capability is checked against
            // the Space's grants, and an op naming a proposal is held for the decision
            // that executes it (RFC 005 §2.1, `REQ-AGT-01`).
            Frame::NamingOp(op) => {
                let space = op.space_id;
                if !session.reads(space) {
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::NameTopic,
                    });
                }
                if op.proposal_ref.is_none()
                    && matches!(op.op, passband_proto::NamingOpKind::CreateTopic { .. })
                {
                    // Only a root Post opens a topic, so its `CreateTopic` waits on
                    // this session for that root (RFC 001 §2.4).
                    let head = match self.head_of(space).await {
                        Ok(head) => head,
                        Err(error) => return refusal(error),
                    };
                    session.hold_create_topic(op.clone());
                    return Reaction::one_verdict(
                        space,
                        passband_proto::WriteTag::NamingOp,
                        passband_proto::NodeId(*op.op_id),
                        None,
                        head,
                    );
                }
                self.dispatch_naming(space, &op).await
            },
            // A `SignedRecord` is authority arriving on the stream (RFC 002 §2.5.4,
            // §2.5.8). The frame carries no `space_id`, so `dispatch_record` derives
            // the Spaces it is addressed to from the record itself and from what this
            // session reads, then requires every one of them to admit it before
            // writing to any — §2.5.4 requires a revocation in the stream of *every*
            // Space the affected principal holds membership in, and a partial landing
            // would be the asymmetric state that section exists to prevent.
            Frame::Record(record) => self.dispatch_record(session, &record).await,
            Frame::HealPush(push) => self.heal(session, &push).await,
            Frame::ImportSeed(seed) => {
                if !self.mode.accepts_import() {
                    // A live Hub never resurrects itself: accepting seeded history
                    // outside seed mode would let any member rewrite the past.
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::ManageCapabilities,
                    });
                }
                let space = seed
                    .nodes
                    .iter()
                    .chain(seed.governance_nodes.iter())
                    .map(|wire| wire.envelope.space_id)
                    .chain(seed.naming_ops.iter().map(|op| op.space_id))
                    .find(|space| session.reads(*space));
                let Some(space) = space else {
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Invite,
                    });
                };
                let Some(grants) = self.seeds.grants(space) else {
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::ManageCapabilities,
                    });
                };
                let Some(authors) = self.seeds.authors(space) else {
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Post,
                    });
                };
                let admission = GrantAdmission::new(grants, authors, clock_ms());
                let devices = match self.verifier().await {
                    Ok(devices) => devices,
                    Err(error) => return refusal(error),
                };
                match accept_import(
                    &self.store,
                    space,
                    &devices,
                    &admission,
                    &seed,
                    self.seeds.blobs(),
                )
                .await
                {
                    Ok(outcome) => self.imported(space, outcome).await,
                    Err(error) => refusal(error),
                }
            },
            Frame::SyncRequest(request) => self.dispatch_sync(session, request).await,
            Frame::FrontierRequest(request) => self.dispatch_frontier(session, request).await,
            Frame::KeyLogRequest(request) => self.dispatch_key_log(request).await,
            _ => Reaction::default(),
        }
    }

    fn track(&self, peer: IpAddr) -> CapacityPermit {
        let counted = self.limits.claim(peer).is_ok();
        CapacityPermit::new(self.limits.clone(), peer, counted)
    }
}

/// Picks the refusal code for a store failure.
///
/// Not every [`StoreError`] has a wire code: an outage is not a protocol refusal,
/// and pretending otherwise would teach clients to retry something that will keep
/// failing. Those map to the closest honest code, which is also one a client can
/// safely read as "this write did not happen".
#[must_use]
fn refusal(error: StoreError) -> Reaction {
    let code = match error {
        StoreError::NonceReuse { existing } => RefusalCode::NonceReuse { existing },
        StoreError::UnknownNode(node_id) => RefusalCode::UnknownNode { node_id },
        StoreError::UnknownTopic(topic_id) => RefusalCode::UnknownTopic { topic_id },
        StoreError::Deposed { .. } => {
            // Fencing has no `RefusalCode` in v1 either (issue #69).
            // `PermissionDenied` is the closest a pinned `Frame` carries, and
            // the client learns the head from the stream it is already reading.
            RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Post,
            }
        },
        _ => RefusalCode::DisconnectedRun,
    };
    Reaction::refuse(code)
}

/// Why a `plan_sync` could not answer.
fn plan_refusal(error: StoreError) -> RefusalCode {
    match error {
        // An unknown Space, or one this caller may not read: the same answer, so
        // a guest cannot probe which Space IDs exist.
        StoreError::UnknownSpace(_) | StoreError::WrongVisibility => {
            RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Invite,
            }
        },
        _ => RefusalCode::DisconnectedRun,
    }
}

/// Wall-clock milliseconds for `HelloAck::server_time_ms` and for every
/// authority decision the Hub makes.
///
/// One clock for the whole Hub, read through this function, so "the Hub's
/// admission clock" has exactly one definition (RFC 005 §4: authority, expiry and
/// revocation are judged at admission time, never at a signer-chosen timestamp).
/// It is a hint in `HelloAck` — a client uses it to show skew, not to order
/// anything — but it is authoritative everywhere a grant or a decision is judged.
pub fn clock_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

impl LiveHub {
    /// The Hub clock this Hub judges with.
    ///
    /// The real clock, or [`LiveConfig::now_ms`] when a test pinned one. Every
    /// governance verdict reads it, and the write it appends records the same value
    /// in `space_events.admitted_at_ms` so a rebuild judges the row identically.
    pub(crate) fn now_ms(&self) -> i64 {
        self.config.now_ms.unwrap_or_else(clock_ms)
    }
}
