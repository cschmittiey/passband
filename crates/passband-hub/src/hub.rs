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
//! `Frame` is pinned by `passband-proto` and has no write-ack variant; adding one
//! is issue #69's job, not a Hub-local invention. So a successful write is
//! acknowledged by the `Node` frame arriving on the stream with its cursor —
//! exactly what a client needs to reconcile an optimistic outbox (RFC 003 §2.3
//! step 4) — and a failed write is a `Refusal`. The cursor is the ack, which also
//! means an ack can never claim a `seq` the fan-out has not published.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use passband_proto::{
    Frame, Hello, PrincipalId, RefusalCode, Signature, SignatureContext, SpaceId,
};

use crate::admission::{ClaimedDevice, NonceStore, verify_possession};
use crate::fanout::{Fanout, GuestGate, admit_guest_stream};
use crate::pump::CapacityPermit;
pub use crate::pump::FrameService;
use crate::ratelimit::AttemptLimiter;
use crate::session::{DeliveryStream, GuestDenial, Reaction, Session, SessionHost};
use crate::store::{HubStore, SignatureVerifier, StoreError, VerifiedNode};
use crate::sync::{SyncDirective, plan_sync};
use crate::writer::SpaceWriter;
use crate::{DEFAULT_DELTA_WINDOW, StreamCursor};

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
}

impl Default for LiveConfig {
    fn default() -> Self {
        Self {
            delta_window: DEFAULT_DELTA_WINDOW,
            limits: crate::ratelimit::AttemptLimits::default(),
            guests: crate::fanout::GuestConfig::default(),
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

/// A resolver over a fixed table. The membership store (RFC 005) is not in this
/// slice, so this is where a deployment plugs its replayed key log in.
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

/// A live Hub: the store, the fan-out, and one ordered reader per Space.
#[derive(Clone)]
pub struct LiveHub {
    store: HubStore,
    fanout: Fanout,
    config: LiveConfig,
    limits: AttemptLimiter,
    gate: GuestGate,
    nonces: NonceStore,
    writers: Arc<Mutex<BTreeMap<SpaceId, Arc<SpaceWriter>>>>,
    devices: Arc<dyn DeviceResolver>,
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
        }
    }

    /// Builds a Hub whose device table comes from a key-log replay.
    #[must_use]
    pub fn with_devices(
        store: HubStore,
        fanout: Fanout,
        config: LiveConfig,
        devices: StaticDevices,
    ) -> Self {
        Self::new(store, fanout, config, Arc::new(devices))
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

    /// Wakes the Space's reader, if one exists.
    ///
    /// Deliberately not `writer(...)`: see the comment at the call site.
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

    /// Builds the Layer 2 write set a live Post has to commit with its node.
    ///
    /// The node's placement is derived by the pure engine from the Space's
    /// current state, so the result carries both the cursor it was derived at and
    /// the ref changes; `append_post` refuses it if the Space moved meanwhile.
    ///
    /// Returned owned (not as a `PostPlan`) so the borrow the plan needs is taken
    /// at the call site for exactly the length of the commit, rather than leaked
    /// or lifetime-laundered.
    async fn plan_post(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
    ) -> Result<(StreamCursor, crate::store::RefChanges), RefusalCode> {
        let state = self.store.space_state(space).await.map_err(plan_refusal)?;
        let base = self.store.space_cursor(space).await.map_err(plan_refusal)?;
        let envelope = &verified.wire().envelope;
        let admission = crate::layer2::admit(
            &state,
            verified.node_id(),
            envelope.parents.clone(),
            envelope.kind,
            envelope.target,
            envelope.authored_at_ms,
        )
        .map_err(RefusalCode::from)?;
        Ok((base, admission.refs))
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
        let devices = self.devices.clone();
        verify_possession(
            hello,
            exporter,
            &self.nonces,
            now_ms,
            move |principal, seq| devices.resolve(principal, seq),
        )
        .map_err(|_| RefusalCode::PermissionDenied {
            capability: passband_proto::Capability::Post,
        })?;
        let Hello::Authenticated { space_cursors, .. } = hello else {
            return Err(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Post,
            });
        };
        Ok(space_cursors.iter().map(|(space, _)| *space).collect())
    }

    async fn admit_guest(&self, peer: IpAddr, hello: &Hello) -> Result<Vec<SpaceId>, GuestDenial> {
        // The per-IP attempt limiter runs *before* any store work, so a flood
        // costs a hash-map lookup instead of a `space_visibility` query
        // (RFC 008 §4.1). `admit_guest_stream` then keeps its own per-IP stream
        // cap: this is the attempt rate, which is the cheaper gate.
        if let Err(shed) = self.limits.attempt(peer) {
            return Err(GuestDenial::Shed {
                retry_after_s: shed.retry_after_s,
            });
        }
        let stream = admit_guest_stream(&self.store, &self.gate, &self.fanout, peer, hello)
            .await
            .map_err(GuestDenial::from)?;
        Ok(stream
            .spaces
            .into_iter()
            .map(|(space, _, _)| space)
            .collect())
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
        Session::hello(self, peer, hello, exporter, now_ms()).await
    }

    async fn dispatch(&self, session: &mut Session, frame: Frame) -> Reaction {
        match frame {
            Frame::Node(wire) => {
                let space = wire.envelope.space_id;
                if !session.reads(space) {
                    // A write into a Space this session never subscribed to is
                    // not a write this session may make.
                    return Reaction::refuse(RefusalCode::PermissionDenied {
                        capability: passband_proto::Capability::Post,
                    });
                }
                let bytes = passband_proto::canonical_cbor(&wire);
                let verified =
                    match VerifiedNode::verify(&bytes, &DeviceSignatures(self.devices.clone())) {
                        Ok(verified) => verified,
                        Err(StoreError::UnverifiedSignature) => {
                            // A bad signature is a forgery, not a protocol error.
                            return Reaction::refuse(RefusalCode::PermissionDenied {
                                capability: passband_proto::Capability::Post,
                            });
                        },
                        Err(error) => return refusal(error),
                    };
                // Layer 2 admission. A live Post seats its node in a topic, and
                // that placement is derived by the pure engine, not carried on
                // the wire — so the node has to travel with the ref changes
                // `append_post` commits (RFC 001 §3.3, `REQ-DAG-13`). The state
                // is read at its own cursor and `append_post` refuses the plan if
                // the Space committed in between, so this is a proposal, not a
                // lock.
                let (base, refs) = match self.plan_post(space, &verified).await {
                    Ok(plan) => plan,
                    Err(code) => return Reaction::refuse(code),
                };
                // Capability admission belongs to the caller (RFC 005); the
                // store still enforces nonce reuse, lineage, visibility, and the
                // governance fence under its Space lock, which is what a live
                // Post must not be able to skip.
                match self
                    .store
                    .append_post(
                        space,
                        &verified,
                        crate::store::PostPlan {
                            base,
                            refs: &refs,
                            create_topic: None,
                        },
                    )
                    .await
                {
                    Ok(_ack) => {
                        // Only after the commit, so the reader cannot see a seq
                        // that is not durable yet.
                        //
                        // This notifies an existing reader and never creates
                        // one: a reader exists because somebody subscribed, and
                        // without a subscriber there is nobody to publish to. A
                        // reader created here would start at the post-commit
                        // cursor and could quietly skip this very frame.
                        self.notify_reader(space);
                        Reaction::default()
                    },
                    Err(error) => refusal(error),
                }
            },
            Frame::Hello(_) | Frame::HelloAck(_) => Reaction {
                frames: Vec::new(),
                close: Some(crate::session::CloseReason::ProtocolViolation),
            },
            // Layer 2 live writes need a plan from the pure engine's replay, and
            // seeding uploads are #68. Refusing is honest; accepting and then
            // dropping would not be.
            Frame::NamingOp(_) | Frame::HealPush(_) | Frame::ImportSeed(_) => {
                Reaction::refuse(RefusalCode::DisconnectedRun)
            },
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

/// Node signature verification through the Hub's certified-device table.
struct DeviceSignatures(Arc<dyn DeviceResolver>);

impl SignatureVerifier for DeviceSignatures {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Some(device) = self.0.resolve(principal, device_seq) else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.ed25519,
            device.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

/// Wall-clock milliseconds for `HelloAck::server_time_ms`.
///
/// The only clock read in a wire field, and it is a hint: a client uses it to
/// show skew, not to order anything, so a wrong local clock cannot reorder.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}
