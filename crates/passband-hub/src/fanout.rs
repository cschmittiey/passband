// SPDX-License-Identifier: AGPL-3.0-only

//! Live fan-out of Space events to connected sessions (RFC 003 §2.3 step 3,
//! RFC 008 §2, §4.1, §8).
//!
//! Each subscriber has two bounded queues: a durable lane for sequenced
//! frames and an ephemeral lane for presence. They never share capacity, so
//! presence chatter can neither stall nor shed durable delivery. A subscriber
//! whose durable queue fills is cut off with `ResyncRequired` instead of
//! blocking the publisher, and catches up through [`crate::sync::plan_sync`].
//!
//! The ephemeral lane holds no store handle: it cannot write to PostgreSQL.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use passband_proto::{
    Capability, Frame, GuestStreamShed, Hello, NodeKind, RefusalCode, SpaceId, SpaceVisibility,
    TopicId,
};
use tokio::sync::mpsc::{self, error::TrySendError};

use crate::StreamCursor;
use crate::store::{HubStore, StoreError};

/// `Presence` states from RFC 008 §8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresenceState {
    Online,
    Idle,
    Dnd,
    Offline,
}

/// Unsigned, unsequenced presence frames (RFC 008 §8). Never persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EphemeralFrame {
    Typing {
        topic_id: TopicId,
    },
    Presence {
        state: PresenceState,
        custom_status: Option<String>,
    },
    ActiveViewers {
        topic_id: TopicId,
        count: u32,
    },
}

/// One item handed to a session writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// A sequenced frame with the cursor it was committed at, so a consumer
    /// can detect a gap or inversion instead of trusting call order.
    Durable {
        cursor: StreamCursor,
        frame: Box<Frame>,
    },
    Ephemeral(EphemeralFrame),
    /// This subscriber fell behind; it must re-sync from its last cursor.
    ResyncRequired(StreamCursor),
}

/// Queue sizes per subscriber.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneConfig {
    pub durable_capacity: usize,
    pub ephemeral_capacity: usize,
}

impl Default for LaneConfig {
    fn default() -> Self {
        Self {
            durable_capacity: 1024,
            ephemeral_capacity: 64,
        }
    }
}

/// Whether events of a Space may be emitted to a public firehose or a
/// Recommender stream. Only `PublicSigned` may.
// r[impl req-eco-01]
#[must_use]
pub const fn emits_to_firehose(visibility: SpaceVisibility) -> bool {
    matches!(visibility, SpaceVisibility::PublicSigned)
}

/// `space: None` is a public firehose / Recommender subscriber: it sees
/// every Space, but only the tiers allowed to leave the Hub.
struct Subscriber {
    space: Option<SpaceId>,
    durable: mpsc::Sender<(StreamCursor, Frame)>,
    ephemeral: mpsc::Sender<EphemeralFrame>,
    lagged: Arc<Mutex<Option<StreamCursor>>>,
}

/// Registry of live subscribers. Cheap to clone.
#[derive(Clone, Default)]
pub struct Fanout {
    cfg: LaneConfig,
    inner: Arc<Mutex<Registry>>,
}

#[derive(Default)]
struct Registry {
    next: u64,
    subs: BTreeMap<u64, Subscriber>,
}

/// Counts from one publish, for tests and metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PublishReport {
    pub delivered: usize,
    /// Subscribers cut off with `ResyncRequired` by this publish.
    pub resynced: usize,
    /// Ephemeral frames dropped because a queue was full.
    pub dropped: usize,
}

impl Fanout {
    #[must_use]
    pub fn new(cfg: LaneConfig) -> Self {
        Self {
            cfg,
            inner: Arc::default(),
        }
    }

    /// Subscribes an authenticated member session to one Space. The caller
    /// has already admitted the member; guests go through
    /// [`admit_guest_stream`] and cannot reach this.
    #[must_use]
    pub fn subscribe_member(&self, space: SpaceId) -> Subscription {
        self.add(Some(space))
    }

    /// Subscribes a public firehose / Recommender consumer to all Spaces.
    /// It can only ever receive `PublicSigned` durable events.
    #[must_use]
    pub fn subscribe_firehose(&self) -> Subscription {
        self.add(None)
    }

    fn add(&self, space: Option<SpaceId>) -> Subscription {
        let (durable, durable_rx) = mpsc::channel(self.cfg.durable_capacity.max(1));
        let (ephemeral, ephemeral_rx) = mpsc::channel(self.cfg.ephemeral_capacity.max(1));
        let lagged = Arc::new(Mutex::new(None));
        let mut reg = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        reg.next += 1;
        let id = reg.next;
        reg.subs.insert(
            id,
            Subscriber {
                space,
                durable,
                ephemeral,
                lagged: lagged.clone(),
            },
        );
        Subscription {
            id,
            registry: Arc::downgrade(&self.inner),
            durable: durable_rx,
            ephemeral: ephemeral_rx,
            lagged,
            resync_sent: false,
        }
    }

    /// Live subscriber count, for tests and metrics.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .subs
            .len()
    }

    /// Fans out one sequenced frame. Never blocks: a subscriber whose queue is
    /// full is removed and told `ResyncRequired { current }`.
    pub fn publish_durable(
        &self,
        space: SpaceId,
        visibility: SpaceVisibility,
        current: StreamCursor,
        frame: &Frame,
    ) -> PublishReport {
        let mut report = PublishReport::default();
        let mut reg = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        reg.subs.retain(|_, sub| {
            let wants = match sub.space {
                Some(s) => s == space,
                None => emits_to_firehose(visibility),
            };
            if !wants {
                return true;
            }
            match sub.durable.try_send((current, frame.clone())) {
                Ok(()) => {
                    report.delivered += 1;
                    true
                },
                Err(TrySendError::Full(_)) => {
                    *sub.lagged.lock().unwrap_or_else(PoisonError::into_inner) = Some(current);
                    report.resynced += 1;
                    false
                },
                Err(TrySendError::Closed(_)) => false,
            }
        });
        report
    }

    /// Fans out one presence frame to the Space's sessions only (never the
    /// firehose). A full ephemeral queue drops the frame; it is never queued
    /// behind, never escalated to `ResyncRequired`, and never persisted.
    // r[impl req-eco-08]
    pub fn publish_ephemeral(&self, space: SpaceId, frame: &EphemeralFrame) -> PublishReport {
        let mut report = PublishReport::default();
        let mut reg = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        reg.subs.retain(|_, sub| {
            if sub.space != Some(space) {
                return true;
            }
            match sub.ephemeral.try_send(frame.clone()) {
                Ok(()) => report.delivered += 1,
                Err(TrySendError::Full(_)) => report.dropped += 1,
                Err(TrySendError::Closed(_)) => return false,
            }
            true
        });
        report
    }
}

/// Receiving half held by a session writer.
pub struct Subscription {
    id: u64,
    registry: Weak<Mutex<Registry>>,
    durable: mpsc::Receiver<(StreamCursor, Frame)>,
    ephemeral: mpsc::Receiver<EphemeralFrame>,
    lagged: Arc<Mutex<Option<StreamCursor>>>,
    resync_sent: bool,
}

impl Subscription {
    /// Next delivery, durable first. After a lag cut-off, the frames already
    /// queued are delivered, then exactly one `ResyncRequired`, then `None`.
    pub async fn recv(&mut self) -> Option<Delivery> {
        tokio::select! {
            biased;
            item = self.durable.recv() => match item {
                Some((cursor, frame)) => Some(Delivery::Durable { cursor, frame: Box::new(frame) }),
                None => self.finish(),
            },
            frame = self.ephemeral.recv() => match frame {
                Some(frame) => Some(Delivery::Ephemeral(frame)),
                // Durable still open: keep waiting on it alone.
                None => match self.durable.recv().await {
                    Some((cursor, frame)) => Some(Delivery::Durable { cursor, frame: Box::new(frame) }),
                    None => self.finish(),
                },
            },
        }
    }

    fn finish(&mut self) -> Option<Delivery> {
        if self.resync_sent {
            return None;
        }
        self.resync_sent = true;
        let lagged = *self.lagged.lock().unwrap_or_else(PoisonError::into_inner);
        lagged.map(Delivery::ResyncRequired)
    }
}

impl Drop for Subscription {
    /// Unregisters immediately, so a closed session does not linger in the
    /// registry until the next publish to its Space.
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            registry
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .subs
                .remove(&self.id);
        }
    }
}

/// Limits on unauthenticated Tier 2 streams (RFC 008 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestConfig {
    pub max_streams: usize,
    pub max_per_ip: usize,
    pub retry_after_s: u32,
}

impl Default for GuestConfig {
    fn default() -> Self {
        Self {
            max_streams: 10_000,
            max_per_ip: 4,
            retry_after_s: 30,
        }
    }
}

/// Concurrent guest stream accounting.
#[derive(Clone, Default)]
pub struct GuestGate {
    cfg: GuestConfig,
    state: Arc<Mutex<GuestCounts>>,
}

#[derive(Default, Debug)]
struct GuestCounts {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// Held for the life of a guest stream; releases its slot on drop.
#[derive(Debug)]
pub struct GuestPermit {
    state: Arc<Mutex<GuestCounts>>,
    ip: IpAddr,
}

impl Drop for GuestPermit {
    fn drop(&mut self) {
        let mut counts = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(n) = counts.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.per_ip.remove(&self.ip);
            }
        }
    }
}

impl GuestGate {
    #[must_use]
    pub fn new(cfg: GuestConfig) -> Self {
        Self {
            cfg,
            state: Arc::default(),
        }
    }

    fn acquire(&self, ip: IpAddr) -> Result<GuestPermit, GuestStreamShed> {
        let mut counts = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let from_ip = counts.per_ip.get(&ip).copied().unwrap_or(0);
        if counts.total >= self.cfg.max_streams || from_ip >= self.cfg.max_per_ip {
            return Err(GuestStreamShed {
                retry_after_s: self.cfg.retry_after_s,
            });
        }
        counts.total += 1;
        *counts.per_ip.entry(ip).or_default() += 1;
        Ok(GuestPermit {
            state: self.state.clone(),
            ip,
        })
    }
}

/// Most Spaces one `Hello::Guest` may subscribe to.
pub const MAX_GUEST_SPACES: usize = 64;

/// Most Spaces one `Hello::Authenticated` may subscribe to.
///
/// A member could otherwise list every Space ID it knows and make the Hub plan,
/// subscribe and fan out for all of them; the guest cap exists for the same
/// reason, and a member session's per-Space cost is the same.
pub const MAX_MEMBER_SPACES: usize = 256;

/// Why a `Hello::Guest` was not admitted.
#[derive(Debug)]
pub enum GuestRefusal {
    /// Capacity reached: fall back to Tier 1 HTTP polling and retry later.
    Shed(GuestStreamShed),
    /// The Space is not `PublicSigned` (or not hosted here): guests may not
    /// read it. Same answer for both, so a guest learns nothing about which
    /// unlisted Space IDs exist.
    NotReadable {
        space: SpaceId,
    },
    /// More than [`MAX_GUEST_SPACES`] distinct Spaces in one `Hello`.
    TooManySpaces,
    /// Only `Hello::Guest` goes through guest admission.
    NotGuest,
    Store(StoreError),
}

/// An admitted Tier 2 guest stream: one subscription per requested Space.
pub struct GuestStream {
    pub spaces: Vec<(SpaceId, crate::StreamCursor, Subscription)>,
    _permit: GuestPermit,
}

/// What a `Hello::Guest` was admitted with: the readable Spaces and the slot
/// permit that must live as long as the session does.
///
/// The permit is returned rather than dropped with the admission, because a
/// permit that is dropped when `admit_guest` returns enforces nothing: every
/// concurrent guest would be admitted over the cap. The caller stores it on the
/// session.
pub struct GuestAdmission {
    pub spaces: Vec<SpaceId>,
    pub permit: GuestPermit,
}

impl std::fmt::Debug for GuestAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestAdmission")
            .field("spaces", &self.spaces)
            .finish_non_exhaustive()
    }
}

/// Admits a `Hello::Guest` (RFC 008 §4.1). The per-IP and global caps are
/// checked first, so a flood costs no database work and excess guests are
/// shed with `GuestStreamShed { retry_after_s }`. Then every requested Space
/// must be `PublicSigned`: `UnlistedAuthGated` and `E2eePrivate` are refused
/// outright, and the slot is released.
// r[impl req-eco-01]
// r[related req-eco-04] Reads of non-public Spaces are refused, but as
// `NotReadable`: the closed `Capability` set has no read capability to put
// in the `PermissionDenied` the rule names.
pub async fn admit_guest_stream(
    store: &HubStore,
    gate: &GuestGate,
    fanout: &Fanout,
    peer: IpAddr,
    hello: &Hello,
) -> Result<GuestStream, GuestRefusal> {
    let Hello::Guest { space_cursors } = hello else {
        return Err(GuestRefusal::NotGuest);
    };
    let cursors: BTreeMap<SpaceId, crate::StreamCursor> = space_cursors
        .iter()
        .map(|(space, c)| (*space, crate::StreamCursor::new(c.epoch, c.seq)))
        .collect();
    if cursors.len() > MAX_GUEST_SPACES {
        return Err(GuestRefusal::TooManySpaces);
    }
    let permit = gate.acquire(peer).map_err(GuestRefusal::Shed)?;
    for space in cursors.keys() {
        match store.space_visibility(*space).await {
            Ok(SpaceVisibility::PublicSigned) => {},
            Ok(_) | Err(StoreError::UnknownSpace(_)) => {
                return Err(GuestRefusal::NotReadable { space: *space });
            },
            Err(other) => return Err(GuestRefusal::Store(other)),
        }
    }
    Ok(GuestStream {
        spaces: cursors
            .into_iter()
            .map(|(space, cursor)| (space, cursor, fanout.add(Some(space))))
            .collect(),
        _permit: permit,
    })
}

/// Admits a `Hello::Guest` and hands back the slot permit for the caller to hold
/// for the lifetime of the session (RFC 008 §4.1).
///
/// Same gate as [`admit_guest_stream`], but the permit travels with the admission
/// so the per-IP and global stream caps hold for as long as the guest is reading;
/// exiting scope cannot release the slot early.
///
/// # Errors
/// As [`admit_guest_stream`].
pub async fn admit_guest_session(
    store: &HubStore,
    gate: &GuestGate,
    peer: IpAddr,
    hello: &Hello,
) -> Result<GuestAdmission, GuestRefusal> {
    let Hello::Guest { space_cursors } = hello else {
        return Err(GuestRefusal::NotGuest);
    };
    let spaces: Vec<SpaceId> = space_cursors
        .iter()
        .map(|(space, _)| *space)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if spaces.len() > MAX_GUEST_SPACES {
        return Err(GuestRefusal::TooManySpaces);
    }
    let permit = gate.acquire(peer).map_err(GuestRefusal::Shed)?;
    for space in &spaces {
        match store.space_visibility(*space).await {
            Ok(SpaceVisibility::PublicSigned) => {},
            Ok(_) | Err(StoreError::UnknownSpace(_)) => {
                return Err(GuestRefusal::NotReadable { space: *space });
            },
            Err(other) => return Err(GuestRefusal::Store(other)),
        }
    }
    Ok(GuestAdmission { spaces, permit })
}

/// Authority of a connected session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Guest,
    Member,
}

/// Gate for client-to-Hub frames. A guest session is read-only: every write,
/// naming op, proposal, vote, record or heal/seed upload is refused with
/// `PermissionDenied` (RFC 008 §4.1). Member authorization is the admission
/// layer's job and is not decided here.
// r[related req-eco-04] The write half of the rule; see admit_guest_stream
// for the read half's refusal-code gap.
pub fn authorize_inbound(role: SessionRole, frame: &Frame) -> Result<(), RefusalCode> {
    if role == SessionRole::Member {
        return Ok(());
    }
    let capability = match frame {
        Frame::Hello(_) => return Ok(()),
        Frame::Node(wire) => match wire.envelope.kind {
            NodeKind::Proposal => Capability::Propose,
            NodeKind::Vote | NodeKind::ProposalDecision => Capability::DecideProposals,
            NodeKind::Reaction => Capability::React,
            NodeKind::Crystallize => Capability::Crystallize,
            NodeKind::Governance => Capability::ManageCapabilities,
            _ => Capability::Post,
        },
        Frame::NamingOp(op) => match op.op {
            passband_proto::NamingOpKind::Move { .. } => Capability::MoveRun,
            passband_proto::NamingOpKind::Rename { .. } => Capability::RenameTopic,
            passband_proto::NamingOpKind::Unname { .. } => Capability::UnnameTopic,
            _ => Capability::NameTopic,
        },
        Frame::Record(_) => Capability::ManageCapabilities,
        // Uploads and Hub-to-client frames carry no meaning from a guest.
        _ => Capability::Post,
    };
    Err(RefusalCode::PermissionDenied { capability })
}
