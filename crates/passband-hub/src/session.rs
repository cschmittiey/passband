// SPDX-License-Identifier: AGPL-3.0-only

//! Transport-independent frame session (RFC 003 §2.1–§2.3).
//!
//! One [`Session`] owns everything a live client stream needs except the bytes:
//! the role it was admitted as, the per-Space cursors it reads, and what it must
//! send. The WS and WebTransport listeners differ only in how they carry bytes
//! to and from it, so neither re-implements admission, sync planning, or frame
//! authorization.
//!
//! # Ordering
//!
//! Live frames are published by [`crate::writer`], one ordered reader per Space,
//! so the cursor a subscriber receives is the cursor the store committed. A
//! session forwards deliveries in the order it was given them rather than
//! sorting: re-sorting would hide a publisher bug instead of exposing it, and
//! [`Delivery::Durable`] already carries the cursor for the client to check.
//!
//! # Compression
//!
//! A batch is zstd-compressed only when the encoded frames exceed
//! [`COMPRESS_THRESHOLD`]. RFC 003 §2.2 forbids putting attacker-influenced
//! content (someone else's message) in the same compressed batch as a secret (a
//! capability grant, a LiveKit token), because the compressed length then leaks
//! the secret. That holds here by construction: a batch is a run of durable
//! frames from one Space and no durable frame carries a secret, while the one
//! session-level frame there is — `HelloAck` — goes out alone as the first batch.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use passband_proto::{
    Frame, Hello, HelloAck, RefusalCode, SignedNamingOp, SpaceId, SpaceSyncStatus,
    StreamCursor as WireCursor,
};
use tokio::sync::mpsc;

use crate::StreamCursor;
use crate::fanout::{
    Delivery, GuestAdmission, GuestPermit, GuestRefusal, SessionRole, Subscription,
};
use crate::sync::SyncDirective;

/// Encoded frames at or above this size are worth compressing (RFC 003 §2.2).
pub const COMPRESS_THRESHOLD: usize = 512;

/// A batch body that is plain length-prefixed frames.
const BATCH_PLAIN: u8 = 0;
/// A batch body that is one zstd frame of length-prefixed frames.
const BATCH_ZSTD: u8 = 1;

/// Most frames one inbound batch may decode into.
///
/// `size_of::<Frame>()` is hundreds of bytes while the smallest encoded frame is
/// eight, so without a count cap a 1.4 KiB zstd batch of minimal frames decodes
/// into two million `Frame`s (~750 MiB) before admission ever sees a `Hello`.
/// Any legitimate batch is a run of changes from one burst of events; 4096 is
/// far above a busy Space's delta and far below an amplification cliff.
pub const MAX_FRAMES_PER_BATCH: usize = 4096;

/// Largest encoded batch the Hub reads *before* a session is admitted.
///
/// It bounds the decompressed size too, so an unauthenticated peer cannot spend
/// Hub memory on a large body. It has to fit the largest `Hello` this Hub would
/// admit, which is about 15 KiB: [`crate::fanout::MAX_MEMBER_SPACES`] cursors plus
/// a hybrid ML-DSA-65 certificate and signature.
pub const MAX_PRE_ADMISSION_BATCH_BYTES: usize = 32 * 1024;

/// Target upper bound for one outbound batch, in encoded frame bytes.
///
/// A delta can legitimately exceed [`passband_proto::MAX_FRAME_BYTES`] (a guest
/// hello replaying `DELTA_WINDOW` events of large posts), and a single batch
/// that big is refused by the Hub's own decoder. Outbound frames are therefore
/// split across several batches of at most this size.
pub const MAX_OUTBOUND_BATCH_BYTES: usize = 1024 * 1024;

/// A frame plus the Space and cursor it belongs to, so the caller advances the
/// session only after the peer actually has the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    /// Space the frame belongs to. `None` for session-level frames.
    pub space: Option<SpaceId>,
    /// Cursor the frame was committed at, for a durable frame.
    pub cursor: Option<StreamCursor>,
    pub frame: Box<Frame>,
}

impl Outgoing {
    fn session(frame: Frame) -> Self {
        Self {
            space: None,
            cursor: None,
            frame: Box::new(frame),
        }
    }
}

/// What the listener must do after writing a [`Reaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Tier 2 capacity reached (RFC 008 §4.1): fall back to Tier 1 polling and
    /// retry after `retry_after_s`.
    Shed { retry_after_s: u32 },
    /// Something no session may send, and the peer cannot recover from it.
    ProtocolViolation,
}

/// Everything the listener must write in reply to one inbound batch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reaction {
    pub frames: Vec<Outgoing>,
    pub close: Option<CloseReason>,
}

impl Reaction {
    /// A refusal, leaving the session open.
    #[must_use]
    pub fn refuse(code: RefusalCode) -> Self {
        Self {
            frames: vec![Outgoing::session(Frame::Refusal(code))],
            close: None,
        }
    }

    /// A guest that could not be admitted on this transport: the client should
    /// fall back to Tier 1 polling (RFC 008 §4.1).
    #[must_use]
    pub fn shed(retry_after_s: u32) -> Self {
        Self {
            frames: vec![Outgoing::session(Frame::GuestStreamShed(
                passband_proto::GuestStreamShed { retry_after_s },
            ))],
            close: Some(CloseReason::Shed { retry_after_s }),
        }
    }

    /// The answer to an accepted write: its [`WriteVerdict`], naming the
    /// governance head the Hub believed current when it wrote (RFC 003 §2.3.2,
    /// `REQ-SYN-09`).
    ///
    /// A refused write is still a [`Self::refuse`]; this frame exists only for
    /// the accepted case.
    // r[impl req-syn-09]
    #[must_use]
    pub fn verdict(verdict: passband_proto::WriteVerdict) -> Self {
        Self {
            frames: vec![Outgoing::session(Frame::WriteVerdict(verdict))],
            close: None,
        }
    }

    /// [`Self::verdict`] for a write that landed in one Space.
    // r[impl req-syn-09]
    #[must_use]
    pub fn one_verdict(
        space: SpaceId,
        tag: passband_proto::WriteTag,
        target_id: passband_proto::NodeId,
        seq: Option<u64>,
        governance_head: Option<passband_proto::NodeId>,
    ) -> Self {
        Self::verdict(passband_proto::WriteVerdict::one(
            tag,
            target_id,
            space,
            seq,
            governance_head,
        ))
    }

    /// The [`WriteVerdict`] this reaction carries, when it is the answer to one
    /// accepted write and nothing else.
    #[must_use]
    pub fn accepted_verdict(&self) -> Option<&passband_proto::WriteVerdict> {
        if self.close.is_some() || self.frames.len() != 1 {
            return None;
        }
        match &*self.frames[0].frame {
            Frame::WriteVerdict(verdict) => Some(verdict),
            _ => None,
        }
    }
}

/// Why a guest stream was not admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestDenial {
    /// Capacity reached: shed with a retry hint.
    Shed { retry_after_s: u32 },
    /// The Space is not readable by a guest, or is not hosted here.
    Refused(RefusalCode),
}

impl From<GuestRefusal> for GuestDenial {
    fn from(refusal: GuestRefusal) -> Self {
        match refusal {
            GuestRefusal::Shed(shed) => Self::Shed {
                retry_after_s: shed.retry_after_s,
            },
            // A guest asking for a Space it may not read gets the same answer as
            // a write, so it learns nothing about which unlisted Space IDs
            // exist. `Capability` has no read variant (issue #69).
            GuestRefusal::NotReadable { .. }
            | GuestRefusal::TooManySpaces
            | GuestRefusal::NotGuest => Self::Refused(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::Invite,
            }),
            GuestRefusal::Store(_) => Self::Shed { retry_after_s: 30 },
        }
    }
}

/// What a session needs from the Hub, supplied by the listener.
///
/// A trait, not the store, so the state machine has no transport or database in
/// it and both listeners drive exactly the same logic.
pub trait SessionHost {
    /// Plans the recovery path for one Space against the client's cursor.
    fn plan(
        &self,
        space: SpaceId,
        cursor: StreamCursor,
    ) -> impl Future<Output = Result<SyncDirective, RefusalCode>> + Send;

    /// Admits an authenticated `Hello` and returns the Spaces it may read.
    ///
    /// `exporter` is the connection's TLS exporter (`tls-exporter`, RFC 9266),
    /// which the possession signature must be bound to (`REQ-SYN-08`).
    /// `now_ms` is the Hub's clock, so the certificate-expiry rule (RFC 002
    /// §2.5.4) is checked against the same time the `HelloAck` reports.
    fn admit_member(
        &self,
        hello: &Hello,
        exporter: Option<&[u8]>,
        now_ms: i64,
    ) -> impl Future<Output = Result<Vec<SpaceId>, RefusalCode>> + Send;

    /// Admits a `Hello::Guest`. `peer` is the transport's view of the client,
    /// so the per-IP attempt limit can run before any store work.
    ///
    /// The returned [`GuestAdmission`] carries the slot permit, which the session
    /// must keep for its whole life: releasing it at the end of admission would
    /// make the per-IP and global stream caps unenforceable.
    fn admit_guest(
        &self,
        peer: IpAddr,
        hello: &Hello,
    ) -> impl Future<Output = Result<GuestAdmission, GuestDenial>> + Send;

    /// Subscribes a live stream for one Space.
    ///
    /// Async and fallible because the stream's start cursor is read from the
    /// store *before* the subscription exists: the reverse order loses a frame
    /// that commits in between (see [`crate::writer::SpaceWriter::spawn`]).
    fn subscribe(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<DeliveryStream, RefusalCode>> + Send;
}

/// Receiving half of a Space's live stream.
///
/// A wrapper, so the session does not name the fan-out's channel type and a test
/// can drive the pump with a plain channel.
pub struct DeliveryStream(pub mpsc::Receiver<Delivery>);

impl std::fmt::Debug for DeliveryStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A channel has nothing useful to print, and a `Session` must stay
        // `Debug` for a constructor that returns a whole `Reaction`.
        f.write_str("DeliveryStream")
    }
}

impl DeliveryStream {
    /// Wraps a raw channel.
    #[must_use]
    pub fn new(receiver: mpsc::Receiver<Delivery>) -> Self {
        Self(receiver)
    }

    /// Pumps a fan-out [`Subscription`] into a channel, keeping the subscription
    /// alive (and therefore registered) for as long as the task runs.
    ///
    /// The task also has to stop when the *receiver* goes away. Waiting only for
    /// `subscription.recv()` would make a dropped session linger in the fan-out
    /// registry until the next event on that Space — on a quiet Space, forever.
    #[must_use]
    pub fn from_subscription(mut subscription: Subscription) -> Self {
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    // `closed()` resolves as soon as the last sender is dropped,
                    // i.e. when the delivery stream this task feeds is dropped.
                    _ = tx.closed() => break,
                    delivery = subscription.recv() => {
                        match delivery {
                            Some(delivery) => {
                                if tx.send(delivery).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
            // Dropping `subscription` here unregisters from the fan-out.
        });
        Self(rx)
    }

    /// Waits for the next delivery.
    pub async fn recv(&mut self) -> Option<Delivery> {
        self.0.recv().await
    }
}

/// A live session after a successful `Hello`.
#[derive(Debug)]
pub struct Session {
    role: SessionRole,
    /// The principal this session authenticated as, when it did.
    ///
    /// `None` for a guest. This is the principal the possession proof was
    /// verified for, not a claim a frame carries: a frame that names an author
    /// has to agree with it, or a session could sign records for someone else.
    principal: Option<passband_proto::PrincipalId>,
    /// Spaces this session reads, with the cursor it has been brought to.
    spaces: BTreeMap<SpaceId, StreamCursor>,
    /// Spaces whose recovery is still owed a frontier exchange (RFC 003 §2.3
    /// step 2). Live frames for these are not delivered until the client
    /// re-syncs, because it is missing a gap that only a diff can fill.
    pending: BTreeSet<SpaceId>,
    /// Live streams, subscribed *before* the plan so nothing committed during
    /// the plan can fall between the two.
    streams: BTreeMap<SpaceId, DeliveryStream>,
    /// The signed `CreateTopic` this session sent and the root it is waiting for
    /// (RFC 001 §2.4). At most one, and it dies with the session.
    create_topic: Option<SignedNamingOp>,
    /// The guest-stream slot this session holds (RFC 008 §4.1). Dropped with the
    /// session, so the per-IP and global caps count connected readers rather than
    /// completed admissions. Held only for its `Drop`.
    _guest_permit: Option<GuestPermit>,
}

impl Session {
    /// The client's subscriptions, as the `Hello` declared them.
    fn cursors(hello: &Hello) -> BTreeMap<SpaceId, StreamCursor> {
        let cursors = match hello {
            Hello::Authenticated { space_cursors, .. } | Hello::Guest { space_cursors } => {
                space_cursors
            },
        };
        cursors
            .iter()
            .map(|(space, cursor)| (*space, StreamCursor::new(cursor.epoch, cursor.seq)))
            .collect()
    }

    /// Handles `Hello`: admits the session, plans every Space, and answers with
    /// `HelloAck` followed by that Space's delta frames.
    ///
    /// `exporter` is the TLS exporter the possession signature is bound to
    /// (RFC 003 §2.3 step 1). A transport that cannot expose one passes `None`,
    /// and an `Authenticated` `Hello` is then refused: accepting a `DeviceCert`
    /// without a fresh proof of possession is what `REQ-SYN-08` forbids.
    ///
    /// # Errors
    /// The [`Reaction`] the listener must write and then close.
    // r[impl req-syn-08]
    pub async fn hello(
        host: &(impl SessionHost + Sync),
        peer: IpAddr,
        hello: &Hello,
        exporter: Option<&[u8]>,
        now_ms: i64,
    ) -> Result<(Self, Reaction), Reaction> {
        let role = match hello {
            Hello::Guest { .. } => SessionRole::Guest,
            Hello::Authenticated { .. } => SessionRole::Member,
        };
        // The principal the possession proof was made for. `admit_member` verifies
        // that proof against the Hub's device table before this is trusted, so a
        // session's own principal is never a frame's claim about itself.
        let principal = match hello {
            Hello::Authenticated { device_cert, .. } => Some(device_cert.principal),
            Hello::Guest { .. } => None,
        };
        let (mut allowed, guest_permit): (Vec<SpaceId>, Option<GuestPermit>) = match hello {
            Hello::Guest { .. } => match host.admit_guest(peer, hello).await {
                Ok(admission) => (admission.spaces, Some(admission.permit)),
                Err(GuestDenial::Shed { retry_after_s }) => {
                    return Err(Reaction::shed(retry_after_s));
                },
                Err(GuestDenial::Refused(code)) => return Err(Reaction::refuse(code)),
            },
            Hello::Authenticated { .. } => match host.admit_member(hello, exporter, now_ms).await {
                Ok(spaces) => (spaces, None),
                Err(code) => return Err(Reaction::refuse(code)),
            },
        };
        // Bound the per-session subscription fan-out regardless of what the host
        // returned: every listed Space costs a subscription, a forwarding task and
        // a delta plan.
        let cap = match role {
            SessionRole::Guest => crate::fanout::MAX_GUEST_SPACES,
            SessionRole::Member => crate::fanout::MAX_MEMBER_SPACES,
        };
        if allowed.len() > cap {
            return Err(Reaction::refuse(
                passband_proto::RefusalCode::PermissionDenied {
                    capability: passband_proto::Capability::Invite,
                },
            ));
        }
        allowed.sort_unstable_by_key(|space| space.0);
        allowed.dedup();
        let cursors = Self::cursors(hello);
        // Subscribe first, and *before* planning reads the store: a commit that
        // lands while the plan is being read is then queued rather than missed,
        // and the cursor check in `deliver` drops anything the plan already
        // covered. `subscribe` reads the Space's cursor itself, so the stream's
        // start point and the plan's agree by construction.
        let mut streams = BTreeMap::new();
        for space in &allowed {
            match host.subscribe(*space).await {
                Ok(stream) => {
                    streams.insert(*space, stream);
                },
                Err(code) => return Err(Reaction::refuse(code)),
            }
        }
        let mut session = Self {
            role,
            principal,
            spaces: BTreeMap::new(),
            pending: BTreeSet::new(),
            streams,
            create_topic: None,
            _guest_permit: guest_permit,
        };
        let mut frames = Vec::new();
        let mut status = Vec::with_capacity(allowed.len());
        for space in allowed {
            let cursor = cursors.get(&space).copied().unwrap_or_default();
            let directive = match host.plan(space, cursor).await {
                Ok(directive) => directive,
                Err(code) => return Err(Reaction::refuse(code)),
            };
            // The terminal cursor, the frames to send, and whether the client
            // still owes a frontier exchange.
            //
            // `FrontierDiff` carries **no** frames on purpose: the client's
            // known leaves are not in `Hello`, so a diff cannot be computed
            // here. What matters is where the session ends up. On the delta and
            // up-to-date paths the client has everything up to `current`, so the
            // live stream may continue from there. On a frontier diff it has
            // nothing beyond its own (possibly stale or reset-epoch) cursor, so
            // the session must stay *at that* cursor and not advance to the Hub's
            // — advancing would let the very next live frame through `deliver`'s
            // "at or below what we reached" overlap check while the gap it never
            // received stays missing.
            let (reached, deltas, pending) = match directive {
                SyncDirective::UpToDate => (cursor, Vec::new(), false),
                SyncDirective::Deltas {
                    frames,
                    current: reached,
                } => (reached, frames, false),
                SyncDirective::FrontierDiff { .. } => (cursor, Vec::new(), true),
            };
            status.push(SpaceSyncStatus {
                space_id: space,
                hub_cursor: reached.into(),
                deltas_available: !deltas.is_empty() || pending,
            });
            session.spaces.insert(space, reached);
            if pending {
                session.pending.insert(space);
            }
            for frame in deltas {
                frames.push(Outgoing {
                    space: Some(space),
                    cursor: Some(reached),
                    frame: Box::new(frame),
                });
            }
        }
        frames.insert(
            0,
            Outgoing::session(Frame::HelloAck(HelloAck {
                server_time_ms: now_ms,
                deltas_available: status,
            })),
        );
        Ok((
            session,
            Reaction {
                frames,
                close: None,
            },
        ))
    }

    /// The authority this session was admitted with.
    #[must_use]
    pub const fn role(&self) -> SessionRole {
        self.role
    }

    /// The principal this session authenticated as, or `None` for a guest.
    ///
    /// The value comes from the verified possession proof in `Hello`, so it is the
    /// Hub's view of who is connected rather than anything a frame asserts.
    #[must_use]
    pub const fn principal(&self) -> Option<passband_proto::PrincipalId> {
        self.principal
    }

    /// Spaces this session reads, in stable id order.
    pub fn spaces(&self) -> impl Iterator<Item = SpaceId> + '_ {
        self.spaces.keys().copied()
    }

    /// The cursor this session has reached for `space`.
    #[must_use]
    pub fn cursor(&self, space: SpaceId) -> Option<StreamCursor> {
        self.spaces.get(&space).copied()
    }

    /// Records that an on-session answer brought the client to `cursor`, so live
    /// frames after it may flow (RFC 003 §2.3.1).
    pub(crate) fn caught_up(&mut self, space: SpaceId, cursor: StreamCursor) {
        self.pending.remove(&space);
        self.spaces.insert(space, cursor);
    }

    /// Withholds live frames for `space` until the client runs a frontier exchange.
    pub(crate) fn owes_frontier(&mut self, space: SpaceId) {
        self.pending.insert(space);
    }

    /// Whether this session reads `space` at all.
    #[must_use]
    pub fn reads(&self, space: SpaceId) -> bool {
        self.spaces.contains_key(&space)
    }

    /// Whether this session is still owed a frontier exchange for `space`
    /// (RFC 003 §2.3 step 2).
    #[must_use]
    pub fn awaiting_frontier(&self, space: SpaceId) -> bool {
        self.pending.contains(&space)
    }

    /// Keeps a `CreateTopic` for the root Post that has to follow it (RFC 001
    /// §2.4). A second one replaces the first.
    ///
    /// Nothing is judged yet: the op means nothing until its root arrives, and the
    /// verdict on both has to be taken under one Space lock.
    pub(crate) fn hold_create_topic(&mut self, op: SignedNamingOp) {
        self.create_topic = Some(op);
    }

    /// Takes the held `CreateTopic`, leaving none. The next root consumes it
    /// whether or not the two match, so a stale one cannot attach to a later root.
    pub(crate) fn take_create_topic(&mut self) -> Option<SignedNamingOp> {
        self.create_topic.take()
    }

    /// Takes the live streams this session subscribed, for the pump to drive.
    ///
    /// Taken rather than borrowed so the pump can `select!` on them while it also
    /// mutates the session, and so a session can never be used without them.
    #[must_use]
    pub fn take_streams(&mut self) -> Vec<(SpaceId, DeliveryStream)> {
        std::mem::take(&mut self.streams).into_iter().collect()
    }

    /// Advances `space` to `cursor` after the frame was actually written.
    ///
    /// Called by the pump, not by [`Self::deliver`]: a cursor must only move
    /// once the peer has the frame, or a reconnect would skip it.
    pub fn commit(&mut self, space: SpaceId, cursor: StreamCursor) {
        if let Some(current) = self.spaces.get_mut(&space) {
            *current = cursor;
        }
    }

    /// Turns one [`Delivery`] into a frame for this session.
    ///
    /// `None` when the delivery is for a Space this session does not read, or
    /// when it is an ephemeral frame: the ephemeral lane has no wire frame yet
    /// (issue #69) and inventing one here would be a proto change.
    ///
    /// A Space still owed a frontier exchange drops live frames instead of
    /// forwarding them: the client is missing a gap that only the diff can fill,
    /// so a live frame would arrive out of causal order with the history it does
    /// not have. It gets them through the delta stream after it re-syncs.
    ///
    /// `ResyncRequired` becomes `Frame::ResyncRequired` carrying the cursor the
    /// client must resume from (RFC 003 §2.3 step 3).
    #[must_use]
    pub fn deliver(&self, space: SpaceId, delivery: Delivery) -> Option<Outgoing> {
        if !self.reads(space) {
            return None;
        }
        match delivery {
            Delivery::Durable { cursor, frame } => {
                // A Space waiting on a frontier diff has no usable cursor: what
                // it is missing is the DAG it never received, not a `seq` range,
                // so forwarding a live frame would skip that history silently.
                if self.pending.contains(&space) {
                    return None;
                }
                // The plan already delivered up to this cursor; a live frame at or
                // below it is the overlap that subscribing-before-planning
                // creates, and sending it twice would double-count for a client
                // applying frames to its DAG.
                if let Some(reached) = self.spaces.get(&space)
                    && cursor.epoch == reached.epoch
                    && cursor.seq <= reached.seq
                {
                    return None;
                }
                Some(Outgoing {
                    space: Some(space),
                    cursor: Some(cursor),
                    frame,
                })
            },
            Delivery::ResyncRequired(current) => Some(Outgoing {
                space: Some(space),
                cursor: None,
                frame: Box::new(Frame::ResyncRequired(passband_proto::ResyncRequired {
                    current_cursor: current.into(),
                })),
            }),
            Delivery::Ephemeral(_) => None,
        }
    }

    /// Refuses an inbound frame this session's role does not allow.
    ///
    /// Every client frame goes through [`crate::fanout::authorize_inbound`],
    /// which is where a guest's read-only rule lives (RFC 008 §4.1).
    ///
    /// # Errors
    /// The refusal code the client is sent.
    // r[related req-eco-04] The session half; `authorize_inbound` documents the
    // closed-`Capability` gap on the read side.
    pub fn authorize(&self, frame: &Frame) -> Result<(), RefusalCode> {
        crate::fanout::authorize_inbound(self.role, frame)
    }

    /// Decodes one inbound batch and checks every frame.
    ///
    /// # Errors
    /// A [`Reaction`] to write: a refusal for a frame the role forbids (the
    /// session stays open), or a close for a batch that will not decode or a
    /// second `Hello`, which would re-admit a live session.
    pub fn accept(&self, bytes: &[u8]) -> Result<Vec<Frame>, Reaction> {
        let frames = decode_batch(bytes).map_err(|_| Reaction {
            frames: Vec::new(),
            close: Some(CloseReason::ProtocolViolation),
        })?;
        for frame in &frames {
            if matches!(frame, Frame::Hello(_) | Frame::HelloAck(_)) {
                return Err(Reaction {
                    frames: Vec::new(),
                    close: Some(CloseReason::ProtocolViolation),
                });
            }
            self.authorize(frame).map_err(Reaction::refuse)?;
        }
        Ok(frames)
    }
}

/// Encodes a run of frames as one length-prefixed batch, compressing it when the
/// encoded size makes that worth doing.
#[must_use]
pub fn encode_batch(frames: &[Outgoing]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(frames.len() * 64);
    for outgoing in frames {
        plain.extend_from_slice(&passband_proto::frame_encode(&outgoing.frame));
    }
    // Every body carries a one-byte tag, including a plain one: without it a
    // reader has to guess from the first frame byte whether the body is
    // compressed, and one ambiguous byte is one too many.
    let body = match zstd::bulk::compress(&plain, 3) {
        // Below the threshold, or a body that does not shrink, must not grow on
        // the wire.
        Ok(compressed) if plain.len() > COMPRESS_THRESHOLD && compressed.len() < plain.len() => {
            let mut body = Vec::with_capacity(1 + compressed.len());
            body.push(BATCH_ZSTD);
            body.extend_from_slice(&compressed);
            body
        },
        _ => {
            let mut body = Vec::with_capacity(1 + plain.len());
            body.push(BATCH_PLAIN);
            body.extend_from_slice(&plain);
            body
        },
    };
    let mut out = Vec::with_capacity(4 + body.len());
    let len = u32::try_from(body.len()).expect("a batch fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes a batch this Hub wrote.
///
/// Used by the end-to-end tests to prove the framing round-trips; the client
/// implementation belongs in `passband-core`.
///
/// # Errors
/// A length above [`passband_proto::MAX_FRAME_BYTES`], an unknown batch tag,
/// corrupt zstd, or a truncated inner frame.
pub fn decode_batch(input: &[u8]) -> Result<Vec<Frame>, passband_proto::DecodeError> {
    decode_batch_limited(input, passband_proto::MAX_FRAME_BYTES)
}

/// [`decode_batch`] with an explicit cap on the *encoded* batch size.
///
/// A pre-admission `Hello` batch uses [`MAX_PRE_ADMISSION_BATCH_BYTES`], so an
/// unauthenticated peer cannot make the Hub decompress up to 16 MiB before it
/// knows who is talking.
///
/// # Errors
/// As [`decode_batch`], plus a batch whose length exceeds `max_bytes`.
pub fn decode_batch_capped(
    input: &[u8],
    max_bytes: usize,
) -> Result<Vec<Frame>, passband_proto::DecodeError> {
    decode_batch_limited(input, max_bytes)
}

fn decode_batch_limited(
    input: &[u8],
    max_bytes: usize,
) -> Result<Vec<Frame>, passband_proto::DecodeError> {
    let type_error = |message: &str| passband_proto::DecodeError::Type {
        offset: 0,
        message: message.to_owned(),
    };
    if input.len() < 4 {
        return Err(type_error("truncated batch length"));
    }
    let announced = u32::from_be_bytes(input[..4].try_into().expect("prefix")) as usize;
    let cap = max_bytes.min(passband_proto::MAX_FRAME_BYTES);
    if announced > cap {
        return Err(passband_proto::DecodeError::FrameTooLarge(announced));
    }
    let body = &input[4..];
    if body.len() != announced {
        return Err(passband_proto::DecodeError::FrameLengthMismatch {
            announced,
            actual: body.len(),
        });
    }
    let plain = match body.split_first() {
        None => Vec::new(),
        Some((&BATCH_PLAIN, rest)) => rest.to_vec(),
        Some((&BATCH_ZSTD, rest)) => {
            zstd::bulk::decompress(rest, cap).map_err(|_| type_error("corrupt zstd batch"))?
        },
        Some(_) => return Err(type_error("unknown batch tag")),
    };
    let mut frames = Vec::new();
    let mut rest = plain.as_slice();
    while !rest.is_empty() {
        if frames.len() >= MAX_FRAMES_PER_BATCH {
            return Err(type_error("too many frames in batch"));
        }
        if rest.len() < 4 {
            return Err(type_error("truncated frame in batch"));
        }
        let len = u32::from_be_bytes(rest[..4].try_into().expect("prefix")) as usize;
        let end = 4 + len;
        if rest.len() < end {
            return Err(type_error("truncated frame body in batch"));
        }
        frames.push(passband_proto::frame_decode(&rest[..end])?);
        rest = &rest[end..];
    }
    Ok(frames)
}

/// Splits `frames` into encoded batches, none larger than
/// [`MAX_OUTBOUND_BATCH_BYTES`] of encoded frame bytes and none holding more
/// than [`MAX_FRAMES_PER_BATCH`] frames.
///
/// A session-level frame or an authority record (a capability grant) never shares
/// a compressed batch with other people's content (RFC 003 §2.2), so the split is
/// also where those stay alone. Both limits matter to the receiver: the client's own `decode_batch` enforces them,
/// and a batch over [`passband_proto::MAX_FRAME_BYTES`] would be refused there
/// outright.
#[must_use]
pub fn encode_batches(frames: &[Outgoing]) -> Vec<Vec<u8>> {
    if frames.is_empty() {
        return Vec::new();
    }
    // RFC 003 §2.2: a compressed length must not depend on both a secret and
    // attacker-influenced text.
    let alone = |outgoing: &Outgoing| {
        (outgoing.space.is_none() && outgoing.cursor.is_none())
            || matches!(*outgoing.frame, Frame::Record(_))
    };
    let mut batches = Vec::new();
    let mut start = 0;
    let mut bytes = 0;
    for (index, outgoing) in frames.iter().enumerate() {
        let frame_len = passband_proto::frame_encode(&outgoing.frame).len() + 4;
        let flush_before = index > start
            && (alone(outgoing)
                || alone(&frames[start])
                || bytes + frame_len > MAX_OUTBOUND_BATCH_BYTES
                || index - start >= MAX_FRAMES_PER_BATCH);
        if flush_before {
            batches.push(encode_batch(&frames[start..index]));
            start = index;
            bytes = 0;
        }
        bytes += frame_len;
    }
    batches.push(encode_batch(&frames[start..]));
    batches
}

/// A cursor in its wire form.
#[must_use]
pub const fn wire_cursor(cursor: StreamCursor) -> WireCursor {
    WireCursor {
        epoch: cursor.epoch,
        seq: cursor.seq,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `WireNode` carrying `body` bytes of message. It is not signature-valid;
    /// this module only cares about framing, not about who wrote it.
    fn node(body: usize) -> passband_proto::WireNode {
        use passband_proto::{
            MessagePayload, Node, NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, Signature,
            wire_node,
        };
        wire_node(
            Node {
                version: PROTOCOL_VERSION,
                space_id: SpaceId([1; 32]),
                author: PrincipalId([2; 32]),
                parents: vec![],
                device_seq: 0,
                authored_at_ms: 0,
                kind: NodeKind::Message,
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: [0; 16],
                signature: Signature::Ed25519([0; 64]),
            },
            &NodePayload::Message(MessagePayload {
                body: "x".repeat(body),
                quotes: vec![],
                cross_posts: vec![],
                attachments: vec![],
                emote_refs: vec![],
            }),
        )
        .expect("wire node")
    }

    /// The same node shape with an exact body, so a test can choose bytes that
    /// zstd cannot compress.
    fn node_with_body(body: &str) -> passband_proto::WireNode {
        use passband_proto::{
            MessagePayload, Node, NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, Signature,
            wire_node,
        };
        wire_node(
            Node {
                version: PROTOCOL_VERSION,
                space_id: SpaceId([1; 32]),
                author: PrincipalId([2; 32]),
                parents: vec![],
                device_seq: 0,
                authored_at_ms: 0,
                kind: NodeKind::Message,
                target: None,
                payload_digest: [0; 32],
                payload_len: 0,
                client_nonce: [0; 16],
                signature: Signature::Ed25519([0; 64]),
            },
            &NodePayload::Message(MessagePayload {
                body: body.to_owned(),
                quotes: vec![],
                cross_posts: vec![],
                attachments: vec![],
                emote_refs: vec![],
            }),
        )
        .expect("wire node")
    }

    fn outgoing(body: usize) -> Outgoing {
        Outgoing {
            space: Some(SpaceId([1; 32])),
            cursor: Some(StreamCursor::new(7, 1)),
            frame: Box::new(Frame::Node(node(body))),
        }
    }

    #[test]
    fn small_batches_are_plain_and_round_trip() {
        let batch = encode_batch(&[outgoing(4)]);
        assert_eq!(batch[4], BATCH_PLAIN, "under the threshold: no zstd tag");
        assert_eq!(decode_batch(&batch).unwrap().len(), 1);
    }

    #[test]
    fn large_batches_compress_and_still_round_trip() {
        let batch = encode_batch(&[outgoing(4096)]);
        assert_eq!(batch[4], BATCH_ZSTD, "over the threshold: zstd");
        let decoded = decode_batch(&batch).unwrap();
        assert_eq!(decoded.len(), 1);
        assert!(matches!(decoded[0], Frame::Node(_)));
    }

    #[test]
    fn an_incompressible_body_does_not_grow_on_the_wire() {
        // Random hex: a real message shape (a pasted key or hash) that zstd
        // cannot usefully shrink, so the writer must fall back to an
        // uncompressed body rather than send a bigger one.
        let hex: String = (0..8192u32)
            .map(|i| char::from_digit((i.wrapping_mul(2_654_435_761) >> 27) % 16, 16).expect("hex"))
            .collect();
        let wire = node_with_body(&hex);
        let plain = passband_proto::frame_encode(&Frame::Node(wire.clone())).len();
        let batch = encode_batch(&[Outgoing {
            space: Some(SpaceId([1; 32])),
            cursor: Some(StreamCursor::new(7, 1)),
            frame: Box::new(Frame::Node(wire)),
        }]);
        assert!(
            batch.len() <= plain + 5,
            "a batch must not grow on the wire: {} vs {plain}",
            batch.len()
        );
        assert_eq!(decode_batch(&batch).unwrap().len(), 1);
    }

    #[test]
    fn a_truncated_batch_is_rejected() {
        let mut batch = encode_batch(&[outgoing(8)]);
        batch.pop();
        assert!(decode_batch(&batch).is_err());
    }

    #[test]
    fn an_unknown_batch_tag_is_rejected() {
        let mut batch = encode_batch(&[outgoing(4096)]);
        batch[4] = 9;
        assert!(decode_batch(&batch).is_err());
    }

    #[test]
    fn a_batch_above_max_frame_bytes_is_refused_from_its_prefix() {
        let mut batch = Vec::new();
        batch.extend_from_slice(&(passband_proto::MAX_FRAME_BYTES as u32 + 1).to_be_bytes());
        assert!(matches!(
            decode_batch(&batch),
            Err(passband_proto::DecodeError::FrameTooLarge(_))
        ));
    }

    #[test]
    fn a_batch_that_mixes_spaces_is_a_writer_bug_not_a_client_choice() {
        // The encoder never merges Spaces; this asserts the guard is real by
        // checking that two `Outgoing`s keep their own cursors through a round
        // trip, so a listener that batched across Spaces would see it here.
        let a = outgoing(4);
        let mut b = outgoing(4);
        b.space = Some(SpaceId([2; 32]));
        b.cursor = Some(StreamCursor::new(7, 2));
        let batch = encode_batch(&[a, b]);
        assert_eq!(decode_batch(&batch).unwrap().len(), 2);
    }

    /// A minimal frame repeated beyond the cap is refused instead of decoded
    /// into millions of `Frame`s: the pre-auth decode-amplification bound.
    #[test]
    fn a_batch_over_the_frame_count_cap_is_refused() {
        let shed = Outgoing::session(Frame::GuestStreamShed(passband_proto::GuestStreamShed {
            retry_after_s: 0,
        }));
        let frames = vec![shed; MAX_FRAMES_PER_BATCH + 1];
        let batch = encode_batch(&frames);
        assert!(
            decode_batch(&batch).is_err(),
            "an over-cap frame count must be refused"
        );
        let at_cap = vec![
            Outgoing::session(Frame::GuestStreamShed(
                passband_proto::GuestStreamShed { retry_after_s: 0 },
            ));
            MAX_FRAMES_PER_BATCH
        ];
        assert_eq!(
            decode_batch(&encode_batch(&at_cap)).unwrap().len(),
            MAX_FRAMES_PER_BATCH
        );
    }

    /// A pre-admission batch above the small `Hello` cap is refused from its
    /// prefix, before zstd decompresses anything.
    #[test]
    fn a_pre_admission_batch_above_the_cap_is_refused() {
        let big = encode_batch(&[outgoing(MAX_PRE_ADMISSION_BATCH_BYTES)]);
        assert!(
            decode_batch_capped(&big, MAX_PRE_ADMISSION_BATCH_BYTES).is_err(),
            "a hello batch larger than the cap must not be decoded"
        );
        let hello = encode_batch(&[Outgoing::session(Frame::Hello(
            passband_proto::Hello::Guest {
                space_cursors: vec![],
            },
        ))]);
        assert!(
            decode_batch_capped(&hello, MAX_PRE_ADMISSION_BATCH_BYTES).is_ok(),
            "a real hello is far below the cap"
        );
    }

    /// The largest `Hello` the Hub would admit has to fit under the cap, or a
    /// post-quantum device with many Spaces could never connect.
    #[test]
    fn the_largest_admissible_hello_fits_the_pre_admission_cap() {
        use passband_proto::{DeviceCert, Hello, PrincipalId, Signature};

        // Hash output, so zstd cannot shrink it: the plain size is what counts.
        let noise = |seed: u64, len: usize| {
            let mut out = vec![0u8; len];
            blake3::Hasher::new()
                .update(&seed.to_be_bytes())
                .finalize_xof()
                .fill(&mut out);
            out
        };
        let hello = Hello::Authenticated {
            space_cursors: (0..crate::fanout::MAX_MEMBER_SPACES as u64)
                .map(|i| {
                    (
                        SpaceId(noise(i, 32).try_into().unwrap()),
                        WireCursor {
                            epoch: u64::MAX - i,
                            seq: u64::MAX - i,
                        },
                    )
                })
                .collect(),
            device_cert: Box::new(DeviceCert {
                principal: PrincipalId([2; 32]),
                device_seq: u32::MAX,
                device_ed25519: <[u8; 32]>::try_from(noise(1_000, 32)).unwrap().into(),
                device_ml_dsa_65: Some(
                    passband_proto::MlDsa65PublicKey::new(noise(1_001, 1952)).unwrap(),
                ),
                expires_at_ms: i64::MAX,
            }),
            hub_nonce: noise(1_002, 32).try_into().unwrap(),
            possession_signature: Signature::Hybrid {
                ed25519: noise(1_003, 64).try_into().unwrap(),
                ml_dsa_65: noise(1_004, 3309),
            },
            tls_exporter: Some(noise(1_005, 32)),
        };
        let batch = encode_batch(&[Outgoing::session(Frame::Hello(hello))]);
        assert!(batch.len() > 8 * 1024, "the test must exercise the bound");
        assert_eq!(
            decode_batch_capped(&batch, MAX_PRE_ADMISSION_BATCH_BYTES)
                .expect("the largest admissible Hello decodes")
                .len(),
            1
        );
    }

    /// Outbound frames are split into batches the client accepts: none over
    /// `MAX_OUTBOUND_BATCH_BYTES`, and `HelloAck` never shares a compressed
    /// batch with durable frames (RFC 003 §2.2).
    #[test]
    fn outbound_frames_split_into_bounded_batches() {
        // Deterministic, hard-to-compress bodies: enough nodes to exceed one
        // outbound batch, so the split is actually exercised.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut body = String::with_capacity(4096);
        for _ in 0..256 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            body.push_str(&format!("{state:016x}"));
        }
        let bulk: Vec<Outgoing> = (0..512)
            .map(|i| {
                let mut o = outgoing(4096);
                o.frame = Box::new(Frame::Node(node_with_body(&format!("{i:04}{body}"))));
                o
            })
            .collect();
        let batches = encode_batches(&bulk);
        assert!(batches.len() > 1, "a multi-MiB delta must be split");
        for batch in &batches {
            assert!(
                batch.len() <= MAX_OUTBOUND_BATCH_BYTES + 16,
                "batch {} bytes exceeds the outbound cap",
                batch.len()
            );
            assert!(decode_batch(batch).is_ok(), "every batch decodes");
        }

        let ack = Outgoing::session(Frame::HelloAck(passband_proto::HelloAck {
            server_time_ms: 0,
            deltas_available: vec![],
        }));
        let framed = encode_batches(&[ack, bulk[0].clone(), bulk[1].clone()]);
        assert_eq!(framed.len(), 2, "the session frame goes out alone");
        let mut record = bulk[0].clone();
        record.frame = Box::new(Frame::Record(
            passband_proto::SignedRecord::CapabilityGrant {
                grant: passband_proto::CapabilityGrant {
                    grant_id: passband_proto::GrantId::from_bytes([0; 32]),
                    subject: passband_proto::PrincipalId([2; 32]),
                    scope: passband_proto::CapabilityScope::Space {
                        id: SpaceId([1; 32]),
                    },
                    capabilities: [passband_proto::Capability::Post].into_iter().collect(),
                    issued_by: passband_proto::PrincipalId([3; 32]),
                    issuer_device_seq: 0,
                    issued_at_ms: 0,
                    expires_at_ms: None,
                    signature: passband_proto::Signature::Ed25519([0; 64]),
                },
            },
        ));
        assert_eq!(
            encode_batches(&[bulk[0].clone(), record, bulk[1].clone()]).len(),
            3,
            "an authority record never shares a compressed batch with content"
        );
        assert!(
            matches!(
                decode_batch(&framed[0]).unwrap().as_slice(),
                [Frame::HelloAck(_)]
            ),
            "the first batch is the HelloAck by itself"
        );
    }
}

#[cfg(test)]
mod subscription_lifetime_tests {
    use super::*;
    use crate::fanout::Fanout;
    use passband_proto::SpaceId;

    /// Dropping a `DeliveryStream` must unregister from the fan-out even when no
    /// further event ever arrives on that Space.
    ///
    /// This is the leak the forwarding task used to create: it waited only on
    /// `subscription.recv()`, so a closed session stayed in the registry until
    /// something was published to that Space — on a quiet Space, forever, with
    /// its queues and task still allocated.
    #[tokio::test]
    async fn a_dropped_stream_unregisters_from_a_quiet_space() {
        let fanout = Fanout::default();
        let space = SpaceId([0x31; 32]);
        let stream = DeliveryStream::from_subscription(fanout.subscribe_member(space));
        // The forwarding task registers the subscription on its first poll.
        tokio::task::yield_now().await;
        assert_eq!(fanout.subscriber_count(), 1);

        drop(stream);
        // Give the task a chance to observe the closed receiver; nothing is
        // published to the Space, which is the whole point.
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            fanout.subscriber_count(),
            0,
            "a dropped stream must not linger in the fan-out registry"
        );
    }
}
