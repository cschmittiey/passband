//! The seam between the client engine and a Hub (RFC 003 §2.3).
//!
//! [`HubTransport`] is shaped after the Hub's own sync contract
//! (`passband_hub::sync::{plan_sync, frontier_diff}` and the live Post path), so
//! a real network adapter (`net::HubSession`, behind the `net` feature) is a
//! thin layer and the engine logic is the same code a test drives against an
//! in-memory Hub.
//!
//! It is deliberately synchronous:
//!
//! * the cache under it (`rusqlite`) is synchronous, so an async trait would
//!   only add a runtime to a crate that has no other use for one;
//! * a native shell reaches it through UniFFI (see `ffi`), where a blocking call from a background thread is the simplest correct contract.
//!
//! A transport never decides anything. It moves frames; the engine checks every
//! answer (an acknowledgement for the wrong `NodeId` is a protocol error, not a
//! success, per `REQ-SYN-07`).

use passband_proto::{
    Frame, NodeId, RefusalCode, SignedNamingOp, SignedRecord, SpaceId, StreamCursor, TopicId,
    WireNode,
};

pub use passband_dag::PostTarget;

/// The Hub's answer to "here is my cursor for this Space" (RFC 003 §2.3 step 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncReply {
    /// The client is current.
    UpToDate,
    /// Exactly the missed events, in stream order, ending at `current`.
    Deltas {
        /// Missed `Frame::Node` / `Frame::NamingOp` frames, oldest first.
        frames: Vec<Frame>,
        /// Hub cursor after the last frame.
        current: StreamCursor,
    },
    /// The epoch changed or the gap exceeds the Hub's `DELTA_WINDOW`: the
    /// client must send its leaves ([`FrontierRequest`]) instead of replaying
    /// sequence numbers.
    FrontierDiff {
        /// Hub cursor when it chose this path.
        current: StreamCursor,
    },
}

/// Client half of a frontier exchange: the leaves it holds, per topic.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FrontierRequest {
    /// `(topic, leaf)` pairs from the local mirror.
    pub client_leaves: Vec<(TopicId, NodeId)>,
}

/// Hub half of a frontier exchange.
///
/// On the wire a `Frame::FrontierReply` header names positions and the frames follow it
/// (RFC 003 §2.3.1). A transport joins the two, so the engine always sees whole signed
/// objects with their positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierReply {
    /// Nodes outside the ancestor closure of the client's leaves, in stream
    /// order (parents before children).
    pub missing_from_client: Vec<WireNode>,
    /// Client leaves the Hub never stored; candidates for a `HealPush`
    /// (RFC 003 §1.4).
    pub missing_from_hub: Vec<NodeId>,
    /// The full verified `SignedNamingOp` log; replay dedupes by `op_id`.
    pub naming_ops: Vec<SignedNamingOp>,
    /// The Space's ordered authority records — capability grants, delegation
    /// certificates/revocations, governance approvals (RFC 002 §2.5.8). A cold
    /// client has none, and without them it could not verify the very frames
    /// the reply delivers: a grant is what authorizes a naming op. The `seq`
    /// pairs with a `stream` entry so their stream position is evidence.
    pub records: Vec<SignedRecord>,
    /// The Space's verified governance chain, genesis anchor first (RFC 002 §4),
    /// so a cold client can certify the stewards who root its grant book.
    pub governance: Vec<crate::GovernanceChainEntry>,
    /// Cursor the diff was taken at; the client resumes deltas from here.
    pub current: StreamCursor,
    /// The Hub's **shared** `seq` for both halves, one entry per frame above.
    ///
    /// `dag_nodes.seq` and `space_events.seq` come from one per-Space counter
    /// (RFC 001 §3.6), so a reply that hands over the two lists separately has
    /// lost the interleaving. Each entry here pairs a frame with its actual
    /// position, which can differ from its batch index because the diff
    /// omits nodes the client holds.
    ///
    /// Empty means the transport could not supply positions — the reply then
    /// takes the seq-less recovery shape, which is honest but can place a node
    /// in the wrong room (#131). Adapters that can read the Hub's `seq` MUST
    /// fill it.
    pub stream: Vec<FrontierFrame>,
    /// `node -> the parent it continues`, for every merge the Hub has recorded
    /// (RFC 001 §3.4).
    ///
    /// A multi-parent merge's continuing side is a client choice that no
    /// signature carries, so `Frame` has no field for it (issue #69) and no
    /// replay can invent it: without these rows a merge has parents in two
    /// topics and `ownership::resolve` answers `SplitWithoutMergeHome`. These
    /// are the choices at admission, not the live Layer 2 split records.
    pub merge_anchors: Vec<(NodeId, NodeId)>,
}

/// One position of the Hub's shared `seq` stream, as a frontier reply carries it.
///
/// The envelope is the frame at that position; `seq` is the value both
/// `dag_nodes.seq` and `space_events.seq` draw from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierFrame {
    /// The Hub's per-Space sequence number for this frame.
    pub seq: u64,
    /// The frame. A `Node` carries the whole signed node; a `NamingOp` the
    /// verified signed op.
    pub frame: Frame,
}

/// The ordered frames a frontier exchange delivered, from either shape, plus each
/// frame's Hub `seq` when the reply carried one.
///
/// A reply with [`FrontierReply::stream`] is already one interleaved order and
/// is returned as given, with its positions. A reply without it is the legacy
/// two-list shape: nodes first, then the naming log, which is the *recovery*
/// order (RFC 003 §1.4) and carries no positions.
///
/// The returned flag says which one the caller got, so a caller cannot mistake
/// a recovery-shaped reply for a stream.
pub fn frontier_frames(reply: &FrontierReply) -> (Vec<Frame>, bool) {
    let (frames, ordered, _) = frontier_frames_with_seqs(reply);
    (frames, ordered)
}

/// [`frontier_frames`], also returning one Hub `seq` per frame.
///
/// Empty `seqs` means the frames carry no positions. A frontier reply is not a
/// contiguous run — it holds only what the client is missing — so per-frame
/// positions are the only way a client can record where each one sits, which is
/// what makes its catch-up replay interleaved instead of nodes-first (#131).
///
/// This does not validate the slice; use [`checked_frontier_frames`] when the
/// reply came from a peer.
pub fn frontier_frames_with_seqs(reply: &FrontierReply) -> (Vec<Frame>, bool, Vec<u64>) {
    if reply.stream.is_empty()
        && (!reply.missing_from_client.is_empty()
            || !reply.naming_ops.is_empty()
            || !reply.records.is_empty())
    {
        // Legacy two-list shape: nodes first, then the naming log, then the
        // authority records as `Frame::Record` (a grant must precede the op it
        // authorizes, which the recovery order gives).
        let mut frames: Vec<Frame> = reply
            .missing_from_client
            .iter()
            .cloned()
            .map(Frame::Node)
            .collect();
        frames.extend(reply.naming_ops.iter().cloned().map(Frame::NamingOp));
        frames.splice(0..0, reply.records.iter().cloned().map(Frame::Record));
        return (frames, false, Vec::new());
    }
    let mut ordered = reply.stream.clone();
    ordered.sort_by_key(|entry| entry.seq);
    let seqs = ordered.iter().map(|entry| entry.seq).collect();
    (
        ordered.into_iter().map(|entry| entry.frame).collect(),
        true,
        seqs,
    )
}

/// Content identity of one streamed frame (`#227` finding 4: frame identity
/// uniqueness at distinct positions). A node is its `node_id`, an op its
/// `op_id`, a record its `record_id`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum StreamKey {
    Node(passband_proto::NodeId),
    Op(Vec<u8>),
    Record(passband_proto::NodeId),
}

fn stream_key(entry: &FrontierFrame) -> Result<StreamKey, TransportError> {
    match &entry.frame {
        Frame::Node(wire) => Ok(StreamKey::Node(passband_proto::node_id(&wire.envelope))),
        Frame::NamingOp(op) => Ok(StreamKey::Op(op.op_id.as_slice().to_vec())),
        Frame::Record(record) => Ok(StreamKey::Record(passband_proto::record_id(record))),
        _ => Err(TransportError::Protocol(
            "frontier stream carries a control frame".to_owned(),
        )),
    }
}

fn sorted_keys(mut keys: Vec<StreamKey>) -> Vec<StreamKey> {
    keys.sort_unstable();
    keys
}

/// Rejects a frontier reply whose positional stream disagrees with its own
/// lists (#227 finding 4).
///
/// A reply that carries positions must agree with `missing_from_client`,
/// `naming_ops` and `records`, or the client cannot tell a complete stream
/// from a truncated one. A stream whose positions are not strictly increasing,
/// that omits a frame one of those lists carries, repeats a position or frame
/// identity, or carries a control frame is a protocol violation, not a short
/// batch: accepting it would let the frontier loop insert a prefix and then end
/// on `progress == 0`, persisting the Hub cursor over missing history.
///
/// # Errors
/// [`TransportError::Protocol`] naming the mismatch.
pub fn validate_frontier_stream(reply: &FrontierReply) -> Result<(), TransportError> {
    if reply.stream.is_empty() {
        return Ok(());
    }
    // Positions must arrive strictly increasing, in stream order. Sorting a
    // reversed or shuffled reply into shape would hide a non-monotonic peer:
    // the interleaving is the whole point of a positional stream, so an
    // out-of-order position list is a protocol violation, not a short batch.
    if reply
        .stream
        .windows(2)
        .any(|pair| pair[0].seq >= pair[1].seq)
    {
        return Err(TransportError::Protocol(
            "frontier stream positions are not strictly increasing".to_owned(),
        ));
    }
    // Every frame must be a distinct signed object: repeating a frame identity
    // at a fresh position is a duplicate delivery, not new history.
    let stream_keys: Vec<StreamKey> = reply
        .stream
        .iter()
        .map(stream_key)
        .collect::<Result<_, _>>()?;
    let deduped = sorted_keys(stream_keys.clone());
    let mut unique = deduped.clone();
    unique.dedup();
    if unique.len() != deduped.len() {
        return Err(TransportError::Protocol(
            "frontier stream repeats a frame".to_owned(),
        ));
    }
    // The lists are the reply's own claim about what it is sending; each must
    // be exactly the stream's multiset of frames for that list, not a
    // superset, subset or duplicate-bearing variant of it.
    let mut want_nodes: Vec<StreamKey> = reply
        .missing_from_client
        .iter()
        .map(|wire| StreamKey::Node(passband_proto::node_id(&wire.envelope)))
        .collect();
    want_nodes.sort_unstable();
    let got_nodes: Vec<StreamKey> = deduped
        .iter()
        .filter(|key| matches!(key, StreamKey::Node(_)))
        .cloned()
        .collect();
    if got_nodes != want_nodes {
        return Err(TransportError::Protocol(
            "frontier stream does not match missing_from_client".to_owned(),
        ));
    }
    let mut want_ops: Vec<StreamKey> = reply
        .naming_ops
        .iter()
        .map(|op| StreamKey::Op(op.op_id.as_slice().to_vec()))
        .collect();
    want_ops.sort_unstable();
    let got_ops: Vec<StreamKey> = deduped
        .iter()
        .filter(|key| matches!(key, StreamKey::Op(_)))
        .cloned()
        .collect();
    if got_ops != want_ops {
        return Err(TransportError::Protocol(
            "frontier stream does not match naming_ops".to_owned(),
        ));
    }
    let mut want_records: Vec<StreamKey> = reply
        .records
        .iter()
        .map(|record| StreamKey::Record(passband_proto::record_id(record)))
        .collect();
    want_records.sort_unstable();
    let got_records: Vec<StreamKey> = deduped
        .into_iter()
        .filter(|key| matches!(key, StreamKey::Record(_)))
        .collect();
    if got_records != want_records {
        return Err(TransportError::Protocol(
            "frontier stream does not match records".to_owned(),
        ));
    }
    Ok(())
}

/// [`frontier_frames_with_seqs`], rejecting a reply whose positional stream
/// does not match its own lists (#227 finding 4).
///
/// # Errors
/// [`TransportError::Protocol`] from [`validate_frontier_stream`].
pub fn checked_frontier_frames(
    reply: &FrontierReply,
) -> Result<(Vec<Frame>, bool, Vec<u64>), TransportError> {
    validate_frontier_stream(reply)?;
    Ok(frontier_frames_with_seqs(reply))
}

/// The Hub's verdict on one submitted node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Durable on the Hub. A retry of an already-stored node is also
    /// `Accepted` with the same `node_id` (RFC 003 §2.3, `REQ-SYN-01`).
    Accepted {
        /// Id the Hub stored.
        node_id: NodeId,
        /// Stream sequence, when the transport learned it.
        seq: Option<u64>,
        /// The governance head the Hub believed current when it wrote, from its
        /// `WriteVerdict` (RFC 003 §2.3.2, `REQ-SYN-09`). `None` when the Hub
        /// holds no head for the Space, or when a transport cannot report one.
        governance_head: Option<NodeId>,
    },
    /// The Hub refused the node. Retrying the same bytes cannot succeed.
    Refused(RefusalCode),
}

/// A signed node plus the Layer 2 request field that rides beside it.
///
/// A transport's `submit` sends both: `node` is what the Hub verifies and
/// stores, `target` is how it seats it. A transport that drops `target`
/// produces a reply a real Hub has to refuse (`UnattachedReply`) or place by
/// guesswork, which is the bug #92 item 1 names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPost {
    /// The signed wire node.
    pub node: WireNode,
    /// Where the node attaches (RFC 001 §2.4). `None` only for a detached
    /// annotation, which is placed by its `target`'s home and names no topic.
    pub target: Option<PostTarget>,
}

impl SignedPost {
    /// A post with no Layer 2 request field (an annotation, or a caller that
    /// has no topic to name).
    #[must_use]
    pub fn without_target(node: WireNode) -> Self {
        Self { node, target: None }
    }
}

/// A transport-level failure. The engine treats every variant as "try again
/// later": nothing is dropped and nothing is acknowledged.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// No connection, timeout, or the session closed mid-request.
    #[error("hub unavailable: {0}")]
    Unavailable(String),
    /// The Hub answered with something the protocol does not allow.
    #[error("protocol violation: {0}")]
    Protocol(String),
}

/// A connection to one Hub, as the sync engine needs it.
pub trait HubTransport {
    /// The origin (`https://host[:port]`) of the Hub this transport speaks
    /// for, or `None` when it stands in for no Hub at all (a test double, or a
    /// shell transport with no URL).
    ///
    /// The write fence checks the responder against the Active Hubs the newest
    /// verified governance head names (`REQ-SYN-09`, RFC 003 §2.3.2): once a
    /// client has verified a head, a verdict from an origin that head does
    /// not name is refused, and `None` names no origin, so it never matches.
    fn origin(&self) -> Option<String>;

    /// A principal's signed key log as the Hub serves it (RFC 008 §4.1.1
    /// `/v1/keylogs/{principal}/{head}`, or `Frame::KeyLogRequest` on a session).
    ///
    /// Verified intake (#191) checks every node and naming op against its
    /// author's certified device, so a client needs the author's log before it
    /// can accept a frame from someone new. A transport that cannot supply
    /// evidence returns `None`, and the client makes no author claim the cache
    /// and its stream did not already establish.
    ///
    /// # Errors
    /// [`TransportError`] when the request did not complete.
    fn author_key_log(
        &self,
        _principal: passband_proto::PrincipalId,
    ) -> Result<Option<passband_proto::PrincipalKeyLog>, TransportError> {
        Ok(None)
    }

    /// Submits one signed naming op to a live Hub and returns its verdict
    /// (RFC 005 §2.1, `REQ-AGT-01`). A transport with no live naming path (a
    /// demo shell transport) leaves the default and refuses.
    ///
    /// # Errors
    /// [`TransportError::Unavailable`] when the transport cannot submit one, or
    /// [`TransportError`] when the verdict did not arrive.
    fn submit_naming_op(&self, _op: &SignedNamingOp) -> Result<SubmitOutcome, TransportError> {
        Err(TransportError::Unavailable(
            "this transport cannot submit naming operations".to_owned(),
        ))
    }

    /// Sends one `(space, cursor)` pair and returns the Hub's recovery plan.
    /// `None` means the client has never synced this Space.
    ///
    /// # Errors
    /// [`TransportError`] when the request did not complete.
    fn plan_sync(
        &self,
        space: SpaceId,
        cursor: Option<StreamCursor>,
    ) -> Result<SyncReply, TransportError>;

    /// Runs the frontier exchange for one Space.
    ///
    /// # Errors
    /// [`TransportError`] when the request did not complete.
    fn frontier(
        &self,
        space: SpaceId,
        request: &FrontierRequest,
    ) -> Result<FrontierReply, TransportError>;

    /// Submits one signed node (and the Layer 2 request field that seats it)
    /// and waits for the Hub's verdict.
    ///
    /// `post.target` is the `target_topic` of RFC 001 §2.4: an existing
    /// `TopicId`, a `NewTopic { .. }` request for a root, or `None` for a
    /// detached annotation. A transport must forward it; the node bytes never
    /// carry it, so a Hub that sees only the node cannot place a reply.
    ///
    /// # Errors
    /// [`TransportError`] when the verdict never arrived. The node may or may
    /// not be durable; the outbox resubmits the identical bytes, and the Hub's
    /// `(space, author, client_nonce)` dedupe makes that safe.
    fn submit(&self, post: &SignedPost) -> Result<SubmitOutcome, TransportError>;
}
