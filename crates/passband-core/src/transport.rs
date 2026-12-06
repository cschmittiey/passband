//! The seam between the client engine and a Hub (RFC 003 §2.3).
//!
//! [`HubTransport`] is shaped after the Hub's own sync contract
//! (`passband_hub::sync::{plan_sync, frontier_diff}` and the live Post path), so
//! a real network adapter is a thin byte-ferrying layer and the engine logic is
//! the same code a test drives against an in-memory Hub.
//!
//! It is deliberately synchronous:
//!
//! * the cache under it (`rusqlite`) is synchronous, so an async trait would
//!   only add a runtime to a crate that has no other use for one;
//! * a native shell implements it as a UniFFI foreign trait (see `ffi`), where a
//!   blocking call from a background thread is the simplest correct contract.
//!
//! A transport never decides anything. It moves frames; the engine checks every
//! answer (an acknowledgement for the wrong `NodeId` is a protocol error, not a
//! success, per `REQ-SYN-07`).

use passband_proto::{
    Frame, NodeId, RefusalCode, SignedNamingOp, SpaceId, StreamCursor, TopicId, WireNode,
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
/// The Hub's `FrontierReply` names missing nodes by id; a transport adapter
/// fetches their bodies before handing the reply in, so the engine always sees
/// whole signed nodes (there is no wire frame for the exchange yet, #69).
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
    /// Cursor the diff was taken at; the client resumes deltas from here.
    pub current: StreamCursor,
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
