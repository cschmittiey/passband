//! Layer 2 state: topics, the space-wide merge-home map, and the move ledger
//! (RFC 001 §3.1).
//!
//! Everything here is plain data so that a [`SpaceState`] can be cloned,
//! compared, and rebuilt by replay without touching storage. Layer 1 arrives
//! as [`NodeHeader`]s: parent edges, kind, and annotation target are all the
//! partition needs, so bodies never enter this crate.

use std::collections::BTreeMap;

use passband_proto::{
    Layer2State, LensKind, MoveEntry, NodeId, NodeKind, PrincipalId, SortedSet, Topic, TopicId,
};

/// The subset of an authored node the partition depends on (RFC 001 §2.2).
///
/// `authored_at_ms` rides along because liveness inputs (§4.1) are derived from
/// the same headers; it never influences ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHeader {
    /// Content address of the node.
    pub node_id: NodeId,
    /// Immutable parent edges (empty for roots and detached annotations).
    pub parents: Vec<NodeId>,
    /// Node kind, which decides whether the node is carved topology.
    pub kind: NodeKind,
    /// `Some(..)` exactly for `Edit`/`Redact`/`Reaction`/`Vote` (RFC 001 §2.3).
    pub target: Option<NodeId>,
    /// Client-asserted authoring time, used only by [`crate::rhythm`].
    pub authored_at_ms: i64,
    /// When the holder of this state received the node, when it knows.
    ///
    /// This is the `receipt` term of RFC 001 §4.1's `min(authored_at_ms, receipt)`.
    /// It is `None` for a state assembled without one (a pure replay of headers
    /// from a test, a sweep), and [`crate::rhythm`] then bounds the receipt by the
    /// observation instant instead of inventing one. It never influences
    /// ownership, so a storage layer that lacks the column still partitions
    /// identically.
    pub received_at_ms: Option<i64>,
}

impl NodeHeader {
    /// Builds a topologically ordinary node: a `Message`, `Post`,
    /// `SystemEvent`, or any other non-annotation kind.
    ///
    /// `SystemEvent` takes this path deliberately: it has real parents and
    /// carves exactly like a `Message` (`REQ-DAG-14`).
    ///
    /// The receipt time starts unknown; a layer that stores one attaches it with
    /// [`Self::with_receipt`].
    #[must_use]
    pub fn topology(
        node_id: NodeId,
        parents: Vec<NodeId>,
        kind: NodeKind,
        authored_at_ms: i64,
    ) -> Self {
        Self {
            node_id,
            parents,
            kind,
            target: None,
            authored_at_ms,
            received_at_ms: None,
        }
    }

    /// Builds a detached annotation: empty parents plus a target
    /// (RFC 001 §2.3, `REQ-DAG-11`).
    #[must_use]
    pub fn annotation(
        node_id: NodeId,
        kind: NodeKind,
        target: NodeId,
        authored_at_ms: i64,
    ) -> Self {
        Self {
            node_id,
            parents: Vec::new(),
            kind,
            target: Some(target),
            authored_at_ms,
            received_at_ms: None,
        }
    }

    /// Attaches the instant this node was received, which is the `receipt` term
    /// of RFC 001 §4.1's clamp.
    ///
    /// A no-op when the header already knows one, so a replayed header cannot be
    /// given a different receipt by a later reader.
    #[must_use]
    pub fn with_receipt(mut self, received_at_ms: i64) -> Self {
        if self.received_at_ms.is_none() {
            self.received_at_ms = Some(received_at_ms);
        }
        self
    }

    /// Returns `true` for `Edit`, `Redact`, `Reaction`, and `Vote`.
    #[must_use]
    pub fn is_annotation(&self) -> bool {
        self.kind.is_annotation()
    }
}

/// Layer 1 headers plus the Layer 2 rows derived from them.
///
/// `post` mutates both; every other operation is ref-only (RFC 001 §3.3).
/// The Layer 2 half is exactly [`Layer2State`], so a Hub persists one and a
/// Mirror replays into the other without a conversion layer that could drift.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceState {
    /// Named partitions, ordered by stable id.
    pub topics: BTreeMap<TopicId, Topic>,
    /// Sparse split-parent records: `node -> the parent it continues`
    /// (RFC 001 §3.1, §3.4).
    pub merge_homes: BTreeMap<NodeId, NodeId>,
    /// At most one active entry per run root, oldest first.
    pub move_ledger: Vec<MoveEntry>,
    /// Layer 1 headers keyed by content address.
    pub nodes: BTreeMap<NodeId, NodeHeader>,
}

impl SpaceState {
    /// Creates an empty space.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrows the mutable rows in the wire/serialisable form (RFC 003 §3.1).
    #[must_use]
    pub fn to_layer2(&self) -> Layer2State {
        Layer2State {
            topics: self.topics.clone(),
            merge_homes: self.merge_homes.clone(),
            move_ledger: self.move_ledger.clone(),
        }
    }

    /// Replaces the mutable rows from the wire/serialisable form.
    pub fn set_layer2(&mut self, state: &Layer2State) {
        self.topics = state.topics.clone();
        self.merge_homes = state.merge_homes.clone();
        self.move_ledger = state.move_ledger.clone();
    }

    /// Returns `true` when `node` is a non-annotation topology member.
    #[must_use]
    pub fn is_topology(&self, node: &NodeId) -> bool {
        self.nodes
            .get(node)
            .is_some_and(|header| !header.is_annotation())
    }

    /// Every topology node, in stable id order.
    pub fn topology_nodes(&self) -> impl Iterator<Item = (&NodeId, &NodeHeader)> {
        self.nodes
            .iter()
            .filter(|(_, header)| !header.is_annotation())
    }

    /// The single active ledger row for a run root, if any (RFC 003 §3.1 keeps
    /// `(space_id, run_root)` unique).
    #[must_use]
    pub fn ledger_entry(&self, run_root: &NodeId) -> Option<&MoveEntry> {
        self.move_ledger
            .iter()
            .find(|entry| entry.run_root == *run_root)
    }

    /// Drops the ledger row for `run_root`, if any.
    pub(crate) fn drop_ledger_entry(&mut self, run_root: &NodeId) {
        self.move_ledger.retain(|entry| entry.run_root != *run_root);
    }

    /// Records the single active ledger row for `run_root`, replacing any
    /// previous one so the at-most-one-entry rule cannot be broken.
    pub(crate) fn record_ledger_entry(&mut self, entry: MoveEntry) {
        self.drop_ledger_entry(&entry.run_root);
        self.move_ledger.push(entry);
    }
}

/// One named partition as a Hub persists it: `origins`, `leaves`, and the
/// immutable `original_origin` (RFC 001 §3.1).
pub type TopicRow = Topic;

/// The actor and clock a mutating operation needs for its ledger row.
///
/// Both come from outside the module: a live write takes them from the
/// authenticated request, and replay takes them from the signed op, so this
/// crate never reads a clock (RFC 001 §3.1, `REQ-DAG-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpContext {
    /// Principal that invoked the operation.
    pub actor: PrincipalId,
    /// Authoring time carried by the request or the signed op.
    pub at_ms: i64,
}

impl OpContext {
    /// Creates a context from the authenticated actor and the op's clock.
    #[must_use]
    pub const fn new(actor: PrincipalId, at_ms: i64) -> Self {
        Self { actor, at_ms }
    }
}

/// Builds a fresh, empty topic row.
#[must_use]
pub fn new_topic(
    topic_id: TopicId,
    slug: String,
    default_lens: LensKind,
    original_origin: NodeId,
) -> Topic {
    Topic {
        topic_id,
        slug,
        default_lens,
        origins: SortedSet::new(),
        leaves: SortedSet::new(),
        original_origin,
    }
}
