//! Pure DAG mechanics over authored nodes (RFC 001 §2) plus the Layer 2
//! single-home partition, carve solver, naming operations, and replay
//! (RFC 001 §3).
//!
//! This crate owns nothing but graph shape and the ref-only partition over it:
//! immutable parent edges, root and frontier detection, deterministic causal
//! ordering, ONE ownership pass, carve selection with split-parent recording,
//! and a deterministic `SignedNamingOp` replayer. It performs no I/O, reads no
//! clock, and holds no globals — every function is a deterministic function of
//! `(state, op)`, which is what makes Layer 2 reconstructible from signatures
//! alone (`REQ-DAG-13`).

pub mod carve;
pub mod ops;
pub mod ownership;
pub mod replay;
pub mod restore;
pub mod rhythm;
pub mod state;
pub mod stream;

pub use carve::{CarveClosure, CarvePlan, closure, preview, solve};
pub use ops::{
    PostTarget, create_topic, move_run, name, new_topic_id, opens_own_root, placement_of, post,
    rename, unname,
};
pub use ownership::{Ownership, OwnershipDefect, Resolution, is_top_level, resolve};
pub use replay::{ReplayReport, apply_one, deterministic_order, replay, replay_seq};
pub use restore::{
    RestoreLedgerRow, RestorePlan, RestorePlanError, RestoreRequest, RestoreRun, capture_removed,
    plan_restore, verify_restored,
};
pub use rhythm::rhythm;
pub use state::{NodeHeader, OpContext, SpaceState, TopicRow, new_topic};
pub use stream::{
    StreamReport, StreamStep, replay_healed_stream, replay_healed_stream_after, replay_stream,
};

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::NodeId;

/// Why a node could not be inserted into a [`Dag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DagError {
    /// The node was inserted twice; authored nodes are immutable.
    DuplicateNode(NodeId),
    /// A parent is not present yet, so the node would arrive out of causal order.
    UnknownParent(NodeId),
}

impl std::fmt::Display for DagError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateNode(id) => write!(f, "node {id} is already part of the dag"),
            Self::UnknownParent(id) => write!(f, "parent {id} is not part of the dag yet"),
        }
    }
}

impl std::error::Error for DagError {}

/// Append-only authored graph: nodes plus their immutable parent edges.
///
/// Insertion enforces causal order (every parent must already exist), which
/// makes cycles and forward references structurally impossible.
#[derive(Debug, Clone, Default)]
pub struct Dag {
    parents: BTreeMap<NodeId, Vec<NodeId>>,
}

impl Dag {
    /// Creates an empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nodes in the graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.parents.len()
    }

    /// Returns `true` when the graph holds no nodes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parents.is_empty()
    }

    /// Records a node with the given parents.
    ///
    /// # Errors
    ///
    /// Returns [`DagError::DuplicateNode`] when `id` already exists and
    /// [`DagError::UnknownParent`] when any parent has not been inserted yet.
    /// Rejects forward references, which is the "never stored before its
    /// parents" half of REQ-DAG-09; the typed admission refusals of RFC 001
    /// §2.5 are enforced by [`ops::post`].
    // r[related req-dag-09]
    pub fn insert(&mut self, id: NodeId, parents: Vec<NodeId>) -> Result<(), DagError> {
        if self.parents.contains_key(&id) {
            return Err(DagError::DuplicateNode(id));
        }
        if let Some(missing) = parents
            .iter()
            .find(|parent| !self.parents.contains_key(parent))
        {
            return Err(DagError::UnknownParent(*missing));
        }
        self.parents.insert(id, parents);
        Ok(())
    }

    /// Parent edges of `id`, or `None` when the node is unknown.
    #[must_use]
    pub fn parents_of(&self, id: &NodeId) -> Option<&[NodeId]> {
        self.parents.get(id).map(Vec::as_slice)
    }

    /// Root nodes: authored without parents.
    #[must_use]
    pub fn roots(&self) -> Vec<NodeId> {
        self.parents
            .iter()
            .filter(|(_, parents)| parents.is_empty())
            .map(|(id, _)| *id)
            .collect()
    }

    /// Frontier nodes: no other node references them as a parent (RFC 001 §3.1 `leaves`).
    #[must_use]
    pub fn tips(&self) -> Vec<NodeId> {
        let mut referenced = BTreeSet::new();
        for parents in self.parents.values() {
            referenced.extend(parents.iter().copied());
        }
        self.parents
            .keys()
            .filter(|id| !referenced.contains(id))
            .copied()
            .collect()
    }

    /// Deterministic causal order: every node appears after all of its parents.
    #[must_use]
    pub fn topological_order(&self) -> Vec<NodeId> {
        self.topological_order_by(|id, _| *id)
    }

    /// Deterministic causal order with a caller-chosen tie-break among the
    /// nodes that are ready at the same time.
    ///
    /// Causality is still absolute: a node is only eligible once every parent
    /// has been emitted, so a later-authored child can never overtake its
    /// parent. `key` only decides between nodes whose parents are all already
    /// out — two siblings, or a reply racing a newer message. RFC 001 §4.2
    /// requires parents-before-children and nothing stronger, so a caller may
    /// pick any order it likes here and stay conformant; a chat stream passes
    /// `(authored_at_ms, NodeId)` so a room reads in the order people wrote.
    ///
    /// The key also receives the node's parents, for callers whose ordering
    /// depends on graph shape rather than a stored value.
    #[must_use]
    pub fn topological_order_by<K, F>(&self, key: F) -> Vec<NodeId>
    where
        K: Ord,
        F: Fn(&NodeId, &[NodeId]) -> K,
    {
        let mut remaining = self.parents.clone();
        let mut ready: BTreeSet<(K, NodeId)> = remaining
            .iter()
            .filter(|(_, parents)| parents.is_empty())
            .map(|(id, parents)| (key(id, parents), *id))
            .collect();
        let mut order = Vec::with_capacity(remaining.len());

        while let Some((_, next)) = ready.pop_first() {
            remaining.remove(&next);
            order.push(next);
            let mut unblocked = Vec::new();
            for (id, parents) in &remaining {
                if parents.contains(&next) {
                    unblocked.push(*id);
                }
            }
            for id in unblocked {
                let still_blocked = remaining[&id]
                    .iter()
                    .any(|parent| remaining.contains_key(parent));
                if !still_blocked {
                    let parents = &remaining[&id];
                    ready.insert((key(&id, parents), id));
                }
            }
        }

        order
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    #[test]
    fn roots_and_tips_track_the_frontier() {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root node");
        dag.insert(id(2), vec![id(1)]).expect("reply to root");
        dag.insert(id(3), vec![id(2)]).expect("reply to reply");

        assert_eq!(dag.roots(), vec![id(1)]);
        assert_eq!(dag.tips(), vec![id(3)]);
        assert_eq!(dag.len(), 3);
        assert!(!dag.is_empty());
    }

    #[test]
    fn merges_keep_both_branches_in_the_frontier() {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");
        dag.insert(id(2), vec![id(1)]).expect("left branch");
        dag.insert(id(3), vec![id(1)]).expect("right branch");

        assert_eq!(dag.tips(), vec![id(2), id(3)]);

        dag.insert(id(4), vec![id(2), id(3)]).expect("merge node");
        assert_eq!(dag.tips(), vec![id(4)]);
        assert_eq!(dag.parents_of(&id(4)), Some([id(2), id(3)].as_slice()));
    }

    #[test]
    fn causal_order_places_parents_before_children() {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");
        // Insertion order deliberately differs from causal order: node 3 is
        // authored before node 2, but both still follow the root.
        dag.insert(id(3), vec![id(1)]).expect("right branch");
        dag.insert(id(2), vec![id(1)]).expect("left branch");
        dag.insert(id(4), vec![id(2), id(3)]).expect("merge");

        let order = dag.topological_order();
        assert_eq!(order.len(), 4);
        for (child, parents) in [
            (id(3), id(1)),
            (id(2), id(1)),
            (id(4), id(2)),
            (id(4), id(3)),
        ] {
            let parent_at = order
                .iter()
                .position(|node| *node == parents)
                .expect("parent present");
            let child_at = order
                .iter()
                .position(|node| *node == child)
                .expect("child present");
            assert!(
                parent_at < child_at,
                "{child:?} preceded its parent {parents:?}"
            );
        }
    }

    #[test]
    fn a_custom_tie_break_reorders_siblings_but_never_a_parent() {
        // Siblings the hash order would put out of order: 0x03 before 0x02.
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");
        dag.insert(id(3), vec![id(1)]).expect("right branch");
        dag.insert(id(2), vec![id(1)]).expect("left branch");
        dag.insert(id(4), vec![id(2), id(3)]).expect("merge");

        // A key that mirrors a chat stream: authored_at_ms, then id. Node 2 is
        // older than node 3, so it comes first even though its id sorts last.
        let authored = |node: &NodeId| match node.0[0] {
            1 => 1_000,
            3 => 3_000,
            _ => 2_000,
        };
        let order = dag.topological_order_by(|node, _| (authored(node), *node));
        assert!(order.len() == 4);
        assert!(
            order.iter().position(|n| *n == id(2)) < order.iter().position(|n| *n == id(3)),
            "the older sibling first: {order:?}"
        );
        // Causality still wins: no node moves ahead of a parent.
        for (child, parents) in [
            (id(2), id(1)),
            (id(3), id(1)),
            (id(4), id(2)),
            (id(4), id(3)),
        ] {
            let parent_at = order.iter().position(|n| *n == parents).expect("parent");
            let child_at = order.iter().position(|n| *n == child).expect("child");
            assert!(
                parent_at < child_at,
                "{child:?} before its parent {parents:?}"
            );
        }
        // A key that folds the parents in can distinguish merges from replies.
        let merge_last = dag.topological_order_by(|node, parents| (parents.len(), *node));
        assert_eq!(*merge_last.last().expect("something"), id(4));
    }

    #[test]
    fn insertion_rejects_duplicates_and_forward_references() {
        let mut dag = Dag::new();
        dag.insert(id(1), vec![]).expect("root");

        assert_eq!(
            dag.insert(id(1), vec![]),
            Err(DagError::DuplicateNode(id(1)))
        );
        assert_eq!(
            dag.insert(id(2), vec![id(9)]),
            Err(DagError::UnknownParent(id(9)))
        );
        assert_eq!(dag.len(), 1);
    }
}
