//! Applying a Space's **stream** — authored nodes and naming ops in the one
//! `seq` order the Hub minted for both (`REQ-DAG-13`).
//!
//! # Why a stream and not just a log
//!
//! RFC 001 §3.6 fixes the total order of `SignedNamingOp`s by space `seq`. It is
//! tempting to read that as a statement about the op log alone, but the Hub has
//! one `seq` counter per Space and both `dag_nodes.seq` and `space_events.seq`
//! draw from it (`store/mod.rs` `next_seq`). A naming op's position therefore
//! says something about the nodes around it: "this node was posted before that
//! carve ran".
//!
//! That matters because the partition is not a function of the node set and the
//! op set — it is a function of the *interleaving*. A carve takes a node's
//! descendants with it (RFC 001 §3.4, the descendant closure), so a reply posted
//! into a room after a sibling left it merges back into the room it was posted
//! into, while the same reply, if it were already present when the carve ran,
//! would be dragged along by the closure. Nothing is skipped and no defect is
//! reported either way; the node just silently ends up somewhere else.
//!
//! So there are two replay shapes, and they differ in what they are allowed to
//! see:
//!
//! - [`replay_stream`] takes [`StreamStep`]s — nodes and ops in one order — and
//!   applies each at its own position. This is the shape a Hub has
//!   (`dag_nodes` and `space_events` share `seq`), a Mirror has, and a client
//!   delta stream has.
//! - [`replay_seq`] and [`replay`](super::replay::replay) take an op log only.
//!   They exist for a copy that has no node ordering: `replay_seq` when the op
//!   order is known but node positions are not, `replay` when there is no
//!   unbroken `seq` stream at all (RFC 003 §1.4).
//!
//! A caller with an interleaved stream must use [`replay_stream`]; the op-log
//! entry points cannot express the difference and will place the node wrongly.

use passband_proto::NodeId;

use crate::ops::{self, PostTarget};
use crate::state::{NodeHeader, SpaceState};

/// One position of a Space's stream: an authored node, or a naming op.
///
/// The variants carry what the operation needs to run, not wire bytes, because
/// this crate performs no decoding: the caller verifies signatures and payloads
/// and hands over admitted values, exactly as it does for the op-log entry
/// points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamStep {
    /// An authored node, seated at its own position in the stream.
    Node {
        /// The node itself: id, parents, kind, target, clock.
        header: NodeHeader,
        /// The parent a **multi-parent merge** continues through
        /// (RFC 001 §3.4), when the caller knows it.
        ///
        /// This is the one placement a stream cannot derive. A single-parent
        /// reply's home follows from its parents' homes *at the moment of the
        /// post* (RFC 001 §3.2 rule 2), so replay derives it from the state at
        /// this step — which, in stream order, is the state the post saw. A
        /// merge's continuing side is instead a client choice no signature
        /// carries (the reason `Frame` has no field for it yet, #69), so replay
        /// cannot invent it: pass the anchor that was admitted, and only for a
        /// node with more than one parent.
        merge_anchor: Option<NodeId>,
    },
    /// A verified `SignedNamingOp`.
    Naming(Box<passband_proto::SignedNamingOp>),
}

impl StreamStep {
    /// A node step seated by its own placement rule.
    #[must_use]
    pub fn node(header: NodeHeader) -> Self {
        Self::Node {
            header,
            merge_anchor: None,
        }
    }

    /// A node step for a merge, continuing through `anchor`.
    ///
    /// `anchor` must be one of `header.parents`; a stream that says otherwise is
    /// refused rather than guessed at.
    #[must_use]
    pub fn merge(header: NodeHeader, anchor: NodeId) -> Self {
        Self::Node {
            header,
            merge_anchor: Some(anchor),
        }
    }

    /// A naming step from a verified op.
    #[must_use]
    pub fn naming(op: passband_proto::SignedNamingOp) -> Self {
        Self::Naming(Box::new(op))
    }

    /// The node this step would insert, if it is a node step.
    #[must_use]
    pub fn node_id(&self) -> Option<NodeId> {
        match self {
            Self::Node { header, .. } => Some(header.node_id),
            Self::Naming(_) => None,
        }
    }
}

/// What one [`replay_stream`] pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamReport {
    /// Nodes newly inserted, in the order they were inserted.
    pub nodes_applied: usize,
    /// Op ids newly applied, in the order they were applied.
    pub applied_ops: Vec<[u8; 32]>,
    /// Op ids the pass could not apply, in stream order (RFC 001 §3.4
    /// preconditions the state no longer meets).
    pub skipped: Vec<[u8; 32]>,
    /// `proposal_ref` of each applied op, so an executed `Proposal`'s naming
    /// effect stays attributable after recovery (RFC 005 §4).
    pub proposals: std::collections::BTreeMap<[u8; 32], NodeId>,
    /// Nodes entered into Layer 1 whose home could not be derived **at their
    /// position**, because no parent had one yet.
    ///
    /// This is the heal/backfill shape, not an error: a `HealPush` merges nodes
    /// first and the `CreateTopic` that opens their topic is written after them
    /// (RFC 003 §1.4), so a reply's parents genuinely have no home at its own
    /// `seq`. Seating it in a guessed topic would be the divergence this module
    /// exists to prevent, so it is inserted and left unseated; the caller's
    /// `ownership::rebalance` afterwards derives every home from the `origins` the
    /// now-applied ops set.
    pub deferred: Vec<NodeId>,
    /// Nodes the stream could not place, with why.
    ///
    /// A node step that fails is reported rather than aborting the pass: one
    /// unplaceable node must not stop the rest of the stream from applying, and
    /// the caller decides what to do with the count. On a `seq` stream whose
    /// `CreateTopic` follows its root this is always empty.
    pub refused: Vec<(NodeId, passband_proto::RefusalCode)>,
}

/// Applies a Space's stream **in the order given** (RFC 001 §3.6, `REQ-DAG-13`).
///
/// Use this wherever the caller holds the interleaving of nodes and naming ops —
/// a Hub rebuilding from `dag_nodes` + `space_events` at their shared `seq`, a
/// Mirror folding a synced stream, a client applying a delta batch. The order
/// supplied **is** the order: each step is applied at its own position, so a
/// node that was posted after a carve is not treated as if it had been present
/// before it.
///
/// Applying this way is what makes a rebuild reproduce the live partition: the
/// Hub's own writes go through exactly these functions, at exactly these
/// positions, so a recovered write and a live write cannot diverge.
///
/// Idempotent: a node already present keeps its postcondition, and an op whose
/// preconditions no longer hold is skipped. Re-running the same stream is a
/// no-op.
///
/// A step that cannot be applied is reported rather than fatal, except for a
/// naming op, which is a skip (see [`ReplayReport::skipped`]). A node step whose
/// parents are not yet present is a caller bug rather than a data condition — a
/// `seq` stream has parents before children — but it is reported in
/// [`StreamReport::refused`] instead of panicking, because a truncated stream is
/// something a caller has to be able to see rather than crash on.
#[must_use = "a partially applied stream must be inspected, not assumed"]
pub fn replay_stream(space: &mut SpaceState, steps: &[StreamStep]) -> StreamReport {
    let mut report = StreamReport::default();

    for step in steps {
        match step {
            StreamStep::Node {
                header,
                merge_anchor,
            } => {
                let id = header.node_id;
                // A node already present is this pass's idempotence signal, not
                // a refusal: `post` would answer `NonceReuse`.
                if space.nodes.contains_key(&id) {
                    continue;
                }
                let placed = match (header.is_annotation(), merge_anchor) {
                    // A detached annotation rides its target's home; the target
                    // is signed, so this is not a guess (`REQ-DAG-11`).
                    (true, _) => header.target.and_then(|target| {
                        crate::ownership::resolve(space)
                            .home_of(&target)
                            .map(PostTarget::Topic)
                    }),
                    // A root opens a topic, and a Hub writes the node event
                    // *before* the signed `CreateTopic` that opens it (one
                    // `append_post` transaction, two events). So the root enters
                    // Layer 1 here and the `CreateTopic` step after it seats it —
                    // which is the same order the live commit used.
                    (false, _) if header.parents.is_empty() => {
                        space.nodes.insert(id, header.clone());
                        report.nodes_applied += 1;
                        continue;
                    },
                    // A reply follows its parents' homes *as they stand at this
                    // stream position*, which is the state the author saw.
                    (false, None) => crate::ops::placement_of(space, &header.parents)
                        .ok()
                        .map(PostTarget::Topic),
                    // A merge continues through a stated parent; the topic is
                    // that parent's home at this position.
                    (false, Some(anchor)) => {
                        if !header.parents.contains(anchor) {
                            report
                                .refused
                                .push((id, passband_proto::RefusalCode::DisconnectedRun));
                            continue;
                        }
                        crate::ownership::resolve(space)
                            .home_of(anchor)
                            .map(PostTarget::Topic)
                    },
                };
                let Some(target) = placed else {
                    // Layer 1 enters, seating waits: a heal push stores a reply
                    // before the op that gives its topic a home.
                    space.nodes.insert(id, header.clone());
                    report.deferred.push(id);
                    continue;
                };
                match ops::post(space, header.clone(), target) {
                    Ok(_) => report.nodes_applied += 1,
                    Err(code) => report.refused.push((id, code)),
                }
            },
            StreamStep::Naming(op) => {
                let op_id = *op.op_id;
                if report.applied_ops.contains(&op_id) || report.skipped.contains(&op_id) {
                    continue;
                }
                let ctx = crate::state::OpContext::new(op.actor, op.authored_at_ms);
                match crate::replay::apply_one(space, op, ctx) {
                    Ok(true) => {
                        report.applied_ops.push(op_id);
                        if let Some(proposal) = op.proposal_ref {
                            report.proposals.insert(op_id, proposal);
                        }
                    },
                    Ok(false) => {},
                    Err(_) => report.skipped.push(op_id),
                }
            },
        }
    }
    report
}
