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
//! Use [`replay_stream`] for strict replay or [`replay_healed_stream`] when
//! a stream can contain partial uploads. Neither flattens the node order.

use std::collections::BTreeSet;

use passband_proto::{NamingOpKind, NodeId, RefusalCode, SignedNamingOp, TopicId};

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
        /// Only a cross-topic post needs an explicit choice (#69). Parents
        /// sharing one home determine the target without any anchor, even
        /// if a later carve splits them.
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
/// Strict single pass: missing inputs are skips, even if they appear later.
/// For a stream that may contain partial HealPush uploads use
/// [`replay_healed_stream`]. Both preserve the interleaving: a carve sees
/// only the nodes present when it runs.
///
/// Check [`StreamReport::skipped`], [`StreamReport::refused`] and
/// [`StreamReport::deferred`] before using the resulting projection.
#[must_use = "a partially applied stream must be inspected, not assumed"]
pub fn replay_stream(space: &mut SpaceState, steps: &[StreamStep]) -> StreamReport {
    replay_inner(space, steps, None, |_, _| {}).0
}

/// Replay a Hub stream that may contain partial HealPush uploads (RFC 003 1.4).
/// Only missing inputs may wait. Revisit them in stream order as soon as a
/// later step can supply them, before the next step sees the partition. A
/// conflict is final even if a later operation would free the disputed slug.
/// Returns the report and the ids applied after waiting. `on_move` sees the
/// exact pre-state of each successful Move, including delayed ones.
#[must_use]
pub fn replay_healed_stream(
    space: &mut SpaceState,
    steps: &[StreamStep],
    on_move: impl FnMut(&SignedNamingOp, &SpaceState),
) -> (StreamReport, Vec<[u8; 32]>) {
    let seen = space.topics.keys().copied().collect();
    replay_inner(space, steps, Some(seen), on_move)
}

/// [`replay_healed_stream`] continuing from a `space` that an earlier replay
/// produced. `created` names every topic that earlier replay created,
/// including ones it has since dissolved. A `SpaceState` keeps no record of
/// dissolved topics, so without it a repeated `Unname` would look like one
/// still waiting for its `Name`, and the continuation would disagree with a
/// replay from the start.
#[must_use]
pub fn replay_healed_stream_after(
    space: &mut SpaceState,
    steps: &[StreamStep],
    created: impl IntoIterator<Item = TopicId>,
    on_move: impl FnMut(&SignedNamingOp, &SpaceState),
) -> (StreamReport, Vec<[u8; 32]>) {
    let mut seen: BTreeSet<TopicId> = space.topics.keys().copied().collect();
    seen.extend(created);
    replay_inner(space, steps, Some(seen), on_move)
}

fn replay_inner(
    space: &mut SpaceState,
    steps: &[StreamStep],
    seen: Option<BTreeSet<TopicId>>,
    mut on_move: impl FnMut(&SignedNamingOp, &SpaceState),
) -> (StreamReport, Vec<[u8; 32]>) {
    let mut report = StreamReport::default();
    // Only healing needs history: an absent topic may have been dissolved
    // (also by a consuming Move), or its Name may still be in a later upload.
    let heal = seen.is_some();
    let mut seen = seen;
    let mut pending = Vec::new();
    let mut retried = Vec::new();
    let mut replies = Replies::default();
    for step in steps {
        match step {
            StreamStep::Node {
                header,
                merge_anchor,
            } => {
                // A waiting op may need this node at exactly this position, so
                // the shortcut only runs while nothing waits.
                if pending.is_empty()
                    && merge_anchor.is_none()
                    && replies.seat(space, header, &mut report)
                {
                    continue;
                }
                replies.settle(space);
                replay_node(space, header, *merge_anchor, &mut report);
            },
            StreamStep::Naming(op) => {
                replies.settle(space);
                let id = *op.op_id;
                if report.applied_ops.contains(&id) || report.skipped.contains(&id) {
                    continue;
                }
                match apply_naming(space, op, &mut report, &mut on_move, seen.as_mut()) {
                    Ok(true) => {},
                    Ok(false) => continue,
                    Err(code) => {
                        report.skipped.push(id);
                        if heal && missing_input(&code) {
                            pending.push(op.as_ref());
                        }
                        continue;
                    },
                }
            },
        }
        // A newly seated run can itself supply another waiting op. Every
        // additional pass must remove at least one entry from the queue.
        while !pending.is_empty() {
            let mut progress = false;
            pending.retain(|op| {
                match apply_naming(space, op, &mut report, &mut on_move, seen.as_mut()) {
                    Ok(applied) => {
                        report.skipped.retain(|id| *id != *op.op_id);
                        if applied {
                            retried.push(*op.op_id);
                            progress = true;
                        }
                        false
                    },
                    Err(code) => missing_input(&code),
                }
            });
            if !progress {
                break;
            }
        }
    }
    replies.settle(space);
    (report, retried)
}

/// Seats plain replies without a full `ops::post` per node.
///
/// A reply with no merge anchor whose parents share one home (or have none yet)
/// changes no Layer 2 row: `post` inserts it, records no `merge_homes` (its
/// parents are not split), and recomputes `leaves`; a deferred one is only
/// inserted. Appending it also moves no other node's home. So a run
/// of such replies can share one resolved partition, extended per node by the
/// same rule `resolve` uses, and recompute `leaves` once before anything reads
/// them: the next op, the next other node, or the end of the stream.
///
/// Without this, every post ran `resolve` three times over the whole Space, and
/// a 1,000-message replay spent most of a second there (#131).
#[derive(Default)]
struct Replies {
    /// The partition as of the last settled state plus every reply seated since.
    homes: Option<crate::ownership::Ownership>,
    /// Whether `leaves` is stale.
    dirty: bool,
}

impl Replies {
    /// Seats `header` when it is such a reply, with the outcome `replay_node`
    /// would report. Returns `false` to send it down the general path.
    fn seat(
        &mut self,
        space: &mut SpaceState,
        header: &NodeHeader,
        report: &mut StreamReport,
    ) -> bool {
        let parents = &header.parents;
        // Header shapes `post` refuses go down the general path, so the
        // shortcut never inserts a node `post` would reject.
        if parents.is_empty()
            || header.is_annotation()
            || header.target.is_some()
            || parents.len() > passband_proto::MAX_PARENTS
            || parents.iter().collect::<BTreeSet<_>>().len() != parents.len()
            || !parents.iter().all(|parent| space.is_topology(parent))
        {
            return false;
        }
        let id = header.node_id;
        if space.nodes.contains_key(&id) {
            return true;
        }
        let homes = self
            .homes
            .get_or_insert_with(|| crate::ownership::resolve(space));
        let parent_homes: BTreeSet<TopicId> = parents
            .iter()
            .filter_map(|parent| homes.home.get(parent).copied())
            .collect();
        let all_homed = parents.iter().all(|parent| homes.home.contains_key(parent));
        // One shared home: `post` seats it there with no split record. No home
        // at all: `placement_of` fails and the node is deferred. Anything else
        // (split parents, or a partly homed set `post` refuses) is not a plain
        // reply.
        match (parent_homes.len(), all_homed) {
            (1, true) | (0, _) => {},
            _ => return false,
        }
        space.nodes.insert(id, header.clone());
        match crate::ownership::extend(homes, space, id) {
            Some(_) => report.nodes_applied += 1,
            None => report.deferred.push(id),
        }
        self.dirty = true;
        true
    }

    /// Restores exact `leaves` before anything else touches the state.
    fn settle(&mut self, space: &mut SpaceState) {
        self.homes = None;
        if std::mem::take(&mut self.dirty) {
            crate::ownership::rebalance(space);
        }
    }
}

fn missing_input(code: &RefusalCode) -> bool {
    matches!(
        code,
        RefusalCode::UnknownNode { .. } | RefusalCode::UnknownTopic { .. }
    )
}

fn apply_naming(
    space: &mut SpaceState,
    op: &SignedNamingOp,
    report: &mut StreamReport,
    on_move: &mut impl FnMut(&SignedNamingOp, &SpaceState),
    seen: Option<&mut BTreeSet<TopicId>>,
) -> Result<bool, RefusalCode> {
    if let NamingOpKind::Unname { topic_id } = &op.op
        && seen
            .as_ref()
            .is_some_and(|topics| !topics.contains(topic_id))
    {
        return Err(RefusalCode::UnknownTopic {
            topic_id: *topic_id,
        });
    }
    let before = matches!(op.op, NamingOpKind::Move { .. }).then(|| space.clone());
    let ctx = crate::state::OpContext::new(op.actor, op.authored_at_ms);
    let applied = crate::replay::apply_one(space, op, ctx)?;
    if applied {
        if let Some(seen) = seen
            && let NamingOpKind::CreateTopic { topic_id, .. } | NamingOpKind::Name { topic_id, .. } =
                &op.op
        {
            seen.insert(*topic_id);
        }
        if let Some(before) = before {
            on_move(op, &before);
        }
        report.applied_ops.push(*op.op_id);
        if let Some(proposal) = op.proposal_ref {
            report.proposals.insert(*op.op_id, proposal);
        }
    }
    Ok(applied)
}

fn replay_node(
    space: &mut SpaceState,
    header: &NodeHeader,
    merge_anchor: Option<NodeId>,
    report: &mut StreamReport,
) {
    let id = header.node_id;
    // A node already present is this pass's idempotence signal, not
    // a refusal: `post` would answer `NonceReuse`.
    if space.nodes.contains_key(&id) {
        return;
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
            return;
        },
        // A reply follows its parents' homes *as they stand at this
        // stream position*, which is the state the author saw.
        (false, None) => crate::ops::placement_of(space, &header.parents)
            .ok()
            .map(PostTarget::Topic),
        // A merge continues through a stated parent; the topic is
        // that parent's home at this position.
        (false, Some(anchor)) => {
            if !header.parents.contains(&anchor) {
                report
                    .refused
                    .push((id, passband_proto::RefusalCode::DisconnectedRun));
                return;
            }
            crate::ownership::resolve(space)
                .home_of(&anchor)
                .map(PostTarget::Topic)
        },
    };
    let Some(target) = placed else {
        // Layer 1 enters, seating waits: a heal push stores a reply
        // before the op that gives its topic a home.
        space.nodes.insert(id, header.clone());
        report.deferred.push(id);
        return;
    };
    match ops::post(space, header.clone(), target) {
        Ok(_) => report.nodes_applied += 1,
        Err(code) => report.refused.push((id, code)),
    }
}
