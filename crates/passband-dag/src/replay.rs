//! Verifiable Layer 2 replay (RFC 001 §3.6, `REQ-DAG-13`).
//!
//! Mirrors, clients, and a resurrected Hub derive the partition from signatures
//! alone: they verify each `SignedNamingOp` and hand the log here. This module
//! performs no I/O and no signature or capability checking — the caller passes
//! only ops that already verified.
//!
//! There is no separate "replay implementation": every op runs through the same
//! functions a live write uses, so a live write and a recovered write cannot
//! diverge.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NamingOpKind, NodeId, RefusalCode, SignedNamingOp};

use crate::ops;
use crate::state::{OpContext, SpaceState};

/// What a replay pass did, for callers that have to report recovery state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayReport {
    /// Op ids applied to the state, in the order they were applied.
    pub applied: Vec<[u8; 32]>,
    /// Op ids whose effect was already present in the state (a same-slug
    /// `Rename`, an `Unname` of an already-dissolved topic, a duplicate
    /// `CreateTopic`/`Name`), so replay changed nothing for them. Distinct from
    /// `skipped`: these are permanently settled, not waiting for a missing node.
    pub unchanged: Vec<[u8; 32]>,
    /// Op ids skipped because the state no longer satisfies §3.4 for them (or
    /// because replaying them would duplicate work already present).
    pub skipped: Vec<[u8; 32]>,
    /// `proposal_ref` carried by each applied op, so an executed `Proposal`'s
    /// naming effect stays attributable after recovery (RFC 005 §4).
    pub proposals: BTreeMap<[u8; 32], NodeId>,
}

/// Replays a verified naming-op log into `space` (RFC 001 §3.6, `REQ-DAG-13`).
///
/// Ops are applied in deterministic topological order `(prev_op_id causal
/// edges, authored_at_ms, op_id)`, so the same log handed over in any arrival
/// order produces the same partition. `TopicId`s always come from inside the
/// signed op. An op that no longer satisfies §3.4 is skipped rather than
/// corrupting the partition; applying the same log twice is a no-op.
///
/// # Errors
/// Returns an error only when the log itself cannot be ordered (duplicate op
/// ids for different content cannot be distinguished by this crate, so they are
/// skipped instead); currently no error path exists and the signature is kept so
/// callers handle refusals uniformly.
// r[impl req-dag-13]
pub fn replay(
    space: &mut SpaceState,
    ops_log: &[SignedNamingOp],
) -> Result<ReplayReport, RefusalCode> {
    replay_in_order(space, ops_log, deterministic_order(ops_log))
}

/// Replays a verified naming-op log **in the order given** (RFC 001 §3.6,
/// `REQ-DAG-13`).
///
/// Use this wherever the caller holds a `seq` stream: a Hub seeding from its own
/// `space_events`, a Mirror folding a batch it synced, a client catching up from
/// a Hub. RFC 001 §3.6 fixes the total order of `SignedNamingOp`s by space `seq`,
/// so the order the stream supplies **is** the order, and re-sorting it would
/// substitute a client clock for the one thing that decides.
///
/// The log is applied verbatim and never re-ordered. `TopicId`s always come from
/// inside the signed op. An op that no longer satisfies §3.4 is skipped rather
/// than corrupting the partition; applying the same log twice is a no-op.
///
/// A reversed or otherwise mis-ordered input is *not* repaired: the ops whose
/// preconditions the order does not meet land in [`ReplayReport::skipped`]. That
/// is deliberate — it makes "did the caller really pass seq order" observable
/// instead of silently answered by a sort.
// r[impl req-dag-13]
pub fn replay_seq(
    space: &mut SpaceState,
    ops_log: &[SignedNamingOp],
) -> Result<ReplayReport, RefusalCode> {
    replay_in_order(space, ops_log, (0..ops_log.len()).collect())
}

/// The one pass both entry points share: the only difference between them is
/// where `order` came from.
fn replay_in_order(
    space: &mut SpaceState,
    ops_log: &[SignedNamingOp],
    order: Vec<usize>,
) -> Result<ReplayReport, RefusalCode> {
    let mut report = ReplayReport::default();

    for index in order {
        let op = &ops_log[index];
        let op_id = *op.op_id;
        if report.applied.contains(&op_id) || report.unchanged.contains(&op_id) {
            continue;
        }
        let ctx = OpContext::new(op.actor, op.authored_at_ms);
        match apply_step(space, op, ctx) {
            Ok(true) => {
                report.applied.push(op_id);
                if let Some(proposal) = op.proposal_ref {
                    report.proposals.insert(op_id, proposal);
                }
            },
            Ok(false) => report.unchanged.push(op_id),
            Err(_) => report.skipped.push(op_id),
        }
    }
    Ok(report)
}

/// Applies one verified op to `space` using the op's own actor and clock.
///
/// `Ok(true)` means the state changed; `Ok(false)` means it already matched
/// the op's postcondition (an idempotent replay or a legitimately effect-free
/// op such as renaming a topic to the slug it already has); `Err` carries the
/// typed [`RefusalCode`] the live operation would have refused with.
///
/// Exposed so a storage layer that applies a naming log incrementally can run
/// the exact same single-op transition `replay` runs, in whatever order it
/// determines, without a second implementation.
///
/// # Errors
/// The refusal code of the pure operation (`UnknownNode`, `UnknownTopic`,
/// `DuplicateSlug`, `WholeTopic`, ...).
pub fn apply_one(space: &mut SpaceState, op: &SignedNamingOp) -> Result<bool, RefusalCode> {
    // A refusal must leave `space` byte-identical (`REQ-DAG-08`), and each
    // operation checks everything before mutating; still, probing on a clone is
    // what makes that a property of this function, not of each op.
    let mut probe = space.clone();
    let ctx = OpContext::new(op.actor, op.authored_at_ms);
    let changed = apply_step(&mut probe, op, ctx)?;
    *space = probe;
    Ok(changed)
}

/// Applies one op. `Ok(false)` means the state already matched its
/// postcondition, which is what makes replaying a log idempotent.
fn apply_step(
    space: &mut SpaceState,
    op: &SignedNamingOp,
    ctx: OpContext,
) -> Result<bool, RefusalCode> {
    match &op.op {
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug,
            default_lens,
        } => {
            if let Some(existing) = space.topics.get(topic_id) {
                // Already created: only a matching root proves it is the same
                // op, otherwise the id was reused.
                return Ok(existing.original_origin == *root);
            }
            ops::create_topic(space, *topic_id, *root, slug, *default_lens)?;
            Ok(true)
        },
        NamingOpKind::Name {
            topic_id,
            tops,
            slug,
            default_lens,
        } => {
            if let Some(existing) = space.topics.get(topic_id) {
                return Ok(existing.slug == *slug);
            }
            ops::name(space, tops, slug, *default_lens, ctx, *topic_id)?;
            Ok(true)
        },
        NamingOpKind::Move { tops, dest_topic } => {
            // No pre-check: `move_run` is already a no-op when the run is home,
            // and the ledger is the only durable proof an earlier copy ran.
            ops::move_run(space, tops, *dest_topic, ctx)?;
            Ok(true)
        },
        NamingOpKind::Rename { topic_id, slug } => match space.topics.get(topic_id) {
            Some(existing) if existing.slug == *slug => Ok(false),
            Some(_) => {
                ops::rename(space, *topic_id, slug)?;
                Ok(true)
            },
            None => Err(RefusalCode::UnknownTopic {
                topic_id: *topic_id,
            }),
        },
        NamingOpKind::Unname { topic_id } => {
            if !space.topics.contains_key(topic_id) {
                // Already dissolved.
                return Ok(false);
            }
            ops::unname(space, *topic_id)?;
            Ok(true)
        },
    }
}

/// The deterministic replay order (RFC 001 §3.6) of `ops_log`, as indices.
///
/// `prev_op_id` causal edges first, then `(authored_at_ms, op_id)`. Exposed so
/// storage layers that replay incrementally can place a newly-arrived op at its
/// canonical position instead of at its arrival position.
#[must_use]
pub fn deterministic_order(ops_log: &[SignedNamingOp]) -> Vec<usize> {
    let mut positions: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    for (index, op) in ops_log.iter().enumerate() {
        positions.entry(*op.op_id).or_insert(index);
    }

    let mut pending: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (index, op) in ops_log.iter().enumerate() {
        pending.entry(index).or_default();
        if let Some(prev) = op.prev_op_id {
            if let Some(&parent_index) = positions.get(&*prev) {
                if parent_index != index {
                    pending.entry(index).or_default().insert(parent_index);
                }
            }
        }
    }

    let mut done: BTreeSet<usize> = BTreeSet::new();
    let mut order = Vec::with_capacity(ops_log.len());
    loop {
        // Ready ops, ordered by (authored_at_ms, op_id).
        let mut ready: Vec<usize> = pending
            .iter()
            .filter(|(index, blockers)| !done.contains(index) && blockers.is_subset(&done))
            .map(|(index, _)| *index)
            .collect();
        ready.sort_by_key(|index| {
            let op = &ops_log[*index];
            (op.authored_at_ms, op.op_id.as_slice().to_vec(), *index)
        });
        let Some(next) = ready.first().copied() else {
            break;
        };
        order.push(next);
        done.insert(next);
    }

    // A `prev_op_id` cycle cannot be ordered causally; keep the remaining ops in
    // timestamp order and let the per-op checks decide whether they apply.
    let mut leftovers: Vec<usize> = (0..ops_log.len())
        .filter(|index| !done.contains(index))
        .collect();
    leftovers.sort_by_key(|index| {
        let op = &ops_log[*index];
        (op.authored_at_ms, op.op_id.as_slice().to_vec(), *index)
    });
    order.extend(leftovers);
    order
}
