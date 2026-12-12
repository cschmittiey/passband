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
//!
//! # Two orders, one of them conditional
//!
//! RFC 001 §3.6 fixes the total order of `SignedNamingOp`s **by space `seq`**.
//! `prev_op_id` is an "optional causal hint" and `authored_at_ms` is a client
//! clock that §2.5 lets lag, so neither is the order — only the stream the Hub
//! minted is.
//!
//! The topological/timestamp order is therefore a *recovery* order, for a copy
//! rebuilt from a union of client caches "without an unbroken `seq` stream"
//! (RFC 003 §1.4). The two entry points say which one a caller is in:
//!
//! - [`replay_seq`] applies the log **in the order given**, which is the seq
//!   order the caller's stream supplied. Every Hub seeding from its own log, and
//!   every Mirror or client catching up from a Hub's stream, is in this case.
//! - [`replay`] sorts by `(prev_op_id causal edges, authored_at_ms, op_id)`.
//!   Seq-less recovery only: it cannot see the stream, so it reconstructs an
//!   order the signatures alone can support.
//!
//! The partition is *not* a function of the op set alone — it is a function of
//! the op order. A log where a client's clock ran behind (a carve at
//! `authored_at_ms` 2000, a dependent `Rename` at 1000) applies fully in seq
//! order and loses the `Rename` under the recovery order, because the timestamp
//! sort runs the `Rename` before the topic it names exists. That is why the
//! distinction is enforced by the API rather than left to each caller.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NamingOpKind, NodeId, RefusalCode, SignedNamingOp};

use crate::ops;
use crate::state::{OpContext, SpaceState};

/// What a replay pass did, for callers that have to report recovery state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayReport {
    /// Op ids applied to the state, in the order they were applied.
    pub applied: Vec<[u8; 32]>,
    /// Op ids skipped because the state no longer satisfies §3.4 for them (or
    /// because replaying them would duplicate work already present).
    pub skipped: Vec<[u8; 32]>,
    /// Every op id the pass **considered**, in the order it considered them —
    /// applied and skipped alike.
    ///
    /// Callers that must preserve the whole signed history need this: a skip is
    /// an outcome of applying the op, not a reason to drop its bytes from the
    /// log (RFC 001 §3.6 records admitted ops; RFC 003 §2.3 delivers them), and
    /// `applied` ∪ `skipped` in their own vectors loses the interleaving between
    /// the two.
    pub evaluated: Vec<[u8; 32]>,
    /// `proposal_ref` carried by each applied op, so an executed `Proposal`'s
    /// naming effect stays attributable after recovery (RFC 005 §4).
    pub proposals: BTreeMap<[u8; 32], NodeId>,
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
/// than corrupting the partition; applying the same log twice is a no-op, because
/// each op's pre-check recognises its own postcondition.
///
/// A reversed or otherwise mis-ordered input is *not* repaired: the ops whose
/// preconditions the order does not meet land in [`ReplayReport::skipped`]. That
/// is deliberate — it makes "did the caller really pass seq order" observable
/// instead of silently answered by a sort.
///
/// # Errors
/// Returns an error only when the log itself cannot be applied; one op that no
/// longer fits is a skip, not an error. No error path exists today and the
/// signature is kept so callers handle refusals uniformly.
// r[impl req-dag-13]
pub fn replay_seq(
    space: &mut SpaceState,
    ops_log: &[SignedNamingOp],
) -> Result<ReplayReport, RefusalCode> {
    replay_in_order(space, ops_log, (0..ops_log.len()).collect())
}

/// Replays a verified naming-op log into `space` in the **recovery** order
/// (RFC 001 §3.6, RFC 003 §1.4, `REQ-DAG-13`).
///
/// This sorts by `(prev_op_id causal edges, authored_at_ms, op_id)`. It exists
/// for exactly one case: a copy rebuilt from a union of client caches "without an
/// unbroken `seq` stream" (RFC 003 §1.4), where no stream order is available and
/// the signatures must supply one.
///
/// **Do not call this when the caller has `seq`s.** The sort substitutes a client
/// clock for the Hub's order, so a log whose author's clock lagged can lose an op
/// that applied live (see the module docs). Use [`replay_seq`] there.
///
/// The same log handed over in any arrival order produces the same partition
/// under *this* order, which is the property recovery needs. `TopicId`s always
/// come from inside the signed op. An op that no longer satisfies §3.4 is skipped
/// rather than corrupting the partition; applying the same log twice is a no-op.
///
/// # Errors
/// See [`replay_seq`]; ordering problems are not errors.
// r[impl req-dag-13]
pub fn replay(
    space: &mut SpaceState,
    ops_log: &[SignedNamingOp],
) -> Result<ReplayReport, RefusalCode> {
    replay_in_order(space, ops_log, deterministic_order(ops_log))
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
        if report.applied.contains(&op_id) {
            continue;
        }
        // Recorded before the outcome is known, so the report answers "in what
        // order did this pass meet the log" rather than "which ops changed the
        // state". A duplicate is not met twice.
        report.evaluated.push(op_id);
        let ctx = OpContext::new(op.actor, op.authored_at_ms);
        match apply(space, op, ctx) {
            Ok(true) => {
                report.applied.push(op_id);
                if let Some(proposal) = op.proposal_ref {
                    report.proposals.insert(op_id, proposal);
                }
            },
            Ok(false) => {},
            Err(_) => report.skipped.push(op_id),
        }
    }
    Ok(report)
}

/// Applies one op. `Ok(false)` means the state already matched its
/// postcondition, which is what makes replaying a log idempotent.
///
/// Shared with [`crate::stream::replay_stream`], which has to apply a single op
/// at its own position in an interleaved stream rather than over a whole log:
/// there is one implementation of each operation and this is it.
pub(crate) fn apply_one(
    space: &mut SpaceState,
    op: &SignedNamingOp,
    ctx: OpContext,
) -> Result<bool, RefusalCode> {
    apply(space, op, ctx)
}

fn apply(space: &mut SpaceState, op: &SignedNamingOp, ctx: OpContext) -> Result<bool, RefusalCode> {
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

/// Deterministic order: `prev_op_id` edges first, then `authored_at_ms`, then
/// `op_id` (RFC 001 §3.6).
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
