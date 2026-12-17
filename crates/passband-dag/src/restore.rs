//! Planning a verified, whole-topic-capable inverse for a carved topic that was
//! consumed by `Move` or dissolved by `Unname` (#134-7, #134-10).
//!
//! The six Layer 2 operations can restore a carved topic in most states with a
//! `Name` (or, if a destination owns exactly the returned run, a short
//! `Move` → `Name` parking sequence).  Some legal states need the topic's
//! original `original_origin` anchor when that anchor no longer lives in the
//! returned runs — the shape a `Dissolve` leaves after the topic's original
//! run was moved away first.  This planner searches legal op sequences over a
//! clone of the current state and hands back only a sequence whose simulated
//! end state is the exact ownership partition AND provenance asked for: the
//! topic's slug, lens and `original_origin`, its listed `origins`, the
//! `move_ledger` provenance of every restored run (so a later `Dissolve`
//! returns each run where it came from), and `merge_homes`.
//!
//! Every step is `Name` or `Move`, the operations the normal carve solver
//! implements (RFC 001 §3.3).  A bare `CreateTopic` frame is never emitted: a
//! Hub admits `CreateTopic` only as a root post's companion (RFC 001 §2.4), so
//! a signed log carrying it on an existing reply would be rejected by the Hub.
//!
//! The caller (passband-core) applies the returned sequence atomically in one
//! savepoint; a refusal or a failed postcondition rolls the whole sequence back
//! (`REQ-DAG-08`).

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{LensKind, NamingOpKind, NodeId, PrincipalId, RefusalCode, TopicId};

use crate::carve;
use crate::ops;
use crate::ownership::{self, resolve};
use crate::state::{OpContext, SpaceState};

/// One run that belongs in the restored topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRun {
    /// Tips that re-carve this run from its current home.
    pub tops: Vec<NodeId>,
    /// Topic that currently owns the run (verified before planning).
    pub destination: TopicId,
    /// Exact topology nodes the run must own right now.
    pub expected_nodes: BTreeSet<NodeId>,
}

/// One recorded `move_ledger` row the restored topic's runs had before the
/// forward operation removed the topic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreLedgerRow {
    /// The run's root (must be the root of one of `runs`).
    pub run_root: NodeId,
    /// The topic the run originally came from.
    pub from_topic: TopicId,
    /// The topic it had arrived in (the topic being restored).
    pub to_topic: TopicId,
    /// The parent it inherited from in `from_topic`, if it inherited.
    pub from_seat: Option<NodeId>,
    /// The parent it inherited from in `to_topic`, if it inherited.
    pub to_seat: Option<NodeId>,
}

/// The restoration to plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRequest {
    /// Exact `TopicId` the topic had before it was consumed/dissolved.
    pub topic_id: TopicId,
    /// Slug it had.
    pub slug: String,
    /// Presentation lens to open it with.
    pub lens: LensKind,
    /// Its immutable `original_origin`, when the caller knows it.  When set, the
    /// planned final state must carry this anchor exactly.
    pub original_origin: Option<NodeId>,
    /// The exact `origins` set the topic listed in its original state.
    pub expected_origins: BTreeSet<NodeId>,
    /// The exact `merge_homes` entries the topic's restored nodes had in their
    /// original state (keys must be members of `expected_nodes`).
    pub expected_merge_homes: BTreeMap<NodeId, NodeId>,
    /// The recorded `move_ledger` rows the restored topic's runs had.
    pub ledger: Vec<RestoreLedgerRow>,
    /// Every run that returns to the topic.
    pub runs: Vec<RestoreRun>,
    /// The exact union of every run's nodes.
    pub expected_nodes: BTreeSet<NodeId>,
}

/// Why a restoration could not be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestorePlanError {
    /// A precondition on the runs was refused by the solver.
    Refused(RefusalCode),
    /// The current graph no longer matches the recorded runs/topic identity.
    Drift,
    /// No legal sequence of the existing operations reaches the exact state.
    Unsupported,
}

/// A verified plan: apply `ops` in order and the partition becomes
/// `expected_homes` with `topic_id` restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    /// Legal naming operations to apply, in order (`Name` and `Move` only).
    pub ops: Vec<NamingOpKind>,
    /// Expected home of every topology node after the plan applies.
    pub expected_homes: BTreeMap<NodeId, TopicId>,
}

/// One active ledger row, projected to the provenance fields a restoration
/// must preserve (the actor and timestamp of a new row differ legitimately).
type LedgerRow = (TopicId, TopicId, Option<NodeId>, Option<NodeId>);

/// The exact state `is_exact` verifies against.
struct Expected {
    homes: BTreeMap<NodeId, TopicId>,
    merge_homes: BTreeMap<NodeId, NodeId>,
    /// `run_root -> (from_topic, to_topic, from_seat, to_seat)`.
    ledger: BTreeMap<NodeId, LedgerRow>,
}

fn sim_ctx() -> OpContext {
    OpContext::new(PrincipalId([0; 32]), 0)
}

/// Simulates one naming op on `space`.
fn apply_sim(space: &mut SpaceState, op: &NamingOpKind) -> Result<(), RefusalCode> {
    let ctx = sim_ctx();
    match op {
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug,
            default_lens,
        } => {
            ops::create_topic(space, *topic_id, *root, slug, *default_lens)?;
        },
        NamingOpKind::Name {
            topic_id,
            tops,
            slug,
            default_lens,
        } => {
            ops::name(space, tops, slug, *default_lens, ctx, *topic_id)?;
        },
        NamingOpKind::Move { tops, dest_topic } => {
            ops::move_run(space, tops, *dest_topic, ctx)?;
        },
        NamingOpKind::Rename { topic_id, slug } => ops::rename(space, *topic_id, slug)?,
        NamingOpKind::Unname { topic_id } => ops::unname(space, *topic_id)?,
    }
    Ok(())
}

/// Projects the active move ledger to the provenance fields a restoration
/// must preserve.
fn ledger_projection(space: &SpaceState) -> BTreeMap<NodeId, LedgerRow> {
    space
        .move_ledger
        .iter()
        .map(|entry| {
            (
                entry.run_root,
                (
                    entry.from_topic,
                    entry.to_topic,
                    entry.from_seat,
                    entry.to_seat,
                ),
            )
        })
        .collect()
}

/// Whether `end` is the exact restored state this request asked for: identity,
/// lens, anchor, origins, partition, merge homes, and move provenance.
fn is_exact(
    before: &SpaceState,
    end: &SpaceState,
    request: &RestoreRequest,
    expected: &Expected,
) -> bool {
    if !ownership::resolve_with_defects(end).is_clean() {
        return false;
    }
    let mut want_topics: BTreeSet<TopicId> = before.topics.keys().copied().collect();
    want_topics.insert(request.topic_id);
    let got_topics: BTreeSet<TopicId> = end.topics.keys().copied().collect();
    if got_topics != want_topics {
        return false;
    }
    let Some(topic) = end.topics.get(&request.topic_id) else {
        return false;
    };
    if topic.topic_id != request.topic_id
        || topic.slug != request.slug
        || topic.default_lens != request.lens
    {
        return false;
    }
    if let Some(origin) = request.original_origin
        && topic.original_origin != origin
    {
        return false;
    }
    // The restored topic must list exactly the origins it had originally.
    let got_origins: BTreeSet<NodeId> = topic.origins.iter().copied().collect();
    if got_origins != request.expected_origins {
        return false;
    }

    // Every other topic keeps its identity; its origins lose exactly the nodes
    // that moved back into the restored topic.
    for (topic_id, row) in &before.topics {
        if *topic_id == request.topic_id {
            continue;
        }
        let Some(got) = end.topics.get(topic_id) else {
            return false;
        };
        if got.slug != row.slug
            || got.default_lens != row.default_lens
            || got.original_origin != row.original_origin
        {
            return false;
        }
        let want_origins: BTreeSet<NodeId> = row
            .origins
            .iter()
            .copied()
            .filter(|node| !request.expected_nodes.contains(node))
            .collect();
        let got: BTreeSet<NodeId> = got.origins.iter().copied().collect();
        if got != want_origins {
            return false;
        }
    }

    let owns = resolve(end);
    for node in before.nodes.keys() {
        if owns.home.get(node).copied() != expected.homes.get(node).copied() {
            return false;
        }
    }

    // Every topic's derived frontier must match the partition.
    for (topic_id, row) in &end.topics {
        if row.leaves.iter().copied().collect::<BTreeSet<_>>()
            != ownership::leaves_for(&owns, *topic_id, end)
        {
            return false;
        }
    }

    // Merge-home provenance: restored nodes carry their original anchors; every
    // other node keeps the anchor it had.
    if end.merge_homes != expected.merge_homes {
        return false;
    }

    // Move-ledger provenance: restored runs carry their original `from_topic`
    // and `from_seat` (or no row when that is what they had); every other row
    // is unchanged.  This is what makes a later `Dissolve` return each run to
    // the topic it genuinely came from.
    if ledger_projection(end) != expected.ledger {
        return false;
    }
    true
}

/// Runs `ops` on a clone of `before` and returns them if the simulated end
/// state is exactly the requested restoration.
fn verified_sequence(
    before: &SpaceState,
    request: &RestoreRequest,
    expected: &Expected,
    ops: Vec<NamingOpKind>,
) -> Option<Vec<NamingOpKind>> {
    let mut end = before.clone();
    for op in &ops {
        if apply_sim(&mut end, op).is_err() {
            return None;
        }
    }
    is_exact(before, &end, request, expected).then_some(ops)
}

/// Captures the exact state of a topic that `before -> after` removed
/// (a carved topic consumed by a whole-topic `Move`, or any carved topic
/// `Unname` dissolved), as the restoration request that would put it back
/// (#134-7, #134-10).
///
/// Core calls this at the commit that removes the topic, from the live state
/// it is about to change — so the slug, lens, `original_origin`, listed
/// `origins`, `merge_homes`, `move_ledger` provenance and every run's exact
/// nodes are recorded from the engine's own state, never reconstructed by a
/// shell.
#[must_use]
pub fn capture_removed(
    before: &SpaceState,
    after: &SpaceState,
    topic_id: TopicId,
) -> Option<RestoreRequest> {
    let row = before.topics.get(&topic_id)?;
    if after.topics.contains_key(&topic_id) {
        return None;
    }
    let before_owns = resolve(before);
    let after_owns = resolve(after);
    let members = before_owns.members(topic_id);
    if members.is_empty() {
        return None;
    }
    let mut runs = Vec::with_capacity(row.origins.len());
    for origin in &row.origins {
        let plan = carve::solve(before, &[*origin]).ok()?;
        if plan.home != topic_id {
            return None;
        }
        let destination = after_owns.home.get(origin).copied()?;
        if !plan
            .nodes
            .iter()
            .all(|node| after_owns.home.get(node) == Some(&destination))
        {
            return None;
        }
        runs.push(RestoreRun {
            tops: vec![*origin],
            destination,
            expected_nodes: plan.nodes.clone(),
        });
    }
    let covered: BTreeSet<NodeId> = runs
        .iter()
        .flat_map(|run| run.expected_nodes.iter().copied())
        .collect();
    if covered != members {
        return None;
    }
    let merge_homes = before
        .merge_homes
        .iter()
        .filter(|(node, _)| members.contains(node))
        .map(|(node, parent)| (*node, *parent))
        .collect();
    let ledger = before
        .move_ledger
        .iter()
        .filter(|entry| entry.to_topic == topic_id)
        .map(|entry| RestoreLedgerRow {
            run_root: entry.run_root,
            from_topic: entry.from_topic,
            to_topic: entry.to_topic,
            from_seat: entry.from_seat,
            to_seat: entry.to_seat,
        })
        .collect();
    Some(RestoreRequest {
        topic_id,
        slug: row.slug.clone(),
        lens: row.default_lens,
        original_origin: Some(row.original_origin),
        expected_origins: row.origins.iter().copied().collect(),
        expected_merge_homes: merge_homes,
        ledger,
        runs,
        expected_nodes: members,
    })
}

/// Whether `after` satisfies every postcondition `request` recorded, given the
/// partition `plan` promised. Used inside the apply savepoint: a false result
/// rolls the whole restoration back (`REQ-DAG-08`).
#[must_use]
pub fn verify_restored(after: &SpaceState, request: &RestoreRequest, plan: &RestorePlan) -> bool {
    if !ownership::resolve_with_defects(after).is_clean() {
        return false;
    }
    let Some(topic) = after.topics.get(&request.topic_id) else {
        return false;
    };
    if topic.slug != request.slug
        || topic.default_lens != request.lens
        || topic.original_origin != request.original_origin.unwrap_or(topic.original_origin)
    {
        return false;
    }
    if topic.origins.iter().copied().collect::<BTreeSet<_>>() != request.expected_origins {
        return false;
    }
    let owns = resolve(after);
    if owns.home != plan.expected_homes {
        return false;
    }
    for (topic_id, row) in &after.topics {
        if row.leaves.iter().copied().collect::<BTreeSet<_>>()
            != ownership::leaves_for(&owns, *topic_id, after)
        {
            return false;
        }
    }
    let restored_merge: BTreeMap<NodeId, NodeId> = after
        .merge_homes
        .iter()
        .filter(|(node, _)| request.expected_nodes.contains(node))
        .map(|(node, parent)| (*node, *parent))
        .collect();
    if restored_merge != request.expected_merge_homes {
        return false;
    }
    let run_roots: BTreeSet<NodeId> = request
        .runs
        .iter()
        .filter_map(|run| {
            carve::solve(after, &run.tops)
                .ok()
                .map(|plan| plan.run_root)
        })
        .collect();
    let ledger = ledger_projection(after);
    let recorded: BTreeSet<NodeId> = request.ledger.iter().map(|row| row.run_root).collect();
    for row in &request.ledger {
        let want = (row.from_topic, row.to_topic, row.from_seat, row.to_seat);
        if ledger.get(&row.run_root) != Some(&want) {
            return false;
        }
    }
    for root in &run_roots {
        if recorded.contains(root) {
            continue;
        }
        // A restored run that had no recorded row either has none, or one that
        // names the restored topic (a `Name` always records its source).
        if let Some(row) = ledger.get(root)
            && row.1 != request.topic_id
        {
            return false;
        }
    }
    true
}

/// Plans an exact inverse for `request` over `space`, or explains why none is
/// legal right now.
///
/// # Errors
/// `Refused` when a run's own solver check is refused, `Drift` when the runs
/// no longer match the recorded homes/members/provenance or the topic already
/// exists, and `Unsupported` when no sequence of existing legal ops reaches
/// the exact state.
pub fn plan_restore(
    space: &SpaceState,
    request: &RestoreRequest,
) -> Result<RestorePlan, RestorePlanError> {
    if request.slug.is_empty() || !request.topic_id.is_v7() {
        return Err(RestorePlanError::Unsupported);
    }
    if space.topics.contains_key(&request.topic_id) {
        return Err(RestorePlanError::Drift);
    }
    if request.runs.is_empty() || request.expected_nodes.is_empty() {
        return Err(RestorePlanError::Drift);
    }
    if space
        .topics
        .values()
        .any(|topic| topic.slug == request.slug)
    {
        return Err(RestorePlanError::Refused(RefusalCode::DuplicateSlug {
            slug: request.slug.clone(),
        }));
    }

    let before_owns = resolve(space);
    let mut union: BTreeSet<NodeId> = BTreeSet::new();
    let mut run_roots: Vec<NodeId> = Vec::with_capacity(request.runs.len());
    for run in &request.runs {
        if run.tops.is_empty() {
            return Err(RestorePlanError::Drift);
        }
        let closure = carve::closure(space, &run.tops).map_err(RestorePlanError::Refused)?;
        if closure.home != run.destination || closure.nodes != run.expected_nodes {
            return Err(RestorePlanError::Drift);
        }
        let solved = carve::solve(space, &run.tops).map_err(RestorePlanError::Refused)?;
        if solved.nodes != run.expected_nodes {
            return Err(RestorePlanError::Drift);
        }
        if !union.is_disjoint(&run.expected_nodes) {
            return Err(RestorePlanError::Drift);
        }
        run_roots.push(solved.run_root);
        union.extend(run.expected_nodes.iter().copied());
    }
    if union != request.expected_nodes {
        return Err(RestorePlanError::Drift);
    }
    let run_root_set: BTreeSet<NodeId> = run_roots.iter().copied().collect();
    if run_root_set.len() != run_roots.len() {
        return Err(RestorePlanError::Drift);
    }
    for node in &request.expected_nodes {
        if !space.is_topology(node) || !before_owns.home.contains_key(node) {
            return Err(RestorePlanError::Drift);
        }
    }
    if let Some(origin) = request.original_origin
        && !space.is_topology(&origin)
    {
        return Err(RestorePlanError::Drift);
    }
    if !request
        .expected_origins
        .iter()
        .all(|origin| request.expected_nodes.contains(origin))
    {
        return Err(RestorePlanError::Drift);
    }
    for (node, parent) in &request.expected_merge_homes {
        if !request.expected_nodes.contains(node) {
            return Err(RestorePlanError::Drift);
        }
        let Some(header) = space.nodes.get(node) else {
            return Err(RestorePlanError::Drift);
        };
        if !header.parents.contains(parent) {
            return Err(RestorePlanError::Drift);
        }
    }

    // Recorded ledger rows must name this topic as where the run had arrived,
    // and must belong to one of the returning runs.
    let mut expected_ledger = ledger_projection(space);
    for root in &run_roots {
        expected_ledger.remove(root);
    }
    let mut seen_rows = BTreeSet::new();
    for row in &request.ledger {
        if row.to_topic != request.topic_id
            || row.from_topic == request.topic_id
            || !space.topics.contains_key(&row.from_topic)
            || !run_root_set.contains(&row.run_root)
            || !seen_rows.insert(row.run_root)
        {
            return Err(RestorePlanError::Drift);
        }
        if row.from_seat.is_some_and(|seat| !space.is_topology(&seat)) {
            return Err(RestorePlanError::Drift);
        }
        if row.to_seat.is_some_and(|seat| !space.is_topology(&seat)) {
            return Err(RestorePlanError::Drift);
        }
        expected_ledger.insert(
            row.run_root,
            (row.from_topic, row.to_topic, row.from_seat, row.to_seat),
        );
    }

    let mut expected_homes = before_owns.home.clone();
    for node in &request.expected_nodes {
        expected_homes.insert(*node, request.topic_id);
    }
    let mut expected_merge = space.merge_homes.clone();
    for node in &request.expected_nodes {
        expected_merge.remove(node);
    }
    for (node, parent) in &request.expected_merge_homes {
        expected_merge.insert(*node, *parent);
    }
    let expected = Expected {
        homes: expected_homes.clone(),
        merge_homes: expected_merge,
        ledger: expected_ledger,
    };

    // Primary order: a run whose root already equals the recorded original
    // origin first, so a plain `Name` keeps that anchor when it can.
    let mut order: Vec<usize> = (0..request.runs.len()).collect();
    if let Some(origin) = request.original_origin {
        order.sort_by_key(|index| run_roots[*index] != origin);
    }

    // 1. Direct: Name the primary run where it sits, then move the other runs
    //    into the new topic.
    for &primary in &order {
        let mut ops = vec![NamingOpKind::Name {
            topic_id: request.topic_id,
            tops: request.runs[primary].tops.clone(),
            slug: request.slug.clone(),
            default_lens: request.lens,
        }];
        for (index, run) in request.runs.iter().enumerate() {
            if index != primary {
                ops.push(NamingOpKind::Move {
                    tops: run.tops.clone(),
                    dest_topic: request.topic_id,
                });
            }
        }
        if let Some(valid) = verified_sequence(space, request, &expected, ops) {
            return Ok(RestorePlan {
                ops: valid,
                expected_homes,
            });
        }
    }

    // 2. Stage: park every run in one existing topic, then Name the primary out
    //    of it and move the rest in.  This is what restores a run whose current
    //    home owns exactly that run (`WholeTopic` refused a direct `Name`).
    //    The candidate topic must also reproduce the original provenance: the
    //    staging topic ends up as the primary run's `from_topic`, so only the
    //    topic it actually came from passes `is_exact`.
    for &staging in space.topics.keys() {
        for &primary in &order {
            let mut ops: Vec<NamingOpKind> = Vec::new();
            for run in &request.runs {
                ops.push(NamingOpKind::Move {
                    tops: run.tops.clone(),
                    dest_topic: staging,
                });
            }
            ops.push(NamingOpKind::Name {
                topic_id: request.topic_id,
                tops: request.runs[primary].tops.clone(),
                slug: request.slug.clone(),
                default_lens: request.lens,
            });
            for (index, run) in request.runs.iter().enumerate() {
                if index != primary {
                    ops.push(NamingOpKind::Move {
                        tops: run.tops.clone(),
                        dest_topic: request.topic_id,
                    });
                }
            }
            if let Some(valid) = verified_sequence(space, request, &expected, ops) {
                return Ok(RestorePlan {
                    ops: valid,
                    expected_homes,
                });
            }
        }
    }

    // 3. Anchor seed: recreate the topic through `Name` on the topic's recorded
    //    `original_origin`, which may no longer live in the returned runs.
    //    Move the returned runs in, then return the anchor's own run to the
    //    topic it came from (a recognized reverse move, so no stale ledger row
    //    is left behind).  No bare `CreateTopic` is emitted: a Hub admits that
    //    op only as a root post's companion (RFC 001 §2.4), never on an
    //    existing reply.  Only an origin not already in the expected set is
    //    usable here.
    if let Some(origin) = request.original_origin
        && !request.expected_nodes.contains(&origin)
        && let Some(origin_home) = before_owns.home.get(&origin).copied()
    {
        let mut ops = vec![NamingOpKind::Name {
            topic_id: request.topic_id,
            tops: vec![origin],
            slug: request.slug.clone(),
            default_lens: request.lens,
        }];
        for run in &request.runs {
            ops.push(NamingOpKind::Move {
                tops: run.tops.clone(),
                dest_topic: request.topic_id,
            });
        }
        ops.push(NamingOpKind::Move {
            tops: vec![origin],
            dest_topic: origin_home,
        });
        if let Some(valid) = verified_sequence(space, request, &expected, ops) {
            return Ok(RestorePlan {
                ops: valid,
                expected_homes,
            });
        }
    }

    Err(RestorePlanError::Unsupported)
}
