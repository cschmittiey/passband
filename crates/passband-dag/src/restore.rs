//! Planning a verified, whole-topic-capable inverse for a carved topic that was
//! consumed by `Move` or dissolved by `Unname` (#134-7, #134-10).
//!
//! The six Layer 2 operations can restore a carved topic in most states with a
//! `Name` (or, if a destination owns exactly the returned run, a short
//! `Move` → `Name` parking sequence).  Some legal states, however, need the
//! topic's original `original_origin` anchor when that anchor no longer lives in
//! the returned runs — the shape a `Dissolve` leaves after the topic's original
//! run was moved away first.  This planner searches the legal op sequences over
//! a clone of the current state and hands back only a sequence whose simulated
//! end state is the exact ownership partition asked for.  It never mutates the
//! caller's state and never invents a new wire operation: every step is one of
//! `CreateTopic`, `Name`, or `Move`, so a signed log replays it identically
//! (`REQ-DAG-13`).
//!
//! The caller (passband-core) applies the returned sequence atomically in one
//! savepoint; a refusal or a failed postcondition rolls the whole sequence back
//! (`REQ-DAG-08`).

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{LensKind, NamingOpKind, NodeId, RefusalCode, TopicId};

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
    /// Legal naming operations to apply, in order.
    pub ops: Vec<NamingOpKind>,
    /// Expected home of every topology node after the plan applies.
    pub expected_homes: BTreeMap<NodeId, TopicId>,
}

fn sim_ctx() -> OpContext {
    OpContext::new(passband_proto::PrincipalId([0; 32]), 0)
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

/// Whether `end` is the exact restored state this request asked for.
fn is_exact(
    before: &SpaceState,
    end: &SpaceState,
    request: &RestoreRequest,
    expected_homes: &BTreeMap<NodeId, TopicId>,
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
    if topic.topic_id != request.topic_id || topic.slug != request.slug {
        return false;
    }
    if let Some(origin) = request.original_origin
        && topic.original_origin != origin
    {
        return false;
    }
    let owns = resolve(end);
    for node in before.nodes.keys() {
        if owns.home.get(node).copied() != expected_homes.get(node).copied() {
            return false;
        }
    }
    true
}

/// Runs `ops` on a clone of `before` and returns them if the simulated end
/// state is exactly the requested restoration.
fn verified_sequence(
    before: &SpaceState,
    request: &RestoreRequest,
    expected_homes: &BTreeMap<NodeId, TopicId>,
    ops: Vec<NamingOpKind>,
) -> Option<Vec<NamingOpKind>> {
    let mut end = before.clone();
    for op in &ops {
        if apply_sim(&mut end, op).is_err() {
            return None;
        }
    }
    is_exact(before, &end, request, expected_homes).then_some(ops)
}

fn run_root(space: &SpaceState, tops: &[NodeId]) -> Option<NodeId> {
    carve::solve(space, tops).ok().map(|plan| plan.run_root)
}

/// Plans an exact inverse for `request` over `space`, or explains why none is
/// legal right now.
///
/// # Errors
/// `Refused` when a run's own solver check is refused, `Drift` when the runs
/// no longer match the recorded homes/members or the topic already exists, and
/// `Unsupported` when no sequence of existing legal ops reaches the exact
/// state.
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
        union.extend(run.expected_nodes.iter().copied());
    }
    if union != request.expected_nodes {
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

    let mut expected_homes = before_owns.home.clone();
    for node in &request.expected_nodes {
        expected_homes.insert(*node, request.topic_id);
    }

    // Primary order: a run whose root already equals the recorded original
    // origin first, so a plain `Name` keeps that anchor when it can.
    let mut order: Vec<usize> = (0..request.runs.len()).collect();
    if let Some(origin) = request.original_origin {
        order.sort_by_key(|index| run_root(space, &request.runs[*index].tops) != Some(origin));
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
        if let Some(valid) = verified_sequence(space, request, &expected_homes, ops) {
            return Ok(RestorePlan {
                ops: valid,
                expected_homes,
            });
        }
    }

    // 2. Stage: park every run in one existing topic, then Name the primary out
    //    of it and move the rest in.  This is what restores a run whose current
    //    home owns exactly that run (`WholeTopic` refused a direct `Name`).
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
            if let Some(valid) = verified_sequence(space, request, &expected_homes, ops) {
                return Ok(RestorePlan {
                    ops: valid,
                    expected_homes,
                });
            }
        }
    }

    // 3. Anchor: recreate the topic through `CreateTopic` on its recorded
    //    `original_origin` (which may no longer live in the returned runs),
    //    move the runs in, then return the anchor's own run to its current
    //    home.  Only an origin not already in the expected set is usable here.
    if let Some(origin) = request.original_origin
        && space.is_topology(&origin)
        && !request.expected_nodes.contains(&origin)
        && let Some(valid) = anchor_sequence(space, request, &expected_homes, origin)
    {
        return Ok(RestorePlan {
            ops: valid,
            expected_homes,
        });
    }

    Err(RestorePlanError::Unsupported)
}

/// Tries to build the exact restoration around the recorded `original_origin`.
fn anchor_sequence(
    space: &SpaceState,
    request: &RestoreRequest,
    expected_homes: &BTreeMap<NodeId, TopicId>,
    origin: NodeId,
) -> Option<Vec<NamingOpKind>> {
    let before_owns = resolve(space);
    let origin_home = before_owns.home.get(&origin).copied()?;
    let listed_as_origin = space
        .topics
        .values()
        .any(|topic| topic.origins.contains(&origin));

    let clears: Vec<Option<TopicId>> = if listed_as_origin {
        space
            .topics
            .keys()
            .copied()
            .filter(|topic| *topic != origin_home)
            .map(Some)
            .collect()
    } else {
        vec![None]
    };

    for clear in clears {
        let mut ops: Vec<NamingOpKind> = Vec::new();
        let mut probe = space.clone();

        if let Some(destination) = clear {
            let op = NamingOpKind::Move {
                tops: vec![origin],
                dest_topic: destination,
            };
            if apply_sim(&mut probe, &op).is_err() {
                continue;
            }
            // The clearing move must leave the origin listed nowhere; a
            // destination that owns none of its parents would only re-list it
            // as an origin and `CreateTopic` would duplicate that claim.
            if probe
                .topics
                .values()
                .any(|topic| topic.origins.contains(&origin))
            {
                continue;
            }
            // Moving the anchor's run out must not consume the topic it leaves;
            // its run has to go back there at the end.
            if !probe.topics.contains_key(&origin_home) {
                continue;
            }
            ops.push(op);
        }

        let create = NamingOpKind::CreateTopic {
            topic_id: request.topic_id,
            root: origin,
            slug: request.slug.clone(),
            default_lens: request.lens,
        };
        if apply_sim(&mut probe, &create).is_err() {
            continue;
        }
        ops.push(create);

        let mut ok = true;
        for run in &request.runs {
            let op = NamingOpKind::Move {
                tops: run.tops.clone(),
                dest_topic: request.topic_id,
            };
            if apply_sim(&mut probe, &op).is_err() {
                ok = false;
                break;
            }
            ops.push(op);
        }
        if !ok {
            continue;
        }

        let restore_anchor = NamingOpKind::Move {
            tops: vec![origin],
            dest_topic: origin_home,
        };
        if apply_sim(&mut probe, &restore_anchor).is_err() {
            continue;
        }
        ops.push(restore_anchor);

        if is_exact(space, &probe, request, expected_homes) {
            return Some(ops);
        }
    }
    None
}
