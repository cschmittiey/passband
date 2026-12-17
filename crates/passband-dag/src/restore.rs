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
    /// The complete `merge_homes` map the Space held before the topic was
    /// removed.  Removal can drop or rewrite anchors on nodes outside the
    /// restored topic, so this is a full snapshot, not only entries keyed by
    /// `expected_nodes`.
    pub expected_merge_homes: BTreeMap<NodeId, NodeId>,
    /// Every recorded `move_ledger` row the removal deleted: rows arriving in
    /// the removed topic (`to_topic == topic_id`) and rows of other runs that
    /// left it (`from_topic == topic_id`).  Both directions are provenance a
    /// later `Dissolve` reads.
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
    /// Exact full `merge_homes` map after the plan applies.
    expected_merge_homes: BTreeMap<NodeId, NodeId>,
    /// Exact full move-ledger projection after the plan applies.
    expected_ledger: BTreeMap<NodeId, LedgerRow>,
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
/// Replays `ops` on a clone of `space` and returns the resulting state.
fn simulate(space: &SpaceState, ops: &[NamingOpKind]) -> Option<SpaceState> {
    let mut end = space.clone();
    for op in ops {
        apply_sim(&mut end, op).ok()?;
    }
    Some(end)
}

/// Tries `base` and, when a legal repair exists, appends `Move`/`Name` steps
/// that re-create every `move_ledger` provenance row the removal deleted.
///
/// Removing a topic drops every ledger row mentioning it in both directions
/// (`ops::unname` / whole-topic `move_run`).  Rows of runs that had already
/// left the removed topic matter: a later `Dissolve` of the run's new topic
/// reads them to pick the way home.  Recreating a consumed carved child also
/// consumes that child in turn, deleting *its* ledger rows — including rows for
/// descendants that were never captured as touching the removed topic.  So the
/// repair is a backtracking search over the full expected ledger, not one
/// greedy pass per captured row: each candidate must leave its own row exact,
/// collateral rows re-enter the search as ordinary mismatches, and a branch
/// that cannot reach `is_exact` backtracks to the next candidate.
fn verified_with_provenance(
    before: &SpaceState,
    request: &RestoreRequest,
    expected: &Expected,
    base: Vec<NamingOpKind>,
) -> Option<Vec<NamingOpKind>> {
    let end = simulate(before, &base)?;
    // Original identity of every topic that could be recreated by a repair:
    // live topics at plan time plus the topic being restored.
    let mut meta: BTreeMap<TopicId, TopicMeta> = before
        .topics
        .iter()
        .map(|(id, topic)| {
            (
                *id,
                TopicMeta {
                    slug: topic.slug.clone(),
                    lens: topic.default_lens,
                    original_origin: Some(topic.original_origin),
                },
            )
        })
        .collect();
    meta.insert(
        request.topic_id,
        TopicMeta {
            slug: request.slug.clone(),
            lens: request.lens,
            original_origin: request.original_origin,
        },
    );
    let mut visited: BTreeSet<LedgerSignature> = BTreeSet::new();
    // Bound the search by the expected *full* ledger, not by the captured
    // request: a removal captures only the ledger rows that mention the removed
    // topic, while repairing those rows can cascade through consumed carved
    // children whose rows never touched it (a 12-level chain needs 11 repairs
    // for a 2-row capture). The cap is a stack safety net, not a working set.
    let depth_limit = 2 * expected.ledger.len() + 8;
    repair_provenance(
        before,
        request,
        expected,
        &meta,
        end,
        base,
        &mut visited,
        0,
        depth_limit,
    )
}

/// Identity a recreated carved topic must keep (`Name` only carries slug/lens
/// and derives `original_origin` from the run root, so the search rejects a
/// re-creation that would change it).
#[derive(Debug, Clone)]
struct TopicMeta {
    slug: String,
    lens: LensKind,
    original_origin: Option<NodeId>,
}

/// What makes two states "the same search node": the ledger projection and
/// the topic set. Used only to stop the backtracking search from cycling.
type LedgerSignature = (Vec<(NodeId, LedgerRow)>, Vec<(TopicId, String)>);

fn search_signature(state: &SpaceState) -> LedgerSignature {
    (
        ledger_projection(state).into_iter().collect(),
        state
            .topics
            .values()
            .map(|topic| (topic.topic_id, topic.slug.clone()))
            .collect(),
    )
}

/// Depth-first search over expected ledger rows: find the first row that does
/// not match, try each legal sequence that restores it exactly, and recurse on
/// the resulting state (which may have dropped other rows as collateral).
///
/// Returns the full op sequence once the state is exactly `expected` and
/// `is_exact` agrees, or `None` if no branch can.
#[expect(clippy::too_many_arguments)]
fn repair_provenance(
    before: &SpaceState,
    request: &RestoreRequest,
    expected: &Expected,
    meta: &BTreeMap<TopicId, TopicMeta>,
    state: SpaceState,
    ops: Vec<NamingOpKind>,
    visited: &mut BTreeSet<LedgerSignature>,
    depth: usize,
    depth_limit: usize,
) -> Option<Vec<NamingOpKind>> {
    if depth > depth_limit {
        return None;
    }
    if !visited.insert(search_signature(&state)) {
        return None;
    }
    let current = ledger_projection(&state);
    let mismatch = expected
        .ledger
        .iter()
        .find(|(root, want)| current.get(*root) != Some(*want));
    let Some((root, want)) = mismatch else {
        let no_extras = current
            .keys()
            .all(|root| expected.ledger.contains_key(root));
        return (no_extras && is_exact(before, &state, request, expected)).then_some(ops);
    };
    for candidate in repair_candidates(&state, request, meta, *root, *want) {
        let mut trial = state.clone();
        let mut ok = true;
        for op in &candidate {
            if apply_sim(&mut trial, op).is_err() {
                ok = false;
                break;
            }
        }
        // The candidate must leave the row it was generated for exact; a
        // branch that reproduces some other row is not progress.
        if !ok || ledger_projection(&trial).get(root) != Some(want) {
            continue;
        }
        let mut next_ops = ops.clone();
        next_ops.extend(candidate);
        if let Some(found) = repair_provenance(
            before,
            request,
            expected,
            meta,
            trial,
            next_ops,
            visited,
            depth + 1,
            depth_limit,
        ) {
            return Some(found);
        }
    }
    None
}

/// Legal sequences that can put `root` in `want.to_topic` with the exact
/// recorded provenance row `want` = `(from_topic, to_topic, from_seat,
/// to_seat)`.
///
/// Several routes exist; the search tries each in order until one leaves the
/// row exact *and* the downstream state can still satisfy the full request.
fn repair_candidates(
    state: &SpaceState,
    request: &RestoreRequest,
    meta: &BTreeMap<TopicId, TopicMeta>,
    root: NodeId,
    want: LedgerRow,
) -> Vec<Vec<NamingOpKind>> {
    let (from_topic, to_topic, _from_seat, _to_seat) = want;
    let tops = [root];
    let mut candidates: Vec<Vec<NamingOpKind>> = Vec::new();
    let owns = resolve(state);

    // Recreate `to_topic` out of `from_topic`: `Move r -> F` (which consumes
    // `to_topic` when it owns only r, dropping its ledger rows as collateral)
    // then `Name D [r]` carves r back out of F, recording exactly `F -> D`
    // with `r`'s in-F parent as the seat.  This is the only route when the
    // wanted row's destination is a carved child that the inverse itself
    // consumes; it works at any nesting depth because collateral rows simply
    // become the next mismatch the search repairs.  `Name` derives
    // `original_origin` from the run root, so it may only recreate a topic
    // that originally began at r.
    if to_topic != request.topic_id
        && state.topics.contains_key(&from_topic)
        && let Some(meta_to) = meta.get(&to_topic)
        && meta_to.original_origin == Some(root)
        && owns.home.get(&root) != Some(&from_topic)
    {
        candidates.push(vec![
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: from_topic,
            },
            NamingOpKind::Name {
                topic_id: to_topic,
                tops: tops.to_vec(),
                slug: meta_to.slug.clone(),
                default_lens: meta_to.lens,
            },
        ]);
    }
    // Direct route through the restored topic: `Move r -> T` records the row
    // with `from_topic = T` (or drops a stale one when it consumes the carved
    // source), then `Move r -> D` puts it back; when that first Move consumes D
    // itself (D is a carved topic holding only this run), `Name D [r]`
    // recreates D with the same id, slug, lens and anchor.
    if let Some(y) = meta.get(&to_topic)
        && state.topics.contains_key(&to_topic)
    {
        candidates.push(vec![
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: request.topic_id,
            },
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: to_topic,
            },
        ]);
        if to_topic != request.topic_id && y.original_origin == Some(root) {
            candidates.push(vec![
                NamingOpKind::Move {
                    tops: tops.to_vec(),
                    dest_topic: request.topic_id,
                },
                NamingOpKind::Name {
                    topic_id: to_topic,
                    tops: tops.to_vec(),
                    slug: y.slug.clone(),
                    default_lens: y.lens,
                },
            ]);
        }
    } else if to_topic != request.topic_id
        && let Some(y) = meta.get(&to_topic)
        && y.original_origin == Some(root)
    {
        // `to_topic` was consumed by a collateral step earlier in the search;
        // recreate it via a Move into the restored topic then Name it back.
        candidates.push(vec![
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: request.topic_id,
            },
            NamingOpKind::Name {
                topic_id: to_topic,
                tops: tops.to_vec(),
                slug: y.slug.clone(),
                default_lens: y.lens,
            },
        ]);
    }
    // General route through the recorded source: when `from_topic` still
    // exists and `to_topic` exists, moving the run into `from_topic` and then
    // into `to_topic` records exactly `from_topic -> to_topic` with the
    // in-source parent as its seat.  When the run currently sits in
    // `to_topic` and has no live row (a collateral repair consumed it), that
    // two-step sequence records `to_topic -> from_topic` and then a reverse
    // move cancels it back to nothing — so the route needs intermediate hops
    // that rewrite the row's `from_topic` away from `to_topic` before entering
    // the recorded source.  The search tries the shortest route first and
    // keeps any whose simulated end state matches the recorded row exactly.
    if state.topics.contains_key(&from_topic) && state.topics.contains_key(&to_topic) {
        let home = owns.home.get(&root).copied();
        if home == Some(from_topic) {
            candidates.push(vec![NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: to_topic,
            }]);
        } else {
            candidates.push(vec![
                NamingOpKind::Move {
                    tops: tops.to_vec(),
                    dest_topic: from_topic,
                },
                NamingOpKind::Move {
                    tops: tops.to_vec(),
                    dest_topic: to_topic,
                },
            ]);
            // Any two distinct topics that are neither the recorded source nor
            // the destination can serve as intermediate hops: the first move
            // rewrites the row's `from_topic` away from `to_topic` so the final
            // move is not cancelled as a reverse, and the second breaks the
            // chain the source would otherwise inherit.  The search tries every
            // three-move route first, then the four-move ones, and keeps any
            // whose simulated end state matches the recorded row exactly.
            let hops: Vec<TopicId> = state
                .topics
                .keys()
                .copied()
                .filter(|topic| *topic != from_topic && *topic != to_topic)
                .take(6)
                .collect();
            for first in &hops {
                candidates.push(vec![
                    NamingOpKind::Move {
                        tops: tops.to_vec(),
                        dest_topic: *first,
                    },
                    NamingOpKind::Move {
                        tops: tops.to_vec(),
                        dest_topic: from_topic,
                    },
                    NamingOpKind::Move {
                        tops: tops.to_vec(),
                        dest_topic: to_topic,
                    },
                ]);
            }
            for first in &hops {
                for second in &hops {
                    if second == first {
                        continue;
                    }
                    candidates.push(vec![
                        NamingOpKind::Move {
                            tops: tops.to_vec(),
                            dest_topic: *first,
                        },
                        NamingOpKind::Move {
                            tops: tops.to_vec(),
                            dest_topic: *second,
                        },
                        NamingOpKind::Move {
                            tops: tops.to_vec(),
                            dest_topic: from_topic,
                        },
                        NamingOpKind::Move {
                            tops: tops.to_vec(),
                            dest_topic: to_topic,
                        },
                    ]);
                }
            }
        }
    }
    // A bridge topic is cheaper than carving a temporary one, but it only
    // works when the final Move is recorded from the topic being restored:
    // when the destination owns a parent of the run, the inheritance branch
    // keeps the bridge as `from_topic` instead, which is not the recorded row.
    if let Some(bridge) = state
        .topics
        .keys()
        .copied()
        .find(|topic| *topic != request.topic_id && *topic != to_topic)
    {
        candidates.push(vec![
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: bridge,
            },
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: request.topic_id,
            },
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: to_topic,
            },
        ]);
    }
    // Carving a temporary topic and consuming it on the way back drops the
    // row before the final Move, so the Move is recorded from
    // `request.topic_id` directly even when the destination inherits.
    if let Some(temp) = fresh_topic_id(state, request.topic_id) {
        let mut counter = request.ledger.len();
        let mut slug = format!("{}-restore-{}", request.slug, counter);
        while state.topics.values().any(|topic| topic.slug == slug) {
            counter += 1;
            slug = format!("{}-restore-{}", request.slug, counter);
        }
        candidates.push(vec![
            NamingOpKind::Name {
                topic_id: temp,
                tops: tops.to_vec(),
                slug,
                default_lens: request.lens,
            },
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: request.topic_id,
            },
            NamingOpKind::Move {
                tops: tops.to_vec(),
                dest_topic: to_topic,
            },
        ]);
    }
    candidates
}

/// A deterministic UUIDv7 topic id not already present in `space`.
fn fresh_topic_id(space: &SpaceState, seed: TopicId) -> Option<TopicId> {
    let mut bytes = *seed.as_bytes();
    for counter in 1..=255_u8 {
        bytes[15] = bytes[15].wrapping_add(counter);
        bytes[6] = 0x70 | (bytes[6] & 0x0f);
        bytes[8] = 0x80 | (bytes[8] & 0x3f);
        let candidate = TopicId::from_bytes(bytes);
        if candidate != seed && !space.topics.contains_key(&candidate) {
            return Some(candidate);
        }
    }
    None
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
    let origins: BTreeSet<NodeId> = row.origins.iter().copied().collect();
    if origins.is_empty() || !origins.iter().all(|origin| members.contains(origin)) {
        return None;
    }
    // A topic's origins can nest legally (carve the inner run, then move its
    // ancestor in).  Solving each origin's descendant closure independently
    // would then produce overlapping runs; partition by owner origin instead.
    let partition = partition_members_by_origin(before, &members, &origins)?;
    let mut runs = Vec::with_capacity(partition.len());
    for (origin, expected_nodes) in partition {
        let destination = after_owns.home.get(&origin).copied()?;
        if !expected_nodes
            .iter()
            .all(|node| after_owns.home.get(node) == Some(&destination))
        {
            return None;
        }
        runs.push(RestoreRun {
            tops: vec![origin],
            destination,
            expected_nodes,
        });
    }
    let covered: BTreeSet<NodeId> = runs
        .iter()
        .flat_map(|run| run.expected_nodes.iter().copied())
        .collect();
    if covered != members {
        return None;
    }
    Some(RestoreRequest {
        topic_id,
        slug: row.slug.clone(),
        lens: row.default_lens,
        original_origin: Some(row.original_origin),
        expected_origins: origins,
        // Full snapshots: removal can drop or rewrite provenance on nodes
        // outside the removed topic (merge anchors on split parents, ledger
        // rows of runs that had already left the topic).
        expected_merge_homes: before.merge_homes.clone(),
        ledger: before
            .move_ledger
            .iter()
            .filter(|entry| entry.to_topic == topic_id || entry.from_topic == topic_id)
            .map(|entry| RestoreLedgerRow {
                run_root: entry.run_root,
                from_topic: entry.from_topic,
                to_topic: entry.to_topic,
                from_seat: entry.from_seat,
                to_seat: entry.to_seat,
            })
            .collect(),
        runs,
        expected_nodes: members,
    })
}

/// Partitions a removed topic's members into one disjoint run per listed
/// origin.
///
/// Every non-origin member follows its in-topic parents (or its `merge_homes`
/// anchor) up to the origin that seats it, so nested origins yield disjoint
/// runs whose union is the whole topic.
fn partition_members_by_origin(
    space: &SpaceState,
    members: &BTreeSet<NodeId>,
    origins: &BTreeSet<NodeId>,
) -> Option<BTreeMap<NodeId, BTreeSet<NodeId>>> {
    let mut runs: BTreeMap<NodeId, BTreeSet<NodeId>> = origins
        .iter()
        .map(|origin| (*origin, BTreeSet::from([*origin])))
        .collect();
    let mut memo: BTreeMap<NodeId, Option<NodeId>> = BTreeMap::new();
    for member in members {
        if origins.contains(member) {
            continue;
        }
        let mut visiting = BTreeSet::new();
        let origin = root_origin_of(*member, space, members, origins, &mut memo, &mut visiting)?;
        runs.get_mut(&origin)?.insert(*member);
    }
    Some(runs)
}

fn root_origin_of(
    node: NodeId,
    space: &SpaceState,
    members: &BTreeSet<NodeId>,
    origins: &BTreeSet<NodeId>,
    memo: &mut BTreeMap<NodeId, Option<NodeId>>,
    visiting: &mut BTreeSet<NodeId>,
) -> Option<NodeId> {
    if origins.contains(&node) {
        return Some(node);
    }
    if let Some(found) = memo.get(&node) {
        return *found;
    }
    if !visiting.insert(node) {
        return None;
    }
    let header = space.nodes.get(&node)?;
    let mut parents: Vec<NodeId> = header
        .parents
        .iter()
        .copied()
        .filter(|parent| members.contains(parent))
        .collect();
    if let Some(anchor) = space
        .merge_homes
        .get(&node)
        .copied()
        .filter(|parent| members.contains(parent))
    {
        parents.push(anchor);
    }
    let mut found = None;
    for parent in parents {
        if let Some(origin) = root_origin_of(parent, space, members, origins, memo, visiting) {
            found = Some(origin);
            break;
        }
    }
    visiting.remove(&node);
    memo.insert(node, found);
    found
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
    // Full pre-removal provenance: every merge anchor and every ledger row
    // (incoming and outgoing) must equal what the plan verified.
    if after.merge_homes != plan.expected_merge_homes {
        return false;
    }
    if ledger_projection(after) != plan.expected_ledger {
        return false;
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
    // Runs that had already left the removed topic before it was consumed or
    // dissolved (outgoing ledger rows, `from_topic == topic_id`).  Their roots
    // and descendants now live in another topic and may sit inside a returned
    // run's current Move closure — e.g. `1 -> 2 -> 3`, `Name T [2]`,
    // `Move [3] -> G`, `Unname T` puts 2 back in G beside its own child 3.
    // That is the recorded outgoing provenance, not drift: the plan recreates
    // the topic and moves those runs back out, restoring the exact row.
    let outgoing_roots: BTreeSet<NodeId> = request
        .ledger
        .iter()
        .filter(|row| row.from_topic == request.topic_id && row.to_topic != request.topic_id)
        .map(|row| row.run_root)
        .collect();
    let mut outgoing_nodes: BTreeSet<NodeId> = BTreeSet::new();
    for root in &outgoing_roots {
        outgoing_nodes.insert(*root);
        if let Ok(closure) = carve::closure(space, &[*root]) {
            outgoing_nodes.extend(closure.nodes);
        }
    }
    let mut union: BTreeSet<NodeId> = BTreeSet::new();
    let mut run_roots: Vec<NodeId> = Vec::with_capacity(request.runs.len());
    for run in &request.runs {
        if run.tops.is_empty() {
            return Err(RestorePlanError::Drift);
        }
        for node in &run.expected_nodes {
            if !space.is_topology(node) || before_owns.home.get(node) != Some(&run.destination) {
                return Err(RestorePlanError::Drift);
            }
        }
        // Runs can be nested: a removed topic may list an origin whose
        // ancestor was moved in (so the ancestor's descendant closure includes
        // the inner origin).  The closure must stay inside the union of all
        // returns plus any already-moved-out runs it sweeps, and it must
        // contain this run; anything else is drift.
        let closure = carve::closure(space, &run.tops).map_err(RestorePlanError::Refused)?;
        if closure.home != run.destination {
            return Err(RestorePlanError::Drift);
        }
        if !run.expected_nodes.is_subset(&closure.nodes) {
            return Err(RestorePlanError::Drift);
        }
        let outside: Vec<NodeId> = closure
            .nodes
            .iter()
            .filter(|node| !request.expected_nodes.contains(node))
            .copied()
            .collect();
        if !outside.iter().all(|node| outgoing_nodes.contains(node)) {
            return Err(RestorePlanError::Drift);
        }
        if !union.is_disjoint(&run.expected_nodes) {
            return Err(RestorePlanError::Drift);
        }
        let root = carve::solve(space, &run.tops)
            .map(|solved| solved.run_root)
            .or_else(|_| {
                // Nested runs may not solve alone before the inner run leaves;
                // the captured origin itself is the run's root.
                run.tops.first().copied().ok_or(RefusalCode::EmptyTops)
            })
            .map_err(RestorePlanError::Refused)?;
        run_roots.push(root);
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
        if !space.is_topology(node) {
            return Err(RestorePlanError::Drift);
        }
        let Some(header) = space.nodes.get(node) else {
            return Err(RestorePlanError::Drift);
        };
        if !header.parents.contains(parent) {
            return Err(RestorePlanError::Drift);
        }
    }

    // Recorded ledger rows are complete pre-removal provenance.  Incoming rows
    // (`to_topic == topic_id`) belong to returning runs.  Outgoing rows
    // (`from_topic == topic_id`) belong to runs that had already left the
    // removed topic for another live topic; the removal deleted them and the
    // restoration must put them back.
    let mut expected_ledger = ledger_projection(space);
    for root in &run_roots {
        expected_ledger.remove(root);
    }
    let mut seen_rows = BTreeSet::new();
    for row in &request.ledger {
        if row.from_topic == row.to_topic || !seen_rows.insert(row.run_root) {
            return Err(RestorePlanError::Drift);
        }
        if row.to_topic == request.topic_id {
            if row.from_topic == request.topic_id
                || !space.topics.contains_key(&row.from_topic)
                || !run_root_set.contains(&row.run_root)
            {
                return Err(RestorePlanError::Drift);
            }
        } else if row.from_topic == request.topic_id {
            if !space.topics.contains_key(&row.to_topic)
                || run_root_set.contains(&row.run_root)
                || !space.is_topology(&row.run_root)
            {
                return Err(RestorePlanError::Drift);
            }
        } else {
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
    let expected_merge = request.expected_merge_homes.clone();
    let expected = Expected {
        homes: expected_homes.clone(),
        merge_homes: expected_merge.clone(),
        ledger: expected_ledger.clone(),
    };
    let plan = |ops: Vec<NamingOpKind>| RestorePlan {
        ops,
        expected_homes: expected_homes.clone(),
        expected_merge_homes: expected_merge.clone(),
        expected_ledger: expected_ledger.clone(),
    };

    // Order the runs by topology, not by size: a run that lies inside another
    // run's current Move closure must be lifted out first.  With three nested
    // origins (g -> a -> b -> c plus a side reply under a) the run sizes alone
    // put the outer run first, whose Move then sweeps the inner runs and loses
    // their origins and ledger rows.  `preds` records those constraints from
    // the same closure solver a Move runs, then a deterministic Kahn pass
    // orders inner-before-outer with the original anchor as tie-break.
    let mut order: Vec<usize> = (0..request.runs.len()).collect();
    let mut preds: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); request.runs.len()];
    for (outer, outer_run) in request.runs.iter().enumerate() {
        if let Ok(closure) = carve::closure(space, &outer_run.tops) {
            for (inner, inner_run) in request.runs.iter().enumerate() {
                if inner != outer
                    && inner_run
                        .expected_nodes
                        .iter()
                        .any(|node| closure.nodes.contains(node))
                {
                    // `outer`'s Move would carry `inner` by inheritance, so
                    // `inner` has to leave before `outer`.
                    preds[outer].insert(inner);
                }
            }
        }
    }
    let mut placed: BTreeSet<usize> = BTreeSet::new();
    let mut ordered: Vec<usize> = Vec::with_capacity(order.len());
    while ordered.len() < order.len() {
        let Some(&next) = order
            .iter()
            .filter(|index| !placed.contains(index) && preds[**index].is_subset(&placed))
            .min_by_key(|index| {
                (
                    request
                        .original_origin
                        .is_some_and(|origin| run_roots[**index] != origin),
                    **index,
                )
            })
        else {
            break;
        };
        placed.insert(next);
        ordered.push(next);
    }
    if ordered.len() != order.len() {
        // A closure cycle cannot be ordered by inheritance; fall back to the
        // original id order and let `is_exact` reject anything that does not
        // reproduce the recorded state.
        ordered = (0..order.len()).collect();
    }
    order = ordered;
    // A direct `Name` of a run whose whole closure equals the whole of its
    // home topic is `WholeTopic`; only `Move` can lift such a run.
    let run_is_whole_home: Vec<bool> = request
        .runs
        .iter()
        .map(|run| before_owns.members(run.destination) == run.expected_nodes)
        .collect();

    // 1. Direct: Name the primary run where it sits, then move the other runs
    //    into the new topic.
    for &primary in &order {
        if run_is_whole_home[primary] {
            continue;
        }
        let mut ops = vec![NamingOpKind::Name {
            topic_id: request.topic_id,
            tops: request.runs[primary].tops.clone(),
            slug: request.slug.clone(),
            default_lens: request.lens,
        }];
        for &index in &order {
            if index != primary {
                ops.push(NamingOpKind::Move {
                    tops: request.runs[index].tops.clone(),
                    dest_topic: request.topic_id,
                });
            }
        }
        if let Some(valid) = verified_with_provenance(space, request, &expected, ops) {
            return Ok(plan(valid));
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
            for &index in &order {
                ops.push(NamingOpKind::Move {
                    tops: request.runs[index].tops.clone(),
                    dest_topic: staging,
                });
            }
            ops.push(NamingOpKind::Name {
                topic_id: request.topic_id,
                tops: request.runs[primary].tops.clone(),
                slug: request.slug.clone(),
                default_lens: request.lens,
            });
            for &index in &order {
                if index != primary {
                    ops.push(NamingOpKind::Move {
                        tops: request.runs[index].tops.clone(),
                        dest_topic: request.topic_id,
                    });
                }
            }
            if let Some(valid) = verified_with_provenance(space, request, &expected, ops) {
                return Ok(plan(valid));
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
        for &index in &order {
            ops.push(NamingOpKind::Move {
                tops: request.runs[index].tops.clone(),
                dest_topic: request.topic_id,
            });
        }
        ops.push(NamingOpKind::Move {
            tops: vec![origin],
            dest_topic: origin_home,
        });
        if let Some(valid) = verified_with_provenance(space, request, &expected, ops) {
            return Ok(plan(valid));
        }
    }

    Err(RestorePlanError::Unsupported)
}
