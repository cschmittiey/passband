//! The carve solver: given the tips a client asked for, decide exactly which
//! nodes move (RFC 001 §3.4, `REQ-DAG-07`).
//!
//! `Preview` and `Name`/`Move` share this one solver, so a preview can never
//! disagree with the op that follows it.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NodeId, RefusalCode, TopicId};

use crate::ownership::{self, Ownership};
use crate::state::SpaceState;

/// A carve that has been fully resolved but not yet applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarvePlan {
    /// The topic the tops currently live in (the carve's source).
    pub home: TopicId,
    /// The single node with no parent inside the carve.
    pub run_root: NodeId,
    /// Every node travelling with the run, including `run_root`.
    pub nodes: BTreeSet<NodeId>,
}

/// A carve's containment: the nodes a `tops` selection would take, before the
/// one-run check (RFC 001 §3.4 rules 1 and 2).
///
/// A shell needs this node set *without* the `Preview`-only refusals
/// (`WholeTopic`, `ParentlessRoot`) so it can outline the rows a click would
/// select, and attach those refusals to them afterwards. It is the same walk
/// [`solve`] runs, so a selection and a preview cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarveClosure {
    /// The topic the tops currently live in (the carve's source).
    pub home: TopicId,
    /// Every node travelling with the run, including every top.
    pub nodes: BTreeSet<NodeId>,
}

/// The containment + descendant-closure walk shared by every carve
/// (RFC 001 §3.4 rules 1 and 2).
///
/// Containment: the walk descends from the tops and stops at any node owned by
/// another topic. Descendant-closure: a node stays in the carve only if every
/// in-topic reply beneath it is in the carve too; if a requested top drops out
/// that way the op is refused with [`RefusalCode::StrandedReply`].
///
/// The one-run check is deliberately **not** here: it is a property of the
/// carve as a whole, and a selection needs the node set even when the carve it
/// describes cannot be committed.
///
/// # Errors
/// `EmptyTops`, `UnknownNode` (unknown or annotation top), `TopsSpanTopics`, or
/// `StrandedReply`.
// r[impl req-dag-07]
pub fn closure(space: &SpaceState, tops: &[NodeId]) -> Result<CarveClosure, RefusalCode> {
    if tops.is_empty() {
        return Err(RefusalCode::EmptyTops);
    }
    let ownership = ownership::resolve(space);

    let mut home: Option<TopicId> = None;
    for top in tops {
        if !space.is_topology(top) {
            return Err(RefusalCode::UnknownNode { node_id: *top });
        }
        let Some(top_home) = ownership.home.get(top).copied() else {
            return Err(RefusalCode::UnknownNode { node_id: *top });
        };
        match home {
            None => home = Some(top_home),
            Some(existing) if existing != top_home => return Err(RefusalCode::TopsSpanTopics),
            Some(_) => {},
        }
    }
    let home = home.expect("tops is non-empty");
    let tops: BTreeSet<NodeId> = tops.iter().copied().collect();

    // Containment: everything owned by `home` reachable downward from the tops.
    let children = children_map(space);
    let mut carve: BTreeSet<NodeId> = tops.clone();
    let mut frontier: Vec<NodeId> = tops.iter().copied().collect();
    while let Some(node) = frontier.pop() {
        for child in children.get(&node).map_or(&[][..], Vec::as_slice) {
            if ownership.home.get(child) != Some(&home) {
                continue;
            }
            if carve.insert(*child) {
                frontier.push(*child);
            }
        }
    }

    // Descendant-closure: an in-topic descendant outside the carve pushes its
    // ancestors out, transitively. This bites when a run tunnels through
    // another topic: the nodes beyond that topic cannot travel, so everything
    // above them stays put too.
    loop {
        let mut dropped: BTreeSet<NodeId> = BTreeSet::new();
        for node in &carve {
            if let Some(stranded) = in_topic_descendants(&ownership, home, *node, &children)
                .into_iter()
                .find(|child| !carve.contains(child))
            {
                if tops.contains(node) {
                    return Err(RefusalCode::StrandedReply {
                        topic_id: home,
                        node_id: stranded,
                    });
                }
                dropped.insert(*node);
            }
        }
        if dropped.is_empty() {
            break;
        }
        for node in dropped {
            carve.remove(&node);
        }
    }

    Ok(CarveClosure { home, nodes: carve })
}

/// The exact carve solver behind `Preview`, `Name`, and `Move`
/// (RFC 001 §3.3, §3.4).
///
/// [`closure`] decides which nodes travel; this function only adds the
/// one-run property — a closure that does not have a single root is
/// [`RefusalCode::DisconnectedRun`].
///
/// # Errors
/// Every refusal [`closure`] produces, plus `DisconnectedRun`.
// r[impl req-dag-07]
pub fn solve(space: &SpaceState, tops: &[NodeId]) -> Result<CarvePlan, RefusalCode> {
    let closure = closure(space, tops)?;

    // One run, one root.
    let roots: Vec<NodeId> = closure
        .nodes
        .iter()
        .copied()
        .filter(|node| {
            space.nodes.get(node).is_none_or(|header| {
                !header
                    .parents
                    .iter()
                    .any(|parent| closure.nodes.contains(parent))
            })
        })
        .collect();
    let [run_root] = roots.as_slice() else {
        return Err(RefusalCode::DisconnectedRun);
    };

    Ok(CarvePlan {
        home: closure.home,
        run_root: *run_root,
        nodes: closure.nodes,
    })
}

/// `Preview`: runs the carve solver and returns the plan `Name` would apply
/// (RFC 001 §3.3, `REQ-DAG-07`).
///
/// `Name` calls this before any slug or topic-id check, so the graph-derived
/// outcome of the two can never diverge. `Move` uses [`solve`] directly
/// because relocating a whole topic is legal there.
///
/// A carve whose `run_root` is a parentless root is refused
/// ([`RefusalCode::ParentlessRoot`]): `Name` seats that node as the new topic's
/// `original_origin`, and §3.1 calls a topic top-level exactly when its
/// `original_origin` is a parentless root — so the topic `Name` created could
/// never be dissolved by `Unname` (§3.3, `RefusalCode::TopLevelTopic`), leaking
/// the row and its slug for the life of the space. §2.4 reserves top-level
/// creation to a root post into `NewTopic`. Checked after `WholeTopic` so a
/// full-topic carve keeps the refusal that tells the client to offer `Rename`.
///
/// # Errors
/// Every refusal [`solve`] produces, plus `WholeTopic` when the carve would take
/// every node its home topic owns, and `ParentlessRoot` when the run root has no
/// parents.
// r[impl req-dag-07]
pub fn preview(space: &SpaceState, tops: &[NodeId]) -> Result<CarvePlan, RefusalCode> {
    let plan = solve(space, tops)?;
    if plan.nodes == ownership::resolve(space).members(plan.home) {
        return Err(RefusalCode::WholeTopic {
            topic_id: plan.home,
        });
    }
    if ownership::is_parentless(space, plan.run_root) {
        return Err(RefusalCode::ParentlessRoot {
            node_id: plan.run_root,
        });
    }
    Ok(plan)
}

/// Children of every topology node, in stable id order.
fn children_map(space: &SpaceState) -> BTreeMap<NodeId, Vec<NodeId>> {
    let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for (node, header) in &space.nodes {
        if header.is_annotation() {
            continue;
        }
        for parent in &header.parents {
            children.entry(*parent).or_default().push(*node);
        }
    }
    for entry in children.values_mut() {
        entry.sort_unstable();
        entry.dedup();
    }
    children
}

/// Every descendant of `node` that `topic` owns (transitive, excluding
/// `node`), walking the whole graph and filtering by home at collection time so
/// a run that tunnels through another topic is still seen.
fn in_topic_descendants(
    ownership: &Ownership,
    topic: TopicId,
    node: NodeId,
    children: &BTreeMap<NodeId, Vec<NodeId>>,
) -> BTreeSet<NodeId> {
    let mut out = BTreeSet::new();
    let mut stack = vec![node];
    let mut seen = BTreeSet::new();
    while let Some(current) = stack.pop() {
        for child in children.get(&current).map_or(&[][..], Vec::as_slice) {
            if !seen.insert(*child) {
                continue;
            }
            stack.push(*child);
            if ownership.home.get(child) == Some(&topic) {
                out.insert(*child);
            }
        }
    }
    out
}

/// Records `merge_homes` for every multi-parent node a carve split
/// (RFC 001 §3.4, `REQ-DAG-10`), matching `mux`'s `recordSplitParents`.
///
/// `moving` maps every node that changes home to where it lands; nodes absent
/// from it keep the home they had. Only a node whose parents **newly** span
/// topics gets a record — a node that was already split keeps the anchor it
/// already has, because that anchor is what a later `Unname` reads to find the
/// way home and the carve is not entitled to change it:
///
/// - **a node the carve newly split:** it continues through the first parent in
///   `parents` order that shares its post-carve home; for an origin of another
///   carved topic that is `parents[0]`, as §3.4 specifies;
/// - **a node that was already split:** it keeps its recorded anchor while that
///   anchor still names a parent it genuinely continues, which for the run root
///   of a `Name` is the room the node arrived from, not `parents[0]`.
///
/// Choosing the second shape only when the second clause holds is what keeps
/// `REQ-DAG-04` intact: moving an already-split node into the other parent's
/// topic re-points the anchor, because the old one no longer sits in the node's
/// home.
///
/// Records the new partition made unnecessary are dropped; records for split
/// nodes this operation did not touch stay, because they are still
/// load-bearing.
// r[impl req-dag-10+2]
pub(crate) fn record_split_parents(
    space: &mut SpaceState,
    moving: &BTreeMap<NodeId, TopicId>,
    before: &Ownership,
) {
    // Post-carve homes, known without consulting `merge_homes` (which is what
    // we are about to write): using `resolve` here would be circular — ownership
    // needs these records to place exactly the nodes we record.
    let post_home = |node: &NodeId| -> Option<TopicId> {
        moving
            .get(node)
            .copied()
            .or_else(|| before.home.get(node).copied())
    };
    let is_origin = |node: &NodeId| {
        space
            .topics
            .values()
            .any(|topic| topic.origins.contains(node))
    };

    let mut records: Vec<(NodeId, NodeId)> = Vec::new();
    for (node, header) in &space.nodes {
        if header.is_annotation() || header.parents.len() < 2 {
            continue;
        }
        let homes: BTreeSet<TopicId> = header.parents.iter().filter_map(&post_home).collect();
        if homes.len() < 2 {
            continue;
        }
        let own_home = post_home(node);

        // An anchor written before this carve is only a candidate for keeping
        // when the carve did not create the split: §3.4 records anchors for
        // nodes whose parents *previously shared one home* and now span two.
        let split_before: BTreeSet<TopicId> = header
            .parents
            .iter()
            .filter_map(|parent| before.home.get(parent).copied())
            .collect();
        let recorded = space.merge_homes.get(node).copied().filter(|anchor| {
            split_before.len() >= 2
                && header.parents.contains(anchor)
                && (is_origin(node) || post_home(anchor) == own_home)
        });
        if recorded.is_some() {
            // Still load-bearing; the retain below decides whether the new
            // partition keeps needing it. Not rewritten.
            continue;
        }

        let record = header
            .parents
            .iter()
            .find(|parent| post_home(parent) == own_home)
            .or_else(|| header.parents.first());
        if let Some(parent) = record {
            records.push((*node, *parent));
        }
    }

    // Drop records the new partition made unnecessary (a node whose parents are
    // back in one topic), then write the new ones. Records for split nodes this
    // carve did not touch are left alone: they are still load-bearing.
    let replaced: BTreeSet<NodeId> = records.iter().map(|(node, _)| *node).collect();
    space.merge_homes.retain(|node, _| {
        if replaced.contains(node) {
            return false;
        }
        let Some(header) = space.nodes.get(node) else {
            return false;
        };
        let homes: BTreeSet<TopicId> = header.parents.iter().filter_map(&post_home).collect();
        homes.len() >= 2
    });
    for (node, parent) in records {
        space.merge_homes.insert(node, parent);
    }
}
