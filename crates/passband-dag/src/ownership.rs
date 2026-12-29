//! Ownership derivation: the single pure pass that decides which topic every
//! node belongs to (RFC 001 §3.2, `REQ-DAG-01`/`02`).
//!
//! Reads, previews, carves, and startup invariant checks all call [`resolve`];
//! nothing else is allowed to answer "whose node is this?".

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NodeId, TopicId};

use crate::state::{SpaceState, TopicRow};

/// Which topic every node in the space calls home (RFC 001 §3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ownership {
    /// Home of every non-annotation node.
    pub home: BTreeMap<NodeId, TopicId>,
    /// Home of every detached annotation, derived from its target's home
    /// (`REQ-DAG-11`). Never stored positionally.
    pub annotations: BTreeMap<NodeId, TopicId>,
}

impl Ownership {
    /// Home of a node, whether it is topology or an annotation.
    #[must_use]
    pub fn home_of(&self, node: &NodeId) -> Option<TopicId> {
        self.home
            .get(node)
            .or_else(|| self.annotations.get(node))
            .copied()
    }

    /// Topology members owned by `topic`, in stable id order.
    #[must_use]
    pub fn members(&self, topic: TopicId) -> BTreeSet<NodeId> {
        self.home
            .iter()
            .filter(|(_, home)| **home == topic)
            .map(|(node, _)| *node)
            .collect()
    }

    /// Number of topology nodes with a home.
    #[must_use]
    pub fn len(&self) -> usize {
        self.home.len()
    }

    /// Returns `true` when no topology node has a home.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.home.is_empty()
    }
}

/// A node the pass could not place under exactly one topic.
///
/// These are state defects, never user-input errors: a well-formed
/// [`SpaceState`] produces none. They are surfaced as data so `post` can refuse
/// and the invariant checker can name the offending node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipDefect {
    /// The node has no reachable parent home (a topology orphan).
    Unreachable { node_id: NodeId },
    /// The node's parents span topics and no `merge_homes` record breaks the
    /// tie, so rule 3 cannot apply (`REQ-DAG-04`).
    SplitWithoutMergeHome { node_id: NodeId },
    /// The same origin is listed by two topics (`REQ-DAG-01`).
    DuplicateOrigin { node_id: NodeId },
    /// An annotation's target is unknown or itself unplaced (`REQ-DAG-11`).
    DanglingAnnotation { node_id: NodeId },
}

/// The partition plus any nodes the pass could not place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolution {
    /// The derived partition.
    pub ownership: Ownership,
    /// Defects found while deriving it, in stable node order.
    pub defects: Vec<OwnershipDefect>,
}

impl Resolution {
    /// Returns `true` when the state is fully placeable.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.defects.is_empty()
    }
}

/// Derives the single-home partition: ONE pure pass, called by reads,
/// previews, carves, and startup checks (RFC 001 §3.2).
///
/// The rules are applied in a fixed order, each guarded by what the state
/// already claims:
///
/// 1. a node listed in a topic's `origins` belongs to that topic;
/// 2. a node whose parents all share one home belongs to that home;
/// 3. a node whose parents span topics continues through
///    `merge_homes[node]`'s home.
///
/// Nodes are visited in causal order (parents before children) with ties
/// broken by id, so the result cannot depend on insertion order.
/// Annotations are placed last, by their target's home (`REQ-DAG-11`), so a
/// ballot or reaction can never influence topology.
// r[impl req-dag-01]
// r[impl req-dag-02]
// r[impl req-dag-11+2]
#[must_use]
pub fn resolve(space: &SpaceState) -> Ownership {
    resolve_with_defects(space).ownership
}

/// [`resolve`] plus the defects it met, for startup invariant checks and for
/// carving, which must refuse before it mutates anything.
#[must_use]
pub fn resolve_with_defects(space: &SpaceState) -> Resolution {
    let mut defects = Vec::new();

    // Rule 1: explicit origins. Iteration is by topic id, so a duplicate
    // origin resolves to the lowest topic id deterministically.
    let mut home: BTreeMap<NodeId, TopicId> = BTreeMap::new();
    for (topic_id, topic) in &space.topics {
        for origin in &topic.origins {
            if home.insert(*origin, *topic_id).is_some() {
                defects.push(OwnershipDefect::DuplicateOrigin { node_id: *origin });
            }
        }
    }

    // Causal walk over topology only.
    let topology: BTreeMap<NodeId, &crate::state::NodeHeader> = space
        .nodes
        .iter()
        .filter(|(_, header)| !header.is_annotation())
        .map(|(id, header)| (*id, header))
        .collect();
    let mut pending: BTreeSet<NodeId> = topology
        .keys()
        .filter(|id| !home.contains_key(id))
        .copied()
        .collect();
    let mut dependents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    let mut remaining: BTreeMap<NodeId, usize> = BTreeMap::new();
    let mut ready: BTreeSet<NodeId> = BTreeSet::new();
    for &node_id in &pending {
        let mut unresolved = 0usize;
        let parents = &topology[&node_id].parents;
        for (idx, parent) in parents.iter().enumerate() {
            if parents[..idx].contains(parent) {
                continue;
            }
            if topology.contains_key(parent) && !home.contains_key(parent) {
                dependents.entry(*parent).or_default().push(node_id);
                unresolved += 1;
            }
        }
        if unresolved == 0 {
            ready.insert(node_id);
        } else {
            remaining.insert(node_id, unresolved);
        }
    }

    while let Some(node_id) = ready.pop_first() {
        pending.remove(&node_id);
        let header = topology[&node_id];
        match choose_home(space, node_id, &header.parents, &home) {
            Ok(topic) => {
                home.insert(node_id, topic);
                if let Some(children) = dependents.remove(&node_id) {
                    for child in children {
                        if let Some(count) = remaining.get_mut(&child) {
                            *count -= 1;
                            if *count == 0 {
                                ready.insert(child);
                            }
                        }
                    }
                }
            },
            Err(defect) => defects.push(defect),
        }
    }

    for node_id in pending {
        defects.push(OwnershipDefect::Unreachable { node_id });
    }

    // `REQ-DAG-11`: annotations ride their target's home, never their parents.
    let mut annotations = BTreeMap::new();
    for (node_id, header) in &space.nodes {
        if !header.is_annotation() {
            continue;
        }
        match header.target.and_then(|target| home.get(&target).copied()) {
            Some(topic) => {
                annotations.insert(*node_id, topic);
            },
            None => defects.push(OwnershipDefect::DanglingAnnotation { node_id: *node_id }),
        }
    }

    let ownership = Ownership { home, annotations };
    Resolution { ownership, defects }
}

/// Extends an already-resolved partition with one node just appended to
/// `space`, returning its home.
///
/// Only for a node that is not an origin and has no children yet: appending
/// such a node moves no other node's home, so `resolve(space)` would return
/// `ownership` plus exactly this entry. The rules are [`resolve`]'s own (the
/// node waits for every topology parent, then `choose_home`), so there is still
/// one definition of the partition (AGENTS.md rule 2).
pub(crate) fn extend(
    ownership: &mut Ownership,
    space: &SpaceState,
    node: NodeId,
) -> Option<TopicId> {
    let header = space.nodes.get(&node)?;
    let waiting = header.parents.iter().any(|parent| {
        !ownership.home.contains_key(parent)
            && space.nodes.get(parent).is_some_and(|p| !p.is_annotation())
    });
    if waiting {
        return None;
    }
    let topic = choose_home(space, node, &header.parents, &ownership.home).ok()?;
    ownership.home.insert(node, topic);
    Some(topic)
}

/// Applies rules 2 and 3 to one non-origin node.
///
/// A parent that is not topology (an annotation, or a node of another fork
/// space) contributes no home, exactly as §3.2 implies: only a parent's home
/// can be inherited.
// r[impl req-dag-04]
fn choose_home(
    space: &SpaceState,
    node_id: NodeId,
    parents: &[NodeId],
    home: &BTreeMap<NodeId, TopicId>,
) -> Result<TopicId, OwnershipDefect> {
    let homes: BTreeSet<TopicId> = parents
        .iter()
        .filter_map(|parent| home.get(parent).copied())
        .collect();
    match homes.len() {
        0 => Err(OwnershipDefect::Unreachable { node_id }),
        1 => Ok(homes.into_iter().next().expect("exactly one home")),
        _ => space
            .merge_homes
            .get(&node_id)
            .and_then(|parent| home.get(parent).copied())
            .ok_or(OwnershipDefect::SplitWithoutMergeHome { node_id }),
    }
}

/// The one topic every parent lives in, which is where a reply to them lands
/// (RFC 001 §2.4) and so the topic its author needs a capability in (RFC 005 §2.1).
///
/// `None` for a root, for a parent with no home, and for parents that span topics.
/// `home_of` reads a partition [`resolve`] produced.
#[must_use]
pub fn shared_home(
    parents: &[NodeId],
    home_of: impl Fn(&NodeId) -> Option<TopicId>,
) -> Option<TopicId> {
    let (first, rest) = parents.split_first()?;
    let home = home_of(first)?;
    rest.iter()
        .all(|parent| home_of(parent) == Some(home))
        .then_some(home)
}

/// `leaves` must equal the nodes owned by the topic with no in-topic child
/// (`REQ-DAG-03`).
#[must_use]
pub fn leaves_for(ownership: &Ownership, topic: TopicId, space: &SpaceState) -> BTreeSet<NodeId> {
    let members = ownership.members(topic);
    let mut leaves = members.clone();
    for (node_id, header) in &space.nodes {
        if header.is_annotation() || !members.contains(node_id) {
            continue;
        }
        for parent in &header.parents {
            if members.contains(parent) {
                leaves.remove(parent);
            }
        }
    }
    leaves
}

/// Recomputes every topic's `leaves` from the current partition.
///
/// `origins` is preserved (it is the input to the pass, not its output);
/// `leaves` is recomputed so `REQ-DAG-03` holds by construction after any
/// mutation.
///
/// A healed node set arrives without a naming op to hang the placement off —
/// replaying an already-applied log changes nothing — so a Hub that merges nodes
/// from a client cache calls this to place them. It is the same pass a live write
/// runs, not a second definition of ownership (AGENTS.md rule 2).
// r[impl req-dag-03]
pub fn rebalance(space: &mut SpaceState) {
    let ownership = resolve(space);
    let ids: Vec<TopicId> = space.topics.keys().copied().collect();
    for topic_id in ids {
        let leaves = leaves_for(&ownership, topic_id, space);
        if let Some(topic) = space.topics.get_mut(&topic_id) {
            topic.leaves = leaves.into();
        }
    }
}

/// Returns `true` when a topic is top-level: its `original_origin` is a
/// parentless root (RFC 001 §3.1), which stays true after its runs move away.
///
/// Derived from `original_origin` rather than `origins`, so an emptied
/// top-level topic that later accepts a fresh root is still top-level.
#[must_use]
pub fn is_top_level(space: &SpaceState, topic_id: TopicId) -> bool {
    space
        .topics
        .get(&topic_id)
        .is_some_and(|topic| is_parentless(space, topic.original_origin))
}

/// Returns `true` when `node` is a topology root with no parents (RFC 001 §2.4).
///
/// This is the single predicate behind "top-level" (§3.1) and behind the
/// `ParentlessRoot` carve refusal (§3.3/§3.5), so the two can never disagree
/// about which node would forge a top-level topic.
#[must_use]
pub fn is_parentless(space: &SpaceState, node: NodeId) -> bool {
    space
        .nodes
        .get(&node)
        .is_some_and(|header| !header.is_annotation() && header.parents.is_empty())
}

/// Returns `true` when `topic` begins at `node`.
#[must_use]
pub fn is_origin(topic: &TopicRow, node: &NodeId) -> bool {
    topic.origins.contains(node)
}
