//! The six naming and authoring operations (RFC 001 §3.3): `Post`, `Preview`,
//! `Name`, `Move`, `Rename`, `Unname`.
//!
//! Every operation is a pure function over `(&mut SpaceState, ...)`: no I/O, no
//! globals, no clock reads. `Post` appends one Layer 1 header; the rest mutate
//! references only and are fully reversible (`REQ-DAG-06`).

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{
    LensKind, MAX_PARENTS, MoveEntry, NamingOpKind, NodeId, NodeKind, PrincipalId, RefusalCode,
    SignedNamingOp, TopicId,
};

use crate::carve::{self, CarvePlan};
use crate::ownership::{self, Ownership, resolve};
use crate::state::{NodeHeader, OpContext, SpaceState, new_topic};

/// Where a `Post` attaches: an existing topic, or a brand-new top-level one
/// (RFC 001 §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostTarget {
    /// Append into an existing topic (a reply, or a fresh root after a move).
    Topic(TopicId),
    /// Open a new top-level topic with this root (the only way to create one).
    NewTopic {
        /// Actor-chosen UUIDv7, never minted here.
        topic_id: TopicId,
        /// Human-readable slug; must not collide.
        slug: String,
        /// Presentation lens the new topic opens with.
        default_lens: LensKind,
    },
}

/// Appends one authored node into Layer 1 and seats it in exactly one topic
/// (RFC 001 §2.4–§2.5, §3.3).
///
/// A reply attaches to the home its parents share; a merge reply records
/// `merge_homes` as the first parent in `parents` order that the target topic
/// owns. A root opens a new top-level topic or refills an emptied one
/// (`EmptyParentsOnNonEmptyTopic`).
///
/// Detached annotations (`Edit`/`Redact`/`Reaction`/`Vote`) are accepted with
/// empty parents and a valid target, and are never seated in `origins`,
/// `leaves`, or `merge_homes` (`REQ-DAG-11`). A `Vote` must target a
/// `Proposal`.
///
/// # Errors
/// `UnknownNode`, `UnknownTopic`, `EmptyParentsOnNonEmptyTopic`,
/// `UnattachedReply`, `DuplicateSlug`, or `NonceReuse`.
// r[impl req-dag-11+2]
// r[impl req-dag-14]
pub fn post(
    space: &mut SpaceState,
    node: NodeHeader,
    target: PostTarget,
) -> Result<NodeId, RefusalCode> {
    if let Some(existing) = space.nodes.get(&node.node_id) {
        // Content addressing makes a second insert of the same id a replay of
        // work already recorded (RFC 003 §2.3 nonce rule).
        return Err(RefusalCode::NonceReuse {
            existing: existing.node_id,
        });
    }

    if node.is_annotation() {
        post_annotation(space, node)
    } else {
        post_topology(space, node, target)
    }
}

/// Places a detached annotation by its target's home (RFC 001 §2.3).
fn post_annotation(space: &mut SpaceState, node: NodeHeader) -> Result<NodeId, RefusalCode> {
    let Some(target) = node.target else {
        return Err(RefusalCode::UnknownNode {
            node_id: node.node_id,
        });
    };
    if !node.parents.is_empty() {
        // Detached annotations never join the run topology.
        return Err(RefusalCode::DisconnectedRun);
    }
    let Some(target_header) = space.nodes.get(&target) else {
        return Err(RefusalCode::UnknownNode { node_id: target });
    };
    if target_header.is_annotation() {
        return Err(RefusalCode::UnknownNode { node_id: target });
    }
    if node.kind == NodeKind::Vote && target_header.kind != NodeKind::Proposal {
        // Hundreds of ballots must never enter the carve topology.
        return Err(RefusalCode::UnknownNode { node_id: target });
    }
    let ownership = resolve(space);
    if ownership.home_of(&target).is_none() {
        return Err(RefusalCode::UnknownNode { node_id: target });
    }
    let node_id = node.node_id;
    space.nodes.insert(node_id, node);
    Ok(node_id)
}

/// Places an ordinary node: root, reply, or merge (RFC 001 §2.4).
fn post_topology(
    space: &mut SpaceState,
    node: NodeHeader,
    target: PostTarget,
) -> Result<NodeId, RefusalCode> {
    if node.target.is_some() {
        // A non-annotation kind with a target is a decoder error, re-checked.
        return Err(RefusalCode::DisconnectedRun);
    }
    if node.parents.len() > MAX_PARENTS {
        return Err(RefusalCode::DisconnectedRun);
    }
    let unique: BTreeSet<NodeId> = node.parents.iter().copied().collect();
    if unique.len() != node.parents.len() {
        return Err(RefusalCode::DisconnectedRun);
    }
    for parent in &node.parents {
        if !space.is_topology(parent) {
            return Err(RefusalCode::UnknownNode { node_id: *parent });
        }
    }

    let node_id = node.node_id;
    let mut merge_parent: Option<NodeId> = None;

    if node.parents.is_empty() {
        // A root needs a topic with no active frontier (§2.4).
        let topic_id = match &target {
            PostTarget::NewTopic { topic_id, slug, .. } => {
                if space.topics.contains_key(topic_id) {
                    return Err(RefusalCode::DuplicateSlug { slug: slug.clone() });
                }
                ensure_slug_free(space, None, slug)?;
                let lens = match &target {
                    PostTarget::NewTopic { default_lens, .. } => *default_lens,
                    PostTarget::Topic(_) => LensKind::Stream,
                };
                let mut topic = new_topic(*topic_id, slug.clone(), lens, node_id);
                topic.origins.insert(node_id);
                space.topics.insert(*topic_id, topic);
                *topic_id
            },
            PostTarget::Topic(topic_id) => {
                let Some(topic) = space.topics.get(topic_id) else {
                    return Err(RefusalCode::UnknownTopic {
                        topic_id: *topic_id,
                    });
                };
                if !topic.leaves.is_empty() {
                    return Err(RefusalCode::EmptyParentsOnNonEmptyTopic {
                        topic_id: *topic_id,
                    });
                }
                *topic_id
            },
        };
        space.nodes.insert(node_id, node);
        if let Some(topic) = space.topics.get_mut(&topic_id) {
            topic.origins.insert(node_id);
        }
        ownership::rebalance(space);
        return Ok(node_id);
    }

    let ownership = resolve(space);
    let parent_homes: BTreeSet<TopicId> = node
        .parents
        .iter()
        .filter_map(|parent| ownership.home.get(parent).copied())
        .collect();
    for parent in &node.parents {
        if !ownership.home.contains_key(parent) {
            return Err(RefusalCode::UnknownNode { node_id: *parent });
        }
    }

    let target_topic = match &target {
        PostTarget::Topic(topic_id) => {
            if !space.topics.contains_key(topic_id) {
                return Err(RefusalCode::UnknownTopic {
                    topic_id: *topic_id,
                });
            }
            Some(*topic_id)
        },
        // An existing topic cannot be opened by a reply; only roots do that.
        PostTarget::NewTopic { .. } => {
            return Err(RefusalCode::UnattachedReply {
                suggested_topic: None,
            });
        },
    };

    if let Some(topic_id) = target_topic {
        if parent_homes.len() == 1 && !parent_homes.contains(&topic_id) {
            return Err(RefusalCode::UnattachedReply {
                suggested_topic: parent_homes.iter().next().copied(),
            });
        }
        if parent_homes.len() > 1 {
            let owned: Vec<NodeId> = node
                .parents
                .iter()
                .copied()
                .filter(|parent| ownership.home.get(parent) == Some(&topic_id))
                .collect();
            let Some(first) = owned.first() else {
                return Err(RefusalCode::UnattachedReply {
                    suggested_topic: None,
                });
            };
            merge_parent = Some(*first);
        }
    }

    space.nodes.insert(node_id, node);
    if let Some(parent) = merge_parent {
        space.merge_homes.insert(node_id, parent);
    }
    ownership::rebalance(space);
    Ok(node_id)
}

/// Opens a topic with a root (RFC 001 §2.4, `CreateTopic` in §3.6).
///
/// This is the one implementation of the op: a live `CreateTopic` and a
/// replayed one both run it, so a client that opens a topic and a Mirror that
/// replays the signed record cannot derive different Layer 2 rows
/// (`REQ-DAG-13`).
///
/// `topic_id` and `slug` are the actor's; the id is UUIDv7 by the wire rule
/// (`SignedNamingOp::validate`) and this function does not re-check that — the
/// caller has already decoded or checked it.
///
/// # Errors
/// `DuplicateSlug` when `topic_id` is already taken (the id is the actor's
/// claim, so a second op naming it is a different claim, not a replay) or
/// another topic in the Space already holds `slug`; `UnknownNode` when `root`
/// is not a topology node (unknown, or an annotation, which can never open a
/// topic — `REQ-DAG-11`).
// r[impl req-dag-13]
pub fn create_topic(
    space: &mut SpaceState,
    topic_id: TopicId,
    root: NodeId,
    slug: &str,
    lens: LensKind,
) -> Result<TopicId, RefusalCode> {
    if space.topics.contains_key(&topic_id) {
        return Err(RefusalCode::DuplicateSlug {
            slug: slug.to_owned(),
        });
    }
    if !space.is_topology(&root) {
        return Err(RefusalCode::UnknownNode { node_id: root });
    }
    // A Hub stores `(space, slug)` uniquely, so an op the Hub would refuse must
    // not be applied locally: that is the divergence replay exists to prevent.
    ensure_slug_free(space, None, slug)?;
    let mut topic = new_topic(topic_id, slug.to_owned(), lens, root);
    topic.origins.insert(root);
    space.topics.insert(topic_id, topic);
    ownership::rebalance(space);
    Ok(topic_id)
}

/// Whether `op` is the `CreateTopic` that belongs to its author's own new root, so
/// that `Post` covers it (RFC 001 §2.4). Any other `CreateTopic` costs `NameTopic`.
///
/// A root that already lives in another topic does not qualify. [`create_topic`]
/// would seat it a second time, and `Post` must not undo a `Move`.
///
/// `space` holds the root and not yet the op, and `homes` is its [`resolve`]d
/// partition. `author_of` is the root's verified author.
// r[impl req-dag-13]
#[must_use]
pub fn opens_own_root(
    space: &SpaceState,
    homes: &Ownership,
    op: &SignedNamingOp,
    author_of: impl FnOnce(&NodeId) -> Option<PrincipalId>,
) -> bool {
    let NamingOpKind::CreateTopic { topic_id, root, .. } = &op.op else {
        return false;
    };
    op.proposal_ref.is_none()
        && author_of(root) == Some(op.actor)
        && space.is_topology(root)
        && space.nodes[root].parents.is_empty()
        // A repeat of the op that opened the topic changes nothing.
        && homes.home_of(root).is_none_or(|home| home == *topic_id)
}

/// Carves `tops` into a brand-new topic (RFC 001 §3.3, `REQ-DAG-06`/`07`).
///
/// Refuses a carve that would take an entire topic (`WholeTopic`); transfers
/// the carved frontier, records a move-ledger row, and atomically records
/// every split parent the carve created (`REQ-DAG-10`).
///
/// # Errors
/// Every carve refusal plus `WholeTopic` and `DuplicateSlug`.
// r[impl req-dag-06]
// r[impl req-dag-10+2]
pub fn name(
    space: &mut SpaceState,
    tops: &[NodeId],
    slug: &str,
    lens: LensKind,
    ctx: OpContext,
    topic_id: TopicId,
) -> Result<TopicId, RefusalCode> {
    // Preview first: graph-derived refusals (including `WholeTopic`) must win
    // over slug/topic-id ones so `Preview` and `Name` agree (`REQ-DAG-07`).
    let plan = carve::preview(space, tops)?;
    let before = resolve(space);
    ensure_slug_free(space, None, slug)?;
    if space.topics.contains_key(&topic_id) {
        return Err(RefusalCode::DuplicateSlug {
            slug: slug.to_owned(),
        });
    }

    let mut topic = new_topic(topic_id, slug.to_owned(), lens, plan.run_root);
    topic.origins.insert(plan.run_root);
    space.topics.insert(topic_id, topic);

    finish_carve(space, &plan, &before, topic_id, ctx, true);
    Ok(topic_id)
}

/// Relocates a carved run into an existing topic (RFC 001 §3.3).
///
/// Adds `run_root` as an origin only when it does not already continue through
/// a parent the destination owns, which keeps `Move` + reverse-`Move`
/// lossless. Moving a carved source topic's last run deletes that topic; an
/// emptied top-level topic always survives.
///
/// # Errors
/// Every carve refusal plus `UnknownTopic`.
// r[impl req-dag-06]
// r[impl req-dag-10+2]
pub fn move_run(
    space: &mut SpaceState,
    tops: &[NodeId],
    dest: TopicId,
    ctx: OpContext,
) -> Result<(), RefusalCode> {
    if !space.topics.contains_key(&dest) {
        return Err(RefusalCode::UnknownTopic { topic_id: dest });
    }
    let plan = carve::solve(space, tops)?;
    if dest == plan.home {
        // Already home: nothing to move, nothing to record.
        return Ok(());
    }
    let before = resolve(space);
    finish_carve(space, &plan, &before, dest, ctx, false);

    // A carved source that lost its last node is consumed; a top-level one
    // keeps its identity, slug, and subscriptions (RFC 001 §3.3).
    let emptied = resolve(space).members(plan.home).is_empty();
    if emptied && !ownership::is_top_level(space, plan.home) {
        space.topics.remove(&plan.home);
        space
            .move_ledger
            .retain(|entry| entry.from_topic != plan.home && entry.to_topic != plan.home);
        prune_merge_homes(space);
        ownership::rebalance(space);
    }
    Ok(())
}

/// Updates a topic's slug. Structurally unable to alter extent.
///
/// # Errors
/// `UnknownTopic`, `DuplicateSlug`.
pub fn rename(space: &mut SpaceState, topic: TopicId, slug: &str) -> Result<(), RefusalCode> {
    if !space.topics.contains_key(&topic) {
        return Err(RefusalCode::UnknownTopic { topic_id: topic });
    }
    ensure_slug_free(space, Some(topic), slug)?;
    if let Some(row) = space.topics.get_mut(&topic) {
        row.slug = slug.to_owned();
    }
    Ok(())
}

/// Where one origin's run returns to when its topic is dissolved, and whether
/// the destination must list it again as an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DissolveSeat {
    /// The topic the run returns to.
    pub destination: TopicId,
    /// Whether the destination must re-list this run root in `origins`.
    pub reseat: bool,
}

/// The one implementation of "where does each origin's run go on `Unname`"
/// (RFC 001 §3.3).
///
/// A run's destination is the topic it was carved *out of*: a multi-parent run
/// root records that seat in `merge_homes` (§3.4); any other — in particular a
/// reply `Move`d in, which has one parent and no anchor — records it only in
/// the ledger row that seated it, consulted before the `parents.first()`
/// fallback. The seat decision (`reseat`) says whether the destination lists
/// the run root as an origin again, because it arrived as an origin or because
/// none of its parents remain in the destination.
///
/// # Errors
/// `UnknownTopic`, `TopLevelTopic`, `UnknownNode`.
pub fn dissolve_destinations(
    space: &SpaceState,
    topic: TopicId,
) -> Result<BTreeMap<NodeId, DissolveSeat>, RefusalCode> {
    let Some(row) = space.topics.get(&topic) else {
        return Err(RefusalCode::UnknownTopic { topic_id: topic });
    };
    if ownership::is_top_level(space, topic) {
        return Err(RefusalCode::TopLevelTopic { topic_id: topic });
    }
    let before = resolve(space);
    let mut seats: BTreeMap<NodeId, DissolveSeat> = BTreeMap::new();
    for origin in &row.origins {
        let Some(header) = space.nodes.get(origin) else {
            return Err(RefusalCode::UnknownNode { node_id: *origin });
        };
        let anchor = space
            .merge_homes
            .get(origin)
            .copied()
            .filter(|parent| header.parents.contains(parent))
            .and_then(|parent| before.home.get(&parent).copied());
        let arrival = space.ledger_entry(origin).filter(|entry| {
            entry.to_topic == topic && space.topics.contains_key(&entry.from_topic)
        });
        let preferred = anchor
            .or_else(|| arrival.map(|entry| entry.from_topic))
            .or_else(|| {
                header
                    .parents
                    .first()
                    .and_then(|parent| before.home.get(parent).copied())
            });
        match preferred {
            Some(destination) if destination != topic => {
                let arrived_as_origin = arrival.is_some_and(|entry| entry.from_seat.is_none());
                let inherits = header
                    .parents
                    .iter()
                    .any(|parent| before.home.get(parent) == Some(&destination));
                seats.insert(
                    *origin,
                    DissolveSeat {
                        destination,
                        reseat: arrived_as_origin || !inherits,
                    },
                );
            },
            // A run with no parent home can only come from a top-level root,
            // which the check above already refused.
            _ => return Err(RefusalCode::TopLevelTopic { topic_id: topic }),
        }
    }
    Ok(seats)
}

/// Dissolves a carved topic back into the topic(s) its runs arrived from
/// (RFC 001 §3.3, `REQ-DAG-06`).
///
/// A run's destination is the topic it was carved *out of*, which is what
/// makes `Name` then `Unname` restore the partition. A run root that is a
/// multi-parent merge records that seat in its `merge_homes` anchor (§3.4);
/// any other run root — in particular a reply that was `Move`d into this topic
/// and so has no in-topic parent — has no anchor, because §3.1 scopes
/// `merge_homes` to multi-parent nodes, and `parents.first()` names the topic
/// its single parent lives in rather than the topic it arrived from. For those
/// the `move_ledger` row that seated the run is the record of the way home, so
/// it is consulted before the `parents.first()` fallback. A run root restored to
/// a topic that owns none of its parents is listed in that topic's `origins`
/// again, because that is how it was seated there in the first place (§3.2
/// rule 1).
///
/// Refuses a topic whose `original_origin` is a parentless root
/// (`TopLevelTopic`): a top-level topic is never dissolved by a ref op.
///
/// # Errors
/// `UnknownTopic`, `TopLevelTopic`.
// r[impl req-dag-06]
pub fn unname(space: &mut SpaceState, topic: TopicId) -> Result<(), RefusalCode> {
    let Some(row) = space.topics.get(&topic).cloned() else {
        return Err(RefusalCode::UnknownTopic { topic_id: topic });
    };
    if ownership::is_top_level(space, topic) {
        return Err(RefusalCode::TopLevelTopic { topic_id: topic });
    }
    let before = resolve(space);
    let seats = dissolve_destinations(space, topic)?;
    let run_destination: BTreeMap<NodeId, TopicId> = seats
        .iter()
        .map(|(origin, seat)| (*origin, seat.destination))
        .collect();
    // Run roots that must be listed in `origins` of their destination again,
    // because no parent connects them to it.
    let reseat: BTreeSet<NodeId> = seats
        .iter()
        .filter(|(_, seat)| seat.reseat)
        .map(|(origin, _)| *origin)
        .collect();

    // Every member follows the origin of its run, so a dissolve that fans out
    // to several homes still leaves each node with exactly one.
    let ownership = resolve(space);
    let members = ownership.members(topic);
    let mut moving: BTreeMap<NodeId, TopicId> = BTreeMap::new();
    for member in &members {
        if let Some(dest) = run_destination.get(member) {
            moving.insert(*member, *dest);
        }
    }
    for member in members.iter().filter(|node| !row.origins.contains(node)) {
        let mut cursor = *member;
        let mut steps = 0;
        while !row.origins.contains(&cursor) && steps <= members.len() {
            steps += 1;
            let Some(next) = space.nodes.get(&cursor).and_then(|header| {
                header
                    .parents
                    .iter()
                    .copied()
                    .find(|parent| members.contains(parent))
            }) else {
                break;
            };
            cursor = next;
        }
        if let Some(dest) = run_destination.get(&cursor).copied() {
            moving.insert(*member, dest);
        }
    }

    space.topics.remove(&topic);
    space
        .move_ledger
        .retain(|entry| entry.to_topic != topic && entry.from_topic != topic);
    carve::record_split_parents(space, &moving, &before);
    // Re-seat after split-parent recording, so a preserved anchor is decided
    // exactly as it was before this run root was listed again.
    for origin in reseat {
        if let Some(dest) = run_destination.get(&origin).copied() {
            if let Some(destination) = space.topics.get_mut(&dest) {
                destination.origins.insert(origin);
            }
        }
    }
    ownership::rebalance(space);
    Ok(())
}

/// Applies a carve to the partition: moves the origins, records split parents,
/// writes the ledger row, and rebalances frontiers.
///
/// This is the single mutation point for every carve, and it is only reachable
/// after the operation's checks have all passed — which is what makes every
/// refusal leave Layers 1 and 2 byte-identical (`REQ-DAG-08`).
// r[impl req-dag-08]
fn finish_carve(
    space: &mut SpaceState,
    plan: &CarvePlan,
    before: &Ownership,
    destination: TopicId,
    ctx: OpContext,
    fresh_topic: bool,
) {
    // The run leaves the source: drop any origin it held there.
    if let Some(source) = space.topics.get_mut(&plan.home) {
        for node in &plan.nodes {
            source.origins.remove(node);
        }
    }

    // The destination claims the run only where it does not already inherit it.
    let seat = space.nodes.get(&plan.run_root).and_then(|header| {
        header
            .parents
            .iter()
            .copied()
            .find(|parent| before.home.get(parent) == Some(&destination))
    });
    if seat.is_none() {
        if let Some(topic) = space.topics.get_mut(&destination) {
            topic.origins.insert(plan.run_root);
        }
    }
    ownership::rebalance(space);
    let moving: BTreeMap<NodeId, TopicId> =
        plan.nodes.iter().map(|node| (*node, destination)).collect();
    carve::record_split_parents(space, &moving, before);
    ownership::rebalance(space);

    let from_seat = space.nodes.get(&plan.run_root).and_then(|header| {
        header
            .parents
            .iter()
            .copied()
            .find(|parent| before.home.get(parent) == Some(&plan.home))
    });
    let node_ids: Vec<NodeId> = plan.nodes.iter().copied().collect();

    // A reverse move restores the original partition: it must not leave the
    // forward row behind as a stale ledger entry (`REQ-DAG-06`).
    let reversing = space.move_ledger.iter().any(|entry| {
        entry.run_root == plan.run_root
            && entry.from_topic == destination
            && entry.to_topic == plan.home
    });
    if reversing {
        space.drop_ledger_entry(&plan.run_root);
        return;
    }
    if !fresh_topic && seat.is_some() {
        // Rejoining by inheritance is not a move away: keep any existing row
        // that explains where this run came from.
        if let Some(previous) = space.ledger_entry(&plan.run_root).cloned() {
            if previous.to_topic == plan.home {
                space.record_ledger_entry(MoveEntry {
                    run_root: plan.run_root,
                    from_topic: previous.from_topic,
                    to_topic: destination,
                    from_seat: previous.from_seat,
                    to_seat: seat,
                    node_ids,
                    actor: ctx.actor,
                    moved_at_ms: ctx.at_ms,
                });
                return;
            }
        }
    }
    space.record_ledger_entry(MoveEntry {
        run_root: plan.run_root,
        from_topic: plan.home,
        to_topic: destination,
        from_seat,
        to_seat: seat,
        node_ids,
        actor: ctx.actor,
        moved_at_ms: ctx.at_ms,
    });
}

/// Drops split-parent records the partition no longer needs, and repairs any
/// whose target parent has left the node's home (`REQ-DAG-04`).
///
/// This is the write side of the invariant: a record exists exactly while a
/// multi-parent node's parents are split, and always names a parent the node
/// actually continues.
// r[impl req-dag-04]
pub(crate) fn prune_merge_homes(space: &mut SpaceState) {
    let ownership = resolve(space);
    space.merge_homes.retain(|node, parent| {
        let Some(header) = space.nodes.get(node) else {
            return false;
        };
        let homes: BTreeSet<TopicId> = header
            .parents
            .iter()
            .filter_map(|other| ownership.home.get(other).copied())
            .collect();
        if homes.len() < 2 {
            return false;
        }
        header.parents.contains(parent) && ownership.home.get(parent) == ownership.home.get(node)
    });
}

/// Refuses a slug another topic already holds (byte-exact comparison, RFC 001
/// OQ-DAG-6 stays open).
fn ensure_slug_free(
    space: &SpaceState,
    except: Option<TopicId>,
    slug: &str,
) -> Result<(), RefusalCode> {
    if space
        .topics
        .values()
        .any(|topic| topic.slug == slug && Some(topic.topic_id) != except)
    {
        return Err(RefusalCode::DuplicateSlug {
            slug: slug.to_owned(),
        });
    }
    Ok(())
}

/// Builds a UUIDv7 topic id from a millisecond timestamp plus caller-supplied
/// entropy, so the wire crate's v7 rule holds without this crate reading a
/// clock or a random source.
#[must_use]
pub fn new_topic_id(now_ms: i64, entropy: [u8; 10]) -> TopicId {
    let mut bytes = [0u8; 16];
    let millis = u64::try_from(now_ms).unwrap_or(0);
    bytes[0] = (millis >> 40) as u8;
    bytes[1] = (millis >> 32) as u8;
    bytes[2] = (millis >> 24) as u8;
    bytes[3] = (millis >> 16) as u8;
    bytes[4] = (millis >> 8) as u8;
    bytes[5] = millis as u8;
    bytes[6] = 0x70 | (entropy[0] & 0x0f);
    bytes[7] = entropy[1];
    bytes[8] = 0x80 | (entropy[2] & 0x3f);
    bytes[9..].copy_from_slice(&entropy[3..10]);
    TopicId::from_bytes(bytes)
}

/// The topic a non-root node belongs in, derived from its parents' homes
/// (RFC 001 §3.2 rules 1–2).
///
/// This is the whole rule behind `PostTarget::Topic` for a reply, and it is here
/// rather than in a caller because **it must not have two definitions**
/// (AGENTS.md rule 2): a live Post derives the topic it seats its node in, and a
/// replayed stream has to derive the same one at the same position, or a rebuild
/// places the node somewhere the Hub never did.
///
/// # Errors
/// `UnattachedReply` when the parents do not share exactly one home — a merge
/// has to state the continuing side, which is a client choice no signature
/// carries.
pub fn placement_of(space: &SpaceState, parents: &[NodeId]) -> Result<TopicId, RefusalCode> {
    let ownership = ownership::resolve(space);
    let homes: BTreeSet<TopicId> = parents
        .iter()
        .filter_map(|parent| ownership.home.get(parent).copied())
        .collect();
    match homes.len() {
        1 => Ok(homes.into_iter().next().expect("exactly one home")),
        _ => Err(RefusalCode::UnattachedReply {
            suggested_topic: None,
        }),
    }
}
