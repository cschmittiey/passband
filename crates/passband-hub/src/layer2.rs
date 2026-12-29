// SPDX-License-Identifier: AGPL-3.0-only

//! Live Layer 2 admission for a `Post` (RFC 001 §3.3, `REQ-DAG-13`).
//!
//! A live Post is not just an event: it seats its node in exactly one topic, and
//! that placement is *derived*, not carried on the wire. So the live path cannot
//! call `append_node` (Layer 1 only) — it would commit a message whose topic
//! never learns about it, and every later delta would describe a DAG the refs
//! disagree with.
//!
//! The derivation is the pure engine's, not a second implementation: this module
//! rebuilds a [`SpaceState`] from the store, replays the node through
//! [`passband_dag::ops::post`] exactly as replay does, and turns the difference
//! into the [`RefChanges`] that [`crate::store::append_post`] commits in the same
//! transaction and under the same Space lock as the node.
//!
//! Why diff the whole Layer 2 rather than "set the topics `post` touched":
//! `post` rebalances ownership, so a node seated in one topic can move *another*
//! topic's leaves. Diffing is the only way to be sure the committed rows are the
//! ones the pure engine would produce, which is what makes a live write and a
//! replayed write agree (`REQ-DAG-13`).
//!
//! # Roots
//!
//! A root (a Post with no parents) opens a topic, and RFC 001 §3.3 requires that
//! to travel with the author's signed `CreateTopic` in the same transaction.
//! [`admit_root`] takes both; [`admit`] refuses a root on its own.
//!
//! # What this slice deliberately refuses
//!
//! A reply whose parents span topics: the continuing side is a client choice that
//! `Frame` cannot express yet (#69, #88). The same goes for a fresh root into a
//! topic whose runs all moved away, which names an existing topic.

use passband_dag::{NodeHeader, PostTarget, SpaceState};
use passband_proto::{NamingOpKind, NodeId, NodeKind, RefusalCode, SignedNamingOp, TopicId};

use crate::store::RefChanges;

/// A `TopicId` used as an ignored argument. `post` dispatches annotations before
/// it looks at the target, so this never names a row.
const UNUSED_TOPIC: TopicId = TopicId::from_bytes([0u8; 16]);

/// Why a live Post could not be admitted into Layer 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostDenial {
    /// The pure engine refused the node (`UnknownNode`, `UnattachedReply`,
    /// `DuplicateSlug`, ...). Passed through verbatim so the client sees the
    /// same code a replay would have produced.
    Refused(RefusalCode),
    /// A root would open a topic, which needs the author's signed `CreateTopic`
    /// in the same transaction, and none (or not this root's) came with it.
    NeedsCreateTopic,
    /// The node would change topics in a way only a naming op may (a topic
    /// disappearing, or a move-ledger row).
    NotAPostChange,
}

impl From<PostDenial> for RefusalCode {
    fn from(denial: PostDenial) -> Self {
        match denial {
            PostDenial::Refused(code) => code,
            // There is no wire code for "send a CreateTopic" and none for "this
            // is a naming change" in v1 (#69). `DisconnectedRun` is what the
            // store already uses for "this frame cannot be applied as a Post",
            // and a client reads it as a refusal, never as partial success.
            PostDenial::NeedsCreateTopic | PostDenial::NotAPostChange => {
                RefusalCode::DisconnectedRun
            },
        }
    }
}

/// The admitted placement: the ref changes to commit with the node.
#[derive(Debug)]
pub struct Admission {
    pub refs: RefChanges,
}

/// Replays one node into a copy of `state` and returns the Layer 2 changes it
/// implies.
///
/// `state` is the Space as the store sees it *now*; the caller then commits
/// against the same cursor, so a concurrent write is refused rather than
/// silently merged ([`crate::store::append_post`] checks `plan.base`).
///
/// # Errors
/// [`PostDenial`] when the pure engine refuses the placement, or when the change
/// is one a Post may not make.
// r[impl req-dag-13]
pub fn admit(
    state: &SpaceState,
    node_id: NodeId,
    parents: Vec<NodeId>,
    kind: NodeKind,
    target: Option<NodeId>,
    authored_at_ms: i64,
) -> Result<Admission, PostDenial> {
    let mut after = state.clone();
    let (header, post_target) = if kind.is_annotation() {
        let Some(target) = target else {
            return Err(PostDenial::Refused(RefusalCode::UnknownNode { node_id }));
        };
        // Annotations are placed by their target's home and never touch refs;
        // `post` dispatches on `kind` before it reads the target.
        (
            NodeHeader::annotation(node_id, kind, target, authored_at_ms),
            PostTarget::Topic(UNUSED_TOPIC),
        )
    } else {
        let header = NodeHeader::topology(node_id, parents.clone(), kind, authored_at_ms);
        if parents.is_empty() {
            // A root opens a topic: that needs the signed CreateTopic.
            return Err(PostDenial::NeedsCreateTopic);
        }
        match shared_home(state, &parents) {
            Some(topic_id) => (header, PostTarget::Topic(topic_id)),
            // Every parent must agree on one home for a plain reply. A
            // multi-parent merge would need the client to name the continuing
            // side, which `Frame` cannot express yet, so it is refused rather
            // than guessed.
            None => {
                return Err(PostDenial::Refused(RefusalCode::UnattachedReply {
                    suggested_topic: None,
                }));
            },
        }
    };

    passband_dag::ops::post(&mut after, header, post_target).map_err(PostDenial::Refused)?;
    diff(state, &after, None)
}

/// [`admit`] for a root and the signed `CreateTopic` that opens its topic
/// (RFC 001 §2.4, §3.3).
///
/// Pure: the caller has verified both signatures and both capabilities.
///
/// # Errors
/// [`PostDenial::NeedsCreateTopic`] when `op` does not open a topic with this
/// root, or the engine's own refusal (`DuplicateSlug` for a taken name).
// r[impl req-dag-13]
pub fn admit_root(
    state: &SpaceState,
    node_id: NodeId,
    kind: NodeKind,
    authored_at_ms: i64,
    op: &SignedNamingOp,
) -> Result<Admission, PostDenial> {
    let NamingOpKind::CreateTopic {
        topic_id,
        root,
        slug,
        default_lens,
    } = &op.op
    else {
        return Err(PostDenial::NeedsCreateTopic);
    };
    if *root != node_id || kind.is_annotation() {
        return Err(PostDenial::NeedsCreateTopic);
    }
    let mut after = state.clone();
    passband_dag::ops::post(
        &mut after,
        NodeHeader::topology(node_id, Vec::new(), kind, authored_at_ms),
        PostTarget::NewTopic {
            topic_id: *topic_id,
            slug: slug.clone(),
            default_lens: *default_lens,
        },
    )
    .map_err(PostDenial::Refused)?;
    diff(state, &after, Some(*topic_id))
}

/// The single topic every parent already lives in, if they all share one.
fn shared_home(state: &SpaceState, parents: &[NodeId]) -> Option<TopicId> {
    let ownership = passband_dag::ownership::resolve(state);
    let mut home: Option<TopicId> = None;
    for parent in parents {
        let parent_home = ownership.home_of(parent)?;
        match home {
            None => home = Some(parent_home),
            Some(existing) if existing != parent_home => return None,
            Some(_) => {},
        }
    }
    home
}

/// The Layer 2 difference between two states, as the store's write set. `opened`
/// is the one topic a signed `CreateTopic` justifies.
fn diff(
    before: &SpaceState,
    after: &SpaceState,
    opened: Option<TopicId>,
) -> Result<Admission, PostDenial> {
    let mut refs = RefChanges::default();
    for (id, row) in &after.topics {
        match before.topics.get(id) {
            None if opened != Some(*id) => return Err(PostDenial::NeedsCreateTopic),
            Some(old) if old == row => {},
            _ => {
                refs.topics.insert(*id, Some(row.clone()));
            },
        }
    }
    if before
        .topics
        .keys()
        .any(|id| !after.topics.contains_key(id))
    {
        // A Post never dissolves a topic; `Unname` does.
        return Err(PostDenial::NotAPostChange);
    }
    if before.move_ledger != after.move_ledger {
        // A Post can neither add nor remove a ledger row; `Move` owns that.
        return Err(PostDenial::NotAPostChange);
    }
    for (node, parent) in &after.merge_homes {
        if before.merge_homes.get(node) != Some(parent) {
            refs.merge_homes.insert(*node, Some(*parent));
        }
    }
    for node in before.merge_homes.keys() {
        if !after.merge_homes.contains_key(node) {
            refs.merge_homes.insert(*node, None);
        }
    }
    Ok(Admission { refs })
}
