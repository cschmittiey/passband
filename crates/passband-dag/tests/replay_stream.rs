//! A Space's stream interleaves authored nodes and naming ops, and both halves
//! take part of the same `seq` counter (`dag_nodes.seq` and `space_events.seq`
//! are minted by one `next_seq`). So "replay in space seq order" is not only a
//! property of the op log: a node and the op that carves its parent are ordered
//! relative to *each other*, and applying all nodes before all ops is a
//! different partition from what everyone saw live (RFC 001 §3.6, `REQ-DAG-13`).
//!
//! The counterexample is the owner's addition to #131:
//!
//! ```text
//! seq 1  root a
//! seq 2  CreateTopic(a) -> general
//! seq 3  reply x -> a
//! seq 4  reply m -> a
//! seq 5  Name(tops=[m]) -> c
//! seq 6  reply q -> [m, x], continuing through x
//! ```
//!
//! Live, `q` is posted after `m` left `general`, so it merges into `general` with
//! anchor `x`. Rebuild the same stream with every node already present and the
//! carve's descendant closure takes `q` down with `m`, silently: nothing is
//! skipped and no defect is reported.

mod common;

use common::*;
use passband_dag::{
    NodeHeader, PostTarget, SpaceState, StreamStep, post, replay_seq, replay_stream,
};
use passband_proto::{
    LensKind, NamingOpKind, NodeKind, PrincipalId, Signature, SignedNamingOp, SpaceId, TopicId,
};

fn sign(at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0u8; 32].into(),
        space_id: SpaceId([0x11; 32]),
        actor: PrincipalId([0x09; 32]),
        device_seq: 1,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0x22; 64]),
    };
    record.op_id = record.compute_op_id().into();
    record
}

/// A reply step: seated by its parents' homes at its own stream position.
fn reply_step(id: u8, parents: &[u8], at_ms: i64) -> StreamStep {
    StreamStep::node(NodeHeader::topology(
        nid(id),
        parents.iter().map(|p| nid(*p)).collect(),
        NodeKind::Message,
        at_ms,
    ))
}

fn create_topic(topic_id: TopicId, root: u8, slug: &str) -> SignedNamingOp {
    sign(
        1_000,
        NamingOpKind::CreateTopic {
            topic_id,
            root: nid(root),
            slug: slug.to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// `Name(tops=[m]) -> c`, stamped after the replies it carves.
fn carve() -> SignedNamingOp {
    sign(
        1_300,
        NamingOpKind::Name {
            topic_id: tid(3),
            tops: vec![nid(3)],
            slug: "c".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// The owner's stream, in the order the Hub sequenced it.
fn owner_stream() -> Vec<StreamStep> {
    vec![
        // A root is Layer 1 until its signed `CreateTopic` seats it: a Hub writes
        // the node event before the op in one transaction.
        reply_step(1, &[], 1_000),
        StreamStep::naming(create_topic(tid(1), 1, "general")),
        reply_step(2, &[1], 1_100),
        reply_step(3, &[1], 1_200),
        StreamStep::naming(carve()),
        // Authored *after* the carve. `x` is still in `general`, so `q`
        // continues through it.
        StreamStep::merge(
            NodeHeader::topology(nid(4), vec![nid(3), nid(2)], NodeKind::Message, 1_400),
            nid(2),
        ),
    ]
}

// r[verify req-dag-13]
#[test]
fn nodes_and_ops_replay_in_their_shared_stream_order() {
    let general = tid(1);
    let mut live = SpaceState::new();

    let report = replay_stream(&mut live, &owner_stream());

    assert_eq!(report.nodes_applied, 4, "{report:?}");
    assert_eq!(report.applied_ops.len(), 2, "{report:?}");
    assert!(report.skipped.is_empty(), "{report:?}");
    assert!(report.refused.is_empty(), "{report:?}");

    // Live: `q` was seated in `general` after `m` had already left it.
    let home = passband_dag::ownership::resolve(&live);
    assert_eq!(
        home.home_of(&nid(4)),
        Some(general),
        "q stays in the room it was posted into"
    );
    assert_eq!(
        live.merge_homes.get(&nid(4)),
        Some(&nid(2)),
        "q's split anchor is the parent still in general"
    );
    assert_eq!(home.home_of(&nid(3)), Some(tid(3)), "m moved to c");
    assert_eq!(home.home_of(&nid(2)), Some(general), "x stayed in general");
}

// r[verify req-dag-13]
#[test]
fn applying_every_node_first_is_a_different_partition() {
    // The same op, over a state where the whole node set is already present.
    // That is what a Hub rebuild did before #131: the stored nodes, then the op
    // log. Here the carve's descendant closure takes `q` with `m`, and no op is
    // skipped to say so — the silent divergence #131 reports.
    let general = tid(1);
    let mut nodes_first = SpaceState::new();
    post(
        &mut nodes_first,
        NodeHeader::topology(nid(1), vec![], NodeKind::Message, 1_000),
        PostTarget::NewTopic {
            topic_id: general,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("seed root");
    for (id, parents) in [(2u8, &[1u8][..]), (3, &[1][..]), (4, &[3, 2][..])] {
        post(
            &mut nodes_first,
            NodeHeader::topology(
                nid(id),
                parents.iter().map(|p| nid(*p)).collect(),
                NodeKind::Message,
                1_000 + i64::from(id),
            ),
            PostTarget::Topic(general),
        )
        .expect("reply into general");
    }

    let report = replay_seq(&mut nodes_first, std::slice::from_ref(&carve())).expect("op replay");
    assert!(report.skipped.is_empty(), "{report:?}");

    let home = passband_dag::ownership::resolve(&nodes_first);
    assert_eq!(
        home.home_of(&nid(4)),
        Some(tid(3)),
        "with q already present the carve's closure drags it into c"
    );
}

// r[verify req-dag-13]
#[test]
fn replaying_a_stream_twice_changes_nothing() {
    let mut state = SpaceState::new();

    let stream = owner_stream();
    let first = replay_stream(&mut state, &stream);
    let once = state.to_layer2();
    let second = replay_stream(&mut state, &stream);

    assert_eq!(
        state.to_layer2(),
        once,
        "the same stream twice changes nothing"
    );
    assert_eq!(second.nodes_applied, 0, "no node is re-posted: {second:?}");
    assert!(
        second.refused.is_empty(),
        "and nothing is refused on a replay: {second:?}"
    );
    // An op whose postcondition already holds replays as applied rather than
    // skipped, which is `replay_seq`'s rule too (its pre-check recognises its
    // own effect). What must not change is the partition above.
    assert_eq!(
        second.applied_ops, first.applied_ops,
        "the op log replays to the same applied set: {second:?}"
    );
}

/// Applies `steps` one at a time the way live admission does: every reply goes
/// through `post` at its own position. This is the oracle for the replay's
/// shortcut for plain replies, which skips `post`'s per-node `resolve`.
fn admit_one_by_one(steps: &[StreamStep]) -> (SpaceState, Vec<passband_proto::NodeId>) {
    let mut live = SpaceState::new();
    let mut deferred = Vec::new();
    for step in steps {
        match step {
            StreamStep::Node {
                header,
                merge_anchor,
            } => {
                if header.parents.is_empty() {
                    live.nodes.insert(header.node_id, header.clone());
                    continue;
                }
                let target = match merge_anchor {
                    Some(anchor) => passband_dag::ownership::resolve(&live).home_of(anchor),
                    None => passband_dag::placement_of(&live, &header.parents).ok(),
                };
                match target {
                    Some(topic) => {
                        post(&mut live, header.clone(), PostTarget::Topic(topic))
                            .expect("a live reply is admitted");
                    },
                    None => {
                        live.nodes.insert(header.node_id, header.clone());
                        deferred.push(header.node_id);
                    },
                }
            },
            StreamStep::Naming(op) => {
                let report = replay_seq(&mut live, std::slice::from_ref(op.as_ref()))
                    .expect("the op replays");
                assert!(report.skipped.is_empty(), "{report:?}");
            },
        }
    }
    (live, deferred)
}

// r[verify req-dag-13]
#[test]
fn the_plain_reply_shortcut_matches_post_by_post_admission() {
    // Single-parent replies, a same-topic merge, a carve, an anchored
    // cross-topic merge after it, replies into the carved topic, and a run
    // deferred until the `CreateTopic` that seats its root.
    let steps = vec![
        reply_step(1, &[], 1_000),
        StreamStep::naming(create_topic(tid(1), 1, "general")),
        reply_step(2, &[1], 1_100),
        reply_step(3, &[1], 1_200),
        reply_step(5, &[2], 1_210),
        reply_step(6, &[2, 5], 1_220),
        reply_step(7, &[3], 1_230),
        StreamStep::naming(carve()),
        StreamStep::merge(
            NodeHeader::topology(nid(4), vec![nid(3), nid(2)], NodeKind::Message, 1_400),
            nid(2),
        ),
        reply_step(8, &[4], 1_500),
        reply_step(9, &[7], 1_510),
        reply_step(10, &[6, 8], 1_520),
        reply_step(20, &[], 1_600),
        reply_step(21, &[20], 1_610),
        reply_step(22, &[21], 1_620),
        StreamStep::naming(create_topic(tid(2), 20, "side")),
        reply_step(23, &[22], 1_700),
    ];
    let (expected, deferred) = admit_one_by_one(&steps);
    let mut replayed = SpaceState::new();
    let (report, _) = passband_dag::stream::replay_healed_stream(&mut replayed, &steps, |_, _| {});
    assert!(report.refused.is_empty(), "{report:?}");
    assert_eq!(
        report.deferred, deferred,
        "the same replies wait for a home"
    );
    assert_eq!(
        replayed, expected,
        "the shortcut must leave exactly the state post-by-post admission does, leaves included"
    );
    assert!(!expected.topics[&tid(1)].leaves.is_empty());
}
