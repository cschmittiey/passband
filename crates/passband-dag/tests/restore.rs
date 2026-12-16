//! #134-7 / #134-10: the whole-topic-capable inverse planner.
//!
//! Every test starts from a real `SpaceState`, drives the forward operations
//! with the same functions replay uses, and then asks `plan_restore` for an
//! exact inverse. The planned sequence is replayed on a clone and the resulting
//! ownership partition, topic identity, and `original_origin` are asserted.

mod common;

use common::*;
use minicbor::bytes::ByteArray;
use passband_dag::carve::preview;
use passband_dag::ops::{create_topic, move_run, name, unname};
use passband_dag::ownership::resolve;
use passband_dag::restore::{RestorePlanError, RestoreRequest, RestoreRun, plan_restore};
use passband_dag::{OpContext, SpaceState, replay};
use passband_proto::{
    LensKind, NamingOpKind, NodeId, RefusalCode, Signature, SignedNamingOp, TopicId,
};

fn opctx() -> OpContext {
    ctx(9_000)
}

/// Applies a planned sequence to a clone of `space`.
fn apply_plan(state: &SpaceState, plan: &[NamingOpKind]) -> SpaceState {
    let mut out = state.clone();
    for op in plan {
        match op {
            NamingOpKind::CreateTopic {
                topic_id,
                root,
                slug,
                default_lens,
            } => {
                create_topic(&mut out, *topic_id, *root, slug, *default_lens)
                    .expect("planned create");
            },
            NamingOpKind::Name {
                topic_id,
                tops,
                slug,
                default_lens,
            } => {
                name(&mut out, tops, slug, *default_lens, opctx(), *topic_id)
                    .expect("planned name");
            },
            NamingOpKind::Move { tops, dest_topic } => {
                move_run(&mut out, tops, *dest_topic, opctx()).expect("planned move");
            },
            NamingOpKind::Rename { topic_id, slug } => {
                passband_dag::rename(&mut out, *topic_id, slug).expect("planned rename");
            },
            NamingOpKind::Unname { topic_id } => {
                unname(&mut out, *topic_id).expect("planned unname");
            },
        }
    }
    out
}

/// Signs a naming op the way the live engine does, so the planned sequence can
/// be checked through `replay` as well.
fn signed(prev: Option<[u8; 32]>, at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: ByteArray::from([0u8; 32]),
        space_id: passband_proto::SpaceId([0x11; 32]),
        actor: passband_proto::PrincipalId([0x09; 32]),
        device_seq: 1,
        prev_op_id: prev.map(ByteArray::from),
        authored_at_ms: at_ms,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0x22; 64]),
    };
    record.op_id = ByteArray::from(record.compute_op_id());
    record
}

fn run(destination: TopicId, tops: &[NodeId], expected: &[NodeId]) -> RestoreRun {
    RestoreRun {
        tops: tops.to_vec(),
        destination,
        expected_nodes: expected.iter().copied().collect(),
    }
}

// r[related req-dag-06]
#[test]
fn restores_a_consumed_carved_topic_whose_destination_is_exactly_the_moved_run() {
    // #134-7: a carved topic A moved whole into an EMPTY top-level topic B.
    // B then owns exactly the moved run, so `preview` answers `WholeTopic` and
    // the old Undo (which required `preview_carve` to plan a Name) refused.
    let (mut space, general, b) = two_topics();
    // Empty B first, so the moved run is the whole of B afterwards.
    move_run(&mut space, &[nid(50)], general, opctx()).expect("empty b");
    assert!(resolve(&space).members(b).is_empty());

    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);

    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    // Move all of A into the empty top-level B. A is consumed.
    move_run(&mut space, &[nid(2)], b, opctx()).expect("move whole a into b");
    assert!(
        !space.topics.contains_key(&a),
        "the carved source was consumed"
    );
    assert_eq!(
        preview(&space, &[nid(2)]),
        Err(RefusalCode::WholeTopic { topic_id: b })
    );

    let before_owns = resolve(&space);
    let request = RestoreRequest {
        topic_id: a,
        slug: "a".to_owned(),
        lens: LensKind::Stream,
        original_origin: Some(nid(2)),
        runs: vec![run(b, &[nid(2)], &[nid(2), nid(3)])],
        expected_nodes: [nid(2), nid(3)].into_iter().collect(),
    };
    let plan = plan_restore(&space, &request).expect("a legal inverse exists");
    let mut expected = before_owns.home.clone();
    expected.insert(nid(2), a);
    expected.insert(nid(3), a);
    assert_eq!(plan.expected_homes, expected);

    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&a), "exact topic id restored");
    assert_eq!(after.topics[&a].slug, "a");
    assert_eq!(after.topics[&a].original_origin, nid(2));
    assert_eq!(resolve(&after).home.get(&nid(2)), Some(&a));
    assert_eq!(resolve(&after).home.get(&nid(3)), Some(&a));
    assert!(
        after.topics.contains_key(&b),
        "the emptied top-level destination survives"
    );

    // The planned sequence replays identically from its signed log.
    let mut log = Vec::new();
    let mut prev = None;
    for (index, op) in plan.ops.iter().enumerate() {
        let record = signed(prev, 9_000 + index as i64, op.clone());
        prev = Some(*record.op_id);
        log.push(record);
    }
    let mut replayed = space.clone();
    let report = replay(&mut replayed, &log).expect("replay");
    assert_eq!(
        report.skipped.len(),
        0,
        "every planned op applies on replay"
    );
    assert_eq!(
        replayed.topics, after.topics,
        "replay reproduces the topic rows"
    );
    assert_eq!(
        resolve(&replayed).home,
        resolve(&after).home,
        "and the partition"
    );
}

// r[related req-dag-06]
#[test]
fn restores_a_dissolved_topic_whose_returned_run_is_the_whole_destination() {
    // #134-10: move whole top-level A into carved C, move C's original run
    // away, dissolve C. The returned run now sits in A, which owns exactly it,
    // so direct `Name` is `WholeTopic` (and `ParentlessRoot` besides).
    let (mut space, general, a) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);

    // A carved topic C with its own run (nid(4) -> nid(5)).
    let c = tid(9);
    reply(&mut space, 4, &[1], general, 1_300);
    reply(&mut space, 5, &[4], general, 1_400);
    name(&mut space, &[nid(4)], "c", LensKind::Stream, opctx(), c).expect("name c");

    // Whole top-level A (root nid(50)) into C.
    move_run(&mut space, &[nid(50)], c, opctx()).expect("move whole a into c");
    // C's original run moves away into general (its parent's topic).
    move_run(&mut space, &[nid(4)], general, opctx()).expect("move c's original run away");
    let c_original_origin = space.topics[&c].original_origin;
    assert_eq!(c_original_origin, nid(4));

    // Dissolve C: A's run goes back to the now-empty top-level A.
    unname(&mut space, c).expect("dissolve c");
    assert!(!space.topics.contains_key(&c));
    assert_eq!(
        preview(&space, &[nid(50)]),
        Err(RefusalCode::WholeTopic { topic_id: a })
    );
    let before_owns = resolve(&space);

    let request = RestoreRequest {
        topic_id: c,
        slug: "c".to_owned(),
        lens: LensKind::Stream,
        original_origin: Some(c_original_origin),
        runs: vec![run(a, &[nid(50)], &[nid(50)])],
        expected_nodes: [nid(50)].into_iter().collect(),
    };
    let plan = plan_restore(&space, &request).expect("a legal inverse exists");
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&c), "exact topic id restored");
    assert_eq!(after.topics[&c].slug, "c");
    assert_eq!(
        after.topics[&c].original_origin, c_original_origin,
        "anchor restored"
    );
    assert_eq!(resolve(&after).home.get(&nid(50)), Some(&c));
    // Every other node kept the home it had before the restoration.
    let mut expected = before_owns.home.clone();
    expected.insert(nid(50), c);
    assert_eq!(resolve(&after).home, expected);
}

// r[related req-dag-06]
#[test]
fn refuses_when_a_run_changed_after_the_forward_operation() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    move_run(&mut space, &[nid(2)], b, opctx()).expect("move whole a into b");
    // An intervening reply joins the moved run in B.
    reply(&mut space, 6, &[3], b, 2_000);

    let request = RestoreRequest {
        topic_id: a,
        slug: "a".to_owned(),
        lens: LensKind::Stream,
        original_origin: Some(nid(2)),
        runs: vec![run(b, &[nid(2)], &[nid(2), nid(3)])],
        expected_nodes: [nid(2), nid(3)].into_iter().collect(),
    };
    assert_eq!(plan_restore(&space, &request), Err(RestorePlanError::Drift));
}

#[test]
fn refuses_when_the_slug_is_taken_and_leaves_nothing_mutated() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    move_run(&mut space, &[nid(2)], b, opctx()).expect("move whole a into b");
    let before = space.clone();
    let request = RestoreRequest {
        topic_id: a,
        slug: "general".to_owned(),
        lens: LensKind::Stream,
        original_origin: Some(nid(2)),
        runs: vec![run(b, &[nid(2)], &[nid(2)])],
        expected_nodes: [nid(2)].into_iter().collect(),
    };
    assert_eq!(
        plan_restore(&space, &request),
        Err(RestorePlanError::Refused(RefusalCode::DuplicateSlug {
            slug: "general".to_owned()
        }))
    );
    assert_eq!(space, before, "planning never mutates");
}

#[test]
fn multi_run_restoration_handles_one_run_being_the_whole_of_its_destination() {
    // Two runs return to a dissolved topic; one is the entire content of an
    // emptied top-level topic, the other sits in an occupied topic.
    let (mut space, general, a) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let c = tid(9);
    reply(&mut space, 4, &[1], general, 1_300);
    name(&mut space, &[nid(4)], "c", LensKind::Stream, opctx(), c).expect("name c");
    move_run(&mut space, &[nid(50)], c, opctx()).expect("move a into c");
    unname(&mut space, c).expect("dissolve c");

    let request = RestoreRequest {
        topic_id: c,
        slug: "c".to_owned(),
        lens: LensKind::Stream,
        original_origin: Some(nid(4)),
        runs: vec![
            run(a, &[nid(50)], &[nid(50)]),
            run(general, &[nid(4)], &[nid(4)]),
        ],
        expected_nodes: [nid(50), nid(4)].into_iter().collect(),
    };
    let plan = plan_restore(&space, &request).expect("multi-run inverse exists");
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&c));
    assert_eq!(resolve(&after).home.get(&nid(50)), Some(&c));
    assert_eq!(resolve(&after).home.get(&nid(4)), Some(&c));
}
