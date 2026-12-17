//! #134-7 / #134-10: the whole-topic-capable inverse planner.
//!
//! Every test starts from a real `SpaceState`, drives the forward operations
//! with the same functions replay uses, and then asks `plan_restore` for an
//! exact inverse. The planned sequence is replayed on a clone and the resulting
//! ownership partition, topic identity, provenance, and lens are asserted.
//!
//! The request each test hands `plan_restore` is captured by `capture_removed`
//! from the live state at the moment the forward op removed the topic — the
//! same call core makes — so a test never hand-builds provenance the engine
//! would not record.

mod common;

use common::*;
use minicbor::bytes::ByteArray;
use passband_dag::carve::preview;
use passband_dag::ops::{create_topic, move_run, name, unname};
use passband_dag::ownership::resolve;
use passband_dag::restore::{
    RestoreLedgerRow, RestorePlanError, RestoreRequest, RestoreRun, capture_removed, plan_restore,
};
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

/// Asserts the planned sequence signs only legal carve operations: `Name` and
/// `Move`, never a bare `CreateTopic` on an existing reply (the Hub refuses a
/// direct `CreateTopic`, RFC 001 §2.4).
fn assert_legal_ops(plan: &[NamingOpKind]) {
    for op in plan {
        assert!(
            matches!(op, NamingOpKind::Name { .. } | NamingOpKind::Move { .. }),
            "restoration must use Name/Move only, got {op:?}"
        );
    }
}

/// `move_run` wrapper that captures the removed topic's restoration request
/// from the live state the way core does.
fn move_capturing(
    space: &mut SpaceState,
    tops: &[NodeId],
    dest: TopicId,
) -> Option<RestoreRequest> {
    let before = space.clone();
    move_run(space, tops, dest, opctx()).expect("forward move");
    let removed = before
        .topics
        .keys()
        .find(|topic| !space.topics.contains_key(topic))
        .copied();
    removed.and_then(|topic| capture_removed(&before, space, topic))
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
    let request = move_capturing(&mut space, &[nid(2)], b).expect("capture removed a");
    assert!(
        !space.topics.contains_key(&a),
        "the carved source was consumed"
    );
    assert_eq!(request.topic_id, a);
    assert_eq!(request.slug, "a");
    assert_eq!(request.original_origin, Some(nid(2)));
    assert_eq!(request.runs.len(), 1);
    assert_eq!(request.runs[0].destination, b);
    assert_eq!(
        request.runs[0].expected_nodes,
        [nid(2), nid(3)].into_iter().collect()
    );
    assert_eq!(
        preview(&space, &[nid(2)]),
        Err(RefusalCode::WholeTopic { topic_id: b })
    );

    let before_owns = resolve(&space);
    let plan = plan_restore(&space, &request).expect("a legal inverse exists");
    assert_legal_ops(&plan.ops);
    let mut expected = before_owns.home.clone();
    expected.insert(nid(2), a);
    expected.insert(nid(3), a);
    assert_eq!(plan.expected_homes, expected);

    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&a), "exact topic id restored");
    assert_eq!(after.topics[&a].slug, "a");
    assert_eq!(after.topics[&a].original_origin, nid(2));
    assert_eq!(after.topics[&a].default_lens, LensKind::Stream);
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
    name(&mut space, &[nid(4)], "c", LensKind::Board, opctx(), c).expect("name c");

    // Whole top-level A (root nid(50)) into C.
    move_run(&mut space, &[nid(50)], c, opctx()).expect("move whole a into c");
    // C's original run moves away into general (its parent's topic).
    move_run(&mut space, &[nid(4)], general, opctx()).expect("move c's original run away");
    let c_original_origin = space.topics[&c].original_origin;
    assert_eq!(c_original_origin, nid(4));

    // Dissolve C: A's run goes back to the now-empty top-level A.
    let before = space.clone();
    unname(&mut space, c).expect("dissolve c");
    let request = capture_removed(&before, &space, c).expect("capture dissolved c");
    assert!(!space.topics.contains_key(&c));
    assert_eq!(
        preview(&space, &[nid(50)]),
        Err(RefusalCode::WholeTopic { topic_id: a })
    );
    assert_eq!(
        request.original_origin,
        Some(c_original_origin),
        "the original anchor is captured"
    );
    assert_eq!(
        request.lens,
        LensKind::Board,
        "the original lens is captured"
    );
    assert_eq!(request.runs.len(), 1);
    assert_eq!(request.runs[0].destination, a);
    assert_eq!(
        request.runs[0].expected_nodes,
        [nid(50)].into_iter().collect()
    );
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.run_root == nid(50) && row.from_topic == a && row.to_topic == c),
        "the moved run's provenance row is captured: {:?}",
        request.ledger
    );
    let before_owns = resolve(&space);

    let plan = plan_restore(&space, &request).expect("a legal inverse exists");
    assert_legal_ops(&plan.ops);
    // The legal anchor restoration is a Name on C's recorded origin, not a
    // bare CreateTopic on an existing reply (the Hub refuses that op).
    assert!(!plan.ops.is_empty(), "a plan was produced");
    assert!(
        matches!(plan.ops.first(), Some(NamingOpKind::Name { topic_id, .. }) if *topic_id == c),
        "anchor restoration re-creates C through Name: {:?}",
        plan.ops
    );
    // The final Move returns C's original run to #general, so no stale ledger
    // row for it survives in the restored topic.
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&c), "exact topic id restored");
    assert_eq!(after.topics[&c].slug, "c");
    assert_eq!(
        after.topics[&c].original_origin, c_original_origin,
        "anchor restored"
    );
    assert_eq!(
        after.topics[&c].default_lens,
        LensKind::Board,
        "lens restored exactly (#134-10)"
    );
    assert_eq!(resolve(&after).home.get(&nid(50)), Some(&c));
    // Every other node kept the home it had before the restoration.
    let mut expected = before_owns.home.clone();
    expected.insert(nid(50), c);
    assert_eq!(resolve(&after).home, expected);
    assert_eq!(
        after.topics[&general].default_lens,
        LensKind::Stream,
        "other topics keep their lens"
    );
    // The anchor's run returned to #general, and no stale ledger row for it
    // remains in C.
    assert_eq!(resolve(&after).home.get(&nid(4)), Some(&general));
    assert!(
        after
            .move_ledger
            .iter()
            .all(|row| !(row.run_root == nid(4) && row.to_topic == c)),
        "no stale ledger row for the returned anchor: {:?}",
        after.move_ledger
    );
}

// r[related req-dag-06]
#[test]
fn refuses_when_a_run_changed_after_the_forward_operation() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    let request = move_capturing(&mut space, &[nid(2)], b).expect("capture removed a");
    // An intervening reply joins the moved run in B.
    reply(&mut space, 6, &[3], b, 2_000);

    assert_eq!(plan_restore(&space, &request), Err(RestorePlanError::Drift));
}

#[test]
fn refuses_when_the_slug_is_taken_and_leaves_nothing_mutated() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    let mut request = move_capturing(&mut space, &[nid(2)], b).expect("capture removed a");
    request.slug = "general".to_owned();
    let before = space.clone();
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
    let (mut space, general, _a) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let c = tid(9);
    reply(&mut space, 4, &[1], general, 1_300);
    name(&mut space, &[nid(4)], "c", LensKind::Stream, opctx(), c).expect("name c");
    move_run(&mut space, &[nid(50)], c, opctx()).expect("move a into c");
    let before = space.clone();
    unname(&mut space, c).expect("dissolve c");
    let request = capture_removed(&before, &space, c).expect("capture dissolved c");
    assert_eq!(request.runs.len(), 2, "two runs return");

    let plan = plan_restore(&space, &request).expect("multi-run inverse exists");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&c));
    assert_eq!(resolve(&after).home.get(&nid(50)), Some(&c));
    assert_eq!(resolve(&after).home.get(&nid(4)), Some(&c));
}

// r[related req-dag-06]
#[test]
fn staged_undo_restores_original_provenance_so_a_later_dissolve_returns_nodes_home() {
    // #134-10 provenance: in G with g -> x1 -> r1, Name X from x1, Name A from
    // r1, empty top-level B, then Move all of A into B. Undo must restore A so
    // it came from X (seated by x1), not from G; a later Dissolve of A must
    // send r1 back to X, not G.
    let (mut space, general, b) = two_topics();
    let g_root = nid(1);
    reply(&mut space, 11, &[1], general, 1_100); // x1
    reply(&mut space, 12, &[11], general, 1_200); // r1

    let x = tid(7);
    let a = tid(9);
    // X is carved from x1 (which includes r1 below it).
    name(&mut space, &[nid(11)], "x", LensKind::Stream, opctx(), x).expect("name x");
    // A is carved out of X from r1 only.
    name(&mut space, &[nid(12)], "a", LensKind::Stream, opctx(), a).expect("name a");
    assert_eq!(resolve(&space).home.get(&nid(12)), Some(&a));
    // Empty top-level B so the move makes A's run the whole of B.
    move_run(&mut space, &[nid(50)], general, opctx()).expect("empty b");
    let request = move_capturing(&mut space, &[nid(12)], b).expect("capture removed a");

    // The captured provenance must be X -> A seated by x1, not G -> A.
    let row = request
        .ledger
        .iter()
        .find(|row: &&RestoreLedgerRow| row.run_root == nid(12))
        .expect("a recorded ledger row for r1");
    assert_eq!(row.from_topic, x, "A came from X, not from #general");
    assert_eq!(row.to_topic, a);
    assert_eq!(row.from_seat, Some(nid(11)), "seated by x1");
    assert_eq!(
        request.expected_origins,
        [nid(12)]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        "A's own origins set is restored"
    );

    let plan = plan_restore(&space, &request).expect("staged inverse exists");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&a));
    assert_eq!(resolve(&after).home.get(&nid(12)), Some(&a));
    // Undo must have staged through X, not G (the lowest topic id).
    assert!(
        plan.ops.iter().any(|op| matches!(
            op,
            NamingOpKind::Move { dest_topic, .. } if *dest_topic == x
        )),
        "the plan parks r1 in its real source X: {:?}",
        plan.ops
    );
    let restored_ledger = after
        .ledger_entry(&nid(12))
        .expect("restored provenance ledger row");
    assert_eq!(restored_ledger.from_topic, x);
    assert_eq!(restored_ledger.to_topic, a);
    assert_eq!(restored_ledger.from_seat, Some(nid(11)));

    // A subsequent Dissolve must send r1 back to X, not G.
    unname(&mut after.clone(), a).expect("verify dissolve is legal");
    let mut dissolved = after.clone();
    unname(&mut dissolved, a).expect("dissolve restored A");
    assert_eq!(
        resolve(&dissolved).home.get(&nid(12)),
        Some(&x),
        "a later Dissolve returns r1 to its real source X"
    );
    assert_eq!(resolve(&dissolved).home.get(&nid(11)), Some(&x));
    assert_eq!(resolve(&dissolved).home.get(&g_root), Some(&general));
}

// r[related req-dag-06]
#[test]
fn restores_custom_and_board_lenses_exactly() {
    // #134-10 lens: a Board or Custom topic must not come back as Stream.
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Board, opctx(), a).expect("name a");
    move_run(&mut space, &[nid(50)], general, opctx()).expect("empty b");
    let request = move_capturing(&mut space, &[nid(2)], b).expect("capture removed a");
    assert_eq!(request.lens, LensKind::Board);

    let plan = plan_restore(&space, &request).expect("board-lens inverse exists");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(
        after.topics[&a].default_lens,
        LensKind::Board,
        "the exact recorded Board lens is restored"
    );

    // A Custom lens is restored just as exactly: the planner takes the lens
    // from the request, never a hardcoded default.
    let mut custom_request = request;
    let custom = LensKind::Custom([0xAB; 32]);
    custom_request.lens = custom;
    let plan = plan_restore(&space, &custom_request).expect("custom-lens inverse exists");
    let after = apply_plan(&space, &plan.ops);
    assert_eq!(
        after.topics[&a].default_lens, custom,
        "the exact recorded Custom lens is restored"
    );
}

// r[related req-dag-06]
#[test]
fn refuses_provenance_that_names_a_nonexistent_topic_or_wrong_destination() {
    // #134-10: recorded provenance must name a live source topic and the topic
    // being restored; the planner never guesses either.
    let (mut space, general, b) = two_topics();
    reply(&mut space, 11, &[1], general, 1_100);
    reply(&mut space, 12, &[11], general, 1_200);
    let x = tid(7);
    let a = tid(9);
    name(&mut space, &[nid(11)], "x", LensKind::Stream, opctx(), x).expect("name x");
    name(&mut space, &[nid(12)], "a", LensKind::Stream, opctx(), a).expect("name a");
    move_run(&mut space, &[nid(50)], general, opctx()).expect("empty b");
    let request = move_capturing(&mut space, &[nid(12)], b).expect("capture removed a");

    let mut bad_source = request.clone();
    for row in &mut bad_source.ledger {
        row.from_topic = tid(0xEE);
    }
    assert_eq!(
        plan_restore(&space, &bad_source),
        Err(RestorePlanError::Drift),
        "provenance naming a nonexistent topic is drift"
    );

    let mut bad_destination = request;
    bad_destination.ledger[0].to_topic = general;
    assert_eq!(
        plan_restore(&space, &bad_destination),
        Err(RestorePlanError::Drift),
        "a provenance row whose to_topic is not the restored topic is drift"
    );
}

#[test]
fn an_unrestorable_extra_origin_or_merge_home_is_drift() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    let a = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    let request = move_capturing(&mut space, &[nid(2)], b).expect("capture removed a");

    let mut bad_origins = request.clone();
    bad_origins.expected_origins.insert(nid(1));
    assert_eq!(
        plan_restore(&space, &bad_origins),
        Err(RestorePlanError::Drift),
        "an origin outside the restored node set is drift"
    );

    let mut bad_merge = request;
    bad_merge.expected_merge_homes.insert(nid(2), nid(0xEE));
    assert_eq!(
        plan_restore(&space, &bad_merge),
        Err(RestorePlanError::Drift),
        "a merge home that is not a real parent is drift"
    );
}

#[test]
fn existing_restore_run_constructor_still_matches() {
    // Guard against the helper drifting from the public type.
    let (space, general, b) = two_topics();
    assert!(!space.topics.is_empty());
    let run = run(b, &[nid(2)], &[nid(2)]);
    assert_eq!(run.destination, b);
    assert_ne!(general, b);
}

// #134-10 nested origins: replies `2` and `3` (3 parented by 2); Name T from 3;
// Move 2 into T (T now legally lists origins {2,3} with original origin 3);
// Dissolve T; immediate Undo must plan the exact inverse (Name T [3] then Move
// 2 -> T), not report Changed.
#[test]
fn nested_legal_origins_plan_an_exact_immediate_inverse() {
    let (mut space, general, _b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let t = tid(9);
    name(&mut space, &[nid(3)], "t", LensKind::Stream, opctx(), t).expect("name t");
    move_run(&mut space, &[nid(2)], t, opctx()).expect("move 2 into t");
    assert_eq!(
        space.topics[&t].origins.iter().copied().collect::<Vec<_>>(),
        vec![nid(2), nid(3)],
        "T legally lists nested origins 2 and 3"
    );
    let before_topics = space.topics.clone();
    let before_ledger = space.move_ledger.clone();
    let before = space.clone();

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved nested T");
    assert_eq!(request.runs.len(), 2, "two disjoint runs, not overlapping");
    assert_eq!(
        request
            .runs
            .iter()
            .map(|run| run.expected_nodes.clone())
            .collect::<Vec<_>>(),
        vec![
            [nid(2)].into_iter().collect(),
            [nid(3)].into_iter().collect()
        ]
    );

    let plan = plan_restore(&space, &request).expect("exact immediate inverse exists");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&t));
    assert_eq!(after.topics, before_topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    assert_eq!(
        after.move_ledger, before_ledger,
        "exact provenance restored"
    );
}

// #134-10 three nested legal origins: G has g -> a -> b -> c plus a -> s.
// Name T from c; Move b into T; Move a into T; Dissolve T.  Capture produces
// disjoint runs {a,s}, {b}, {c}.  The exact inverse is Name T [c], Move b -> T,
// Move a -> T: ordering by topology, not run size (the outer run is the
// largest, and moving it first would sweep the inner runs and lose their
// origins and ledger rows).
#[test]
fn three_nested_legal_origins_plan_an_exact_immediate_inverse() {
    let (mut space, general, _b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100); // a
    reply(&mut space, 3, &[2], general, 1_200); // b, child of a
    reply(&mut space, 4, &[3], general, 1_300); // c, child of b
    reply(&mut space, 5, &[2], general, 1_400); // s, side reply under a
    let t = tid(9);
    name(&mut space, &[nid(4)], "t", LensKind::Stream, opctx(), t).expect("name t from c");
    move_run(&mut space, &[nid(3)], t, opctx()).expect("move b into t");
    move_run(&mut space, &[nid(2)], t, opctx()).expect("move a into t");
    assert_eq!(
        space.topics[&t].origins.iter().copied().collect::<Vec<_>>(),
        vec![nid(2), nid(3), nid(4)],
        "T legally lists three nested origins"
    );
    let before_topics = space.topics.clone();
    let before_ledger = space.move_ledger.clone();
    let before = space.clone();

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved nested T");
    assert_eq!(request.runs.len(), 3, "three disjoint nested runs captured");
    let mut run_sets: Vec<std::collections::BTreeSet<NodeId>> = request
        .runs
        .iter()
        .map(|run| run.expected_nodes.clone())
        .collect();
    run_sets.sort_by_key(|set| set.iter().next().copied());
    assert_eq!(
        run_sets,
        vec![
            [nid(2), nid(5)].into_iter().collect(),
            [nid(3)].into_iter().collect(),
            [nid(4)].into_iter().collect(),
        ]
    );

    let plan = plan_restore(&space, &request).expect("three-level inverse exists");
    assert_legal_ops(&plan.ops);
    // The smallest (deepest) run is Named first so that only the anchor's run
    // returns through a Move; the inner runs are lifted out in depth order.
    assert!(
        matches!(plan.ops.first(), Some(NamingOpKind::Name { topic_id, tops, .. })
            if *topic_id == t && tops == &vec![nid(4)]),
        "Name T takes the deepest run first: {:?}",
        plan.ops
    );
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert!(after.topics.contains_key(&t));
    assert_eq!(after.topics, before_topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    assert_eq!(
        after.move_ledger.len(),
        before_ledger.len(),
        "exact ledger rows restored: {:?}",
        after.move_ledger
    );
    for row in &before_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .expect("restored ledger row");
        assert_eq!(got.from_topic, row.from_topic);
        assert_eq!(got.to_topic, row.to_topic);
        assert_eq!(got.from_seat, row.from_seat);
        assert_eq!(got.to_seat, row.to_seat);
    }
    assert_eq!(after.merge_homes, before.merge_homes);
}

// #134-10 outgoing ledger: siblings 2/3/4 under G; Name A from 2; Move 3 to A;
// Name X from 4; Move 3 to X (recording A -> X); Dissolve A; Undo A must restore
// the outgoing `A -> X` ledger row, so a later Dissolve of X sends 3 back to A.
#[test]
fn outgoing_ledger_provenance_is_restored_by_undo_and_used_by_a_later_dissolve() {
    let (mut space, general, _b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[1], general, 1_200);
    reply(&mut space, 4, &[1], general, 1_300);
    let a = tid(7);
    let x = tid(9);
    name(&mut space, &[nid(2)], "a", LensKind::Stream, opctx(), a).expect("name a");
    move_run(&mut space, &[nid(3)], a, opctx()).expect("move 3 to a");
    name(&mut space, &[nid(4)], "x", LensKind::Stream, opctx(), x).expect("name x");
    move_run(&mut space, &[nid(3)], x, opctx()).expect("move 3 to x");
    let before = space.clone();
    assert!(
        before
            .move_ledger
            .iter()
            .any(|e| e.from_topic == a && e.to_topic == x),
        "A -> X row recorded before the dissolve"
    );

    unname(&mut space, a).expect("dissolve a");
    let request = capture_removed(&before, &space, a).expect("capture dissolved A");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.from_topic == a && row.to_topic == x && row.run_root == nid(3)),
        "the outgoing ledger row was captured: {:?}",
        request.ledger
    );

    let plan = plan_restore(&space, &request).expect("verified inverse exists");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    let row = after
        .ledger_entry(&nid(3))
        .expect("outgoing provenance row restored");
    assert_eq!(row.from_topic, a);
    assert_eq!(row.to_topic, x);

    // A later Dissolve of X must send 3 back to A, not fall back to #general.
    let mut dissolved = after.clone();
    unname(&mut dissolved, x).expect("dissolve X");
    assert_eq!(
        resolve(&dissolved).home.get(&nid(3)),
        Some(&a),
        "the restored outgoing provenance returns 3 to A"
    );
    assert_eq!(resolve(&dissolved).home.get(&nid(4)), Some(&general));
}

// #134-10 external merge home: Name T from 2; post merge M into G with parents
// [3,2]; Name X from M; Dissolve T. Removing T drops M's merge_homes anchor,
// which lives on a node outside T. The legal inverse Name T [2] recreates it;
// the planner must not return Unsupported.
#[test]
fn external_merge_home_dropped_by_dissolve_is_restored_and_plans() {
    let (mut space, general, _b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[1], general, 1_200);
    let t = tid(7);
    let x = tid(9);
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    // Merge M into G with parents [3, 2]; 3 and 2 are now split, so M has an anchor.
    passband_dag::post(
        &mut space,
        passband_dag::NodeHeader::topology(
            nid(4),
            vec![nid(3), nid(2)],
            passband_proto::NodeKind::Message,
            1_500,
        ),
        passband_dag::PostTarget::Topic(general),
    )
    .expect("merge post");
    name(&mut space, &[nid(4)], "x", LensKind::Stream, opctx(), x).expect("name x");
    assert!(
        space.merge_homes.contains_key(&nid(4)),
        "M carries a merge_homes anchor: {:?}",
        space.merge_homes
    );
    let before = space.clone();
    let before_merges = space.merge_homes.clone();

    unname(&mut space, t).expect("dissolve t");
    assert!(
        !space.merge_homes.contains_key(&nid(4)),
        "dissolving T dropped M's external anchor"
    );
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    assert_eq!(
        request.expected_merge_homes, before_merges,
        "full pre-removal merge_homes snapshot captured"
    );

    let plan = plan_restore(&space, &request).expect("external-anchor inverse must plan");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(
        after.merge_homes, before_merges,
        "external merge anchor restored"
    );
}

// #134-10 (review round 4 item 2): moving one reply back out before Dissolve
// makes the returned run's current closure include that already-moved-out
// descendant.  The captured outgoing ledger row is provenance to recreate, not
// drift: with G holding 1 -> 2 -> 3, Name T [2], Move [3] -> G, Unname T, the
// exact legal inverse is Name T [2] then Move [3] -> G.
#[test]
fn moved_out_descendant_is_not_treated_as_drift_and_restores_exactly() {
    let (mut space, general, _b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let t = tid(7);
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    // Move the descendant 3 back out to #general (recorded T -> G).
    move_run(&mut space, &[nid(3)], general, opctx()).expect("move 3 back to general");
    let before = space.clone();
    assert!(
        before
            .move_ledger
            .iter()
            .any(|e| e.run_root == nid(3) && e.from_topic == t && e.to_topic == general),
        "T -> G row recorded before the dissolve: {:?}",
        before.move_ledger
    );

    unname(&mut space, t).expect("dissolve t");
    // Removing T dropped the T -> G row; 2 is back in G beside its own child 3.
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.run_root == nid(3) && row.from_topic == t && row.to_topic == general),
        "outgoing T -> G provenance captured: {:?}",
        request.ledger
    );
    assert_eq!(resolve(&space).home.get(&nid(2)), Some(&general));

    let plan = plan_restore(&space, &request)
        .expect("immediate Undo must plan an exact inverse instead of reporting Changed");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(after.topics, before.topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    for row in &before.move_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .expect("restored ledger row");
        assert_eq!(got.from_topic, row.from_topic);
        assert_eq!(got.to_topic, row.to_topic);
        assert_eq!(got.from_seat, row.from_seat);
        assert_eq!(got.to_seat, row.to_seat);
    }
    assert_eq!(after.merge_homes, before.merge_homes);
    assert_eq!(
        after.topics[&t].origins.iter().copied().collect::<Vec<_>>(),
        request.expected_origins.iter().copied().collect::<Vec<_>>()
    );
}

// #134-10 (review round 4 item 3): outgoing-provenance repair when the recorded
// destination seat is inherited.  Top-level G (root g) with sibling replies
// 2 and 3 under g: Name X [3]; Name T [2]; Move [3] -> T (consuming X);
// Move [3] -> G; Unname T.  The captured outgoing row is T -> G with
// from_seat=None and to_seat=Some(g).  After recreating T the bridge sequence
// `3: G -> B -> T -> G` finishes through the inheritance branch, which records
// B as from_topic, not T; the planner must fall back to the temporary-topic
// sequence and restore the exact row (and the later Dissolve destination).
#[test]
fn outgoing_provenance_with_inherited_destination_seat_uses_fallback_and_is_exact() {
    let (mut space, general, b) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[1], general, 1_200);
    let x = tid(5);
    let t = tid(7);
    name(&mut space, &[nid(3)], "x", LensKind::Stream, opctx(), x).expect("name x");
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    move_run(&mut space, &[nid(3)], t, opctx()).expect("move 3 into t");
    // Moving 3 back to G inherits through its parent g (G's root), so the row
    // carries to_seat=Some(g) and from_topic=T.
    move_run(&mut space, &[nid(3)], general, opctx()).expect("move 3 back to g");
    let before = space.clone();
    let row = before
        .ledger_entry(&nid(3))
        .expect("T -> G row recorded before the dissolve");
    assert_eq!(row.from_topic, t);
    assert_eq!(row.to_topic, general);
    assert_eq!(row.from_seat, None);
    assert_eq!(row.to_seat, Some(nid(1)));

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    assert!(
        request.ledger.iter().any(|row| row.run_root == nid(3)
            && row.from_topic == t
            && row.to_topic == general
            && row.to_seat == Some(nid(1))),
        "inherited-destination outgoing row captured: {:?}",
        request.ledger
    );

    let plan = plan_restore(&space, &request)
        .expect("a legal exact inverse exists through the temporary-topic fallback");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(after.topics, before.topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    let restored = after
        .ledger_entry(&nid(3))
        .expect("outgoing provenance row restored");
    assert_eq!(
        restored.from_topic, t,
        "from_topic is the restored topic, not bridge B"
    );
    assert_eq!(restored.to_topic, general);
    assert_eq!(restored.from_seat, None);
    assert_eq!(restored.to_seat, Some(nid(1)));
    let _ = b;
    // A later Dissolve of T returns 2 to G and leaves 3 in G (its own row).
    let mut dissolved = after.clone();
    unname(&mut dissolved, t).expect("dissolve T again");
    assert_eq!(resolve(&dissolved).home.get(&nid(2)), Some(&general));
    assert_eq!(resolve(&dissolved).home.get(&nid(3)), Some(&general));
}

// #134-10 (review round 5 item 2): immediate Dissolve Undo when the dissolved
// topic has a carved child X that owns only the moved run.  Top-level G holds
// 1 -> 2 -> 3; Name T [2]; Name X [3]; Unname T; immediately Undo.  The exact
// legal inverse is Name T [2], Move [3] -> T (consuming carved X), then Name X
// [3] (recreating X with the same id, slug, anchor and ledger provenance).
#[test]
fn dissolved_topic_with_a_consumed_carved_child_restores_immediately() {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let t = tid(7);
    let x = tid(9);
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    name(&mut space, &[nid(3)], "x", LensKind::Stream, opctx(), x).expect("name x");
    assert_eq!(
        space.topics[&x].origins.iter().copied().collect::<Vec<_>>(),
        vec![nid(3)]
    );
    let before = space.clone();

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    assert!(
        request
            .ledger
            .iter()
            .any(|row| row.run_root == nid(3) && row.from_topic == t && row.to_topic == x),
        "outgoing T -> X provenance captured: {:?}",
        request.ledger
    );

    let plan = plan_restore(&space, &request)
        .expect("immediate Undo must plan an exact inverse even when X is consumed");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(
        after.topics, before.topics,
        "exact topic rows restored, including X"
    );
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    for row in &before.move_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .expect("restored ledger row");
        assert_eq!(got.from_topic, row.from_topic, "run {:?}", row.run_root);
        assert_eq!(got.to_topic, row.to_topic, "run {:?}", row.run_root);
        assert_eq!(got.from_seat, row.from_seat, "run {:?}", row.run_root);
        assert_eq!(got.to_seat, row.to_seat, "run {:?}", row.run_root);
    }
    assert_eq!(after.merge_homes, before.merge_homes);
}

// #134-10 (review round 6 item 3): immediate Dissolve Undo when the carved
// child X that the inverse consumes itself owns a carved child Z.  Top-level G
// holds 1 -> 2 -> 3 -> 4; Name T [2]; Name X [3]; Name Z [4]; Unname T;
// immediately Undo.  The exact legal inverse is Name T [2]; Move 3 -> T
// (consume X, deleting its ledger rows); Name X [3]; Move 4 -> X (consume Z);
// Name Z [4].  A single greedy pass per captured outgoing row accepts
// `Move 3 -> T; Name X [3]` (its own T -> X row is right) and never backtracks
// when the still-required X -> Z row for node 4 turned out to be collateral,
// returning Unsupported.  The search must backtrack and restore all three
// provenance rows.
#[test]
fn dissolved_topic_with_a_two_level_consumed_carved_child_restores_immediately() {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    reply(&mut space, 4, &[3], general, 1_300);
    let t = tid(7);
    let x = tid(9);
    let z = tid(11);
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    name(&mut space, &[nid(3)], "x", LensKind::Stream, opctx(), x).expect("name x");
    name(&mut space, &[nid(4)], "z", LensKind::Stream, opctx(), z).expect("name z");
    let before = space.clone();
    let before_ledger = before.move_ledger.clone();
    let before_merges = before.merge_homes.clone();
    assert!(
        before_ledger
            .iter()
            .any(|e| e.run_root == nid(4) && e.from_topic == x && e.to_topic == z),
        "X -> Z provenance recorded before the dissolve: {before_ledger:?}"
    );

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    // Only rows touching T are captured; the X -> Z row is collateral that the
    // inverse's own Move consumes and must recreate.
    assert!(
        request
            .ledger
            .iter()
            .all(|row| row.from_topic == t || row.to_topic == t),
        "captured ledger is the T-touching rows only: {:?}",
        request.ledger
    );

    let plan = plan_restore(&space, &request)
        .expect("immediate Undo must plan an exact inverse for the two-level consumed child");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(after.topics, before.topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    for row in &before_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .unwrap_or_else(|| panic!("missing restored ledger row {:?}", row.run_root));
        assert_eq!(got.from_topic, row.from_topic);
        assert_eq!(got.to_topic, row.to_topic);
        assert_eq!(got.from_seat, row.from_seat);
        assert_eq!(got.to_seat, row.to_seat);
    }
    assert_eq!(after.merge_homes, before_merges);
    // A later Dissolve of T still returns 2 to G.
    let mut dissolved = after.clone();
    unname(&mut dissolved, t).expect("dissolve T again");
    assert_eq!(resolve(&dissolved).home.get(&nid(2)), Some(&general));
    assert_eq!(resolve(&dissolved).home.get(&nid(3)), Some(&x));
    assert_eq!(resolve(&dissolved).home.get(&nid(4)), Some(&z));
}

// #134-10 (review round 8 item 2): a legal 12-level consumed-child chain.
// G holds a linear chain 1 -> 2 -> ... -> 13; Name T0 [2], T1 [3], ...,
// T11 [13]; dissolve T0; immediately Undo.  The capture only carries the two
// T0-touching rows (G -> T0 for 2 and T0 -> T1 for 3), but the exact inverse
// cascades through T1..T11: recreating T1 consumes T1 itself (deleting the
// T1 -> T2 row as collateral), so each level is another repair.  The search
// depth bound must cover the full expected ledger, not just the captured rows.
#[test]
fn twelve_level_consumed_child_chain_restores_exactly() {
    let (mut space, general) = seeded();
    for id in 2..=13_u8 {
        reply(
            &mut space,
            id,
            &[id - 1],
            general,
            1_000 + i64::from(id) * 100,
        );
    }
    let topic_of = |index: u8| tid(20 + index);
    for index in 0..12_u8 {
        let node = 2 + index;
        name(
            &mut space,
            &[nid(node)],
            &format!("t{index}"),
            LensKind::Stream,
            opctx(),
            topic_of(index),
        )
        .expect("name level");
    }
    let before = space.clone();
    let before_ledger = before.move_ledger.clone();
    let before_merges = before.merge_homes.clone();
    assert_eq!(before_ledger.len(), 12, "one incoming row per level");

    unname(&mut space, topic_of(0)).expect("dissolve T0");
    let request = capture_removed(&before, &space, topic_of(0)).expect("capture dissolved T0");
    assert_eq!(
        request.ledger.len(),
        2,
        "capture holds only the two T0-touching rows: {:?}",
        request.ledger
    );

    let plan = plan_restore(&space, &request)
        .expect("a 12-level consumed-child chain has an exact legal inverse");
    assert_legal_ops(&plan.ops);
    assert_eq!(
        plan.ops.len(),
        23,
        "Name T0 then 11 x (Move + Name) repairs for levels 3..13"
    );
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(after.topics, before.topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    for row in &before_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .unwrap_or_else(|| panic!("missing restored ledger row {:?}", row.run_root));
        assert_eq!(
            got.from_topic, row.from_topic,
            "from_topic for {:?}",
            row.run_root
        );
        assert_eq!(
            got.to_topic, row.to_topic,
            "to_topic for {:?}",
            row.run_root
        );
        assert_eq!(got.from_seat, row.from_seat);
        assert_eq!(got.to_seat, row.to_seat);
    }
    assert_eq!(
        after.move_ledger.len(),
        before_ledger.len(),
        "no extra or missing ledger rows"
    );
    assert_eq!(after.merge_homes, before_merges);
}

// #134-10 (review round 9 item 2): a legal exact inverse when recreating a
// consumed carved child deletes that child's outgoing row into an independent
// topic.  G holds `g -> a -> b -> c`; D is an independent top-level topic.
// Apply `Name T [a]`, `Name X [b]`, `Move c -> D`, `Unname T`, then Undo.
// Restoring the `T -> X` row for `b` requires `Move b -> T; Name X [b]`, which
// consumes single-node X and deletes the collateral `X -> D` row for `c`.
// The exact inverse routes back through the recorded sources: after
// `Name T [a]; Move b -> T; Name X [b]`, `Move c -> G`, `Move c -> X`,
// `Move c -> D` recreates the `X -> D` row with `from_seat = b`.
#[test]
fn consumed_carved_child_with_an_outgoing_row_into_a_top_level_topic_restores_exactly() {
    let (mut space, general, d) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    reply(&mut space, 4, &[3], general, 1_300);
    let t = tid(9);
    let x = tid(10);
    name(&mut space, &[nid(2)], "t", LensKind::Stream, opctx(), t).expect("name t");
    name(&mut space, &[nid(3)], "x", LensKind::Stream, opctx(), x).expect("name x");
    move_run(&mut space, &[nid(4)], d, opctx()).expect("move c to d");
    let before = space.clone();
    let before_ledger = before.move_ledger.clone();
    let before_merges = before.merge_homes.clone();
    assert!(
        before_ledger
            .iter()
            .any(|e| e.run_root == nid(4) && e.from_topic == x && e.to_topic == d),
        "X -> D provenance recorded before the dissolve: {before_ledger:?}"
    );

    unname(&mut space, t).expect("dissolve t");
    let request = capture_removed(&before, &space, t).expect("capture dissolved T");
    assert_eq!(request.runs.len(), 1);
    assert_eq!(request.runs[0].destination, general);

    let plan = plan_restore(&space, &request)
        .expect("immediate Undo must find the route back through the recorded sources");
    assert_legal_ops(&plan.ops);
    let after = apply_plan(&space, &plan.ops);
    assert_invariants(&after);
    assert_eq!(after.topics, before.topics, "exact topic rows restored");
    assert_eq!(
        resolve(&after),
        resolve(&before),
        "exact partition restored"
    );
    for row in &before_ledger {
        let got = after
            .ledger_entry(&row.run_root)
            .unwrap_or_else(|| panic!("missing restored ledger row {:?}", row.run_root));
        assert_eq!(
            got.from_topic, row.from_topic,
            "from_topic for {:?}",
            row.run_root
        );
        assert_eq!(
            got.to_topic, row.to_topic,
            "to_topic for {:?}",
            row.run_root
        );
        assert_eq!(
            got.from_seat, row.from_seat,
            "from_seat for {:?}",
            row.run_root
        );
        assert_eq!(got.to_seat, row.to_seat, "to_seat for {:?}", row.run_root);
    }
    assert_eq!(after.move_ledger.len(), before_ledger.len());
    assert_eq!(after.merge_homes, before_merges);
}
