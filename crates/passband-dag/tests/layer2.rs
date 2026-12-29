//! Layer 2 behaviour: the single-home partition, the carve solver, the five
//! ref-only naming operations, split-parent recording, detached annotations,
//! and raw rhythm inputs.
//!
//! Each test names the RFC requirement it proves.

mod common;

use std::collections::BTreeSet;

use common::*;
use passband_dag::carve::{closure, preview};
use passband_dag::ops::{create_topic, move_run, name, opens_own_root, rename, unname};
use passband_dag::ownership::resolve;
use passband_dag::{NodeHeader, PostTarget, SpaceState, post, rhythm};
use passband_proto::{
    LensKind, NamingOpKind, NodeKind, PrincipalId, RefusalCode, Signature, SignedNamingOp,
    SortedSet, SpaceId, TopicId,
};

/// Builds `general` with a root plus a two-branch thread:
/// `1 <- 2 <- 3`, `2 <- 4`.
fn branchy() -> (SpaceState, TopicId) {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    reply(&mut space, 4, &[2], general, 1_300);
    (space, general)
}

// r[verify req-dag-01]
// r[verify req-dag-02]
// r[verify req-dag-03]
#[test]
fn every_node_has_one_home_and_the_frontier_is_exact() {
    let (space, general) = branchy();
    assert_invariants(&space);

    let ownership = resolve(&space);
    for id in [1, 2, 3, 4] {
        assert_eq!(ownership.home_of(&nid(id)), Some(general), "node {id}");
    }
    assert_eq!(
        space.topics[&general].leaves,
        BTreeSet::from([nid(3), nid(4)]),
        "the frontier is the two branch tips"
    );
}

#[test]
fn a_carve_root_keeps_the_connectivity_property_exemption() {
    let (mut space, general) = branchy();
    let tangent = tid(3);
    name(
        &mut space,
        &[nid(2)],
        "tangent",
        LensKind::TopicStream,
        ctx(2_000),
        tangent,
    )
    .expect("carve the 2 subtree");
    assert_invariants(&space);

    assert_eq!(
        space.topics[&tangent].origins,
        BTreeSet::from([nid(2)]),
        "the run root is the new topic's only origin"
    );
    assert!(
        !space.topics[&general].origins.contains(&nid(2)),
        "the run left its old topic"
    );
    assert_eq!(resolve(&space).home_of(&nid(3)), Some(tangent));
    assert_eq!(space.topics[&general].leaves, BTreeSet::from([nid(1)]));
}

#[test]
fn ownership_is_idempotent_and_independent_of_insertion_order() {
    let (space, general) = branchy();
    let first = resolve(&space);
    assert_eq!(first, resolve(&space), "the pass is pure");

    // Rebuild the same graph through a different path: headers and topic rows
    // inserted in reverse, leaves/origins set by hand.
    let mut rebuilt = SpaceState::new();
    let mut topic = space.topics[&general].clone();
    topic.leaves = SortedSet::new();
    rebuilt.topics.insert(general, topic);
    for id in [4, 3, 2, 1] {
        rebuilt.nodes.insert(nid(id), space.nodes[&nid(id)].clone());
    }
    assert_eq!(
        first,
        resolve(&rebuilt),
        "ownership depends on graph shape, not arrival order"
    );
}

// r[verify req-dag-07]
#[test]
fn descendant_closure_refuses_a_run_that_tunnels_through_another_topic() {
    // A reachable-but-awkward shape: `general` owns X, and also W which sits
    // *below* Y — and Y belongs to another topic because W's run was carved out
    // of it earlier. Carving from X can only stop at Y, so W would be left
    // behind with no ancestor in the run; the closure rule must refuse instead
    // of cutting the run in half.
    let mut space = SpaceState::new();
    let general = tid(1);
    let other = tid(2);

    // X <- Y (other -> general via a carve) <- W (general) <- V (general).
    space.nodes.insert(
        nid(1),
        NodeHeader::topology(nid(1), vec![], NodeKind::Message, 1_000),
    );
    space.nodes.insert(
        nid(2),
        NodeHeader::topology(nid(2), vec![nid(1)], NodeKind::Message, 1_100),
    );
    space.nodes.insert(
        nid(3),
        NodeHeader::topology(nid(3), vec![nid(2)], NodeKind::Message, 1_200),
    );
    space.nodes.insert(
        nid(4),
        NodeHeader::topology(nid(4), vec![nid(3)], NodeKind::Message, 1_300),
    );

    let mut general_topic =
        passband_dag::new_topic(general, "general".to_owned(), LensKind::Stream, nid(1));
    general_topic.origins = SortedSet::from([nid(1), nid(3)]);
    space.topics.insert(general, general_topic);
    let mut other_topic =
        passband_dag::new_topic(other, "other".to_owned(), LensKind::Stream, nid(2));
    other_topic.origins = SortedSet::from([nid(2)]);
    space.topics.insert(other, other_topic);

    assert_eq!(resolve(&space).home_of(&nid(4)), Some(general));
    let refusal = preview(&space, &[nid(1)]).expect_err("closure must refuse");
    match refusal {
        RefusalCode::StrandedReply { topic_id, node_id } => {
            assert_eq!(topic_id, general);
            assert_eq!(node_id, nid(3), "the in-topic reply left behind is named");
        },
        other => panic!("expected StrandedReply, got {other:?}"),
    }

    // Naming that run is refused the same way, and mutates nothing.
    let mut probe = space.clone();
    let before = probe.clone();
    assert!(matches!(
        name(
            &mut probe,
            &[nid(1)],
            "x",
            LensKind::Stream,
            ctx(9_000),
            tid(9)
        ),
        Err(RefusalCode::StrandedReply { .. })
    ));
    assert_eq!(probe, before, "REQ-DAG-08: the refused carve mutated state");
}

// r[verify req-dag-07]
#[test]
fn preview_agrees_with_the_carve_name_applies() {
    // A small graph with merges and branches, then every node as a candidate top.
    let (mut space, general) = seeded();
    let mut parents: Vec<Vec<u8>> = vec![vec![]];
    for id in 2..=9u8 {
        let link = u8::max(1, id.saturating_sub(3));
        parents.push(vec![link]);
        reply(
            &mut space,
            id,
            &[link],
            general,
            1_000 + i64::from(id) * 100,
        );
    }
    // One merge reply so carving below it has a multi-parent node to consider.
    post(
        &mut space,
        NodeHeader::topology(nid(20), vec![nid(5), nid(6)], NodeKind::Message, 3_000),
        PostTarget::Topic(general),
    )
    .expect("merge reply");
    assert_invariants(&space);

    let mut compared = 0;
    for top in 2..=6u8 {
        let plan = match preview(&space, &[nid(top)]) {
            Ok(plan) => plan,
            Err(_) => continue,
        };
        assert_eq!(plan.home, general);
        let mut carved = space.clone();
        let target = tid(40 + top);
        name(
            &mut carved,
            &[nid(top)],
            &format!("carve-{top}"),
            LensKind::Stream,
            ctx(4_000),
            target,
        )
        .expect("previewed carves must apply");
        assert_eq!(
            resolve(&carved).members(target),
            plan.nodes,
            "preview and name disagree for top {top}"
        );
        compared += 1;
    }
    assert!(compared >= 3, "the parity check must actually run");
}

/// Regression for issue #32: selecting a topic's root previewed as carvable
/// while `Name` refused it as `WholeTopic`.
// r[verify req-dag-07]
// r[verify req-dag-08]
#[test]
fn preview_refuses_a_whole_topic_carve_exactly_like_name() {
    let room = tid(1);
    let mut space = SpaceState::new();
    post(
        &mut space,
        NodeHeader::topology(nid(1), vec![], NodeKind::Message, 1_000),
        PostTarget::NewTopic {
            topic_id: room,
            slug: "room".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("root");
    post(
        &mut space,
        NodeHeader::topology(nid(2), vec![nid(1)], NodeKind::Message, 1_100),
        PostTarget::Topic(room),
    )
    .expect("reply");
    assert_invariants(&space);

    // Positive control: the reply alone is carvable, and both agree on it.
    let plan = preview(&space, &[nid(2)]).expect("the reply alone is carvable");
    let mut carved = space.clone();
    let target = name(
        &mut carved,
        &[nid(2)],
        "reply-only",
        LensKind::Stream,
        ctx(2_000),
        tid(2),
    )
    .expect("name applies the previewed carve");
    assert_eq!(resolve(&carved).members(target), plan.nodes);

    // The whole topic: both refuse with exactly the same code. The slug and
    // topic id are fresh, so nothing but the whole-topic rule can refuse.
    let expected = RefusalCode::WholeTopic { topic_id: room };
    assert_eq!(preview(&space, &[nid(1)]), Err(expected.clone()));
    let mut named = space.clone();
    assert_eq!(
        name(
            &mut named,
            &[nid(1)],
            "fresh-slug",
            LensKind::Stream,
            ctx(2_000),
            tid(3),
        ),
        Err(expected.clone())
    );
    assert_eq!(named, space, "REQ-DAG-08: refused Name mutated state");

    // A slug collision does not change the refusal: the graph-derived refusal
    // wins, because `Preview` has no slug to check.
    let mut colliding = space.clone();
    assert_eq!(
        name(
            &mut colliding,
            &[nid(1)],
            "room",
            LensKind::Stream,
            ctx(2_000),
            tid(3),
        ),
        Err(expected.clone())
    );
    assert_eq!(colliding, space, "REQ-DAG-08: refused Name mutated state");
}

// r[verify req-dag-06]
#[test]
fn name_then_unname_restores_the_partition_and_clears_the_ledger() {
    let (mut space, _general) = branchy();
    let before_rows = space.topics.clone();
    let before_merges = space.merge_homes.clone();
    let before_ownership = resolve(&space);

    let tangent = tid(3);
    name(
        &mut space,
        &[nid(2)],
        "tangent",
        LensKind::Stream,
        ctx(2_000),
        tangent,
    )
    .expect("name");
    assert_eq!(space.move_ledger.len(), 1, "the carve is recorded");
    assert_invariants(&space);

    unname(&mut space, tangent).expect("unname");
    assert_eq!(resolve(&space), before_ownership, "partition restored");
    assert_eq!(
        space.topics, before_rows,
        "topic rows restored, including leaves"
    );
    assert_eq!(space.merge_homes, before_merges, "no stale merge homes");
    assert!(space.move_ledger.is_empty(), "no stale ledger rows");

    // And it is reversible enough to do twice.
    let again = tid(4);
    name(
        &mut space,
        &[nid(2)],
        "tangent",
        LensKind::Stream,
        ctx(2_500),
        again,
    )
    .expect("name");
    unname(&mut space, again).expect("unname");
    assert!(space.move_ledger.is_empty());
}

// r[verify req-dag-06]
#[test]
fn move_and_reverse_move_are_lossless() {
    let (mut space, general, other) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    let before_rows = space.topics.clone();
    let before_ownership = resolve(&space);

    move_run(&mut space, &[nid(2)], other, ctx(3_000)).expect("move into the other topic");
    assert_eq!(resolve(&space).home_of(&nid(2)), Some(other));
    assert_invariants(&space);

    move_run(&mut space, &[nid(2)], general, ctx(3_100)).expect("move back");
    assert_eq!(resolve(&space), before_ownership, "ownership restored");
    assert_eq!(
        space.topics[&general].origins, before_rows[&general].origins,
        "origins restored"
    );
    assert!(
        space.move_ledger.is_empty(),
        "the reverse move leaves zero stale rows: {:?}",
        space.move_ledger
    );
    assert_invariants(&space);
}

// r[verify req-dag-08]
#[test]
fn refusals_are_typed_and_atomic() {
    let (space, general) = branchy();
    let mut probe = space.clone();

    // EmptyTops
    let before = probe.clone();
    assert_eq!(
        preview(&probe, &[]),
        Err(RefusalCode::EmptyTops),
        "REQ-DAG-07 refusal"
    );
    assert_eq!(probe, before, "REQ-DAG-08: refusal changed state");

    // UnknownNode
    assert_eq!(
        preview(&probe, &[nid(99)]),
        Err(RefusalCode::UnknownNode { node_id: nid(99) })
    );

    // TopsSpanTopics
    let (mut two, _, other) = two_topics();
    reply(&mut two, 2, &[1], general, 1_100);
    post(
        &mut two,
        NodeHeader::topology(nid(51), vec![nid(50)], NodeKind::Message, 2_100),
        PostTarget::Topic(other),
    )
    .expect("reply in other topic");
    assert_eq!(
        preview(&two, &[nid(2), nid(51)]),
        Err(RefusalCode::TopsSpanTopics)
    );

    // WholeTopic: naming everything the topic holds
    let mut whole = probe.clone();
    let before = whole.clone();
    assert_eq!(
        name(
            &mut whole,
            &[nid(1)],
            "everything",
            LensKind::Stream,
            ctx(9_000),
            tid(6)
        ),
        Err(RefusalCode::WholeTopic { topic_id: general })
    );
    assert_eq!(whole, before, "REQ-DAG-08: refused Name mutated state");

    // UnknownTopic on Move / Rename / Unname
    assert_eq!(
        move_run(&mut probe, &[nid(2)], tid(9), ctx(9_000)),
        Err(RefusalCode::UnknownTopic { topic_id: tid(9) })
    );
    assert_eq!(
        rename(&mut probe, tid(9), "nope"),
        Err(RefusalCode::UnknownTopic { topic_id: tid(9) })
    );
    assert_eq!(
        unname(&mut probe, tid(9)),
        Err(RefusalCode::UnknownTopic { topic_id: tid(9) })
    );

    // TopLevelTopic
    assert_eq!(
        unname(&mut probe, general),
        Err(RefusalCode::TopLevelTopic { topic_id: general })
    );

    // DuplicateSlug
    assert_eq!(
        rename(&mut probe, general, "general"),
        Ok(()),
        "renaming to your own slug is a no-op, not a collision"
    );
    assert!(
        preview(&probe, &[nid(2)]).is_ok(),
        "sanity: the fixture is carvable"
    );
    let duplicate = name(
        &mut probe,
        &[nid(2)],
        "general",
        LensKind::Stream,
        ctx(9_500),
        tid(7),
    );
    assert_eq!(
        duplicate,
        Err(RefusalCode::DuplicateSlug {
            slug: "general".to_owned()
        })
    );

    // EmptyParentsOnNonEmptyTopic
    let mut root_again = probe.clone();
    assert_eq!(
        post(
            &mut root_again,
            NodeHeader::topology(nid(70), vec![], NodeKind::Message, 9_900),
            PostTarget::Topic(general)
        ),
        Err(RefusalCode::EmptyParentsOnNonEmptyTopic { topic_id: general })
    );

    // UnattachedReply: naming the wrong topic for the reply's parents.
    let (mut split, _, other2) = two_topics();
    reply(&mut split, 2, &[1], general, 1_100);
    assert_eq!(
        post(
            &mut split,
            NodeHeader::topology(nid(71), vec![nid(2)], NodeKind::Message, 9_900),
            PostTarget::Topic(other2)
        ),
        Err(RefusalCode::UnattachedReply {
            suggested_topic: Some(general)
        })
    );

    // Unknown parent
    assert_eq!(
        post(
            &mut split,
            NodeHeader::topology(nid(72), vec![nid(98)], NodeKind::Message, 9_900),
            PostTarget::Topic(general)
        ),
        Err(RefusalCode::UnknownNode { node_id: nid(98) })
    );
}

// r[verify req-dag-10+2]
#[test]
fn a_carve_records_the_merge_home_of_a_node_it_splits() {
    // Z <- P, Z <- Q, N.parents = [P, Q]. Carving P takes N along (it descends
    // from P inside the topic), so N's parents end up in two topics.
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100); // P
    reply(&mut space, 3, &[1], general, 1_200); // Q
    post(
        &mut space,
        NodeHeader::topology(nid(4), vec![nid(2), nid(3)], NodeKind::Message, 1_300),
        PostTarget::Topic(general),
    )
    .expect("merge reply");

    let tangent = tid(3);
    let plan = preview(&space, &[nid(2)]).expect("carvable");
    assert_eq!(
        plan.nodes,
        BTreeSet::from([nid(2), nid(4)]),
        "the carve takes the run root and the merge reply below it"
    );
    name(
        &mut space,
        &[nid(2)],
        "tangent",
        LensKind::Stream,
        ctx(2_000),
        tangent,
    )
    .expect("name");

    assert_eq!(
        space.merge_homes.get(&nid(4)),
        Some(&nid(2)),
        "the split merge node continues through the first parent in its new home"
    );
    assert_invariants(&space);

    // The reason the record exists: dissolving the destination must still leave
    // every node with exactly one valid home.
    unname(&mut space, tangent).expect("unname");
    assert_invariants(&space);
    assert!(
        space.merge_homes.is_empty(),
        "back in one topic, the split record is no longer load-bearing"
    );
    assert_eq!(resolve(&space).home_of(&nid(4)), Some(general));
}

// r[verify req-dag-10+2]
// r[verify req-dag-04]
#[test]
fn a_carve_records_the_merge_home_of_an_outside_run_origin() {
    // general: Z <- P1, Z <- P2. O.parents = [P1, P2] starts `detail`, a carved
    // topic. Moving P2 out of general splits O — which is outside the run — so
    // the carve has to record O's continuation or a later Unname has no
    // destination for it.
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100); // P1
    reply(&mut space, 3, &[1], general, 1_200); // P2
    post(
        &mut space,
        NodeHeader::topology(nid(4), vec![nid(2), nid(3)], NodeKind::Message, 1_300),
        PostTarget::Topic(general),
    )
    .expect("merge reply O");

    let detail = tid(3);
    name(
        &mut space,
        &[nid(4)],
        "detail",
        LensKind::Stream,
        ctx(2_000),
        detail,
    )
    .expect("carve O");
    assert_invariants(&space);

    let moved = tid(4);
    // A fresh destination top-level topic for the run.
    post(
        &mut space,
        NodeHeader::topology(nid(60), vec![], NodeKind::Message, 2_500),
        PostTarget::NewTopic {
            topic_id: moved,
            slug: "moved".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("destination root");

    name(
        &mut space,
        &[nid(3)],
        "p2-run",
        LensKind::Stream,
        ctx(3_000),
        tid(5),
    )
    .expect("carve P2 away");
    assert_eq!(
        space.merge_homes.get(&nid(4)),
        Some(&nid(2)),
        "the outside-run origin continues through parents[0]"
    );
    assert_eq!(resolve(&space).home_of(&nid(4)), Some(detail));
    assert_invariants(&space);

    // And the promise the record makes: unname still dissolves cleanly.
    unname(&mut space, detail).expect("unname detail");
    assert_invariants(&space);
    assert_eq!(resolve(&space).home_of(&nid(4)), Some(general));
}

// r[verify req-dag-06]
// r[verify req-dag-10+2]
#[test]
fn naming_an_already_split_merge_keeps_its_anchor_across_unname() {
    // #44: room A holds root `a`; room B holds root `b`. Merge `m` names its
    // parents in the order [b, a] and posts into A, so it continues through `a`
    // and `merge_homes[m]` must record `a`.
    //
    // `Name [m]` makes `m` a run root of a fresh topic. `m` is *not* newly
    // split by that carve — it was already split before it moved, and its
    // anchor is what `Unname` reads to find the way home. Recomputing that
    // anchor during the carve would fall back to `parents[0]` (`b`) and undo it.
    let (mut space, room_a, room_b) = two_topics();
    let a = nid(1);
    let b = nid(50);
    let merge = post(
        &mut space,
        NodeHeader::topology(nid(4), vec![b, a], NodeKind::Message, 2_100),
        PostTarget::Topic(room_a),
    )
    .expect("merge into room a");

    assert_eq!(resolve(&space).home_of(&merge), Some(room_a));
    assert_eq!(
        space.merge_homes.get(&merge),
        Some(&a),
        "a merge posted into A continues through the first parent A owns"
    );

    let before_topics = space.topics.clone();
    let before_merges = space.merge_homes.clone();
    let before_ownership = resolve(&space);

    let thread = tid(3);
    name(
        &mut space,
        &[merge],
        "thread",
        LensKind::Stream,
        ctx(3_000),
        thread,
    )
    .expect("name the already-split merge");
    assert_eq!(
        resolve(&space).home_of(&merge),
        Some(thread),
        "the named merge lives in its new topic"
    );
    assert_eq!(
        space.merge_homes.get(&merge),
        Some(&a),
        "REQ-DAG-10: naming an already-split merge must not rewrite its anchor"
    );
    assert_invariants(&space);

    unname(&mut space, thread).expect("unname the fresh topic");
    assert_eq!(
        resolve(&space),
        before_ownership,
        "REQ-DAG-06: Name then Unname restores the ownership partition"
    );
    assert_eq!(
        resolve(&space).home_of(&merge),
        Some(room_a),
        "the merge returns to the room it was posted in, not the other parent's"
    );
    assert_ne!(resolve(&space).home_of(&merge), Some(room_b));
    assert_eq!(space.merge_homes, before_merges, "merge anchors restored");
    assert_eq!(space.topics, before_topics, "topic rows restored");
    assert!(space.move_ledger.is_empty(), "no stale ledger rows");
    assert_invariants(&space);
}

// r[verify req-dag-11+2]
#[test]
fn annotations_follow_their_target_through_name_move_and_unname() {
    let (mut space, general) = branchy();
    let (_, other) = (general, tid(2));
    // A second topic to move into.
    post(
        &mut space,
        NodeHeader::topology(nid(50), vec![], NodeKind::Message, 1_400),
        PostTarget::NewTopic {
            topic_id: other,
            slug: "other".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("second root");

    for (index, kind) in [
        NodeKind::Edit,
        NodeKind::Redact,
        NodeKind::Reaction,
        NodeKind::Vote,
    ]
    .into_iter()
    .enumerate()
    {
        let id = 40 + u8::try_from(index).expect("small index");
        // Vote must target a Proposal; the others target the message.
        let target = if kind == NodeKind::Vote {
            post(
                &mut space,
                NodeHeader::topology(nid(30), vec![nid(1)], NodeKind::Proposal, 1_350),
                PostTarget::Topic(general),
            )
            .expect("proposal");
            nid(30)
        } else {
            nid(3)
        };
        annotate(&mut space, id, kind, target.0[0], 1_400 + i64::from(id))
            .expect("annotation accepted");
    }
    assert_invariants(&space);

    let follow = |space: &SpaceState, kind: NodeKind, id: u8| {
        let home = resolve(space).home_of(&nid(id)).expect("annotation homed");
        assert_eq!(
            Some(home),
            resolve(space).home_of(&nid(if kind == NodeKind::Vote { 30 } else { 3 })),
            "{kind:?} must follow its target"
        );
        home
    };

    for (index, kind) in [
        NodeKind::Edit,
        NodeKind::Redact,
        NodeKind::Reaction,
        NodeKind::Vote,
    ]
    .into_iter()
    .enumerate()
    {
        let id = 40 + u8::try_from(index).expect("small index");
        assert_eq!(follow(&space, kind, id), general);
    }

    let tangent = tid(3);
    name(
        &mut space,
        &[nid(3)],
        "tangent",
        LensKind::Stream,
        ctx(2_000),
        tangent,
    )
    .expect("name");
    assert_invariants(&space);
    for (index, kind) in [NodeKind::Edit, NodeKind::Redact, NodeKind::Reaction]
        .into_iter()
        .enumerate()
    {
        let id = 40 + u8::try_from(index).expect("small index");
        assert_eq!(follow(&space, kind, id), tangent, "after Name");
    }

    // The ballot follows its Proposal, which stayed behind in `general`.
    assert_eq!(follow(&space, NodeKind::Vote, 43), general);

    // Unname puts the run back, and the annotations ride it back for free.
    unname(&mut space, tangent).expect("unname");
    assert_invariants(&space);
    for (index, kind) in [NodeKind::Edit, NodeKind::Redact, NodeKind::Reaction]
        .into_iter()
        .enumerate()
    {
        let id = 40 + u8::try_from(index).expect("small index");
        assert_eq!(follow(&space, kind, id), general, "after Unname");
    }

    // Name again, then move the run into the other topic.
    let tangent = tid(4);
    name(
        &mut space,
        &[nid(3)],
        "tangent",
        LensKind::Stream,
        ctx(2_500),
        tangent,
    )
    .expect("name");
    move_run(&mut space, &[nid(3)], other, ctx(3_000)).expect("move the run");
    assert_invariants(&space);
    assert!(
        !space.topics.contains_key(&tangent),
        "the emptied carved topic is consumed by the move"
    );
    for (index, kind) in [NodeKind::Edit, NodeKind::Redact, NodeKind::Reaction]
        .into_iter()
        .enumerate()
    {
        let id = 40 + u8::try_from(index).expect("small index");
        assert_eq!(follow(&space, kind, id), other, "after Move");
    }
}

// r[verify req-dag-11+2]
#[test]
fn a_vote_must_target_a_proposal_and_never_enters_the_topology() {
    let (mut space, general) = branchy();
    assert_eq!(
        annotate(&mut space, 40, NodeKind::Vote, 3, 1_400),
        Err(RefusalCode::UnknownNode { node_id: nid(3) }),
        "a ballot on a message is refused"
    );

    post(
        &mut space,
        NodeHeader::topology(nid(30), vec![nid(1)], NodeKind::Proposal, 1_350),
        PostTarget::Topic(general),
    )
    .expect("proposal");
    annotate(&mut space, 41, NodeKind::Vote, 30, 1_450).expect("ballot on a proposal");

    let ownership = resolve(&space);
    assert_eq!(ownership.annotations.get(&nid(41)), Some(&general));
    assert!(
        !space.topics[&general].leaves.contains(&nid(41)),
        "hundreds of ballots must never enter `leaves`"
    );
    assert!(!space.merge_homes.contains_key(&nid(41)));
    assert_invariants(&space);

    // An annotation whose target is missing is refused, not silently stored.
    assert_eq!(
        annotate(&mut space, 42, NodeKind::Reaction, 77, 1_500),
        Err(RefusalCode::UnknownNode { node_id: nid(77) })
    );
    // And an annotation cannot carry parents.
    let mut parented = NodeHeader::annotation(nid(43), NodeKind::Edit, nid(3), 1_600);
    parented.parents.push(nid(2));
    assert_eq!(
        post(&mut space, parented, PostTarget::Topic(general)),
        Err(RefusalCode::DisconnectedRun)
    );
}

// r[verify req-dag-14]
#[test]
fn a_system_event_carves_exactly_like_a_message() {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    // A replyable room event: a real node with real parents.
    reply_kind(&mut space, 3, &[2], general, NodeKind::SystemEvent, 1_200);
    reply(&mut space, 4, &[2], general, 1_300);
    reply_kind(&mut space, 5, &[3], general, NodeKind::SystemEvent, 1_400);
    assert_invariants(&space);

    let plan = preview(&space, &[nid(3)]).expect("a SystemEvent can be a top");
    assert_eq!(plan.nodes, BTreeSet::from([nid(3), nid(5)]));
    assert_eq!(plan.run_root, nid(3));

    let tangent = tid(3);
    name(
        &mut space,
        &[nid(3)],
        "events",
        LensKind::Stream,
        ctx(2_000),
        tangent,
    )
    .expect("carve the event run");
    assert_invariants(&space);
    assert_eq!(
        resolve(&space).home_of(&nid(5)),
        Some(tangent),
        "a SystemEvent is owned and carved like any message"
    );
    assert!(space.topics[&tangent].leaves.contains(&nid(5)));

    // It also feeds the raw liveness inputs, which is why events are replyable
    // room activity rather than an out-of-band banner.
    let rhythm = rhythm(&space, tangent, 5_000);
    assert_eq!(rhythm.last_authored_ms, 1_400);
    assert_eq!(rhythm.gap_count, 1);
}

#[test]
fn an_emptied_top_level_topic_persists_and_takes_a_fresh_root() {
    let (mut space, general, other) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);

    // A carved topic that loses its last node is consumed by the move.
    let carved = tid(3);
    name(
        &mut space,
        &[nid(2)],
        "carved",
        LensKind::Stream,
        ctx(2_000),
        carved,
    )
    .expect("name");
    move_run(&mut space, &[nid(2)], other, ctx(3_000)).expect("move the run");
    assert!(
        !space.topics.contains_key(&carved),
        "a carved topic that loses its last node is consumed"
    );

    // A top-level topic emptied the same way keeps its identity, slug, and
    // subscriptions, and is top-level by `original_origin`, not by extent.
    move_run(&mut space, &[nid(1)], other, ctx(3_100)).expect("move the root's run");
    let emptied = &space.topics[&general];
    assert_eq!(emptied.slug, "general", "the slug survives");
    assert!(emptied.origins.is_empty(), "no origins left");
    assert!(emptied.leaves.is_empty(), "no frontier left");
    assert_eq!(
        emptied.original_origin,
        nid(1),
        "the identity anchor is immutable"
    );
    assert!(passband_dag::is_top_level(&space, general));

    // And it accepts a fresh parentless root (RFC 001 §2.4).
    post(
        &mut space,
        NodeHeader::topology(nid(80), vec![], NodeKind::Message, 4_000),
        PostTarget::Topic(general),
    )
    .expect("an emptied top-level topic takes a fresh root");
    assert_eq!(
        space.topics[&general].origins,
        BTreeSet::from([nid(80)]),
        "the fresh root becomes the topic's origin"
    );
    assert_invariants(&space);
}

#[test]
fn rhythm_reports_raw_inputs_not_scores() {
    let (mut space, general) = seeded();
    // Gaps of 1 s, 2 s, 4 s: median 2 s, one gap per bucket.
    reply(&mut space, 2, &[1], general, 2_000);
    reply(&mut space, 3, &[2], general, 4_000);
    reply(&mut space, 4, &[3], general, 8_000);

    let inputs = rhythm(&space, general, 9_000);
    assert_eq!(inputs.last_authored_ms, 8_000);
    assert_eq!(inputs.gap_count, 3);
    assert_eq!(inputs.median_gap_ms, 2_000);
    let histogram = inputs.log_gap_histogram.clone().expect("histogram");
    let total: u32 = histogram.iter().map(|(_, count)| count).sum();
    assert_eq!(total, 3);
    assert!(
        histogram.iter().all(|(bucket, _)| *bucket < 60),
        "buckets stay inside the pinned 60"
    );

    // A reply authored "before" its parent is still measured in DAG order, not
    // arrival order.
    let (mut inverted, topic) = seeded();
    reply(&mut inverted, 2, &[1], topic, 5_000);
    let inverted_inputs = rhythm(&inverted, topic, 9_000);
    assert_eq!(inverted_inputs.last_authored_ms, 5_000);
    assert_eq!(inverted_inputs.gap_count, 1);

    // An empty topic has no evidence, not a zero score.
    let empty = rhythm(&inverted, tid(9), 9_000);
    assert_eq!(empty.gap_count, 0);
    assert_eq!(empty.last_authored_ms, 0);
    assert!(empty.log_gap_histogram.is_none());
}

#[test]
fn leaves_are_recomputed_as_merges_land() {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[1], general, 1_200);
    post(
        &mut space,
        NodeHeader::topology(nid(4), vec![nid(2), nid(3)], NodeKind::Message, 1_300),
        PostTarget::Topic(general),
    )
    .expect("merge");
    assert_eq!(space.topics[&general].leaves, BTreeSet::from([nid(4)]));
    assert_invariants(&space);

    // The merge's parents both sit in one topic, so no split record is needed.
    assert!(space.merge_homes.is_empty());
}

// r[verify req-dag-06]
// r[verify req-dag-07]
// r[verify req-dag-08]
#[test]
fn naming_a_parentless_run_root_is_refused_and_leaks_nothing() {
    // #46: `Move` may relocate a whole top-level run out of its topic, and a
    // top-level topic emptied that way is never deleted (§3.3). The parentless
    // root therefore lives on in another topic, where `Name` used to accept it
    // as a carve target and seat it as the new topic's `original_origin`.
    // §3.1 then calls that topic top-level, and §3.3's `Unname` refuses it for
    // the life of the space: the topic row and its slug leak, and `REQ-DAG-06`
    // cannot hold because the reversal is impossible.
    //
    // §2.4 says the only way to create a top-level topic is a root post into
    // `NewTopic`. `Name` cannot forge one, so the carve is refused instead —
    // and `Preview` refuses identically, because it runs the same solver.
    let a = nid(1);
    let general = tid(1);
    let other = tid(2);
    let mut space = SpaceState::new();
    for (node, topic, slug, at) in [
        (a, general, "general", 1_000),
        (nid(50), other, "other", 2_000),
    ] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![], NodeKind::Message, at),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("root");
    }

    // The whole top-level run leaves `general`, which survives empty (§3.3).
    move_run(&mut space, &[a], other, ctx(3_000)).expect("move the parentless root");
    assert_eq!(resolve(&space).home_of(&a), Some(other));
    assert!(
        space.topics.contains_key(&general),
        "§3.3: an emptied top-level topic is never deleted"
    );
    assert!(
        space.topics[&general].origins.is_empty() && space.topics[&general].leaves.is_empty(),
        "the surviving top-level topic has no frontier"
    );
    // `other` still owns its own root, so this is not a `WholeTopic` carve: the
    // only thing that can and must refuse it is the parentless-root rule.
    assert!(resolve(&space).members(other).len() > 1);

    let before = space.clone();
    let expected = RefusalCode::ParentlessRoot { node_id: a };

    // REQ-DAG-07: preview refuses with the same typed code.
    assert_eq!(
        preview(&space, &[a]),
        Err(expected.clone()),
        "Preview must refuse a parentless run root"
    );

    // REQ-DAG-08: `Name` refuses and leaves Layer 1 + Layer 2 byte-identical.
    let thread = tid(3);
    let outcome = name(
        &mut space,
        &[a],
        "thread",
        LensKind::Stream,
        ctx(4_000),
        thread,
    );
    assert_eq!(
        outcome,
        Err(expected),
        "Name must refuse a parentless run root"
    );
    assert_eq!(space, before, "REQ-DAG-08: refused Name mutated state");
    assert!(
        !space.topics.contains_key(&thread),
        "no topic row may be leaked by a refused Name"
    );

    // And the slug stays free: the refusal did not seat a row that would keep
    // `ensure_slug_free` rejecting the name forever.
    reply(&mut space, 2, &[50], other, 5_000);
    let carved = name(
        &mut space,
        &[nid(2)],
        "thread",
        LensKind::Stream,
        ctx(5_100),
        thread,
    )
    .expect("the same slug is still free for a legal carve");
    assert_eq!(carved, thread);
    assert_invariants(&space);
}

// r[verify req-dag-07]
#[test]
fn a_parentless_root_refuses_as_whole_topic_when_it_is_the_whole_topic() {
    // `Name` never carves an entire topic, so `WholeTopic` is the refusal that
    // tells the client to offer `Rename` instead (§3.3). Every top-level topic
    // holds a parentless root in its `origins` at least once, so the parentless
    // rule must not shadow that better message: it applies only to a partial
    // carve, which is the shape that used to leak.
    let (space, general) = branchy();
    let mut whole = space.clone();
    let before = whole.clone();
    assert_eq!(
        preview(&whole, &[nid(1)]),
        Err(RefusalCode::WholeTopic { topic_id: general }),
        "a full top-level carve keeps its actionable WholeTopic refusal"
    );
    assert_eq!(
        name(
            &mut whole,
            &[nid(1)],
            "everything",
            LensKind::Stream,
            ctx(4_000),
            tid(6),
        ),
        Err(RefusalCode::WholeTopic { topic_id: general }),
        "REQ-DAG-07: Name must agree with Preview"
    );
    assert_eq!(whole, before, "REQ-DAG-08: refused Name mutated state");

    // The same parentless root, carved out of a topic that still owns another
    // root: a partial carve, so the parentless rule is what refuses it. A
    // top-level topic that was emptied and refilled legitimately holds several
    // parentless roots, which is the shape that used to leak.
    let (mut partial, general, other) = two_topics();
    move_run(&mut partial, &[nid(1)], other, ctx(4_050)).expect("empty general");
    post(
        &mut partial,
        NodeHeader::topology(nid(9), vec![], NodeKind::Message, 4_100),
        PostTarget::Topic(general),
    )
    .expect("refill the emptied top-level topic");
    move_run(&mut partial, &[nid(1)], general, ctx(4_150)).expect("move the root back");
    assert_eq!(
        space.topics[&general].origins.len(),
        1,
        "sanity: the first fixture has one root"
    );
    assert_eq!(
        resolve(&partial).members(general),
        BTreeSet::from([nid(1), nid(9)]),
        "the topic now holds two parentless roots"
    );
    assert!(!resolve(&partial).members(other).is_empty());
    let before = partial.clone();
    assert_eq!(
        preview(&partial, &[nid(1)]),
        Err(RefusalCode::ParentlessRoot { node_id: nid(1) })
    );
    assert_eq!(
        name(
            &mut partial,
            &[nid(1)],
            "root-only",
            LensKind::Stream,
            ctx(4_200),
            tid(6),
        ),
        Err(RefusalCode::ParentlessRoot { node_id: nid(1) })
    );
    assert_eq!(partial, before, "REQ-DAG-08: refused Name mutated state");
}

// r[verify req-dag-07]
#[test]
fn move_still_relocates_a_parentless_root() {
    // The refusal belongs to `Name` alone: `Move` legitimately relocates a whole
    // top-level run (§3.3), and the sweep depends on it. This is the positive
    // control that the new rule did not spread to the wrong operation.
    let (mut space, general, other) = two_topics();
    move_run(&mut space, &[nid(1)], other, ctx(3_000)).expect("Move must still accept the root");
    assert_eq!(resolve(&space).home_of(&nid(1)), Some(other));
    assert!(space.topics.contains_key(&general));
    assert_invariants(&space);
}

// r[verify req-dag-06]
// r[verify req-dag-08]
#[test]
fn the_issue_46_reproduction_now_fails_cleanly_instead_of_leaking_a_slug() {
    // The literal five-step reproduction from #46. Before the fix, step 4 was
    // accepted and step 5 refused with `TopLevelTopic`, leaving a topic row and
    // the slug `thread` occupied for the life of the space. Now step 4 refuses,
    // state is untouched, and — the part that matters to a user — the name is
    // still available for a carve that is legal.
    let a = nid(1);
    let b = nid(50);
    let general = tid(1);
    let other = tid(2);
    let thread = tid(3);
    let mut space = SpaceState::new();
    for (node, topic, slug, at) in [(a, general, "general", 1_000), (b, other, "other", 2_000)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![], NodeKind::Message, at),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("root");
    }
    move_run(&mut space, &[a], other, ctx(3_000)).expect("move the parentless root");
    let before = resolve(&space);

    assert_eq!(
        preview(&space, &[a]),
        Err(RefusalCode::ParentlessRoot { node_id: a }),
        "step 3 used to accept"
    );
    let untouched = space.clone();
    assert_eq!(
        name(
            &mut space,
            &[a],
            "thread",
            LensKind::Stream,
            ctx(4_000),
            thread,
        ),
        Err(RefusalCode::ParentlessRoot { node_id: a }),
        "step 4 used to accept"
    );
    assert_eq!(space, untouched, "REQ-DAG-08: nothing changed");
    assert!(
        !space.topics.contains_key(&thread),
        "no topic row leaked, so no `TopLevelTopic` dead end can exist"
    );
    assert_eq!(resolve(&space), before, "the partition is unchanged");

    // The slug `thread` is genuinely free, not silently burned.
    let mut demo = space.clone();
    reply(&mut demo, 2, &[50], other, 4_050);
    let thread2 = name(
        &mut demo,
        &[nid(2)],
        "thread",
        LensKind::Stream,
        ctx(4_100),
        thread,
    );
    assert_eq!(
        thread2,
        Ok(thread),
        "the refused Name must not have reserved the slug"
    );
}

// r[verify req-dag-06]
#[test]
fn naming_a_moved_carve_root_then_unname_returns_it_to_its_seat() {
    // #52, the third `REQ-DAG-06` shape. R is a reply to `general`'s root, so it
    // has exactly one parent and no merge anchor. Moving it into `other` seats
    // it there as a carve root (`other.origins` claims it, since it has no
    // in-topic parent). Naming R and immediately dissolving the name must put R
    // back in `other` — the topic it actually arrived through — not in the
    // topic its one parent happens to sit in.
    //
    // Before the fix, `unname` fell back to `parents.first()` (the root in
    // `general`) because `merge_homes` has no record for a single-parent node,
    // so R silently teleported to `general` and every Mirror agreed.
    let (mut space, general, other) = two_topics();
    let r = reply(&mut space, 2, &[1], general, 1_100);

    move_run(&mut space, &[r], other, ctx(3_000)).expect("move R into other");
    let before_ownership = resolve(&space);
    let before_topics = space.topics.clone();
    let before_merges = space.merge_homes.clone();

    assert_eq!(before_ownership.home_of(&r), Some(other));
    assert!(
        space.topics[&other].origins.contains(&r),
        "a moved reply with no in-topic parent is seated as an origin"
    );
    assert!(
        space.merge_homes.is_empty(),
        "R has one parent, so §3.1 records no merge home: {:?}",
        space.merge_homes
    );
    assert_eq!(space.move_ledger.len(), 1, "the move is recorded");

    let thread = tid(3);
    name(
        &mut space,
        &[r],
        "thread",
        LensKind::Stream,
        ctx(4_000),
        thread,
    )
    .expect("name R");
    assert_eq!(
        resolve(&space).home_of(&r),
        Some(thread),
        "the named run root lives in the fresh topic"
    );
    assert_invariants(&space);

    unname(&mut space, thread).expect("unname the fresh topic");

    assert_eq!(
        resolve(&space),
        before_ownership,
        "REQ-DAG-06: Name then Unname must restore the ownership partition"
    );
    assert_eq!(
        before_ownership.home_of(&r),
        Some(other),
        "…and the restored home is the seat the run arrived through"
    );
    assert_eq!(
        resolve(&space).home_of(&r),
        Some(other),
        "a moved carve root dissolves to its seat, not to its parent's topic"
    );
    assert_ne!(resolve(&space).home_of(&r), Some(general));
    assert_eq!(
        space.topics, before_topics,
        "topic rows restored, leaves too"
    );
    assert_eq!(space.merge_homes, before_merges, "no stale merge homes");
    assert!(
        space
            .move_ledger
            .iter()
            .all(|entry| entry.from_topic != thread && entry.to_topic != thread),
        "REQ-DAG-06: no ledger row mentions the dissolved topic: {:?}",
        space.move_ledger
    );
    // The ledger is deliberately not restored byte-for-byte: `move_ledger` keeps
    // at most one row per run root (§3.1), so `Name` necessarily replaced R's
    // `general -> other` row with `other -> thread`, and dissolving `thread`
    // drops it. What `REQ-DAG-06` requires is zero *stale* rows — none may still
    // claim a move the partition does not reflect — and an empty ledger has
    // none.
    assert!(
        space.move_ledger.is_empty(),
        "no stale ledger rows after the dissolve: {:?}",
        space.move_ledger
    );
    assert_invariants(&space);
}

// ---------------------------------------------------------------------------
// The containment closure a shell selects with (`carve::closure`), and
// `CreateTopic` — the op that gives a client database its first topic.
// ---------------------------------------------------------------------------

/// `closure` is the solver without the commit-only verdicts: it answers with
/// the node set where `preview` refuses, and with exactly `preview`'s set where
/// `preview` plans.
// r[verify req-dag-07]
#[test]
fn closure_is_the_same_walk_as_preview_without_the_commit_only_refusals() {
    let (space, general) = branchy();
    // Every top both solvers know about must produce the same node set; only
    // the verdicts differ, so a shell's selection cannot disagree with the plan
    // the commit will apply.
    let mut compared = 0;
    for top in [1_u8, 2, 3, 4] {
        let walk = closure(&space, &[nid(top)]).expect("a known top always has a closure");
        assert_eq!(walk.home, general, "top {top}");
        compared += 1;
        match preview(&space, &[nid(top)]) {
            Ok(plan) => {
                assert_eq!(plan.nodes, walk.nodes, "top {top}: sets must agree");
                assert_eq!(plan.home, walk.home);
            },
            // `WholeTopic` (the root) and `ParentlessRoot` are the only verdicts
            // closure deliberately does not have.
            Err(RefusalCode::WholeTopic { topic_id }) => assert_eq!(topic_id, general),
            Err(RefusalCode::ParentlessRoot { node_id }) => assert_eq!(node_id, nid(top)),
            Err(other) => panic!("unexpected preview refusal for top {top}: {other:?}"),
        }
    }
    assert!(compared >= 3, "the parity check must actually run");

    // The root is the whole topic: `preview` refuses, `closure` still names the
    // rows so a selection can outline them and attach the reason.
    assert_eq!(
        preview(&space, &[nid(1)]),
        Err(RefusalCode::WholeTopic { topic_id: general })
    );
    assert_eq!(
        closure(&space, &[nid(1)]).expect("closure").nodes,
        BTreeSet::from([nid(1), nid(2), nid(3), nid(4)]),
        "the closure of the root is the whole topic, refusal notwithstanding"
    );

    // Containment stops at another topic's node; when the run beyond it belongs
    // back to the home topic, the closure refuses with the same `StrandedReply`
    // preview gives, naming the same stranded vertex — both come from this one
    // walk.
    let mut tunnel = SpaceState::new();
    let general = tid(1);
    let other = tid(2);
    for (id, parents) in [(1_u8, vec![]), (2, vec![nid(1)]), (3, vec![nid(2)])] {
        tunnel.nodes.insert(
            nid(id),
            NodeHeader::topology(nid(id), parents, NodeKind::Message, 1_000),
        );
    }
    let mut home_topic =
        passband_dag::new_topic(general, "general".to_owned(), LensKind::Stream, nid(1));
    home_topic.origins = SortedSet::from([nid(1), nid(3)]);
    tunnel.topics.insert(general, home_topic);
    let mut tunnel_topic =
        passband_dag::new_topic(other, "other".to_owned(), LensKind::Stream, nid(2));
    tunnel_topic.origins = SortedSet::from([nid(2)]);
    tunnel.topics.insert(other, tunnel_topic);

    let stranded = RefusalCode::StrandedReply {
        topic_id: general,
        node_id: nid(3),
    };
    assert_eq!(
        closure(&tunnel, &[nid(1)]),
        Err(stranded.clone()),
        "node 3 is home again but sits below another topic's node"
    );
    assert_eq!(
        preview(&tunnel, &[nid(1)]),
        Err(stranded),
        "the stranded vertex is the walk's, so both calls name the same node"
    );
}

/// `closure` refuses a selection that is not a run exactly as `solve` does, and
/// never by guessing: an unknown id, an annotation, no tops at all, or tops in
/// two topics.
// r[verify req-dag-07]
#[test]
fn closure_refuses_what_is_not_a_selection() {
    let (mut space, _general) = branchy();
    annotate(&mut space, 90, NodeKind::Reaction, 3, 1_400).expect("annotation");

    assert_eq!(closure(&space, &[]), Err(RefusalCode::EmptyTops));
    assert_eq!(
        closure(&space, &[nid(200)]),
        Err(RefusalCode::UnknownNode { node_id: nid(200) }),
        "an id the Space does not hold"
    );
    assert_eq!(
        closure(&space, &[nid(90)]),
        Err(RefusalCode::UnknownNode { node_id: nid(90) }),
        "an annotation is never carveable (REQ-DAG-11)"
    );

    // Two tops whose runs never meet form two roots: closure answers with both
    // (the one-run rule is `solve`'s), and `solve` refuses the same set.
    let (mut space, general) = branchy();
    reply(&mut space, 10, &[3], general, 1_500);
    let both = closure(&space, &[nid(10), nid(4)]).expect("both tops share a home");
    assert_eq!(both.nodes, BTreeSet::from([nid(10), nid(4)]));
    assert_eq!(
        passband_dag::solve(&space, &[nid(10), nid(4)]),
        Err(RefusalCode::DisconnectedRun),
        "the two branches are one closure and two runs"
    );

    // Tops in different topics have no shared home to carve out of.
    let (mut space, _general, other) = two_topics();
    reply(&mut space, 3, &[1], _general, 1_500);
    assert_eq!(
        closure(&space, &[nid(3), nid(50)]),
        Err(RefusalCode::TopsSpanTopics)
    );
    assert!(space.topics.contains_key(&other));
}

/// A node reachable two ways is only counted once, and closure over a top that
/// is already an interior node returns its subtree, not the whole topic.
// r[verify req-dag-07]
#[test]
fn closure_walks_a_merge_once_and_starts_from_any_interior_node() {
    let (mut space, general) = branchy();
    // 2 <- 3 and 2 <- 4, then a merge 5 over both: the closure below 2 must
    // contain 5 exactly once even though both its parents lead to it.
    reply(&mut space, 5, &[3, 4], general, 1_700);
    assert_invariants(&space);

    let from_two = closure(&space, &[nid(2)]).expect("closure");
    assert_eq!(
        from_two.nodes,
        BTreeSet::from([nid(2), nid(3), nid(4), nid(5)])
    );
    assert_eq!(
        closure(&space, &[nid(5)]).expect("closure").nodes,
        BTreeSet::from([nid(5)]),
        "a merge top carries only itself"
    );
}

// r[verify req-dag-13]
#[test]
fn create_topic_refuses_a_taken_id_an_unknown_root_and_a_duplicate_slug() {
    let (mut space, general) = seeded();
    let before = space.clone();

    // The id is the actor's claim inside the signed op: a second op naming it is
    // a different claim, so it is refused rather than "already applied".
    assert_eq!(
        create_topic(&mut space, general, nid(1), "other-slug", LensKind::Stream),
        Err(RefusalCode::DuplicateSlug {
            slug: "other-slug".to_owned()
        })
    );
    // A node the Space does not hold, and an annotation, can never open a topic.
    assert_eq!(
        create_topic(&mut space, tid(5), nid(200), "fresh", LensKind::Stream),
        Err(RefusalCode::UnknownNode { node_id: nid(200) })
    );
    let mut with_note = space.clone();
    annotate(&mut with_note, 91, NodeKind::Reaction, 1, 1_400).expect("annotation");
    assert_eq!(
        create_topic(&mut with_note, tid(5), nid(91), "fresh", LensKind::Stream),
        Err(RefusalCode::UnknownNode { node_id: nid(91) }),
        "REQ-DAG-11: an annotation never opens a topic"
    );
    // A Hub stores `(space, slug)` uniquely, so a slug another topic holds is
    // refused here too — otherwise a client would derive a partition its Hub
    // refuses to store.
    assert_eq!(
        create_topic(&mut space, tid(5), nid(1), "general", LensKind::Stream),
        Err(RefusalCode::DuplicateSlug {
            slug: "general".to_owned()
        })
    );
    // Every refusal left the state byte-identical (REQ-DAG-08).
    assert_eq!(space, before, "a refused CreateTopic mutated the state");

    // The success case, and the flow a shell actually walks: the root arrives
    // first as a bare Layer 1 header with no home (a `Post` a `NewTopic` root
    // carries), and this op is what gives it one. Until it runs the store has
    // no topics at all, which is exactly the state a carve could not preview.
    let mut fresh = SpaceState::new();
    fresh.nodes.insert(
        nid(7),
        NodeHeader::topology(nid(7), vec![], NodeKind::Message, 1_000),
    );
    assert_eq!(resolve(&fresh).home_of(&nid(7)), None, "no topic yet");
    create_topic(&mut fresh, tid(5), nid(7), "general", LensKind::Board)
        .expect("the root opens the topic");
    assert_invariants(&fresh);
    assert_eq!(
        resolve(&fresh).home_of(&nid(7)),
        Some(tid(5)),
        "the root now has a home, so a carve can be previewed"
    );
    let created = &fresh.topics[&tid(5)];
    assert_eq!(created.slug, "general");
    assert_eq!(created.default_lens, LensKind::Board);
    assert_eq!(created.original_origin, nid(7));
    assert_eq!(created.origins, BTreeSet::from([nid(7)]));
    assert_eq!(created.leaves, BTreeSet::from([nid(7)]));
}

/// Which `CreateTopic` its author's `Post` covers (RFC 001 §2.4).
// r[verify req-dag-13]
#[test]
fn only_an_authors_own_unopened_root_is_covered_by_post() {
    let (author, other) = (PrincipalId([1; 32]), PrincipalId([2; 32]));
    let (mut space, general) = seeded();
    for (id, parents) in [(7, vec![]), (8, vec![nid(7)])] {
        let header = NodeHeader::topology(nid(id), parents, NodeKind::Message, 1_000);
        space.nodes.insert(nid(id), header);
    }
    // Neither the reply nor the reaction has a home, like the root they hang off.
    let reaction = NodeHeader::annotation(nid(90), NodeKind::Reaction, nid(7), 1_400);
    space.nodes.insert(nid(90), reaction);
    let create = |topic_id, root| SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: SpaceId([0; 32]),
        actor: author,
        device_seq: 0,
        prev_op_id: None,
        authored_at_ms: 1_000,
        op: NamingOpKind::CreateTopic {
            topic_id,
            root: nid(root),
            slug: "fresh".to_owned(),
            default_lens: LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let covered = |space: &SpaceState, op: &SignedNamingOp| {
        opens_own_root(space, &resolve(space), op, |_| Some(author))
    };

    let open = create(tid(5), 7);
    assert!(covered(&space, &open));
    assert!(!opens_own_root(&space, &resolve(&space), &open, |_| Some(
        other
    )));
    assert!(!opens_own_root(&space, &resolve(&space), &open, |_| None));
    assert!(!covered(&space, &create(tid(5), 8)), "a reply");
    assert!(!covered(&space, &create(tid(5), 90)), "an annotation");
    assert!(!covered(&space, &create(tid(5), 200)), "an unknown node");
    assert!(!covered(&space, &create(tid(5), 1)), "already in general");
    let mut proposed = open.clone();
    proposed.proposal_ref = Some(nid(1));
    assert!(!covered(&space, &proposed));
    let mut rename = open.clone();
    rename.op = NamingOpKind::Rename {
        topic_id: tid(5),
        slug: "fresh".to_owned(),
    };
    assert!(!covered(&space, &rename));

    assert_eq!(passband_dag::apply_one(&mut space, &open), Ok(true));
    assert!(covered(&space, &open), "a repeat changes nothing");
    assert!(!covered(&space, &create(tid(6), 7)));
    move_run(&mut space, &[nid(8)], general, ctx(2_000)).expect("the reply moves");
    move_run(&mut space, &[nid(7)], general, ctx(2_000)).expect("the root moves");
    assert_eq!(resolve(&space).home_of(&nid(7)), Some(general));
    assert!(!covered(&space, &open), "Post does not undo a Move");
}

#[test]
fn resolve_with_defects_handles_duplicate_parents_and_unreachable_cycles() {
    let mut space = SpaceState::new();
    let root = nid(1);
    let dup_child = nid(2);
    let cyc_a = nid(3);
    let cyc_b = nid(4);
    space.nodes.insert(
        root,
        NodeHeader::topology(root, vec![], NodeKind::Message, 1),
    );
    create_topic(&mut space, tid(1), root, "general", LensKind::Stream).expect("topic");

    // Duplicate parent reference must still resolve cleanly once the parent resolves.
    space.nodes.insert(
        dup_child,
        NodeHeader::topology(dup_child, vec![root, root], NodeKind::Message, 2),
    );
    // Mutual cycle stays unreachable and produces deterministic Unreachable defects.
    space.nodes.insert(
        cyc_a,
        NodeHeader::topology(cyc_a, vec![cyc_b], NodeKind::Message, 3),
    );
    space.nodes.insert(
        cyc_b,
        NodeHeader::topology(cyc_b, vec![cyc_a], NodeKind::Message, 4),
    );

    let res = passband_dag::ownership::resolve_with_defects(&space);
    assert_eq!(res.ownership.home_of(&dup_child), Some(tid(1)));
    assert_eq!(res.ownership.home_of(&cyc_a), None);
    assert_eq!(res.ownership.home_of(&cyc_b), None);
    assert_eq!(
        res.defects,
        vec![
            passband_dag::ownership::OwnershipDefect::Unreachable { node_id: cyc_a },
            passband_dag::ownership::OwnershipDefect::Unreachable { node_id: cyc_b },
        ]
    );
}
