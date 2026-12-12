// SPDX-License-Identifier: AGPL-3.0-only

//! Naming replay follows the Space `seq` order wherever a seq stream exists
//! (RFC 001 §3.6, RFC 003 §1.4).
//!
//! `(prev_op_id, authored_at_ms, op_id)` is the *recovery* order for a log
//! rebuilt without an unbroken `seq` stream. A Hub that holds the stream orders
//! by `seq`, and so must every Mirror and client that catches up from it.
//!
//! Two properties are pinned here, because they fail differently:
//!
//! * **op order** — a client whose clock lags authors a dependent op *after* the
//!   op it depends on. The live Hub is right; a timestamp sort is not.
//! * **node/op interleaving** — the Hub's `dag_nodes.seq` and `space_events.seq`
//!   come from one counter, so a node posted after a carve is not a node that
//!   was present when the carve ran. Rebuilding with every node first silently
//!   places it somewhere else (the owner's addition to #131).

mod common;

use std::collections::BTreeSet;

use common::{
    FixtureVerifier, T0, key, layer2_snapshot, message, post_root, post_root_at, replayed,
    sign_op_at, store, submit_post, topic,
};
use passband_dag::PostTarget;
use passband_hub::store::{
    HubStore, NamingPlan, RefChanges, VerifiedNamingOp, VerifiedNode, plan_execution,
};
use passband_proto::{
    LensKind, NamingOpKind, NodeId, SignedNamingOp, SpaceId, SpaceVisibility, TopicId,
    canonical_cbor, node_id,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x37; 32]);

/// Applies one naming op through the live write path, exactly as a live Hub does.
///
/// The ref plan is the pure engine's own (`plan_execution`) against the state the
/// store holds at the moment of the write, so what this commits is what a live
/// `Frame::NamingOp` commits — not a hand-written ref set that could disagree
/// with the engine.
async fn live_apply(store: &HubStore, op: &SignedNamingOp) {
    try_live_apply(store, op)
        .await
        .expect("the live Hub accepts the op");
}

/// [`live_apply`], for a caller that expects the Hub to refuse.
async fn try_live_apply(
    store: &HubStore,
    op: &SignedNamingOp,
) -> Result<(), passband_proto::RefusalCode> {
    let state = store.space_state(SPACE).await.unwrap();
    let refs = plan_execution(&state, op)?;
    let verified = VerifiedNamingOp::verified(op, &FixtureVerifier).unwrap();
    store
        .apply_naming(
            SPACE,
            &NamingPlan {
                base: store.space_cursor(SPACE).await.unwrap(),
                op_id: *op.op_id,
                refs,
            },
            &verified,
        )
        .await
        .map(|_| ())
        .map_err(|_| passband_proto::RefusalCode::DuplicateSlug {
            slug: String::new(),
        })
}

/// Destroys the Layer 2 rows a replay re-derives from the ops, but keeps the
/// Hub's own `space_events` / `dag_nodes` and `merge_homes`.
///
/// That is a Hub restarting against its own Postgres — the resurrection #131 is
/// about — so the stored stream still carries its real `seq`s and must replay in
/// that order.
///
/// `merge_homes` is deliberately **kept**, and that is a limit worth stating in
/// the test rather than papering over: a multi-parent merge's *continuing side*
/// is a client choice no signature carries (RFC 001 §3.4; the reason `Frame` has
/// no field for it, #69), so a replay cannot invent it from the signed stream.
/// Losing that table loses the choice. What the interleaving fixes is everything
/// else — including that a merge admitted at `seq` n is not retroactively carved
/// by an op at `seq` n-1.
async fn wipe_layer2(pool: &PgPool) {
    for table in ["topic_origins", "topic_leaves", "move_ledger", "topics"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(pool)
            .await
            .unwrap();
    }
}

/// Rebuilds Layer 2 from the Space's own stored stream with no upload, the way a
/// Hub that lost its derived rows does.
async fn rebuild_from_stored_stream(store: &HubStore) -> passband_hub::store::SeededNaming {
    store
        .seed_naming(SPACE, &[])
        .await
        .expect("the stored stream replays")
}

fn topics_of(state: &passband_dag::SpaceState) -> BTreeSet<(TopicId, String)> {
    state
        .topics
        .values()
        .map(|row| (row.topic_id, row.slug.clone()))
        .collect()
}

/// `general` with root `a` and replies `b`, `c`; returns `(a, b, c)`.
async fn seeded_space(store: &HubStore) -> (NodeId, NodeId, NodeId) {
    seeded_space_at(store, T0).await
}

/// The same, with an explicit client clock on the `CreateTopic` that opens
/// `general`.
///
/// The dependent-op case needs the `CreateTopic` stamped *later* than the `Name`
/// that depends on it: with the default `T0` the recovery order already sorts the
/// `CreateTopic` first, so a timestamp order and a seq order agree and the test
/// would pass on `main`.
async fn seeded_space_at(store: &HubStore, created_at_ms: i64) -> (NodeId, NodeId, NodeId) {
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    let a = node_id(&root.envelope);
    post_root_at(store, SPACE, &root, topic(1), "general", created_at_ms).await;
    let b = message(SPACE, 1, vec![a], "b");
    let b_id = node_id(&b.envelope);
    submit_post(store, SPACE, &b).await.unwrap();
    let c = message(SPACE, 2, vec![b_id], "c");
    let c_id = node_id(&c.envelope);
    submit_post(store, SPACE, &c).await.unwrap();
    (a, b_id, c_id)
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_rebuild_follows_the_space_seq_order_for_a_dependent_name(pool: PgPool) {
    // The card's first required case, with the op it names: a dependent **`Name`**
    // authored *earlier* by the client's clock than the op that created its
    // subject. Same shape as the #88 counterexample, so a recovery-order rebuild
    // skips it with `UnknownNode` and the rebuilt topic set is short one run.
    //
    // The dependent `Name` carves `b` out of `general` into `tangent`, stamped at
    // t=1000, while the `CreateTopic` that opened `general` — and the replies it
    // depends on — are stamped *later* (t=5000). A timestamp sort therefore runs
    // the `Name` before anything it names exists. With the default `T0` on the
    // `CreateTopic` the sort would still put the `CreateTopic` first and this test
    // would pass on `main`, which is why the clock is stated here.
    let store = store(&pool).await;
    let (_a, b_id, _c_id) = seeded_space_at(&store, T0 + 5_000).await;

    let carve = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![b_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        // Authored *earlier* than everything it depends on.
        T0 + 1_000,
        &key(),
    );
    live_apply(&store, &carve).await;

    let live = replayed(&pool, SPACE).await;
    let live_topics = topics_of(&live);
    assert_eq!(
        live_topics,
        BTreeSet::from([
            (topic(1), "general".to_owned()),
            (topic(2), "tangent".to_owned()),
        ]),
        "the live Hub opened the carved topic"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;

    assert!(
        rebuilt.skipped.is_empty(),
        "no op in a seq-ordered stream may be skipped, got {}: {:?}",
        rebuilt.skipped.len(),
        rebuilt.skipped
    );
    assert_eq!(
        topics_of(&after),
        live_topics,
        "the rebuild reproduces the live topic set"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "a resurrected Hub is byte-identical to the Hub that died"
    );
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn the_first_sequenced_of_two_conflicting_ops_wins_on_both_paths(pool: PgPool) {
    // The card's second required case: the **first-sequenced** of two conflicting
    // ops wins, on both paths.
    //
    // "Both paths" only means something if the rebuild is handed *both* ops. A
    // pair where the live Hub refuses the second one proves nothing: recovery
    // order and seq order then agree trivially, because only one op is in the
    // log. So this fixture stores two ops that both apply on their own but
    // disagree as a pair, with client clocks reversed against the stream:
    //
    //   seq n   : Unname(tangent)        authored t=9000
    //   seq n+1 : Rename(tangent, "keep") authored t=1000
    //
    // Under the stream order the topic is unnamed at the end, and the later
    // `Rename` is skipped (`UnknownTopic`) — the live Hub's own outcome.
    // Under recovery order the two swap: `Rename` runs first, `Unname` dissolves
    // the topic afterwards, and the *slug* the rebuild reports is the renamed
    // one. Different partition, different Layer 2, both from the same signed log
    // — which is the divergence #131 is about.
    let store = store(&pool).await;
    let (_a, b_id, _c_id) = seeded_space(&store).await;

    // The topic both ops act on.
    let carve = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![b_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 5_000,
        &key(),
    );
    live_apply(&store, &carve).await;

    // Sequenced first, stamped with the *later* clock.
    let unname = sign_op_at(
        SPACE,
        NamingOpKind::Unname { topic_id: topic(5) },
        T0 + 9_000,
        &key(),
    );
    live_apply(&store, &unname).await;

    // Recreates the topic so the second conflicting op has a subject, stamped
    // *earlier* than the `Unname` above. Recovery order therefore runs it first.
    let recreate = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![b_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 1_000,
        &key(),
    );
    live_apply(&store, &recreate).await;

    // The conflicting pair: both apply, in this order, to the same topic.
    let rename = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(5),
            slug: "keep".into(),
        },
        T0 + 2_000,
        &key(),
    );
    live_apply(&store, &rename).await;

    let live = replayed(&pool, SPACE).await;
    assert_eq!(
        live.topics.get(&topic(5)).map(|row| row.slug.as_str()),
        Some("keep"),
        "live: the later-sequenced rename is the last write"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    // Both ops the fixture is about are really in the stored log: without this
    // the test would be the vacuous shape the last round shipped.
    let stored: Vec<[u8; 32]> = store
        .naming_log(SPACE)
        .await
        .unwrap()
        .iter()
        .map(|op| op.op_id.into())
        .collect();
    for op in [&unname, &recreate, &rename] {
        assert!(
            stored.contains(&op.op_id.into()),
            "the signed op must be in the rebuilt history, not refused out of it"
        );
    }

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;

    assert!(
        rebuilt.skipped.is_empty(),
        "no skip in a seq-ordered stream, got {}: {:?}",
        rebuilt.skipped.len(),
        rebuilt.skipped
    );
    assert_eq!(
        after.topics.get(&topic(5)).map(|row| row.slug.as_str()),
        Some("keep"),
        "the rebuild keeps the same winner the live Hub did"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "conflicts resolve identically on both paths"
    );
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_rebuild_interleaves_nodes_and_ops_at_their_shared_seq(pool: PgPool) {
    // The owner's addition to #131, through the real Hub paths. `general` holds
    // `a` with replies `x` and `m`. `Name(tops=[m])` opens `c`, then `q` is posted
    // into `general` with parents `[m, x]` — after `m` has left, so it merges back
    // in with anchor `x` (RFC 001 §3.4).
    //
    // Rebuilding with every node already present lets the carve's descendant
    // closure drag `q` into `c` instead: `home(q) = c`, `merge_homes[q] = m`,
    // nothing skipped, no defect. That is the silent divergence this test pins.
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    let a = node_id(&root.envelope);
    post_root(&store, SPACE, &root, topic(1), "general").await;

    let x = message(SPACE, 1, vec![a], "x");
    let x_id = node_id(&x.envelope);
    submit_post(&store, SPACE, &x).await.unwrap();
    let m = message(SPACE, 2, vec![a], "m");
    let m_id = node_id(&m.envelope);
    submit_post(&store, SPACE, &m).await.unwrap();

    // The carve of `m` out of `general`.
    let carve = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(4),
            tops: vec![m_id],
            slug: "c".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 2_000,
        &key(),
    );
    live_apply(&store, &carve).await;

    // `q` merges `m` (now in `c`) and `x` (still in `general`). The Hub's live
    // Post path refuses a multi-parent merge today (`Frame` carries no
    // continuing-side field, #69), so the merge is admitted by the same pure
    // engine a Post uses and committed through `append_post`.
    let q = message(SPACE, 3, vec![m_id, x_id], "q");
    let q_id = node_id(&q.envelope);
    let state = store.space_state(SPACE).await.unwrap();
    let refs = merge_refs(&state, &q, topic(1));
    store
        .append_post(
            SPACE,
            &VerifiedNode::verify(&canonical_cbor(&q), &FixtureVerifier).unwrap(),
            passband_hub::store::PostPlan {
                base: store.space_cursor(SPACE).await.unwrap(),
                refs: &refs,
                create_topic: None,
            },
        )
        .await
        .expect("the Hub seats the merge");

    let live = replayed(&pool, SPACE).await;
    let home = passband_dag::ownership::resolve(&live);
    assert_eq!(
        home.home_of(&q_id),
        Some(topic(1)),
        "live: q stays in the room it was posted into"
    );
    assert_eq!(
        live.merge_homes.get(&q_id),
        Some(&x_id),
        "live: q's split anchor is the parent still in general"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;
    let home = passband_dag::ownership::resolve(&after);

    assert!(
        rebuilt.skipped.is_empty(),
        "no op is skipped in a seq-ordered stream: {:?}",
        rebuilt.skipped
    );
    assert_eq!(
        home.home_of(&q_id),
        Some(topic(1)),
        "the rebuild must not drag q into c with the run it merged"
    );
    assert_eq!(
        after.merge_homes.get(&q_id),
        Some(&x_id),
        "and must keep the anchor the live Hub recorded"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "a resurrected Hub is byte-identical to the Hub that died"
    );
}

/// Admits `q` as a multi-parent merge continuing through `continuing`.
///
/// `passband_dag::ops::post` records the anchor itself when the target topic owns
/// one of the parents, so this is the pure engine's own admission — the same call
/// the live Post path makes, with the continuing side stated explicitly because
/// `Frame` has no field for it yet (#69).
fn merge_refs(
    before: &passband_dag::SpaceState,
    node: &passband_proto::WireNode,
    continuing: TopicId,
) -> RefChanges {
    let mut after = before.clone();
    passband_dag::post(
        &mut after,
        passband_dag::NodeHeader::topology(
            node_id(&node.envelope),
            node.envelope.parents.clone(),
            node.envelope.kind,
            node.envelope.authored_at_ms,
        ),
        PostTarget::Topic(continuing),
    )
    .expect("the engine admits the merge");
    RefChanges::diff(before, &after)
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_seeded_suffix_is_committed_in_the_order_it_was_applied(pool: PgPool) {
    // The reviewer's second finding on #131 round 1: fresh seed ops were *applied*
    // in recovery order but assigned new `seq`s in *upload* order, so the next
    // rebuild of the stored prefix replayed an order that never produced these
    // rows. The fix commits each accepted op at the next `seq` in the order it was
    // applied.
    //
    // Uploaded deliberately out of recovery order: the caller lists the later
    // `Name` first. `seed_naming` must still commit them in one consistent order,
    // and a wipe-and-rebuild of what it committed must land on the same partition.
    let store = store(&pool).await;
    let (_a, b_id, c_id) = seeded_space_at(&store, T0).await;

    // `Name(b)` needs `general` to exist; `seed_naming` replays the suffix on top
    // of the stored stream, so both ops apply. Clocks are reversed relative to the
    // upload order on purpose.
    let later = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(6),
            tops: vec![c_id],
            slug: "later-uploaded".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 6_000,
        &key(),
    );
    let earlier = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(7),
            tops: vec![b_id],
            slug: "earlier-uploaded".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 3_000,
        &key(),
    );

    let seeded = store
        .seed_naming(
            SPACE,
            &[
                VerifiedNamingOp::verified(&later, &FixtureVerifier).unwrap(),
                VerifiedNamingOp::verified(&earlier, &FixtureVerifier).unwrap(),
            ],
        )
        .await
        .expect("a suffix whose names both apply is seedable");
    assert_eq!(
        seeded.appended.len(),
        2,
        "both uploaded names were accepted and committed"
    );
    let committed_order: Vec<[u8; 32]> = seeded.appended.clone();
    let seeded_layer2 = layer2_snapshot(&pool).await;

    // A Hub that lost its derived rows, and whose only input is its own stream.
    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    assert!(
        rebuilt.skipped.is_empty(),
        "the committed order re-admits every op it committed: {:?}",
        rebuilt.skipped
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        seeded_layer2,
        "the rebuild reproduces the rows the seeding wrote"
    );

    // And the committed `seq` order is the applied order, read back from the
    // stream itself: `naming_log` is ordered by `seq`.
    let stored = store.naming_log(SPACE).await.unwrap();
    let stored_suffix: Vec<[u8; 32]> = stored
        .iter()
        .filter(|op| committed_order.contains(&op.op_id))
        .map(|op| op.op_id.into())
        .collect::<Vec<[u8; 32]>>();
    assert_eq!(
        stored_suffix, committed_order,
        "the stored stream carries the suffix in the order it was applied, not uploaded"
    );
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_skipped_suffix_op_stays_in_the_signed_history(pool: PgPool) {
    // The reviewer's third finding on #131 round 2: the suffix append loop
    // iterated only the ops the replay *applied*, so a skipped upload was
    // neither appended nor reported. `origin/main` appended every fresh op, and
    // a skip is an outcome of applying an op, not a reason to drop its bytes
    // (RFC 001 §3.6, RFC 003 §2.3).
    //
    // The fixture is a `Name` whose subject never reached this Hub: the carve
    // answers `UnknownNode` and cannot produce a row, so it is skipped — and it
    // still has to be in `naming_log`, survive `skipped`, and replay the same
    // way after a wipe and rebuild.
    let store = store(&pool).await;
    let (_a, _b_id, _c_id) = seeded_space_at(&store, T0).await;

    // A node id nothing on this Hub holds.
    let ghost = NodeId([0xA5; 32]);
    let orphan = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(9),
            tops: vec![ghost],
            slug: "orphaned".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 4_000,
        &key(),
    );

    let seeded = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&orphan, &FixtureVerifier).unwrap()],
        )
        .await
        .expect("an upload with no subject is still seedable");
    assert!(
        seeded.appended.contains(&orphan.op_id.into()),
        "a skipped upload is still signed history and must be appended: {:?}",
        seeded.appended
    );
    assert!(
        seeded.skipped.contains(&orphan.op_id.into()),
        "and the caller must be told the replay could not apply it: {:?}",
        seeded.skipped
    );
    assert!(
        store
            .naming_log(SPACE)
            .await
            .unwrap()
            .iter()
            .any(|op| op.op_id == orphan.op_id),
        "the op is in the Space's stream"
    );

    // A wipe and rebuild of what seeding committed still carries it.
    let seeded_layer2 = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let stored: Vec<[u8; 32]> = store
        .naming_log(SPACE)
        .await
        .unwrap()
        .iter()
        .map(|op| op.op_id.into())
        .collect();
    assert!(
        stored.contains(&orphan.op_id.into()),
        "the suffix op survives the wipe because it lives in the stream, not the rows"
    );
    assert!(
        rebuilt.skipped.contains(&orphan.op_id.into()),
        "the rebuild skips it for the same reason the seeding did: {:?}",
        rebuilt.skipped
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        seeded_layer2,
        "the rebuild reproduces the rows the seeding wrote"
    );
}
