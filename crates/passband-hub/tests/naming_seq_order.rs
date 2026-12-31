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
    sign_op_at, store, submit, submit_post, topic,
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

/// Drop the derived partition, keeping the signed stream and the separate
/// admission history. A rebuild must recreate even the live split records.
async fn wipe_layer2(pool: &PgPool) {
    for table in [
        "topic_origins",
        "topic_leaves",
        "move_ledger",
        "merge_homes",
        "topics",
    ] {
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

    let cursor = store.space_cursor(SPACE).await.unwrap();
    let repeat = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&carve, &FixtureVerifier).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(repeat.cursor, cursor);
    assert!(repeat.appended.is_empty());
    assert!(
        repeat.applied_retry.is_empty(),
        "already applied, not retried"
    );
    assert!(repeat.skipped.is_empty(), "already applied, not skipped");
    assert!(!repeat.refs_written);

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
    // The conflict has to be *visible in the rebuilt history*, or the test proves
    // nothing: a pair where only the winner is stored replays identically under
    // either order. So the loser reaches the stream the way a heal push delivers
    // it — through `seed_naming`, which records a signed op even when the replay
    // skips it (RFC 001 §3.6, RFC 003 §2.3). Both ops are then in
    // `space_events`, and the only thing that decides the outcome is their order.
    //
    // Two `Name`s claim the *same slug* for *different topic ids*, which is the
    // one genuinely conflicting shape: each applies alone from an empty state, so
    // the conflict is not "the Hub refused an op it would refuse anywhere".
    //
    //   seq n     : Name(T5, tops=[b], "tangent")  authored t=9000   ← first
    //   seq n + 1 : Name(T6, tops=[c], "tangent")  authored t=1000   ← loser
    //
    // Seq order keeps T5 and skips T6 on the slug. Timestamp order runs T6 first,
    // keeps T6, and skips T5 — a different topic id, so the assertion can tell
    // the two orders apart instead of commuting to the same answer.
    let store = store(&pool).await;
    let (_a, b_id, c_id) = seeded_space(&store).await;

    // Sequenced first, stamped with the *later* clock: the winner under seq order.
    let first = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![b_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 9_000,
        &key(),
    );
    live_apply(&store, &first).await;

    // Sequenced second, stamped *earlier*: the recovery order would run it first
    // and keep it instead. The live Hub refuses it on the slug, which is exactly
    // the outcome a first-sequenced-wins rule predicts for the loser.
    let second = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(6),
            tops: vec![c_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 1_000,
        &key(),
    );
    let refused_live = try_live_apply(&store, &second).await;
    assert!(
        refused_live.is_err(),
        "the live Hub refuses the second claimant on the slug: {refused_live:?}"
    );

    // The loser still belongs in the signed history: a client that authored it
    // holds it, and a heal push delivers it. `seed_naming` records it at the next
    // `seq` even though the replay skips it.
    let seeded = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&second, &FixtureVerifier).unwrap()],
        )
        .await
        .expect("a skipped upload is still seedable");
    assert!(
        seeded.appended.contains(&second.op_id.into()),
        "the losing op must be in the stream, not dropped: {:?}",
        seeded.appended
    );

    let live = replayed(&pool, SPACE).await;
    assert_eq!(
        live.topics.get(&topic(5)).map(|row| row.slug.as_str()),
        Some("tangent"),
        "live: the first-sequenced claimant owns the slug"
    );
    assert!(
        !live.topics.contains_key(&topic(6)),
        "live: the later-sequenced claimant was refused"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    // Both ops the fixture is about really are in the stored log: without this
    // the test would be the vacuous shape the last round shipped.
    let stored: Vec<[u8; 32]> = store
        .naming_log(SPACE)
        .await
        .unwrap()
        .iter()
        .map(|op| op.op_id.into())
        .collect();
    for op in [&first, &second] {
        assert!(
            stored.contains(&op.op_id.into()),
            "both signed ops must be in the rebuilt history, not only the winner"
        );
    }

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;

    assert_eq!(
        after.topics.get(&topic(5)).map(|row| row.slug.as_str()),
        Some("tangent"),
        "the rebuild keeps the first-sequenced claimant, like the live Hub did"
    );
    assert!(
        !after.topics.contains_key(&topic(6)),
        "the rebuild must not hand the slug to the later-sequenced claimant \
         (a timestamp sort would: it is stamped t={})",
        T0 + 1_000
    );
    let expected_skip: [u8; 32] = second.op_id.into();
    assert_eq!(
        rebuilt.skipped,
        vec![expected_skip],
        "and the loser is reported as the skipped op, not silently dropped: {:?}",
        rebuilt.skipped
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

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_skipped_rename_does_not_poison_the_rebuild_allowance(pool: PgPool) {
    // Finding 3a on #131 round 3. `Layer2Allowance::from_ops` used to be built
    // from *every stored op*, skipped ones included, and `assert_justified` then
    // demanded the rebuilt topic carry the skipped `Rename`'s slug. So a Hub
    // whose own stream held one skipped upload could not rebuild: `B` comes back
    // with its original slug while the allowance insisted on `claimed`, and the
    // stored stream failed with `InvalidPlan`.
    //
    // The allowance must describe the rows the write is entitled to produce —
    // i.e. the ops that actually applied.
    let store = store(&pool).await;
    let (_a, b_id, _c_id) = seeded_space_at(&store, T0).await;

    // `b` is carved into its own topic so it has a slug to be renamed.
    let carve = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(4),
            tops: vec![b_id],
            slug: "a-own".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 2_000,
        &key(),
    );
    live_apply(&store, &carve).await;

    // A second topic holding the slug the skipped rename will want.
    let claimant = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![_c_id],
            slug: "claimed".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 3_000,
        &key(),
    );
    live_apply(&store, &claimant).await;

    // Renames `b`'s topic to a slug another topic already holds: skipped on the
    // slug, recorded at its `seq` all the same.
    let skipped = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(4),
            slug: "claimed".into(),
        },
        T0 + 4_000,
        &key(),
    );
    let seeded = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&skipped, &FixtureVerifier).unwrap()],
        )
        .await
        .expect("a skipped rename is still seedable");
    assert!(
        seeded.appended.contains(&skipped.op_id.into()),
        "the skipped rename is signed history: {:?}",
        seeded.appended
    );
    assert!(
        seeded.skipped.contains(&skipped.op_id.into()),
        "and it is reported skipped: {:?}",
        seeded.skipped
    );

    // The rebuild must not fail, and must land on the slug the rename did NOT
    // win — `a-own`, because `claimed` belongs to the other topic.
    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;
    assert_eq!(
        after.topics.get(&topic(4)).map(|row| row.slug.as_str()),
        Some("a-own"),
        "the skipped rename changed nothing, so the rebuild keeps the old slug"
    );
    assert!(
        rebuilt.skipped.contains(&skipped.op_id.into()),
        "and it is still reported as skipped after the rebuild: {:?}",
        rebuilt.skipped
    );
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_split_push_converges_when_the_root_arrives_later(pool: PgPool) {
    // Finding 3b on #131 round 3: a retryable skip used to become permanent.
    //
    // `HealPush` delivers a `CreateTopic(root)` before `root` has reached this
    // Hub: the op is stored at its `seq` and skipped. When `root` finally arrives
    // it lands at a *higher* `seq`, so a purely positional replay always meets
    // the op before its subject — the op is skipped forever and the topic never
    // appears. RFC 003 §1.4 requires a merge from partial caches to converge, so
    // the recorded-but-skipped op has to get one more chance once its nodes are
    // in, without losing its place in the byte-exact stream.
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();

    let root = message(SPACE, 0, vec![], "root");
    let root_id = node_id(&root.envelope);
    let create = sign_op_at(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id: topic(1),
            root: root_id,
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 1_000,
        &key(),
    );

    // Split push, part one: the op without its root.
    let first = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&create, &FixtureVerifier).unwrap()],
        )
        .await
        .expect("an op whose root is absent is still seedable");
    assert!(
        first.skipped.contains(&create.op_id.into()),
        "the op cannot apply yet: {:?}",
        first.skipped
    );
    let before = replayed(&pool, SPACE).await;
    assert!(
        !before.topics.contains_key(&topic(1)),
        "the topic does not exist while its root is missing"
    );
    let seq_before = store.space_cursor(SPACE).await.unwrap().seq;

    let repeat = store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(&create, &FixtureVerifier).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(repeat.cursor.seq, seq_before);
    assert_eq!(repeat.skipped, first.skipped, "one skip per signed op");
    assert!(repeat.applied_retry.is_empty());

    // Split push, part two: the **node** arrives on its own. It is a Layer 1
    // write — deliberately not `post_root_at`, which would mint a second
    // `CreateTopic` and collide with the one already in the stream.
    submit(&store, SPACE, &root)
        .await
        .expect("the root node reaches the Hub");
    let second = store.seed_naming(SPACE, &[]).await.expect("replay");

    let after = replayed(&pool, SPACE).await;
    assert!(
        after.topics.contains_key(&topic(1)),
        "the recorded CreateTopic must take effect once its root is in — \
         otherwise a partial upload can never converge (RFC 003 §1.4)"
    );
    assert_eq!(
        after.topics.get(&topic(1)).map(|row| row.slug.as_str()),
        Some("general"),
        "and with the slug it asked for"
    );
    assert!(
        !second.skipped.contains(&create.op_id.into()),
        "the retried op is no longer skipped: {:?}",
        second.skipped
    );
    // The op kept its original position: the stream is one event per op and
    // gains no second copy of the same bytes.
    let stored: Vec<[u8; 32]> = store
        .naming_log(SPACE)
        .await
        .unwrap()
        .iter()
        .map(|op| op.op_id.into())
        .collect();
    assert_eq!(
        stored
            .iter()
            .filter(|id| **id == Into::<[u8; 32]>::into(create.op_id))
            .count(),
        1,
        "exactly one copy of the signed op in the stream, got {}",
        stored.len()
    );
    assert_eq!(second.applied_retry, vec![*create.op_id]);

    // And the converged stream rebuilds to the same partition.
    let live_layer2 = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    assert!(
        rebuilt.skipped.is_empty(),
        "a converged stream rebuilds without skips: {:?}",
        rebuilt.skipped
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "and reproduces the rows"
    );
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_rebuild_uses_the_anchor_at_the_nodes_own_seq_not_the_final_table(pool: PgPool) {
    // Finding 4 on #131 round 3. `load_stream` read the **current** `merge_homes`
    // table, but that table is Layer 2: `prune_merge_homes` deletes an anchor as
    // soon as the node's parents are back in one topic. So a later carve can
    // remove an anchor that `q`'s own earlier `seq` still needed — the rebuild
    // then cannot place `q`, defers it, and the dependent carve after it is
    // skipped.
    //
    // Sequence, all in `seq` order: `general` = a with x, m. `Name([m])` opens
    // `c`. `q = merge(m, x)` continues through `x`, landing in `general`. Then
    // `Name([q])` carves `q` into `d`. At that point `q`'s parents are no longer
    // split *within a single topic read*, so the live `merge_homes[q]` row is
    // pruned — but the rebuild still needs it at `q`'s seq.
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

    let carve_c = sign_op_at(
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
    live_apply(&store, &carve_c).await;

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

    // Rewrite the fixture so the dependent carve happens **while the parents are
    // still split**, and only then does a later op reunite them.
    //
    // Ordering: carve `c`, post `q` (merge, continues `x`), carve `d` from `[q]`
    // — at this point a replay that has no anchor for `q` cannot place it, defers
    // it, and so has nothing to carve: the op is skipped. Finally `Unname(c)`
    // reunites `m` with `x`, which is what prunes `q`'s anchor from the live
    // projection. So the final rows are reachable, but the anchor was needed in
    // the middle and the projection no longer has it.
    let carve_d = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![q_id],
            slug: "d".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 3_000,
        &key(),
    );
    live_apply(&store, &carve_d).await;

    let unname_c = sign_op_at(
        SPACE,
        NamingOpKind::Unname { topic_id: topic(4) },
        T0 + 4_000,
        &key(),
    );
    live_apply(&store, &unname_c).await;

    let live = replayed(&pool, SPACE).await;
    let home = passband_dag::ownership::resolve(&live);
    assert_eq!(
        home.home_of(&q_id),
        Some(topic(5)),
        "live: q was carved into d while its parents were still split"
    );

    let live_projection: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT node_id FROM merge_homes WHERE space_id = $1")
            .bind(SPACE.0.as_slice())
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        !live_projection.contains(&q_id.0.to_vec()),
        "precondition: the final merge_homes table no longer holds q's anchor"
    );

    // A fresh client missed the split entirely. It must get the admission
    // anchor to replay the intervening carve, just like a recovering Hub.
    let snapshot = store.frontier_snapshot(SPACE, &[]).await.unwrap();
    assert!(
        snapshot.merge_anchors.contains(&(q_id, x_id)),
        "frontier sync lost the original parent of the pruned merge"
    );

    let live_layer2 = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_stream(&store).await;
    let after = replayed(&pool, SPACE).await;
    let home = passband_dag::ownership::resolve(&after);

    // The invariant the fix exists for: the rebuild was handed the anchor that
    // was live *at q's own stream position*, not the pruned final projection.
    //
    // `seed_naming` rebalances after the stream pass, so a *deferred* q would be
    // rescued there and the home alone cannot tell the two paths apart — the
    // pure-`passband-dag` probe is what showed the difference (deferred plus a
    // skipped carve). What this asserts is the contract at the Hub boundary:
    // `seed_naming` reports no skip and reproduces the partition, for a Space
    // whose final `merge_homes` table has legitimately lost the anchor.
    assert!(
        rebuilt.skipped.is_empty(),
        "the rebuild must place q again, not defer it and skip the carve after \
         it: {:?}",
        rebuilt.skipped
    );
    assert_eq!(
        home.home_of(&q_id),
        Some(topic(5)),
        "the rebuild reproduces q's home"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "a resurrected Hub is byte-identical to the Hub that died"
    );

    // Split again with q outside the run as d's origin. RFC 001 3.4
    // requires signed parent zero (m), not the old admission anchor x.
    live_apply(&store, &signed_name(topic(6), m_id, "split")).await;
    assert_eq!(
        replayed(&pool, SPACE).await.merge_homes.get(&q_id),
        Some(&m_id)
    );
    let rows = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    assert!(rebuild_from_stored_stream(&store).await.skipped.is_empty());
    assert_eq!(
        replayed(&pool, SPACE).await.merge_homes.get(&q_id),
        Some(&m_id)
    );
    assert_eq!(layer2_snapshot(&pool).await, rows);
    assert!(
        store
            .frontier_snapshot(SPACE, &[])
            .await
            .unwrap()
            .merge_anchors
            .contains(&(q_id, x_id))
    );
}

fn signed_name(topic_id: TopicId, top: NodeId, slug: &str) -> SignedNamingOp {
    sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id,
            tops: vec![top],
            slug: slug.into(),
            default_lens: LensKind::Stream,
        },
        T0 + 5_000,
        &key(),
    )
}

// r[verify req-dag-10+2]
#[sqlx::test(migrations = false)]
async fn a_later_split_cannot_invent_a_post_anchor(pool: PgPool) {
    let store = store(&pool).await;
    let (a, _, m) = seeded_space(&store).await;
    let x = message(SPACE, 3, vec![a], "x");
    submit_post(&store, SPACE, &x).await.unwrap();
    let q = message(SPACE, 4, vec![m, node_id(&x.envelope)], "in-topic");
    let id = node_id(&q.envelope);
    submit_post(&store, SPACE, &q).await.unwrap();
    assert!(!replayed(&pool, SPACE).await.merge_homes.contains_key(&id));
    live_apply(&store, &signed_name(topic(5), id, "d")).await;
    live_apply(&store, &signed_name(topic(6), m, "split")).await;
    assert_eq!(replayed(&pool, SPACE).await.merge_homes.get(&id), Some(&m));
    assert!(
        store
            .frontier_snapshot(SPACE, &[])
            .await
            .unwrap()
            .merge_anchors
            .is_empty(),
        "a later carve invented a post anchor"
    );
    let rows = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    assert!(rebuild_from_stored_stream(&store).await.skipped.is_empty());
    assert_eq!(layer2_snapshot(&pool).await, rows);
    assert!(
        store
            .frontier_snapshot(SPACE, &[])
            .await
            .unwrap()
            .merge_anchors
            .is_empty()
    );
}

async fn seed_one(store: &HubStore, op: &SignedNamingOp) -> passband_hub::store::SeededNaming {
    store
        .seed_naming(
            SPACE,
            &[VerifiedNamingOp::verified(op, &FixtureVerifier).unwrap()],
        )
        .await
        .unwrap()
}

fn create_op(root: NodeId, topic_id: TopicId, slug: &str) -> SignedNamingOp {
    sign_op_at(
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: slug.into(),
            default_lens: LensKind::Stream,
        },
        T0 + 1_000,
        &key(),
    )
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn late_root_unlocks_the_dependent_suffix_in_one_call(pool: PgPool) {
    let store = store(&pool).await;
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    let a = node_id(&root.envelope);
    let create = create_op(a, topic(1), "general");
    assert_eq!(seed_one(&store, &create).await.skipped, vec![*create.op_id]);
    submit(&store, SPACE, &root).await.unwrap();
    let child = message(SPACE, 1, vec![a], "reply");
    submit(&store, SPACE, &child).await.unwrap();
    let carve = signed_name(topic(2), node_id(&child.envelope), "branch");
    let result = seed_one(&store, &carve).await;
    assert!(
        result.skipped.is_empty(),
        "dependent Name skipped: {result:?}"
    );
    assert_eq!(result.applied_retry, vec![*create.op_id]);
    assert_eq!(result.appended, vec![*carve.op_id]);
    assert_eq!(store.naming_log(SPACE).await.unwrap(), vec![create, carve]);
    let state = replayed(&pool, SPACE).await;
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&node_id(&child.envelope)),
        Some(topic(2))
    );
    let rows = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    assert!(rebuild_from_stored_stream(&store).await.skipped.is_empty());
    assert_eq!(layer2_snapshot(&pool).await, rows);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn unrelated_writes_do_not_report_a_converged_retry_again(pool: PgPool) {
    let store = store(&pool).await;
    seeded_space(&store).await;
    let other = message(SPACE, 3, vec![], "other");
    let create = create_op(node_id(&other.envelope), topic(2), "other");
    assert_eq!(seed_one(&store, &create).await.skipped, vec![*create.op_id]);
    submit(&store, SPACE, &other).await.unwrap();
    assert_eq!(
        rebuild_from_stored_stream(&store).await.applied_retry,
        vec![*create.op_id]
    );
    let rename = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "lobby".into(),
        },
        T0 + 7_000,
        &key(),
    );
    let result = seed_one(&store, &rename).await;
    assert!(result.refs_written);
    assert!(
        result.applied_retry.is_empty(),
        "old retry reported again: {result:?}"
    );
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_retried_move_can_consume_its_carved_source(pool: PgPool) {
    let store = store(&pool).await;
    let (_, b, _) = seeded_space(&store).await;
    live_apply(&store, &signed_name(topic(2), b, "branch")).await;
    let relocate = sign_op_at(
        SPACE,
        NamingOpKind::Move {
            tops: vec![b],
            dest_topic: topic(3),
        },
        T0 + 6_000,
        &key(),
    );
    assert_eq!(
        seed_one(&store, &relocate).await.skipped,
        vec![*relocate.op_id]
    );
    let other = message(SPACE, 3, vec![], "other");
    submit(&store, SPACE, &other).await.unwrap();
    let dest = create_op(node_id(&other.envelope), topic(3), "dest");
    let result = seed_one(&store, &dest).await;
    assert_eq!(result.applied_retry, vec![*relocate.op_id]);
    assert!(result.skipped.is_empty());
    let state = replayed(&pool, SPACE).await;
    assert!(!state.topics.contains_key(&topic(2)));
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&b),
        Some(topic(3))
    );
    let rows = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    assert!(rebuild_from_stored_stream(&store).await.skipped.is_empty());
    assert_eq!(layer2_snapshot(&pool).await, rows);
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn an_unname_uploaded_before_its_name_survives_a_rebuild(pool: PgPool) {
    let store = store(&pool).await;
    let (_, b, _) = seeded_space(&store).await;
    let unname = |time| {
        sign_op_at(
            SPACE,
            NamingOpKind::Unname { topic_id: topic(2) },
            T0 + time,
            &key(),
        )
    };
    let early = unname(6_000);
    let first = seed_one(&store, &early).await;
    let carve = signed_name(topic(2), b, "branch");
    let second = seed_one(&store, &carve).await;
    let state = replayed(&pool, SPACE).await;
    assert_eq!(
        passband_dag::ownership::resolve(&state).home_of(&b),
        Some(topic(1))
    );
    assert!(!state.topics.contains_key(&topic(2)));
    assert_eq!(first.skipped, vec![*early.op_id]);
    assert!(second.skipped.is_empty());
    let rows = layer2_snapshot(&pool).await;
    wipe_layer2(&pool).await;
    assert!(rebuild_from_stored_stream(&store).await.skipped.is_empty());
    assert_eq!(layer2_snapshot(&pool).await, rows);
    // A distinct Unname after dissolution has nothing left to wait for.
    assert!(seed_one(&store, &unname(7_000)).await.skipped.is_empty());
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn freeing_a_slug_does_not_resurrect_a_refused_claim(pool: PgPool) {
    let store = store(&pool).await;
    let (_, b, _) = seeded_space(&store).await;
    let claim = signed_name(topic(2), b, "general");
    assert_eq!(seed_one(&store, &claim).await.skipped, vec![*claim.op_id]);
    let release = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "lobby".into(),
        },
        T0 + 7_000,
        &key(),
    );
    let result = seed_one(&store, &release).await;
    assert_eq!(result.skipped, vec![*claim.op_id]);
    assert!(result.applied_retry.is_empty());
    assert!(!replayed(&pool, SPACE).await.topics.contains_key(&topic(2)));
    wipe_layer2(&pool).await;
    assert_eq!(
        rebuild_from_stored_stream(&store).await.skipped,
        vec![*claim.op_id]
    );
    assert!(!replayed(&pool, SPACE).await.topics.contains_key(&topic(2)));
}

// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_rebuild_refuses_a_merge_whose_admission_anchor_is_missing(pool: PgPool) {
    // #227 finding 2: `seed_naming` rejected only `report.refused`, then
    // rebalanced, diffed and wrote without inspecting `report.deferred` or the
    // resolver's defects. A merge with no admission anchor is inserted without
    // a home; with no dependent carve there is no skipped op either, so
    // `SeededNaming.skipped` came back empty while Layer 2 had silently lost
    // that node's ownership. Migration 0010's conditional backfill reaches this
    // shape on upgrade because it only backfills nodes with no later naming
    // event.
    let store = store(&pool).await;
    let (a, _, m) = seeded_space(&store).await;
    let x = message(SPACE, 3, vec![a], "x");
    let x_id = node_id(&x.envelope);
    submit_post(&store, SPACE, &x).await.unwrap();
    // Carve `m` out of `general` so a merge of [m, x] is split.
    live_apply(&store, &signed_name(topic(4), m, "branch")).await;
    // Admit q = merge(m, x) continuing through x: this writes the admission
    // anchor into dag_node_merge_anchors.
    let q = message(SPACE, 4, vec![m, x_id], "q");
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
        .expect("the Hub seeds the merge");
    assert_eq!(
        replayed(&pool, SPACE).await.merge_homes.get(&q_id),
        Some(&x_id),
        "precondition: the live Hub recorded the admission anchor"
    );

    // Simulate a node whose historical admission anchor never existed in the
    // anchor table (an upgrade whose conditional backfill skipped it): the
    // stored projection still names the anchor, but rebuild input does not.
    sqlx::query("DELETE FROM dag_node_merge_anchors WHERE space_id = $1 AND node_id = $2")
        .bind(SPACE.0.as_slice())
        .bind(q_id.0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // And the rebuilt state's own stored projection is gone too: wipe Layer 2
    // the way a Hub that lost its derived rows does.
    wipe_layer2(&pool).await;

    // No dependent carve follows `q`, so `skipped` would be empty whether or
    // not the merge was placed. The rebuild must refuse instead of committing
    // a partition that cannot place `q` at its stream position.
    let error = store
        .seed_naming(SPACE, &[])
        .await
        .expect_err("a rebuild cannot place a merge with no admission anchor");
    let message = format!("{error}");
    assert!(
        message.contains("admission anchor is missing"),
        "unexpected refusal: {message}"
    );
    // The failed rebuild committed nothing: no topics came back from a wipe.
    assert!(
        replayed(&pool, SPACE).await.topics.is_empty(),
        "a refused rebuild must not write a partial Layer 2"
    );
}
