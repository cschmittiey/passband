// SPDX-License-Identifier: AGPL-3.0-only

//! Naming replay follows the Space `seq` order wherever a seq stream exists
//! (RFC 001 §3.6, RFC 003 §1.4).
//!
//! `(prev_op_id, authored_at_ms, op_id)` is the *recovery* order for a log
//! rebuilt without an unbroken `seq` stream. A Hub that holds the stream orders
//! by `seq`, and so must every Mirror and client that catches up from it. These
//! tests pin the difference with the counterexample from the #88 round-3 review:
//! a client whose clock is behind authors a dependent op *after* the op it
//! depends on. The live Hub is right; a timestamp sort is not.

mod common;

use std::collections::BTreeSet;

use common::{
    FixtureVerifier, T0, key, layer2_snapshot, message, post_root, replayed, sign_op_at, store,
    submit_post, topic,
};
use passband_hub::store::{HubStore, NamingPlan, VerifiedNamingOp, plan_execution};
use passband_proto::{
    LensKind, NamingOpKind, NodeId, SignedNamingOp, SpaceId, SpaceVisibility, TopicId, node_id,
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
    let state = store.space_state(SPACE).await.unwrap();
    let refs = plan_execution(&state, op).expect("the engine admits the op");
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
        .expect("the live Hub accepts the op");
}

/// Destroys the derived Layer 2 rows but keeps the Hub's own `space_events`.
///
/// That is a Hub restarting against its own Postgres — the resurrection #131 is
/// about — so the stored prefix still carries its real `seq`s and must replay in
/// that order.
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

/// Rebuilds Layer 2 from the Space's own stored log with no upload, the way a
/// Hub that lost its derived rows does.
async fn rebuild_from_stored_log(store: &HubStore) -> passband_hub::store::SeededNaming {
    store
        .seed_naming(SPACE, &[])
        .await
        .expect("the stored log replays")
}

fn topics_of(state: &passband_dag::SpaceState) -> BTreeSet<(TopicId, String)> {
    state
        .topics
        .values()
        .map(|row| (row.topic_id, row.slug.clone()))
        .collect()
}

/// Two topics and a branch the carve can take, with a root `CreateTopic`.
async fn seeded_space(store: &HubStore) -> (NodeId, NodeId) {
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 1)
        .await
        .unwrap();
    let root = message(SPACE, 0, vec![], "root");
    let a = node_id(&root.envelope);
    post_root(store, SPACE, &root, topic(1), "general").await;
    let b = message(SPACE, 1, vec![a], "b");
    let b_id = node_id(&b.envelope);
    submit_post(store, SPACE, &b).await.unwrap();
    let c = message(SPACE, 2, vec![b_id], "c");
    let c_id = node_id(&c.envelope);
    submit_post(store, SPACE, &c).await.unwrap();
    (a, c_id)
}

// r[verify req-dag-13]
#[sqlx::test(migrations = false)]
async fn a_rebuild_follows_the_space_seq_order_not_the_client_clock(pool: PgPool) {
    // The counterexample from the #88 round-3 review, verbatim: a carve of `c`
    // out of `general` is authored *later* by the wall clock (t=2000) than the
    // dependent `Rename` of the topic it creates (t=1000). Both carry
    // `prev_op_id: None`, which is what a real client writes.
    //
    // The live Hub sequences the carve first, so the Rename has a topic to
    // rename. A rebuild that sorts by `(authored_at_ms, op_id)` runs the Rename
    // first, finds no such topic, skips it with `UnknownTopic`, and the restored
    // partition loses the rename — silently, as one skipped op.
    let store = store(&pool).await;
    let (_a, c_id) = seeded_space(&store).await;

    let carve = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(2),
            tops: vec![c_id],
            slug: "tangent".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 2_000,
        &key(),
    );
    live_apply(&store, &carve).await;
    // The dependent Rename, authored *earlier* by the client's clock.
    let rename = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(2),
            slug: "tangent-renamed".into(),
        },
        T0 + 1_000,
        &key(),
    );
    live_apply(&store, &rename).await;

    let live = replayed(&pool, SPACE).await;
    let live_topics = topics_of(&live);
    assert_eq!(
        live_topics,
        BTreeSet::from([
            (topic(1), "general".to_owned()),
            (topic(2), "tangent-renamed".to_owned()),
        ]),
        "the live Hub renamed the topic it carved"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_log(&store).await;
    let after = replayed(&pool, SPACE).await;

    assert!(
        rebuilt.skipped.is_empty(),
        "no op in a seq-ordered log may be skipped, got {}: {:?}",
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
async fn the_last_sequenced_of_two_conflicting_ops_wins_on_both_paths(pool: PgPool) {
    // Two `Rename`s of the same topic whose client clocks are the reverse of the
    // order the Hub sequenced them in. The live Hub ends on the second one; a
    // timestamp sort ends on the first. Only the seq order matches what everyone
    // saw live — the state-dependence the #88 round-3 review named.
    let store = store(&pool).await;
    seeded_space(&store).await;

    // Sequenced first, but stamped with the later clock.
    let first = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "first-sequenced".into(),
        },
        T0 + 9_000,
        &key(),
    );
    live_apply(&store, &first).await;
    // Sequenced second, stamped with the earlier clock. This is the live winner.
    let second = sign_op_at(
        SPACE,
        NamingOpKind::Rename {
            topic_id: topic(1),
            slug: "second-sequenced".into(),
        },
        T0 + 1_000,
        &key(),
    );
    live_apply(&store, &second).await;

    let live = replayed(&pool, SPACE).await;
    assert_eq!(
        live.topics.get(&topic(1)).map(|row| row.slug.as_str()),
        Some("second-sequenced"),
        "the live Hub keeps the last sequenced write"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

    wipe_layer2(&pool).await;
    let rebuilt = rebuild_from_stored_log(&store).await;
    let after = replayed(&pool, SPACE).await;

    assert!(
        rebuilt.skipped.is_empty(),
        "no skip in a seq-ordered log, got {}: {:?}",
        rebuilt.skipped.len(),
        rebuilt.skipped
    );
    assert_eq!(
        after.topics.get(&topic(1)).map(|row| row.slug.as_str()),
        Some("second-sequenced"),
        "the rebuild keeps the same winner the live Hub did"
    );
    assert_eq!(
        layer2_snapshot(&pool).await,
        live_layer2,
        "conflicts resolve identically on both paths"
    );
}
