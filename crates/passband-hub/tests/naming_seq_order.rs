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
    FixtureVerifier, T0, key, layer2_snapshot, message, post_root, replayed, sign_op_at, store,
    submit_post, topic,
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
    // depends on — are all later. A timestamp sort runs it before anything it
    // names exists.
    let store = store(&pool).await;
    let (_a, b_id, _c_id) = seeded_space(&store).await;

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
    // Two `Name` ops claim the same topic id for the same run. The Hub admits the
    // first one and refuses the second (the run is already that topic's whole
    // content, so the carve is `WholeTopic`), so the stored stream holds exactly
    // one claim. Client clocks are reversed, so a timestamp sort would run the
    // *second-sequenced* claim first and open the topic under the other slug —
    // a different topic set and a different partition.
    let store = store(&pool).await;
    let (_a, _b_id, c_id) = seeded_space(&store).await;

    // Sequenced first, stamped with the *later* clock.
    let first = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![c_id],
            slug: "first-sequenced".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 9_000,
        &key(),
    );
    live_apply(&store, &first).await;

    // The same run claimed for the same topic id under a different slug, stamped
    // earlier. The live Hub refuses it.
    let second = sign_op_at(
        SPACE,
        NamingOpKind::Name {
            topic_id: topic(5),
            tops: vec![c_id],
            slug: "second-sequenced".into(),
            default_lens: LensKind::Stream,
        },
        T0 + 1_000,
        &key(),
    );
    try_live_apply(&store, &second)
        .await
        .expect_err("the live Hub refuses the second claim on the same run");
    assert_eq!(
        store.naming_log(SPACE).await.unwrap().len(),
        2,
        "one CreateTopic and the first carve are stored; the refused one is not"
    );

    let live = replayed(&pool, SPACE).await;
    assert_eq!(
        live.topics.get(&topic(5)).map(|row| row.slug.as_str()),
        Some("first-sequenced"),
        "the live Hub keeps the first-sequenced claim"
    );
    let live_layer2 = layer2_snapshot(&pool).await;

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
        Some("first-sequenced"),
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
