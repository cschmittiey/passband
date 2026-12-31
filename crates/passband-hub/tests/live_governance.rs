// SPDX-License-Identifier: AGPL-3.0-only
//! Governance on the real Hub session path (issue #78; RFC 005 §2.1, §4;
//! RFC 002 §2.5.4).
//!
//! Everything here goes through `FrameService::dispatch` against a real PostgreSQL
//! store, because the requirement is about what a running Hub does with the frames a
//! client actually sends — not about what the pure engines do with values a test hands
//! them (`tests/proposals.rs` already proves that).
//!
//! The four paths issue #78 names as acceptance:
//!
//! * **authorized** — a real grant authorizes a direct `Name`; an approved proposal
//!   executes for real.
//! * **denied** — no grant means `PermissionDenied { capability }`, nothing written.
//! * **rollback** — a decision whose execution cannot commit leaves no row in any of
//!   `dag_nodes`, `topics`, `space_events` or `modlog`.
//! * **restart** — a fresh `LiveHub` over the same database enforces the same authority
//!   and the same proposal statuses, because both are rebuilt from the stream.

mod hub_governance;

use hub_governance::*;
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub, StaticDevices};
use passband_hub::pump::FrameService;
use passband_hub::session::{Reaction, Session};
use passband_hub::store::{HubStore, KeyLogDevices, StoreError as HubStoreError};
use passband_proto::{
    Capability, CapabilityScope, Decision, Frame, LensKind, NodeId, NodeKind, ProposalRefusal,
    ProposedAction, RefusalCode, SignedRecord, SpaceId, SpaceVisibility, TopicId,
};
use sqlx::PgPool;

/// The Hub's clock, frozen far enough past `T0` that every fixture record is in the
/// past — authority is judged at admission time, so this is the number it is judged
/// against.
const NOW: i64 = T0 + 60_000;

// ---------------------------------------------------------------------------
// Scaffolding
// ---------------------------------------------------------------------------

fn devices(world: &World) -> StaticDevices {
    let mut devices = StaticDevices::default();
    devices.insert(claimed(&world.steward));
    for who in &world.members {
        devices.insert(claimed(who));
    }
    devices
}

fn hub(store: HubStore, world: &World) -> LiveHub {
    LiveHub::with_devices(
        store,
        Fanout::default(),
        LiveConfig::default(),
        devices(world),
    )
}

/// A Hub whose clock is pinned to `now_ms`.
///
/// The boundary under test in [`a_grant_expiring_at_the_verdict_ms_does_not_poison_the_rebuild`]
/// is one millisecond wide, so it cannot be reached with a real clock without
/// flaking. Every governance verdict in this Hub judges at exactly `now_ms`, and
/// every row it writes records it as `space_events.admitted_at_ms`.
fn hub_at(store: HubStore, world: &World, now_ms: i64) -> LiveHub {
    LiveHub::with_devices(
        store,
        Fanout::default(),
        LiveConfig {
            now_ms: Some(now_ms),
            ..LiveConfig::default()
        },
        devices(world),
    )
}

/// A member session subscribed to `SPACE`, admitted through `Session::hello`.
///
/// Built that way rather than by hand so the session's cursor and subscription are the
/// real ones a dispatched frame is checked against.
async fn session_for(hub: &LiveHub, world: &World, who: &Who) -> Session {
    session_for_spaces(hub, world, who, &[SPACE]).await
}

/// A member session subscribed to every Space in `spaces`.
///
/// `Frame::Record` names no Space, so a record's landing place has to be resolved from
/// what the session actually reads — which means a test about that needs a session with
/// more than one subscription.
async fn session_for_spaces(
    hub: &LiveHub,
    world: &World,
    who: &Who,
    spaces: &[SpaceId],
) -> Session {
    let hello = world.hello_for_spaces(hub, who, spaces);
    let (session, _reaction) = hub
        .hello(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &hello,
            Some(EXPORTER),
        )
        .await
        .expect("the member is admitted");
    session
}

/// A Hub store with the suite's Spaces created and the fixture graph seeded.
async fn prepared(pool: &PgPool, world: &World) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.expect("migrations run");
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 7)
        .await
        .expect("SPACE is created");
    store
        .create_space(OTHER_SPACE, SpaceVisibility::PublicSigned, 7)
        .await
        .expect("OTHER is created");
    world.governance_head(&store, &[world.steward.id], 1).await;
    world.seed_graph(&store).await;
    store
}

/// Row counts of the four tables a decision touches.
async fn counts(pool: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM dag_nodes), (SELECT count(*) FROM space_events),
                (SELECT count(*) FROM topics), (SELECT count(*) FROM modlog)",
    )
    .fetch_one(pool)
    .await
    .expect("counts read")
}

fn empty() -> Reaction {
    Reaction::default()
}

/// Asserts the reaction is the verdict for one accepted write and nothing else
/// (RFC 003 §2.3.2, `REQ-SYN-09`), and returns it.
#[track_caller]
fn assert_verdict(reaction: Reaction) -> passband_proto::WriteVerdict {
    assert_verdict_why(reaction, "")
}

/// [`assert_verdict`] with a message for the failure output.
#[track_caller]
fn assert_verdict_why(reaction: Reaction, why: &str) -> passband_proto::WriteVerdict {
    match reaction.accepted_verdict() {
        Some(verdict) if reaction.close.is_none() => verdict.clone(),
        _ => panic!("expected a write verdict ({why}), got {reaction:?}"),
    }
}

fn refused(code: RefusalCode) -> Reaction {
    Reaction::refuse(code)
}

fn topic_id(n: u8) -> TopicId {
    TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x71, 0, 0x90, 0, 0, 0, 0, 0, 0, n])
}

/// Gives `who` `caps` in `SPACE` and stores the grant, so the live path rebuilds it.
async fn grant_in_space(store: &HubStore, world: &mut World, who: &Who, caps: &[Capability]) {
    let grant = world.grant_record(who, CapabilityScope::Space { id: SPACE }, caps);
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .expect("grant admits");
}

// ---------------------------------------------------------------------------
// Authorized: a real grant authorizes a direct naming op (REQ-AGT-01)
// ---------------------------------------------------------------------------

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_name_with_a_grant_opens_the_topic(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x21);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &namer, &[Capability::NameTopic]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    let topic = topic_id(1);
    let op = world.name_op(&namer, &[world.graph.b], "tangent", topic);
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a granted Name lands",
    );
    let board = store.board(SPACE, None).await.unwrap().1;
    assert!(
        board.iter().any(|row| row.topic_id == topic),
        "the topic the op named exists in Layer 2, not just in the log"
    );
    assert_eq!(store.space_state(SPACE).await.unwrap().topics.len(), 2);
}

// ---------------------------------------------------------------------------
// Denied: no grant, no write (REQ-AGT-01)
// ---------------------------------------------------------------------------

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_name_without_a_grant_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let writer = world.member(0x22);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &writer, &[Capability::Post]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &writer).await;

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let op = world.name_op(&writer, &[world.graph.b], "tangent", topic_id(2));
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        })
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a refused naming op writes no node, no event and no ref"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn an_agent_and_a_human_get_identical_answers_on_a_direct_name(pool: PgPool) {
    let mut world = World::new();
    let human = world.member(0x23);
    let agent = world.member(0x24);
    let store = prepared(&pool, &world).await;
    for who in [&human, &agent] {
        grant_in_space(&store, &mut world, who, &[Capability::Post]).await;
    }
    let hub = hub(store, &world);

    // Neither holds NameTopic, so both are refused naming the same capability. The
    // point is that nothing in the path branches on principal kind.
    for (index, who) in [&human, &agent].into_iter().enumerate() {
        let mut session = session_for(&hub, &world, who).await;
        let op = world.name_op(who, &[world.graph.b], "tangent", topic_id(10 + index as u8));
        assert_eq!(
            hub.dispatch(&mut session, Frame::NamingOp(op)).await,
            refused(RefusalCode::PermissionDenied {
                capability: Capability::NameTopic
            }),
            "the answer must not depend on the principal kind"
        );
    }
}

// ---------------------------------------------------------------------------
// Authorized: a proposal is admitted through the live path
// ---------------------------------------------------------------------------

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_proposal_is_admitted_over_the_session_and_lands_in_the_dag(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x25);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &proposer).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action, NOW - 1_000, 1);
    let id = passband_proto::node_id(&node.envelope);
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::Node(node)).await,
        "Propose admits a Proposal",
    );
    assert!(
        store
            .proposal_nodes(SPACE)
            .await
            .unwrap()
            .iter()
            .any(|row| row.node_id == id),
        "the proposal is a stored Layer 1 node"
    );
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_proposal_without_propose_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let stranger = world.member(0x26);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &stranger, &[Capability::Post]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &stranger).await;

    let before = counts(&pool).await;
    let (node, _) = world.proposal_node(&stranger, name_b(&world), NOW - 1_000, 2);
    assert_eq!(
        hub.dispatch(&mut session, Frame::Node(node)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Propose
        })
    );
    assert_eq!(counts(&pool).await, before, "nothing was stored");
}

// ---------------------------------------------------------------------------
// Authorized + denied: the other direct naming ops run the same check
// ---------------------------------------------------------------------------
//
// #78 names `Name`/`Move`/`Rename`/`Unname` explicitly, and `REQ-AGT-01` is only
// proven end to end when a *direct* op of each kind meets a real grant. `Name` is
// covered above; these are the other three, each with its own capability, so a
// mapping that charged the wrong one would fail here rather than in a report.

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_rename_with_a_topic_grant_changes_the_slug_and_nothing_else(pool: PgPool) {
    let mut world = World::new();
    let curator = world.member(0x40);
    let store = prepared(&pool, &world).await;
    // Topic scope specifically: a `Rename` is checked in the subject topic's scope,
    // and a topic-scope grant must be enough on its own (RFC 005 §2.1).
    let grant = world.grant_record_for(
        &curator,
        CapabilityScope::Topic {
            space_id: SPACE,
            topic_id: world.graph.topic,
        },
        &[Capability::RenameTopic],
    );
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .expect("the topic-scoped grant admits");
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;

    let before = store.space_state(SPACE).await.unwrap();
    let op = world.rename_op(&curator, world.graph.topic, "renamed");
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a held RenameTopic grant authorizes a direct Rename",
    );
    let after = store.space_state(SPACE).await.unwrap();
    assert_eq!(
        after
            .topics
            .get(&world.graph.topic)
            .map(|topic| topic.slug.as_str()),
        Some("renamed"),
        "the slug is what changed"
    );
    assert_eq!(
        after
            .topics
            .values()
            .map(|topic| &topic.leaves)
            .collect::<Vec<_>>(),
        before
            .topics
            .values()
            .map(|topic| &topic.leaves)
            .collect::<Vec<_>>(),
        "a Rename moves no frontier (RFC 001 §3.3)"
    );
    assert_eq!(after.merge_homes, before.merge_homes);
    assert_eq!(after.move_ledger, before.move_ledger);
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_rename_without_the_capability_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x44);
    let store = prepared(&pool, &world).await;
    // Every other naming capability, so the refusal cannot be explained by an
    // empty book: it is specifically `RenameTopic` that is missing.
    grant_in_space(
        &store,
        &mut world,
        &namer,
        &[
            Capability::NameTopic,
            Capability::MoveRun,
            Capability::UnnameTopic,
        ],
    )
    .await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let op = world.rename_op(&namer, world.graph.topic, "renamed");
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::RenameTopic
        })
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a refused Rename changes no slug, no ref and no event"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_move_relocates_the_run_and_records_the_ledger_row(pool: PgPool) {
    let mut world = World::new();
    let curator = world.member(0x45);
    let store = prepared(&pool, &world).await;
    grant_in_space(
        &store,
        &mut world,
        &curator,
        &[Capability::NameTopic, Capability::MoveRun],
    )
    .await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;

    // Carve `b <- c` into a topic of its own, then move it back into `general`.
    // Doing it in one test is deliberate: the reverse `Move` is the case RFC 001
    // §3.3 says must be lossless, and the second one is also the consuming one.
    let carved = topic_id(0x30);
    let carve = world.name_op(&curator, &[world.graph.b], "tangent", carved);
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(carve)).await);
    let after_carve = store.space_state(SPACE).await.unwrap();
    assert!(
        after_carve.topics.contains_key(&carved),
        "the carve opened the source topic"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&after_carve).home_of(&world.graph.c),
        Some(carved)
    );

    let op = world.move_op(&curator, &[world.graph.b], world.graph.topic);
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a held MoveRun grant authorizes a direct Move",
    );
    let after = store.space_state(SPACE).await.unwrap();
    assert_eq!(
        passband_dag::ownership::resolve(&after).home_of(&world.graph.b),
        Some(world.graph.topic),
        "the run went home"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&after).home_of(&world.graph.c),
        Some(world.graph.topic),
        "and took its descendants with it"
    );
    assert!(
        !after.topics.contains_key(&carved),
        "a carve whose last run moved out is consumed, not left empty (§3.3)"
    );
    assert!(
        store
            .naming_log(SPACE)
            .await
            .unwrap()
            .iter()
            .any(|op| matches!(op.op, passband_proto::NamingOpKind::Move { .. })),
        "the move is in the signed log"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_move_without_move_run_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    // `NameTopic` but not `MoveRun`: a member who may carve may not relocate.
    let half = world.member(0x46);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &half, &[Capability::NameTopic]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &half).await;

    let carved = topic_id(0x31);
    let carve = world.name_op(&half, &[world.graph.b], "tangent", carved);
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(carve)).await);

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let op = world.move_op(&half, &[world.graph.b], world.graph.topic);
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::MoveRun
        })
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a refused Move leaves the partition exactly as it was"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_move_also_needs_authority_over_the_source_topic(pool: PgPool) {
    let mut world = World::new();
    // `MoveRun` in `general` only. Moving a run out of the carved topic consumes
    // that topic, so a grant that does not reach it is not enough (RFC 001 §3.3).
    let outsider = world.member(0x47);
    let carver = world.member(0x48);
    let store = prepared(&pool, &world).await;
    let carved = topic_id(0x32);
    grant_in_space(&store, &mut world, &carver, &[Capability::NameTopic]).await;
    let carver_op = world.grant_record_for(
        &carver,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    let _ = carver_op;
    let scoped = world.grant_record_for(
        &outsider,
        CapabilityScope::Topic {
            space_id: SPACE,
            topic_id: world.graph.topic,
        },
        &[Capability::MoveRun],
    );
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant: scoped })
        .await
        .expect("the topic-scoped MoveRun grant admits");

    let hub = hub(store.clone(), &world);
    let mut carver_session = session_for(&hub, &world, &carver).await;
    let carve = world.name_op(&carver, &[world.graph.b], "tangent", carved);
    assert_verdict(
        hub.dispatch(&mut carver_session, Frame::NamingOp(carve))
            .await,
    );

    let mut outsider_session = session_for(&hub, &world, &outsider).await;
    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let op = world.move_op(&outsider, &[world.graph.b], world.graph.topic);
    assert_eq!(
        hub.dispatch(&mut outsider_session, Frame::NamingOp(op))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::MoveRun
        }),
        "the destination grant does not reach the source topic"
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_unname_dissolves_the_carved_topic_back_into_its_source(pool: PgPool) {
    let mut world = World::new();
    let curator = world.member(0x49);
    let store = prepared(&pool, &world).await;
    grant_in_space(
        &store,
        &mut world,
        &curator,
        &[Capability::NameTopic, Capability::UnnameTopic],
    )
    .await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;

    let carved = topic_id(0x33);
    let carve = world.name_op(&curator, &[world.graph.b], "tangent", carved);
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(carve)).await);

    let op = world.unname_op(&curator, carved);
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a held UnnameTopic grant authorizes a direct Unname",
    );
    let after = store.space_state(SPACE).await.unwrap();
    assert!(
        !after.topics.contains_key(&carved),
        "the subject is dissolved"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&after).home_of(&world.graph.b),
        Some(world.graph.topic),
        "Name then Unname restores the partition (§3.3)"
    );
    assert_eq!(
        passband_dag::ownership::resolve(&after).home_of(&world.graph.c),
        Some(world.graph.topic)
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_unname_without_unname_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let carver = world.member(0x4A);
    let store = prepared(&pool, &world).await;
    // `NameTopic` and `RenameTopic` but not `UnnameTopic`.
    grant_in_space(
        &store,
        &mut world,
        &carver,
        &[Capability::NameTopic, Capability::RenameTopic],
    )
    .await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &carver).await;

    let carved = topic_id(0x34);
    let carve = world.name_op(&carver, &[world.graph.b], "tangent", carved);
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(carve)).await);

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let op = world.unname_op(&carver, carved);
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::UnnameTopic
        })
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a refused Unname leaves the topic in place"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_direct_naming_op_is_judged_at_the_hub_clock_not_the_signers(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x4B);
    let store = prepared(&pool, &world).await;
    // A grant that lapsed long before the fixture's own op timestamp. The op is
    // signed at `T0 + 10_000`, so a Hub reading the signer's clock would call the
    // grant live; a Hub reading its own clock refuses (RFC 002 §2.5.4,
    // RFC 005 §4).
    let lapsed = world.grant_with_window(
        &namer,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
        T0,
        Some(T0 + 1),
    );
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant: lapsed })
        .await
        .expect("the lapsed grant is still a well-formed record");
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    let before = counts(&pool).await;
    let op = world.name_op(&namer, &[world.graph.b], "tangent", topic_id(0x35));
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        }),
        "an expired grant cannot be revived by the op's own timestamp"
    );
    assert_eq!(counts(&pool).await, before);
}

// ---------------------------------------------------------------------------
// Authorized: an approved naming proposal executes for real, atomically
// ---------------------------------------------------------------------------

// r[verify req-agt-02]
// r[verify req-agt-04+2]
#[sqlx::test(migrations = false)]
async fn an_approved_name_commits_decision_op_refs_and_modlog_together(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x27);
    let curator = world.member(0x28);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;

    // 1. The proposal is admitted for real.
    let action = name_b(&world);
    let topic = topic_id(3);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 3);
    let proposal = passband_proto::node_id(&node.envelope);
    assert_verdict(hub.dispatch(&mut author_session, Frame::Node(node)).await);

    // 2. The approver sends the naming op first, with `proposal_ref` set.
    let digest = world.digest(&action);
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
    assert_verdict(
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await,
    );

    // 3. Then the decision, which commits all four objects in one transaction.
    let (decision, _) = world.decision_node(
        &curator,
        proposal,
        Decision::Approve,
        digest,
        NOW - 1_000,
        4,
    );
    let decision_id = passband_proto::node_id(&decision.envelope);
    assert_verdict_why(
        hub.dispatch(&mut curator_session, Frame::Node(decision))
            .await,
        "the approval lands",
    );

    // Decision node, executed naming op, Layer 2 rows and the modlog row are all there.
    let state = store.space_state(SPACE).await.unwrap();
    assert!(state.topics.contains_key(&topic), "the carve executed");
    assert_eq!(
        state.nodes.get(&decision_id).map(|header| header.kind),
        Some(NodeKind::ProposalDecision)
    );
    assert!(
        store
            .naming_log(SPACE)
            .await
            .unwrap()
            .iter()
            .any(|op| op.proposal_ref == Some(proposal)),
        "the executed naming op is in the stream with its proposal_ref"
    );
    let log = store.modlog(SPACE).await.unwrap();
    assert_eq!(log.len(), 1, "one decision, one row");
    assert_eq!(log[0].proposal, proposal);
    assert_eq!(
        log[0].signer, proposer.id,
        "signer is the proposal's author"
    );
    assert_eq!(log[0].approver, curator.id);
    assert_eq!(log[0].on_behalf_of, None);
    assert_eq!(log[0].decision, Decision::Approve);
    assert_eq!(log[0].plan_digest, digest);
    // The only authority records are the two grants this test installed: an
    // execution is a naming op, not a `Record`, so approving wrote none.
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        2,
        "an execution is a naming op, not an authority record"
    );
}

// ---------------------------------------------------------------------------
// Rollback: a decision whose execution cannot commit leaves nothing
// ---------------------------------------------------------------------------

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_decision_with_no_execution_op_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x29);
    let curator = world.member(0x2A);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 5);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;

    // A naming action with no op cannot execute: nothing is written at all.
    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let digest = world.digest(&action);
    let (decision, _) = world.decision_node(
        &curator,
        proposal,
        Decision::Approve,
        digest,
        NOW - 1_000,
        6,
    );
    assert_eq!(
        hub.dispatch(&mut curator_session, Frame::Node(decision))
            .await,
        refused(RefusalCode::DisconnectedRun),
        "an approval with no execution record cannot land"
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "no node, no event, no ref changed"
    );
    assert!(
        store.modlog(SPACE).await.unwrap().is_empty(),
        "no provenance row"
    );
}

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_stale_plan_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x2B);
    let curator = world.member(0x2C);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 7);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;
    let shown = world.digest(&action);

    // A reply lands under `c` after the approver saw the plan, so carving `b` would now
    // take the reply too: the plan the approver signed is stale.
    world.append_reply(&store, world.graph.c).await;
    let topic = topic_id(4);
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
    hub.dispatch(&mut curator_session, Frame::NamingOp(op))
        .await;

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let (decision, _) =
        world.decision_node(&curator, proposal, Decision::Approve, shown, NOW - 1_000, 8);
    assert_eq!(
        hub.dispatch(&mut curator_session, Frame::Node(decision))
            .await,
        refused(RefusalCode::Proposal(ProposalRefusal::GraphStale))
    );
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a stale approval writes nothing at all"
    );
    assert!(store.modlog(SPACE).await.unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Denied: paired approval authority (REQ-AGT-08)
// ---------------------------------------------------------------------------

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn approval_needs_decide_proposals_and_the_actions_own_capability(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x2D);
    // DecideProposals but not NameTopic: the pairing rule must refuse.
    let half = world.member(0x2E);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &half, &[Capability::DecideProposals]).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut half_session = session_for(&hub, &world, &half).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 9);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;

    let op = world.execution_op(&half, &[world.graph.b], "tangent", topic_id(5), proposal);
    hub.dispatch(&mut half_session, Frame::NamingOp(op)).await;

    let before = counts(&pool).await;
    let (decision, _) = world.decision_node(
        &half,
        proposal,
        Decision::Approve,
        world.digest(&action),
        NOW - 1_000,
        10,
    );
    assert_eq!(
        hub.dispatch(&mut half_session, Frame::Node(decision)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        }),
        "DecideProposals alone cannot approve a NameTopic"
    );
    assert_eq!(counts(&pool).await, before);
}

// ---------------------------------------------------------------------------
// Denied: self-approval (REQ-AGT-05)
// ---------------------------------------------------------------------------

// r[verify req-agt-05+2]
#[sqlx::test(migrations = false)]
async fn neither_the_author_nor_the_delegator_may_approve_it(pool: PgPool) {
    let mut world = World::new();
    let both = world.member(0x2F);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &both, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &both).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&both, action.clone(), NOW - 2_000, 11);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut session, Frame::Node(node)).await;

    let op = world.execution_op(&both, &[world.graph.b], "tangent", topic_id(6), proposal);
    hub.dispatch(&mut session, Frame::NamingOp(op)).await;
    let before = counts(&pool).await;
    let (decision, _) = world.decision_node(
        &both,
        proposal,
        Decision::Approve,
        world.digest(&action),
        NOW - 1_000,
        12,
    );
    assert_eq!(
        hub.dispatch(&mut session, Frame::Node(decision)).await,
        refused(RefusalCode::Proposal(ProposalRefusal::SelfApproval))
    );
    assert_eq!(counts(&pool).await, before);
}

// ---------------------------------------------------------------------------
// Votes: a ballot is admitted and never touches Layer 2 (REQ-AGT-09)
// ---------------------------------------------------------------------------

// r[verify req-agt-09]
#[sqlx::test(migrations = false)]
async fn a_ballot_is_admitted_and_moves_no_leaves(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x30);
    let voter = world.member(0x31);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut voter_session = session_for(&hub, &world, &voter).await;

    let action = ProposedAction::Poll {
        question: "second mirror?".into(),
        options: vec!["yes".into(), "no".into()],
        multi_select: false,
        allow_change_until_close: true,
        closes_at_ms: NOW + 50_000,
    };
    let (node, _) = world.proposal_node(&proposer, action, NOW - 2_000, 13);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;

    let before = store.space_state(SPACE).await.unwrap();
    let (ballot, _) = world.vote_node(&voter, proposal, &[0], NOW - 1_000, 14);
    assert_verdict_why(
        hub.dispatch(&mut voter_session, Frame::Node(ballot)).await,
        "a ballot needs no capability of its own",
    );
    let after = store.space_state(SPACE).await.unwrap();
    assert_eq!(after.topics, before.topics, "ballots never move a leaf");
    assert_eq!(after.merge_homes, before.merge_homes);
}

// r[verify req-agt-09]
#[sqlx::test(migrations = false)]
async fn a_ballot_for_an_unknown_proposal_is_refused(pool: PgPool) {
    let mut world = World::new();
    let voter = world.member(0x32);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &voter).await;

    let before = counts(&pool).await;
    let (ballot, _) = world.vote_node(&voter, NodeId([0x99; 32]), &[0], NOW - 1_000, 15);
    assert_eq!(
        hub.dispatch(&mut session, Frame::Node(ballot)).await,
        refused(RefusalCode::UnknownNode {
            node_id: NodeId([0x99; 32])
        })
    );
    assert_eq!(counts(&pool).await, before);
}

// ---------------------------------------------------------------------------
// Grants: a grant arrives as a Record on the stream
// ---------------------------------------------------------------------------

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_grant_that_arrives_on_the_stream_authorizes_the_next_write(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x33);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    // Before the grant: refused.
    let op = world.name_op(&namer, &[world.graph.b], "tangent", topic_id(7));
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op.clone()))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        })
    );

    // The grant lands as a `Record`, in the stream. Submitted by its own signer — the
    // steward — because a record is only accepted from the principal whose device
    // signed it, or from a member holding `ManageCapabilities`.
    let mut steward_session = session_for(&hub, &world, &world.steward.clone()).await;
    let grant = world.grant_record(
        &namer,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    let records_before = store.records(SPACE).await.unwrap().len();
    assert_verdict(
        hub.dispatch(
            &mut steward_session,
            Frame::Record(SignedRecord::CapabilityGrant { grant }),
        )
        .await,
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        records_before + 1,
        "the grant is in the ordered stream"
    );

    // After it: the same op is authorized, with no restart and no other change.
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "the stream's grant is what authorized this",
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_grant_from_a_non_governor_is_refused(pool: PgPool) {
    let mut world = World::new();
    let nobody = world.member(0x34);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &nobody, &[Capability::Post]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &nobody).await;

    // Issued by a principal holding no ManageCapabilities and no seat: the book must
    // refuse it even though its own signature is real.
    let forged = world.grant_from(
        &nobody,
        &nobody,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    let before = counts(&pool).await;
    let records_before = store.records(SPACE).await.unwrap().len();
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant: forged })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        })
    );
    assert_eq!(counts(&pool).await, before);
    assert_eq!(store.records(SPACE).await.unwrap().len(), records_before);
}

// ---------------------------------------------------------------------------
// Records of every kind: who may submit one, and where it lands
// ---------------------------------------------------------------------------

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_revoke_naming_an_unknown_certificate_is_verified_before_it_is_kept(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x41);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &member).await;

    // A revoke for a certificate this Hub has never seen — the ordinary case for a
    // revocation that arrives before its certificate — but signed by nobody. Before
    // the fix this was stored with no verification at all: the certificate lookup
    // skipped the check and the row landed anyway.
    let unsigned = SignedRecord::DelegationRevoke {
        revoke: passband_proto::DelegationRevoke {
            cert_id: passband_proto::DelegationId::from_bytes([0x0A; 32]),
            delegator: world.steward.id,
            delegator_device_seq: DEVICE_SEQ,
            revoked_at_ms: T0 + 5_000,
            signature: passband_proto::Signature::Ed25519([0x11; 64]),
        },
    };
    let before = store.records(SPACE).await.unwrap().len();
    assert_eq!(
        hub.dispatch(&mut session, Frame::Record(unsigned)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "a revoke whose signature does not verify is not a revocation"
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        before,
        "nothing durable was written"
    );

    // A properly signed one from its own delegator is kept, because it applies when
    // the certificate arrives (RFC 002 §2.5.5). Sent by the steward, whose device
    // signed it.
    let mut steward_session = session_for(&hub, &world, &world.steward.clone()).await;
    let signed = delegation_revoke(
        &world.steward.clone(),
        passband_proto::DelegationId::from_bytes([0x0B; 32]),
        T0 + 5_000,
    );
    assert_verdict_why(
        hub.dispatch(
            &mut steward_session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke: signed }),
        )
        .await,
        "a signed revoke for an unknown certificate is admitted",
    );
    assert_eq!(store.records(SPACE).await.unwrap().len(), before + 1);
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_record_must_be_submitted_by_its_own_signer(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x42);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &member).await;

    // A real, correctly signed grant — but issued by the steward, submitted by a
    // member. The bytes verify; the connection does not own them.
    let grant = world.grant_record(
        &member,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    let before = store.records(SPACE).await.unwrap().len();
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "a session may not append a record someone else signed"
    );
    assert_eq!(store.records(SPACE).await.unwrap().len(), before);

    // The steward's own session submitting it is admitted.
    let mut steward_session = session_for(&hub, &world, &world.steward.clone()).await;
    let own = world.grant_record(
        &member,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    assert_verdict(
        hub.dispatch(
            &mut steward_session,
            Frame::Record(SignedRecord::CapabilityGrant { grant: own }),
        )
        .await,
    );
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_revoke_lands_in_every_space_the_session_reads(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x43);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    // Subscribed to both Spaces. `Frame::Record` names neither.
    let mut session = session_for_spaces(&hub, &world, &member, &[SPACE, OTHER_SPACE]).await;

    let revoke = delegation_revoke(
        &member.clone(),
        passband_proto::DelegationId::from_bytes([0x0C; 32]),
        T0 + 6_000,
    );
    assert_verdict(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke }),
        )
        .await,
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        1,
        "the first Space has the revocation"
    );
    assert_eq!(
        store.records(OTHER_SPACE).await.unwrap().len(),
        1,
        "and so does the second — RFC 002 §2.5.4 says every Space, not the lowest id"
    );
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_grant_scoped_to_the_higher_keyed_space_still_lands(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x44);
    let store = prepared(&pool, &world).await;
    // A governance head in `OTHER_SPACE` too, so its authority can admit a grant.
    world
        .governance_head_in(&store, OTHER_SPACE, &[world.steward.id], 1)
        .await;
    let hub = hub(store.clone(), &world);
    let mut session =
        session_for_spaces(&hub, &world, &world.steward.clone(), &[SPACE, OTHER_SPACE]).await;

    // Scoped to `OTHER_SPACE`, which sorts *after* `SPACE`. Picking one Space by key
    // order refused this wholesale even though its own Space's authority admits it.
    let grant = world.grant_record_for(
        &member,
        CapabilityScope::Space { id: OTHER_SPACE },
        &[Capability::NameTopic],
    );
    assert_verdict_why(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant }),
        )
        .await,
        "a grant for the Space that is not the lowest key still has a home",
    );
    assert_eq!(store.records(OTHER_SPACE).await.unwrap().len(), 1);
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        0,
        "and does not land in the Space it was not scoped to"
    );
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_delegation_cert_arrives_and_admits_idempotently(pool: PgPool) {
    let mut world = World::new();
    let delegator = world.member(0x45);
    let delegate = world.member(0x46);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &delegator).await;

    let cert = delegation_cert(
        &delegator,
        delegate.id,
        Some(SPACE),
        T0 + 1_000,
        T0 + 100_000,
    );
    assert_verdict(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationCert { cert: cert.clone() }),
        )
        .await,
    );
    // Re-uploading the same certificate is not a second certificate.
    assert_verdict(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationCert { cert }),
        )
        .await,
    );
    let records = store.records(SPACE).await.unwrap();
    assert_eq!(records.len(), 1, "one certificate, one row");
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_revoke_for_a_held_certificate_must_name_its_delegator(pool: PgPool) {
    let mut world = World::new();
    let delegator = world.member(0x47);
    let delegate = world.member(0x48);
    let impostor = world.member(0x49);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut delegator_session = session_for(&hub, &world, &delegator).await;
    let mut impostor_session = session_for(&hub, &world, &impostor).await;

    let cert = delegation_cert(
        &delegator,
        delegate.id,
        Some(SPACE),
        T0 + 1_000,
        T0 + 100_000,
    );
    hub.dispatch(
        &mut delegator_session,
        Frame::Record(SignedRecord::DelegationCert { cert: cert.clone() }),
    )
    .await;

    // A third party revoking someone else's delegation by naming its `cert_id` is
    // refused: it is a correctly signed record, by its own signer, about a certificate
    // that is not its own (RFC 002 §2.5.5). The refusal is the delegator mismatch,
    // which has no wire code of its own in v1 and maps to `DisconnectedRun`.
    let malicious = delegation_revoke(&impostor, cert.cert_id, T0 + 30_000);
    let before = store.records(SPACE).await.unwrap().len();
    assert_eq!(
        hub.dispatch(
            &mut impostor_session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke: malicious })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "the delegator comparison is what stops a third party cancelling a delegation"
    );
    assert_eq!(store.records(SPACE).await.unwrap().len(), before);
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_signed_revoke_naming_a_stranger_as_delegator_is_refused(pool: PgPool) {
    let mut world = World::new();
    let outsider = world.member(0x4C);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &outsider).await;

    // The exact shape the review reproduced: a revoke naming the **steward** as its
    // delegator, signed (badly) by whoever sent it. Before the fix this was stored with
    // no verification — the certificate lookup skipped the check and the row landed.
    let mut revoke = delegation_revoke(
        &world.steward.clone(),
        passband_proto::DelegationId::from_bytes([0x0D; 32]),
        T0 + 9_000,
    );
    revoke.signature = passband_proto::Signature::Ed25519([0x22; 64]);
    let before = store.records(SPACE).await.unwrap().len();
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "naming a delegator you cannot sign for does not make you its revocation"
    );
    assert_eq!(store.records(SPACE).await.unwrap().len(), before);
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn pending_revokes_for_unknown_certificates_are_bounded_per_delegator(pool: PgPool) {
    let mut world = World::new();
    let delegator = world.member(0x4A);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &delegator).await;

    // Each is a real record from its own delegator naming a certificate the Hub does
    // not hold, so each is admitted until the per-delegator bound is reached. Before
    // the bound this was unbounded storage that `load_authority` re-verifies on every
    // governance write.
    let bound = passband_hub::authority::MAX_PENDING_REVOKES_PER_DELEGATOR;
    for n in 0..bound {
        let mut digest = [0u8; 32];
        digest[0] = u8::try_from(n % 256).unwrap();
        digest[1] = u8::try_from(n / 256).unwrap();
        let revoke = delegation_revoke(
            &delegator.clone(),
            passband_proto::DelegationId::from_bytes(digest),
            T0 + 5_000,
        );
        assert_verdict_why(
            hub.dispatch(
                &mut session,
                Frame::Record(SignedRecord::DelegationRevoke { revoke }),
            )
            .await,
            "revoke {n} is inside the bound",
        );
    }
    let before = store.records(SPACE).await.unwrap().len();
    let revoke = delegation_revoke(
        &delegator.clone(),
        passband_proto::DelegationId::from_bytes([0xFF; 32]),
        T0 + 5_000,
    );
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "past the bound the frame is refused rather than stored"
    );
    assert_eq!(store.records(SPACE).await.unwrap().len(), before);
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_record_one_space_refuses_is_not_stored_in_any_of_them(pool: PgPool) {
    let mut world = World::new();
    let delegator = world.member(0x4D);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);

    // Fill `SPACE`'s per-delegator pending bound directly, so the Space refuses one
    // more and `OTHER_SPACE` (which holds none) would still admit it. This is the
    // two-Space asymmetry the bound and the fan-out meet at.
    let bound = passband_hub::authority::MAX_PENDING_REVOKES_PER_DELEGATOR;
    for n in 0..bound {
        let mut digest = [0u8; 32];
        digest[0] = 0xE0;
        digest[1] = u8::try_from(n % 256).unwrap();
        digest[2] = u8::try_from(n / 256).unwrap();
        let revoke = delegation_revoke(
            &delegator.clone(),
            passband_proto::DelegationId::from_bytes(digest),
            T0 + 4_000,
        );
        store
            .append_record(SPACE, &SignedRecord::DelegationRevoke { revoke })
            .await
            .expect("the bound fills");
    }
    let mut session = session_for_spaces(&hub, &world, &delegator, &[SPACE, OTHER_SPACE]).await;

    // The 65th revocation. `SPACE` refuses it (`TooManyPendingRevokes`); `OTHER_SPACE`
    // has no pending set and would store it. The frame is one write, so it is refused
    // and lands nowhere — a revocation in one Space and not another is the asymmetric
    // state RFC 002 §2.5.4 exists to prevent, and reporting it as success hid it.
    let revoke = delegation_revoke(
        &delegator.clone(),
        passband_proto::DelegationId::from_bytes([0xEF; 32]),
        T0 + 4_000,
    );
    let refusal = refused(RefusalCode::PermissionDenied {
        capability: Capability::ManageCapabilities,
    });
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::DelegationRevoke { revoke })
        )
        .await,
        refusal,
        "one refusing Space refuses the frame"
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        bound,
        "the refusing Space gained nothing"
    );
    assert_eq!(
        store.records(OTHER_SPACE).await.unwrap().len(),
        0,
        "and the willing Space is not written either: the frame is all or nothing"
    );
}

// r[verify req-cry-10]
#[sqlx::test(migrations = false)]
async fn a_grant_for_a_space_the_session_does_not_read_is_refused(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x4E);
    let store = prepared(&pool, &world).await;
    world
        .governance_head_in(&store, OTHER_SPACE, &[world.steward.id], 1)
        .await;
    let hub = hub(store.clone(), &world);
    // Reads `SPACE` only, so the grant's own Space is not a landing place and no
    // other Space may be invented for it.
    let mut session = session_for(&hub, &world, &world.steward.clone()).await;

    let grant = world.grant_record_for(
        &member,
        CapabilityScope::Space { id: OTHER_SPACE },
        &[Capability::NameTopic],
    );
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "a record addressed to a Space this session cannot write is refused"
    );
    assert_eq!(store.records(OTHER_SPACE).await.unwrap().len(), 0);
    assert_eq!(store.records(SPACE).await.unwrap().len(), 0);
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn an_unsatisfiable_governance_head_roots_no_grants(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x4F);
    let store = prepared(&pool, &world).await;
    // A head whose threshold (2) exceeds its steward set (1) can never be met, so it
    // has no governing majority. Storing it is allowed — the payload is legal — but it
    // must not root a `GrantBook` in its steward, or a head that cannot pass a vote
    // could still issue grants.
    world
        .governance_head_in(&store, OTHER_SPACE, &[world.steward.id], 2)
        .await;
    let unsatisfiable = store.quorum(OTHER_SPACE).await.unwrap();
    assert!(
        unsatisfiable.stewards.is_empty(),
        "an unreachable quorum reports no stewards"
    );

    let hub = hub(store.clone(), &world);
    let mut session =
        session_for_spaces(&hub, &world, &world.steward.clone(), &[OTHER_SPACE]).await;
    let grant = world.grant_record_for(
        &member,
        CapabilityScope::Space { id: OTHER_SPACE },
        &[Capability::NameTopic],
    );
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "a steward of a quorum nobody can reach may not issue grants"
    );
    assert_eq!(store.records(OTHER_SPACE).await.unwrap().len(), 0);
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_grant_into_a_space_with_no_governance_head_is_refused(pool: PgPool) {
    let mut world = World::new();
    let member = world.member(0x4B);
    let store = prepared(&pool, &world).await;
    // A third Space with no governance head, so it has no stewards and roots nobody.
    // This is the "empty authority" case, and it must be a refusal rather than a
    // first-come self-authorization.
    const HEADLESS: SpaceId = SpaceId([0x7A; 32]);
    store
        .create_space(HEADLESS, SpaceVisibility::PublicSigned, 7)
        .await
        .expect("a headless Space exists");
    let hub = hub(store.clone(), &world);
    let mut session = session_for_spaces(&hub, &world, &member, &[HEADLESS]).await;

    let grant = world.grant_record_for(
        &member,
        CapabilityScope::Space { id: HEADLESS },
        &[Capability::ManageCapabilities],
    );
    assert_eq!(
        hub.dispatch(
            &mut session,
            Frame::Record(SignedRecord::CapabilityGrant { grant })
        )
        .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "a Space with no quorate governance roots nobody, so no grant admits"
    );
    assert_eq!(store.records(HEADLESS).await.unwrap().len(), 0);
}

// ---------------------------------------------------------------------------
// The hold: an execution op is refused unless the decision could execute it
// ---------------------------------------------------------------------------

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn an_execution_op_with_no_approval_authority_is_refused_at_the_frame(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x38);
    // `Propose` only: no `DecideProposals`, no `NameTopic`.
    let helper = world.member(0x39);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &helper, &[Capability::Propose]).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut helper_session = session_for(&hub, &world, &helper).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action, NOW - 2_000, 19);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;

    // The hold used to answer "ok" and keep the bytes for a decision it could never
    // pass. It is refused where it arrives, naming what the approver lacks.
    let before = counts(&pool).await;
    let op = world.execution_op(&helper, &[world.graph.b], "tangent", topic_id(13), proposal);
    assert_eq!(
        hub.dispatch(&mut helper_session, Frame::NamingOp(op)).await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::DecideProposals
        }),
        "an op the decision must reject cannot be promised"
    );
    assert_eq!(counts(&pool).await, before, "a refused hold writes nothing");
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn an_execution_op_for_an_unknown_proposal_is_refused_at_the_frame(pool: PgPool) {
    let mut world = World::new();
    let curator = world.member(0x3A);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;

    // Full authority, but nothing to execute: a hold keyed on a proposal the Space
    // does not hold would never be collected.
    let missing = NodeId([0x6B; 32]);
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic_id(14), missing);
    assert_eq!(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        refused(RefusalCode::UnknownNode { node_id: missing })
    );
}

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn an_execution_op_for_a_different_action_is_refused_at_the_frame(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x3B);
    let curator = world.member(0x3C);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action, NOW - 2_000, 20);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;

    // The op names the right proposal but carves a different slug, so it is not the
    // action the approver's decision actually authorizes.
    let op = world.execution_op(
        &curator,
        &[world.graph.b],
        "different",
        topic_id(15),
        proposal,
    );
    assert_eq!(
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await,
        refused(RefusalCode::DisconnectedRun),
        "an op that is not the proposed action cannot execute"
    );
}

// ---------------------------------------------------------------------------
// The hold survives a refused decision (an ungranted member cannot evict it)
// ---------------------------------------------------------------------------

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_refused_decision_does_not_evict_the_approvers_held_execution_op(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x40);
    let curator = world.member(0x41);
    let stranger = world.member(0x42);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    grant_in_space(&store, &mut world, &stranger, &[Capability::Post]).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;
    let mut stranger_session = session_for(&hub, &world, &stranger).await;

    let action = name_b(&world);
    let topic = topic_id(18);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 30);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;
    let digest = world.digest(&action);

    // The real approver holds the execution op.
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
    assert_verdict(
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await,
    );

    // An ungranted member sends a decision for the same proposal. It must be
    // refused — and must not take the held op with it, or looping one bogus
    // decision would block every approval in the Space.
    let (bogus, _) = world.decision_node(
        &stranger,
        proposal,
        Decision::Approve,
        digest,
        NOW - 1_000,
        31,
    );
    let refused_reaction = hub
        .dispatch(&mut stranger_session, Frame::Node(bogus))
        .await;
    assert!(
        matches!(
            refused_reaction.frames.as_slice(),
            [outgoing] if matches!(outgoing.frame.as_ref(), Frame::Refusal(_))
        ),
        "the ungranted decision is refused: {refused_reaction:?}"
    );

    // The real approval still lands, executing the op it held.
    let (decision, _) =
        world.decision_node(&curator, proposal, Decision::Approve, digest, NOW - 500, 32);
    assert_verdict_why(
        hub.dispatch(&mut curator_session, Frame::Node(decision))
            .await,
        "the genuine approval must still find its held execution op",
    );
    let state = store.space_state(SPACE).await.unwrap();
    assert!(state.topics.contains_key(&topic), "the carve executed");
    assert_eq!(store.modlog(SPACE).await.unwrap().len(), 1);
}

/// A held execution op must not block an authorized dismissal: only an
/// `Approve` executes the op, and a committed dismissal clears the hold.
#[sqlx::test(migrations = false)]
async fn a_dismissal_succeeds_while_an_execution_op_is_held(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x44);
    let curator = world.member(0x45);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;
    let mut curator_session = session_for(&hub, &world, &curator).await;

    let action = name_b(&world);
    let topic = topic_id(19);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 40);
    let proposal = passband_proto::node_id(&node.envelope);
    hub.dispatch(&mut author_session, Frame::Node(node)).await;
    let digest = world.digest(&action);

    // The approver holds an execution op for the same proposal.
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
    assert_verdict(
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await,
    );

    // A dismissal is not an execution: it must be accepted, not refused with
    // `only an approval executes`.
    let (dismiss, _) =
        world.decision_node(&curator, proposal, Decision::Dismiss, digest, NOW - 500, 41);
    assert_verdict_why(
        hub.dispatch(&mut curator_session, Frame::Node(dismiss))
            .await,
        "a dismissal with a held op is accepted",
    );
    let state = store.space_state(SPACE).await.unwrap();
    assert!(
        !state.topics.contains_key(&topic),
        "a dismissal executes nothing"
    );

    // The hold is gone: a later approval naming the dismissed proposal is
    // refused as already dismissed rather than finding a stale op.
    let (approve, _) =
        world.decision_node(&curator, proposal, Decision::Approve, digest, NOW - 400, 42);
    let reaction = hub
        .dispatch(&mut curator_session, Frame::Node(approve))
        .await;
    assert!(
        matches!(
            reaction.frames.as_slice(),
            [outgoing] if matches!(outgoing.frame.as_ref(), Frame::Refusal(_))
        ),
        "the dismissed proposal cannot be approved: {reaction:?}"
    );
    assert!(
        !hub.held_execution_ops(SPACE, proposal),
        "the committed dismissal cleared the held execution op"
    );
}

/// RFC 001 §2.3: `Moderate` in the target's topic is enough to Redact, not only
/// a Space-level grant.
#[sqlx::test(migrations = false)]
async fn a_topic_scoped_moderator_can_redact_in_that_topic(pool: PgPool) {
    use passband_proto::{NodePayload, RedactPayload};

    let mut world = World::new();
    let moderator = world.member(0x46);
    let store = prepared(&pool, &world).await;
    // `Moderate` on the `general` topic only (no Space-scope grant).
    let grant = world.grant_record(
        &moderator,
        CapabilityScope::Topic {
            space_id: SPACE,
            topic_id: world.graph.topic,
        },
        &[Capability::Moderate],
    );
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .expect("grant admits");
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &moderator).await;

    let redact = NodePayload::Redact(RedactPayload { reason: None });
    let foreign = signed_node(
        &moderator,
        SPACE,
        Some(world.graph.b),
        NOW - 1_000,
        950,
        &redact,
    );
    let reaction = hub.dispatch(&mut session, Frame::Node(foreign)).await;
    assert_ne!(
        reaction,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a topic moderator is not refused for Moderate: {reaction:?}"
    );
}

// ---------------------------------------------------------------------------
// Live Post: kind and authorship rules (RFC 001 §2.3)
// ---------------------------------------------------------------------------

/// A live `Edit` of someone else's node, a non-moderator `Redact`, and a
/// `Governance`-kind node are refused on the live path exactly as `HealPush`
/// refuses them, and none of them is written. The target's own author may still
/// edit and redact it.
#[sqlx::test(migrations = false)]
async fn a_live_foreign_edit_redact_or_governance_node_is_refused(pool: PgPool) {
    use passband_proto::{EditPayload, MessagePayload, NodePayload, RedactPayload};

    let mut world = World::new();
    let stranger = world.member(0x43);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &stranger, &[Capability::Post]).await;
    let hub = hub(store.clone(), &world);
    let mut stranger_session = session_for(&hub, &world, &stranger).await;
    let steward = world.steward.clone();
    let mut steward_session = session_for(&hub, &world, &steward).await;
    let target = world.graph.b;

    let edit = NodePayload::Edit(EditPayload::Message(MessagePayload {
        body: "words the steward never wrote".into(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    }));
    let before = counts(&pool).await;
    let foreign_edit = signed_node(&stranger, SPACE, Some(target), NOW - 1_000, 900, &edit);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(foreign_edit))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "only the target's author may Edit it"
    );

    let redact = NodePayload::Redact(RedactPayload { reason: None });
    let foreign_redact = signed_node(&stranger, SPACE, Some(target), NOW - 1_000, 901, &redact);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(foreign_redact))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a non-author Redact needs Moderate"
    );

    let governance = passband_proto::NodePayload::Governance(passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![stranger.id],
        active_hubs: vec![],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let seize = signed_node(&stranger, SPACE, None, NOW - 1_000, 902, &governance);
    let reaction = hub
        .dispatch(&mut stranger_session, Frame::Node(seize))
        .await;
    assert!(
        matches!(
            reaction.frames.as_slice(),
            [outgoing] if matches!(outgoing.frame.as_ref(), Frame::Refusal(_))
        ),
        "a Governance-kind node is not a live Post: {reaction:?}"
    );
    assert_eq!(counts(&pool).await, before, "no refused node was written");

    // A target the Space does not hold yet: admitting it would skip the author
    // check for good once the target arrives.
    let absent = NodeId([0x66; 32]);
    let early = signed_node(&stranger, SPACE, Some(absent), NOW - 1_000, 904, &edit);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(early))
            .await,
        refused(RefusalCode::UnknownNode { node_id: absent }),
    );
    assert_eq!(counts(&pool).await, before);

    // `SystemEvent` is a normal Layer 1 node (RFC 001 §2.3) but the variant
    // decides who may author it. A member may announce its own join...
    let joined =
        passband_proto::NodePayload::SystemEvent(passband_proto::SystemEventPayload::Joined {
            principal: stranger.id,
        });
    let joined_node = signed_node(&stranger, SPACE, None, NOW - 1_000, 905, &joined);
    let reaction = hub
        .dispatch(&mut stranger_session, Frame::Node(joined_node))
        .await;
    assert_ne!(
        reaction,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a self-join is ordinary membership: {reaction:?}"
    );

    // ...but not announce that somebody else joined.
    let spoofed_join =
        passband_proto::NodePayload::SystemEvent(passband_proto::SystemEventPayload::Joined {
            principal: steward.id,
        });
    let spoofed_node = signed_node(&stranger, SPACE, None, NOW - 1_000, 906, &spoofed_join);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(spoofed_node))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a member cannot announce another principal's join"
    );

    // A moderation notice is not a Post: a non-moderator's `Banned` is refused
    // and writes nothing.
    let before_ban = counts(&pool).await;
    let banned =
        passband_proto::NodePayload::SystemEvent(passband_proto::SystemEventPayload::Banned {
            principal: steward.id,
            reason: Some("not by you".into()),
        });
    let banned_node = signed_node(&stranger, SPACE, None, NOW - 1_000, 907, &banned);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(banned_node))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a member cannot ban another member"
    );
    assert_eq!(counts(&pool).await, before_ban);

    // `ModRemoved` is likewise a moderator notice.
    let removed =
        passband_proto::NodePayload::SystemEvent(passband_proto::SystemEventPayload::ModRemoved {
            target,
            reason: "not by you".into(),
        });
    let removed_node = signed_node(&stranger, SPACE, None, NOW - 1_000, 908, &removed);
    assert_eq!(
        hub.dispatch(&mut stranger_session, Frame::Node(removed_node))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "a member cannot post a ModRemoved notice"
    );

    // The author's own Edit still passes the rule (whatever Layer 2 then says
    // about placement, it is not refused for authorship).
    let own_edit = signed_node(&steward, SPACE, Some(target), NOW - 1_000, 903, &edit);
    let reaction = hub
        .dispatch(&mut steward_session, Frame::Node(own_edit))
        .await;
    assert_ne!(
        reaction,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::Moderate
        }),
        "the author may edit their own node"
    );
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_bare_create_topic_op_opens_no_topic(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x3D);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &namer, &[Capability::NameTopic]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    // A `CreateTopic` is a Post's companion, never a direct op: it waits for its root,
    // because applying it alone would seat a topic with nothing in it.
    let topic = topic_id(16);
    let create = world.create_topic_op(&namer, topic, world.graph.a);
    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(create)).await);
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a CreateTopic with no root writes no topic and no event"
    );
}

// r[verify req-agt-02]
// r[verify req-agt-04+2]
#[sqlx::test(migrations = false)]
async fn a_failure_inside_the_decision_transaction_rolls_every_object_back(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x3E);
    let curator = world.member(0x3F);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    // Seed a decision node so its `(space_id, author_id, client_nonce)` is taken.
    let action = name_b(&world);
    let digest = world.digest(&action);
    let (seed_decision, _) = world.decision_node(
        &curator,
        NodeId([0x77; 32]),
        Decision::Dismiss,
        digest,
        NOW - 3_000,
        21,
    );
    let seed_cbor = passband_proto::canonical_cbor(&seed_decision);
    store
        .append_node(
            SPACE,
            &passband_hub::store::VerifiedNode::verify(&seed_cbor, &Verifier(&[&curator]))
                .expect("the seed decision verifies"),
        )
        .await
        .expect("the seed decision stores");

    // The real approval, reusing the seed's nonce: every admission check passes and
    // the failure happens at the `dag_nodes` uniqueness constraint, i.e. *inside*
    // `commit_decision`'s transaction, after the refs and the modlog row.
    let (node, _) = world.proposal_node(&proposer, action, NOW - 2_000, 22);
    let proposal = passband_proto::node_id(&node.envelope);
    let store_for_proposal = store.clone();
    let proposal_cbor = passband_proto::canonical_cbor(&node);
    store_for_proposal
        .append_node(
            SPACE,
            &passband_hub::store::VerifiedNode::verify(&proposal_cbor, &Verifier(&[&proposer]))
                .expect("the proposal verifies"),
        )
        .await
        .expect("the proposal stores");

    let hub = hub(store.clone(), &world);
    let mut curator_session = session_for(&hub, &world, &curator).await;
    let op = world.execution_op(
        &curator,
        &[world.graph.b],
        "tangent",
        topic_id(17),
        proposal,
    );
    assert_verdict(
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await,
    );

    let before = (counts(&pool).await, store.space_state(SPACE).await.unwrap());
    let (decision, _) = world.decision_node(
        &curator,
        proposal,
        Decision::Approve,
        digest,
        NOW - 1_000,
        21,
    );
    let reaction = hub
        .dispatch(&mut curator_session, Frame::Node(decision))
        .await;
    assert!(
        !reaction.frames.is_empty(),
        "the colliding decision must be refused, not silently accepted"
    );
    // The decision node, the executed naming op, the Layer 2 rows and the modlog row
    // all went in before the collision: none of them may survive the rollback.
    assert_eq!(
        (counts(&pool).await, store.space_state(SPACE).await.unwrap()),
        before,
        "a failure after the refs and the modlog row still rolls the whole write back"
    );
    // The seed decision went in through `append_node`, which records no provenance
    // row, so an empty log is the rollback of the approval's own row and nothing
    // else — the strongest form of the claim this test can make.
    assert!(
        store.modlog(SPACE).await.unwrap().is_empty(),
        "the rolled-back approval left no provenance row"
    );
    assert!(
        store
            .naming_log(SPACE)
            .await
            .unwrap()
            .iter()
            .all(|op| op.proposal_ref.is_none()),
        "the executed naming op is not in the stream either"
    );
}

// ---------------------------------------------------------------------------
// Restart: the authority and the statuses survive, because they are derived
// ---------------------------------------------------------------------------

// r[verify req-agt-02]
// r[verify req-agt-04+2]
#[sqlx::test(migrations = false)]
async fn a_restarted_hub_rebuilds_grants_and_refuses_a_second_approval(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x35);
    let curator = world.member(0x36);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;

    let action = name_b(&world);
    let topic = topic_id(8);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 16);
    let proposal = passband_proto::node_id(&node.envelope);
    let digest = world.digest(&action);

    {
        let hub = hub(store.clone(), &world);
        let mut author_session = session_for(&hub, &world, &proposer).await;
        let mut curator_session = session_for(&hub, &world, &curator).await;
        hub.dispatch(&mut author_session, Frame::Node(node)).await;
        let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
        hub.dispatch(&mut curator_session, Frame::NamingOp(op))
            .await;
        let (decision, _) = world.decision_node(
            &curator,
            proposal,
            Decision::Approve,
            digest,
            NOW - 1_000,
            17,
        );
        assert_verdict(
            hub.dispatch(&mut curator_session, Frame::Node(decision))
                .await,
        );
    }
    assert_eq!(store.modlog(SPACE).await.unwrap().len(), 1);

    // A brand-new Hub over the same database: every in-memory copy is gone, and the
    // grant book, the proposal and its status are rebuilt from the stream.
    let restarted = hub(store.clone(), &world);
    let mut curator_session = session_for(&restarted, &world, &curator).await;
    let mut proposer_session = session_for(&restarted, &world, &proposer).await;

    // The rebuilt grant book still authorizes what it authorized before...
    let second = world.name_op(&curator, &[world.graph.c], "second", topic_id(9));
    assert_verdict_why(
        restarted
            .dispatch(&mut curator_session, Frame::NamingOp(second))
            .await,
        "the rebuilt grant book authorizes a Name the first Hub would have",
    );

    // ...and still refuses what it refused.
    let unauthorized = world.name_op(&proposer, &[world.graph.c], "third", topic_id(11));
    assert_eq!(
        restarted
            .dispatch(&mut proposer_session, Frame::NamingOp(unauthorized))
            .await,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        }),
        "the rebuilt grant book still refuses a principal with only Propose"
    );

    // A second approval is `AlreadyApproved`, which only the restored status can
    // produce: the engine never replayed the first decision.
    let (again, _) = world.decision_node(&curator, proposal, Decision::Approve, digest, NOW, 18);
    assert_eq!(
        restarted
            .dispatch(&mut curator_session, Frame::Node(again))
            .await,
        refused(RefusalCode::Proposal(ProposalRefusal::AlreadyApproved)),
        "the modlog told the restarted engine what was already decided"
    );
    assert_eq!(store.modlog(SPACE).await.unwrap().len(), 1, "still one row");
}

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn the_quorum_comes_from_the_governance_head(pool: PgPool) {
    let world = World::new();
    let store = prepared(&pool, &world).await;
    let quorum = store.quorum(SPACE).await.unwrap();
    assert_eq!(quorum.threshold, 1);
    assert_eq!(
        quorum.stewards,
        [world.steward.id]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    );
    assert!(quorum.is_satisfiable());

    // A Space with no head names no stewards, so no grant can be issued at all.
    let none = store.quorum(OTHER_SPACE).await.unwrap();
    assert!(!none.is_satisfiable());
    assert!(none.stewards.is_empty());
}

// ---------------------------------------------------------------------------
// Space isolation
// ---------------------------------------------------------------------------

// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_grant_in_one_space_authorizes_nothing_in_another(pool: PgPool) {
    let mut world = World::new();
    let namer = world.member(0x37);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &namer, &[Capability::NameTopic]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &namer).await;

    // The authority the Hub rebuilds for `OTHER` has no grants, whatever `SPACE` has.
    let no_devices = KeyLogDevices::new(Vec::new());
    let other = store
        .load_authority(OTHER_SPACE, &no_devices)
        .await
        .unwrap();
    assert_eq!(
        other.authority.require(
            namer.id,
            &CapabilityScope::Space { id: OTHER_SPACE },
            Capability::NameTopic,
            NOW
        ),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::NameTopic
        })
    );
    // ...and the Space it was granted in still works.
    let op = world.name_op(&namer, &[world.graph.b], "tangent", topic_id(12));
    assert_verdict(hub.dispatch(&mut session, Frame::NamingOp(op)).await);
}

// ---------------------------------------------------------------------------
// Finding 2: a decision plans against the prefix it commits against
// ---------------------------------------------------------------------------
//
// `dispatch_decision` used to read the graph, then the authority and cursor, then
// commit. A naming write landing between the graph read and the commit left the
// plan derived from graph C written against cursor C+1 — and `commit_decision` does
// not re-run the `GraphStale` dry-run, so `REQ-AGT-02`'s stale-plan refusal was
// bypassed and the decision executed.
//
// This test forces that interleaving at the seam the two halves meet: it takes the
// plan a decision would have been given (graph C, cursor C), commits a naming write
// that moves the Space to C+1, then commits the plan. The commit must refuse it and
// write no decision, naming row, or modlog row.
//
// A black-box frame test cannot reproduce the old bug deterministically — it needed
// a write to land inside `load_decision`'s own two reads — so this asserts the
// property the fix guarantees instead of pretending to re-run the race: a plan is
// only ever committed against the prefix it was derived from. The ordering that
// makes that true is in `HubStore::load_decision` (cursor first, then graph, so an
// intervening write always leaves `base` *older* than the graph rather than newer).

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_decision_planned_on_an_older_graph_cannot_commit(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x68);
    let curator = world.member(0x69);
    let mover = world.member(0x6a);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    grant_in_space(&store, &mut world, &curator, ALL).await;
    grant_in_space(&store, &mut world, &mover, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut author_session = session_for(&hub, &world, &proposer).await;

    // The proposal, admitted the normal way, and the approval the curator would
    // send.
    let action = name_b(&world);
    let topic = topic_id(0x68);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 2_000, 0x68);
    let proposal = passband_proto::node_id(&node.envelope);
    assert_verdict(hub.dispatch(&mut author_session, Frame::Node(node)).await);
    let digest = world.digest(&action);
    let op = world.execution_op(&curator, &[world.graph.b], "tangent", topic, proposal);
    let (decision, _) = world.decision_node(
        &curator,
        proposal,
        Decision::Approve,
        digest,
        NOW - 1_000,
        0x69,
    );
    let signers = Verifier(&[&world.steward, &proposer, &curator]);
    let verified_op =
        passband_hub::store::VerifiedNamingOp::verified(&op, &signers).expect("the op verifies");
    let decision_id = passband_proto::node_id(&decision.envelope);
    let cbor = passband_proto::canonical_cbor(&decision);
    let verified_decision =
        passband_hub::store::VerifiedNode::verify(&cbor, &signers).expect("the decision verifies");

    // The plan as it stood one read ago: graph C, cursor C.
    let planned = store.space_state(SPACE).await.unwrap();
    let stale = store.space_cursor(SPACE).await.unwrap();
    let refs = passband_hub::store::plan_execution(&planned, &op)
        .expect("the op solves on the planned graph");

    // A concurrent naming write takes the Space to C+1 — the interleaving the old
    // ordering allowed and the new one makes impossible.
    let mut mover_session = session_for(&hub, &world, &mover).await;
    let carve = world.name_op(&mover, &[world.graph.c], "moved", topic_id(0x69));
    assert_verdict(
        hub.dispatch(&mut mover_session, Frame::NamingOp(carve))
            .await,
    );
    assert_ne!(
        store.space_cursor(SPACE).await.unwrap().seq,
        stale.seq,
        "the Space has moved past the plan's prefix"
    );

    // The commit must refuse it: the refs describe graph C, the Space is at C+1.
    let before = counts(&pool).await;
    let modlog = passband_hub::modlog::ModlogDraft {
        signer: proposer.id,
        on_behalf_of: None,
        approver: curator.id,
        proposal,
        decision_node: decision_id,
        decision: Decision::Approve,
        plan_digest: digest,
    };
    let commit = passband_hub::store::DecisionCommit {
        decision: &verified_decision,
        execution: Some(&verified_op),
        refs,
        modlog: &modlog,
        base: stale,
    };
    let result = store.commit_decision(SPACE, &commit).await;
    assert!(
        matches!(result, Err(HubStoreError::StalePlan { .. })),
        "a decision whose plan is stale on the commit prefix is refused: {result:?}"
    );
    assert_eq!(
        counts(&pool).await,
        before,
        "and nothing was written: no decision node, no naming row, no modlog row"
    );
    assert_eq!(
        store.modlog(SPACE).await.unwrap().len(),
        0,
        "the decision did not land"
    );
}

// ---------------------------------------------------------------------------
// Restart: history is replayed against the authority that was in force *then*
// ---------------------------------------------------------------------------
//
// A proposal is admitted at the stream position where it arrived and against the
// grant its author held at that moment. Later the same grant can be revoked or
// simply pass its own expiry — both are ordinary, legal events. A rebuild that
// judges the whole log at the *current* clock re-decides the past: the old
// proposal no longer admits, `load_authority` returns `InvalidRow`, and because
// every governance write rebuilds authority first, that one legal history poisons
// the Space.
//
// The fix is to judge each event at its own recorded Hub-admission time
// (`space_events.created_at`). These two tests are the ones the review asked for:
// the old proposal must still be reconstructible *and* a later governance write
// must still succeed — the second half is what catches the poisoning.

/// Gives `who` `caps` in `SPACE` with an explicit validity window, issued by the
/// steward, and stores it so the live path rebuilds it.
async fn grant_windowed(
    store: &HubStore,
    world: &World,
    who: &Who,
    caps: &[Capability],
    issued_at_ms: i64,
    expires_at_ms: Option<i64>,
) {
    let grant = world.grant_with_window(
        who,
        CapabilityScope::Space { id: SPACE },
        caps,
        issued_at_ms,
        expires_at_ms,
    );
    store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .expect("the grant admits");
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_later_revoke_of_the_authors_grant_does_not_poison_the_rebuild(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x51);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action.clone(), NOW - 1_000, 0x51);
    let proposal = passband_proto::node_id(&node.envelope);

    {
        let hub = hub(store.clone(), &world);
        let mut session = session_for(&hub, &world, &proposer).await;
        assert_verdict_why(
            hub.dispatch(&mut session, Frame::Node(node)).await,
            "the proposal is admitted while Propose is live",
        );
    }

    // A newer empty grant for the same subject and scope supersedes the first and
    // revokes `Propose` (RFC 005 §2.1). This is an ordinary capability revocation,
    // not a malformed row.
    grant_in_space(&store, &mut world, &proposer, &[]).await;

    let rebuilt = store
        .load_authority(
            SPACE,
            &FixtureDevices::new(
                std::iter::once(world.steward.clone()).chain(world.members.iter().cloned()),
            ),
        )
        .await
        .expect("a legal log rebuilds after a later revocation");
    assert!(
        rebuilt.authority.engine().proposal(&proposal).is_some(),
        "the admitted proposal is still reconstructible"
    );
    assert_eq!(
        rebuilt.authority.require(
            proposer.id,
            &CapabilityScope::Space { id: SPACE },
            Capability::Propose,
            NOW,
        ),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Propose
        }),
        "and the revoked capability really is gone"
    );

    // The second half: a governance write after the rebuild must still work. Before
    // the fix this is where `InvalidRow` surfaced — every write rebuilt first.
    let curator = world.member(0x52);
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;
    let op = world.name_op(&curator, &[world.graph.c], "after-revoke", topic_id(0x51));
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a governance write still succeeds after the rebuild",
    );
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_grant_expiring_at_the_verdict_ms_does_not_poison_the_rebuild(pool: PgPool) {
    // The round-4 Finding 1 boundary, deterministically. A `Propose` grant expires
    // at exactly `E`; the proposal's live verdict runs at `E - 1`, so `live(grant,
    // E - 1)` holds and the proposal is admitted. A rebuild that judged the same
    // row at `E` — because it used the database's `created_at` instead of the
    // verdict's own clock — would find the grant dead and turn the Hub's own legal
    // log into `InvalidRow`.
    //
    // Two things make this test faithful rather than lucky:
    //
    // * the Hub clock is pinned, so `E - 1` is exact and the verdict is not
    //   racing a wall clock;
    // * `created_at` is *definitely* past `E`. The insert's transaction-start
    //   `now()` is the real clock, and `NOW` is far below it, so a replay that
    //   (incorrectly) fell back to `created_at` would judge the row long after the
    //   grant expired. That is what makes the test load-bearing: drop the persisted
    //   `admitted_at_ms` and this fails.
    let mut world = World::new();
    let proposer = world.member(0x55);
    let store = prepared(&pool, &world).await;
    let expires_at = NOW + 5_000;
    grant_windowed(
        &store,
        &world,
        &proposer,
        &[Capability::Propose],
        NOW - 60_000,
        Some(expires_at),
    )
    .await;

    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action, NOW - 1_000, 0x55);
    let proposal = passband_proto::node_id(&node.envelope);

    // The verdict's clock: one millisecond short of the grant's expiry.
    let verdict_ms = expires_at - 1;
    {
        let hub = hub_at(store.clone(), &world, verdict_ms);
        let mut session = session_for(&hub, &world, &proposer).await;
        assert_verdict_why(
            hub.dispatch(&mut session, Frame::Node(node)).await,
            "the proposal is admitted at E - 1, before its author's grant expires",
        );
    }
    // The row really carries the verdict clock, not the database's clock.
    let stamped: Option<i64> = sqlx::query_scalar(
        "SELECT admitted_at_ms FROM space_events
         WHERE space_id = $1 AND event_kind = 0 ORDER BY seq DESC LIMIT 1",
    )
    .bind(SPACE.0.as_slice())
    .fetch_one(&pool)
    .await
    .expect("the appended row is readable");
    assert_eq!(
        stamped,
        Some(verdict_ms),
        "the row records the exact clock its verdict ran on"
    );

    // Now the restart: a fresh authority rebuild must re-admit that proposal. It
    // can only do so by judging it at `verdict_ms`.
    let rebuilt = store
        .load_authority(
            SPACE,
            &FixtureDevices::new(
                std::iter::once(world.steward.clone()).chain(world.members.iter().cloned()),
            ),
        )
        .await
        .expect("a proposal admitted one ms before its grant expired still rebuilds");
    assert!(
        rebuilt.authority.engine().proposal(&proposal).is_some(),
        "the boundary proposal is reconstructible"
    );

    // The second half from round 3, so the poisoning would surface: a governance
    // write after the rebuild must still land.
    let curator = world.member(0x56);
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;
    let op = world.name_op(&curator, &[world.graph.c], "boundary", topic_id(0x55));
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a governance write still succeeds after the boundary rebuild",
    );
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_later_grant_expiry_does_not_poison_the_rebuild(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x53);
    let store = prepared(&pool, &world).await;
    // A `Propose` grant that is live *right now* and about to lapse. The window has
    // to straddle the moment this test admits the proposal, because that is the
    // property under test: the proposal is legal when it arrives, and its author's
    // grant is dead a moment later. Issuing it already-expired would only prove that
    // an inadmissible proposal is refused.
    let now = passband_hub::hub::clock_ms();
    let expires_at = now + 400;
    grant_windowed(
        &store,
        &world,
        &proposer,
        &[Capability::Propose],
        now - 60_000,
        Some(expires_at),
    )
    .await;
    let action = name_b(&world);
    let (node, _) = world.proposal_node(&proposer, action, now, 0x53);
    let proposal = passband_proto::node_id(&node.envelope);
    {
        let hub = hub(store.clone(), &world);
        let mut session = session_for(&hub, &world, &proposer).await;
        assert_verdict_why(
            hub.dispatch(&mut session, Frame::Node(node)).await,
            "the proposal is admitted while the window is open",
        );
    }

    // Let the grant lapse. Nothing else about the log changes.
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    assert!(
        passband_hub::hub::clock_ms() > expires_at,
        "the grant is expired before the rebuild"
    );

    let rebuilt = store
        .load_authority(
            SPACE,
            &FixtureDevices::new(
                std::iter::once(world.steward.clone()).chain(world.members.iter().cloned()),
            ),
        )
        .await
        .expect("a legal log rebuilds after the grant expires");
    assert!(
        rebuilt.authority.engine().proposal(&proposal).is_some(),
        "the admitted proposal is still reconstructible after expiry"
    );
    assert_eq!(
        rebuilt.authority.require(
            proposer.id,
            &CapabilityScope::Space { id: SPACE },
            Capability::Propose,
            passband_hub::hub::clock_ms(),
        ),
        Err(RefusalCode::PermissionDenied {
            capability: Capability::Propose
        }),
        "and the expired capability really is gone"
    );

    // And the Space is not poisoned: a write whose own grant is live still lands.
    let curator = world.member(0x54);
    grant_in_space(&store, &mut world, &curator, ALL).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &curator).await;
    let op = world.name_op(&curator, &[world.graph.c], "after-expiry", topic_id(0x53));
    assert_verdict_why(
        hub.dispatch(&mut session, Frame::NamingOp(op)).await,
        "a governance write still succeeds after the rebuild",
    );
}

// ---------------------------------------------------------------------------
// Finding 2: a verdict is bound to the stream position it was taken at
// ---------------------------------------------------------------------------
//
// Every governance admission renders a verdict against the authority of one stream
// prefix, then appends. If the append is not bound to that prefix, a concurrent
// writer can commit a grant that revokes the capability between the two and the
// write lands on history that refuses it. The mechanism is the cursor: the append
// re-checks, inside the Space's own lock and transaction, that the Space still
// stands where the verdict found it.
//
// The two tests below are the deterministic half of that — a moved cursor must be
// refused and must write nothing — plus a real two-session test showing a dispatch
// serializes behind the lock instead of interleaving past its verdict.

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_governance_append_with_a_stale_cursor_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x61);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;

    // The prefix a verdict would have been taken at...
    let base = store.space_cursor(SPACE).await.unwrap();
    // ...and a concurrent write that moves it, exactly as a second session's grant
    // would between the verdict and the append.
    let mover = world.member(0x62);
    grant_in_space(&store, &mut world, &mover, &[Capability::Post]).await;
    assert_ne!(store.space_cursor(SPACE).await.unwrap().seq, base.seq);

    let (node, _) = world.proposal_node(&proposer, name_b(&world), NOW, 0x61);
    let cbor = passband_proto::canonical_cbor(&node);
    let verifier = Verifier(&[&world.steward, &proposer]);
    let verified =
        passband_hub::store::VerifiedNode::verify(&cbor, &verifier).expect("the proposal verifies");

    let before = counts(&pool).await;
    let refusal = store.append_node_at(SPACE, &verified, base).await;
    assert!(
        matches!(refusal, Err(HubStoreError::StalePlan { .. })),
        "a governance append on a prefix the verdict did not see is refused: {refusal:?}"
    );
    assert_eq!(
        counts(&pool).await,
        before,
        "and the refused append wrote no node, no event and no row"
    );

    // The same bound, for an authority record: a grant admitted at a moved prefix.
    let late = world.grant_record_for(&mover, CapabilityScope::Space { id: SPACE }, &ALL[..1]);
    let before = counts(&pool).await;
    let refusal = store
        .append_record_at(SPACE, &SignedRecord::CapabilityGrant { grant: late }, base)
        .await;
    assert!(
        matches!(refusal, Err(HubStoreError::StalePlan { .. })),
        "a record append on a stale prefix is refused too: {refusal:?}"
    );
    assert_eq!(counts(&pool).await, before, "and it wrote nothing either");
}

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_record_whitelisted_during_a_verdict_is_refused_and_writes_nothing(pool: PgPool) {
    // The forced interleaving round 3 asked for, and the one that tells the fixed
    // shape from `1e64fef`:
    //
    //   1. We take `SPACE`'s write lock, exactly as a concurrent writer would.
    //   2. A live `Frame::Record` is dispatched. It blocks — with the fix it blocks
    //      *before* its verdict, because the verdict runs under the lock.
    //   3. While it is blocked we commit a capability-removing write **through our
    //      own held lock**.
    //   4. The dispatch proceeds. Under `1e64fef` its verdict had already been taken
    //      outside the lock and its append would succeed; here it must be refused
    //      with no row.
    //
    // The record is a grant `mover` issues under `ManageCapabilities`, so the write
    // we commit — `mover` revoking its own capability — is exactly what makes the
    // frame inadmissible.
    let mut world = World::new();
    let mover = world.member(0x63);
    let subject = world.member(0x67);
    let store = prepared(&pool, &world).await;
    grant_in_space(
        &store,
        &mut world,
        &mover,
        &[Capability::ManageCapabilities],
    )
    .await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &mover).await;

    let delegated = world.grant_from(
        &mover,
        &subject,
        CapabilityScope::Space { id: SPACE },
        &[Capability::NameTopic],
    );
    let record = SignedRecord::CapabilityGrant { grant: delegated };

    let mut held = store.lock_one(SPACE, NOW).await.expect("the lock opens");
    let base = held.base();
    let dispatch =
        tokio::spawn(async move { hub.dispatch(&mut session, Frame::Record(record)).await });

    // Give the dispatch time to reach the lock, then confirm it has not written.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !dispatch.is_finished(),
        "the dispatch waits on the Space lock instead of taking its verdict outside it"
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        1,
        "nothing is written while the lock is held beyond the steward's grant"
    );

    // The capability-removing write, committed on the lock we hold. It is what the
    // dispatch must see when it finally runs. It has to be unambiguously newer than
    // the steward's grant — same subject and scope, `issued_at_ms` one millisecond
    // later — or the supersede rule (`(issued_at_ms, grant_id)` max) could keep the
    // old one and the revoke would be a no-op.
    let self_revoke = grant_with_window(
        &mover,
        mover.id,
        CapabilityScope::Space { id: SPACE },
        &[],
        T0 + 1,
        None,
    );
    held.append_record(&SignedRecord::CapabilityGrant { grant: self_revoke }, base)
        .await
        .expect("the held write appends");
    held.commit().await.expect("the held write commits");

    let reaction = dispatch.await.expect("the dispatch task joins");
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        2,
        "only the steward's grant and our revoke are in the stream — the frame wrote nothing"
    );
    assert_eq!(
        reaction,
        Reaction::refuse(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "the frame is refused: its verdict runs against a prefix that no longer admits it"
    );
}

// r[verify req-agt-08]
#[sqlx::test(migrations = false)]
async fn a_proposal_whitelisted_during_a_verdict_is_refused_and_writes_nothing(pool: PgPool) {
    let mut world = World::new();
    let proposer = world.member(0x65);
    let store = prepared(&pool, &world).await;
    grant_in_space(&store, &mut world, &proposer, &[Capability::Propose]).await;
    let hub = hub(store.clone(), &world);
    let mut session = session_for(&hub, &world, &proposer).await;
    let (node, _) = world.proposal_node(&proposer, name_b(&world), NOW, 0x65);

    let mut held = store.lock_one(SPACE, NOW).await.expect("the lock opens");
    let base = held.base();
    let dispatch = tokio::spawn(async move { hub.dispatch(&mut session, Frame::Node(node)).await });

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !dispatch.is_finished(),
        "the proposal waits on the lock rather than being admitted outside it"
    );
    assert_eq!(
        store.proposal_nodes(SPACE).await.unwrap().len(),
        0,
        "no proposal is stored while the lock is held"
    );

    // Revoke `Propose` on the lock we hold: a newer empty grant for the same
    // subject and scope (RFC 005 §2.1), `issued_at_ms` one millisecond later than
    // the one that granted it so it really supersedes.
    let emptying = grant_with_window(
        &world.steward.clone(),
        proposer.id,
        CapabilityScope::Space { id: SPACE },
        &[],
        T0 + 1,
        None,
    );
    held.append_record(&SignedRecord::CapabilityGrant { grant: emptying }, base)
        .await
        .expect("the revoking grant appends");
    held.commit().await.expect("the revoking grant commits");

    let reaction = dispatch.await.expect("the task joins");
    assert_eq!(
        store.proposal_nodes(SPACE).await.unwrap().len(),
        0,
        "the proposal is refused: its admission ran under the lock that saw the revoke"
    );
    assert!(reaction != empty(), "and the frame says so");
}

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_two_space_record_frame_holds_both_locks_before_it_writes_either(pool: PgPool) {
    // The multi-Space variant of the same forced interleaving. Both locks are taken
    // first (ascending `SpaceId`), so the frame cannot write the lower-keyed Space
    // and then wait on the higher one — that partial state is exactly what
    // all-or-nothing forbids.
    let mut world = World::new();
    let delegator = world.member(0x64);
    let store = prepared(&pool, &world).await;
    let hub = hub(store.clone(), &world);

    let revoke = delegation_revoke(
        &delegator,
        passband_proto::DelegationId::from_bytes([0x64; 32]),
        T0 + 4_000,
    );
    let mut session = session_for_spaces(&hub, &world, &delegator, &[SPACE, OTHER_SPACE]).await;
    let record = SignedRecord::DelegationRevoke {
        revoke: revoke.clone(),
    };

    let (higher, lower) = if OTHER_SPACE > SPACE {
        (OTHER_SPACE, SPACE)
    } else {
        (SPACE, OTHER_SPACE)
    };
    // Take both, so the frame below waits for the whole set rather than half of it.
    let held = store
        .lock_spaces_at(&[SPACE, OTHER_SPACE], NOW)
        .await
        .expect("both locks open");
    let dispatch =
        tokio::spawn(async move { hub.dispatch(&mut session, Frame::Record(record)).await });

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !dispatch.is_finished(),
        "the frame waits for the lock set, not one Space at a time"
    );
    assert_eq!(
        store.records(lower).await.unwrap().len(),
        0,
        "the Space whose lock was free is still not written: locks first, then writes"
    );
    assert_eq!(store.records(higher).await.unwrap().len(), 0);

    drop(held);
    assert_verdict(dispatch.await.expect("the task joins"));
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        1,
        "both Spaces got the revocation, atomically"
    );
    assert_eq!(
        store.records(OTHER_SPACE).await.unwrap().len(),
        1,
        "both Spaces got the revocation, atomically"
    );
}

// r[verify req-agt-02]
#[sqlx::test(migrations = false)]
async fn a_two_space_record_frame_is_refused_when_one_space_revokes_the_submitter(pool: PgPool) {
    // The multi-Space half of the forced interleaving (round 4 Finding 3): the
    // variant the lock-ordering control above does not cover, because that one
    // releases the locks and asserts success.
    //
    //   1. We take **both** target Spaces' write locks.
    //   2. A live `Frame::Record` targeting both is dispatched. With the fix it
    //      blocks before its verdict, because every verdict runs under its Space's
    //      lock.
    //   3. While it waits we commit exactly one admission-changing write through the
    //      held lock set: a newer empty grant taking the *submitter's*
    //      `ManageCapabilities` away in `SPACE` only. `OTHER_SPACE` still admits the
    //      frame, so this is the asymmetric case `record_targets` plus
    //      all-or-nothing exists for.
    //   4. The dispatch proceeds. Under the `1e64fef` shape its verdicts had already
    //      been taken outside the locks, so it would land in both Spaces; here the
    //      one refusing Space must refuse the whole frame and store nothing.
    //
    // The record is a `DelegationRevoke` signed by *another* principal, submitted by
    // this session. That is what makes the submitter's own `ManageCapabilities`
    // load-bearing: a record is accepted from its own signer, or from a holder of
    // `ManageCapabilities` in the Space (see `admit_record_in_space`).
    let mut world = World::new();
    let manager = world.member(0x6A);
    let delegator = world.member(0x6B);
    let store = prepared(&pool, &world).await;
    // Both Spaces need a quorate head, or `OTHER_SPACE` could root no grant at all
    // and the frame would be refused for the wrong reason.
    world
        .governance_head_in(&store, OTHER_SPACE, &[world.steward.id], 1)
        .await;
    for space in [SPACE, OTHER_SPACE] {
        let grant = world.grant_record_for(
            &manager,
            CapabilityScope::Space { id: space },
            &[Capability::ManageCapabilities],
        );
        store
            .append_record(space, &SignedRecord::CapabilityGrant { grant })
            .await
            .expect("the submitter's authority is stored in both Spaces");
    }
    let hub = hub(store.clone(), &world);
    let mut session = session_for_spaces(&hub, &world, &manager, &[SPACE, OTHER_SPACE]).await;

    let revoke = delegation_revoke(
        &delegator,
        passband_proto::DelegationId::from_bytes([0x6C; 32]),
        T0 + 4_000,
    );
    let record = SignedRecord::DelegationRevoke { revoke };

    let mut locked = store
        .lock_spaces_at(&[SPACE, OTHER_SPACE], NOW)
        .await
        .expect("both locks open");
    let dispatch =
        tokio::spawn(async move { hub.dispatch(&mut session, Frame::Record(record)).await });

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        !dispatch.is_finished(),
        "the frame waits on the lock set rather than taking its verdicts outside it"
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        1,
        "nothing is written while the locks are held beyond the setup grants"
    );
    assert_eq!(store.records(OTHER_SPACE).await.unwrap().len(), 1);

    // The capability-removing write, committed on the lock we hold, in `SPACE` only.
    // Same subject and scope as the setup grant with `issued_at_ms` one millisecond
    // later, so the supersede rule (`(issued_at_ms, grant_id)` max) really keeps the
    // empty one. `OTHER_SPACE` is left alone, so it still admits the frame.
    let index = locked
        .iter()
        .position(|space| space.space() == SPACE)
        .expect("SPACE is in the lock set");
    let mut target = locked.remove(index);
    let base = target.base();
    let emptying = grant_with_window(
        &world.steward,
        manager.id,
        CapabilityScope::Space { id: SPACE },
        &[],
        T0 + 1,
        None,
    );
    target
        .append_record(&SignedRecord::CapabilityGrant { grant: emptying }, base)
        .await
        .expect("the held write appends");
    target.commit().await.expect("the held write commits");
    drop(locked);

    let reaction = dispatch.await.expect("the dispatch task joins");
    assert_eq!(
        reaction,
        refused(RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities
        }),
        "the refusing Space's verdict refuses the frame"
    );
    assert_eq!(
        store.records(SPACE).await.unwrap().len(),
        2,
        "the refusing Space holds only the setup grant and our revoking grant: the frame wrote nothing"
    );
    assert_eq!(
        store.records(OTHER_SPACE).await.unwrap().len(),
        1,
        "and the Space that would have admitted it is not written either: one frame is one write"
    );
}

// ---------------------------------------------------------------------------
// The in-memory graph the fixture computes digests against
// ---------------------------------------------------------------------------

/// The `Name` action every authorized-path test proposes.
fn name_b(world: &World) -> ProposedAction {
    ProposedAction::NameTopic {
        tops: vec![world.graph.b],
        slug: "tangent".into(),
        default_lens: LensKind::Stream,
    }
}

/// Keeps `EXPIRY`-style constants out of the test bodies without an unused warning.
#[allow(dead_code)]
const EXPIRY: i64 = NOW + 1_000_000;

/// The suite's Space, re-exported so a test body reads plainly.
#[allow(dead_code)]
const SUITE_SPACE: SpaceId = SPACE;
