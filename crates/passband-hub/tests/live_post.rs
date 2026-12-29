// SPDX-License-Identifier: AGPL-3.0-only

//! Opening a topic and posting in it on the live session path (RFC 001 §2.4, §3.3;
//! RFC 005 §2.1): who may, in what order the two signed objects arrive, and that a
//! refusal leaves nothing behind.

mod hub_governance;

use hub_governance::*;
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub, StaticDevices};
use passband_hub::pump::FrameService;
use passband_hub::session::{Reaction, Session};
use passband_hub::store::HubStore;
use passband_proto::{
    Capability, CapabilityScope, Frame, LensKind, MessagePayload, NamingOpKind, NodePayload,
    ReactionPayload, RefusalCode, SignedNamingOp, SignedRecord, SpaceVisibility, TopicId, WireNode,
    node_id,
};
use sqlx::PgPool;

const NOW: i64 = T0 + 60_000;

struct Live {
    world: World,
    store: HubStore,
    hub: LiveHub,
    writer: Who,
    session: Session,
}

impl Live {
    /// A running Space with a `general` topic, and a member holding `caps`.
    async fn new(pool: &PgPool, caps: &[Capability]) -> Self {
        let mut world = World::new();
        let writer = world.member(0x51);
        let store = HubStore::new(pool.clone());
        store.migrate().await.unwrap();
        store
            .create_space(SPACE, SpaceVisibility::PublicSigned, 7)
            .await
            .unwrap();
        world.governance_head(&store, &[world.steward.id], 1).await;
        world.seed_graph(&store).await;
        if !caps.is_empty() {
            let grant = world.grant_record(&writer, CapabilityScope::Space { id: SPACE }, caps);
            store
                .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
                .await
                .unwrap();
        }
        let mut devices = StaticDevices::default();
        devices.insert(claimed(&world.steward));
        devices.insert(claimed(&writer));
        let hub = LiveHub::with_devices(
            store.clone(),
            Fanout::default(),
            LiveConfig {
                now_ms: Some(NOW),
                ..LiveConfig::default()
            },
            devices,
        );
        let hello = world.hello_for(&hub, &writer, SPACE);
        let (session, _) = hub
            .hello(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                &hello,
                Some(EXPORTER),
            )
            .await
            .expect("the member is admitted");
        Self {
            world,
            store,
            hub,
            writer,
            session,
        }
    }

    async fn send(&mut self, frame: Frame) -> Reaction {
        self.hub.dispatch(&mut self.session, frame).await
    }

    async fn seq(&self) -> u64 {
        self.store.space_cursor(SPACE).await.unwrap().seq
    }

    /// Sends `frames` and checks the last is refused with `code` and no frame wrote.
    async fn refused(&mut self, frames: Vec<Frame>, code: RefusalCode) {
        let before = (
            self.seq().await,
            self.store.space_state(SPACE).await.unwrap(),
        );
        let mut last = Reaction::default();
        for frame in frames {
            last = self.send(frame).await;
        }
        assert_eq!(last, Reaction::refuse(code));
        let after = (
            self.seq().await,
            self.store.space_state(SPACE).await.unwrap(),
        );
        assert_eq!(after, before, "a refused Post writes nothing");
    }
}

fn topic(n: u8) -> TopicId {
    TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x71, 0, 0x90, 0, 0, 0, 0, 0, 0, n])
}

fn root_at(who: &Who, nonce: u128, at_ms: i64) -> WireNode {
    let body = NodePayload::Message(MessagePayload {
        body: "the first post".into(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    signed_node(who, SPACE, None, at_ms, nonce, &body)
}

fn opening(who: &Who, topic_id: TopicId, root: &WireNode, slug: &str) -> SignedNamingOp {
    naming_op(
        who,
        SPACE,
        NamingOpKind::CreateTopic {
            topic_id,
            root: node_id(&root.envelope),
            slug: slug.into(),
            default_lens: LensKind::Stream,
        },
        None,
        NOW,
    )
}

const NO_POST: RefusalCode = RefusalCode::PermissionDenied {
    capability: Capability::Post,
};

// r[verify req-dag-13]
// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_root_and_its_create_topic_land_together(pool: PgPool) {
    let mut live = Live::new(&pool, &[Capability::Post]).await;
    let root = root_at(&live.writer, 1, NOW);
    let create = opening(&live.writer, topic(1), &root, "welcome");
    let start = live.seq().await;

    assert_eq!(
        live.send(Frame::NamingOp(create.clone())).await,
        Reaction::default()
    );
    assert_eq!(live.seq().await, start, "the op waits for its root");
    assert_eq!(
        live.send(Frame::Node(root.clone())).await,
        Reaction::default()
    );

    let events = live
        .store
        .frames_between(SPACE, start, live.seq().await)
        .await
        .unwrap();
    assert_eq!(
        events,
        vec![
            (start + 1, Frame::Node(root.clone())),
            (start + 2, Frame::NamingOp(create.clone()))
        ],
        "both signed objects are in the log, verbatim and adjacent"
    );
    let state = live.store.space_state(SPACE).await.unwrap();
    assert_eq!(state.topics[&topic(1)].slug, "welcome");
    assert_eq!(
        state.topics[&topic(1)].original_origin,
        node_id(&root.envelope)
    );

    // A client that lost the connection cannot tell whether it landed, so it sends
    // both again.
    let landed = live.seq().await;
    assert_eq!(
        live.send(Frame::NamingOp(create)).await,
        Reaction::default()
    );
    assert_eq!(live.send(Frame::Node(root)).await, Reaction::default());
    assert_eq!(live.seq().await, landed, "a retry appends nothing");
}

/// The grant, not the certified device, is what allows a Post. Without this check
/// anyone with a device could write in any public Space.
// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn a_member_without_post_cannot_open_a_topic_or_reply(pool: PgPool) {
    let mut live = Live::new(&pool, &[Capability::NameTopic, Capability::React]).await;
    let root = root_at(&live.writer, 1, NOW);
    let create = opening(&live.writer, topic(1), &root, "welcome");
    live.refused(vec![Frame::NamingOp(create), Frame::Node(root)], NO_POST)
        .await;
    let reply = message(&live.writer, SPACE, vec![live.world.graph.c], "me too", 2);
    live.refused(vec![Frame::Node(reply)], NO_POST).await;
}

#[sqlx::test(migrations = false)]
async fn a_reaction_needs_react_and_not_post(pool: PgPool) {
    let mut live = Live::new(&pool, &[Capability::Post]).await;
    let reaction = NodePayload::Reaction(ReactionPayload {
        emote_ref: passband_proto::EmoteRef::Unicode { value: "+".into() },
        placement: None,
        remove: false,
    });
    let node = signed_node(
        &live.writer,
        SPACE,
        Some(live.world.graph.b),
        NOW,
        3,
        &reaction,
    );
    live.refused(
        vec![Frame::Node(node.clone())],
        RefusalCode::PermissionDenied {
            capability: Capability::React,
        },
    )
    .await;
    // `React` in the target's own topic is enough.
    let grant = live.world.grant_record(
        &live.writer.clone(),
        CapabilityScope::Topic {
            space_id: SPACE,
            topic_id: live.world.graph.topic,
        },
        &[Capability::React],
    );
    live.store
        .append_record(SPACE, &SignedRecord::CapabilityGrant { grant })
        .await
        .unwrap();
    assert_eq!(live.send(Frame::Node(node)).await, Reaction::default());
}

#[sqlx::test(migrations = false)]
async fn a_create_topic_that_does_not_fit_its_root_is_refused(pool: PgPool) {
    let mut live = Live::new(&pool, &[Capability::Post]).await;
    let steward = live.world.steward.clone();
    let writer = live.writer.clone();
    let root = root_at(&writer, 1, NOW);
    let other = root_at(&writer, 2, NOW);

    // No CreateTopic at all.
    live.refused(
        vec![Frame::Node(root.clone())],
        RefusalCode::DisconnectedRun,
    )
    .await;
    // One that names a different root. It is spent, so it cannot open a topic for
    // the root it does name later either.
    let mismatched = opening(&writer, topic(1), &other, "welcome");
    live.refused(
        vec![Frame::NamingOp(mismatched), Frame::Node(root.clone())],
        RefusalCode::DisconnectedRun,
    )
    .await;
    live.refused(vec![Frame::Node(other)], RefusalCode::DisconnectedRun)
        .await;
    // One signed by somebody else.
    let theirs = opening(&steward, topic(1), &root, "welcome");
    live.refused(
        vec![Frame::NamingOp(theirs), Frame::Node(root.clone())],
        RefusalCode::DisconnectedRun,
    )
    .await;
    // One that claims the author but carries another key's signature.
    let mut forged = opening(&writer, topic(1), &root, "welcome");
    forged.signature = steward.sign(&forged);
    live.refused(
        vec![Frame::NamingOp(forged), Frame::Node(root.clone())],
        NO_POST,
    )
    .await;
    // A name the Space already uses.
    let taken = opening(&writer, topic(1), &root, "general");
    live.refused(
        vec![Frame::NamingOp(taken), Frame::Node(root)],
        RefusalCode::DuplicateSlug {
            slug: "general".into(),
        },
    )
    .await;
}

/// RFC 001 §2.5 rule 5. The window is closed at five minutes ahead.
#[sqlx::test(migrations = false)]
async fn a_post_from_the_future_is_refused(pool: PgPool) {
    let mut live = Live::new(&pool, &[Capability::Post]).await;
    let edge = NOW + passband_proto::MAX_FUTURE_SKEW_MS;
    let root = root_at(&live.writer, 1, edge + 1);
    let create = opening(&live.writer, topic(1), &root, "welcome");
    live.refused(
        vec![Frame::NamingOp(create), Frame::Node(root)],
        RefusalCode::ClockSkew { hub_now_ms: NOW },
    )
    .await;
    let root = root_at(&live.writer, 2, edge);
    let create = opening(&live.writer, topic(1), &root, "welcome");
    live.send(Frame::NamingOp(create)).await;
    assert_eq!(live.send(Frame::Node(root)).await, Reaction::default());
}
