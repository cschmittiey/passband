// SPDX-License-Identifier: AGPL-3.0-only

//! The live transport path for `HealPush` and `ImportSeed` (RFC 003 §1.4,
//! `REQ-SYN-10`): what a frame session does with a seeding upload, and what it
//! refuses to do when the Hub is in the wrong mode.
//!
//! Everything here goes through `FrameService::dispatch`, so the assertions are
//! about the actual wire behaviour a client sees rather than a helper a test
//! could have called directly.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::admission::{ClaimedDevice, sign_possession};
use passband_hub::agents::GrantBook;
use passband_hub::fanout::Fanout;
use passband_hub::hub::{DeviceResolver, LiveConfig, LiveHub, SeedSource, StaticDevices};
use passband_hub::pump::FrameService;
use passband_hub::seed::{BlobSink, HubMode, NoBlobs, TargetAuthor};
use passband_hub::session::Session;
use passband_hub::store::HubStore;
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DeviceCert, Frame, GrantId, HealPush, Hello,
    ImportSeed, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PrincipalId, Signature, SignedNamingOp, SignedObject, SpaceId,
    SpaceVisibility, StreamCursor as WireCursor, WireNode, node_id, signing_message, wire_node,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x61; 32]);
const AUTHOR: PrincipalId = PrincipalId([0x62; 32]);
const STRANGER: PrincipalId = PrincipalId([0x63; 32]);
const DEVICE_SEQ: u32 = 3;
const EXPORTER: &[u8] = b"exporter";
const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const T0: i64 = 1_700_000_000_000;

fn device_key() -> SigningKey {
    SigningKey::from([0x64; 32])
}

fn stranger_key() -> SigningKey {
    SigningKey::from([0x65; 32])
}

fn claimed(principal: PrincipalId, key: &SigningKey) -> ClaimedDevice {
    ClaimedDevice {
        principal,
        device_seq: DEVICE_SEQ,
        ed25519: VerificationKey::from(key).to_bytes(),
        ml_dsa_65: None,
    }
}

fn devices() -> StaticDevices {
    let mut devices = StaticDevices::default();
    devices.insert(claimed(AUTHOR, &device_key()));
    devices.insert(claimed(STRANGER, &stranger_key()));
    devices
}

/// The membership view a seeding Hub is given: the author's grants and the
/// authorship index.
struct TestSeeds {
    grants: GrantBook,
    authors: BTreeMap<NodeId, PrincipalId>,
}

impl TestSeeds {
    fn new() -> Self {
        let mut grants = GrantBook::new(SPACE, [AUTHOR]);
        grants
            .admit(
                grant(
                    &device_key(),
                    AUTHOR,
                    &[Capability::Post, Capability::NameTopic],
                ),
                &Resolvers(devices()),
                &passband_crypto::NoAdmissionEvidence,
                T0 + 10,
            )
            .expect("the governor's grant admits");
        Self {
            grants,
            authors: BTreeMap::new(),
        }
    }
}

impl SeedSource for TestSeeds {
    fn grants(&self, space: SpaceId) -> Option<&GrantBook> {
        (space == SPACE).then_some(&self.grants)
    }

    fn authors(&self, _space: SpaceId) -> Option<&dyn TargetAuthor> {
        Some(&self.authors)
    }

    fn blobs(&self) -> &dyn BlobSink {
        &NoBlobs
    }
}

/// The fixture device table as the crypto crate's trait.
struct Resolvers(StaticDevices);

impl passband_crypto::DeviceResolver for Resolvers {
    fn device(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        let device = self.0.resolve(*principal, device_seq)?;
        Some(passband_crypto::DeviceRecord {
            principal: device.principal,
            device_seq: device.device_seq,
            signer: passband_crypto::Signer {
                ed25519: device.ed25519,
                ml_dsa_65: device.ml_dsa_65,
            },
            expires_at_ms: i64::MAX,
            revoked_at_ms: None,
        })
    }
}

fn grant(signer: &SigningKey, subject: PrincipalId, caps: &[Capability]) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: SPACE },
        capabilities: caps.iter().copied().collect(),
        issued_by: AUTHOR,
        issuer_device_seq: DEVICE_SEQ,
        issued_at_ms: T0,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = Signature::Ed25519(
        signer
            .sign(&signing_message(
                <CapabilityGrant as SignedObject>::CONTEXT,
                &grant.signing_digest(),
            ))
            .to_bytes(),
    );
    grant
}

fn topic(n: u8) -> passband_proto::TopicId {
    passband_proto::TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n])
}

fn message(nonce: u32, parents: Vec<NodeId>, body: &str, principal: PrincipalId) -> WireNode {
    let key = match principal {
        AUTHOR => device_key(),
        _ => stranger_key(),
    };
    let payload = NodePayload::Message(MessagePayload {
        body: body.to_owned(),
        quotes: vec![],
        cross_posts: vec![],
        attachments: vec![],
        emote_refs: vec![],
    });
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: SPACE,
            author: principal,
            parents,
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + i64::from(nonce),
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid fixture node");
    wire.envelope.signature = Signature::Ed25519(
        key.sign(
            &[
                b"passband:v1:node".as_slice(),
                node_id(&wire.envelope).as_bytes(),
            ]
            .concat(),
        )
        .to_bytes(),
    );
    wire
}

fn create_topic(key: &SigningKey, root: NodeId, slug: &str) -> SignedNamingOp {
    let mut op = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: SPACE,
        actor: AUTHOR,
        device_seq: DEVICE_SEQ,
        prev_op_id: None,
        authored_at_ms: T0,
        op: NamingOpKind::CreateTopic {
            topic_id: topic(1),
            root,
            slug: slug.into(),
            default_lens: passband_proto::LensKind::Stream,
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = op.compute_op_id();
    op.op_id = digest.into();
    op.signature = Signature::Ed25519(
        key.sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
            .to_bytes(),
    );
    op
}

async fn store(pool: &PgPool) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 4)
        .await
        .unwrap();
    store
}

fn hub(store: HubStore, mode: HubMode) -> LiveHub {
    LiveHub::with_devices(store, Fanout::default(), LiveConfig::default(), devices())
        .with_seeds(std::sync::Arc::new(TestSeeds::new()))
        .with_mode(mode)
}

/// A member `Hello` that subscribes to the Space.
async fn member(hub: &LiveHub) -> Session {
    let nonce = hub.issue_nonce(EXPORTER);
    let signature = sign_possession(&nonce, EXPORTER, |message| {
        Signature::Ed25519(device_key().sign(message).to_bytes())
    });
    let hello = Hello::Authenticated {
        space_cursors: vec![(SPACE, WireCursor { epoch: 4, seq: 0 })],
        device_cert: Box::new(DeviceCert {
            principal: AUTHOR,
            device_seq: DEVICE_SEQ,
            device_ed25519: minicbor::bytes::ByteArray::from(
                VerificationKey::from(&device_key()).to_bytes(),
            ),
            device_ml_dsa_65: None,
            expires_at_ms: i64::MAX,
        }),
        hub_nonce: nonce,
        possession_signature: signature,
        tls_exporter: Some(EXPORTER.to_vec()),
    };
    Session::hello(hub, PEER, &hello, Some(EXPORTER), T0)
        .await
        .expect("the member is admitted")
        .0
}

/// A `HealPush` over a live session merges Layer 1 **and** applies Layer 2.
///
/// The Layer 2 half is the requirement: a push that only stored nodes would leave
/// the topic partition empty while the DAG said the messages exist.
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_heal_push_over_a_session_applies_its_layer_2(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone(), HubMode::Live);
    let mut session = member(&hub).await;

    let root = message(0, vec![], "root", AUTHOR);
    let root_id = node_id(&root.envelope);
    let create = create_topic(&device_key(), root_id, "general");
    let reply = message(1, vec![root_id], "reply", AUTHOR);
    let reply_id = node_id(&reply.envelope);

    let reaction = hub
        .dispatch(
            &mut session,
            Frame::HealPush(HealPush {
                nodes: vec![root, reply],
                naming_ops: vec![create],
            }),
        )
        .await;
    assert!(
        reaction.frames.is_empty() && reaction.close.is_none(),
        "a wholly accepted push is acked by the stream: {reaction:?}"
    );

    // The DAG and the partition both exist, which is the whole point: a push that
    // only merged Layer 1 would fail this.
    let state = store.space_state(SPACE).await.unwrap();
    assert_eq!(state.nodes.len(), 2, "both nodes merged");
    assert_eq!(
        state.topics.get(&topic(1)).map(|t| t.slug.as_str()),
        Some("general"),
        "the CreateTopic was replayed into Layer 2"
    );
    let leaves: Vec<NodeId> = store.leaves(topic(1)).await.unwrap().into_iter().collect();
    assert_eq!(leaves, vec![reply_id]);

    // A second identical push changes nothing.
    let again = hub
        .dispatch(
            &mut session,
            Frame::HealPush(HealPush {
                nodes: vec![],
                naming_ops: vec![create_topic(&device_key(), root_id, "general")],
            }),
        )
        .await;
    assert!(again.close.is_none());
    assert_eq!(
        store.space_cursor(SPACE).await.unwrap().seq,
        3,
        "root, op, reply"
    );
}

/// A push whose every object is refused answers with a `Refusal` rather than
/// silence, because v1 has no per-object ack frame (issue #69).
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_wholly_refused_heal_push_answers_with_a_refusal(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store, HubMode::Live);
    let mut session = member(&hub).await;

    // `STRANGER` holds no capability, so the node is refused for the grant and
    // the op for the capability its kind costs.
    let reaction = hub
        .dispatch(
            &mut session,
            Frame::HealPush(HealPush {
                nodes: vec![message(0, vec![], "no grant", STRANGER)],
                naming_ops: vec![],
            }),
        )
        .await;
    assert_eq!(
        reaction.frames.len(),
        1,
        "a refusal, not silence: {reaction:?}"
    );
    assert!(matches!(
        reaction.frames[0].frame.as_ref(),
        Frame::Refusal(passband_proto::RefusalCode::DisconnectedRun)
    ));
}

/// An `ImportSeed` is refused on a live Hub and accepted in seed mode.
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_is_refused_outside_seed_mode(pool: PgPool) {
    let store = store(&pool).await;
    let root = message(0, vec![], "root", AUTHOR);
    let seed = ImportSeed {
        nodes: vec![root],
        naming_ops: vec![],
        key_logs: vec![],
        records: vec![],
        governance_nodes: vec![],
        blobs: vec![],
    };

    let live = hub(store.clone(), HubMode::Live);
    let mut session = member(&live).await;
    let reaction = live
        .dispatch(&mut session, Frame::ImportSeed(seed.clone()))
        .await;
    assert!(matches!(
        reaction.frames[0].frame.as_ref(),
        Frame::Refusal(passband_proto::RefusalCode::PermissionDenied { .. })
    ));
    assert_eq!(
        store.space_cursor(SPACE).await.unwrap().seq,
        0,
        "a refused seed wrote nothing"
    );

    // The same frame in seed mode is applied, and the recovered history is
    // published to the stream.
    let seeding = hub(store.clone(), HubMode::ImportSeed);
    let mut session = member(&seeding).await;
    assert_eq!(seeding.mode(), HubMode::ImportSeed);
    seeding
        .dispatch(&mut session, Frame::ImportSeed(seed))
        .await;
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 1);
}

/// A Hub with no membership view refuses a push outright: fail closed rather
/// than merging objects nobody is known to be allowed to write.
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_hub_without_a_membership_view_refuses_a_push(pool: PgPool) {
    let store = store(&pool).await;
    // No `with_seeds`, so the default `NoAdmissions` applies.
    let hub = LiveHub::with_devices(
        store.clone(),
        Fanout::default(),
        LiveConfig::default(),
        devices(),
    );
    let mut session = member(&hub).await;
    let reaction = hub
        .dispatch(
            &mut session,
            Frame::HealPush(HealPush {
                nodes: vec![message(0, vec![], "root", AUTHOR)],
                naming_ops: vec![],
            }),
        )
        .await;
    assert!(matches!(
        reaction.frames[0].frame.as_ref(),
        Frame::Refusal(passband_proto::RefusalCode::PermissionDenied { .. })
    ));
    assert_eq!(store.space_cursor(SPACE).await.unwrap().seq, 0);
}

/// Nodes healed into a Space whose topics already exist are still placed.
///
/// A cache of replies arrives with no naming op of its own, so a writer that only
/// replays naming ops would drop them on the floor: the DAG grows and the topic
/// frontier does not move.
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn a_nodes_only_heal_push_places_the_healed_nodes(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone(), HubMode::Live);
    let mut session = member(&hub).await;

    let root = message(0, vec![], "root", AUTHOR);
    let root_id = node_id(&root.envelope);
    let create = create_topic(&device_key(), root_id, "general");
    let reply = message(1, vec![root_id], "reply", AUTHOR);
    let reply_id = node_id(&reply.envelope);
    hub.dispatch(
        &mut session,
        Frame::HealPush(HealPush {
            nodes: vec![root, reply],
            naming_ops: vec![create],
        }),
    )
    .await;

    // A tail whose ancestors the Hub already has: the push carries no naming op.
    let tail = message(2, vec![reply_id], "tail", AUTHOR);
    let tail_id = node_id(&tail.envelope);
    let reaction = hub
        .dispatch(
            &mut session,
            Frame::HealPush(HealPush {
                nodes: vec![tail],
                naming_ops: vec![],
            }),
        )
        .await;
    assert!(reaction.close.is_none(), "{reaction:?}");
    let leaves: Vec<NodeId> = store.leaves(topic(1)).await.unwrap().into_iter().collect();
    assert_eq!(
        leaves,
        vec![tail_id],
        "the healed node is the topic's leaf, not an unplaced orphan"
    );
}

/// Seed mode takes history, not new authorship (RFC 003 §1.4).
///
/// A Hub that imports a dead Space must not also accept live Posts while it does:
/// a seeder would silently become a writer and the partition would depend on who
/// happened to connect mid-recovery.
// r[verify req-syn-10]
#[sqlx::test(migrations = false)]
async fn import_seed_mode_refuses_a_live_post(pool: PgPool) {
    let store = store(&pool).await;
    let hub = hub(store.clone(), HubMode::ImportSeed);
    let mut session = member(&hub).await;

    let root = message(0, vec![], "root", AUTHOR);
    let reaction = hub.dispatch(&mut session, Frame::Node(root)).await;
    assert_eq!(
        reaction.frames.len(),
        1,
        "a refusal, not silence: {reaction:?}"
    );
    assert!(matches!(
        reaction.frames[0].frame.as_ref(),
        Frame::Refusal(passband_proto::RefusalCode::PermissionDenied {
            capability: Capability::Post
        })
    ));
    let nodes: i64 = sqlx::query_scalar("SELECT count(*) FROM dag_nodes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(nodes, 0, "a refused live write stores nothing");
}
