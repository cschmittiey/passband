// SPDX-License-Identifier: AGPL-3.0-only

//! Registering a Space from its signed genesis, and the identities it brings
//! (RFC 002 §2.5, §4; RFC 003 §1.3).

mod common;

use common::seed::{Identity, governance_seed_with_visibility};
use passband_hub::StreamCursor;
use passband_hub::admission::sign_possession;
use passband_hub::agents::GrantError;
use passband_hub::authority::AdmissionError;
use passband_hub::bootstrap::{RegisterError, register_space};
use passband_hub::fanout::Fanout;
use passband_hub::hub::{LiveConfig, LiveHub};
use passband_hub::pump::FrameService;
use passband_hub::session::Reaction;
use passband_hub::store::{HubStore, StoreError};
use passband_proto::{
    Capability, Frame, Hello, ImportSeed, LensKind, NamingOpKind, RefusalCode, Signature,
    SignedRecord, SpaceId, SpaceVisibility, TopicId, node_id,
};
use sqlx::PgPool;

/// A registration bundle for a one-of-one genesis at `visibility`.
fn bundle(steward: &Identity, visibility: SpaceVisibility) -> (SpaceId, ImportSeed) {
    let governance = governance_seed_with_visibility(steward, visibility);
    (
        governance.space,
        ImportSeed {
            nodes: vec![],
            naming_ops: vec![],
            key_logs: vec![steward.log().clone()],
            records: governance.approvals,
            governance_nodes: governance.nodes,
            blobs: vec![],
        },
    )
}

async fn migrated(pool: &PgPool) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
}

async fn space_rows(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM spaces")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn post_grant(steward: &Identity, space: SpaceId) -> SignedRecord {
    SignedRecord::CapabilityGrant {
        grant: common::capability_grant(
            steward.id(),
            &steward.device,
            steward.id(),
            space,
            &[Capability::Post],
        ),
    }
}

fn founder_hello(hub: &LiveHub, founder: &Identity, space: SpaceId) -> Hello {
    let nonce = hub.issue_nonce(EXPORTER);
    let cert = founder.state.device(common::DEVICE_SEQ).unwrap().cert();
    Hello::Authenticated {
        device_cert: Box::new(cert.clone()),
        hub_nonce: nonce,
        possession_signature: sign_possession(&nonce, EXPORTER, |message| {
            Signature::Ed25519(founder.device.sign(message).to_bytes())
        }),
        tls_exporter: Some(EXPORTER.to_vec()),
        space_cursors: vec![(space, passband_proto::StreamCursor { epoch: 42, seq: 0 })],
    }
}

const EXPORTER: &[u8] = b"test connection exporter";

/// The Hub `serve` runs reads the stored key logs for every verdict, so neither a
/// registration nor a revocation needs a restart, and a revocation also stops a
/// session that is already open.
// r[verify req-syn-08]
#[sqlx::test(migrations = false)]
async fn registration_and_revocation_take_effect_on_a_running_hub(pool: PgPool) {
    let store = migrated(&pool).await;
    let hub = LiveHub::from_store(store.clone(), Fanout::default(), LiveConfig::default());
    let peer = std::net::Ipv4Addr::LOCALHOST.into();
    let founder = Identity::new(61);
    let (space, seed) = bundle(&founder, SpaceVisibility::PublicSigned);
    let fresh = || founder_hello(&hub, &founder, space);
    assert!(hub.hello(peer, &fresh(), Some(EXPORTER)).await.is_err());
    register_space(&store, &seed, || 42).await.unwrap();

    // The certificate in a Hello is unsigned, so any field may be a lie.
    let mut altered = fresh();
    if let Hello::Authenticated { device_cert, .. } = &mut altered {
        device_cert.expires_at_ms -= 1;
    }
    assert!(hub.hello(peer, &altered, Some(EXPORTER)).await.is_err());
    let mut forged = fresh();
    if let Hello::Authenticated {
        possession_signature,
        ..
    } = &mut forged
    {
        *possession_signature = Signature::Ed25519([0; 64]);
    }
    assert!(hub.hello(peer, &forged, Some(EXPORTER)).await.is_err());
    let proof = fresh();
    let (mut session, _) = hub.hello(peer, &proof, Some(EXPORTER)).await.unwrap();
    assert!(
        hub.hello(peer, &proof, Some(EXPORTER)).await.is_err(),
        "a nonce works once"
    );

    let root = founder.message(space, 1, vec![], "the first post");
    let open = founder.naming(
        space,
        NamingOpKind::CreateTopic {
            topic_id: TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]),
            root: node_id(&root.envelope),
            slug: "general".into(),
            default_lens: LensKind::Stream,
        },
    );
    let reply = founder.message(space, 2, vec![node_id(&root.envelope)], "too late");
    for frame in [
        Frame::Record(post_grant(&founder, space)),
        Frame::NamingOp(open),
        Frame::Node(root),
    ] {
        let reaction = hub.dispatch(&mut session, frame).await;
        assert!(
            reaction.accepted_verdict().is_some(),
            "each accepted write answers with its verdict: {reaction:?}"
        );
    }
    assert_eq!(store.space_cursor(space).await.unwrap().seq, 3);

    // A cutoff in the future does not keep the device alive until then.
    let revoked = Identity::revoked(61, i64::MAX - 1);
    store
        .store_key_log(&revoked.state, revoked.log())
        .await
        .unwrap();
    assert_eq!(
        hub.dispatch(&mut session, Frame::Node(reply)).await,
        Reaction::refuse(RefusalCode::PermissionDenied {
            capability: Capability::Post
        })
    );
    assert_eq!(store.space_cursor(space).await.unwrap().seq, 3);
    assert!(hub.hello(peer, &fresh(), Some(EXPORTER)).await.is_err());
}

/// Nothing records who is a member of a gated Space yet, so nobody reads one, its
/// founder included.
// r[verify req-eco-01]
#[sqlx::test(migrations = false)]
async fn a_gated_space_stays_closed_to_its_own_founder(pool: PgPool) {
    let store = migrated(&pool).await;
    let hub = LiveHub::from_store(store.clone(), Fanout::default(), LiveConfig::default());
    let founder = Identity::new(62);
    let (space, seed) = bundle(&founder, SpaceVisibility::UnlistedAuthGated);
    register_space(&store, &seed, || 42).await.unwrap();
    let hello = founder_hello(&hub, &founder, space);
    let peer = std::net::Ipv4Addr::LOCALHOST.into();
    assert!(hub.hello(peer, &hello, Some(EXPORTER)).await.is_err());
}

/// A stale registration bundle cannot restore the original Active Hub.
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn registration_retry_preserves_the_successor(pool: PgPool) {
    let store = migrated(&pool).await;
    let steward = Identity::new(49);
    let genesis = common::seed::governance_seed(&steward);
    let (wire, signed) = common::seed::governance_successor(&steward, &genesis);
    let SignedRecord::GovernanceApproval { approval } = signed else {
        panic!("expected a signed successor approval");
    };
    let space = genesis.space;
    let bundle = ImportSeed {
        key_logs: vec![steward.log().clone()],
        governance_nodes: genesis.nodes,
        records: genesis.approvals,
        nodes: vec![],
        naming_ops: vec![],
        blobs: vec![],
    };
    register_space(&store, &bundle, || 44).await.unwrap();
    let mut chain = store.governance_chain(space).await.unwrap();
    let successor = passband_proto::node_id(&wire.envelope);
    chain.push(passband_hub::store::GovernanceChainNode {
        wire,
        approvals: vec![approval],
    });
    store
        .commit_governance_chain(space, &chain, Some(successor))
        .await
        .unwrap();
    let retry = register_space(&store, &bundle, || unreachable!("no second epoch"))
        .await
        .unwrap();
    assert!(!retry.created);
    let head = store.governance_head(space).await.unwrap().unwrap();
    assert_eq!(head.node_id, successor);
    assert!(head.names("https://hub2.example"));
    assert!(!head.names("https://hub.example"));
    assert_eq!(store.governance_chain(space).await.unwrap(), chain);
}

/// The same holds for a head that is not in the stored chain.
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn registration_retry_keeps_a_head_it_does_not_know(pool: PgPool) {
    let store = migrated(&pool).await;
    let (space, bundle) = bundle(&Identity::new(50), SpaceVisibility::PublicSigned);
    register_space(&store, &bundle, || 45).await.unwrap();
    let newer = [0x5a_u8; 32];
    sqlx::query("UPDATE spaces SET governance_head = $1")
        .bind(newer.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    // Refused or not, the retry must not put the genesis back.
    let _ = register_space(&store, &bundle, || 46).await;
    let head: Vec<u8> =
        sqlx::query_scalar("SELECT governance_head FROM spaces WHERE space_id = $1")
            .bind(space.0.as_slice())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(head, newer);
}

/// Two signatures consenting to genesis do not co-sign a subsequent grant.
// r[verify req-agt-01]
#[sqlx::test(migrations = false)]
async fn one_founder_cannot_issue_a_two_of_two_grant(pool: PgPool) {
    let store = migrated(&pool).await;
    let alice = Identity::new(47);
    let bob = Identity::new(48);
    let genesis = common::seed::governance_genesis(&[&alice, &bob], 2);
    let space = genesis.space;
    let bundle = ImportSeed {
        key_logs: vec![alice.log().clone(), bob.log().clone()],
        governance_nodes: genesis.nodes,
        records: genesis.approvals,
        nodes: vec![],
        naming_ops: vec![],
        blobs: vec![],
    };
    register_space(&store, &bundle, || 43).await.unwrap();
    let devices = store.device_table().await.unwrap();
    let mut loaded = store.load_authority(space, &devices).await.unwrap();
    assert_eq!(loaded.authority.quorum().threshold, 2);
    assert_eq!(loaded.authority.quorum().stewards.len(), 2);
    assert_eq!(
        loaded.authority.admit_record(
            &post_grant(&alice, space),
            1,
            &devices,
            &passband_crypto::NoAdmissionEvidence,
            common::T0 + 200
        ),
        Err(AdmissionError::Grant(GrantError::Refused(
            RefusalCode::PermissionDenied {
                capability: Capability::ManageCapabilities
            }
        )))
    );
}

/// A failure storing genesis must not leave a discoverable Space or
/// partially imported identities. Retry starts from an empty database.
#[sqlx::test(migrations = false)]
async fn genesis_storage_failure_rolls_back_the_entire_registration(pool: PgPool) {
    let store = migrated(&pool).await;
    let steward = Identity::new(45);
    let (space, bundle) = bundle(&steward, SpaceVisibility::UnlistedAuthGated);
    sqlx::query("ALTER TABLE governance_nodes ADD CONSTRAINT refuse_genesis CHECK (seq > 0)")
        .execute(&pool)
        .await
        .unwrap();
    let failure = register_space(&store, &bundle, || 11).await.unwrap_err();
    let RegisterError::Store(StoreError::Database(sqlx::Error::Database(error))) = failure else {
        panic!("expected the genesis insert to fail: {failure:?}");
    };
    assert_eq!(error.constraint(), Some("refuse_genesis"));
    assert_eq!(space_rows(&pool).await, 0);
    assert!(store.key_log_states().await.unwrap().is_empty());
    assert!(store.governance_chain(space).await.unwrap().is_empty());

    sqlx::query("ALTER TABLE governance_nodes DROP CONSTRAINT refuse_genesis")
        .execute(&pool)
        .await
        .unwrap();
    let retry = register_space(&store, &bundle, || 12).await.unwrap();
    assert!(retry.created);
    assert_eq!(retry.cursor, StreamCursor::new(12, 0));
    assert_eq!(store.governance_chain(space).await.unwrap().len(), 1);
    assert_eq!(store.key_log_states().await.unwrap().len(), 1);
}

#[sqlx::test(migrations = false)]
async fn racing_registrations_share_one_epoch_and_one_genesis(pool: PgPool) {
    let store = migrated(&pool).await;
    let steward = Identity::new(46);
    let (space, bundle) = bundle(&steward, SpaceVisibility::PublicSigned);
    let (first, second) = tokio::join!(
        register_space(&store, &bundle, || 11),
        register_space(&store, &bundle, || 12),
    );
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_ne!(first.created, second.created);
    let winner = StreamCursor::new(if first.created { 11 } else { 12 }, 0);
    assert_eq!(first.cursor, winner);
    assert_eq!(second.cursor, winner);
    assert_eq!(store.space_cursor(space).await.unwrap(), winner);
    assert_eq!(space_rows(&pool).await, 1);
    assert_eq!(store.governance_chain(space).await.unwrap().len(), 1);
    assert_eq!(store.key_log_states().await.unwrap().len(), 1);
}

/// Every refusal happens before the first write.
#[sqlx::test(migrations = false)]
async fn refused_bundles_write_nothing(pool: PgPool) {
    let store = migrated(&pool).await;
    let steward = Identity::new(43);
    let assert_untouched = |label: &'static str| {
        let pool = pool.clone();
        let store = store.clone();
        async move {
            assert_eq!(space_rows(&pool).await, 0, "{label}: no Space row");
            assert!(
                store.key_log_states().await.unwrap().is_empty(),
                "{label}: no key log"
            );
        }
    };

    // No approval: the founding steward never consented at its own threshold.
    let (_, mut unquorate) = bundle(&steward, SpaceVisibility::UnlistedAuthGated);
    unquorate.records.clear();
    assert!(matches!(
        register_space(&store, &unquorate, || 1).await,
        Err(RegisterError::Genesis(_))
    ));
    assert_untouched("unquorate").await;

    // E2EE needs MLS invite authority and authenticated history first.
    let (_, encrypted) = bundle(&steward, SpaceVisibility::E2eePrivate);
    assert!(matches!(
        register_space(&store, &encrypted, || 1).await,
        Err(RegisterError::Encrypted)
    ));
    assert_untouched("encrypted").await;

    // A new Space has no history to carry.
    let (_, mut with_history) = bundle(&steward, SpaceVisibility::PublicSigned);
    with_history.nodes = with_history.governance_nodes.clone();
    assert!(matches!(
        register_space(&store, &with_history, || 1).await,
        Err(RegisterError::CarriesHistory("nodes"))
    ));
    assert_untouched("history").await;

    // No key log: the approval cannot be checked, so the genesis is refused.
    let (_, mut anonymous) = bundle(&steward, SpaceVisibility::PublicSigned);
    anonymous.key_logs.clear();
    assert!(matches!(
        register_space(&store, &anonymous, || 1).await,
        Err(RegisterError::Genesis(_))
    ));
    assert_untouched("no key log").await;

    // Changing a signed byte of the genesis payload is caught by its digest.
    let (_, mut tampered) = bundle(&steward, SpaceVisibility::PublicSigned);
    let payload = tampered.governance_nodes[0]
        .payload
        .as_mut()
        .expect("the genesis carries its payload");
    let last = payload.len() - 1;
    payload[last] ^= 1;
    assert!(matches!(
        register_space(&store, &tampered, || 1).await,
        Err(RegisterError::GenesisPayload)
    ));
    assert_untouched("tampered").await;
}

/// A SpaceId already held under another tier is not silently re-labelled, and
/// the conflicting run stores nothing.
#[sqlx::test(migrations = false)]
async fn a_conflicting_tier_on_an_existing_space_is_refused(pool: PgPool) {
    let store = migrated(&pool).await;
    let steward = Identity::new(44);
    let (space, gated) = bundle(&steward, SpaceVisibility::UnlistedAuthGated);
    store
        .create_space(space, SpaceVisibility::PublicSigned, 9)
        .await
        .unwrap();
    assert!(matches!(
        register_space(&store, &gated, || 1).await,
        Err(RegisterError::VisibilityConflict {
            stored: SpaceVisibility::PublicSigned,
            signed: SpaceVisibility::UnlistedAuthGated,
            ..
        })
    ));
    assert!(store.key_log_states().await.unwrap().is_empty());
    assert!(store.governance_chain(space).await.unwrap().is_empty());
    assert_eq!(
        store.space_visibility(space).await.unwrap(),
        SpaceVisibility::PublicSigned
    );
}
