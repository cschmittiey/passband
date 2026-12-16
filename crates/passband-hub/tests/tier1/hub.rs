// SPDX-License-Identifier: AGPL-3.0-only

//! Shared PostgreSQL importer and guest HTTP router for the acceptance and timing harnesses.

use std::sync::OnceLock;

use passband_hub::http::{HttpState, router};
use passband_hub::store::{HubStore, PurgeReason};
use passband_hub::version::BuildInfo;
use passband_proto::{SpaceVisibility, canonical_cbor};
use sqlx::PgPool;

use super::fixture::{self, Tier1Fixture};

/// Sealed fixture decoded and key-log-verified once per test binary.
///
/// The tests never mutate `Tier1Fixture`; decoding the 954 sealed files and
/// replaying their 38 ML-DSA-65 key logs once instead of ten times keeps the
/// exact same sealed bytes while removing redundant disk and crypto work.
fn cached_fixture() -> &'static Tier1Fixture {
    static FIXTURE: OnceLock<Tier1Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| fixture::load().expect("the sealed Tier 1 fixture loads"))
}

/// A verifier over the Hub's **own** certified-device table.
///
/// This is the production rule: resolve `(principal, device_seq)` from the key logs
/// the store holds, then check the signature against that device's key. It is built
/// from `store.device_table()`, not from the fixture generator's private keys, so a
/// node only verifies if the artifact's *public* evidence really certifies its
/// signer. The artifact does not ship private keys at all, which is the point.
pub struct StoreVerifier(passband_hub::store::KeyLogDevices);

impl StoreVerifier {
    pub async fn load(store: &HubStore) -> Self {
        Self(store.device_table().await.expect("the device table loads"))
    }
}

impl passband_hub::store::SignatureVerifier for StoreVerifier {
    fn verify(
        &self,
        principal: passband_proto::PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &passband_proto::Signature,
    ) -> bool {
        let Some(device) = passband_crypto::DeviceResolver::device(&self.0, &principal, device_seq)
        else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(passband_proto::SignatureContext::from_wire)
        else {
            return false;
        };
        passband_crypto::verify_signature(
            context,
            digest,
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            signature,
        )
        .is_ok()
    }
}

/// Loads the fixture into a fresh database and returns the store.
///
/// The loads go through the store's own write paths (not raw inserts), so the
/// fixture a test reads is the fixture a Hub would actually serve: signatures
/// verified, `seq` allocated under the Space lock, Layer 2 committed with each
/// node.
///
/// The signatures are verified by the Hub's **own** device table
/// (`store.device_table()`, built from the key logs this function just stored),
/// not by a table of private keys handed to the test. That distinction is
/// `REQ-RDR-10`'s point: the artifact holds signed bytes and public evidence, and
/// nothing here can produce a signature the artifact did not already contain.
pub async fn loaded(pool: &PgPool) -> (HubStore, &'static Tier1Fixture) {
    let (store, fixture, devices) = before_rotation_with_devices(pool).await;
    finish_rotation_with_prior(&store, fixture, Some(&devices)).await;
    (store, fixture)
}

// r[impl req-rdr-10]
#[allow(dead_code)] // used by tier1_reader tests; time_tier1_reader calls `loaded`
pub async fn before_rotation(pool: &PgPool) -> (HubStore, &'static Tier1Fixture) {
    let (store, fixture, _devices) = before_rotation_with_devices(pool).await;
    (store, fixture)
}

async fn before_rotation_with_devices(
    pool: &PgPool,
) -> (HubStore, &'static Tier1Fixture, StoreVerifier) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    // The sealed artifact, read from `testdata/tier1/`. A failure here is a
    // missing fixture, not a reader defect — see `fixture::load`.
    let fixture = cached_fixture();

    for (space, visibility) in [
        (fixture.space, SpaceVisibility::PublicSigned),
        (fixture::UNLISTED_SPACE, SpaceVisibility::UnlistedAuthGated),
        (fixture::E2EE_SPACE, SpaceVisibility::E2eePrivate),
    ] {
        store.create_space(space, visibility, 1).await.unwrap();
    }

    // Identity first: a node is admitted against the device table its key log
    // builds, which is the same order a real seed uses. Only the *stored* head is
    // written here, so the rotating principal really has not issued its third
    // device yet.
    for author in &fixture.authors {
        store
            .store_key_log(&author.state, &author.log)
            .await
            .unwrap();
    }
    let devices = StoreVerifier::load(&store).await;
    let device_table = &devices.0;

    // Layer 1 + Layer 2: every post through the live Post path, so the partition
    // is what the pure engine derives rather than a hand-written row. The root
    // posts carry their signed `CreateTopic`; every later post's placement is
    // derived by `layer2::admit`, which is the same function a live write calls.
    //
    // After the three root posts land, the importer tracks `SpaceState` and the
    // Space cursor incrementally instead of re-reading 8 tables per post (O(n^2)
    // DB I/O), and asserts full state+cursor equality against PostgreSQL once
    // the loop finishes.
    let mut tracked_state: Option<passband_dag::SpaceState> = None;
    let mut tracked_base: Option<passband_hub::StreamCursor> = None;
    for (index, post) in fixture.posts[..fixture.posts.len() - 1].iter().enumerate() {
        let bytes = fixture.node_bytes("space_public", post);
        let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
        if index < 3 {
            let base = store.space_cursor(fixture.space).await.unwrap();
            let op = &fixture.naming[index];
            let op_bytes = canonical_cbor(op);
            let signed =
                passband_hub::store::VerifiedNamingOp::verify(&op_bytes, &devices).unwrap();
            let id = passband_proto::node_id(&post.envelope);
            let topic_id = fixture.topic(index);
            let mut refs = passband_hub::store::RefChanges::default();
            refs.topics.insert(
                topic_id,
                Some(passband_proto::Topic {
                    topic_id,
                    slug: fixture.slug(index).to_owned(),
                    default_lens: passband_proto::LensKind::Board,
                    original_origin: id,
                    origins: [id].into(),
                    leaves: [id].into(),
                }),
            );
            store
                .append_post(
                    fixture.space,
                    &verified,
                    passband_hub::store::PostPlan {
                        base,
                        refs: &refs,
                        create_topic: Some(&signed),
                    },
                )
                .await
                .unwrap();
            continue;
        }
        if tracked_state.is_none() {
            tracked_state = Some(store.space_state(fixture.space).await.unwrap());
            tracked_base = Some(store.space_cursor(fixture.space).await.unwrap());
        }
        let state = tracked_state.as_mut().expect("seeded after roots");
        let base = tracked_base.expect("seeded after roots");
        let envelope = &post.envelope;
        let header = if envelope.kind.is_annotation() {
            passband_dag::NodeHeader::annotation(
                verified.node_id(),
                envelope.kind,
                envelope.target.expect("annotation target"),
                envelope.authored_at_ms,
            )
        } else {
            passband_dag::NodeHeader::topology(
                verified.node_id(),
                envelope.parents.clone(),
                envelope.kind,
                envelope.authored_at_ms,
            )
        };
        let refs = if state.nodes.contains_key(&verified.node_id()) {
            passband_hub::store::RefChanges::default()
        } else if envelope.parents.len() > 1 {
            merge_refs(state, post)
        } else {
            passband_hub::layer2::admit(
                state,
                verified.node_id(),
                envelope.parents.clone(),
                envelope.kind,
                envelope.target,
                envelope.authored_at_ms,
            )
            .unwrap_or_else(|denial| panic!("post {index} was refused: {denial:?}"))
            .refs
        };
        let ack = store
            .append_post(
                fixture.space,
                &verified,
                passband_hub::store::PostPlan {
                    base,
                    refs: &refs,
                    create_topic: None,
                },
            )
            .await
            .unwrap_or_else(|error| panic!("post {index} did not load: {error:?}"));
        if !state.nodes.contains_key(&verified.node_id()) {
            apply_post_to_state(state, header, &refs);
        }
        tracked_base = Some(passband_hub::StreamCursor {
            epoch: base.epoch,
            seq: ack.seq,
        });
    }
    if let (Some(state), Some(base)) = (tracked_state, tracked_base) {
        let db_state = store.space_state(fixture.space).await.unwrap();
        assert_eq!(db_state.topics, state.topics);
        assert_eq!(db_state.merge_homes, state.merge_homes);
        assert_eq!(db_state.move_ledger, state.move_ledger);
        assert_eq!(db_state.nodes.len(), state.nodes.len());
        assert_eq!(
            store.space_cursor(fixture.space).await.unwrap(),
            base,
            "tracked Space cursor must match PostgreSQL after 499 posts"
        );
    }

    // The governance chain: the genesis anchor (whose `NodeId` derives the Space
    // identity) and the in-Space head parented on it, each with its detached
    // steward approvals (RFC 002 §4). The chain is stored apart from `dag_nodes`
    // because the genesis lives in the all-zero sentinel Space and no
    // `dag_edges` row can join two Spaces; `/policy` derives the prior keyset
    // from the stored chain instead of from a test-constructed payload.
    let (genesis, genesis_records) = &fixture.policy_genesis;
    let (governance, records) = &fixture.policy_signed;
    let genesis_approvals = fixture::approvals(genesis_records)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let approvals: Vec<_> = fixture::approvals(records).into_iter().cloned().collect();
    // Derive the Space identity from the genesis anchor, as a reader will.
    assert_eq!(
        passband_proto::node_id(&genesis.envelope),
        passband_proto::NodeId(fixture.space.0),
        "the genesis anchor's NodeId is the Space identity (REQ-CRY-12)"
    );
    let chain = vec![
        passband_hub::store::GovernanceChainNode {
            wire: genesis.clone(),
            approvals: genesis_approvals,
        },
        passband_hub::store::GovernanceChainNode {
            wire: governance.clone(),
            approvals: approvals.clone(),
        },
    ];
    store
        .store_governance_chain(fixture.space, &chain)
        .await
        .unwrap();
    store
        .set_governance_head(fixture.space, passband_proto::node_id(&governance.envelope))
        .await
        .unwrap();

    // The purge: envelope intact, payload gone (RFC 001 §2.2, REQ-DAG-12).
    store
        .purge_payload(fixture.purged, PurgeReason::Redaction)
        .await
        .unwrap();

    // Labels: verified through the live production `LockedSpace::append_label`
    // gate under one Space lock, reusing the store's device table instead of
    // replaying all 38 ML-DSA-65 key logs 150 separate times.
    let mut held = store.lock_one(fixture.space, fixture::T0).await.unwrap();
    for entry in &fixture.labels {
        held.append_label(device_table, &entry.label)
            .await
            .unwrap_or_else(|error| panic!("fixture label rejected: {error:?}"));
    }
    held.commit().await.unwrap();

    // The unlisted Space's nodes: a guest must never read them, but they must
    // exist so "hidden" is distinguishable from "empty".
    for (index, node) in fixture.unlisted.iter().enumerate() {
        let bytes = fixture.node_bytes("space_unlisted", node);
        let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
        store
            .append_node(fixture::UNLISTED_SPACE, &verified)
            .await
            .unwrap_or_else(|error| panic!("unlisted node {index}: {error:?}"));
    }
    for (index, ciphertext) in fixture.ciphertext.iter().enumerate() {
        // A distinct `(submitter_device, envelope_nonce)` per row: the table's
        // idempotency key is on that pair, so reusing it is a real collision.
        let mut device = vec![9u8; 36];
        device[0] = u8::try_from(index).expect("a few rows");
        let mut nonce = vec![0u8; 12];
        nonce[11] = u8::try_from(index).expect("a few rows");
        sqlx::query(
            "INSERT INTO mls_messages
                (space_id, seq, epoch, submitter_device, envelope_nonce, ciphertext)
             VALUES ($1, (SELECT current_seq + 1 FROM spaces WHERE space_id = $1), 0, $2, $3, $4)",
        )
        .bind(fixture::E2EE_SPACE.0.as_slice())
        .bind(device)
        .bind(nonce)
        .bind(ciphertext)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE spaces SET current_seq = current_seq + 1 WHERE space_id = $1")
            .bind(fixture::E2EE_SPACE.0.as_slice())
            .execute(pool)
            .await
            .unwrap();
    }

    (store, fixture, devices)
}

/// Layer 2 changes for the fixture's cross-topic merge.
///
/// `layer2::admit` refuses a multi-parent reply because `Frame` cannot carry the
/// client's "which parent continues" choice (#88). The fixture is a seed, not a
/// frame, so it applies the same rule the pure engine applies inside
/// `passband_dag::ops::post` — a merge continues the first parent the target topic
/// owns — and diffs the result. The served `home_topic` is then whatever
/// `ownership::resolve` says, which is what `REQ-RDR-04` pins.
fn apply_post_to_state(
    state: &mut passband_dag::SpaceState,
    header: passband_dag::NodeHeader,
    refs: &passband_hub::store::RefChanges,
) {
    state.nodes.insert(header.node_id, header);
    for (id, topic) in &refs.topics {
        match topic {
            Some(row) => {
                state.topics.insert(*id, row.clone());
            },
            None => {
                state.topics.remove(id);
            },
        }
    }
    for (node, parent) in &refs.merge_homes {
        match parent {
            Some(p) => {
                state.merge_homes.insert(*node, *p);
            },
            None => {
                state.merge_homes.remove(node);
            },
        }
    }
    assert!(
        refs.move_ledger.is_empty(),
        "plain posts never mutate the move ledger"
    );
}

fn merge_refs(
    state: &passband_dag::SpaceState,
    post: &passband_proto::WireNode,
) -> passband_hub::store::RefChanges {
    let ownership = passband_dag::ownership::resolve(state);
    let id = passband_proto::node_id(&post.envelope);
    let (first, second) = (post.envelope.parents[0], post.envelope.parents[1]);
    let left = ownership.home_of(&first).expect("first parent is placed");
    let right = ownership.home_of(&second).expect("second parent is placed");
    assert_ne!(left, right, "the merge really spans two topics");
    let mut after = state.clone();
    let header = passband_dag::NodeHeader::topology(
        id,
        vec![first, second],
        post.envelope.kind,
        post.envelope.authored_at_ms,
    );
    passband_dag::ops::post(&mut after, header, passband_dag::PostTarget::Topic(left))
        .expect("a merge continuing its first parent's home is admitted");
    passband_hub::store::RefChanges::diff(state, &after)
}

pub fn app(store: &HubStore) -> axum::Router {
    router(HttpState {
        store: store.clone(),
        build: BuildInfo {
            version: "fixture",
            commit: "0".repeat(40),
        },
        source: None,
    })
}

/// Publish the final sealed post after appending its device certificate.
#[allow(dead_code)] // used by tier1_reader tests; time_tier1_reader calls `loaded`
pub async fn finish_rotation(store: &HubStore, fixture: &Tier1Fixture) {
    finish_rotation_with_prior(store, fixture, None).await;
}

async fn finish_rotation_with_prior(
    store: &HubStore,
    fixture: &Tier1Fixture,
    prior: Option<&StoreVerifier>,
) {
    let author = fixture.rotating().expect("rotating author");
    assert_eq!(
        store.key_log_head(author.id).await.unwrap(),
        Some(author.head())
    );
    let node = fixture.posts.last().expect("the final post");
    let bytes = fixture.node_bytes("space_public", node);
    let loaded_prior;
    let prior = match prior {
        Some(existing) => existing,
        None => {
            loaded_prior = StoreVerifier::load(store).await;
            &loaded_prior
        },
    };
    assert!(matches!(
        passband_hub::store::VerifiedNode::verify(&bytes, prior),
        Err(passband_hub::store::StoreError::UnverifiedSignature)
    ));
    assert_eq!(
        store
            .store_key_log(
                author.rotated_state.as_ref().expect("replayed rotation"),
                author.rotated_log.as_ref().expect("sealed rotation"),
            )
            .await
            .unwrap(),
        1
    );
    let devices = StoreVerifier::load(store).await;
    let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
    let base = store.space_cursor(fixture.space).await.unwrap();
    let state = store.space_state(fixture.space).await.unwrap();
    let envelope = &node.envelope;
    let refs = passband_hub::layer2::admit(
        &state,
        verified.node_id(),
        envelope.parents.clone(),
        envelope.kind,
        envelope.target,
        envelope.authored_at_ms,
    )
    .unwrap()
    .refs;
    store
        .append_post(
            fixture.space,
            &verified,
            passband_hub::store::PostPlan {
                base,
                refs: &refs,
                create_topic: None,
            },
        )
        .await
        .expect("append the final sealed post");
}
