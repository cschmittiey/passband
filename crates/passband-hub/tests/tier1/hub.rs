// SPDX-License-Identifier: AGPL-3.0-only

//! Shared PostgreSQL importer and guest HTTP router for the acceptance and timing harnesses.

use passband_hub::http::{HttpState, router};
use passband_hub::labels::admit_label_without_evidence;
use passband_hub::store::{HubStore, PurgeReason};
use passband_hub::version::BuildInfo;
use passband_proto::{SpaceVisibility, canonical_cbor};
use sqlx::PgPool;

use super::fixture::{self, Tier1Fixture};

/// A verifier over the Hub's **own** certified-device table.
///
/// This is the production rule: resolve `(principal, device_seq)` from the key logs
/// the store holds, then check the signature against that device's key. It is built
/// from `store.device_table()`, not from the fixture generator's private keys, so a
/// node only verifies if the artifact's *public* evidence really certifies its
/// signer. The artifact does not ship private keys at all, which is the point.
struct StoreVerifier(passband_hub::store::KeyLogDevices);

impl StoreVerifier {
    async fn load(store: &HubStore) -> Self {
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
pub async fn loaded(pool: &PgPool) -> (HubStore, Tier1Fixture) {
    let (store, fixture) = before_rotation(pool).await;
    finish_rotation(&store, &fixture).await;
    (store, fixture)
}

// r[impl req-rdr-10]
pub async fn before_rotation(pool: &PgPool) -> (HubStore, Tier1Fixture) {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    // The sealed artifact, read from `testdata/tier1/`. A failure here is a
    // missing fixture, not a reader defect — see `fixture::load`.
    let fixture = fixture::load().expect("the sealed Tier 1 fixture loads");

    for (space, visibility) in [
        (fixture::PUBLIC_SPACE, SpaceVisibility::PublicSigned),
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
    for (index, post) in fixture.posts[..fixture.posts.len() - 1].iter().enumerate() {
        let bytes = fixture.node_bytes("space_public", post);
        let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
        let base = store.space_cursor(fixture::PUBLIC_SPACE).await.unwrap();
        if index < 3 {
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
                    fixture::PUBLIC_SPACE,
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
        let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
        let envelope = &post.envelope;
        let refs = if state.nodes.contains_key(&verified.node_id()) {
            passband_hub::store::RefChanges::default()
        } else if envelope.parents.len() > 1 {
            merge_refs(&state, post)
        } else {
            passband_hub::layer2::admit(
                &state,
                verified.node_id(),
                envelope.parents.clone(),
                envelope.kind,
                envelope.target,
                envelope.authored_at_ms,
            )
            .unwrap_or_else(|denial| panic!("post {index} was refused: {denial:?}"))
            .refs
        };
        store
            .append_post(
                fixture::PUBLIC_SPACE,
                &verified,
                passband_hub::store::PostPlan {
                    base,
                    refs: &refs,
                    create_topic: None,
                },
            )
            .await
            .unwrap_or_else(|error| panic!("post {index} did not load: {error:?}"));
    }

    // The fixture pins the prior threshold and steward independently of the head.
    // The seed store cannot materialize the cross-Space genesis edge (#69), so
    // this test snapshot installs the in-Space head and its verified approval.
    let (governance, records) = &fixture.policy_signed;
    let approvals: Vec<_> = fixture::approvals(records).into_iter().cloned().collect();
    let bytes = fixture.governance_bytes();
    let verified = passband_hub::store::VerifiedNode::verify(&bytes, &devices).unwrap();
    let prior = passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![fixture.posts[0].envelope.author],
        active_hubs: vec![],
        mirror_hubs: vec![],
        forked_from: None,
    };
    passband_crypto::verify_governance(
        &governance.envelope,
        &approvals,
        passband_crypto::PriorKeyset::of(&prior),
        device_table,
        &passband_crypto::NoAdmissionEvidence,
    )
    .expect("sealed policy reaches the fixture's steward threshold");
    store
        .append_node(fixture::PUBLIC_SPACE, &verified)
        .await
        .unwrap();
    for record in records {
        store
            .append_record(fixture::PUBLIC_SPACE, record)
            .await
            .unwrap();
    }
    store
        .set_governance_head(fixture::PUBLIC_SPACE, verified.node_id())
        .await
        .unwrap();

    // The purge: envelope intact, payload gone (RFC 001 §2.2, REQ-DAG-12).
    store
        .purge_payload(fixture.purged, PurgeReason::Redaction)
        .await
        .unwrap();

    // Labels: through the live admission path, so a forged one would be refused
    // here rather than at read time.
    for entry in &fixture.labels {
        admit_label_without_evidence(&entry.label, device_table)
            .unwrap_or_else(|error| panic!("fixture label rejected: {error:?}"));
        store
            .append_label(fixture::PUBLIC_SPACE, &entry.label)
            .await
            .unwrap();
    }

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

    (store, fixture)
}

/// Layer 2 changes for the fixture's cross-topic merge.
///
/// `layer2::admit` refuses a multi-parent reply because `Frame` cannot carry the
/// client's "which parent continues" choice (#88). The fixture is a seed, not a
/// frame, so it applies the same rule the pure engine applies inside
/// `passband_dag::ops::post` — a merge continues the first parent the target topic
/// owns — and diffs the result. The served `home_topic` is then whatever
/// `ownership::resolve` says, which is what `REQ-RDR-04` pins.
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
pub async fn finish_rotation(store: &HubStore, fixture: &Tier1Fixture) {
    let author = fixture.rotating().expect("rotating author");
    assert_eq!(
        store.key_log_head(author.id).await.unwrap(),
        Some(author.head())
    );
    let node = fixture.posts.last().expect("the final post");
    let bytes = fixture.node_bytes("space_public", node);
    let prior = StoreVerifier::load(store).await;
    assert!(matches!(
        passband_hub::store::VerifiedNode::verify(&bytes, &prior),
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
    let base = store.space_cursor(fixture::PUBLIC_SPACE).await.unwrap();
    let state = store.space_state(fixture::PUBLIC_SPACE).await.unwrap();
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
            fixture::PUBLIC_SPACE,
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
