// SPDX-License-Identifier: AGPL-3.0-only

//! Fencing (RFC 003 §1.3, `REQ-SYN-09`) against PostgreSQL.
//!
//! The rule has two halves and both are tested here: a deposed Hub refuses the
//! next write once it has seen a head that does not name it, and the head is
//! recorded on the ack so a client could reject one from a Hub it does not
//! believe.

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::governance::{FenceDenial, GovernanceHead};
use passband_hub::store::{AppendAck, HubStore, SignatureVerifier, StoreError, VerifiedNode};
use passband_proto::{
    GovernancePayload, LensKind, MessagePayload, Node, NodeId, NodeKind, NodePayload,
    PROTOCOL_VERSION, PrincipalId, Signature, SpaceId, SpaceVisibility, Topic, TopicId, WireNode,
    canonical_cbor, node_id, wire_node,
};
use sqlx::PgPool;

const SPACE: SpaceId = SpaceId([0x61; 32]);
const AUTHOR: PrincipalId = PrincipalId([0x62; 32]);
const SELF: &str = "https://hub.example";
const SUCCESSOR: &str = "https://successor.example";

fn key() -> SigningKey {
    SigningKey::from([0x63; 32])
}

struct FixtureVerifier;

impl SignatureVerifier for FixtureVerifier {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Signature::Ed25519(bytes) = signature else {
            return false;
        };
        principal == AUTHOR
            && device_seq == u32::MAX
            && VerificationKey::from(&key())
                .verify(&(*bytes).into(), &[context, digest].concat())
                .is_ok()
    }
}

fn signed(kind: NodeKind, payload: &NodePayload, nonce: u32) -> WireNode {
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: SPACE,
            author: AUTHOR,
            parents: vec![],
            device_seq: u32::MAX,
            authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
            kind,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        payload,
    )
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        key()
            .sign(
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

fn message(nonce: u32, body: &str) -> WireNode {
    signed(
        NodeKind::Message,
        &NodePayload::Message(MessagePayload {
            body: body.to_owned(),
            quotes: vec![],
            cross_posts: vec![],
            attachments: vec![],
            emote_refs: vec![],
        }),
        nonce,
    )
}

fn governance(active_hubs: &[&str], nonce: u32) -> WireNode {
    signed(
        NodeKind::Governance,
        &NodePayload::Governance(GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: 1,
            stewards: vec![AUTHOR],
            active_hubs: active_hubs.iter().map(|hub| (*hub).to_owned()).collect(),
            mirror_hubs: vec![],
            forked_from: None,
        }),
        nonce,
    )
}

async fn hub(pool: &PgPool, self_url: Option<&str>) -> HubStore {
    let store = match self_url {
        Some(url) => HubStore::with_url(pool.clone(), url),
        None => HubStore::new(pool.clone()),
    };
    store.migrate().await.unwrap();
    store
        .create_space(SPACE, SpaceVisibility::PublicSigned, 3)
        .await
        .unwrap();
    store
}

async fn append(store: &HubStore, wire: &WireNode) -> Result<AppendAck, StoreError> {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &FixtureVerifier)?;
    store.append_node(SPACE, &verified).await
}

/// The head this Hub believes is reported on every write ack, so a client can
/// refuse an ack from a Hub it does not believe (RFC 003 §1.3).
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn every_write_ack_carries_the_governance_head(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let head = governance(&[SELF], 1);
    append(&store, &head).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&head.envelope))
        .await
        .unwrap();

    let ack = append(&store, &message(2, "a post under a known head"))
        .await
        .unwrap();
    assert_eq!(
        ack.governance_head,
        Some(node_id(&head.envelope)),
        "the ack names the head the Hub believed when it wrote"
    );
}

/// Once the Hub has seen a head that does not name it, it refuses the next write
/// instead of accepting one that a client would have to discard.
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn a_deposed_hub_refuses_writes_once_it_sees_a_newer_head(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let mine = governance(&[SELF], 1);
    append(&store, &mine).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&mine.envelope))
        .await
        .unwrap();
    assert!(
        append(&store, &message(2, "still the Active Hub"))
            .await
            .is_ok(),
        "a head naming this Hub allows writes"
    );

    // A failover: the new head names the successor only.
    let failover = governance(&[SUCCESSOR], 3);
    append(&store, &failover).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&failover.envelope))
        .await
        .unwrap();

    let refused = append(&store, &message(4, "too late, this Hub was deposed")).await;
    assert!(
        matches!(refused, Err(StoreError::Deposed { head }) if head == node_id(&failover.envelope)),
        "the deposed Hub refuses the write and names the head that deposed it: {refused:?}"
    );
    // The refusal is a refusal, not a partial write.
    let cursor = store.space_cursor(SPACE).await.unwrap();
    assert_eq!(
        cursor.seq, 3,
        "the nodes and the two governance events only"
    );
}

/// Fencing is inert without a configured identity: a single-Hub deployment has
/// nothing to compare against, so it reports the head and keeps working.
// r[related req-syn-09] The report-only half; a Hub that does not know its own
// URL cannot be said to have been deposed.
#[sqlx::test(migrations = false)]
async fn a_hub_without_its_own_url_reports_the_head_but_never_fences(pool: PgPool) {
    let store = hub(&pool, None).await;
    let head = governance(&[SUCCESSOR], 1);
    append(&store, &head).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&head.envelope))
        .await
        .unwrap();
    let ack = append(&store, &message(2, "a local Hub keeps serving"))
        .await
        .unwrap();
    assert_eq!(ack.governance_head, Some(node_id(&head.envelope)));
}

/// The head is read under the write lock, so a failover that lands between a
/// session opening and its next write still refuses that write.
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn a_failover_committed_before_the_write_is_honoured(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let mine = governance(&[SELF], 1);
    append(&store, &mine).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&mine.envelope))
        .await
        .unwrap();

    // A concurrent failover, committed between two writes.
    let failover = governance(&[SUCCESSOR], 2);
    append(&store, &failover).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&failover.envelope))
        .await
        .unwrap();

    assert!(matches!(
        append(&store, &message(3, "after the failover")).await,
        Err(StoreError::Deposed { .. })
    ));
}

#[sqlx::test(migrations = false)]
async fn the_head_is_readable_with_the_active_hub_list(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let head = governance(&[SELF, "https://mirror.example"], 1);
    append(&store, &head).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&head.envelope))
        .await
        .unwrap();

    let read = store.governance_head(SPACE).await.unwrap().expect("a head");
    assert_eq!(read.node_id, node_id(&head.envelope));
    assert_eq!(
        read.active_hubs,
        vec![SELF.to_owned(), "https://mirror.example".to_owned()]
    );
    assert!(read.names(SELF));
    assert!(!read.names(SUCCESSOR));
    assert!(
        !store.governance_head(SpaceId([0x99; 32])).await.is_ok(),
        "an unknown Space is an error, not an empty head"
    );
}

/// A non-governance node cannot become the head: the pointer would then name a
/// payload that has no Active Hub list at all.
#[sqlx::test(migrations = false)]
async fn a_head_must_be_a_governance_node(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let post = message(1, "not a governance node");
    append(&store, &post).await.unwrap();
    assert!(matches!(
        store
            .set_governance_head(SPACE, node_id(&post.envelope))
            .await,
        Err(StoreError::InvalidRow(_))
    ));
    assert!(matches!(
        store.set_governance_head(SPACE, NodeId([0xAB; 32])).await,
        Err(StoreError::UnknownNode(_))
    ));
}

/// A head with a purged payload names nobody, and a Hub that is not named stops
/// writing. That is the safe direction: losing the payload must not make a Hub
/// more willing to accept writes.
// r[verify req-syn-09]
#[sqlx::test(migrations = false)]
async fn a_purged_head_payload_deposes_the_hub_rather_than_passing_it(pool: PgPool) {
    let store = hub(&pool, Some(SELF)).await;
    let head = governance(&[SELF], 1);
    append(&store, &head).await.unwrap();
    store
        .set_governance_head(SPACE, node_id(&head.envelope))
        .await
        .unwrap();
    // The payload is gone (retention, takedown, redaction): the head no longer
    // names anybody, so this Hub cannot prove it is still the Active Hub.
    sqlx::query("UPDATE dag_nodes SET payload_cbor = NULL, payload_purged = TRUE, search_tsv = NULL WHERE node_id = $1")
        .bind(node_id(&head.envelope).0.as_slice())
        .execute(&pool)
        .await
        .unwrap();
    let head_after = store.governance_head(SPACE).await.unwrap();
    let refused = append(&store, &message(2, "after the head lost its payload")).await;
    assert!(
        matches!(refused, Err(StoreError::Deposed { .. })),
        "an unreadable head is not a pass: {refused:?} (head {head_after:?})"
    );
}

/// Unused-import guard: the topic shapes are here because a live Post would need
/// them, and a reader of this test should see exactly what it does not cover.
#[allow(dead_code)]
fn _shapes(_: TopicId, _: Option<Topic>, _: LensKind, _: FenceDenial, _: GovernanceHead) {}
