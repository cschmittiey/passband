// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::store::{
    AppendAck, HubStore, PostPlan, RefChanges, SignatureVerifier, StoreError, VerifiedNamingOp,
    VerifiedNode,
};
use passband_proto::{
    LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload, PROTOCOL_VERSION,
    PrincipalId, Signature, SignedNamingOp, SpaceId, Topic, TopicId, WireNode, canonical_cbor,
    node_id, wire_node,
};
use sqlx::PgPool;

pub const AUTHOR: PrincipalId = PrincipalId([3; 32]);

pub fn key() -> SigningKey {
    SigningKey::from([4; 32])
}

pub struct FixtureVerifier;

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

pub fn topic(n: u8) -> TopicId {
    TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n])
}

pub fn message(space: SpaceId, nonce: u32, parents: Vec<NodeId>, body: &str) -> WireNode {
    message_with(space, nonce, parents, body, &key())
}

/// Same shape, signed by an arbitrary key (a forgery when it isn't `key()`).
pub fn message_with(
    space: SpaceId,
    nonce: u32,
    parents: Vec<NodeId>,
    body: &str,
    signer: &SigningKey,
) -> WireNode {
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
            space_id: space,
            author: AUTHOR,
            parents,
            device_seq: u32::MAX,
            authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
            kind: NodeKind::Message,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: u128::from(nonce).to_be_bytes(),
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        signer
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

pub fn sign_op(space: SpaceId, op: NamingOpKind, signer: &SigningKey) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: space,
        actor: AUTHOR,
        device_seq: u32::MAX,
        prev_op_id: None,
        authored_at_ms: 1_700_000_000_000,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = record.compute_op_id();
    record.op_id = digest.into();
    record.signature = Signature::Ed25519(
        signer
            .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
            .to_bytes(),
    );
    record
}

pub async fn store(pool: &PgPool) -> HubStore {
    let store = HubStore::new(pool.clone());
    store.migrate().await.unwrap();
    store
}

pub async fn submit(
    store: &HubStore,
    space: SpaceId,
    wire: &WireNode,
) -> Result<AppendAck, StoreError> {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &FixtureVerifier)?;
    store.append_node(space, &verified).await
}

/// Posts `root` as a new topic `topic_id` (signed CreateTopic in the same
/// transaction). Returns the CreateTopic op so tests can track it.
pub async fn post_root(
    store: &HubStore,
    space: SpaceId,
    root: &WireNode,
    topic_id: TopicId,
    slug: &str,
) -> SignedNamingOp {
    let root_bytes = canonical_cbor(root);
    let verified = VerifiedNode::verify(&root_bytes, &FixtureVerifier).unwrap();
    let a = verified.node_id();
    let create = sign_op(
        space,
        NamingOpKind::CreateTopic {
            topic_id,
            root: a,
            slug: slug.into(),
            default_lens: LensKind::Stream,
        },
        &key(),
    );
    let op_bytes = canonical_cbor(&create);
    let signed = VerifiedNamingOp::verify(&op_bytes, &FixtureVerifier).unwrap();
    let refs = RefChanges {
        topics: [(
            topic_id,
            Some(Topic {
                topic_id,
                slug: slug.into(),
                default_lens: LensKind::Stream,
                original_origin: a,
                origins: [a].into(),
                leaves: [a].into(),
            }),
        )]
        .into(),
        ..Default::default()
    };
    let base = store.space_cursor(space).await.unwrap();
    store
        .append_post(
            space,
            &verified,
            PostPlan {
                base,
                refs: &refs,
                create_topic: Some(&signed),
            },
        )
        .await
        .unwrap();
    create
}
