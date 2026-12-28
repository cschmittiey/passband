// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

pub mod seed;

use ed25519_consensus::{SigningKey, VerificationKey};
use passband_hub::store::{
    AppendAck, HubStore, PostPlan, RefChanges, SignatureVerifier, StoreError, VerifiedNamingOp,
    VerifiedNode,
};
use passband_proto::{
    CapabilityGrant, CapabilityScope, GrantId, LensKind, MessagePayload, NamingOpKind, Node,
    NodeId, NodeKind, NodePayload, PROTOCOL_VERSION, PrincipalId, Signature, SignedNamingOp,
    SignedObject, SpaceId, Topic, TopicId, WireNode, canonical_cbor, node_id, signing_message,
    wire_node,
};
use sqlx::PgPool;

/// The `passband_core` client-sync Space: derived from the fixture steward's
/// governance genesis (`REQ-CRY-12`), so the client verifies the chain and the
/// grants it roots (#191 review round 1). `tests/sync.rs`'s `SPACE` is this
/// value.
pub const SYNC_SPACE: SpaceId = SpaceId([
    0xb3, 0x70, 0x5a, 0xdd, 0x18, 0x37, 0xb4, 0x11, 0x27, 0xe0, 0x87, 0xd5, 0xb7, 0x1e, 0xea, 0x95,
    0xb1, 0xca, 0x23, 0x96, 0x8e, 0xbb, 0x38, 0x85, 0xc4, 0xe6, 0x13, 0x68, 0xc8, 0xd9, 0x2f, 0x90,
]);

pub const AUTHOR: PrincipalId = PrincipalId([3; 32]);
/// A principal with a certified device but (by default) no capability grant, so
/// a test can tell "the signature did not verify" apart from "a grant refused".
pub const STRANGER: PrincipalId = PrincipalId([5; 32]);
/// The device sequence every fixture principal uses.
pub const DEVICE_SEQ: u32 = u32::MAX;
pub const T0: i64 = 1_700_000_000_000;

pub fn key() -> SigningKey {
    SigningKey::from([4; 32])
}

pub fn stranger_key() -> SigningKey {
    SigningKey::from([6; 32])
}

/// The signing key a fixture principal's certified device holds.
pub fn key_of(principal: PrincipalId) -> Option<SigningKey> {
    match principal {
        AUTHOR => Some(key()),
        STRANGER => Some(stranger_key()),
        _ => None,
    }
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
            // The fixture principals are Ed25519-only; a hybrid signature is a
            // shape this table cannot check, so it is not verified.
            return false;
        };
        let Some(key) = key_of(principal) else {
            return false;
        };
        device_seq == DEVICE_SEQ
            && VerificationKey::from(&key)
                .verify(&(*bytes).into(), &[context, digest].concat())
                .is_ok()
    }
}

/// The certified-device table the fixtures' two principals expose, for the
/// grant-admission checks that need a real `DeviceResolver`.
pub struct FixtureDevices;

impl passband_crypto::DeviceResolver for FixtureDevices {
    fn device(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        let key = key_of(*principal)?;
        (device_seq == DEVICE_SEQ).then(|| passband_crypto::DeviceRecord {
            principal: *principal,
            device_seq: DEVICE_SEQ,
            signer: passband_crypto::Signer {
                ed25519: VerificationKey::from(&key).to_bytes(),
                ml_dsa_65: None,
            },
            expires_at_ms: i64::MAX,
            revoked_at_ms: None,
        })
    }
}

/// A grant book where `AUTHOR` holds every capability the tests exercise and
/// `STRANGER` holds none.
pub fn author_book() -> passband_hub::agents::GrantBook {
    use passband_proto::Capability;
    let mut book = passband_hub::agents::GrantBook::new(SYNC_SPACE, [AUTHOR]);
    book.admit(
        capability_grant(
            AUTHOR,
            &key(),
            AUTHOR,
            SYNC_SPACE,
            &[
                Capability::Post,
                Capability::React,
                Capability::NameTopic,
                Capability::MoveRun,
                Capability::RenameTopic,
                Capability::UnnameTopic,
                Capability::Moderate,
                Capability::ManageCapabilities,
            ],
        ),
        &FixtureDevices,
        &passband_crypto::NoAdmissionEvidence,
        T0 + 10,
    )
    .expect("the governor's own grant admits");
    book
}

/// A signed `CapabilityGrant` at Space scope.
pub fn capability_grant(
    issuer: PrincipalId,
    issuer_key: &SigningKey,
    subject: PrincipalId,
    space: SpaceId,
    capabilities: &[passband_proto::Capability],
) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject,
        scope: CapabilityScope::Space { id: space },
        capabilities: capabilities.iter().copied().collect(),
        issued_by: issuer,
        issuer_device_seq: DEVICE_SEQ,
        issued_at_ms: T0,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = sign(issuer_key, &grant);
    grant
}

/// Signs any `SignedObject` with a fixture device key.
pub fn sign<T: SignedObject>(key: &SigningKey, object: &T) -> Signature {
    Signature::Ed25519(
        key.sign(&signing_message(T::CONTEXT, &object.signing_digest()))
            .to_bytes(),
    )
}

/// A signed `Edit` of `target`, authored by `principal`.
pub fn edit_of(space: SpaceId, target: NodeId, body: &str, principal: PrincipalId) -> WireNode {
    use passband_proto::EditPayload;
    annotation(
        space,
        NodeKind::Edit,
        target,
        &NodePayload::Edit(EditPayload::Message(MessagePayload {
            body: body.to_owned(),
            quotes: vec![],
            cross_posts: vec![],
            attachments: vec![],
            emote_refs: vec![],
        })),
        principal,
    )
}

/// A signed `Redact` of `target`, authored by `principal`.
pub fn redact_of(space: SpaceId, target: NodeId, principal: PrincipalId) -> WireNode {
    use passband_proto::RedactPayload;
    annotation(
        space,
        NodeKind::Redact,
        target,
        &NodePayload::Redact(RedactPayload {
            reason: Some("mod".into()),
        }),
        principal,
    )
}

/// One detached annotation signed by `principal`'s certified device.
fn annotation(
    space: SpaceId,
    kind: NodeKind,
    target: NodeId,
    payload: &NodePayload,
    principal: PrincipalId,
) -> WireNode {
    let signer = key_of(principal).expect("fixture principal");
    let mut wire = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: space,
            author: principal,
            parents: vec![],
            device_seq: DEVICE_SEQ,
            authored_at_ms: T0 + 5,
            kind,
            target: Some(target),
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x5a; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        payload,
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

/// Wipes every row of every Space, leaving the schema in place: total Hub loss.
///
/// Order matters only for the foreign keys; `dag_nodes` goes last among the
/// referencing tables so nothing has to be cascaded.
pub async fn wipe_space(pool: &PgPool) {
    for table in [
        "space_events",
        "dag_edges",
        "governance_nodes",
        "topic_origins",
        "topic_leaves",
        "move_ledger",
        "merge_homes",
        "topics",
        "dag_nodes",
        "blob_refs",
        "spaces",
    ] {
        // `table` comes from the fixed literal list above, never from input.
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(pool)
            .await
            .unwrap();
    }
}

/// `(dag_nodes, space_events)` row counts.
pub async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM dag_nodes), (SELECT count(*) FROM space_events)")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Every node and edge the Hub stores, in a comparable order.
pub async fn dag_snapshot(
    pool: &PgPool,
) -> (
    Vec<(Vec<u8>, Vec<u8>, Option<Vec<u8>>)>,
    Vec<(Vec<u8>, Vec<u8>, i16)>,
) {
    let nodes = sqlx::query_as(
        "SELECT node_id, envelope_cbor, payload_cbor FROM dag_nodes ORDER BY node_id",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let edges =
        sqlx::query_as("SELECT child_id, parent_id, ord FROM dag_edges ORDER BY child_id, ord")
            .fetch_all(pool)
            .await
            .unwrap();
    (nodes, edges)
}

/// The Layer 2 rows as stored, so two reconstructions can be compared exactly.
///
/// A resurrection that restored every message into one topic would pass a node
/// count and fail this comparison, which is why the seeding tests assert on it.
#[derive(Debug, PartialEq, Eq)]
pub struct Layer2Snapshot {
    pub topics: Vec<(sqlx::types::Uuid, String, String, Vec<u8>)>,
    pub origins: Vec<(sqlx::types::Uuid, Vec<u8>)>,
    pub leaves: Vec<(sqlx::types::Uuid, Vec<u8>)>,
    pub merge_homes: Vec<(Vec<u8>, Vec<u8>)>,
    pub ledger: Vec<LedgerSnapshotRow>,
}

/// One stored `move_ledger` row: `(run_root, from_topic, to_topic, node_ids)`.
type LedgerSnapshotRow = (Vec<u8>, sqlx::types::Uuid, sqlx::types::Uuid, Vec<Vec<u8>>);

pub async fn layer2_snapshot(pool: &PgPool) -> Layer2Snapshot {
    Layer2Snapshot {
        topics: sqlx::query_as(
            "SELECT topic_id, slug, default_lens, original_origin FROM topics ORDER BY topic_id",
        )
        .fetch_all(pool)
        .await
        .unwrap(),
        origins: sqlx::query_as(
            "SELECT topic_id, node_id FROM topic_origins ORDER BY topic_id, node_id",
        )
        .fetch_all(pool)
        .await
        .unwrap(),
        leaves: sqlx::query_as(
            "SELECT topic_id, node_id FROM topic_leaves ORDER BY topic_id, node_id",
        )
        .fetch_all(pool)
        .await
        .unwrap(),
        merge_homes: sqlx::query_as(
            "SELECT node_id, continued_parent FROM merge_homes ORDER BY node_id",
        )
        .fetch_all(pool)
        .await
        .unwrap(),
        ledger: sqlx::query_as(
            "SELECT run_root, from_topic, to_topic, node_ids FROM move_ledger ORDER BY run_root",
        )
        .fetch_all(pool)
        .await
        .unwrap(),
    }
}

/// The pure engine's view of what the Hub stored: the authoritative answer to
/// "is this partition single-home".
pub async fn replayed(pool: &PgPool, space: SpaceId) -> passband_dag::SpaceState {
    HubStore::new(pool.clone())
        .space_state(space)
        .await
        .unwrap()
}

/// The authorship index the `Edit`/`Redact` rule resolves targets through
/// (RFC 001 §2.3). A Hub prefetches the small set of targets a push names; this
/// is that set as a map.
#[derive(Debug, Default)]
pub struct Authors(pub std::collections::BTreeMap<NodeId, PrincipalId>);

impl Authors {
    pub fn with(mut self, node: &WireNode) -> Self {
        self.0.insert(node_id(&node.envelope), node.envelope.author);
        self
    }
}

impl passband_hub::seed::TargetAuthor for Authors {
    fn author_of(&self, _space: SpaceId, node: NodeId) -> Option<PrincipalId> {
        self.0.get(&node).copied()
    }
}

/// Captures every signed object a live subscriber would have received, as the
/// raw frames, in stream order.
pub async fn stream_since(
    store: &HubStore,
    space: SpaceId,
    after: u64,
) -> Vec<passband_proto::Frame> {
    let cursor = store.space_cursor(space).await.unwrap();
    store
        .frames_between(space, after, cursor.seq)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, frame)| frame)
        .collect()
}

pub fn topic(n: u8) -> TopicId {
    TopicId::from_bytes([0, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n])
}

pub fn message(space: SpaceId, nonce: u32, parents: Vec<NodeId>, body: &str) -> WireNode {
    message_as(space, nonce, parents, body, AUTHOR)
}

/// A `Message` authored and signed by `principal`'s certified device.
pub fn message_as(
    space: SpaceId,
    nonce: u32,
    parents: Vec<NodeId>,
    body: &str,
    principal: PrincipalId,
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
    .unwrap();
    wire.envelope.signature = Signature::Ed25519(
        key_of(principal)
            .unwrap_or_else(key)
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

/// A `Message` claiming `AUTHOR` while signed by an arbitrary key: the shape of
/// a forgery (a valid key that is not the certified one).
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
    sign_op_after(space, op, signer, None)
}

/// A naming op that causally follows `prev`, which is how a real client chains
/// its ops (RFC 001 §3.6 `prev_op_id`). Without the chain, replay's order is
/// `(authored_at_ms, op_id)`, and a `Rename` could legitimately run before the
/// `CreateTopic` it renames — a skipped op, not a reordering bug.
pub fn sign_op_after(
    space: SpaceId,
    op: NamingOpKind,
    signer: &SigningKey,
    prev: Option<[u8; 32]>,
) -> SignedNamingOp {
    sign_op_as_after(space, op, AUTHOR, signer, prev)
}

/// A `SignedNamingOp` whose actor and signature agree.
pub fn sign_op_as(
    space: SpaceId,
    op: NamingOpKind,
    actor: PrincipalId,
    signer: &SigningKey,
) -> SignedNamingOp {
    sign_op_as_after(space, op, actor, signer, None)
}

/// The same, chained after `prev`.
pub fn sign_op_as_after(
    space: SpaceId,
    op: NamingOpKind,
    actor: PrincipalId,
    signer: &SigningKey,
    prev: Option<[u8; 32]>,
) -> SignedNamingOp {
    sign_op_full(space, op, actor, signer, prev, T0)
}

/// A naming op with an explicit client clock.
///
/// RFC 001 §2.5 accepts an old `authored_at_ms` and two actors' clocks need not
/// agree, so the timestamp is the one part of a naming op that can contradict the
/// order the Hub sequenced it in. Tests that exercise the space `seq` order
/// (RFC 001 §3.6) need that disagreement on purpose.
pub fn sign_op_at(
    space: SpaceId,
    op: NamingOpKind,
    authored_at_ms: i64,
    signer: &SigningKey,
) -> SignedNamingOp {
    sign_op_full(space, op, AUTHOR, signer, None, authored_at_ms)
}

/// The one constructor every fixture naming op goes through.
pub fn sign_op_full(
    space: SpaceId,
    op: NamingOpKind,
    actor: PrincipalId,
    signer: &SigningKey,
    prev: Option<[u8; 32]>,
    authored_at_ms: i64,
) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0; 32].into(),
        space_id: space,
        actor,
        device_seq: DEVICE_SEQ,
        prev_op_id: prev.map(Into::into),
        authored_at_ms,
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

/// Applies one reply through the **live Post path**: derives its placement with
/// the pure engine and commits it with the node, so the Hub's Layer 2 rows are a
/// function of the graph rather than a stale snapshot.
///
/// `submit` (Layer 1 only) is not enough for a fixture that wants a realistic
/// Hub: a Partition built by `append_node` never updates a frontier, so comparing
/// a resurrection against it would compare against a partition the engine never
/// derived.
pub async fn submit_post(
    store: &HubStore,
    space: SpaceId,
    wire: &WireNode,
) -> Result<AppendAck, StoreError> {
    let bytes = canonical_cbor(wire);
    let verified = VerifiedNode::verify(&bytes, &FixtureVerifier)?;
    let state = store.space_state(space).await?;
    let base = store.space_cursor(space).await?;
    let envelope = &wire.envelope;
    let admission = passband_hub::layer2::admit(
        &state,
        verified.node_id(),
        envelope.parents.clone(),
        envelope.kind,
        envelope.target,
        envelope.authored_at_ms,
    )
    .map_err(post_denied)?;
    store
        .append_post(
            space,
            &verified,
            PostPlan {
                base,
                refs: &admission.refs,
                create_topic: None,
            },
        )
        .await
}

/// An engine refusal is not a store error. The failure text is the same as the
/// store's own plan refusal; tests unwrap `#[track_caller]` line, so this is only
/// for the message.
pub fn post_denied(denial: passband_hub::layer2::PostDenial) -> StoreError {
    StoreError::InvalidPlan(match denial {
        passband_hub::layer2::PostDenial::Refused(_) => "the pure engine refused the placement",
        passband_hub::layer2::PostDenial::NeedsCreateTopic => "a root needs its CreateTopic",
        passband_hub::layer2::PostDenial::NotAPostChange => "not a Post-shaped Layer 2 change",
    })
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
    post_root_at(store, space, root, topic_id, slug, T0).await
}

/// The same, with an explicit client clock on the `CreateTopic`.
pub async fn post_root_at(
    store: &HubStore,
    space: SpaceId,
    root: &WireNode,
    topic_id: TopicId,
    slug: &str,
    authored_at_ms: i64,
) -> SignedNamingOp {
    let root_bytes = canonical_cbor(root);
    let verified = VerifiedNode::verify(&root_bytes, &FixtureVerifier).unwrap();
    let a = verified.node_id();
    let create = sign_op_at(
        space,
        NamingOpKind::CreateTopic {
            topic_id,
            root: a,
            slug: slug.into(),
            default_lens: LensKind::Stream,
        },
        authored_at_ms,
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
