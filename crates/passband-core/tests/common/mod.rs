#![allow(dead_code)]

//! Shared fixtures: **real** hybrid-signed key logs, author-signed nodes and
//! signed naming ops built the same way the wire does it.
//!
//! #191 made `SpaceCache::ingest_node` / `ingest_naming_op` take a
//! [`passband_core::Verified`], so a fixture can no longer hand the cache a
//! placeholder signature: it has to produce what an author's certified device
//! would have produced. Everything here signs with Ed25519 keys derived from a
//! single seed byte, and the key logs are hybrid-signed (Ed25519 + ML-DSA-65)
//! because RFC 002 §2.5.3 requires that of every key-log entry.
//!
//! Three devices are issued so a single cache can hold several authors'
//! frames, and every principal's chain is installed through
//! [`Verifier`] so a test's device table is exactly what a Hub would hold.

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use passband_core::{IntakeVerifier, SpaceCache, SpaceConfig, Verified};
use passband_dag::state::{NodeHeader, SpaceState};
use passband_proto::{
    KeyLogEntry, KeyLogOp, LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind,
    NodePayload, PostPayload, PrincipalId, PrincipalKeyLog, PrincipalKind, RootPubKeys, Signature,
    SignedNamingOp, SignedObject, SpaceId, SpaceVisibility, TopicId, WireNode, canonical_cbor,
    next_rotation_digest, node_id, payload_digest, signing_message,
};

pub const SPACE: SpaceId = SpaceId([
    0xce, 0x9e, 0x32, 0x21, 0x63, 0x0e, 0xb6, 0xd4, 0xc4, 0xaa, 0xc4, 0xa7, 0xad, 0xe0, 0x1a, 0xe0,
    0x3c, 0xc3, 0x97, 0xe8, 0x61, 0x8d, 0x15, 0x8e, 0xf9, 0xef, 0x97, 0x68, 0xca, 0xa6, 0x28, 0x5b,
]);
/// The fixture's governance genesis (RFC 002 §4, `REQ-CRY-12`): a parentless
/// `Governance` node in the all-zero sentinel Space, authored by
/// [`default_author`], whose `NodeId` is exactly [`SPACE`]. `install_fixture_authority`
/// installs it and the capability grants it roots, so the fixture's naming ops
/// pass verified intake's authority check.
pub const GOVERNANCE_NONCE: u8 = 0x60;
/// The `authored_at_ms` the fixture genesis carries.
pub const GOVERNANCE_AT_MS: i64 = T0 + 100;
/// One principal's signing keys and the certified device that signs for it.
#[derive(Clone)]
pub struct Identity {
    /// The principal this identity owns.
    pub principal: PrincipalId,
    /// The root signing key (signs key-log entries; never writes content).
    root: SigningKey,
    /// The ML-DSA-65 root key, needed for the hybrid key-log signature.
    root_ml: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    /// The device key that signs nodes and naming ops.
    device: SigningKey,
    /// The device's sequence number in `principal`'s key log.
    pub device_seq: u32,
    /// The signed key log a verifier replays.
    pub log: PrincipalKeyLog,
}

impl Identity {
    /// Builds a principal's genesis + `DeviceCertIssue` chain from one seed.
    ///
    /// Every key is derived deterministically from `seed`, so a fixture is
    /// reproducible from one byte and no test touches randomness.
    #[must_use]
    pub fn new(seed: u8) -> Self {
        let root = SigningKey::from([seed; 32]);
        let root_ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed; 32].into());
        let device = SigningKey::from([seed.wrapping_add(0x40); 32]);
        let standby_root = SigningKey::from([seed.wrapping_add(0x80); 32]);
        let standby_ml =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(0x80); 32].into());

        let root_keys = root_pubkeys(&root, &root_ml);
        let standby = root_pubkeys(&standby_root, &standby_ml);

        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                root_pubkeys: root_keys,
                next_rotation_digest: ByteArray::from(next_rotation_digest(&standby)),
                kind: PrincipalKind::Human,
                created_at_ms: T0,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        genesis.signature = hybrid_sign(&root, &root_ml, &genesis);

        let principal = genesis
            .principal_id()
            .expect("genesis derives a principal id");

        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: DEVICE_SEQ,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: T0 * 2,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        issue.signature = hybrid_sign(&root, &root_ml, &issue);

        let log = PrincipalKeyLog::new(vec![genesis, issue]).expect("valid log chain");
        Self {
            principal,
            root,
            root_ml,
            device,
            device_seq: DEVICE_SEQ,
            log,
        }
    }

    /// A `DeviceCertRevoke` entry linked to this identity's current head and
    /// hybrid-signed by its root: enough to make a real revocation in the log.
    #[must_use]
    pub fn revoke_entry(&self, device_seq: u32, revoked_at_ms: i64) -> KeyLogEntry {
        let prev = self
            .log
            .entries()
            .last()
            .expect("a key log starts at genesis");
        let mut entry = KeyLogEntry {
            log_seq: prev.log_seq + 1,
            prev_entry_hash: Some(ByteArray::from(prev.entry_digest())),
            op: KeyLogOp::DeviceCertRevoke {
                device_seq,
                revoked_at_ms,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        entry.signature = hybrid_sign(&self.root, &self.root_ml, &entry);
        entry
    }

    /// Signs any signed object the way this identity's device would, over the
    /// object's own context and digest (RFC 002 §2.5.1/§2.5.2).
    #[must_use]
    pub fn sign<T: SignedObject + ?Sized>(&self, object: &T) -> Signature {
        let message = signing_message(T::CONTEXT, &object.signing_digest());
        self.sign_message(&message)
    }

    /// Signs raw message bytes with this identity's device key (the
    /// `NodeSigner::sign` contract: the caller already built `ctx || d`).
    #[must_use]
    pub fn sign_message(&self, message: &[u8]) -> Signature {
        Signature::Ed25519(self.device.sign(message).to_bytes())
    }

    /// A `WireNode` authored by this identity and signed by its device.
    #[must_use]
    pub fn node(
        &self,
        space: SpaceId,
        parents: Vec<NodeId>,
        kind: NodeKind,
        nonce: u8,
        body: &str,
        at_ms: i64,
    ) -> WireNode {
        self.node_with_nonce(space, parents, kind, nonce_field(nonce), body, at_ms)
    }

    /// As [`Self::node`], with an explicit 16-byte `client_nonce` so a fixture
    /// can vary the bytes without breaking `(space, author, nonce)` uniqueness.
    #[must_use]
    pub fn node_with_nonce(
        &self,
        space: SpaceId,
        parents: Vec<NodeId>,
        kind: NodeKind,
        client_nonce: [u8; 16],
        body: &str,
        at_ms: i64,
    ) -> WireNode {
        let payload = match kind {
            NodeKind::Post => canonical_cbor(&NodePayload::Post(PostPayload {
                body: body.to_owned(),
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
                title: "a post".to_owned(),
                tags: Vec::new(),
                summary: None,
                source_commits: Vec::new(),
            })),
            NodeKind::Message => canonical_cbor(&NodePayload::Message(MessagePayload {
                body: body.to_owned(),
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            })),
            _ => canonical_cbor(&NodePayload::Message(MessagePayload {
                body: body.to_owned(),
                quotes: Vec::new(),
                cross_posts: Vec::new(),
                attachments: Vec::new(),
                emote_refs: Vec::new(),
            })),
        };
        let mut envelope = Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: space,
            parents,
            author: self.principal,
            device_seq: self.device_seq,
            authored_at_ms: at_ms,
            kind,
            target: None,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("small body"),
            client_nonce,
            signature: Signature::Ed25519([0; 64]),
        };
        envelope.signature = self.sign(&envelope);
        WireNode {
            envelope,
            payload: Some(payload),
        }
    }

    /// A `Message` node with an arbitrary raw payload (for tests that need a
    /// payload that does not decode as a `NodePayload`). The digest, length
    /// and signature all cover the bytes passed in.
    #[must_use]
    pub fn raw_message(&self, space: SpaceId, payload: Vec<u8>, nonce: u8, at_ms: i64) -> WireNode {
        let mut envelope = Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: space,
            parents: Vec::new(),
            author: self.principal,
            device_seq: self.device_seq,
            authored_at_ms: at_ms,
            kind: NodeKind::Message,
            target: None,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("small body"),
            client_nonce: nonce_field(nonce),
            signature: Signature::Ed25519([0; 64]),
        };
        envelope.signature = self.sign(&envelope);
        WireNode {
            envelope,
            payload: Some(payload),
        }
    }

    /// An annotation node (a node with a `target` and no parents), signed by
    /// this identity's device. Used for detached reactions and similar.
    #[must_use]
    pub fn annotation(
        &self,
        space: SpaceId,
        kind: NodeKind,
        body: NodePayload,
        nonce: u8,
        target: Option<NodeId>,
        at_ms: i64,
    ) -> WireNode {
        let payload = canonical_cbor(&body);
        let mut envelope = Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: space,
            parents: Vec::new(),
            author: self.principal,
            device_seq: self.device_seq,
            authored_at_ms: at_ms,
            kind,
            target,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("small body"),
            client_nonce: nonce_field(nonce),
            signature: Signature::Ed25519([0; 64]),
        };
        envelope.signature = self.sign(&envelope);
        WireNode {
            envelope,
            payload: Some(payload),
        }
    }

    /// A signed naming op authored by this identity.
    #[must_use]
    pub fn naming_op(
        &self,
        space: SpaceId,
        prev: Option<[u8; 32]>,
        at_ms: i64,
        op: NamingOpKind,
    ) -> SignedNamingOp {
        let mut record = SignedNamingOp {
            op_id: ByteArray::from([0_u8; 32]),
            space_id: space,
            actor: self.principal,
            device_seq: self.device_seq,
            prev_op_id: prev.map(ByteArray::from),
            authored_at_ms: at_ms,
            op,
            proposal_ref: None,
            signature: Signature::Ed25519([0x33; 64]),
        };
        record.op_id = ByteArray::from(record.compute_op_id());
        record.signature = self.sign(&record);
        record
    }
}

/// The device sequence every fixture identity certifies.
pub const DEVICE_SEQ: u32 = 1;
/// A fixed authored-time base for the fixture key logs.
pub const T0: i64 = 1_700_000_000_000;

/// Root public keys from a signing pair.
fn root_pubkeys(ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) -> RootPubKeys {
    use ml_dsa::Keypair as _;
    RootPubKeys {
        ed25519: ByteArray::from(ed.verification_key().to_bytes()),
        ml_dsa_65: passband_proto::MlDsa65PublicKey::new(ml.verifying_key().encode().to_vec())
            .expect("ML-DSA-65 verifying keys are 1952 bytes"),
    }
}

/// A hybrid signature over a key-log entry: Ed25519 over `ctx || d`, ML-DSA-65
/// over `d` with `ctx` as the FIPS 204 context (RFC 002 §2.5.3).
fn hybrid_sign(
    ed: &SigningKey,
    ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    entry: &KeyLogEntry,
) -> Signature {
    let digest = entry.signing_digest();
    let context = passband_proto::SignatureContext::KeyLog;
    Signature::Hybrid {
        ed25519: ed.sign(&signing_message(context, &digest)).to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(&digest, context.as_str().as_bytes())
            .expect("FIPS 204 context is under 255 bytes")
            .encode()
            .to_vec(),
    }
}

/// A deterministic 16-byte client nonce from one byte.
#[must_use]
pub fn nonce_field(byte: u8) -> [u8; 16] {
    [byte; 16]
}

/// A cache registered for `SPACE`, with `identities`' key logs installed so the
/// verifier can authenticate their frames.
#[must_use]
pub fn cache_with(identities: &[&Identity]) -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("in-memory cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register space");
    install(&cache, identities);
    cache
}

/// Stores `identities`' key logs in `cache` (what a sync or Tier 1 key-log
/// response would have delivered first).
pub fn install(cache: &SpaceCache, identities: &[&Identity]) {
    for identity in identities {
        cache
            .store_principal_key_log(&identity.log)
            .expect("store key log");
    }
}

/// Installs every fixture identity's key log into `cache` (what a client gets
/// from a key-log response, a seed, or the stream before it verifies frames),
/// then the fixture authority: the governance chain and the capability grants
/// its steward issued to the three fixture principals.
///
/// The authority is *verified* through the same `IntakeVerifier` path a synced
/// client uses — the genesis is checked against the RFC 002 §4 anchor rule and
/// the grants through `verify_record` — not written straight into the tables.
pub fn install_fixture_identities(cache: &SpaceCache) {
    let all = default_identities();
    install(cache, &all.iter().collect::<Vec<_>>());
    install_fixture_authority(cache, &all);
}

/// The fixture's governance genesis node and its steward approval.
///
/// `default_author` is the sole steward at threshold 1; the genesis lives in the
/// all-zero sentinel Space and its `NodeId` is [`SPACE`] (`REQ-CRY-12`).
#[must_use]
pub fn fixture_governance_chain(steward: &Identity) -> Vec<passband_core::GovernanceChainEntry> {
    let payload = passband_proto::GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: 1,
        stewards: vec![steward.principal],
        active_hubs: vec!["https://hub.example".to_owned()],
        mirror_hubs: Vec::new(),
        forked_from: None,
    };
    let payload_bytes = canonical_cbor(&NodePayload::Governance(payload.clone()));
    let mut node = passband_proto::Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SpaceId([0; 32]),
        author: steward.principal,
        parents: Vec::new(),
        device_seq: steward.device_seq,
        authored_at_ms: GOVERNANCE_AT_MS,
        kind: NodeKind::Governance,
        target: None,
        payload_digest: passband_proto::payload_digest(&payload_bytes),
        payload_len: u32::try_from(payload_bytes.len()).expect("small payload"),
        client_nonce: nonce_field(GOVERNANCE_NONCE),
        signature: Signature::Ed25519([0; 64]),
    };
    node.signature = steward.sign(&node);
    let id = node_id(&node);
    assert_eq!(
        id.0, SPACE.0,
        "the fixture genesis must derive SPACE (REQ-CRY-12)"
    );
    let wire = passband_proto::wire_node(node, &NodePayload::Governance(payload))
        .expect("valid governance node");
    let mut approval = passband_proto::GovernanceApproval {
        governance_node: id,
        steward: steward.principal,
        device_seq: steward.device_seq,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = steward.sign(&approval);
    vec![passband_core::GovernanceChainEntry {
        wire,
        approvals: vec![approval],
    }]
}

/// Every capability the fixture principals need to author the streams the tests
/// build, granted at Space scope by the fixture steward.
#[must_use]
pub fn fixture_grants(
    steward: &Identity,
    subjects: &[Identity],
) -> Vec<passband_proto::CapabilityGrant> {
    use passband_proto::{Capability, CapabilityGrant, CapabilityScope, GrantId, SortedSet};
    let capabilities: SortedSet<Capability> = [
        Capability::Post,
        Capability::React,
        Capability::NameTopic,
        Capability::MoveRun,
        Capability::RenameTopic,
        Capability::UnnameTopic,
        Capability::Crystallize,
        Capability::ApplyLabel,
        Capability::Moderate,
        Capability::UpdatePrompt,
        Capability::Propose,
        Capability::DecideProposals,
        Capability::Speak,
        Capability::Video,
        Capability::ScreenShare,
        Capability::Invite,
        Capability::ManageCapabilities,
    ]
    .into_iter()
    .collect();
    let mut out = Vec::new();
    for subject in subjects {
        let mut grant = CapabilityGrant {
            grant_id: GrantId::from_bytes([0; 32]),
            subject: subject.principal,
            scope: CapabilityScope::Space { id: SPACE },
            capabilities: capabilities.clone(),
            issued_by: steward.principal,
            issuer_device_seq: steward.device_seq,
            issued_at_ms: 1,
            expires_at_ms: None,
            signature: Signature::Ed25519([0; 64]),
        };
        grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
        grant.signature = steward.sign(&grant);
        out.push(grant);
    }
    out
}

/// Replace a principal's Space grant with a signed empty set.
pub fn reduce_grant(subject: &Identity, at_ms: i64) -> passband_proto::SignedRecord {
    let steward = default_author();
    let mut grant = fixture_grants(&steward, std::slice::from_ref(subject)).remove(0);
    grant.capabilities = std::iter::empty().collect();
    grant.issued_at_ms = at_ms;
    grant.grant_id = passband_proto::GrantId(grant.compute_grant_id());
    grant.signature = steward.sign(&grant);
    passband_proto::SignedRecord::CapabilityGrant { grant }
}

/// Installs the fixture governance chain and grants into `cache` through the
/// verified path.
pub fn install_fixture_authority(cache: &SpaceCache, identities: &[Identity]) {
    let Some(steward) = identities.first() else {
        return;
    };
    let mut verifier = IntakeVerifier::load(cache, SPACE).expect("verifier");
    verifier
        .install_governance_chain(&fixture_governance_chain(steward))
        .expect("fixture governance chain verifies");
    for grant in fixture_grants(steward, identities) {
        verifier
            .verify_record(
                &passband_proto::SignedRecord::CapabilityGrant { grant },
                None,
            )
            .expect("fixture grant verifies");
    }
    verifier.commit(cache).expect("commit fixture authority");
}

/// A verifier loaded from `cache`'s stored key logs, ready to verify frames.
#[must_use]
pub fn verifier(cache: &SpaceCache) -> IntakeVerifier {
    IntakeVerifier::load(cache, SPACE).expect("verifier loads from cache")
}

/// Verifies `wire` and returns the value `ingest_node` takes.
#[must_use]
pub fn verified_node(verifier: &mut IntakeVerifier, wire: &WireNode) -> Verified<WireNode> {
    verifier
        .verify_node(wire, None)
        .expect("fixture node must verify")
}

/// Verifies `op` and returns the value `ingest_naming_op` takes.
#[must_use]
pub fn verified_op(
    verifier: &mut IntakeVerifier,
    cache: &SpaceCache,
    op: &SignedNamingOp,
) -> Verified<SignedNamingOp> {
    verifier
        .verify_naming_op(cache, op, None)
        .expect("fixture naming op must verify")
}

/// Verifies `wire` against the key logs stored in `cache`, then stores it:
/// the verified intake path (#191) in one call. The author's key log is
/// installed first when the cache does not hold it yet, which models a client
/// that fetched the author's evidence (`AuthorEvidence`) before the node.
pub fn ingest(
    cache: &mut SpaceCache,
    wire: &WireNode,
) -> Result<passband_core::Ingest, passband_core::CoreError> {
    if cache.visibility(wire.envelope.space_id)?.is_none() {
        return Err(passband_core::CoreError::UnknownSpace(
            wire.envelope.space_id,
        ));
    }
    ensure_author(cache, wire.envelope.author);
    let mut verifier = verifier(cache);
    verifier.ingest_node(cache, wire, None)
}

/// Verifies `op` against the key logs stored in `cache`, then stores it.
pub fn ingest_op(
    cache: &mut SpaceCache,
    op: &SignedNamingOp,
) -> Result<passband_core::Ingest, passband_core::CoreError> {
    ensure_author(cache, op.actor);
    let mut verifier = verifier(cache);
    verifier.ingest_naming_op(cache, op, None)
}

/// Installs the fixture key log for whichever default identity authored
/// `principal`, unless the cache already has one.
fn ensure_author(cache: &SpaceCache, principal: PrincipalId) {
    let held = cache.stored_key_logs().expect("stored key logs");
    let has_author = held.iter().any(|(existing, _)| *existing == principal);
    let has_authority = cache
        .stored_governance(SPACE)
        .map(|state| !state.chain.is_empty())
        .unwrap_or(false);
    if has_author && has_authority {
        return;
    }
    let identities = default_identities();
    if !identities
        .iter()
        .any(|identity| identity.principal == principal)
    {
        panic!("no fixture identity for principal {principal}");
    }
    for identity in &identities {
        if !held
            .iter()
            .any(|(existing, _)| *existing == identity.principal)
        {
            cache
                .store_principal_key_log(&identity.log)
                .expect("store key log");
        }
    }
    if !has_authority {
        install_fixture_authority(cache, &identities);
    }
}

/// Every default fixture identity a test may author as.
#[must_use]
pub fn default_identities() -> Vec<Identity> {
    vec![
        Identity::new(0x22),
        Identity::new(0x33),
        Identity::new(0x44),
    ]
}

/// Builds a signed-shaped node for `AUTHOR`. Signatures are real: the author's
/// key log is the default [`Identity::new`] for `AUTHOR`'s seed byte.
pub fn node(parents: Vec<NodeId>, kind: NodeKind, nonce: u8, body: &str, at_ms: i64) -> WireNode {
    default_author().node(SPACE, parents, kind, nonce, body, at_ms)
}

/// The default author identity (the fixture's "me-ish" writer).
#[must_use]
pub fn default_author() -> Identity {
    Identity::new(0x22)
}

/// The principal id every `node(...)` fixture is authored by.
#[must_use]
pub fn author() -> PrincipalId {
    default_author().principal
}

/// The same id as a `const`-like accessor for tests written against the old
/// fixed `AUTHOR` name: `AUTHOR` is derived, not literal bytes.
#[must_use]
pub fn author_id() -> [u8; 32] {
    default_author().principal.0
}

/// A second derived identity for "someone else" fixtures.
#[must_use]
pub fn other() -> Identity {
    Identity::new(0x33)
}

/// The "me" identity a client signs drafts with: its device key is this
/// fixture's local signer, so the cache's own local-signed path matches it.
#[must_use]
pub fn me() -> Identity {
    Identity::new(0x44)
}

/// Node id of a fixture node.
#[must_use]
pub fn id(wire: &WireNode) -> NodeId {
    node_id(&wire.envelope)
}

/// A header for a plain topology node.
#[must_use]
pub fn header(wire: &WireNode) -> NodeHeader {
    NodeHeader {
        node_id: id(wire),
        parents: wire.envelope.parents.clone(),
        kind: wire.envelope.kind,
        target: wire.envelope.target,
        authored_at_ms: wire.envelope.authored_at_ms,
        received_at_ms: None,
    }
}

/// A deterministic v7-shaped `TopicId` (the wire requires version 7).
#[must_use]
pub fn topic(byte: u8) -> TopicId {
    let mut bytes = [byte; 16];
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    TopicId::from_bytes(bytes)
}

/// A signed naming op with `prev_op_id = prev`.
pub fn naming_op(prev: Option<[u8; 32]>, at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    default_author().naming_op(SPACE, prev, at_ms, op)
}

/// A `CreateTopic` op, which is how a *root* post becomes a topic.
#[must_use]
pub fn create_topic_op(topic_id: TopicId, root: NodeId, at_ms: i64) -> SignedNamingOp {
    naming_op(
        None,
        at_ms,
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// Names `tops` under a fresh topic, as a live write would.
#[must_use]
pub fn name_op(topic_id: TopicId, tops: Vec<NodeId>, at_ms: i64) -> SignedNamingOp {
    naming_op(
        None,
        at_ms,
        NamingOpKind::Name {
            topic_id,
            tops,
            slug: "first".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// Adds every fixture node's header to a `SpaceState`, for computing the
/// expected partition independently of the cache.
pub fn state_with(state: &mut SpaceState, wires: &[WireNode]) {
    for wire in wires {
        state.nodes.insert(id(wire), header(wire));
    }
}
