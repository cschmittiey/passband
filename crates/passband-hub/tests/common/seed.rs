// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]

//! Identity, key-log and governance fixtures for the seeding suites.
//!
//! These are the real thing: every key log is hybrid-signed by its own root,
//! every device certificate is issued through a key-log entry, and every
//! governance approval is signed over the governance node's exact `NodeId`
//! (RFC 002 §2.5.3, §4). A test that says "the seed verified" therefore means
//! verified by the same code a Hub runs, not by a stub.
//!
//! A principal's `PrincipalId` is *derived* from its genesis entry, so these
//! fixtures cannot reuse `common::AUTHOR`'s fixed bytes. That is the point: the
//! chain decides who the principal is, exactly as it does in production.

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use ml_dsa::Keypair as _;
use passband_crypto::{
    DeviceRecord, DeviceResolver, IdentityState, KeyLogEntry, KeyLogOp, MlDsa65PublicKey,
    PrincipalKeyLog, PrincipalKind, RootPubKeys, SignatureContext, SignedObject, replay_key_log,
    root_commitment, signing_message,
};
use passband_hub::seed::TargetAuthor;
use passband_hub::store::SignatureVerifier;
use passband_proto::{
    GovernanceApproval, GovernancePayload, MessagePayload, NamingOpKind, Node, NodeId, NodeKind,
    NodePayload, PROTOCOL_VERSION, PrincipalId, Signature, SignedNamingOp, SignedRecord, SpaceId,
    SpaceVisibility, WireNode, node_id, wire_node,
};

/// A principal with a root key, a certified device, and its replayed identity.
pub struct Identity {
    pub state: IdentityState,
    /// The exact signed log a seed uploads. Kept, not regenerated: a seed must
    /// carry the bytes the principal signed, not a fresh signature over them.
    pub log: PrincipalKeyLog,
    /// Signs nodes and naming ops (`passband:v1:node` / `:naming-op`).
    pub device: SigningKey,
}

impl Identity {
    /// Builds the genesis + `DeviceCertIssue` chain for one principal.
    ///
    /// The root is hybrid (RFC 002 §2.5.3 requires it for key-log entries); the
    /// device it certifies is Ed25519-only, which is the shape the rest of these
    /// fixtures sign with.
    pub fn new(seed: u8) -> Self {
        Self::with_kind(seed, PrincipalKind::Human)
    }

    /// Same chain as `new(seed)` with a chosen `PrincipalKind` (for example an
    /// `Agent` with its `AgentMetadata`).
    pub fn with_kind(seed: u8, kind: PrincipalKind) -> Self {
        Self::build(seed, kind, None)
    }

    /// Same chain as `new(seed)` with a root-signed revocation appended.
    pub fn revoked(seed: u8, revoked_at_ms: i64) -> Self {
        Self::build(seed, PrincipalKind::Human, Some(revoked_at_ms))
    }

    fn build(seed: u8, kind: PrincipalKind, revocation: Option<i64>) -> Self {
        let device = SigningKey::from([seed.wrapping_mul(3).wrapping_add(1); 32]);
        let root_ed = SigningKey::from([seed.wrapping_mul(5).wrapping_add(7); 32]);
        let root_ml =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(9); 32].into());
        let root_pubkeys = RootPubKeys {
            ed25519: ByteArray::from(root_ed.verification_key().to_bytes()),
            ml_dsa_65: MlDsa65PublicKey::new(root_ml.verifying_key().encode().to_vec())
                .expect("1952-byte key"),
        };

        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                next_rotation_digest: ByteArray::from(root_commitment(&root_pubkeys)),
                root_pubkeys,
                kind,
                created_at_ms: super::T0,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut genesis, &root_ed, &root_ml);

        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: super::DEVICE_SEQ,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: i64::MAX,
            },
            signature: Signature::Ed25519([0; 64]),
        };
        hybrid_sign(&mut issue, &root_ed, &root_ml);

        let mut entries = vec![genesis, issue];
        if let Some(revoked_at_ms) = revocation {
            let mut revoke = KeyLogEntry {
                log_seq: 2,
                prev_entry_hash: Some(ByteArray::from(entries[1].entry_digest())),
                op: KeyLogOp::DeviceCertRevoke {
                    device_seq: super::DEVICE_SEQ,
                    revoked_at_ms,
                },
                signature: Signature::Ed25519([0; 64]),
            };
            hybrid_sign(&mut revoke, &root_ed, &root_ml);
            entries.push(revoke);
        }
        let log = PrincipalKeyLog::new(entries).expect("well-formed log");
        let state = replay_key_log(&log).expect("the fixture log authenticates");
        Self { state, log, device }
    }

    pub fn id(&self) -> PrincipalId {
        self.state.principal_id()
    }

    pub fn log(&self) -> &PrincipalKeyLog {
        &self.log
    }

    /// A `Message` authored and signed by this identity's device.
    pub fn message(
        &self,
        space: SpaceId,
        nonce: u32,
        parents: Vec<NodeId>,
        body: &str,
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
                author: self.id(),
                parents,
                device_seq: super::DEVICE_SEQ,
                authored_at_ms: super::T0 + i64::from(nonce),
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
        wire.envelope.signature = self.sign_node(&wire.envelope);
        wire
    }

    pub fn sign_node(&self, node: &Node) -> Signature {
        Signature::Ed25519(
            self.device
                .sign(&[b"passband:v1:node".as_slice(), node_id(node).as_bytes()].concat())
                .to_bytes(),
        )
    }

    /// Signs an already-built naming op's `op_id` with this device key.
    pub fn sign_naming(&self, op: &SignedNamingOp) -> Signature {
        Signature::Ed25519(
            self.device
                .sign(&[b"passband:v1:naming-op".as_slice(), op.op_id.as_slice()].concat())
                .to_bytes(),
        )
    }

    pub fn naming(&self, space: SpaceId, op: NamingOpKind) -> SignedNamingOp {
        self.naming_after(space, op, None)
    }

    /// A naming op chained after `prev` via `prev_op_id`, which is the link the
    /// Hub's deterministic replay order walks.
    pub fn naming_after(
        &self,
        space: SpaceId,
        op: NamingOpKind,
        prev: Option<[u8; 32]>,
    ) -> SignedNamingOp {
        let mut record = SignedNamingOp {
            op_id: [0; 32].into(),
            space_id: space,
            actor: self.id(),
            device_seq: super::DEVICE_SEQ,
            prev_op_id: prev.map(Into::into),
            authored_at_ms: super::T0,
            op,
            proposal_ref: None,
            signature: Signature::Ed25519([0; 64]),
        };
        let digest = record.compute_op_id();
        record.op_id = digest.into();
        record.signature = Signature::Ed25519(
            self.device
                .sign(&[b"passband:v1:naming-op".as_slice(), &digest].concat())
                .to_bytes(),
        );
        record
    }
}

fn hybrid_sign(entry: &mut KeyLogEntry, ed: &SigningKey, ml: &ml_dsa::SigningKey<ml_dsa::MlDsa65>) {
    let digest = entry.signing_digest();
    entry.signature = Signature::Hybrid {
        ed25519: ed
            .sign(&signing_message(SignatureContext::KeyLog, &digest))
            .to_bytes(),
        ml_dsa_65: ml
            .expanded_key()
            .sign_deterministic(&digest, SignatureContext::KeyLog.as_str().as_bytes())
            .expect("short context")
            .encode()
            .to_vec(),
    };
}

/// A seed's governance chain: the genesis anchor plus the approvals it needs.
#[derive(Clone)]
pub struct GovernanceSeed {
    /// The Space the genesis node defines (`SpaceId := NodeId(genesis)`).
    pub space: SpaceId,
    /// The genesis node's id: the chain anchor, and the first chain element.
    pub genesis: NodeId,
    pub nodes: Vec<WireNode>,
    pub approvals: Vec<SignedRecord>,
    /// The newest in-space governance node, of which this seed has none: the
    /// genesis is the anchor and lives in the all-zero sentinel space.
    pub head: Option<NodeId>,
}

/// Builds a one-node governance chain authored and approved by `steward` at a
/// threshold of one, and the Space identity that chain defines.
///
/// RFC 002 §4 / `REQ-CRY-12`: the genesis governance node lives in the all-zero
/// sentinel space and its `NodeId` **is** the Space's permanent identity, so the
/// space id cannot be chosen independently of the node.
///
/// A one-of-one keyset is the smallest real quorum, so the counting rule is
/// exercised without pretending a single approval satisfies two seats.
pub fn governance_seed(steward: &Identity) -> GovernanceSeed {
    governance_seed_at(steward, "https://hub.example")
}

/// A one-of-one governance genesis whose payload names `active_hub` as its
/// Active Hub (RFC 001 §4). The Space id is derived from the signed bytes, so
/// two different `active_hub` URLs are two different Spaces, as they must be.
pub fn governance_seed_at(steward: &Identity, active_hub: &str) -> GovernanceSeed {
    governance_seed_with_visibility_at(steward, SpaceVisibility::PublicSigned, active_hub)
}

pub fn governance_seed_with_visibility(
    steward: &Identity,
    visibility: SpaceVisibility,
) -> GovernanceSeed {
    governance_seed_with_visibility_at(steward, visibility, "https://hub.example")
}

pub fn governance_seed_with_visibility_at(
    steward: &Identity,
    visibility: SpaceVisibility,
    active_hub: &str,
) -> GovernanceSeed {
    let payload = NodePayload::Governance(GovernancePayload {
        visibility,
        steward_threshold: 1,
        stewards: vec![steward.id()],
        active_hubs: vec![active_hub.to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let mut node = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            // The all-zero sentinel (RFC 002 §4): the genesis node is not a DAG
            // node of the space it defines.
            space_id: SpaceId([0; 32]),
            author: steward.id(),
            parents: vec![],
            device_seq: super::DEVICE_SEQ,
            // A governance node is stamped at the Hub's admission window, not
            // the fixture epoch: authority is judged at admission time.
            authored_at_ms: super::T0 + 100,
            kind: NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x77; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid governance node");
    node.envelope.signature = steward.sign_node(&node.envelope);
    let id = node_id(&node.envelope);
    let space = SpaceId(id.0);

    let mut approval = GovernanceApproval {
        governance_node: id,
        steward: steward.id(),
        device_seq: super::DEVICE_SEQ,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = super::sign(&steward.device, &approval);
    GovernanceSeed {
        space,
        genesis: id,
        nodes: vec![node],
        approvals: vec![SignedRecord::GovernanceApproval { approval }],
        head: None,
    }
}

/// A signed `GovernanceApproval` by `steward`'s device over `governance_node`
/// (RFC 002 §4: an approval signs the exact `NodeId` under
/// `passband:v1:governance`).
pub fn approval_by(steward: &Identity, governance_node: NodeId) -> SignedRecord {
    let mut approval = GovernanceApproval {
        governance_node,
        steward: steward.id(),
        device_seq: super::DEVICE_SEQ,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = super::sign(&steward.device, &approval);
    SignedRecord::GovernanceApproval { approval }
}

/// A genesis governance node over an arbitrary keyset (`stewards` at
/// `threshold`), approved by every listed steward.
///
/// The single-steward [`governance_seed`] covers the common case; this one lets a
/// test build a real steward rotation, where the successor's prior keyset is a
/// 2-of-2 and the node after it is judged against the successor's 1-of-1 — the
/// case that proves a guest actually *derives* each prior keyset rather than
/// reusing the genesis one.
pub fn governance_genesis(stewards: &[&Identity], threshold: u8) -> GovernanceSeed {
    let author = stewards[0];
    let payload = NodePayload::Governance(GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: threshold,
        stewards: stewards.iter().map(|steward| steward.id()).collect(),
        active_hubs: vec!["https://hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let mut node = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: SpaceId([0; 32]),
            author: author.id(),
            parents: vec![],
            device_seq: super::DEVICE_SEQ,
            authored_at_ms: super::T0 + 100,
            kind: NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [0x77; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid governance node");
    node.envelope.signature = author.sign_node(&node.envelope);
    let id = node_id(&node.envelope);
    GovernanceSeed {
        space: SpaceId(id.0),
        genesis: id,
        nodes: vec![node],
        approvals: stewards
            .iter()
            .map(|steward| approval_by(steward, id))
            .collect(),
        head: None,
    }
}

/// The inputs to one [`governance_link`].
pub struct GovernanceLink<'a> {
    /// The steward who authors (and signs) the node.
    pub author: &'a Identity,
    /// The Space the node is signed in.
    pub space: SpaceId,
    /// The node this one supersedes.
    pub parent: NodeId,
    /// The keyset the node's payload seats (the keyset its successor inherits).
    pub stewards: &'a [&'a Identity],
    /// The threshold the node's payload sets.
    pub threshold: u8,
    /// A per-link nonce so two links never collide.
    pub nonce: u8,
    /// The Active Hub URL the payload names.
    pub active_hub: &'a str,
    /// The stewards whose detached approvals consent to this node.
    pub approvers: &'a [&'a Identity],
}

/// One governance node in `space` parented on `parent`, carrying `stewards` at
/// `threshold` as the keyset it would hand to its successor, and approved by
/// `approvers` (who must satisfy the **prior** keyset, RFC 002 §4).
pub fn governance_link(link: GovernanceLink<'_>) -> (WireNode, Vec<SignedRecord>) {
    let payload = NodePayload::Governance(GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: link.threshold,
        stewards: link.stewards.iter().map(|steward| steward.id()).collect(),
        active_hubs: vec![link.active_hub.to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    });
    let mut node = wire_node(
        Node {
            version: PROTOCOL_VERSION,
            space_id: link.space,
            author: link.author.id(),
            parents: vec![link.parent],
            device_seq: super::DEVICE_SEQ,
            authored_at_ms: super::T0 + 200,
            kind: NodeKind::Governance,
            target: None,
            payload_digest: [0; 32],
            payload_len: 0,
            client_nonce: [link.nonce; 16],
            signature: Signature::Ed25519([0; 64]),
        },
        &payload,
    )
    .expect("valid governance node");
    node.envelope.signature = link.author.sign_node(&node.envelope);
    let id = node_id(&node.envelope);
    (
        node,
        link.approvers
            .iter()
            .map(|steward| approval_by(steward, id))
            .collect(),
    )
}

/// A successor governance node in `space`, parented on `genesis`, approved by the
/// same steward.
///
/// The node itself is judged against the **genesis** keyset (RFC 002 §4), which is
/// what makes the walk meaningful: the keyset that authorizes a rotation is the one
/// it replaces.
pub fn governance_successor(
    steward: &Identity,
    genesis: &GovernanceSeed,
) -> (WireNode, SignedRecord) {
    governance_successor_at(steward, genesis, "https://hub2.example")
}

/// A successor governance node in `genesis.space` that names `active_hub` as
/// the Active Hub, parented on the genesis and approved by the same steward.
///
/// The Active Hub URL is the field that changes on a failover, so a test picks
/// which Hub the successor names: its own address, or a promoted Hub's.
pub fn governance_successor_at(
    steward: &Identity,
    genesis: &GovernanceSeed,
    active_hub: &str,
) -> (WireNode, SignedRecord) {
    let (node, mut approvals) = governance_link(GovernanceLink {
        author: steward,
        space: genesis.space,
        parent: genesis.genesis,
        stewards: &[steward],
        threshold: 1,
        nonce: 0x78,
        active_hub,
        approvers: &[steward],
    });
    (node, approvals.remove(0))
}

/// A verifier whose device table is the union of these replayed key logs.
///
/// This is what a production Hub holds after a seed (`store.device_table()`),
/// in memory, so a fixture can assert admission without a database round trip.
pub struct LogVerifier {
    pub states: Vec<IdentityState>,
}

impl LogVerifier {
    pub fn new(states: Vec<IdentityState>) -> Self {
        Self { states }
    }
}

impl SignatureVerifier for LogVerifier {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool {
        let Some(state) = self
            .states
            .iter()
            .find(|state| state.principal_id() == principal)
        else {
            return false;
        };
        let Some(device) = passband_crypto::DeviceResolver::device(state, &principal, device_seq)
        else {
            return false;
        };
        let Some(context) = std::str::from_utf8(context)
            .ok()
            .and_then(SignatureContext::from_wire)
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

impl DeviceResolver for LogVerifier {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        self.states
            .iter()
            .find(|state| state.principal_id() == *principal)
            .and_then(|state| DeviceResolver::device(state, principal, device_seq))
    }
}

impl std::ops::Deref for LogVerifier {
    type Target = [IdentityState];

    fn deref(&self) -> &Self::Target {
        &self.states
    }
}

/// One replayed identity as a `DeviceResolver`, which is what
/// `GrantBook::admit` needs to check a grant's issuer device.
pub fn device_resolver(state: &IdentityState) -> LogVerifier {
    LogVerifier::new(vec![state.clone()])
}

/// Re-signs a log's second entry with the wrong key, leaving the genesis entry
/// genuine: the shape of the "trust the prefix" attack a whole-log replay must
/// refuse.
pub fn forge_second_entry(log: &mut PrincipalKeyLog, wrong: &SigningKey) {
    let mut entries = log.entries().to_vec();
    let entry = &mut entries[1];
    let digest = entry.signing_digest();
    entry.signature = Signature::Ed25519(
        wrong
            .sign(&signing_message(SignatureContext::KeyLog, &digest))
            .to_bytes(),
    );
    *log = PrincipalKeyLog::new(entries).expect("the chain links are untouched");
}

/// Re-declared so the fixture can build a `DeviceRecord` for assertions.
pub fn device_of(state: &IdentityState) -> Option<DeviceRecord> {
    passband_crypto::DeviceResolver::device(state, &state.principal_id(), super::DEVICE_SEQ)
}

/// No node authorship is known: the `Edit`/`Redact` rule then defers to the
/// generic capability, which is the right answer for an object whose target the
/// Hub does not hold.
#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyAuthors;

impl TargetAuthor for EmptyAuthors {
    fn author_of(&self, _space: SpaceId, _node: NodeId) -> Option<PrincipalId> {
        None
    }
}
