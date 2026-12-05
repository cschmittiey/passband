//! Shared construction kit for the conformance/property suite.
//!
//! Every helper here builds a **real** record with **real** keys and signs it
//! through the same `SignedObject` preimage the production code uses, so a test
//! that passes proves the wire contract holds rather than that a stub was
//! called. Signing goes through `ed25519_consensus` / `ml_dsa` directly (both are
//! dev-dependencies), never through a `passband-crypto` entry point, so the
//! verifier is exercised against an independent signer.
//!
//! Two rules the whole suite relies on:
//!
//! - **Deterministic.** Every key is derived from a fixed seed byte and every
//!   timestamp is a literal, so nothing here reads the clock or unseeded
//!   randomness.
//! - **No test-only back doors.** Nothing in `passband-crypto` knows this module
//!   exists; the crate's public API is the only surface used to verify.

#![allow(dead_code)]

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use passband_crypto::{CryptoError, Signer, verify_signed_object};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, DelegatedAction, DelegationCert, DelegationId,
    DelegationRevoke, GovernanceApproval, GrantId, HandleClaim, KeyLogEntry, KeyLogOp,
    MlDsa65PublicKey, NamingOpKind, Node, NodeId, NodeKind, PrincipalId, ProposedActionKind,
    RootPubKeys, Signature, SignatureContext, SignedNamingOp, SignedObject, SpaceId, TopicId,
    canonical_cbor, next_rotation_digest, payload_digest, signing_message,
};

/// Every ID a fixture needs is a byte pattern, so a field can be varied by
/// flipping one byte of it.
pub fn principal(byte: u8) -> PrincipalId {
    PrincipalId::from_bytes([byte; 32])
}

pub fn space(byte: u8) -> SpaceId {
    SpaceId::from_bytes([byte; 32])
}

pub fn node_id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

/// A canonical UUIDv7 `TopicId` (RFC 001 §3.1). Byte 6 carries the version nibble,
/// so a plain `[byte; 16]` would decode as a v4 UUID and be refused.
pub fn topic(byte: u8) -> TopicId {
    let mut bytes = [byte; 16];
    bytes[6] = 0x70 | (byte & 0x0f);
    bytes[8] = 0x80 | (byte & 0x3f);
    TopicId::from_bytes(bytes)
}

/// A hybrid root key pair: Ed25519 plus ML-DSA-65 (RFC 002 §2.5.3).
pub struct Keys {
    ed: SigningKey,
    #[cfg(feature = "ml-dsa")]
    ml: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl Keys {
    /// Key pairs derived from one seed byte, so a fixture is reproducible from a
    /// single number.
    pub fn from_seed(seed: u8) -> Self {
        Self {
            ed: SigningKey::from([seed; 32]),
            #[cfg(feature = "ml-dsa")]
            ml: ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed; 32].into()),
        }
    }

    pub fn ed25519_public(&self) -> [u8; 32] {
        self.ed.verification_key().to_bytes()
    }

    #[cfg(feature = "ml-dsa")]
    pub fn ml_dsa_public(&self) -> Vec<u8> {
        use ml_dsa::Keypair as _;
        self.ml.verifying_key().encode().to_vec()
    }

    pub fn root_public(&self) -> RootPubKeys {
        RootPubKeys {
            ed25519: ByteArray::from(self.ed25519_public()),
            ml_dsa_65: {
                #[cfg(feature = "ml-dsa")]
                {
                    MlDsa65PublicKey::new(self.ml_dsa_public())
                        .expect("ML-DSA-65 verifying keys are 1952 bytes")
                }
                #[cfg(not(feature = "ml-dsa"))]
                {
                    MlDsa65PublicKey::new(vec![0x5a; passband_proto::ML_DSA_65_PUBLIC_KEY_LEN])
                        .expect("1952-byte placeholder root key")
                }
            },
        }
    }

    /// The resolved public keys of this signer, in the shape the verifier takes.
    pub fn signer(&self) -> Signer {
        Signer {
            ed25519: self.ed25519_public(),
            ml_dsa_65: {
                #[cfg(feature = "ml-dsa")]
                {
                    Some(self.ml_dsa_public())
                }
                #[cfg(not(feature = "ml-dsa"))]
                {
                    None
                }
            },
        }
    }

    /// An Ed25519-only signature over any signed object's own preimage and
    /// context (RFC 002 §2.4: the message is `ctx || d`).
    pub fn sign_ed25519<T: SignedObject + ?Sized>(&self, object: &T) -> Signature {
        let message = signing_message(T::CONTEXT, &object.signing_digest());
        Signature::Ed25519(self.ed.sign(&message).to_bytes())
    }

    /// A hybrid signature over any signed object: Ed25519 over `ctx || d`, ML-DSA-65
    /// over `d` with `ctx` as the FIPS 204 context.
    #[cfg(feature = "ml-dsa")]
    pub fn sign_hybrid<T: SignedObject + ?Sized>(&self, object: &T) -> Signature {
        let digest = object.signing_digest();
        let context = T::CONTEXT;
        Signature::Hybrid {
            ed25519: self.ed.sign(&signing_message(context, &digest)).to_bytes(),
            ml_dsa_65: self
                .ml
                .expanded_key()
                .sign_deterministic(&digest, context.as_str().as_bytes())
                .expect("FIPS 204 context is under 255 bytes")
                .encode()
                .to_vec(),
        }
    }

    /// A structurally valid hybrid signature that never verifies, for records the
    /// key-log replay path only inspects for scheme.
    pub fn filler_hybrid() -> Signature {
        Signature::Hybrid {
            ed25519: [0x0c; 64],
            ml_dsa_65: vec![0x0d; passband_proto::ML_DSA_65_SIGNATURE_LEN],
        }
    }
}

/// Asserts a record verifies under its own context and key, and returns the
/// digest it was checked over so a caller can compare mutation effects.
#[track_caller]
pub fn assert_verifies<T: SignedObject + ?Sized>(
    keys: &Keys,
    object: &T,
    signature: &Signature,
) -> [u8; 32] {
    let digest = object.signing_digest();
    verify_signed_object(&keys.signer(), object, signature)
        .unwrap_or_else(|error| panic!("{} must verify: {error:?}", std::any::type_name::<T>()));
    digest
}

/// Asserts a record is refused, and that the refusal is a signature failure
/// rather than a "cannot check" (which would make the test vacuous on a build
/// without the PQ half).
#[track_caller]
pub fn assert_rejected<T: SignedObject + ?Sized>(
    keys: &Keys,
    object: &T,
    signature: &Signature,
    why: &str,
) {
    match verify_signed_object(&keys.signer(), object, signature) {
        Ok(()) => panic!("{why}: verification must fail but it passed"),
        Err(CryptoError::MlDsaUnsupported) | Err(CryptoError::MissingMlDsa65Key) => {
            // "Cannot check" is not "forged"; a mutation sweep must not pass on it.
            if cfg!(feature = "ml-dsa") {
                panic!(
                    "{why}: verification was not attempted ({:?})",
                    "pq half missing"
                );
            }
        },
        Err(_) => {},
    }
}

// ---------------------------------------------------------------------------
// Record builders. Each returns an *unsigned* record plus the signature helper
// the caller needs; ids/digests are already correct so `validate()` passes.
// ---------------------------------------------------------------------------

/// A `Message` node addressed to a real payload, with no parents.
pub fn base_node() -> Node {
    let payload = canonical_cbor(&"hello from jade");
    Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: space(0x0a),
        parents: vec![node_id(0x22)],
        author: principal(0x68),
        device_seq: 1,
        authored_at_ms: 1_760_000_000_010,
        kind: NodeKind::Message,
        target: None,
        payload_digest: payload_digest(&payload),
        payload_len: u32::try_from(payload.len()).expect("short payload"),
        client_nonce: [0x33; 16],
        signature: Signature::Ed25519([0; 64]),
    }
}

/// A signed node: the record plus its signature.
pub fn signed_node(keys: &Keys) -> (Node, Signature) {
    let mut node = base_node();
    node.signature = keys.sign_ed25519(&node);
    let signature = node.signature.clone();
    (node, signature)
}

/// A genesis entry committing to `standby` as the next root.
pub fn genesis_entry(keys: &Keys, standby: &RootPubKeys, created_at_ms: i64) -> KeyLogEntry {
    let mut entry = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: keys.root_public(),
            next_rotation_digest: ByteArray::from(next_rotation_digest(standby)),
            kind: passband_proto::PrincipalKind::Human,
            created_at_ms,
        },
        signature: Keys::filler_hybrid(),
    };
    entry.signature = sign_entry(keys, &entry);
    entry
}

/// A `DeviceCertIssue` linked to `previous`.
pub fn device_issue_entry(
    keys: &Keys,
    previous: &KeyLogEntry,
    device_seq: u32,
    device: &Keys,
    expires_at_ms: i64,
) -> KeyLogEntry {
    let mut entry = KeyLogEntry {
        log_seq: previous.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
        op: KeyLogOp::DeviceCertIssue {
            device_seq,
            device_ed25519: ByteArray::from(device.ed25519_public()),
            device_ml_dsa_65: None,
            expires_at_ms,
        },
        signature: Keys::filler_hybrid(),
    };
    entry.signature = sign_entry(keys, &entry);
    entry
}

/// A `DeviceCertRevoke` linked to `previous`.
pub fn device_revoke_entry(
    keys: &Keys,
    previous: &KeyLogEntry,
    device_seq: u32,
    revoked_at_ms: i64,
) -> KeyLogEntry {
    let mut entry = KeyLogEntry {
        log_seq: previous.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
        op: KeyLogOp::DeviceCertRevoke {
            device_seq,
            revoked_at_ms,
        },
        signature: Keys::filler_hybrid(),
    };
    entry.signature = sign_entry(keys, &entry);
    entry
}

/// A `RootRotate` linked to `previous`, revealing `next` and committing to
/// `standby`.
pub fn root_rotate_entry(
    next: &Keys,
    previous: &KeyLogEntry,
    standby: &RootPubKeys,
    rotated_at_ms: i64,
) -> KeyLogEntry {
    let mut entry = KeyLogEntry {
        log_seq: previous.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(previous.entry_digest())),
        op: KeyLogOp::RootRotate {
            new_root_pubkeys: next.root_public(),
            next_rotation_digest: ByteArray::from(next_rotation_digest(standby)),
            rotated_at_ms,
        },
        signature: Keys::filler_hybrid(),
    };
    entry.signature = sign_entry(next, &entry);
    entry
}

/// Signs a key-log entry with a hybrid signature (RFC 002 §2.5.3 requires one).
fn sign_entry(keys: &Keys, entry: &KeyLogEntry) -> Signature {
    #[cfg(feature = "ml-dsa")]
    {
        keys.sign_hybrid(entry)
    }
    #[cfg(not(feature = "ml-dsa"))]
    {
        // Without the PQ half a real hybrid signature cannot be produced; replay
        // only inspects the scheme, so structural filler is enough there.
        let _ = (keys, entry);
        Keys::filler_hybrid()
    }
}

/// A handle claim listing one canonical handle, signed by the root.
pub fn handle_claim(keys: &Keys, claim_seq: u64) -> HandleClaim {
    let mut claim = HandleClaim {
        principal: principal(0x68),
        claim_seq,
        handles: vec!["jade.example".to_owned()],
        issued_at_ms: 1_760_000_000_360,
        signature: Keys::filler_hybrid(),
    };
    claim.signature = {
        #[cfg(feature = "ml-dsa")]
        {
            keys.sign_hybrid(&claim)
        }
        #[cfg(not(feature = "ml-dsa"))]
        {
            // `HandleClaim::validate` refuses a non-hybrid signature, so a claim
            // that must survive a decode round-trip needs one structurally.
            let _ = keys;
            Keys::filler_hybrid()
        }
    };
    claim
}

/// An operator attestation naming an agent and its metadata digest.
pub fn operator_attestation(keys: &Keys) -> passband_proto::OperatorAttestation {
    let mut attestation = passband_proto::OperatorAttestation {
        agent: principal(0xf0),
        operator: principal(0x68),
        operator_device_seq: 1,
        metadata_digest: ByteArray::from([0x4d; 32]),
        issued_at_ms: 1_760_000_000_400,
        signature: Signature::Ed25519([0; 64]),
    };
    attestation.signature = keys.sign_ed25519(&attestation);
    attestation
}

/// A steward ballot over a governance node.
pub fn governance_approval(keys: &Keys) -> GovernanceApproval {
    let mut approval = GovernanceApproval {
        governance_node: node_id(0x77),
        steward: principal(0x68),
        device_seq: 1,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = keys.sign_ed25519(&approval);
    approval
}

/// A delegation certificate from `keys`' principal to `delegate`, in `space`.
pub fn delegation_cert(keys: &Keys, delegate: PrincipalId, issued_at_ms: i64) -> DelegationCert {
    let mut cert = DelegationCert {
        cert_id: DelegationId::from_bytes([0; 32]),
        delegator: principal(0x68),
        delegator_device_seq: 1,
        delegate,
        space_scope: Some(space(0x0a)),
        allowed_actions: [DelegatedAction::Propose {
            action_kind: ProposedActionKind::NameTopic,
        }]
        .into_iter()
        .collect(),
        issued_at_ms,
        expires_at_ms: issued_at_ms + 100,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    cert.cert_id = DelegationId::from_bytes(cert.compute_cert_id());
    cert.delegator_signature = keys.sign_ed25519(&cert);
    cert
}

/// A signed revocation of `cert`.
pub fn delegation_revoke(keys: &Keys, cert: &DelegationCert) -> DelegationRevoke {
    let mut revoke = DelegationRevoke {
        cert_id: cert.cert_id,
        delegator: cert.delegator,
        delegator_device_seq: cert.delegator_device_seq,
        revoked_at_ms: cert.issued_at_ms + 10,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = keys.sign_ed25519(&revoke);
    revoke
}

/// A capability grant of one capability over one space.
pub fn capability_grant(keys: &Keys) -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId::from_bytes([0; 32]),
        subject: principal(0x99),
        scope: CapabilityScope::Space { id: space(0x0a) },
        capabilities: [Capability::Post].into_iter().collect(),
        issued_by: principal(0x68),
        issuer_device_seq: 1,
        issued_at_ms: 1_760_000_000_500,
        expires_at_ms: None,
        signature: Signature::Ed25519([0; 64]),
    };
    grant.grant_id = GrantId::from_bytes(grant.compute_grant_id());
    grant.signature = keys.sign_ed25519(&grant);
    grant
}

/// A signed Layer 2 naming operation (`Rename`, so no UUIDv7 rule applies).
pub fn naming_op(keys: &Keys) -> SignedNamingOp {
    let mut op = SignedNamingOp {
        op_id: ByteArray::from([0; 32]),
        space_id: space(0x0a),
        actor: principal(0x68),
        device_seq: 1,
        prev_op_id: None,
        authored_at_ms: 1_760_000_000_600,
        op: NamingOpKind::Rename {
            topic_id: topic(0x55),
            slug: "renamed".to_owned(),
        },
        proposal_ref: None,
        signature: Signature::Ed25519([0; 64]),
    };
    op.op_id = ByteArray::from(op.compute_op_id());
    op.signature = keys.sign_ed25519(&op);
    op
}

/// A `KeyLogEntry` whose signature is real and hybrid, for the sweep.
#[cfg(feature = "ml-dsa")]
pub fn signed_keylog_entry(keys: &Keys) -> KeyLogEntry {
    genesis_entry(keys, &keys.root_public(), 1_760_000_000_000)
}

/// The context every signed type is verified under, for the cross-context case.
pub const OTHER_CONTEXTS: [SignatureContext; 4] = [
    SignatureContext::Node,
    SignatureContext::DelegationCert,
    SignatureContext::Governance,
    SignatureContext::HandleClaim,
];
