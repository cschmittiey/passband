//! Shared fixtures for the delegation, agent, and governance tests.
//!
//! Everything here is real: real Ed25519 key pairs, real `KeyLogEntry` chains
//! replayed by [`replay_key_log`], real signatures minted over the preimages
//! `passband-proto` produces. A test that passes therefore proves the production
//! path works, not that a mock was called.
//!
//! The one thing a fixture does **not** do is sign correctly by accident: every
//! signing helper takes the digest and context from the record type, so a test
//! that wants a wrong-signer or wrong-context case has to ask for it explicitly
//! (`sign_with` / `sign_in`).

#![allow(dead_code)]

use std::collections::BTreeMap;

use minicbor::bytes::ByteArray;
use passband_crypto::{
    AgentBadge, AgentMetadata, CryptoError, DelegatedAction, DelegationCert, DelegationId,
    DelegationRevoke, DeviceRecord, DeviceResolver, GovernanceApproval, GovernancePayload,
    IdentityState, KeyLogEntry, KeyLogOp, MlDsa65PublicKey, Node, NodeKind, PrincipalId,
    PrincipalKeyLog, PrincipalKind, ProposedActionKind, RootPubKeys, Signature, SignatureContext,
    SignedObject, Signer, SpaceId, replay_key_log, root_commitment, signing_message,
};
use passband_proto::{RuntimeKind, SpaceVisibility, canonical_cbor, node_id};

const ML_DSA_PK_LEN: usize = 1952;

/// A principal with one hybrid root key pair, one certified device, and the
/// replayed identity a verifier would hold.
pub struct Principal {
    pub id: PrincipalId,
    pub kind: PrincipalKind,
    pub state: IdentityState,
    pub log: PrincipalKeyLog,
    /// The device key that signs this principal's records.
    device: ed25519_consensus::SigningKey,
    pub device_seq: u32,
    /// A second certified device (`device_seq + 1`), for the multi-device cases.
    second_device: ed25519_consensus::SigningKey,
    root: MockRoot,
}

/// A real hybrid root key pair. Replay authenticates every key-log entry
/// (RFC 002 §2.5.3), so both halves sign for real; that is why the policy suites
/// need the `ml-dsa` feature.
struct MockRoot {
    ed25519: ed25519_consensus::SigningKey,
    ml_dsa: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    ml_dsa_65: Vec<u8>,
}

impl MockRoot {
    fn from_seed(seed: u8) -> Self {
        use ml_dsa::Keypair as _;
        let ml_dsa =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(2); 32].into());
        let ml_dsa_65 = ml_dsa.verifying_key().encode().to_vec();
        Self {
            ed25519: ed25519_consensus::SigningKey::from(
                [seed.wrapping_mul(3).wrapping_add(1); 32],
            ),
            ml_dsa,
            ml_dsa_65,
        }
    }

    /// Signs a key-log entry: Ed25519 over `ctx || d`, ML-DSA-65 over `d` with
    /// `ctx` as the FIPS 204 context (RFC 002 §2.5.1).
    fn sign_entry(&self, entry: &KeyLogEntry) -> Signature {
        let digest = entry.signing_digest();
        let context = SignatureContext::KeyLog;
        Signature::Hybrid {
            ed25519: self
                .ed25519
                .sign(&signing_message(context, &digest))
                .to_bytes(),
            ml_dsa_65: self
                .ml_dsa
                .expanded_key()
                .sign_deterministic(&digest, context.as_str().as_bytes())
                .expect("FIPS 204 context is under 255 bytes")
                .encode()
                .to_vec(),
        }
    }
}

impl Principal {
    /// A human principal.
    pub fn human(seed: u8) -> Self {
        Self::new(seed, PrincipalKind::Human)
    }

    /// An agent principal operated by `operator`.
    pub fn agent(seed: u8, operator: PrincipalId, badge: &str) -> Self {
        Self::new(
            seed,
            PrincipalKind::Agent(Box::new(AgentMetadata {
                operator,
                display_badge: AgentBadge {
                    label: badge.to_owned(),
                    model_hint: None,
                },
                runtime_kind: RuntimeKind::McpBridge,
                capabilities_requested: [passband_proto::Capability::Propose].into(),
            })),
        )
    }

    fn new(seed: u8, kind: PrincipalKind) -> Self {
        let root = MockRoot::from_seed(seed);
        let device =
            ed25519_consensus::SigningKey::from([seed.wrapping_mul(7).wrapping_add(5); 32]);
        let device_seq = 1;

        let genesis = genesis_entry(&root, kind.clone(), 1_600_000_000_000);

        // Inside `log_seq` 1: certify the device. Its `device_ed25519` must be
        // the device key's public half so signatures verify.
        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(ByteArray::from(genesis.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq,
                device_ed25519: ByteArray::from(device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: 9_000_000_000_000,
            },
            signature: hybrid_signature(seed),
        };
        // Issued by the active root, the genesis root (RFC 002 §2.5.3).
        issue.signature = root.sign_entry(&issue);

        // A second device, so a steward can approve from two keys (RFC 002 §4:
        // distinctness is never on devices or signature bytes).
        let second_device =
            ed25519_consensus::SigningKey::from([seed.wrapping_mul(11).wrapping_add(13); 32]);
        let mut issue_second = KeyLogEntry {
            log_seq: 2,
            prev_entry_hash: Some(ByteArray::from(issue.entry_digest())),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: device_seq + 1,
                device_ed25519: ByteArray::from(second_device.verification_key().to_bytes()),
                device_ml_dsa_65: None,
                expires_at_ms: 9_000_000_000_000,
            },
            signature: hybrid_signature(seed),
        };
        issue_second.signature = root.sign_entry(&issue_second);

        let log = PrincipalKeyLog::new(vec![genesis, issue, issue_second])
            .expect("fixture log is well-formed");
        let state = replay_key_log(&log).expect("fixture log replays");

        Self {
            id: state.principal_id(),
            kind,
            state,
            log,
            device,
            device_seq,
            second_device,
            root,
        }
    }

    /// A steward approval for `node` signed by this principal's **second**
    /// device: same `PrincipalId`, different key, different signature bytes.
    pub fn ballot_from_second_device(&self, node: &Node) -> GovernanceApproval {
        let mut approval = GovernanceApproval {
            governance_node: node_id(node),
            steward: self.id,
            device_seq: self.device_seq + 1,
            signature: Signature::Ed25519([0; 64]),
        };
        let message = signing_message(SignatureContext::Governance, &approval.signing_digest());
        approval.signature = Signature::Ed25519(self.second_device.sign(&message).to_bytes());
        approval
    }

    /// The principal's root keys, for tests that rotate them.
    pub fn root_keys(&self) -> RootPubKeys {
        RootPubKeys {
            ed25519: ByteArray::from(self.root.ed25519.verification_key().to_bytes()),
            ml_dsa_65: MlDsa65PublicKey::new(self.root.ml_dsa_65.clone()).expect("1952-byte key"),
        }
    }

    /// Signs `digest` under `context` with the certified device key.
    pub fn sign(&self, context: SignatureContext, digest: &[u8; 32]) -> Signature {
        let message = signing_message(context, digest);
        Signature::Ed25519(self.device.sign(&message).to_bytes())
    }

    /// Signs the record type's own digest under its own pinned context.
    pub fn sign_object<T: passband_proto::SignedObject>(&self, object: &T) -> Signature {
        self.sign(T::CONTEXT, &object.signing_digest())
    }

    /// Signs a different principal's record — the wrong-signer case.
    pub fn sign_foreign<T: passband_proto::SignedObject>(&self, object: &T) -> Signature {
        self.sign(T::CONTEXT, &object.signing_digest())
    }

    /// Signs under the *right* digest but the wrong context — the cross-context
    /// case `REQ-CRY-08` covers.
    pub fn sign_wrong_context(&self, object: &DelegationCert) -> Signature {
        self.sign(SignatureContext::Node, &object.signing_digest())
    }

    /// The device's public key, for asserting which key signed.
    pub fn device_key(&self) -> [u8; 32] {
        self.device.verification_key().to_bytes()
    }

    pub fn device_record(&self) -> DeviceRecord {
        DeviceRecord {
            principal: self.id,
            device_seq: self.device_seq,
            signer: Signer {
                ed25519: self.device.verification_key().to_bytes(),
                ml_dsa_65: None,
            },
            expires_at_ms: 9_000_000_000_000,
            revoked_at_ms: None,
        }
    }

    /// A single-principal resolver over this fixture (the device is certified).
    pub fn resolver(&self) -> OnePrincipal {
        OnePrincipal {
            principal: self.id,
            device: self.device_record(),
        }
    }

    /// Signs a governance node with this principal's device.
    pub fn sign_node(&self, node: &mut Node) {
        node.signature = self.sign_object(node);
    }

    /// An unsigned governance node authored by this principal.
    pub fn governance_node(&self, at_ms: i64, space: SpaceId) -> Node {
        let payload = canonical_cbor(&GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: 2,
            stewards: vec![self.id],
            active_hubs: vec!["hub.example".to_owned()],
            mirror_hubs: vec![],
            forked_from: None,
        });
        governed_node(self.id, self.device_seq, at_ms, space, &payload)
    }
}

/// Builds a governance node over an arbitrary payload.
pub fn governed_node(
    author: PrincipalId,
    device_seq: u32,
    at_ms: i64,
    space: SpaceId,
    payload: &[u8],
) -> Node {
    Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: space,
        parents: vec![],
        author,
        device_seq,
        authored_at_ms: at_ms,
        kind: NodeKind::Governance,
        target: None,
        payload_digest: passband_proto::payload_digest(payload),
        payload_len: u32::try_from(payload.len()).expect("payload fits"),
        client_nonce: [0x5a; 16],
        signature: Signature::Ed25519([0; 64]),
    }
}

fn genesis_entry(root: &MockRoot, kind: PrincipalKind, created_at_ms: i64) -> KeyLogEntry {
    let root_keys = RootPubKeys {
        ed25519: ByteArray::from(root.ed25519.verification_key().to_bytes()),
        ml_dsa_65: MlDsa65PublicKey::new(root.ml_dsa_65.clone()).expect("1952-byte key"),
    };
    let mut entry = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root_keys.clone(),
            next_rotation_digest: ByteArray::from(root_commitment(&root_keys)),
            kind,
            created_at_ms,
        },
        signature: hybrid_signature(0),
    };
    // Genesis is signed by its own root keys (RFC 002 §2.5.3).
    entry.signature = root.sign_entry(&entry);
    entry
}

/// Structurally valid placeholder, replaced by a real signature before use.
fn hybrid_signature(seed: u8) -> Signature {
    Signature::Hybrid {
        ed25519: [seed.wrapping_add(9); 64],
        ml_dsa_65: vec![seed.wrapping_add(11); 3309],
    }
}

/// A resolver holding exactly one principal's certified device.
pub struct OnePrincipal {
    principal: PrincipalId,
    device: DeviceRecord,
}

impl DeviceResolver for OnePrincipal {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        if *principal == self.principal && device_seq == self.device.device_seq {
            Some(self.device.clone())
        } else {
            None
        }
    }
}

impl OnePrincipal {
    /// Moves the certificate's expiry, so a test can prove a device that expired
    /// before the record is refused.
    pub fn expiring_at(mut self, expires_at_ms: i64) -> Self {
        self.device.expires_at_ms = expires_at_ms;
        self
    }

    /// Attaches a revocation mark at `revoked_at_ms`.
    pub fn revoked_at(mut self, revoked_at_ms: i64) -> Self {
        self.device.revoked_at_ms = Some(revoked_at_ms);
        self
    }
}

/// A multi-principal [`IdentityLookup`] over replayed identities.
#[derive(Default)]
pub struct Directory {
    states: BTreeMap<PrincipalId, IdentityState>,
}

impl Directory {
    pub fn new(principals: &[&Principal]) -> Self {
        let mut directory = Self::default();
        for principal in principals {
            directory.add(principal);
        }
        directory
    }

    pub fn add(&mut self, principal: &Principal) {
        self.states.insert(principal.id, principal.state.clone());
    }

    /// The device resolver the signature paths want.
    pub fn resolver(&self) -> passband_crypto::KeyLogResolver<'_> {
        passband_crypto::KeyLogResolver(self)
    }
}

impl passband_crypto::IdentityLookup for Directory {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.states.get(principal)
    }
}

/// An [`AdmissionView`] that admits everything predating a revocation: the
/// "ordered stream held the record before the revoke" case of RFC 002 §2.5.4
/// rule 2. Production code gets this from a real stream; tests need the branch.
pub struct EverythingAdmitted;

impl passband_crypto::AdmissionView for EverythingAdmitted {
    fn admitted_before_revocation(
        &self,
        _principal: &PrincipalId,
        _device_seq: u32,
        _authored_at_ms: i64,
    ) -> bool {
        true
    }
}

// ---------------------------------------------------------------------------
// Delegation helpers
// ---------------------------------------------------------------------------

/// A delegation certificate description, before signing.
#[derive(Debug, Clone)]
pub struct CertSpec {
    pub delegator: PrincipalId,
    pub delegator_device_seq: u32,
    pub delegate: PrincipalId,
    pub space_scope: Option<SpaceId>,
    pub allowed_actions: Vec<DelegatedAction>,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

impl CertSpec {
    /// A certificate from `delegator` to `delegate` for one proposed-action kind.
    pub fn new(
        delegator: &Principal,
        delegate: &Principal,
        action: ProposedActionKind,
        issued_at_ms: i64,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            delegator: delegator.id,
            delegator_device_seq: delegator.device_seq,
            delegate: delegate.id,
            space_scope: None,
            allowed_actions: vec![DelegatedAction::Propose {
                action_kind: action,
            }],
            issued_at_ms,
            expires_at_ms,
        }
    }

    pub fn scoped_to(mut self, space: SpaceId) -> Self {
        self.space_scope = Some(space);
        self
    }

    pub fn allowing(mut self, action: ProposedActionKind) -> Self {
        let entry = DelegatedAction::Propose {
            action_kind: action,
        };
        if !self.allowed_actions.contains(&entry) {
            self.allowed_actions.push(entry);
            // `allowed_actions` is a `SortedSet` on the wire and must be strictly
            // ascending by `action_kind`; `SortedSet` is a `BTreeSet`, so order
            // is restored on encode.
        }
        self
    }

    /// The unsigned certificate, with `cert_id` already correct.
    pub fn build(&self) -> DelegationCert {
        let mut cert = DelegationCert {
            cert_id: DelegationId::from_bytes([0; 32]),
            delegator: self.delegator,
            delegator_device_seq: self.delegator_device_seq,
            delegate: self.delegate,
            space_scope: self.space_scope,
            allowed_actions: self.allowed_actions.iter().copied().collect(),
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            delegator_signature: Signature::Ed25519([0; 64]),
        };
        cert.cert_id = DelegationId::from_bytes(cert.compute_cert_id());
        cert
    }

    /// A certificate signed by `signer`'s device under the pinned context.
    pub fn signed_by(&self, signer: &Principal) -> DelegationCert {
        let mut cert = self.build();
        cert.delegator_signature = signer.sign_object(&cert);
        cert
    }
}

/// Signs a certificate under a context other than `passband:v1:delegation-cert`.
pub fn cert_signed_in(
    spec: &CertSpec,
    signer: &Principal,
    context: SignatureContext,
) -> DelegationCert {
    let mut cert = spec.build();
    cert.delegator_signature = signer.sign(context, &cert.signing_digest());
    cert
}

/// A signed revocation of `cert` by `delegator`.
pub fn revoke(
    cert: &DelegationCert,
    delegator: &Principal,
    revoked_at_ms: i64,
) -> DelegationRevoke {
    let mut revoke = DelegationRevoke {
        cert_id: cert.cert_id,
        delegator: cert.delegator,
        delegator_device_seq: delegator.device_seq,
        revoked_at_ms,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = delegator.sign_object(&revoke);
    revoke
}

/// A signed steward ballot for `node`.
pub fn ballot(node: &Node, steward: &Principal) -> GovernanceApproval {
    let mut approval = GovernanceApproval {
        governance_node: node_id(node),
        steward: steward.id,
        device_seq: steward.device_seq,
        signature: Signature::Ed25519([0; 64]),
    };
    approval.signature = steward.sign_object(&approval);
    approval
}

/// Builds a governance payload with a given keyset.
pub fn governance_payload(
    threshold: u8,
    stewards: &[&Principal],
    space: SpaceId,
) -> GovernancePayload {
    let _ = space;
    GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: threshold,
        stewards: stewards.iter().map(|steward| steward.id).collect(),
        active_hubs: vec!["hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    }
}

/// Asserts a call returned a specific error, printing the actual value otherwise.
#[track_caller]
pub fn assert_err<T: std::fmt::Debug>(result: Result<T, CryptoError>, expected: CryptoError) {
    match result {
        Ok(value) => panic!("expected {expected:?}, got Ok({value:?})"),
        Err(error) => assert_eq!(error, expected),
    }
}
