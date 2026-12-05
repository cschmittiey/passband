//! One life of a space, through the public API only (RFC 002 §2, §4).
//!
//! This is the integration test the card asks for, and it is deliberately *not*
//! a unit test of any one function. It walks the whole chain a real client walks:
//!
//! 1. **Genesis.** A principal's key log starts with a `Genesis` entry that
//!    commits to a standby root. `PrincipalId` derives from it.
//! 2. **DeviceCertIssue.** The root certifies a device at `device_seq: 1`.
//! 3. **Node author verification.** A node signed by that device verifies, because
//!    it names a device the replayed log certified.
//! 4. **RootRotate.** The pre-committed standby root reveals itself and becomes the
//!    active root; the old root can no longer certify anything.
//! 5. **Delegation.** A root-signed `DelegationCert` lets another principal act for
//!    this one, verified through the delegator's *device* rules.
//! 6. **Revoke device.** A `DeviceCertRevoke` marks the device revoked, forward-only.
//! 7. **The same node stops verifying.** At and after the cutoff it is refused
//!    outright; before it, only prior-admission evidence could admit it, and with
//!    no stream there is none.
//!
//! Nothing here reaches into the crate: every step goes through a `pub fn` or a
//! `pub trait` impl, so a green run means the shipped surface composes. No clock,
//! no network, no unseeded randomness — every timestamp is a literal.

#![cfg(feature = "ml-dsa")]

mod support;

use support::*;

use passband_crypto::{
    CryptoError, DeviceResolver, HumanOnlyScope, IdentityState, NoAdmissionEvidence, NodeVerifier,
    PriorKeyset, VerifiedOperator, Verifier, agent_metadata, authorize_delegation, can_delegate,
    check_delegation_revoked, current_handle_claim, genesis_space_id, is_agent, principal_id,
    replay_key_log, require_human_only, space_id, verified_operator, verify_delegation_cert,
    verify_delegation_revoke, verify_governance, verify_no_delegation_chain,
    verify_operator_attestation,
};
use passband_proto::{
    AgentBadge, AgentMetadata, Capability, DelegatedAction, DelegationCert, GovernanceApproval,
    GovernancePayload, HandleClaim, KeyLogEntry, KeyLogOp, Node, NodeKind, PrincipalId,
    PrincipalKeyLog, PrincipalKind, ProposedActionKind, RuntimeKind, Signature, SignedObject,
    SpaceId, SpaceVisibility, canonical_cbor, next_rotation_digest, node_id, payload_digest,
};

const T0: i64 = 1_760_000_000_000;

/// A principal whose whole key log is built by the test, so every entry is real.
struct Party {
    root: Keys,
    standby: Keys,
    device: Keys,
    device_seq: u32,
    state: IdentityState,
    log: Vec<KeyLogEntry>,
}

impl Party {
    /// A human principal: genesis, then one certified device.
    fn human(seed: u8) -> Self {
        Self::new(seed, PrincipalKind::Human)
    }

    /// An agent principal operated by `operator` (RFC 002 §2.3).
    fn agent(seed: u8, operator: PrincipalId) -> Self {
        Self::new(
            seed,
            PrincipalKind::Agent(Box::new(AgentMetadata {
                operator,
                display_badge: AgentBadge {
                    label: "jade-agent".to_owned(),
                    model_hint: Some("deepseek".to_owned()),
                },
                runtime_kind: RuntimeKind::McpBridge,
                capabilities_requested: [Capability::Post].into_iter().collect(),
            })),
        )
    }

    fn new(seed: u8, kind: PrincipalKind) -> Self {
        let root = Keys::from_seed(seed);
        let standby = Keys::from_seed(seed.wrapping_add(1));
        let device = Keys::from_seed(seed.wrapping_add(2));

        let mut genesis = KeyLogEntry {
            log_seq: 0,
            prev_entry_hash: None,
            op: KeyLogOp::Genesis {
                root_pubkeys: root.root_public(),
                next_rotation_digest: next_rotation_digest(&standby.root_public()).into(),
                kind,
                created_at_ms: T0,
            },
            signature: Keys::filler_hybrid(),
        };
        genesis.signature = root.sign_hybrid(&genesis);

        let mut issue = KeyLogEntry {
            log_seq: 1,
            prev_entry_hash: Some(genesis.entry_digest().into()),
            op: KeyLogOp::DeviceCertIssue {
                device_seq: 1,
                device_ed25519: device.ed25519_public().into(),
                device_ml_dsa_65: None,
                expires_at_ms: T0 + 100_000,
            },
            signature: Keys::filler_hybrid(),
        };
        issue.signature = root.sign_hybrid(&issue);

        let log = vec![genesis, issue];
        let state = replay_key_log(&PrincipalKeyLog::new(log.clone()).expect("hash-linked log"))
            .expect("log replays");

        Self {
            root,
            standby,
            device,
            device_seq: 1,
            state,
            log,
        }
    }

    fn id(&self) -> PrincipalId {
        self.state.principal_id()
    }

    /// Signs a node with the certified device, under `passband:v1:node`.
    fn sign_node(&self, node: &mut Node) {
        node.author = self.id();
        node.device_seq = self.device_seq;
        node.signature = self.device.sign_ed25519(node);
    }

    /// Signs an arbitrary record with the certified device, under its own context.
    fn sign_as_device<T: SignedObject + ?Sized>(&self, object: &T) -> Signature {
        self.device.sign_ed25519(object)
    }

    /// The verifier a Hub would hold: this principal's replayed log.
    fn verifier(&self) -> NodeVerifier<'_> {
        NodeVerifier::new(&self.state)
    }
}

/// A message node in `space`, authored at `at_ms`. The author/signature are filled
/// in by [`Party::sign_node`].
fn message_node(space: SpaceId, at_ms: i64, nonce: u8) -> Node {
    let payload = canonical_cbor(&format!("hello from jade #{nonce}"));
    Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: space,
        parents: vec![],
        author: principal(0),
        device_seq: 0,
        authored_at_ms: at_ms,
        kind: NodeKind::Message,
        target: None,
        payload_digest: payload_digest(&payload),
        payload_len: u32::try_from(payload.len()).expect("short payload"),
        client_nonce: [nonce; 16],
        signature: Signature::Ed25519([0; 64]),
    }
}

/// The payload a genesis governance node carries: the space's founding keyset
/// (RFC 002 §4).
fn genesis_governance_payload(threshold: u8, stewards: &[PrincipalId]) -> GovernancePayload {
    GovernancePayload {
        visibility: SpaceVisibility::PublicSigned,
        steward_threshold: threshold,
        stewards: stewards.to_vec(),
        active_hubs: vec!["hub.example".to_owned()],
        mirror_hubs: vec![],
        forked_from: None,
    }
}

/// A genesis governance node in the all-zero sentinel space (RFC 002 §4).
fn genesis_governance_node(
    author: PrincipalId,
    device_seq: u32,
    at_ms: i64,
    payload: &GovernancePayload,
) -> Node {
    let payload = canonical_cbor(payload);
    Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: passband_crypto::GENESIS_SENTINEL,
        parents: vec![],
        author,
        device_seq,
        authored_at_ms: at_ms,
        kind: NodeKind::Governance,
        target: None,
        payload_digest: payload_digest(&payload),
        payload_len: u32::try_from(payload.len()).expect("payload fits"),
        client_nonce: [0x42; 16],
        signature: Signature::Ed25519([0; 64]),
    }
}

// r[verify req-cry-01]
// r[verify req-cry-10]
// r[verify req-cry-11]
// r[verify req-cry-12]
#[test]
fn genesis_through_delegation_to_revocation_walks_the_whole_public_api() {
    // -----------------------------------------------------------------------
    // 1. Genesis: identity, and the space it founds.
    // -----------------------------------------------------------------------
    let alice = Party::human(0x21);
    assert_eq!(
        principal_id(&alice.log[0]).expect("genesis entry"),
        alice.id(),
        "PrincipalId derives from the genesis entry"
    );
    assert_eq!(
        alice.state.active_root(),
        &alice.root.root_public(),
        "the genesis root is active"
    );
    assert_eq!(
        alice.state.next_rotation_digest(),
        next_rotation_digest(&alice.standby.root_public()),
        "the log head commits to the standby root"
    );
    assert_eq!(alice.state.head_seq(), 1);

    // The space: a genesis governance node carries the sentinel, and SpaceId is its
    // NodeId with no second hash (REQ-CRY-12).
    let mut genesis_node = genesis_governance_node(
        alice.id(),
        alice.device_seq,
        T0,
        &genesis_governance_payload(2, &[alice.id(), principal(0x44)]),
    );
    alice.sign_node(&mut genesis_node);
    genesis_node
        .validate()
        .expect("genesis governance node is well formed");

    let space: SpaceId = space_id(&genesis_node);
    assert_eq!(
        genesis_space_id(&genesis_node).expect("well-formed genesis"),
        space
    );
    assert_eq!(
        space.as_bytes(),
        node_id(&genesis_node).as_bytes(),
        "SpaceId := SpaceId(NodeId(genesis).0), byte for byte"
    );
    assert_ne!(space, passband_crypto::GENESIS_SENTINEL);

    // -----------------------------------------------------------------------
    // 2. DeviceCertIssue already happened in `Party::new`; prove it took.
    // -----------------------------------------------------------------------
    let state: &IdentityState = &alice.state;
    let certified = state
        .device(alice.device_seq)
        .expect("device 1 is certified");
    assert_eq!(certified.cert().principal, alice.id());
    assert_eq!(certified.revoked_at_ms(), None);
    assert!(certified.is_active_at(T0 + 10));

    // The device table the verifier sees comes from the log it replayed.
    let resolved = DeviceResolver::device(state, &alice.id(), alice.device_seq).expect("resolves");
    assert_eq!(resolved.signer.ed25519, alice.device.ed25519_public());

    // -----------------------------------------------------------------------
    // 3. A device-signed node verifies.
    // -----------------------------------------------------------------------
    let mut first_post = message_node(space, T0 + 10, 0x01);
    alice.sign_node(&mut first_post);
    alice
        .verifier()
        .verify_node(&first_post)
        .expect("a node signed by a certified device verifies");

    // A node whose author is not this principal is refused, not silently accepted.
    let mut stranger = first_post.clone();
    stranger.author = principal(0x99);
    assert!(matches!(
        alice.verifier().verify_node(&stranger),
        Err(CryptoError::UnknownDevice { .. })
    ));

    // -----------------------------------------------------------------------
    // 4. RootRotate: the standby root takes over, pre-commitment honoured.
    // -----------------------------------------------------------------------
    let mut rotate = KeyLogEntry {
        log_seq: 2,
        prev_entry_hash: Some(alice.log[1].entry_digest().into()),
        op: KeyLogOp::RootRotate {
            new_root_pubkeys: alice.standby.root_public(),
            next_rotation_digest: next_rotation_digest(&Keys::from_seed(0x2f).root_public()).into(),
            rotated_at_ms: T0 + 20,
        },
        signature: Keys::filler_hybrid(),
    };
    // Signed by the *new* root, which is what makes a stolen old root recoverable.
    rotate.signature = alice.standby.sign_hybrid(&rotate);

    let mut rotated_log = alice.log.clone();
    rotated_log.push(rotate);
    let rotated = replay_key_log(&PrincipalKeyLog::new(rotated_log.clone()).expect("linked"))
        .expect("pre-committed rotation replays");

    assert_eq!(rotated.active_root(), &alice.standby.root_public());
    assert_eq!(rotated.head_seq(), 2);
    assert_eq!(
        rotated.principal_id(),
        alice.id(),
        "rotating roots must not move the identity"
    );
    assert_eq!(
        rotated
            .device(alice.device_seq)
            .expect("device survives rotation")
            .revoked_at_ms(),
        None,
        "rotation is not revocation: the certified device keeps working"
    );

    // The old root can no longer certify anything: a device issued under it is not
    // checkable by a verifier holding the rotated state, because the state's device
    // table is what answers, and only the log can extend it.
    let verifier_after_rotation = NodeVerifier::new(&rotated);
    verifier_after_rotation
        .verify_node(&first_post)
        .expect("the pre-rotation node is still attributable");

    // -----------------------------------------------------------------------
    // 5. Delegation: Alice's device lets Bob act for her, in this space only.
    // -----------------------------------------------------------------------
    let bob = Party::human(0x31);
    let mut delegation = DelegationCert {
        cert_id: passband_proto::DelegationId::from_bytes([0; 32]),
        delegator: alice.id(),
        delegator_device_seq: alice.device_seq,
        delegate: bob.id(),
        space_scope: Some(space),
        allowed_actions: [DelegatedAction::Propose {
            action_kind: ProposedActionKind::NameTopic,
        }]
        .into_iter()
        .collect(),
        issued_at_ms: T0 + 30,
        expires_at_ms: T0 + 500,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    delegation.cert_id = passband_proto::DelegationId::from_bytes(delegation.compute_cert_id());
    delegation.delegator_signature = alice.sign_as_device(&delegation);

    // The certificate verifies because Alice's *device* signed it, resolved through
    // the rotated log — the same device rule nodes use (RFC 002 §2.5.2).
    verify_delegation_cert(&delegation, &rotated, &NoAdmissionEvidence)
        .expect("a certificate signed by a certified device verifies");

    let operation = passband_crypto::DelegatedOperation {
        delegate: bob.id(),
        at_ms: T0 + 40,
        action: DelegatedAction::Propose {
            action_kind: ProposedActionKind::NameTopic,
        },
        space: Some(space),
    };
    authorize_delegation(&delegation, &operation, &[], &rotated, &NoAdmissionEvidence)
        .expect("Bob may name a topic in this space on Alice's behalf");

    // Out of scope is refused: a different action, and a different space.
    let wrong_action = passband_crypto::DelegatedOperation {
        action: DelegatedAction::Propose {
            action_kind: ProposedActionKind::MoveRun,
        },
        ..operation
    };
    assert_eq!(
        authorize_delegation(
            &delegation,
            &wrong_action,
            &[],
            &rotated,
            &NoAdmissionEvidence
        ),
        Err(CryptoError::DelegationActionNotGranted {
            required: DelegatedAction::Propose {
                action_kind: ProposedActionKind::MoveRun
            }
        })
    );
    assert_eq!(
        can_delegate(
            &delegation,
            &operation.action,
            Some(SpaceId::from_bytes([0x0b; 32]))
        ),
        Err(CryptoError::DelegationSpaceScopeMismatch {
            granted: Some(space),
            required: Some(SpaceId::from_bytes([0x0b; 32]))
        })
    );

    // The delegate may not re-delegate what it was granted: that is the one-level
    // rule, and it is expressed as "presenting a relying cert is a chain".
    let mut bob_to_carol = DelegationCert {
        cert_id: passband_proto::DelegationId::from_bytes([0; 32]),
        delegator: bob.id(),
        delegator_device_seq: bob.device_seq,
        delegate: principal(0x99),
        space_scope: Some(space),
        allowed_actions: delegation.allowed_actions.clone(),
        issued_at_ms: T0 + 50,
        expires_at_ms: T0 + 400,
        delegator_signature: Signature::Ed25519([0; 64]),
    };
    bob_to_carol.cert_id = passband_proto::DelegationId::from_bytes(bob_to_carol.compute_cert_id());
    bob_to_carol.delegator_signature = bob.sign_as_device(&bob_to_carol);
    // Bob is delegating his *own* authority, which is legal on its own...
    verify_no_delegation_chain(&bob_to_carol, None).expect("own authority is depth 1");
    // ...but not when the record relies on Alice's certificate for Bob's authority.
    assert_eq!(
        verify_no_delegation_chain(&bob_to_carol, Some(&delegation)),
        Err(CryptoError::DelegationChainNotAllowed {
            delegator: bob.id()
        })
    );

    // Revoking the delegation ends it for records at or after the cutoff.
    let mut revoke = passband_proto::DelegationRevoke {
        cert_id: delegation.cert_id,
        delegator: delegation.delegator,
        delegator_device_seq: delegation.delegator_device_seq,
        revoked_at_ms: T0 + 200,
        signature: Signature::Ed25519([0; 64]),
    };
    revoke.signature = alice.sign_as_device(&revoke);
    verify_delegation_revoke(&revoke, &delegation, &rotated, &NoAdmissionEvidence)
        .expect("the delegator may revoke its own certificate");

    let after_revocation = passband_crypto::DelegatedOperation {
        at_ms: T0 + 250,
        ..operation
    };
    assert_eq!(
        check_delegation_revoked(
            &delegation,
            std::slice::from_ref(&revoke),
            &rotated,
            &NoAdmissionEvidence,
            after_revocation.at_ms
        ),
        Err(CryptoError::DelegationRevoked {
            cert_id: delegation.cert_id,
            revoked_at_ms: T0 + 200,
            at_ms: T0 + 250
        })
    );
    assert!(
        authorize_delegation(
            &delegation,
            &after_revocation,
            std::slice::from_ref(&revoke),
            &rotated,
            &NoAdmissionEvidence
        )
        .is_err(),
        "a revoked certificate authorizes nothing"
    );

    // -----------------------------------------------------------------------
    // 6. Revoke Alice's device: replay marks it, forward-only.
    // -----------------------------------------------------------------------
    let revoked_at_ms = T0 + 1_000;
    let mut device_revoke = KeyLogEntry {
        log_seq: 3,
        prev_entry_hash: Some(rotated_log[2].entry_digest().into()),
        op: KeyLogOp::DeviceCertRevoke {
            device_seq: alice.device_seq,
            revoked_at_ms,
        },
        signature: Keys::filler_hybrid(),
    };
    device_revoke.signature = alice.standby.sign_hybrid(&device_revoke);

    rotated_log.push(device_revoke);
    let revoked_state = replay_key_log(&PrincipalKeyLog::new(rotated_log.clone()).expect("linked"))
        .expect("revocation is structural");

    let mark = revoked_state
        .device(alice.device_seq)
        .expect("revoked device is kept");
    assert_eq!(
        mark.revoked_at_ms(),
        Some(revoked_at_ms),
        "revocation is a mark, never a delete"
    );
    assert!(!mark.is_active_at(revoked_at_ms));
    assert!(mark.is_active_at(revoked_at_ms - 1));

    // -----------------------------------------------------------------------
    // 7. The node that verified a moment ago now does not.
    // -----------------------------------------------------------------------
    let strict = NodeVerifier::new(&revoked_state);

    // A node stamped at the cutoff is refused outright.
    let mut post_revocation = message_node(space, revoked_at_ms, 0x02);
    post_revocation.author = alice.id();
    post_revocation.device_seq = alice.device_seq;
    post_revocation.signature = alice.device.sign_ed25519(&post_revocation);
    assert_eq!(
        strict.verify_node(&post_revocation),
        Err(CryptoError::DeviceRevoked {
            device_seq: alice.device_seq,
            revoked_at_ms,
            at_ms: revoked_at_ms
        })
    );

    // The original node is *older* than the cutoff, so it needs prior-admission
    // evidence. With no ordered stream there is none, so it is refused rather than
    // trusted: a stolen device key picks its own timestamps (RFC 002 §2.5.4).
    assert_eq!(
        strict.verify_node(&first_post),
        Err(CryptoError::RevocationNeedsAdmissionEvidence {
            device_seq: alice.device_seq,
            revoked_at_ms,
            at_ms: T0 + 10
        })
    );

    // And a verifier handed actual stream evidence admits it again — the branch that
    // keeps already-committed provenance attributable.
    struct Admitted;
    impl passband_crypto::AdmissionView for Admitted {
        fn admitted_before_revocation(
            &self,
            _principal: &PrincipalId,
            _device_seq: u32,
            _authored_at_ms: i64,
        ) -> bool {
            true
        }
    }
    NodeVerifier::with_admission(&revoked_state, &Admitted)
        .verify_node(&first_post)
        .expect("with stream evidence the pre-revocation node stays valid");
}

// r[verify req-cry-05]
// r[verify req-cry-09]
#[test]
fn steward_quorum_and_agent_attestation_hold_alongside_the_delegation_walk() {
    // A second space with a 2-of-3 keyset, to prove `REQ-CRY-05` composes with the
    // same records: two distinct stewards accept, one does not, and an agent cannot
    // hold a seat.
    let alice = Party::human(0x21);
    let bob = Party::human(0x31);
    let carol = Party::human(0x41);

    let payload = genesis_governance_payload(2, &[alice.id(), bob.id(), carol.id()]);
    let mut governance = genesis_governance_node(alice.id(), alice.device_seq, T0, &payload);
    alice.sign_node(&mut governance);
    governance
        .validate()
        .expect("governance node is well formed");
    // This space is a *different* space from the walk's, which is the point: the same
    // records compose in any space, and the SpaceId follows the node, not the test.
    let other_space = space_id(&governance);
    assert_ne!(other_space, passband_crypto::GENESIS_SENTINEL);

    // `PriorKeyset` is a view over the authenticated governance payload, so the
    // keyset comes from the node itself rather than being typed in.
    let keyset = PriorKeyset::of(&payload);

    // Alice authored the node and must also ballot; Bob ballots too, so 2 distinct
    // stewards reach the threshold.
    let mut ballots: Vec<GovernanceApproval> = [&alice, &bob]
        .map(|party| {
            let mut ballot = GovernanceApproval {
                governance_node: node_id(&governance),
                steward: party.id(),
                device_seq: party.device_seq,
                signature: Signature::Ed25519([0; 64]),
            };
            ballot.signature = party.sign_as_device(&ballot);
            ballot
        })
        .into_iter()
        .collect();

    struct Directory(Vec<IdentityState>);
    impl passband_crypto::IdentityLookup for Directory {
        fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
            self.0
                .iter()
                .find(|state| state.principal_id() == *principal)
        }
    }
    let directory = Directory(vec![
        alice.state.clone(),
        bob.state.clone(),
        carol.state.clone(),
    ]);

    verify_governance(
        &governance,
        &ballots,
        keyset,
        &directory,
        &NoAdmissionEvidence,
    )
    .expect("2 of 3 stewards reach the threshold");

    // One ballot is not a quorum.
    ballots.pop();
    assert_eq!(
        verify_governance(
            &governance,
            &ballots,
            keyset,
            &directory,
            &NoAdmissionEvidence
        ),
        Err(CryptoError::StewardThresholdNotMet {
            required: 2,
            distinct: 1
        })
    );

    // An agent cannot hold a steward seat (RFC 002 §4), and the scope check says so
    // without needing the governance path at all.
    let agent = Party::agent(0x51, alice.id());
    assert!(is_agent(&agent.state));
    assert!(agent_metadata(&agent.state).is_some());
    assert_eq!(
        require_human_only(&agent.state, HumanOnlyScope::StewardSeat),
        Err(CryptoError::HumanOnlyScopeDenied {
            principal: agent.id(),
            scope: HumanOnlyScope::StewardSeat
        })
    );

    // The operator's countersignature is what makes the agent attributable.
    let metadata = agent_metadata(&agent.state)
        .expect("agent metadata")
        .clone();
    let mut attestation = passband_proto::OperatorAttestation {
        agent: agent.id(),
        operator: alice.id(),
        operator_device_seq: alice.device_seq,
        metadata_digest: passband_proto::agent_metadata_digest(&metadata).into(),
        issued_at_ms: T0 + 100,
        signature: Signature::Ed25519([0; 64]),
    };
    attestation.signature = alice.sign_as_device(&attestation);

    let verified: VerifiedOperator = verified_operator(
        &attestation,
        &agent.state,
        &alice.state,
        &NoAdmissionEvidence,
    )
    .expect("the operator's own device certifies the agent's metadata");
    assert_eq!(verified.operator, alice.id());
    verify_operator_attestation(
        &attestation,
        &agent.state,
        &alice.state,
        &NoAdmissionEvidence,
    )
    .expect("the full check agrees with the UI wrapper");

    // A forged attestation (a metadata digest the operator never signed) is refused.
    let mut forged = attestation.clone();
    forged.metadata_digest = minicbor::bytes::ByteArray::from([0x11; 32]);
    assert!(
        verify_operator_attestation(&forged, &agent.state, &alice.state, &NoAdmissionEvidence)
            .is_err(),
        "metadata the operator never signed must not be attributed to it"
    );

    // An agent cannot be the accountable operator of another agent.
    assert_eq!(
        passband_crypto::require_human_operator(&agent.state),
        Err(CryptoError::HumanOnlyScopeDenied {
            principal: agent.id(),
            scope: HumanOnlyScope::AgentOperator
        })
    );

    // A handle claim signed by the *active* root is honoured, and a superseded one is
    // ignored rather than treated as an attack (RFC 002 §2.5.6).
    let mut claim = HandleClaim {
        principal: alice.id(),
        claim_seq: 1,
        handles: vec!["alice.example".to_owned()],
        issued_at_ms: T0 + 200,
        signature: Signature::Ed25519([0; 64]),
    };
    claim.signature = alice.root.sign_hybrid(&claim);
    let claims = [claim];
    assert_eq!(
        current_handle_claim(&claims, alice.id(), alice.state.active_root())
            .map(|claim| claim.claim_seq),
        Ok(1),
        "the active root signed the current claim"
    );

    assert_eq!(
        SIGNING_CONTEXTS_LEN,
        passband_crypto::CONTEXTS.len(),
        "the pinned context register has not grown without a fixture update"
    );
}

/// The pinned register length, asserted so a new context cannot be added without
/// a deliberate fixture review.
///
/// `passband:v1:hello-possession` (RFC 003 §2.3 step 1) is the one context with
/// no `.vec` under `passband-proto/testdata/identity/`: it signs a
/// Hub-issued nonce bound to a connection, not a stored record, so there is no
/// `SignedObject` to produce vectors for. Its vectors are the sabotage runs in
/// `passband-hub` instead. Bumping this counter is how a reader notices.
const SIGNING_CONTEXTS_LEN: usize = 13;
