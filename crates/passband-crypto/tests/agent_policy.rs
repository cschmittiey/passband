//! Agent principals and operator attestations (RFC 002 §2.3, §2.5.7,
//! `REQ-AGT-06`).
//!
//! The cases that matter: an attestation only verifies when it is the operator's
//! own signature over the exact metadata digest the agent's genesis committed to,
//! and a non-human principal is refused a human-only scope whatever capabilities
//! it holds.
//!
//! Needs the `ml-dsa` feature: the fixtures replay real key logs, and replay
//! authenticates every hybrid key-log signature (RFC 002 §2.5.3).

#![cfg(feature = "ml-dsa")]

mod policy;

use passband_crypto::{
    CryptoError, HumanOnlyScope, NoAdmissionEvidence, OperatorAttestation, agent_metadata,
    agent_metadata_digest, is_agent, require_human_only, require_human_operator, verified_operator,
    verify_operator_attestation,
};
use passband_proto::{RuntimeKind, Signature};
use policy::{Directory, Principal as Fixture, assert_err};

const ISSUED: i64 = 1_700_000_000_000;

/// An assistant agent operated by `operator`.
fn agent_for(operator: &Fixture) -> Fixture {
    Fixture::agent(11, operator.id, "Assistant")
}

/// Builds an attestation the way RFC 002 §2.5.7 describes, leaving the signature
/// for the test to mint.
fn attestation_for(agent: &Fixture, operator: &Fixture) -> OperatorAttestation {
    let metadata = agent_metadata(&agent.state).expect("fixture is an agent");
    OperatorAttestation {
        agent: agent.id,
        operator: operator.id,
        operator_device_seq: operator.device_seq,
        metadata_digest: agent_metadata_digest(metadata).into(),
        issued_at_ms: ISSUED,
        signature: Signature::Ed25519([0; 64]),
    }
}

// r[verify req-agt-06]
#[test]
fn a_countersigned_operator_claim_verifies() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    assert!(is_agent(&agent.state), "fixture is an agent principal");
    let metadata = agent_metadata(&agent.state).expect("agent metadata");
    assert_eq!(metadata.operator, human.id);

    let mut attestation = attestation_for(&agent, &human);
    attestation.signature = human.sign_object(&attestation);

    verify_operator_attestation(
        &attestation,
        &agent.state,
        &human.resolver(),
        &NoAdmissionEvidence,
    )
    .expect("the operator's own signature verifies");

    let verified = verified_operator(
        &attestation,
        &agent.state,
        &human.resolver(),
        &NoAdmissionEvidence,
    )
    .expect("verified operator");
    assert_eq!(verified.operator, human.id);
}

// r[verify req-agt-06]
#[test]
fn an_agent_cannot_attest_its_own_operator_claim() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    // The agent signs its own attestation naming `human` as operator, and the
    // device resolves — but it resolves in the *agent's* key log, not the
    // operator's. A resolver holding only the agent cannot attribute an operator
    // signature at all, so this fails closed rather than granting the claim.
    let mut attestation = attestation_for(&agent, &human);
    attestation.signature = agent.sign_object(&attestation);

    assert_err(
        verify_operator_attestation(
            &attestation,
            &agent.state,
            &human.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::InvalidEd25519Signature,
    );
}

// r[verify req-agt-06]
#[test]
fn an_attestation_for_a_different_operator_is_rejected() {
    let human = Fixture::human(1);
    let impostor = Fixture::human(2);
    let agent = agent_for(&human);

    // `impostor` genuinely signs an attestation claiming to operate the agent.
    // The metadata says otherwise, and the metadata is pinned in the genesis
    // entry, so the claim is refused.
    let mut attestation = attestation_for(&agent, &human);
    attestation.operator = impostor.id;
    attestation.operator_device_seq = impostor.device_seq;
    attestation.signature = impostor.sign_object(&attestation);

    assert_err(
        verify_operator_attestation(
            &attestation,
            &agent.state,
            &impostor.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::AgentOperatorMismatch {
            declared: human.id,
            attested: impostor.id,
        },
    );
}

// r[verify req-agt-06]
#[test]
fn a_mismatched_metadata_digest_is_rejected() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    // The operator signs, but over a digest for a *different* metadata document —
    // the shape of a badge or capability swap after the fact.
    let mut attestation = attestation_for(&agent, &human);
    attestation.metadata_digest = [0x99; 32].into();
    attestation.signature = human.sign_object(&attestation);

    let expected = agent_metadata_digest(agent_metadata(&agent.state).expect("agent"));
    assert_err(
        verify_operator_attestation(
            &attestation,
            &agent.state,
            &human.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::AgentMetadataDigestMismatch {
            expected,
            found: [0x99; 32],
        },
    );
}

// r[verify req-agt-06]
#[test]
fn an_attestation_bound_to_another_agent_is_rejected() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);
    let other = Fixture::agent(12, human.id, "Other");

    // The attestation names `agent`, but is presented against `other`'s identity.
    let mut attestation = attestation_for(&agent, &human);
    attestation.signature = human.sign_object(&attestation);

    assert_err(
        verify_operator_attestation(
            &attestation,
            &other.state,
            &human.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::AgentAttestationWrongAgent {
            expected: agent.id,
            found: other.id,
        },
    );
}

// r[verify req-agt-06]
#[test]
fn a_human_principal_has_no_operator_claim() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    let mut attestation = attestation_for(&agent, &human);
    attestation.signature = human.sign_object(&attestation);

    // Attesting an operator for a human principal is a category error: there is no
    // `AgentMetadata` to bind to.
    assert_err(
        verify_operator_attestation(
            &attestation,
            &human.state,
            &human.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::AgentPrincipalRequired {
            principal: human.id,
        },
    );
    assert!(agent_metadata(&human.state).is_none());
}

#[test]
fn an_agent_attempting_a_human_only_scope_is_rejected() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    // RFC 005 §2: an agent's operator must be an accountable human, so an agent
    // may not occupy that seat.
    assert_err(
        require_human_operator(&agent.state),
        CryptoError::HumanOnlyScopeDenied {
            principal: agent.id,
            scope: HumanOnlyScope::AgentOperator,
        },
    );
    // Nor a steward seat (RFC 002 §4).
    assert_err(
        require_human_only(&agent.state, HumanOnlyScope::StewardSeat),
        CryptoError::HumanOnlyScopeDenied {
            principal: agent.id,
            scope: HumanOnlyScope::StewardSeat,
        },
    );

    // A human passes both, so the refusal is about principal kind and not a
    // blanket failure.
    require_human_operator(&human.state).expect("a human may operate an agent");
    require_human_only(&human.state, HumanOnlyScope::StewardSeat).expect("a human may hold a seat");
}

#[test]
fn a_second_agent_in_the_operator_seat_is_refused() {
    let human = Fixture::human(1);
    let outer = agent_for(&human);
    // An agent operated by an agent: the loop that would let a bot fleet invent
    // its own accountability.
    let inner = Fixture::agent(13, outer.id, "Inner");

    assert_err(
        require_human_operator(&outer.state),
        CryptoError::HumanOnlyScopeDenied {
            principal: outer.id,
            scope: HumanOnlyScope::AgentOperator,
        },
    );

    let mut attestation = attestation_for(&inner, &outer);
    attestation.operator = outer.id;
    attestation.operator_device_seq = outer.device_seq;
    attestation.signature = outer.sign_object(&attestation);

    // Even with a cryptographically perfect signature from the outer agent, the
    // operator seat is human-only, so `require_human_operator` is what a caller
    // must run before trusting the attestation.
    require_human_operator(&outer.state).expect_err("an agent cannot be an operator");
}

#[test]
fn the_metadata_digest_is_domain_separated() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);
    let metadata = agent_metadata(&agent.state).expect("agent");

    // RFC 002 §2.5.7 pins
    // BLAKE3("passband:v1:agent-metadata" || canonical_cbor(AgentMetadata)), which
    // must differ from a bare hash of the same CBOR — otherwise an attestation
    // could be rebound to a different record type's digest.
    let digest = agent_metadata_digest(metadata);
    let bare = blake3::hash(&passband_proto::canonical_cbor(metadata));
    assert_ne!(digest, *bare.as_bytes());
    assert!(digest != [0u8; 32]);
}

#[test]
fn agent_metadata_is_immutable_across_the_key_log() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);

    // `PrincipalKind` lives in the genesis entry, and `PrincipalId` hashes that
    // entry, so the metadata cannot be changed without a new identity. Asserting
    // it here documents why no later key-log entry can be consulted for it.
    // Genesis plus two device issues: later entries exist, and none of them can
    // carry metadata.
    assert_eq!(agent.state.head_seq(), 2);
    match agent.state.kind() {
        passband_crypto::PrincipalKind::Agent(metadata) => {
            assert_eq!(metadata.operator, human.id);
            assert_eq!(metadata.display_badge.label, "Assistant");
            assert_eq!(metadata.runtime_kind, RuntimeKind::McpBridge);
        },
        passband_crypto::PrincipalKind::Human => panic!("fixture is an agent"),
    }
}

#[test]
fn a_human_only_scope_is_reported_helpfully() {
    // The `Display` arm is what a client shows; make sure it names the scope
    // rather than printing a variant identifier.
    let human = Fixture::human(1);
    let agent = agent_for(&human);
    let message = require_human_only(&agent.state, HumanOnlyScope::StewardSeat)
        .expect_err("agent refused")
        .to_string();
    assert!(
        message.contains("steward seat"),
        "message must name the scope: {message}"
    );
}

#[test]
fn a_directory_lookup_covers_an_agent_and_its_operator() {
    let human = Fixture::human(1);
    let agent = agent_for(&human);
    let directory = Directory::new(&[&human, &agent]);

    // Both principals must be resolvable for an attestation check: the agent's
    // identity for the metadata, the operator's for the signature.
    assert_eq!(
        passband_crypto::IdentityLookup::identity(&directory, &agent.id).map(|s| s.principal_id()),
        Some(agent.id)
    );
    assert_eq!(
        passband_crypto::IdentityLookup::identity(&directory, &human.id).map(|s| s.principal_id()),
        Some(human.id)
    );
}
