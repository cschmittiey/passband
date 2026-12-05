//! Agent principals and operator attestations (RFC 002 §2.3, §2.5.7).
//!
//! An agent is a first-class principal: same `PrincipalId`, same key log, same
//! `DeviceCert`s, and — per RFC 005 §2 and `REQ-AGT-01` — the same protocol
//! capabilities as a human. What makes it an agent is one field in its signed
//! genesis entry: `PrincipalKind::Agent(AgentMetadata)`. Because that entry is
//! the `PrincipalId` preimage, the agent kind and its metadata are immutable for
//! the principal's whole life.
//!
//! # The two things this module decides
//!
//! 1. **[`verify_operator_attestation`]** — is this operator claim real? Anyone
//!    can write any `operator` into their own `AgentMetadata`; the claim is only
//!    meaningful when that operator countersigned it. Without the check an
//!    attacker pins a bot on someone else's name and borrows their reputation
//!    (RFC 002 §2.3, `REQ-AGT-06`).
//! 2. **[`require_human_only`]** — may this principal hold a scope the
//!    specification reserves to accountable humans?
//!
//! # Why human-only scopes exist at all
//!
//! It is worth being precise, because the easy mistake is to invent an agent
//! permission tier that the RFCs do not have. RFC 002 §2.3 and RFC 005 §2 grant
//! agents *identical* protocol capabilities; an agent with `Capability::Moderate`
//! moderates exactly like a human with it. There is no "agents cannot do X"
//! list in the capability model.
//!
//! The reservations are structural instead, and the RFCs state them:
//!
//! - An agent's `operator` is the "Accountable human or steward council"
//!   (RFC 005 §2). An agent operated by an agent leaves nobody accountable, so
//!   [`crate::HumanOnlyScope::AgentOperator`] requires a human.
//! - Steward consent is the anti-rogue-admin root of a community (RFC 002 §4).
//!   [`crate::HumanOnlyScope::StewardSeat`] requires a human so that quorum can
//!   never be replaced by a runtime an operator redeploys at will.
//!
//! [`crate::require_human_only`] is the enforcement point for both, and it is
//! expressed as "refuse an agent", not "refuse a capability", so it composes with
//! the capability model instead of contradicting it.

use passband_proto::{
    AgentMetadata, OperatorAttestation, PrincipalId, PrincipalKind, agent_metadata_digest,
};

use crate::error::{CryptoError, HumanOnlyScope};
use crate::keylog::IdentityState;
use crate::signatures::verify_signed_object;
use crate::verifier::{AdmissionView, DeviceResolver, authorize_device_at};

/// The `AgentMetadata` a replayed identity declares, when it is an agent.
///
/// Returns `None` for a human principal. Callers that must refuse a human use
/// [`verify_operator_attestation`], which names that refusal explicitly, or
/// [`IdentityState::kind`] directly.
#[must_use]
pub fn agent_metadata(state: &IdentityState) -> Option<&AgentMetadata> {
    match state.kind() {
        PrincipalKind::Human => None,
        PrincipalKind::Agent(metadata) => Some(metadata),
    }
}

/// Returns `true` when this principal is an agent principal
/// (RFC 002 §2.3, §2.5.3 `PrincipalKind::Agent`).
#[must_use]
pub fn is_agent(state: &IdentityState) -> bool {
    matches!(state.kind(), PrincipalKind::Agent(_))
}

/// Verifies that an `OperatorAttestation` really comes from the operator it
/// names, and that it is about this agent (RFC 002 §2.5.7, `REQ-AGT-06`).
///
/// Five conditions, in the order that produces the clearest refusal:
///
/// 1. `agent_state` is an `Agent` principal — a human has no `AgentMetadata` for
///    an attestation to bind to;
/// 2. the attestation names that exact principal;
/// 3. the attestation's `operator` equals the `operator` in the agent's genesis
///    metadata, so an operator cannot be swapped for another after the fact;
/// 4. the attested `metadata_digest` is
///    `BLAKE3("passband:v1:agent-metadata" || canonical_cbor(metadata))` of that
///    genesis metadata, so the operator's countersignature covers the exact
///    badge, runtime kind, and requested capabilities;
/// 5. the signature verifies under `passband:v1:operator-attestation` with the
///    operator's **device** `operator_device_seq`, authorized at the
///    attestation's own `issued_at_ms`.
///
/// # Errors
///
/// [`CryptoError::AgentPrincipalRequired`],
/// [`CryptoError::AgentAttestationWrongAgent`],
/// [`CryptoError::AgentOperatorMismatch`],
/// [`CryptoError::AgentMetadataDigestMismatch`], the device-rule variants for the
/// operator's device, and the signature refusals of [`crate::verify_signature`].
///
/// Note that the operator's **own** replayed identity is a separate argument
/// from the agent's: an attestation is only meaningful if the verifier also holds
/// the operator's key log, and this signature makes that requirement explicit
/// rather than assuming it.
// r[impl req-agt-06]
pub fn verify_operator_attestation(
    attestation: &OperatorAttestation,
    agent_state: &IdentityState,
    operator_devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    let Some(metadata) = agent_metadata(agent_state) else {
        return Err(CryptoError::AgentPrincipalRequired {
            principal: agent_state.principal_id(),
        });
    };

    if attestation.agent != agent_state.principal_id() {
        return Err(CryptoError::AgentAttestationWrongAgent {
            expected: attestation.agent,
            found: agent_state.principal_id(),
        });
    }
    if attestation.operator != metadata.operator {
        return Err(CryptoError::AgentOperatorMismatch {
            declared: metadata.operator,
            attested: attestation.operator,
        });
    }

    let expected = agent_metadata_digest(metadata);
    let found: [u8; 32] = attestation.metadata_digest.into();
    if expected != found {
        return Err(CryptoError::AgentMetadataDigestMismatch { expected, found });
    }

    let device = authorize_device_at(
        operator_devices,
        admission,
        attestation.operator,
        attestation.operator_device_seq,
        attestation.issued_at_ms,
    )?;
    verify_signed_object(&device.signer, attestation, &attestation.signature)
}

/// An operator claim as it should be displayed: only when attested.
///
/// RFC 002 §2.3: "Clients MUST NOT display or trust an operator claim unless the
/// operator countersigned it." Returning an `Option` rather than a bool keeps the
/// unverified case from being rendered as a name at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedOperator {
    /// The operator that actually countersigned this agent.
    pub operator: PrincipalId,
}

/// Verifies an agent's operator claim and returns it only on success.
///
/// A convenience wrapper over [`verify_operator_attestation`] for the UI path:
/// an agent whose claim does not verify has **no** verified operator — a name in
/// its own metadata is not a claim anyone stands behind.
///
/// RFC 005 §2 warns that an unverified operator "is shown only when an
/// `OperatorAttestation` signed by that operator accompanies it". This function
/// is that rule expressed as a type: there is no way to obtain a
/// [`VerifiedOperator`] without the signature.
///
/// # Errors
///
/// As [`verify_operator_attestation`].
// r[impl req-agt-06]
pub fn verified_operator(
    attestation: &OperatorAttestation,
    agent_state: &IdentityState,
    operator_devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<VerifiedOperator, CryptoError> {
    verify_operator_attestation(attestation, agent_state, operator_devices, admission)?;
    Ok(VerifiedOperator {
        operator: attestation.operator,
    })
}

/// Refuses a non-human principal that asks for a scope reserved to humans.
///
/// `scope` is the reservation the caller is enforcing; see
/// [`crate::HumanOnlyScope`] for the two the RFCs define. A human principal
/// always passes. An agent principal is refused with
/// [`CryptoError::HumanOnlyScopeDenied`], whatever capabilities it holds — the
/// reservation is about accountability, not permission.
///
/// # Errors
///
/// [`CryptoError::HumanOnlyScopeDenied`] for an agent principal.
pub fn require_human_only(state: &IdentityState, scope: HumanOnlyScope) -> Result<(), CryptoError> {
    match state.kind() {
        PrincipalKind::Human => Ok(()),
        PrincipalKind::Agent(_) => Err(CryptoError::HumanOnlyScopeDenied {
            principal: state.principal_id(),
            scope,
        }),
    }
}

/// Refuses an agent acting as the accountable `operator` of another agent.
///
/// The attestation-side form of [`HumanOnlyScope::AgentOperator`]: an operator
/// supplying an attestation must itself be a human principal. Separate from
/// [`require_human_only`] because the argument here is the operator's identity,
/// which a Hub often holds without the agent's — and because an agent attesting
/// another agent is exactly the loop that would otherwise let a fleet of bots
/// manufacture accountability for itself.
///
/// # Errors
///
/// [`CryptoError::HumanOnlyScopeDenied`] when the operator is an agent principal.
pub fn require_human_operator(operator_state: &IdentityState) -> Result<(), CryptoError> {
    require_human_only(operator_state, HumanOnlyScope::AgentOperator)
}
