//! Scoped delegation certificates and their revocation (RFC 002 §2.3.1,
//! §2.5.5, `REQ-CRY-10`).
//!
//! A [`DelegationCert`] lets one principal act for another without sharing key
//! material: the delegated node is still authored and signed by the `delegate`,
//! so attribution and non-repudiation survive delegation (RFC 002 §2.3.1 "No
//! impersonation"). This module decides whether a presented certificate may
//! authorize a particular operation, and refuses everything it cannot prove.
//!
//! # Four separate questions
//!
//! Delegation verification is not one check, and collapsing it into one is how
//! implementations diverge. Each is answered by its own function so a caller can
//! see exactly which rule refused:
//!
//! | Question | Function |
//! | --- | --- |
//! | Is this certificate internally coherent and really signed by its delegator? | [`verify_delegation_cert`] |
//! | Does it cover this action in this space? | [`can_delegate`] |
//! | Has its delegator revoked it, for a record at this time? | [`check_delegation_revoked`] |
//! | All of the above, for one operation | [`authorize_delegation`] |
//!
//! # Fail-closed, everywhere
//!
//! - `allowed_actions` is an explicit allow-list. There is no prefix match, no
//!   "all actions" sentinel, and no wildcard: an action is granted when it is
//!   literally in the set, and refused otherwise.
//! - A certificate pinned to one space authorizes only that space. An operation
//!   that names no space cannot be confirmed to sit inside a pinned certificate,
//!   so it is refused rather than assumed to match.
//! - Depth is fixed at one (RFC 002 §2.5.5: "Verifiers MUST NOT follow chains"),
//!   so [`verify_no_delegation_chain`] refuses a certificate set in which one
//!   cert's `delegator` is another's `delegate`.
//!
//! # What "signed by an active root key" means here
//!
//! RFC 002 §2.5.2 pins the signer of a `DelegationCert` as the `delegator`'s
//! **device** `delegator_device_seq`, not the root key directly. A device exists
//! only because a root key of that principal certified it in the key log, so
//! "signed by an active root key of the delegating principal" is implemented as
//! "signed by a device that principal's replayed key log certified, still
//! unexpired and unrevoked at the certificate's own `issued_at_ms`". That is the
//! same rule [`crate::NodeVerifier`] applies to node authors
//! ([`crate::authorize_device_at`]), reached through one function so
//! the two can never drift.

use passband_proto::{
    DelegatedAction, DelegationCert, DelegationId, DelegationRevoke, PrincipalId, SpaceId,
};

use crate::error::CryptoError;
use crate::signatures::verify_signed_object;
use crate::verifier::{AdmissionView, DeviceResolver, authorize_device_at};

/// One delegated operation, as the verifier sees it.
///
/// Bundling the four facts a certificate is checked against keeps
/// [`authorize_delegation`] from growing a parameter list whose order a caller
/// can get wrong — swapping `delegate` and `delegator` would silently invert the
/// check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegatedOperation {
    /// The principal actually signing the delegated record. The certificate's
    /// `delegate` must be exactly this principal (RFC 002 §2.3.1 "No
    /// impersonation").
    pub delegate: PrincipalId,
    /// The delegated record's own timestamp (`authored_at_ms` in the common
    /// case), used for the certificate's validity window and for the
    /// forward-only revocation rule.
    pub at_ms: i64,
    /// The action the record performs.
    pub action: DelegatedAction,
    /// The space the record targets, when the caller knows it.
    pub space: Option<SpaceId>,
}

/// Checks the parts of a certificate that do not depend on what it is used for:
/// self-consistency, the delegator's device authorization, and the signature.
///
/// The validity window is deliberately **not** checked here, because a window is
/// only meaningful against a record's timestamp; [`authorize_delegation`] checks
/// it per record.
///
/// # Shape rules
///
/// `passband-proto` already refuses a mismatched `cert_id`, a self-delegation, an
/// empty allow-list, and a window that does not advance at decode time. They are
/// re-checked here, with distinct typed refusals, because this crate accepts a
/// `DelegationCert` **struct** as well as wire bytes, and a struct can be built
/// in memory after decoding. Re-checking costs four comparisons and removes a
/// whole class of "trusted the decoder" bug.
///
/// # Errors
///
/// [`CryptoError::DelegationCertIdMismatch`] when `cert_id` is not
/// `BLAKE3(unsigned(cert))`, [`CryptoError::DelegationSelfDelegation`],
/// [`CryptoError::DelegationEmptyAllowList`],
/// [`CryptoError::DelegationInvalidWindow`] for the shape rules, the device-rule
/// variants of `authorize_device_at` for the signer, and the
/// signature refusals of [`crate::verify_signature`].
// r[impl req-cry-10]
pub fn verify_delegation_cert(
    cert: &DelegationCert,
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    let computed = DelegationId::from_bytes(cert.compute_cert_id());
    if cert.cert_id != computed {
        return Err(CryptoError::DelegationCertIdMismatch {
            claimed: cert.cert_id,
            computed,
        });
    }
    if cert.delegator == cert.delegate {
        return Err(CryptoError::DelegationSelfDelegation {
            principal: cert.delegator,
        });
    }
    if cert.allowed_actions.is_empty() {
        return Err(CryptoError::DelegationEmptyAllowList {
            delegator: cert.delegator,
        });
    }
    if cert.expires_at_ms <= cert.issued_at_ms {
        return Err(CryptoError::DelegationInvalidWindow {
            issued_at_ms: cert.issued_at_ms,
            expires_at_ms: cert.expires_at_ms,
        });
    }

    // A device-signed record is authorized at its own timestamp (RFC 002
    // §2.5.2): for a certificate that timestamp is `issued_at_ms`.
    let device = authorize_device_at(
        devices,
        admission,
        cert.delegator,
        cert.delegator_device_seq,
        cert.issued_at_ms,
    )?;
    verify_signed_object(&device.signer, cert, &cert.delegator_signature)
}

/// Decides whether `cert` grants `required` in `space`.
///
/// This is the scope rule alone — no signature, no timestamps. It answers "would
/// this certificate permit this action here if everything else checked out", so
/// a caller can preview authority before paying for signature work, and so the
/// refusal matrix is testable in isolation.
///
/// # Fail-closed scope
///
/// - `space_scope = None` means "any space" (RFC 002 §2.5.5), so it covers any
///   `space`, including `None`.
/// - `space_scope = Some(pinned)` covers exactly `Some(pinned)`. It does **not**
///   cover `None`: an operation that does not name a space cannot be shown to
///   happen inside the pinned one.
/// - `allowed_actions` is matched exactly. There is no wildcard inference and no
///   "empty set means everything": an empty allow-list is refused up front by
///   [`verify_delegation_cert`], and it grants nothing here.
///
/// # Errors
///
/// [`CryptoError::DelegationSpaceScopeMismatch`] when the space is not covered,
/// and [`CryptoError::DelegationActionNotGranted`] when the action is not in
/// `allowed_actions`.
// r[impl req-cry-10]
pub fn can_delegate(
    cert: &DelegationCert,
    required: &DelegatedAction,
    space: Option<SpaceId>,
) -> Result<(), CryptoError> {
    let covered = match (cert.space_scope, space) {
        // "None = any space" (RFC 002 §2.5.5): an unrestricted certificate.
        (None, _) => true,
        (Some(pinned), Some(target)) => pinned == target,
        // Pinned, but the operation names no space: cannot be confirmed.
        (Some(_), None) => false,
    };
    if !covered {
        return Err(CryptoError::DelegationSpaceScopeMismatch {
            granted: cert.space_scope,
            required: space,
        });
    }

    if !cert.allowed_actions.contains(required) {
        return Err(CryptoError::DelegationActionNotGranted {
            required: *required,
        });
    }
    Ok(())
}

/// Verifies the half of a `DelegationRevoke` that needs no certificate.
///
/// Device rule plus signature, at `revoked_at_ms` (the record's own timestamp,
/// RFC 002 §2.5.2). The delegator check is the *only* part that needs the
/// certificate, and RFC 002 §2.5.5 says a revoke "names `delegator` and its
/// device, so a verifier can check it before it holds the cert" — so a receiver
/// that has not seen the certificate yet can still refuse a forged revoke
/// instead of storing unauthenticated bytes.
///
/// # Errors
///
/// The device-rule variants for the signing device, and the signature refusals
/// of [`crate::verify_signature`].
pub fn verify_delegation_revoke_signature(
    revoke: &DelegationRevoke,
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    let device = authorize_device_at(
        devices,
        admission,
        revoke.delegator,
        revoke.delegator_device_seq,
        revoke.revoked_at_ms,
    )?;
    verify_signed_object(&device.signer, revoke, &revoke.signature)
}

/// Verifies one `DelegationRevoke` against the certificate it names.
///
/// A revoke travels as a `SignedRecord` (RFC 002 §2.5.8), so a receiver holding
/// one in hand needs to check it before storing it. It applies only if it names
/// the certificate's own `delegator` (RFC 002 §2.5.5), which is what stops one
/// principal from cancelling another's delegation by naming its `cert_id`.
///
/// The revoke's signer is authorized at `revoked_at_ms`, the record's own
/// timestamp (RFC 002 §2.5.2). A caller with no certificate in hand uses
/// [`verify_delegation_revoke_signature`], which is this function minus the
/// delegator comparison.
///
/// # Errors
///
/// [`CryptoError::DelegationRevokeDelegatorMismatch`] when the revoke names a
/// different delegator than the certificate, the device-rule variants for the
/// signing device, and the signature refusals of [`crate::verify_signature`].
pub fn verify_delegation_revoke(
    revoke: &DelegationRevoke,
    cert: &DelegationCert,
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    if revoke.delegator != cert.delegator {
        return Err(CryptoError::DelegationRevokeDelegatorMismatch {
            cert_delegator: cert.delegator,
            revoke_delegator: revoke.delegator,
        });
    }
    let device = authorize_device_at(
        devices,
        admission,
        revoke.delegator,
        revoke.delegator_device_seq,
        revoke.revoked_at_ms,
    )?;
    verify_signed_object(&device.signer, revoke, &revoke.signature)
}

/// Refuses a delegated record covered by a revocation (RFC 002 §2.5.4,
/// `REQ-CRY-10`).
///
/// `revokes` is every `DelegationRevoke` the caller holds. The scan:
///
/// 1. keeps only revokes naming this certificate **and** its `delegator` — a
///    revoke from anyone else is not about this certificate and is skipped, so a
///    third party cannot cancel a delegation by guessing a `cert_id`;
/// 2. keeps only revokes whose signature actually verifies. An unsigned or
///    forged revoke is refused here rather than trusted, and *ignored* rather
///    than surfaced as an error, so junk cannot be used to censor a valid
///    delegation;
/// 3. applies the forward-only rule to the earliest surviving cutoff:
///    `at_ms >= revoked_at_ms` is [`CryptoError::DelegationRevoked`], and
///    `at_ms < revoked_at_ms` needs prior-admission evidence or is
///    [`CryptoError::DelegationRevocationNeedsAdmissionEvidence`].
///
/// # The residual risk, stated out loud
///
/// Rule 2 of RFC 002 §2.5.4 exists because the holder of a compromised delegate
/// key picks its own timestamps: a record claiming to predate the revocation
/// proves nothing on its own. With [`crate::NoAdmissionEvidence`] (the default)
/// every such record is refused. A caller holding an ordered stream passes its
/// own [`AdmissionView`]. This function never silently treats "earlier
/// timestamp" as evidence.
///
/// # Errors
///
/// [`CryptoError::DelegationRevoked`],
/// [`CryptoError::DelegationRevocationNeedsAdmissionEvidence`], or the device and
/// signature refusals raised while verifying a candidate revoke — except that a
/// revoke which fails *verification* is skipped, as described above, and never
/// produces an error.
// r[impl req-cry-10]
pub fn check_delegation_revoked(
    cert: &DelegationCert,
    revokes: &[DelegationRevoke],
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
    at_ms: i64,
) -> Result<(), CryptoError> {
    // The earliest valid cutoff is the one that binds: a later revoke can never
    // make an already-covered record covered again.
    let mut earliest: Option<i64> = None;
    for revoke in revokes {
        if revoke.cert_id != cert.cert_id || revoke.delegator != cert.delegator {
            continue;
        }
        if verify_delegation_revoke(revoke, cert, devices, admission).is_err() {
            // Not a revocation: only the delegator's own signed cutoff binds.
            continue;
        }
        earliest = Some(earliest.map_or(revoke.revoked_at_ms, |current| {
            current.min(revoke.revoked_at_ms)
        }));
    }

    let Some(revoked_at_ms) = earliest else {
        return Ok(());
    };
    if at_ms >= revoked_at_ms {
        return Err(CryptoError::DelegationRevoked {
            cert_id: cert.cert_id,
            revoked_at_ms,
            at_ms,
        });
    }
    if !admission.admitted_before_revocation(&cert.delegator, cert.delegator_device_seq, at_ms) {
        return Err(CryptoError::DelegationRevocationNeedsAdmissionEvidence {
            cert_id: cert.cert_id,
            revoked_at_ms,
            at_ms,
        });
    }
    Ok(())
}

/// Checks that a proposal's `on_behalf_of` names the certificate being presented.
///
/// This is the join between the delegation rules and the record that uses them.
/// `ProposalPayload.on_behalf_of` is an `Option<DelegationRef>` carrying a
/// `cert_id` and a `delegator` (RFC 005 §4.2), while a verifier is handed a
/// `DelegationCert`. Both have to agree, or one of two things is true: the
/// proposal claims to act for a delegator whose certificate is not the one being
/// shown, or a certificate is being shown for a proposal that does not cite it.
/// Either way the attribution a client renders ("`jade` on behalf of `@ellie`")
/// would be a lie, so it is refused.
///
/// `None` means "this record is not delegated" and is accepted: a plain proposal
/// asserts its author's own authority, and `authorize_delegation` is simply not
/// called for it.
///
/// # Errors
///
/// [`CryptoError::DelegationRefMismatch`] when the reference and the certificate
/// disagree.
// r[impl req-cry-10]
pub fn check_delegation_reference(
    reference: Option<&passband_proto::DelegationRef>,
    cert: &DelegationCert,
) -> Result<(), CryptoError> {
    let Some(reference) = reference else {
        return Ok(());
    };
    if reference.cert_id != cert.cert_id || reference.delegator != cert.delegator {
        return Err(CryptoError::DelegationRefMismatch {
            found_cert: reference.cert_id,
            found_delegator: reference.delegator,
        });
    }
    Ok(())
}

/// The whole delegation decision for one operation, in fail-closed order.
///
/// 1. the certificate is coherent and signed by its delegator's active device
///    ([`verify_delegation_cert`]);
/// 2. its `delegate` is the principal actually acting (a certificate cannot be
///    replayed onto a different principal);
/// 3. the operation sits inside the validity window;
/// 4. the delegator has not revoked it for a record at this time
///    ([`check_delegation_revoked`]);
/// 5. the action and space are granted ([`can_delegate`]).
///
/// Revocation is checked **before** scope so the refusal a caller sees is the
/// one that matters most: a revoked certificate is refused whatever it appears to
/// permit.
///
/// This does not look at `on_behalf_of`; call [`check_delegation_reference`] with
/// the proposal's reference first, so a certificate cannot be paired with a
/// proposal that cites a different delegator.
///
/// # Errors
///
/// [`CryptoError::DelegationWrongDelegate`], [`CryptoError::DelegationNotYetValid`],
/// [`CryptoError::DelegationExpired`], and every variant of the three functions
/// above.
// r[impl req-cry-10]
pub fn authorize_delegation(
    cert: &DelegationCert,
    operation: &DelegatedOperation,
    revokes: &[DelegationRevoke],
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    verify_delegation_cert(cert, devices, admission)?;

    if cert.delegate != operation.delegate {
        return Err(CryptoError::DelegationWrongDelegate {
            expected: cert.delegate,
            found: operation.delegate,
        });
    }

    if operation.at_ms < cert.issued_at_ms {
        return Err(CryptoError::DelegationNotYetValid {
            issued_at_ms: cert.issued_at_ms,
            at_ms: operation.at_ms,
        });
    }
    if operation.at_ms > cert.expires_at_ms {
        return Err(CryptoError::DelegationExpired {
            expires_at_ms: cert.expires_at_ms,
            at_ms: operation.at_ms,
        });
    }

    check_delegation_revoked(cert, revokes, devices, admission, operation.at_ms)?;
    can_delegate(cert, &operation.action, operation.space)
}

/// Refuses a certificate that would let its delegate re-delegate.
///
/// RFC 002 §2.5.5 pins depth at exactly one, and it says how the rule is
/// enforced:
///
/// > No transitive re-delegation follows from the signer rule. A cert is valid
/// > only under a device key of its own `delegator`, and a `DelegationRef`
/// > resolves exactly one cert whose `delegate == Node.author`. Verifiers MUST
/// > NOT follow chains.
///
/// So the structural rule is not "no two certificates may be related" — `A -> B`
/// and `B -> C` are both perfectly legal, because `B` may delegate its **own**
/// authority. What is forbidden is a certificate that acts through authority it
/// was itself granted, which is exactly a `DelegationRef` on the delegation.
///
/// This function is that check. Call it with a certificate being presented as the
/// authority for a delegated record:
///
/// - `cert` is the certificate the record relies on;
/// - `relying_cert` is the certificate that authorized `cert.delegator`, when
///   `cert.delegator` is itself acting under a delegation (`None` when it is
///   acting in its own right).
///
/// The two facts together establish a chain: `cert` delegates authority, and its
/// delegator only holds that authority through another certificate. A verifier
/// must refuse rather than resolve the outer certificate, because resolving it
/// would be following the chain.
///
/// Callers that hold a flattened set of certificates can express the same thing
/// directly: for the record's certificate, find the cert whose `delegate` is that
/// certificate's `delegator`, and pass it as `relying_cert`.
///
/// # Errors
///
/// [`CryptoError::DelegationChainNotAllowed`] naming the `delegator` that is
/// itself acting under a delegation.
// r[impl req-cry-10]
pub fn verify_no_delegation_chain(
    cert: &DelegationCert,
    relying_cert: Option<&DelegationCert>,
) -> Result<(), CryptoError> {
    let Some(outer) = relying_cert else {
        return Ok(());
    };
    // The outer certificate must authorize exactly this delegator. If it names
    // someone else it is not `cert`'s authority, so it cannot make a chain —
    // matching the `DelegationRef` resolution rule above.
    if outer.delegate != cert.delegator {
        return Ok(());
    }
    Err(CryptoError::DelegationChainNotAllowed {
        delegator: cert.delegator,
    })
}
