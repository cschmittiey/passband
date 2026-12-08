//! Delegation certificate enforcement (RFC 002 §2.3.1, §2.5.5, `REQ-CRY-10`).
//!
//! Every rejection here is a case the requirement names, and each has its own
//! error variant, so the table in [`refusal_matrix_distinguishes_every_case`]
//! fails if two distinct refusals ever collapse into one.
//!
//! Needs the `ml-dsa` feature: the fixtures replay real key logs, and replay
//! authenticates every hybrid key-log signature (RFC 002 §2.5.3).

#![cfg(feature = "ml-dsa")]

mod policy;

use passband_crypto::{
    CryptoError, DelegatedAction, DelegatedOperation, DelegationId, DelegationRef,
    NoAdmissionEvidence, ProposedActionKind, SignatureContext, SpaceId, authorize_delegation,
    can_delegate, check_delegation_reference, check_delegation_revoked, verify_delegation_cert,
    verify_delegation_revoke, verify_no_delegation_chain,
};
use passband_proto::SignedObject;
use policy::{CertSpec, Principal, assert_err, cert_signed_in, revoke};

const ISSUED: i64 = 1_700_000_000_000;
const EXPIRES: i64 = 1_800_000_000_000;

fn space(byte: u8) -> SpaceId {
    SpaceId::from_bytes([byte; 32])
}

fn proposal(kind: ProposedActionKind) -> DelegatedAction {
    DelegatedAction::Propose { action_kind: kind }
}

// r[verify req-cry-10]
#[test]
fn valid_delegation_is_accepted() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    let resolver = delegator.resolver();
    verify_delegation_cert(&cert, &resolver, &NoAdmissionEvidence)
        .expect("a correctly signed cert verifies");

    let operation = DelegatedOperation {
        delegate: delegate.id,
        at_ms: ISSUED + 1_000,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };
    authorize_delegation(&cert, &operation, &[], &resolver, &NoAdmissionEvidence)
        .expect("in-window, in-scope, unrevoked delegation authorizes");
}

// r[verify req-cry-10]
#[test]
fn wrong_signer_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let impostor = Principal::human(3);

    let spec = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    );
    // `delegator_device_seq` resolves to the delegator's real certificate, but
    // the bytes were signed with the impostor's key. The device rules pass and
    // the signature rule is what refuses: authorization and validity are
    // separate, and this is the case where authorization succeeds.
    let cert = spec.signed_by(&impostor);
    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::InvalidEd25519Signature,
    );
}

// r[verify req-cry-10]
#[test]
fn an_uncertified_device_seq_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let mut spec = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    );
    // `device_seq` 4 was never issued in the delegator's key log, so there is no
    // key to check anything against. Refusing here is what stops a verifier from
    // trying every certified device until one matches.
    spec.delegator_device_seq = 4;
    let cert = spec.signed_by(&delegator);

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::UnknownDevice {
            principal: delegator.id,
            device_seq: 4,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn signature_from_a_different_context_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let spec = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    );
    // Right key, right digest, wrong context: `REQ-CRY-08` says this must fail.
    let cert = cert_signed_in(&spec, &delegator, SignatureContext::Governance);

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::InvalidEd25519Signature,
    );
}

// r[verify req-cry-10]
#[test]
fn expired_delegation_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    let operation = DelegatedOperation {
        delegate: delegate.id,
        at_ms: EXPIRES + 1,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };
    assert_err(
        authorize_delegation(
            &cert,
            &operation,
            &[],
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationExpired {
            expires_at_ms: EXPIRES,
            at_ms: EXPIRES + 1,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn the_expiry_boundary_is_inclusive() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    let operation = |at_ms| DelegatedOperation {
        delegate: delegate.id,
        at_ms,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };

    // RFC 002 §2.3.1 rejects `authored_at_ms > cert.expires_at_ms`, so the
    // expiry instant itself is still covered.
    authorize_delegation(
        &cert,
        &operation(EXPIRES),
        &[],
        &delegator.resolver(),
        &NoAdmissionEvidence,
    )
    .expect("the expiry instant is covered");
    assert_err(
        authorize_delegation(
            &cert,
            &operation(EXPIRES + 1),
            &[],
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationExpired {
            expires_at_ms: EXPIRES,
            at_ms: EXPIRES + 1,
        },
    );

    // And nothing before issuance is covered either.
    assert_err(
        authorize_delegation(
            &cert,
            &operation(ISSUED - 1),
            &[],
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationNotYetValid {
            issued_at_ms: ISSUED,
            at_ms: ISSUED - 1,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn a_revocation_kept_before_its_certificate_applies_once_the_certificate_arrives() {
    // RFC 002 §2.5.5 keeps a revoke that arrives before its certificate so it applies
    // when the certificate does. Nothing covered that promise: the Hub fixture refuses
    // a delegated proposal even with no revoke present, so a refusal proved nothing.
    // Here the control arm is clean — the same certificate, the same operation, no
    // revoke — and only the revoke's presence changes the answer.
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    let operation = DelegatedOperation {
        delegate: delegate.id,
        at_ms: ISSUED + 1_000,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };

    // Control: the certificate alone authorizes the operation.
    authorize_delegation(
        &cert,
        &operation,
        &[],
        &delegator.resolver(),
        &NoAdmissionEvidence,
    )
    .expect("a clean control: no revoke, the delegation authorizes");

    // The revoke was signed before the verifier held the certificate — it names the
    // delegator and its device, which is all its signature needs (RFC 002 §2.5.5) —
    // and it is kept. Once the certificate is in hand the same revoke binds against it,
    // refusing the operation at or after its timestamp.
    let kept_early = revoke(&cert, &delegator, ISSUED + 500);
    verify_delegation_revoke(
        &kept_early,
        &cert,
        &delegator.resolver(),
        &NoAdmissionEvidence,
    )
    .expect("a kept revoke verifies against the certificate once it arrives");
    assert_err(
        authorize_delegation(
            &cert,
            &operation,
            std::slice::from_ref(&kept_early),
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationRevoked {
            cert_id: cert.cert_id,
            revoked_at_ms: ISSUED + 500,
            at_ms: operation.at_ms,
        },
    );

    // And the kept revoke does not silently cancel some other delegation by the same
    // delegator: `check_delegation_revoked` binds a revoke only to the certificate its
    // `cert_id` names. (Deliberately not `verify_delegation_revoke` here — that
    // function checks the delegator and signature, and `cert_id` filtering is the
    // caller's job, which is exactly what this asserts.)
    let other = Principal::human(3);
    let unrelated = CertSpec::new(
        &delegator,
        &other,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    check_delegation_revoked(
        &unrelated,
        std::slice::from_ref(&kept_early),
        &delegator.resolver(),
        &NoAdmissionEvidence,
        ISSUED + 1_000,
    )
    .expect("a revoke for another cert_id does not bind this certificate");
}

// r[verify req-cry-10]
#[test]
fn revoked_delegation_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    let revoked_at_ms = ISSUED + 5_000;
    let revokes = [revoke(&cert, &delegator, revoked_at_ms)];

    let operation = DelegatedOperation {
        delegate: delegate.id,
        at_ms: revoked_at_ms,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };
    assert_err(
        authorize_delegation(
            &cert,
            &operation,
            &revokes,
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationRevoked {
            cert_id: cert.cert_id,
            revoked_at_ms,
            at_ms: revoked_at_ms,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn a_record_before_the_revocation_needs_admission_evidence() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    let revoked_at_ms = ISSUED + 5_000;
    let revokes = [revoke(&cert, &delegator, revoked_at_ms)];
    let at_ms = ISSUED + 1_000;

    assert_err(
        check_delegation_revoked(
            &cert,
            &revokes,
            &delegator.resolver(),
            &NoAdmissionEvidence,
            at_ms,
        ),
        CryptoError::DelegationRevocationNeedsAdmissionEvidence {
            cert_id: cert.cert_id,
            revoked_at_ms,
            at_ms,
        },
    );

    // With stream evidence the pre-revocation record is allowed through, which is
    // the only way RFC 002 §2.5.4 rule 2 ever admits one.
    check_delegation_revoked(
        &cert,
        &revokes,
        &delegator.resolver(),
        &policy::EverythingAdmitted,
        at_ms,
    )
    .expect("stream evidence admits a pre-revocation record");
}

// r[verify req-cry-10]
#[test]
fn a_forged_revocation_cannot_cancel_a_delegation() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let attacker = Principal::human(9);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // Same cert_id, same delegator, but signed by someone who is not the
    // delegator's device. If this were honoured, anyone could censor any
    // delegation by guessing its id.
    let mut forged = revoke(&cert, &delegator, ISSUED + 10);
    forged.signature = attacker.sign_object(&forged);

    check_delegation_revoked(
        &cert,
        &[forged],
        &delegator.resolver(),
        &NoAdmissionEvidence,
        ISSUED + 1_000,
    )
    .expect("an unverifiable revocation is not authoritative");
}

// r[verify req-cry-10]
#[test]
fn a_revocation_naming_another_delegator_is_refused() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let other = Principal::human(3);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // `other` tries to revoke `delegator`'s certificate by naming itself as the
    // delegator: a perfectly valid signature over a perfectly valid shape, with
    // only the delegator identity standing in the way.
    let mut hijacked = revoke(&cert, &other, ISSUED + 10);
    hijacked.delegator = other.id;
    hijacked.delegator_device_seq = other.device_seq;
    hijacked.signature = other.sign_object(&hijacked);

    assert_err(
        verify_delegation_revoke(&hijacked, &cert, &other.resolver(), &NoAdmissionEvidence),
        CryptoError::DelegationRevokeDelegatorMismatch {
            cert_delegator: delegator.id,
            revoke_delegator: other.id,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn over_scoped_action_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // `Moderate` was never granted. There is no parent/prefix inference: an
    // allow-list is literal.
    assert_err(
        can_delegate(&cert, &proposal(ProposedActionKind::Moderate), None),
        CryptoError::DelegationActionNotGranted {
            required: proposal(ProposedActionKind::Moderate),
        },
    );

    // The granted action still passes, so the refusal is about scope and not a
    // broken certificate.
    can_delegate(&cert, &proposal(ProposedActionKind::NameTopic), None)
        .expect("the granted action is covered");
}

// r[verify req-cry-10]
#[test]
fn space_scope_is_matched_exactly() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let pinned = space(0x11);
    let other = space(0x22);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .scoped_to(pinned)
    .signed_by(&delegator);

    can_delegate(
        &cert,
        &proposal(ProposedActionKind::NameTopic),
        Some(pinned),
    )
    .expect("the pinned space is covered");

    assert_err(
        can_delegate(&cert, &proposal(ProposedActionKind::NameTopic), Some(other)),
        CryptoError::DelegationSpaceScopeMismatch {
            granted: Some(pinned),
            required: Some(other),
        },
    );

    // An operation that names no space cannot be shown to sit inside a pinned
    // certificate, so it fails closed rather than being assumed to match.
    assert_err(
        can_delegate(&cert, &proposal(ProposedActionKind::NameTopic), None),
        CryptoError::DelegationSpaceScopeMismatch {
            granted: Some(pinned),
            required: None,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn an_unrestricted_certificate_covers_every_space() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // `space_scope: None` means "any space" (RFC 002 §2.5.5), so it covers both a
    // named space and the unnamed case.
    can_delegate(
        &cert,
        &proposal(ProposedActionKind::NameTopic),
        Some(space(1)),
    )
    .expect("any space");
    can_delegate(&cert, &proposal(ProposedActionKind::NameTopic), None).expect("any space");
}

// r[verify req-cry-10]
#[test]
fn replayed_into_the_wrong_principal_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let victim = Principal::human(3);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // `victim` presents a certificate whose `delegate` is somebody else. The
    // certificate is genuine; it is simply not about the victim.
    let operation = DelegatedOperation {
        delegate: victim.id,
        at_ms: ISSUED + 1_000,
        action: proposal(ProposedActionKind::NameTopic),
        space: None,
    };
    assert_err(
        authorize_delegation(
            &cert,
            &operation,
            &[],
            &delegator.resolver(),
            &NoAdmissionEvidence,
        ),
        CryptoError::DelegationWrongDelegate {
            expected: delegate.id,
            found: victim.id,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn a_relabelled_cert_id_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let mut cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // Swap the ID for another certificate's: the signature then covers a digest
    // that is not this ID, and a verifier that trusted `cert_id` would attribute
    // a revocation to the wrong certificate.
    let claimed = DelegationId::from_bytes([0xee; 32]);
    cert.cert_id = claimed;
    let computed = DelegationId::from_bytes(cert.compute_cert_id());
    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::DelegationCertIdMismatch { claimed, computed },
    );
}

// r[verify req-cry-10]
#[test]
fn re_signed_after_mutation_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let mut cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // Escalate the allow-list after signing. `cert_id` now covers the new action
    // so it is recomputed — but the signature still covers the old digest.
    cert.allowed_actions = [
        proposal(ProposedActionKind::NameTopic),
        proposal(ProposedActionKind::Moderate),
    ]
    .into_iter()
    .collect();
    cert.cert_id = DelegationId::from_bytes(cert.compute_cert_id());

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::InvalidEd25519Signature,
    );
}

// r[verify req-cry-10]
#[test]
fn a_certificate_from_a_rotated_out_device_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // The device was revoked before the certificate was issued. A device-signed
    // record is judged at its own timestamp (RFC 002 §2.5.2), so this is rule 1
    // of §2.5.4, not the admission-evidence rule.
    let resolver = delegator.resolver().revoked_at(ISSUED - 1);
    assert_err(
        verify_delegation_cert(&cert, &resolver, &NoAdmissionEvidence),
        CryptoError::DeviceRevoked {
            device_seq: cert.delegator_device_seq,
            revoked_at_ms: ISSUED - 1,
            at_ms: ISSUED,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn a_certificate_from_an_expired_device_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    let resolver = delegator.resolver().expiring_at(ISSUED - 1);
    assert_err(
        verify_delegation_cert(&cert, &resolver, &NoAdmissionEvidence),
        CryptoError::DeviceExpired {
            device_seq: cert.delegator_device_seq,
            expires_at_ms: ISSUED - 1,
            at_ms: ISSUED,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn self_delegation_is_rejected() {
    let delegator = Principal::human(1);
    let mut cert = CertSpec::new(
        &delegator,
        &delegator,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .build();
    // `CertSpec::build` recomputes `cert_id`, so the shape check is what fires.
    cert.delegator_signature = delegator.sign_object(&cert);

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::DelegationSelfDelegation {
            principal: delegator.id,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn an_empty_allow_list_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let mut spec = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    );
    spec.allowed_actions.clear();
    let cert = spec.signed_by(&delegator);

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::DelegationEmptyAllowList {
            delegator: delegator.id,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn a_non_advancing_window_is_rejected() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        ISSUED,
    )
    .signed_by(&delegator);

    assert_err(
        verify_delegation_cert(&cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::DelegationInvalidWindow {
            issued_at_ms: ISSUED,
            expires_at_ms: ISSUED,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn re_delegating_through_a_delegation_is_refused() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    // alice -> bob, and bob -> carol issued while bob is acting under alice's
    // certificate. `bob` is delegating authority he only holds by delegation, so
    // the second certificate is a depth-2 link and must be refused.
    let alice_to_bob = CertSpec::new(&alice, &bob, ProposedActionKind::NameTopic, ISSUED, EXPIRES)
        .signed_by(&alice);
    let bob_to_carol =
        CertSpec::new(&bob, &carol, ProposedActionKind::NameTopic, ISSUED, EXPIRES).signed_by(&bob);

    assert_err(
        verify_no_delegation_chain(&bob_to_carol, Some(&alice_to_bob)),
        CryptoError::DelegationChainNotAllowed { delegator: bob.id },
    );

    // And with the legs the other way round the shape is not a chain at all: the
    // outer cert authorizes a delegator that is not `cert.delegator`.
    assert_eq!(alice_to_bob.delegate, bob.id);
    assert_eq!(bob_to_carol.delegator, bob.id);
}

// r[verify req-cry-10]
#[test]
fn a_principal_may_delegate_its_own_authority() {
    let alice = Principal::human(1);
    let bob = Principal::human(2);
    let carol = Principal::human(3);

    // `bob` delegates his own authority to `carol`. Both certificates exist and
    // one's delegator is the other's delegate, but `bob` is not acting under the
    // alice -> bob certificate: nothing is passed as `relying_cert`. RFC 002
    // §2.5.5 permits this — only *re*-delegation is forbidden.
    let bob_to_carol =
        CertSpec::new(&bob, &carol, ProposedActionKind::NameTopic, ISSUED, EXPIRES).signed_by(&bob);

    verify_no_delegation_chain(&bob_to_carol, None)
        .expect("delegating your own authority is a depth-1 delegation");

    // A `relying_cert` that authorizes somebody else cannot make a chain either.
    let alice_to_carol = CertSpec::new(
        &alice,
        &carol,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&alice);
    verify_no_delegation_chain(&bob_to_carol, Some(&alice_to_carol))
        .expect("the outer cert does not authorize bob, so there is no chain");
}

// r[verify req-cry-10]
#[test]
fn the_proposal_reference_must_name_the_presented_certificate() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);

    // A proposal that cites this certificate is consistent.
    let matching = DelegationRef {
        cert_id: cert.cert_id,
        delegator: delegator.id,
    };
    check_delegation_reference(Some(&matching), &cert).expect("matching reference");

    // A non-delegated record needs no reference at all.
    check_delegation_reference(None, &cert).expect("no reference is not an error");

    // A proposal citing a different cert must not be paired with this one.
    let other_cert = DelegationId::from_bytes([0x77; 32]);
    let wrong_cert = DelegationRef {
        cert_id: other_cert,
        delegator: delegator.id,
    };
    assert_err(
        check_delegation_reference(Some(&wrong_cert), &cert),
        CryptoError::DelegationRefMismatch {
            found_cert: other_cert,
            found_delegator: delegator.id,
        },
    );

    // Nor may it cite this cert while naming a different delegator: the
    // attribution a client renders would name the wrong principal.
    let wrong_delegator = DelegationRef {
        cert_id: cert.cert_id,
        delegator: Principal::human(4).id,
    };
    assert_err(
        check_delegation_reference(Some(&wrong_delegator), &cert),
        CryptoError::DelegationRefMismatch {
            found_cert: cert.cert_id,
            found_delegator: Principal::human(4).id,
        },
    );
}

// r[verify req-cry-10]
#[test]
fn refusal_matrix_distinguishes_every_case() {
    // The requirement names six rejections, and a caller that has to react
    // differently to "expired" and "revoked" cannot do so if they collapse. Lock
    // the variants down as a table so a future refactor cannot merge two.
    let cases: [(CryptoError, &str); 6] = [
        (
            CryptoError::DelegationExpired {
                expires_at_ms: 2,
                at_ms: 3,
            },
            "expired",
        ),
        (
            CryptoError::DelegationRevoked {
                cert_id: DelegationId::from_bytes([1; 32]),
                revoked_at_ms: 2,
                at_ms: 3,
            },
            "revoked",
        ),
        (
            CryptoError::DelegationWrongDelegate {
                expected: policy::Principal::human(1).id,
                found: policy::Principal::human(2).id,
            },
            "wrong delegate",
        ),
        (
            CryptoError::DelegationActionNotGranted {
                required: proposal(ProposedActionKind::Moderate),
            },
            "over-scoped",
        ),
        (
            CryptoError::DelegationChainNotAllowed {
                delegator: policy::Principal::human(2).id,
            },
            "re-delegation chain",
        ),
        (CryptoError::InvalidEd25519Signature, "wrong signer"),
    ];
    for (index, (case, label)) in cases.iter().enumerate() {
        for (other_index, (other, _)) in cases.iter().enumerate() {
            if index != other_index {
                assert_ne!(case, other, "{label} collapsed with another refusal");
            }
        }
    }
}

// r[verify req-cry-10]
#[test]
fn a_signed_revocation_verifies_against_its_certificate() {
    let delegator = Principal::human(1);
    let delegate = Principal::human(2);
    let cert = CertSpec::new(
        &delegator,
        &delegate,
        ProposedActionKind::NameTopic,
        ISSUED,
        EXPIRES,
    )
    .signed_by(&delegator);
    let revoke = revoke(&cert, &delegator, ISSUED + 100);

    verify_delegation_revoke(&revoke, &cert, &delegator.resolver(), &NoAdmissionEvidence)
        .expect("a correctly signed revocation verifies");

    // And the same bytes under a different context do not.
    let mut wrong = revoke.clone();
    wrong.signature = delegator.sign(SignatureContext::DelegationCert, &wrong.signing_digest());
    assert_err(
        verify_delegation_revoke(&wrong, &cert, &delegator.resolver(), &NoAdmissionEvidence),
        CryptoError::InvalidEd25519Signature,
    );
}
