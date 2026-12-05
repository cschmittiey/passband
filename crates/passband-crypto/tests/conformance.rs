//! The pinned fixtures must be internally consistent (RFC 002 §2.5.9).
//!
//! These assertions do not go through `passband-crypto`'s verification API: they
//! re-derive every pinned value from the raw bytes with the same libraries an
//! independent implementation would use. That is deliberate. If the re-derivation
//! and the literal disagree, either the fixture was regenerated carelessly or the
//! wire contract drifted, and both are merge blockers.
//!
//! The crypto-level tests (`key_log`, `signatures`, `delegation`, `end_to_end`)
//! then prove the crate agrees with these same bytes.

mod common;

use ed25519_consensus::{Signature as EdSignature, VerificationKey};
use passband_proto::{
    KeyLogEntry, PRINCIPAL_DOMAIN, SignatureContext, canonical_decode, encode_hex, signing_message,
};

use common::fixtures::*;

fn decode_ed(hex_literal: &str) -> EdSignature {
    let bytes = bytes(hex_literal);
    let array: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .expect("ed25519 signatures are 64 bytes");
    EdSignature::from(array)
}

fn verifying_key(hex_literal: &str) -> VerificationKey {
    let bytes = bytes(hex_literal);
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .expect("ed25519 public keys are 32 bytes");
    VerificationKey::try_from(array).expect("the fixture key is a valid Edwards point")
}

/// Splits a `Signature::Hybrid` out of a decoded record, panicking on `Ed25519`.
fn hybrid_parts(signature: &passband_proto::Signature) -> ([u8; 64], &[u8]) {
    match signature {
        passband_proto::Signature::Hybrid { ed25519, ml_dsa_65 } => {
            (*ed25519, ml_dsa_65.as_slice())
        },
        passband_proto::Signature::Ed25519(_) => panic!("this fixture is hybrid signed"),
    }
}

// r[verify req-cry-11]
#[test]
fn genesis_fixture_reproduces_principal_id() {
    let genesis: KeyLogEntry =
        canonical_decode(&bytes(GENESIS_RECORD_CBOR)).expect("genesis fixture decodes");
    genesis
        .validate()
        .expect("genesis fixture is structurally valid");

    // The unsigned form is exactly the bytes the fixture pinned, so the digest and
    // the domain-separated identity both have a single preimage.
    assert_eq!(hex(&genesis.unsigned_cbor()), GENESIS_UNSIGNED_CBOR);
    assert_eq!(hex(&genesis.entry_digest()), GENESIS_ENTRY_DIGEST);
    assert_eq!(
        encode_hex(genesis.principal_id().expect("genesis entry").as_bytes()),
        PRINCIPAL_ID
    );

    // An independent implementation can build the identity from the domain prefix
    // and the pinned unsigned bytes without touching our code paths.
    let mut preimage = bytes(PRINCIPAL_DOMAIN_HEX);
    preimage.extend_from_slice(&bytes(GENESIS_UNSIGNED_CBOR));
    let independent: [u8; 32] = blake3::hash(&preimage).into();
    assert_eq!(
        hex(&independent),
        PRINCIPAL_ID,
        "PrincipalId = BLAKE3(domain || unsigned genesis) independently"
    );
    assert_eq!(PRINCIPAL_DOMAIN, b"passband:v1:principal");
}

// r[verify req-cry-08]
#[test]
fn genesis_fixture_signs_under_the_key_log_context() {
    let genesis: KeyLogEntry =
        canonical_decode(&bytes(GENESIS_RECORD_CBOR)).expect("genesis fixture decodes");
    let (ed_sig, _ml_sig) = hybrid_parts(&genesis.signature);

    assert_eq!(hex(&ed_sig), GENESIS_SIGNATURE_ED25519);
    assert_eq!(
        hex(&signing_message(
            SignatureContext::KeyLog,
            &genesis.entry_digest()
        )),
        GENESIS_SIGNING_MESSAGE
    );
    assert!(
        GENESIS_SIGNING_MESSAGE.starts_with(CONTEXT_KEY_LOG),
        "the Ed25519 message is ctx || digest"
    );

    verifying_key(ROOT_ED25519_PUB)
        .verify(
            &decode_ed(GENESIS_SIGNATURE_ED25519),
            &bytes(GENESIS_SIGNING_MESSAGE),
        )
        .expect("the pinned genesis signature verifies over the pinned message");

    // The same digest under a different context is a different message, so this
    // signature cannot be replayed as a node or delegation signature.
    for ctx in [
        SignatureContext::Node,
        SignatureContext::DelegationCert,
        SignatureContext::Governance,
    ] {
        let wrong = signing_message(ctx, &genesis.entry_digest());
        assert_ne!(wrong, bytes(GENESIS_SIGNING_MESSAGE));
        assert!(
            verifying_key(ROOT_ED25519_PUB)
                .verify(&decode_ed(GENESIS_SIGNATURE_ED25519), &wrong)
                .is_err(),
            "a key-log signature must not verify under {ctx}"
        );
    }
}

/// The second principal in the chain must be a principal in its own right: its
/// `PrincipalId` has to derive from its own genesis entry, not be an opaque
/// constant a fixture could invent. That is what makes `A -> B` a delegation to a
/// real identity rather than to a placeholder byte pattern.
// r[verify req-cry-10]
#[test]
fn delegation_chain_second_principal_derives_from_its_own_genesis() {
    let log: passband_proto::PrincipalKeyLog =
        canonical_decode(&bytes(DELEGATE_KEY_LOG_CBOR)).expect("delegate log decodes");
    assert_eq!(log.entries().len(), 2, "genesis, then device 1");

    let genesis = &log.entries()[0];
    genesis.validate().expect("delegate genesis is valid");
    assert_eq!(hex(&genesis.entry_digest()), DELEGATE_GENESIS_ENTRY_DIGEST);
    assert_eq!(
        encode_hex(genesis.principal_id().expect("genesis").as_bytes()),
        DELEGATE_PRINCIPAL_ID
    );
    assert_eq!(
        encode_hex(log.principal_id().as_bytes()),
        DELEGATE_PRINCIPAL_ID
    );

    // Independently: BLAKE3("passband:v1:principal" || unsigned genesis), exactly
    // as the first principal's identity is derived.
    let mut preimage = bytes(PRINCIPAL_DOMAIN_HEX);
    preimage.extend_from_slice(&genesis.unsigned_cbor());
    let independent: [u8; 32] = blake3::hash(&preimage).into();
    assert_eq!(hex(&independent), DELEGATE_PRINCIPAL_ID);

    // The device B signs with is the one B's own log certifies.
    assert_eq!(
        hex(&log.entries()[1].entry_digest()),
        DELEGATE_DEVICE_ENTRY_DIGEST
    );
    let passband_proto::KeyLogOp::DeviceCertIssue {
        device_seq,
        device_ed25519,
        ..
    } = &log.entries()[1].op
    else {
        panic!("entry 1 is DeviceCertIssue");
    };
    assert_eq!(*device_seq, 1);
    assert_eq!(
        encode_hex(device_ed25519.as_slice()),
        DELEGATE_DEVICE_ED25519_PUB
    );
}

/// Both legs of the delegation fixture are byte-exact: `cert_id` covers
/// `unsigned(cert)` and nothing else, and the Ed25519 half verifies over
/// `passband:v1:delegation-cert || cert_id` with the delegator's own device key.
// r[verify req-cry-10]
#[test]
fn delegation_chain_fixture_ids_and_signatures_are_pinned() {
    let a_to_b: passband_proto::DelegationCert =
        canonical_decode(&bytes(CERT_A_TO_B_CBOR)).expect("A -> B decodes");
    a_to_b.validate().expect("A -> B is structurally valid");
    assert_eq!(hex(&a_to_b.unsigned_cbor()), CERT_A_TO_B_UNSIGNED_CBOR);
    assert_eq!(hex(&a_to_b.compute_cert_id()), CERT_A_TO_B_ID);
    assert_eq!(encode_hex(a_to_b.cert_id.as_bytes()), CERT_A_TO_B_ID);

    // `cert_id` is the hash of the signature-absent, id-absent form: neither the id
    // nor the signature may appear anywhere in the preimage.
    let preimage = bytes(CERT_A_TO_B_UNSIGNED_CBOR);
    assert!(!preimage.windows(32).any(|w| w == bytes(CERT_A_TO_B_ID)));
    let independent: [u8; 32] = blake3::hash(&preimage).into();
    assert_eq!(hex(&independent), CERT_A_TO_B_ID);

    // The legs join the two pinned principals: A -> B delegates to B, and B -> C
    // has B as its delegator. That shape is what `verify_no_delegation_chain`
    // refuses when B's authority is itself held by delegation.
    assert_eq!(encode_hex(a_to_b.delegator.as_bytes()), PRINCIPAL_ID);
    assert_eq!(
        encode_hex(a_to_b.delegate.as_bytes()),
        DELEGATE_PRINCIPAL_ID
    );

    let b_to_c: passband_proto::DelegationCert =
        canonical_decode(&bytes(CERT_B_TO_C_CBOR)).expect("B -> C decodes");
    b_to_c.validate().expect("B -> C is structurally valid");
    assert_eq!(hex(&b_to_c.unsigned_cbor()), CERT_B_TO_C_UNSIGNED_CBOR);
    assert_eq!(hex(&b_to_c.compute_cert_id()), CERT_B_TO_C_ID);
    assert_eq!(
        encode_hex(b_to_c.delegator.as_bytes()),
        DELEGATE_PRINCIPAL_ID
    );
    assert_ne!(
        a_to_b.cert_id, b_to_c.cert_id,
        "two certificates over different content never share an id"
    );

    // Both Ed25519 halves verify under the delegation-cert context with the
    // delegator's certified device key.
    for (cert, key, id_hex) in [
        (&a_to_b, DEVICE_A_ED25519_PUB, CERT_A_TO_B_ID),
        (&b_to_c, DELEGATE_DEVICE_ED25519_PUB, CERT_B_TO_C_ID),
    ] {
        // A -> B is hybrid (B has a certified ML-DSA-65 key); B -> C is Ed25519-only,
        // because B's device certificate carries no PQ key. Both are legal device
        // signatures, and the Ed25519 half is the half this test can check without
        // the `ml-dsa` feature.
        let ed25519: [u8; 64] = match &cert.delegator_signature {
            passband_proto::Signature::Ed25519(bytes) => *bytes,
            passband_proto::Signature::Hybrid { ed25519, .. } => *ed25519,
        };
        let id: [u8; 32] = bytes(id_hex)
            .as_slice()
            .try_into()
            .expect("32-byte cert id");
        let signature = EdSignature::from(ed25519);
        verifying_key(key)
            .verify(
                &signature,
                &signing_message(SignatureContext::DelegationCert, &id),
            )
            .expect("the delegator's device key verifies the certificate");

        // And not under the node context: the same bytes are a different message.
        assert!(
            verifying_key(key)
                .verify(&signature, &signing_message(SignatureContext::Node, &id))
                .is_err(),
            "a delegation certificate must not verify as a node"
        );
    }
}
