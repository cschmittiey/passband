//! Author-signature verification for DAG nodes (RFC 001 §2.1, RFC 002 §2.5.2,
//! §2.5.4).
//!
//! Covers `REQ-CRY-01` (a node whose signature is invalid or mismatched is
//! rejected), `REQ-CRY-08` (a signature over one object type never verifies as
//! another), and the device rules that make a mathematically valid signature
//! still unacceptable.

mod common;

use common::{DeviceTable, EverythingAdmitted, Fixture, NoStream};
use passband_crypto::{
    CryptoError, NodeVerifier, Signature, SignatureContext, Signer, Verifier, verify_signature,
    verify_signed_object, verify_with_signer,
};
use passband_proto::{DeviceCert, NodeId, SignedObject, node_id, signing_message};

// r[verify req-cry-01]
#[test]
fn a_correctly_signed_node_verifies() {
    let fixture = Fixture::new(1);
    let node = fixture.signed_node(1_000);

    assert_eq!(fixture.verifier().verify_node(&node), Ok(()));
    // And the signature really covers the NodeId preimage, not some other digest.
    assert_eq!(
        node.signing_digest(),
        node_id(&node).0,
        "the signing digest must be the NodeId preimage"
    );
    common::assert_signature_matches(
        &fixture,
        SignatureContext::Node,
        &node_id(&node).0,
        &node.signature,
    );
}

// r[verify req-cry-01]
#[test]
fn mutating_any_signed_field_breaks_the_signature() {
    let fixture = Fixture::new(2);
    let node = fixture.signed_node(1_000);
    let verifier = fixture.verifier();

    // Every field that is part of the NodeId preimage (RFC 001 §2.2's key table).
    type Mutation = (&'static str, Box<dyn Fn(&mut passband_proto::Node)>);
    let mutations: Vec<Mutation> = vec![
        ("version", Box::new(|n| n.version = 2)),
        (
            "space_id",
            Box::new(|n| n.space_id = passband_proto::SpaceId::from_bytes([0x99; 32])),
        ),
        (
            "parents",
            Box::new(|n| n.parents = vec![NodeId::from_bytes([0x23; 32])]),
        ),
        (
            "author",
            Box::new(|n| n.author = passband_proto::PrincipalId::from_bytes([0x98; 32])),
        ),
        ("device_seq", Box::new(|n| n.device_seq = 8)),
        ("authored_at_ms", Box::new(|n| n.authored_at_ms = 1_001)),
        (
            "kind",
            Box::new(|n| n.kind = passband_proto::NodeKind::Post),
        ),
        (
            "payload_digest",
            Box::new(|n| n.payload_digest = [0x34; 32]),
        ),
        ("payload_len", Box::new(|n| n.payload_len = 13)),
        ("client_nonce", Box::new(|n| n.client_nonce = [0x45; 16])),
    ];

    for (field, mutate) in mutations {
        let mut tampered = node.clone();
        mutate(&mut tampered);
        assert_ne!(
            node_id(&tampered),
            node_id(&node),
            "mutating {field} must change the NodeId"
        );
        assert!(
            verifier.verify_node(&tampered).is_err(),
            "mutating {field} must break verification"
        );
    }

    // `target` is absent in this node; adding it is also a mutation.
    let mut with_target = node.clone();
    with_target.target = Some(NodeId::from_bytes([0x55; 32]));
    assert!(verifier.verify_node(&with_target).is_err(), "adding target");
}

// r[verify req-cry-01]
#[test]
fn a_signature_from_the_wrong_key_is_rejected() {
    let alice = Fixture::new(3);
    let bob = Fixture::new(4);

    let mut node = alice.node(1_000);
    bob.sign_node(&mut node);

    assert_eq!(
        alice.verifier().verify_node(&node),
        Err(CryptoError::InvalidEd25519Signature),
        "a signature by another key must not verify for alice's device"
    );
}

// r[verify req-cry-08]
#[test]
fn a_node_signature_never_verifies_under_another_context() {
    let fixture = Fixture::new(5);
    let node = fixture.signed_node(1_000);
    let digest = node.signing_digest();
    let key = fixture.key();

    // The signature is valid under `passband:v1:node` over this digest.
    assert_eq!(
        verify_signature(SignatureContext::Node, &digest, &key, None, &node.signature),
        Ok(())
    );

    // Every other context over the *same* digest must refuse it. This is the
    // cross-context confusion case: replaying a node signature as a key-log
    // entry signature (or a label, or a governance approval) must not work.
    for context in SignatureContext::ALL {
        if context == SignatureContext::Node {
            continue;
        }
        let refusal = verify_signature(context, &digest, &key, None, &node.signature);
        if context == SignatureContext::DeviceCert {
            assert_eq!(
                refusal,
                Err(CryptoError::ReservedContext { context }),
                "the reserved context is refused before any key work"
            );
        } else {
            assert_eq!(
                refusal,
                Err(CryptoError::InvalidEd25519Signature),
                "{context} must not accept a node signature"
            );
        }
    }
}

// r[verify req-cry-08]
#[test]
fn a_keylog_entry_signature_never_verifies_as_a_node_signature() {
    // The reverse direction of the replayed-signature attack: mint a signature
    // under the key-log context and try to pass it off as a node author
    // signature over the same digest.
    let fixture = Fixture::new(6);
    let digest = [0x77; 32];
    let signed_input = signing_message(SignatureContext::KeyLog, &digest);
    let signature = Signature::Ed25519(
        ed25519_consensus::SigningKey::from([6; 32])
            .sign(&signed_input)
            .to_bytes(),
    );

    assert_eq!(
        verify_signature(
            SignatureContext::KeyLog,
            &digest,
            &fixture.key(),
            None,
            &signature
        ),
        Ok(())
    );
    assert_eq!(
        verify_signature(
            SignatureContext::Node,
            &digest,
            &fixture.key(),
            None,
            &signature
        ),
        Err(CryptoError::InvalidEd25519Signature)
    );
}

// r[verify req-cry-08]
#[test]
fn the_reserved_device_cert_context_is_always_refused() {
    let fixture = Fixture::new(7);
    let digest = [0x11; 32];
    let message = signing_message(SignatureContext::DeviceCert, &digest);
    let signature = Signature::Ed25519(
        ed25519_consensus::SigningKey::from([7; 32])
            .sign(&message)
            .to_bytes(),
    );

    // Even with the right key and a correctly built message, the context is
    // reserved and no record may be signed under it (RFC 002 §2.5.1).
    assert_eq!(
        verify_signature(
            SignatureContext::DeviceCert,
            &digest,
            &fixture.key(),
            None,
            &signature
        ),
        Err(CryptoError::ReservedContext {
            context: SignatureContext::DeviceCert
        })
    );
}

// r[verify req-cry-01]
#[test]
fn an_uncertified_device_seq_is_refused() {
    let fixture = Fixture::new(8);
    // Sign a node that names a device the resolver does not hold. Re-signing is
    // necessary: otherwise the test would pass on the signature check alone and
    // prove nothing about the device lookup.
    let mut node = fixture.node(1_000);
    node.device_seq = 99;
    fixture.sign_node(&mut node);

    assert_eq!(
        fixture.verifier().verify_node(&node),
        Err(CryptoError::UnknownDevice {
            principal: fixture.principal,
            device_seq: 99
        })
    );
    assert_eq!(
        fixture.verifier().authorize_device(&node),
        Err(CryptoError::UnknownDevice {
            principal: fixture.principal,
            device_seq: 99
        })
    );
    // The same signature under a certified device_seq is fine, which proves the
    // refusal came from the lookup and not from a broken signature.
    let mut certified = fixture.node(1_000);
    certified.device_seq = fixture.device_seq;
    fixture.sign_node(&mut certified);
    assert_eq!(fixture.verifier().verify_node(&certified), Ok(()));
}

// r[verify req-cry-01]
#[test]
fn a_device_certificate_for_another_principal_is_refused() {
    // The lookup is keyed on `(principal, device_seq)`, so a correct resolver
    // can never return a foreign certificate. This is defence in depth for a
    // resolver backed by a query that forgets to filter on the principal — the
    // exact shape of a real bug — and it must fail closed rather than check a
    // valid signature against someone else's device.
    struct SloppyResolver(passband_crypto::DeviceRecord);

    impl passband_crypto::DeviceResolver for SloppyResolver {
        fn device(
            &self,
            _principal: &passband_proto::PrincipalId,
            _device_seq: u32,
        ) -> Option<passband_crypto::DeviceRecord> {
            Some(self.0.clone())
        }
    }

    let fixture = Fixture::new(9);
    let node = fixture.signed_node(1_000);
    let stranger = passband_proto::PrincipalId::from_bytes([0xaa; 32]);
    let resolver = SloppyResolver(passband_crypto::DeviceRecord {
        principal: stranger,
        device_seq: fixture.device_seq,
        signer: Signer {
            ed25519: fixture.key(),
            ml_dsa_65: None,
        },
        expires_at_ms: i64::MAX,
        revoked_at_ms: None,
    });

    assert_eq!(
        NodeVerifier::new(&resolver).verify_node(&node),
        Err(CryptoError::WrongPrincipal {
            expected: fixture.principal,
            found: stranger,
        })
    );
}

// r[verify req-cry-01]
#[test]
fn an_expired_device_is_refused_at_its_own_timestamp() {
    let fixture = Fixture::new(10);
    let expires_at_ms = 2_000;
    let mut table = DeviceTable::default();
    table.insert(passband_crypto::DeviceRecord {
        principal: fixture.principal,
        device_seq: fixture.device_seq,
        signer: Signer {
            ed25519: fixture.key(),
            ml_dsa_65: None,
        },
        expires_at_ms,
        revoked_at_ms: None,
    });
    let verifier = NodeVerifier::new(&table);

    // Right at the boundary the certificate is still valid: `t <= expires_at_ms`
    // (RFC 002 §2.5.2).
    let at_boundary = fixture.signed_node(expires_at_ms);
    assert_eq!(verifier.verify_node(&at_boundary), Ok(()));

    let after = fixture.signed_node(expires_at_ms + 1);
    assert_eq!(
        verifier.verify_node(&after),
        Err(CryptoError::DeviceExpired {
            device_seq: fixture.device_seq,
            expires_at_ms,
            at_ms: expires_at_ms + 1
        })
    );
}

// r[verify req-cry-01]
#[test]
fn revocation_is_forward_only() {
    let fixture = Fixture::new(11);
    let revoked_at_ms = 5_000;
    let mut table = DeviceTable::default();
    table.insert(passband_crypto::DeviceRecord {
        principal: fixture.principal,
        device_seq: fixture.device_seq,
        signer: Signer {
            ed25519: fixture.key(),
            ml_dsa_65: None,
        },
        expires_at_ms: i64::MAX,
        revoked_at_ms: Some(revoked_at_ms),
    });

    // Accepted only with admission evidence for the pre-revocation node: a
    // timestamp alone is never enough (RFC 002 §2.5.4 rule 2).
    let before = fixture.signed_node(revoked_at_ms - 1);
    let after_or_at = fixture.signed_node(revoked_at_ms);

    let strict = NodeVerifier::new(&table);
    assert_eq!(
        strict.verify_node(&before),
        Err(CryptoError::RevocationNeedsAdmissionEvidence {
            device_seq: fixture.device_seq,
            revoked_at_ms,
            at_ms: revoked_at_ms - 1
        }),
        "no stream evidence means a pre-revocation node is not admitted"
    );
    assert_eq!(
        strict.verify_node(&after_or_at),
        Err(CryptoError::DeviceRevoked {
            device_seq: fixture.device_seq,
            revoked_at_ms,
            at_ms: revoked_at_ms
        }),
        "authored_at_ms >= revoked_at_ms is rejected unconditionally"
    );

    // With stream evidence the pre-revocation node is admitted again, while the
    // node at the cutoff stays rejected.
    let with_stream = NodeVerifier::with_admission(&table, &EverythingAdmitted);
    assert_eq!(with_stream.verify_node(&before), Ok(()));
    assert_eq!(
        with_stream.verify_node(&after_or_at),
        Err(CryptoError::DeviceRevoked {
            device_seq: fixture.device_seq,
            revoked_at_ms,
            at_ms: revoked_at_ms
        })
    );

    // And the explicit default view behaves exactly like `NodeVerifier::new`.
    let default_view = NodeVerifier::with_admission(&table, &NoStream);
    assert_eq!(
        default_view.verify_node(&before),
        strict.verify_node(&before)
    );
}

// r[verify req-cry-01]
#[test]
fn node_verification_does_not_rehash_the_node_id() {
    // A signature over `BLAKE3(NodeId)` must not verify: the message is
    // `ctx || NodeId_preimage`, never `ctx || hash(NodeId)`.
    let fixture = Fixture::new(12);
    let mut node = fixture.node(1_000);
    let node_id = node_id(&node);
    let doubly_hashed = blake3::hash(node_id.as_bytes());
    let message = signing_message(SignatureContext::Node, doubly_hashed.as_bytes());
    node.signature = Signature::Ed25519(
        ed25519_consensus::SigningKey::from([12; 32])
            .sign(&message)
            .to_bytes(),
    );

    assert_eq!(
        fixture.verifier().verify_node(&node),
        Err(CryptoError::InvalidEd25519Signature)
    );
}

// r[verify req-cry-08]
#[test]
fn verify_signed_object_uses_the_record_context_and_preimage() {
    // Key-log entries are the other signer of a 32-byte digest, and they are the
    // realistic cross-context confusion target. Building one is heavy, so this
    // checks the generic entry point with a node: it must take both the digest
    // and the context from the type, and refuse a signature minted for another
    // type even when handed the same signer.
    let fixture = Fixture::new(13);
    let mut node = fixture.node(1_000);
    fixture.sign_in(&mut node, SignatureContext::NamingOp);

    let signer = Signer {
        ed25519: fixture.key(),
        ml_dsa_65: None,
    };
    assert_eq!(
        verify_signed_object(&signer, &node, &node.signature),
        Err(CryptoError::InvalidEd25519Signature),
        "a naming-op signature must not verify as a node"
    );

    fixture.sign_node(&mut node);
    assert_eq!(
        verify_signed_object(&signer, &node, &node.signature),
        Ok(())
    );
    assert_eq!(
        verify_with_signer(
            SignatureContext::Node,
            &node.signing_digest(),
            &signer,
            &node.signature
        ),
        Ok(())
    );
}

// r[verify req-cry-01]
#[test]
fn a_device_cert_projection_round_trips_into_a_record() {
    let fixture = Fixture::new(14);
    let signing_key = ed25519_consensus::SigningKey::from([14; 32]);
    let cert = DeviceCert {
        principal: fixture.principal,
        device_seq: 3,
        device_ed25519: signing_key.verification_key().to_bytes().into(),
        device_ml_dsa_65: None,
        expires_at_ms: 42,
    };

    let record = passband_crypto::DeviceRecord::from_cert(&cert);
    assert_eq!(record.principal, fixture.principal);
    assert_eq!(record.device_seq, 3);
    assert_eq!(
        record.signer.ed25519,
        signing_key.verification_key().to_bytes()
    );
    assert_eq!(record.signer.ml_dsa_65, None);
    assert_eq!(record.expires_at_ms, 42);
    assert_eq!(record.revoked_at_ms, None);
}
