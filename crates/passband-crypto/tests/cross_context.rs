//! `REQ-CRY-08` across real record types: a signature minted for one record type
//! must not verify as another, even over the same signing digest.
//!
//! The acceptance criterion names node→key-log replay, so this uses a real
//! `KeyLogEntry` (hybrid-signed, as RFC 002 §2.5.3 requires) rather than a
//! stand-in. `verify_signed_object` takes the digest **and** the context from the
//! record type, so the only way to get a false accept here would be for the
//! contexts to collide.

#![cfg(feature = "ml-dsa")]

use ml_dsa::{Keypair, MlDsa65, SigningKey};
use passband_crypto::{CryptoError, Signature, Signer, verify_signed_object, verify_with_signer};
use passband_proto::{
    KeyLogEntry, KeyLogOp, NodeId, PrincipalKind, RootPubKeys, SignatureContext, SignedObject,
    next_rotation_digest, signing_message,
};

fn ml_key(seed: u8) -> (SigningKey<MlDsa65>, Vec<u8>) {
    let key = SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let encoded = key.verifying_key().encode().to_vec();
    (key, encoded)
}

/// A hybrid `Genesis` entry signed by its own root keys, as RFC 002 §2.5.3
/// requires (`every key-log entry MUST carry Signature::Hybrid`).
fn genesis_entry(ed_seed: u8, pq_seed: u8) -> (KeyLogEntry, Signer) {
    let ed = ed25519_consensus::SigningKey::from([ed_seed; 32]);
    let (pq, pq_public) = ml_key(pq_seed);
    let (next_pq, _) = ml_key(pq_seed.wrapping_add(1));

    let root_pubkeys = RootPubKeys {
        ed25519: ed.verification_key().to_bytes().into(),
        ml_dsa_65: passband_proto::MlDsa65PublicKey::new(pq_public.clone()).expect("1952-byte key"),
    };
    let next_root = RootPubKeys {
        ed25519: [ed_seed.wrapping_add(2); 32].into(),
        ml_dsa_65: passband_proto::MlDsa65PublicKey::new(next_pq.verifying_key().encode().to_vec())
            .expect("1952-byte key"),
    };

    let mut entry = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys,
            next_rotation_digest: next_rotation_digest(&next_root).into(),
            kind: PrincipalKind::Human,
            created_at_ms: 1_700_000_000_000,
        },
        // Replaced below; the placeholder is never verified.
        signature: Signature::Hybrid {
            ed25519: [0; 64],
            ml_dsa_65: vec![0; 3309],
        },
    };
    let digest = entry.signing_digest();
    let context = SignatureContext::KeyLog;
    entry.signature = Signature::Hybrid {
        ed25519: ed.sign(&signing_message(context, &digest)).to_bytes(),
        ml_dsa_65: pq
            .expanded_key()
            .sign_deterministic(&digest, context.as_str().as_bytes())
            .expect("ML-DSA-65 signing")
            .encode()
            .to_vec(),
    };

    let signer = Signer {
        ed25519: ed.verification_key().to_bytes(),
        ml_dsa_65: Some(pq_public),
    };
    (entry, signer)
}

// r[verify req-cry-08]
#[test]
fn a_key_log_entry_signature_verifies_only_under_its_own_context() {
    let (entry, signer) = genesis_entry(0x51, 0x52);
    let digest = entry.signing_digest();

    // Through the type-driven helper: context and digest both come from
    // `KeyLogEntry`, so this is the production path.
    assert_eq!(
        verify_signed_object(&signer, &entry, &entry.signature),
        Ok(()),
        "a correctly signed key-log entry must verify under passband:v1:key-log"
    );

    // Replaying that signature as a node author signature over the same digest
    // must fail: this is the acceptance criterion's cross-context case.
    assert_eq!(
        verify_with_signer(SignatureContext::Node, &digest, &signer, &entry.signature),
        Err(CryptoError::InvalidEd25519Signature)
    );
    // And as any other record type.
    for context in SignatureContext::ALL {
        if matches!(
            context,
            SignatureContext::KeyLog | SignatureContext::DeviceCert
        ) {
            continue;
        }
        assert!(
            verify_with_signer(context, &digest, &signer, &entry.signature).is_err(),
            "a key-log signature verified under {context}"
        );
    }
}

// r[verify req-cry-08]
#[test]
fn a_node_signature_replayed_as_a_key_log_entry_is_rejected() {
    // The other direction: mint a node signature whose digest is a key-log
    // entry's digest, then present it as that entry's signature. The digest is
    // identical, so only the context prefix can separate the two.
    let (mut entry, signer) = genesis_entry(0x53, 0x54);
    let digest = entry.signing_digest();

    let ed = ed25519_consensus::SigningKey::from([0x55; 32]);
    let node_signed = Signature::Ed25519(
        ed.sign(&signing_message(SignatureContext::Node, &digest))
            .to_bytes(),
    );
    entry.signature = node_signed;

    assert_eq!(
        verify_signed_object(&signer, &entry, &entry.signature),
        Err(CryptoError::InvalidEd25519Signature),
        "a passband:v1:node signature must not authenticate a key-log entry"
    );
    // The very same bytes are a valid node signature over that digest, which
    // proves the refusal above is the context and not a broken signature.
    let node_signer = Signer {
        ed25519: ed.verification_key().to_bytes(),
        ml_dsa_65: None,
    };
    assert_eq!(
        verify_with_signer(
            SignatureContext::Node,
            &digest,
            &node_signer,
            &entry.signature
        ),
        Ok(())
    );
}

// r[verify req-cry-08]
#[test]
fn the_two_record_types_disagree_on_context_but_not_on_digest() {
    // Guards the premise of both tests above: the digests really are the same
    // 32 bytes, so context separation is doing all the work.
    let (entry, _) = genesis_entry(0x56, 0x57);
    let digest = entry.signing_digest();
    assert_eq!(digest.len(), 32);
    assert_ne!(
        SignatureContext::KeyLog.as_str(),
        SignatureContext::Node.as_str()
    );
    // And the two signed messages differ by exactly the context prefix.
    let node_message = signing_message(SignatureContext::Node, &digest);
    let keylog_message = signing_message(SignatureContext::KeyLog, &digest);
    assert_ne!(node_message, keylog_message);
    assert!(node_message.starts_with(b"passband:v1:node"));
    assert!(keylog_message.starts_with(b"passband:v1:key-log"));

    // A NodeId is not a key-log digest and vice versa, but both are 32 bytes;
    // the type system carries which is which, so keep the example honest.
    let node_id = NodeId::from_bytes(digest);
    assert_eq!(node_id.as_bytes(), &digest);
}

/// The full matrix, exact variants: for every signing context `a` and every
/// presented context `b` over the **same** digest, the signature verifies iff
/// `a == b`. A mismatch is always `InvalidEd25519Signature` (never a softer
/// refusal that a caller might treat as "cannot check"), and the reserved
/// `device-cert` context refuses before any key work.
///
/// The `REQ-CRY-08` example pair is asserted by name first: a signature minted
/// under `passband:v1:label` presented as a `Node` (`passband:v1:node`).
// r[verify req-cry-08]
#[test]
fn every_context_pair_over_one_digest_verifies_only_on_the_diagonal() {
    let key = ed25519_consensus::SigningKey::from([0x61; 32]);
    let signer = Signer {
        ed25519: key.verification_key().to_bytes(),
        ml_dsa_65: None,
    };
    let digest = [0x7e; 32];
    let sign_under = |context: SignatureContext| {
        Signature::Ed25519(key.sign(&signing_message(context, &digest)).to_bytes())
    };

    // The named case.
    let label_signature = sign_under(SignatureContext::Label);
    assert_eq!(
        verify_with_signer(SignatureContext::Label, &digest, &signer, &label_signature),
        Ok(())
    );
    assert_eq!(
        verify_with_signer(SignatureContext::Node, &digest, &signer, &label_signature),
        Err(CryptoError::InvalidEd25519Signature)
    );

    let mut checked = 0;
    for signed_under in SignatureContext::ALL {
        if signed_under == SignatureContext::DeviceCert {
            continue; // reserved: nothing in v1 signs under it
        }
        let signature = sign_under(signed_under);
        for presented_as in SignatureContext::ALL {
            let expected = if presented_as == SignatureContext::DeviceCert {
                Err(CryptoError::ReservedContext {
                    context: SignatureContext::DeviceCert,
                })
            } else if presented_as == signed_under {
                Ok(())
            } else {
                Err(CryptoError::InvalidEd25519Signature)
            };
            assert_eq!(
                verify_with_signer(presented_as, &digest, &signer, &signature),
                expected,
                "signed under {signed_under}, presented as {presented_as}"
            );
            checked += 1;
        }
    }
    assert_eq!(
        checked,
        12 * 13,
        "every usable context against every context"
    );
}

/// Every context's wire string round-trips through `from_wire`, and the thirteen
/// strings are distinct (the `REQ-CRY-08` acceptance criterion's second half).
// r[verify req-cry-08]
#[test]
fn every_context_round_trips_its_wire_string() {
    let mut seen = std::collections::BTreeSet::new();
    for context in SignatureContext::ALL {
        assert_eq!(SignatureContext::from_wire(context.as_str()), Some(context));
        assert!(context.as_str().starts_with("passband:v1:"));
        assert!(
            seen.insert(context.as_str()),
            "{context} repeats a wire string"
        );
    }
    assert_eq!(seen.len(), 13);
    assert_eq!(SignatureContext::from_wire("passband:v1:nope"), None);
}
