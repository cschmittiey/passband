//! The verifier composed with the real key log (RFC 002 §2.5.3 → §2.5.2/§2.5.4).
//!
//! Replay and verification are useless apart: replay says which devices a
//! principal certified, verification says whether one of them signed a node. This
//! test walks the real public path end to end — build a genesis log, issue a
//! device certificate, replay it, verify a node signed by that device, then
//! revoke the device and watch the same node stop verifying.
//!
//! The fixture signs real hybrid key-log entries, as RFC 002 §2.5.3 requires
//! every entry to be, so the file needs the `ml-dsa` feature.

#![cfg(feature = "ml-dsa")]

use ml_dsa::Keypair;
use passband_crypto::{
    CryptoError, IdentityState, NodeVerifier, Signature, SignatureContext, Verifier,
    replay_key_log, verify_ed25519_zip215,
};
use passband_proto::{
    DeviceCert, KeyLogEntry, KeyLogOp, Node, NodeKind, PrincipalId, PrincipalKeyLog, PrincipalKind,
    RootPubKeys, SpaceId, next_rotation_digest, signing_message,
};

/// A hybrid root key pair: Ed25519 plus ML-DSA-65, as RFC 002 §2.5.3 requires
/// every key-log entry to carry.
struct Root {
    ed: ed25519_consensus::SigningKey,
    pq: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl Root {
    fn new(ed_seed: u8, pq_seed: u8) -> Self {
        Self {
            ed: ed25519_consensus::SigningKey::from([ed_seed; 32]),
            pq: ml_dsa::SigningKey::from_seed(&[pq_seed; 32].into()),
        }
    }

    fn pubkeys(&self) -> RootPubKeys {
        RootPubKeys {
            ed25519: self.ed.verification_key().to_bytes().into(),
            ml_dsa_65: passband_proto::MlDsa65PublicKey::new(
                self.pq.verifying_key().encode().to_vec(),
            )
            .expect("1952-byte ML-DSA-65 key"),
        }
    }

    /// Signs an entry's signature-absent digest under `passband:v1:key-log`,
    /// with both halves of a hybrid signature.
    fn sign_entry(&self, entry: &mut KeyLogEntry) {
        let digest = entry.signing_digest();
        let context = SignatureContext::KeyLog;
        entry.signature = Signature::Hybrid {
            ed25519: self.ed.sign(&signing_message(context, &digest)).to_bytes(),
            ml_dsa_65: self
                .pq
                .expanded_key()
                .sign_deterministic(&digest, context.as_str().as_bytes())
                .expect("ML-DSA-65 signing")
                .encode()
                .to_vec(),
        };
    }
}

/// A genesis entry plus one `DeviceCertIssue`, both signed by the root.
///
/// Production requires hybrid key-log signatures (RFC 002 §2.5.3), but replay is
/// structural and this test is about the *verification* bridge, so plain Ed25519
/// keeps the fixture readable. The hybrid requirement has its own test in
/// `cross_context.rs`.
fn log_with_device(
    device: &ed25519_consensus::SigningKey,
    device_seq: u32,
    expires_at_ms: i64,
) -> PrincipalKeyLog {
    let root = Root::new(0x61, 0x62);
    let mut genesis = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root.pubkeys(),
            next_rotation_digest: next_rotation_digest(&Root::new(0x63, 0x64).pubkeys()).into(),
            kind: PrincipalKind::Human,
            created_at_ms: 1_000,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    root.sign_entry(&mut genesis);

    let mut issue = KeyLogEntry {
        log_seq: 1,
        prev_entry_hash: Some(genesis.entry_digest().into()),
        op: KeyLogOp::DeviceCertIssue {
            device_seq,
            device_ed25519: device.verification_key().to_bytes().into(),
            device_ml_dsa_65: None,
            expires_at_ms,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    root.sign_entry(&mut issue);

    PrincipalKeyLog::new(vec![genesis, issue]).expect("contiguous, hash-linked log")
}

fn revoke_entry(log: &PrincipalKeyLog, device_seq: u32, revoked_at_ms: i64) -> KeyLogEntry {
    let root = Root::new(0x61, 0x62);
    let head = log.entries().last().expect("a log has entries");
    let mut entry = KeyLogEntry {
        log_seq: head.log_seq + 1,
        prev_entry_hash: Some(head.entry_digest().into()),
        op: KeyLogOp::DeviceCertRevoke {
            device_seq,
            revoked_at_ms,
        },
        signature: Signature::Ed25519([0; 64]),
    };
    root.sign_entry(&mut entry);
    entry
}

fn node_signed_by(
    author: PrincipalId,
    device_seq: u32,
    authored_at_ms: i64,
    device: &ed25519_consensus::SigningKey,
) -> Node {
    let mut node = Node {
        version: passband_proto::PROTOCOL_VERSION,
        space_id: SpaceId::from_bytes([0x71; 32]),
        parents: vec![],
        author,
        device_seq,
        authored_at_ms,
        kind: NodeKind::Message,
        target: None,
        payload_digest: [0x72; 32],
        payload_len: 3,
        client_nonce: [0x73; 16],
        signature: Signature::Ed25519([0; 64]),
    };
    let digest = node.signing_digest();
    node.signature = Signature::Ed25519(
        device
            .sign(&signing_message(SignatureContext::Node, &digest))
            .to_bytes(),
    );
    node
}

// r[verify req-cry-01]
// r[verify req-cry-11]
#[test]
fn a_replayed_key_log_resolves_devices_and_revocation_ends_verification() {
    let device = ed25519_consensus::SigningKey::from([0x64; 32]);
    let device_seq = 1;
    let revoked_at_ms = 5_000;
    let log = log_with_device(&device, device_seq, i64::MAX);

    // Replay: the log describes a principal with one certified device.
    let state: IdentityState = replay_key_log(&log).expect("structurally valid log");
    let author = state.principal_id();
    assert_eq!(
        state
            .device(device_seq)
            .expect("issued device")
            .cert()
            .device_seq,
        device_seq
    );

    // The bridge is direct: `IdentityState` is a `DeviceResolver`.
    let verifier = NodeVerifier::new(&state);
    let node = node_signed_by(author, device_seq, 4_000, &device);
    assert_eq!(verifier.verify_node(&node), Ok(()));

    // A node naming a device the log never issued is refused.
    let unissued = node_signed_by(author, 9, 4_000, &device);
    assert_eq!(
        verifier.verify_node(&unissued),
        Err(CryptoError::UnknownDevice {
            principal: author,
            device_seq: 9,
        })
    );

    // Another principal's identity state holds no devices for this author.
    let other = log_with_device(&device, device_seq, i64::MAX);
    let other_state = replay_key_log(&other).expect("valid log");
    assert_eq!(
        other_state.principal_id(),
        author,
        "the fixture is deterministic, so the two logs describe one principal"
    );
    let stranger = PrincipalId::from_bytes([0x99; 32]);
    assert_eq!(
        NodeVerifier::new(&other_state)
            .verify_node(&node_signed_by(stranger, device_seq, 4_000, &device)),
        Err(CryptoError::UnknownDevice {
            principal: stranger,
            device_seq,
        })
    );

    // Revoke the device and replay again. The pre-revocation node needs
    // admission evidence it does not have, and the node at the cutoff is
    // rejected outright (RFC 002 §2.5.4).
    let mut entries = log.entries().to_vec();
    entries.push(revoke_entry(&log, device_seq, revoked_at_ms));
    let revoked_state = replay_key_log_entries(&entries).expect("revocation is structural");
    assert!(
        revoked_state
            .device(device_seq)
            .expect("kept")
            .is_revoked_at(revoked_at_ms)
    );

    let strict = NodeVerifier::new(&revoked_state);
    assert_eq!(
        strict.verify_node(&node_signed_by(
            author,
            device_seq,
            revoked_at_ms + 1,
            &device
        )),
        Err(CryptoError::DeviceRevoked {
            device_seq,
            revoked_at_ms,
            at_ms: revoked_at_ms + 1,
        })
    );
    assert_eq!(
        strict.verify_node(&node),
        Err(CryptoError::RevocationNeedsAdmissionEvidence {
            device_seq,
            revoked_at_ms,
            at_ms: 4_000,
        })
    );
}

// r[verify req-cry-01]
#[test]
fn the_device_certificate_projection_matches_the_log_entry() {
    // A `Hello` carries a `DeviceCert` that must agree with the replayed log
    // (RFC 002 §2.5.1: the cert is an unsigned projection, checked against it).
    let device = ed25519_consensus::SigningKey::from([0x65; 32]);
    let log = log_with_device(&device, 2, 9_000);
    let state = replay_key_log(&log).expect("valid log");
    let cert: &DeviceCert = state.device(2).expect("issued").cert();

    let projected = passband_crypto::DeviceRecord::from_cert(cert);
    assert_eq!(projected.principal, state.principal_id());
    assert_eq!(projected.device_seq, 2);
    assert_eq!(
        projected.signer.ed25519,
        device.verification_key().to_bytes()
    );
    assert_eq!(projected.expires_at_ms, 9_000);
    assert_eq!(projected.revoked_at_ms, None);
}

// r[verify req-cry-07]
#[test]
fn the_log_root_signature_is_checkable_with_the_pinned_rule() {
    // Ties the fixture to the real primitive: the genesis root signature over
    // `passband:v1:key-log || entry_digest` verifies with ZIP 215, so this test
    // would fail if duck-typed signing above ever drifted from the wire contract.
    let device = ed25519_consensus::SigningKey::from([0x66; 32]);
    let log = log_with_device(&device, 1, 9_000);
    let genesis = &log.entries()[0];
    let root = Root::new(0x61, 0x62);

    let Signature::Hybrid { ed25519, .. } = &genesis.signature else {
        panic!("key-log entries are hybrid (RFC 002 §2.5.3)");
    };
    verify_ed25519_zip215(
        &root.ed.verification_key().to_bytes(),
        &signing_message(SignatureContext::KeyLog, &genesis.signing_digest()),
        ed25519,
    )
    .expect("the root signature must verify under passband:v1:key-log");
}

use passband_crypto::replay_key_log_entries;
use passband_proto::SignedObject;
