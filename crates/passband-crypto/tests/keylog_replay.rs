//! Replay of the linear principal key log (RFC 002 §2.5.3, `REQ-CRY-11`).
//!
//! Replay runs a structural pass and then an authentication pass. Fixtures here
//! use real seeded keys, and [`log`] / [`signed`] re-sign every entry with the
//! key RFC 002 §2.5.3 names for its operation, so the happy paths authenticate.
//! The structural refusals still get their exact typed error: the structural
//! pass runs first, so a broken chain is reported as broken before any
//! signature is looked at.
//!
//! Needs the `ml-dsa` feature, because every key-log entry is hybrid-signed.

#![cfg(feature = "ml-dsa")]

use ed25519_consensus::SigningKey;
use minicbor::bytes::ByteArray;
use ml_dsa::{Keypair as _, MlDsa65};
use passband_crypto::{
    CryptoError, KeyLogEntry, KeyLogOp, MlDsa65PublicKey, PrincipalKeyLog, PrincipalKind,
    RootPubKeys, Signature, SignatureContext, SignedObject, principal_id, replay_key_log,
    replay_key_log_entries, root_commitment, signing_message,
};
use passband_proto::{canonical_cbor, canonical_decode};

fn ed_key(seed: u8) -> SigningKey {
    SigningKey::from([seed; 32])
}

fn ml_key(seed: u8) -> ml_dsa::SigningKey<MlDsa65> {
    ml_dsa::SigningKey::<MlDsa65>::from_seed(&[seed; 32].into())
}

fn root_keys(seed: u8) -> RootPubKeys {
    RootPubKeys {
        ed25519: ByteArray::from(ed_key(seed).verification_key().to_bytes()),
        ml_dsa_65: MlDsa65PublicKey::new(ml_key(seed).verifying_key().encode().to_vec())
            .expect("1952-byte ML-DSA-65 key"),
    }
}

/// A real device key for `device_seq`, distinct from every root seed used here.
fn device_key(device_seq: u32) -> [u8; 32] {
    let seed = 0x80 | u8::try_from(device_seq & 0x3f).expect("masked to six bits");
    ed_key(seed).verification_key().to_bytes()
}

/// Placeholder until [`signed`] replaces it.
fn hybrid_signature(seed: u8) -> Signature {
    Signature::Hybrid {
        ed25519: [seed; 64],
        ml_dsa_65: vec![seed; 3309],
    }
}

/// The root seed whose Ed25519 key is `keys.ed25519`.
fn seed_of(keys: &RootPubKeys) -> u8 {
    (0..=u8::MAX)
        .find(|seed| ed_key(*seed).verification_key().to_bytes() == *keys.ed25519)
        .expect("fixture roots come from a seed byte")
}

fn sign_with(seed: u8, entry: &KeyLogEntry) -> Signature {
    let digest = entry.signing_digest();
    let context = SignatureContext::KeyLog;
    Signature::Hybrid {
        ed25519: ed_key(seed)
            .sign(&signing_message(context, &digest))
            .to_bytes(),
        ml_dsa_65: ml_key(seed)
            .expanded_key()
            .sign_deterministic(&digest, context.as_str().as_bytes())
            .expect("FIPS 204 context is under 255 bytes")
            .encode()
            .to_vec(),
    }
}

/// Re-signs every entry per RFC 002 §2.5.3: `Genesis` by its own root,
/// `DeviceCertIssue` / `DeviceCertRevoke` by the active root, `RootRotate` by
/// its own new root. Signatures are outside every digest, so this never moves a
/// hash link.
fn signed(mut entries: Vec<KeyLogEntry>) -> Vec<KeyLogEntry> {
    let mut active = None;
    for entry in &mut entries {
        let seed = match &entry.op {
            KeyLogOp::Genesis { root_pubkeys, .. } => seed_of(root_pubkeys),
            KeyLogOp::RootRotate {
                new_root_pubkeys, ..
            } => seed_of(new_root_pubkeys),
            _ => active.expect("a root precedes every device op"),
        };
        if matches!(
            entry.op,
            KeyLogOp::Genesis { .. } | KeyLogOp::RootRotate { .. }
        ) {
            active = Some(seed);
        }
        entry.signature = sign_with(seed, entry);
    }
    entries
}

fn genesis(seq: u64, seed: u8) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: seq,
        prev_entry_hash: None,
        op: KeyLogOp::Genesis {
            root_pubkeys: root_keys(seed),
            next_rotation_digest: ByteArray::from(root_commitment(&root_keys(
                seed.wrapping_add(10),
            ))),
            kind: PrincipalKind::Human,
            created_at_ms: 1_700_000_000_000,
        },
        signature: hybrid_signature(seed),
    }
}

fn issue(prev: &KeyLogEntry, device_seq: u32, expires_at_ms: i64) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: prev.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(prev.entry_digest())),
        op: KeyLogOp::DeviceCertIssue {
            device_seq,
            device_ed25519: ByteArray::from(device_key(device_seq)),
            device_ml_dsa_65: None,
            expires_at_ms,
        },
        signature: hybrid_signature(device_seq as u8),
    }
}

fn revoke(prev: &KeyLogEntry, device_seq: u32, revoked_at_ms: i64) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: prev.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(prev.entry_digest())),
        op: KeyLogOp::DeviceCertRevoke {
            device_seq,
            revoked_at_ms,
        },
        signature: hybrid_signature(device_seq as u8),
    }
}

fn rotate(prev: &KeyLogEntry, new_seed: u8, rotated_at_ms: i64) -> KeyLogEntry {
    KeyLogEntry {
        log_seq: prev.log_seq + 1,
        prev_entry_hash: Some(ByteArray::from(prev.entry_digest())),
        op: KeyLogOp::RootRotate {
            new_root_pubkeys: root_keys(new_seed),
            next_rotation_digest: ByteArray::from(root_commitment(&root_keys(
                new_seed.wrapping_add(10),
            ))),
            rotated_at_ms,
        },
        signature: hybrid_signature(new_seed),
    }
}

/// A well-formed log with every entry correctly signed.
fn log(entries: Vec<KeyLogEntry>) -> PrincipalKeyLog {
    PrincipalKeyLog::new(signed(entries)).expect("fixture log is well-formed")
}

// r[verify req-cry-11]
#[test]
fn happy_path_replay_reports_root_devices_and_head() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let d2 = issue(&d1, 2, 4_000_000_000_000);
    let state = replay_key_log(&log(vec![g.clone(), d1, d2])).expect("replay succeeds");

    assert_eq!(state.principal_id(), principal_id(&g).expect("genesis"));
    assert_eq!(state.active_root(), &root_keys(1));
    assert_eq!(
        state.next_rotation_digest(),
        root_commitment(&root_keys(11))
    );
    assert_eq!(state.kind(), &PrincipalKind::Human);
    assert_eq!(state.head_seq(), 2);
    assert_eq!(state.devices().len(), 2);

    let device = state.device(2).expect("device 2 is certified");
    assert_eq!(device.cert().device_seq, 2);
    assert_eq!(device.cert().principal, state.principal_id());
    assert_eq!(device.revoked_at_ms(), None);
    assert!(state.device(3).is_none());
}

// r[verify req-cry-11]
#[test]
fn tampered_prev_entry_hash_breaks_the_chain() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let mut d2 = issue(&d1, 2, 4_000_000_000_000);
    d2.prev_entry_hash = Some(ByteArray::from([0xAA; 32]));

    let entries = vec![g, d1, d2];
    // `PrincipalKeyLog::new` is the first line of defence.
    assert!(PrincipalKeyLog::new(entries.clone()).is_err());
    // Replay is the second: it must refuse the same tampering on its own.
    assert_eq!(
        replay_key_log_entries(&entries).unwrap_err(),
        CryptoError::BrokenHashLink { log_seq: 2 }
    );
}

#[test]
fn non_genesis_entry_without_a_prev_hash_is_refused() {
    let g = genesis(0, 1);
    let mut detached = issue(&g, 1, 4_000_000_000_000);
    detached.prev_entry_hash = None;
    assert_eq!(
        replay_key_log_entries(&[g, detached]).unwrap_err(),
        CryptoError::MissingPrevHash { log_seq: 1 }
    );
}

// r[verify req-cry-11]
#[test]
fn out_of_order_log_seq_is_refused() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);

    let mut skipped = d1.clone();
    skipped.log_seq = 7;
    skipped.prev_entry_hash = Some(ByteArray::from(g.entry_digest()));
    assert_eq!(
        replay_key_log_entries(&[g.clone(), skipped]).unwrap_err(),
        CryptoError::LogSeqOutOfOrder {
            expected: 1,
            found: 7
        }
    );

    let mut repeated = d1.clone();
    repeated.prev_entry_hash = Some(ByteArray::from(g.entry_digest()));
    assert_eq!(
        replay_key_log_entries(&[g, repeated.clone(), repeated]).unwrap_err(),
        CryptoError::LogSeqOutOfOrder {
            expected: 2,
            found: 1
        }
    );
}

#[test]
fn genesis_must_be_first_and_unique() {
    assert_eq!(
        replay_key_log_entries(&[]).unwrap_err(),
        CryptoError::EmptyLog
    );

    let mut g = genesis(0, 1);
    let not_genesis = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::DeviceCertRevoke {
            device_seq: 1,
            revoked_at_ms: 5,
        },
        signature: hybrid_signature(1),
    };
    assert_eq!(
        replay_key_log_entries(&[not_genesis]).unwrap_err(),
        CryptoError::GenesisNotFirst { log_seq: 0 }
    );

    g.prev_entry_hash = Some(ByteArray::from([9; 32]));
    assert_eq!(
        replay_key_log_entries(&[g.clone()]).unwrap_err(),
        CryptoError::PrevHashAtGenesis
    );
    g.prev_entry_hash = None;
    g.log_seq = 3;
    assert_eq!(
        replay_key_log_entries(&[g]).unwrap_err(),
        CryptoError::LogSeqOutOfOrder {
            expected: 0,
            found: 3
        }
    );

    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let second_genesis = KeyLogEntry {
        log_seq: 2,
        prev_entry_hash: Some(ByteArray::from(d1.entry_digest())),
        ..genesis(2, 5)
    };
    assert_eq!(
        replay_key_log_entries(&[g, d1, second_genesis]).unwrap_err(),
        CryptoError::GenesisAfterZero { log_seq: 2 }
    );
}

#[test]
fn non_genesis_at_zero_is_not_a_principal() {
    let entry = KeyLogEntry {
        log_seq: 0,
        prev_entry_hash: None,
        op: KeyLogOp::DeviceCertRevoke {
            device_seq: 1,
            revoked_at_ms: 5,
        },
        signature: hybrid_signature(1),
    };
    assert_eq!(
        principal_id(&entry).unwrap_err(),
        CryptoError::NotGenesis { log_seq: 0 }
    );
}

#[test]
fn ed25519_only_key_log_signature_is_refused() {
    let mut g = genesis(0, 1);
    g.signature = Signature::Ed25519([1; 64]);
    assert_eq!(
        replay_key_log_entries(&[g]).unwrap_err(),
        CryptoError::NonHybridEntrySignature { log_seq: 0 }
    );
}

// r[verify req-cry-11]
#[test]
fn root_rotate_must_reveal_the_committed_standby_keys() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let good = rotate(&d1, 11, 1_700_000_100_000);
    let state = replay_key_log(&log(vec![g.clone(), d1.clone(), good.clone()]))
        .expect("rotation reveals the committed standby key");

    // The active root changes; the principal does not.
    assert_eq!(state.active_root(), &root_keys(11));
    assert_eq!(
        state.next_rotation_digest(),
        root_commitment(&root_keys(21))
    );
    assert_eq!(state.principal_id(), principal_id(&g).expect("genesis"));

    // A thief with the active root but not the standby key cannot rotate.
    let mut thief = good;
    thief.op = KeyLogOp::RootRotate {
        new_root_pubkeys: root_keys(99),
        next_rotation_digest: ByteArray::from(root_commitment(&root_keys(100))),
        rotated_at_ms: 1_700_000_200_000,
    };
    assert_eq!(
        replay_key_log_entries(&[g, d1, thief]).unwrap_err(),
        CryptoError::RootRotationDigestMismatch { log_seq: 2 }
    );
}

// r[verify req-cry-11]
#[test]
fn duplicate_or_backwards_device_seq_is_refused() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 5, 4_000_000_000_000);
    let duplicate = issue(&d1, 5, 4_000_000_000_000);
    assert_eq!(
        replay_key_log_entries(&[g.clone(), d1.clone(), duplicate]).unwrap_err(),
        CryptoError::DeviceSeqNotIncreasing {
            previous: 5,
            found: 5
        }
    );

    let backwards = issue(&d1, 4, 4_000_000_000_000);
    assert_eq!(
        replay_key_log_entries(&[g, d1, backwards]).unwrap_err(),
        CryptoError::DeviceSeqNotIncreasing {
            previous: 5,
            found: 4
        }
    );
}

// r[verify req-cry-11]
#[test]
fn revoke_marks_the_device_instead_of_deleting_it() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let r1 = revoke(&d1, 1, 1_700_000_500_000);
    let state = replay_key_log(&log(vec![g.clone(), d1, r1])).expect("replay succeeds");

    let device = state.device(1).expect("the revoked device is still listed");
    assert_eq!(device.revoked_at_ms(), Some(1_700_000_500_000));
    assert_eq!(device.cert().device_seq, 1);

    // Forward-only: earlier records stay attributable, later ones do not.
    assert!(device.is_active_at(1_700_000_499_999));
    assert!(device.is_revoked_at(1_700_000_500_000));
    assert!(!device.is_active_at(1_700_000_500_000));
    assert!(state.active_devices_at(1_700_000_600_000).next().is_none());
    assert!(!state.has_active_device_at(1_700_000_600_000));
    assert!(state.has_active_device_at(1_700_000_400_000));
}

#[test]
fn revoking_an_unknown_or_twice_revoked_device_is_refused() {
    let g = genesis(0, 1);
    let busted = revoke(&g, 9, 1_000);
    assert_eq!(
        replay_key_log_entries(&[g.clone(), busted]).unwrap_err(),
        CryptoError::DeviceNotIssued { device_seq: 9 }
    );

    let d1 = issue(&g, 1, 4_000_000_000_000);
    let r1 = revoke(&d1, 1, 1_000);
    let r2 = revoke(&r1, 1, 2_000);
    assert_eq!(
        replay_key_log_entries(&[g, d1, r1, r2]).unwrap_err(),
        CryptoError::DeviceAlreadyRevoked { device_seq: 1 }
    );
}

#[test]
fn all_zero_next_rotation_digest_commits_to_nothing() {
    let mut g = genesis(0, 1);
    g.op = KeyLogOp::Genesis {
        root_pubkeys: root_keys(1),
        next_rotation_digest: ByteArray::from([0u8; 32]),
        kind: PrincipalKind::Human,
        created_at_ms: 1_700_000_000_000,
    };
    assert_eq!(
        replay_key_log_entries(&[g]).unwrap_err(),
        CryptoError::MalformedNextRotationDigest { log_seq: 0 }
    );
}

#[test]
fn expired_devices_are_filtered_at_the_chosen_instant() {
    let g = genesis(0, 1);
    let short = issue(&g, 1, 1_700_000_100_000);
    let long = issue(&short, 2, 1_900_000_000_000);
    let state = replay_key_log(&log(vec![g, short, long])).expect("replay succeeds");

    // Neither is active before it was ever issued — callers choose the instant.
    let at_early = state
        .active_devices_at(1_700_000_050_000)
        .map(|device| device.cert().device_seq)
        .collect::<Vec<_>>();
    assert_eq!(at_early, vec![1, 2]);

    let at_boundary = state
        .active_devices_at(1_700_000_100_000)
        .map(|device| device.cert().device_seq)
        .collect::<Vec<_>>();
    assert_eq!(at_boundary, vec![1, 2], "expiry is inclusive");

    let at_late = state
        .active_devices_at(1_700_000_100_001)
        .map(|device| device.cert().device_seq)
        .collect::<Vec<_>>();
    assert_eq!(at_late, vec![2], "the expired device drops out");

    let at_very_late = state
        .active_devices_at(1_900_000_000_001)
        .map(|device| device.cert().device_seq)
        .collect::<Vec<_>>();
    assert!(at_very_late.is_empty());
}

#[test]
fn revocation_and_expiry_compose() {
    let g = genesis(0, 1);
    let short = issue(&g, 1, 1_700_000_100_000);
    let long = issue(&short, 2, 1_900_000_000_000);
    let r1 = revoke(&long, 1, 1_650_000_000_000);
    let state = replay_key_log(&log(vec![g, short, long, r1])).expect("replay succeeds");

    let device = state.device(1).expect("device 1 is listed");
    assert!(device.is_active_at(1_600_000_000_000), "before revocation");
    assert!(!device.is_active_at(1_650_000_000_000), "at revocation");
    assert!(
        !device.is_active_at(1_660_000_000_000),
        "revocation wins over expiry"
    );

    // The unrevoked, unexpired device survives both filters.
    let active = state
        .active_devices_at(1_700_000_000_000)
        .map(|device| device.cert().device_seq)
        .collect::<Vec<_>>();
    assert_eq!(active, vec![2]);
}

#[test]
fn replay_is_deterministic_and_idempotent() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let r1 = revoke(&d1, 1, 1_700_000_500_000);
    let rot = rotate(&r1, 11, 1_700_000_600_000);
    let log = log(vec![g, d1, r1, rot]);

    let first = replay_key_log(&log).expect("replay succeeds");
    let second = replay_key_log(&log).expect("replay succeeds");
    assert_eq!(first, second);
    assert_eq!(first.head_seq(), 3);
}

// r[verify req-cry-11]
#[test]
fn principal_id_ignores_signature_bytes_and_survives_cbor_round_trip() {
    let g = genesis(0, 1);
    let expected = principal_id(&g).expect("genesis");

    // Round-trip through canonical CBOR must not move the identifier.
    let bytes = canonical_cbor(&g);
    let decoded: KeyLogEntry = canonical_decode(&bytes).expect("canonical genesis decodes");
    assert_eq!(decoded, g);
    assert_eq!(principal_id(&decoded).expect("genesis"), expected);
    assert_eq!(canonical_cbor(&decoded), bytes);

    // The preimage excludes the signature, so any re-signing is equivalent and
    // *malleability cannot fork the chain*: the entry digest the next entry
    // links to is unchanged (RFC 002 §2.5.3).
    let mut resigned = g.clone();
    resigned.signature = Signature::Hybrid {
        ed25519: [0x5A; 64],
        ml_dsa_65: vec![0x5A; 3309],
    };
    assert_eq!(resigned.entry_digest(), g.entry_digest());
    assert_eq!(principal_id(&resigned).expect("genesis"), expected);

    // A re-signed genesis is still the same entry, so a chain built over it
    // keeps linking.
    let next = issue(&resigned, 1, 4_000_000_000_000);
    assert_eq!(
        next.prev_entry_hash.map(<[u8; 32]>::from),
        Some(g.entry_digest())
    );
    // Linking is not authenticating: junk signature bytes keep the chain intact
    // but are refused, and the same chain correctly signed replays.
    assert_eq!(
        replay_key_log_entries(&[resigned.clone(), next.clone()]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 0 })
    );
    assert!(replay_key_log_entries(&signed(vec![resigned, next])).is_ok());

    // And a different genesis root is a different principal.
    assert_ne!(principal_id(&genesis(0, 2)).expect("genesis"), expected);
}

#[test]
fn principal_id_is_stable_across_rotation() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let rot = rotate(&d1, 11, 1_700_000_600_000);
    let state = replay_key_log(&log(vec![g.clone(), d1, rot])).expect("replay succeeds");

    assert_eq!(state.principal_id(), principal_id(&g).expect("genesis"));
    assert_ne!(state.active_root(), &root_keys(1), "the root did move");
}

#[test]
fn root_rotate_does_not_revoke_devices_issued_under_the_old_root() {
    let g = genesis(0, 1);
    let d1 = issue(&g, 1, 4_000_000_000_000);
    let rot = rotate(&d1, 11, 1_700_000_600_000);
    let state = replay_key_log(&log(vec![g, d1, rot])).expect("replay succeeds");

    let device = state.device(1).expect("device survives rotation");
    assert!(!device.is_revoked_at(4_000_000_000_000));
    assert!(device.is_active_at(1_700_000_700_000));
}

// ---------------------------------------------------------------------------
// Authentication pass: who may sign which entry (RFC 002 §2.5.3).
// ---------------------------------------------------------------------------

/// An attacker appends a `DeviceCertIssue` for their own key to a real log,
/// signed by a root they control. The chain links (the digest ignores
/// signatures), so only authentication stands between them and authoring nodes
/// as this principal.
// r[verify req-cry-01]
// r[verify req-cry-11]
#[test]
fn an_appended_device_signed_by_a_foreign_root_is_refused() {
    let entries = signed(vec![
        genesis(0, 1),
        issue(&genesis(0, 1), 1, 4_000_000_000_000),
    ]);
    let mut forged = issue(&entries[1], 2, 4_000_000_000_000);
    forged.signature = sign_with(42, &forged);

    let mut log = entries;
    log.push(forged);
    assert!(
        PrincipalKeyLog::new(log.clone()).is_ok(),
        "structurally a fine log"
    );
    assert_eq!(
        replay_key_log_entries(&log),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 2 })
    );
}

/// Placeholder signature bytes on a device issue are a forgery, not filler.
// r[verify req-cry-11]
#[test]
fn an_unsigned_device_issue_is_refused() {
    let g = signed(vec![genesis(0, 1)]).remove(0);
    let d1 = issue(&g, 1, 4_000_000_000_000); // placeholder signature, never re-signed
    assert_eq!(
        replay_key_log_entries(&[g, d1]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 1 })
    );
}

/// After a rotation the old root certifies nothing: a device issue signed by the
/// rotated-away root is refused. This is what lets an owner recover from a
/// stolen root (RFC 002 §2.1, `REQ-CRY-11`).
// r[verify req-cry-11]
#[test]
fn the_rotated_away_root_cannot_issue_devices() {
    let entries = signed(vec![genesis(0, 1)]);
    let entries = {
        let rot = rotate(&entries[0], 11, 1_700_000_600_000);
        signed(vec![entries[0].clone(), rot])
    };
    let mut thief = issue(&entries[1], 7, 4_000_000_000_000);
    thief.signature = sign_with(1, &thief); // the old, stolen root

    let mut log = entries.clone();
    log.push(thief.clone());
    assert_eq!(
        replay_key_log_entries(&log),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 2 })
    );

    // The same entry signed by the new root is fine.
    thief.signature = sign_with(11, &thief);
    let mut log = entries;
    log.push(thief);
    assert!(replay_key_log_entries(&log).is_ok());
}

/// `RootRotate` MUST be signed by its own `new_root_pubkeys` (the standby key),
/// not by the root it replaces: rotation proves possession of the pre-committed
/// standby key, so a thief holding only the active root cannot rotate.
// r[verify req-cry-11]
#[test]
fn a_rotation_signed_by_the_active_root_instead_of_the_standby_is_refused() {
    let g = signed(vec![genesis(0, 1)]).remove(0);
    let mut rot = rotate(&g, 11, 1_700_000_600_000);
    rot.signature = sign_with(1, &rot);
    assert_eq!(
        replay_key_log_entries(&[g.clone(), rot.clone()]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 1 })
    );
    rot.signature = sign_with(11, &rot);
    assert!(replay_key_log_entries(&[g, rot]).is_ok());
}

/// A genesis entry must be signed by the root keys it declares.
// r[verify req-cry-11]
#[test]
fn a_genesis_signed_by_another_root_is_refused() {
    let mut g = genesis(0, 1);
    g.signature = sign_with(2, &g);
    assert_eq!(
        replay_key_log_entries(&[g]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 0 })
    );
}

/// Both halves are mandatory: a valid Ed25519 half with a forged ML-DSA-65 half
/// is refused, and so is the reverse.
// r[verify req-cry-11]
#[test]
fn each_half_of_the_hybrid_signature_is_checked() {
    let g = signed(vec![genesis(0, 1)]).remove(0);
    let Signature::Hybrid { ed25519, ml_dsa_65 } = g.signature.clone() else {
        panic!("key-log entries are hybrid");
    };

    // A *well-formed* ML-DSA-65 signature over the same digest and context, by
    // the wrong key. Filler bytes would fail decoding instead, which would pass
    // even if replay parsed the PQ half without verifying it.
    let Signature::Hybrid {
        ml_dsa_65: wrong_key_ml_dsa,
        ..
    } = sign_with(2, &g)
    else {
        panic!("hybrid");
    };
    assert_ne!(wrong_key_ml_dsa, ml_dsa_65);
    let mut pq_forged = g.clone();
    pq_forged.signature = Signature::Hybrid {
        ed25519,
        ml_dsa_65: wrong_key_ml_dsa,
    };
    assert_eq!(
        replay_key_log_entries(&[pq_forged]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 0 })
    );

    let mut ed_forged = g;
    ed_forged.signature = Signature::Hybrid {
        ed25519: [0x33; 64],
        ml_dsa_65,
    };
    assert_eq!(
        replay_key_log_entries(&[ed_forged]),
        Err(CryptoError::KeyLogSignatureInvalid { log_seq: 0 })
    );
}

// ---------------------------------------------------------------------------
// Key eligibility (RFC 002 §2.5.3 "Key eligibility").
// ---------------------------------------------------------------------------

/// The identity point and an order-2 point: both pass ZIP 215 decoding, both are
/// keys anyone can sign as.
const IDENTITY_POINT: [u8; 32] = {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes
};
const ORDER_TWO_POINT: [u8; 32] = {
    // y = p - 1, x = 0.
    let mut bytes = [0xff; 32];
    bytes[0] = 0xec;
    bytes[31] = 0x7f;
    bytes
};

// r[verify req-cry-11]
#[test]
fn a_small_order_device_key_is_never_enrolled() {
    for weak in [IDENTITY_POINT, ORDER_TWO_POINT] {
        let g = genesis(0, 1);
        let mut d1 = issue(&g, 1, 4_000_000_000_000);
        let KeyLogOp::DeviceCertIssue { device_ed25519, .. } = &mut d1.op else {
            unreachable!()
        };
        *device_ed25519 = ByteArray::from(weak);
        assert_eq!(
            replay_key_log_entries(&signed(vec![g, d1])),
            Err(CryptoError::IneligibleEd25519Key {
                log_seq: 1,
                reason: passband_crypto::KeyIneligibility::SmallOrder,
            })
        );
    }
}

// r[verify req-cry-11]
#[test]
fn a_small_order_or_off_curve_root_is_never_enrolled() {
    // Genesis with a small-order Ed25519 root.
    let mut g = genesis(0, 1);
    let KeyLogOp::Genesis { root_pubkeys, .. } = &mut g.op else {
        unreachable!()
    };
    root_pubkeys.ed25519 = ByteArray::from(IDENTITY_POINT);
    assert_eq!(
        replay_key_log_entries(&[g]),
        Err(CryptoError::IneligibleEd25519Key {
            log_seq: 0,
            reason: passband_crypto::KeyIneligibility::SmallOrder,
        })
    );

    // A rotation to a pre-committed standby whose Ed25519 half is small-order:
    // the commitment matches, so only eligibility refuses it.
    let mut weak_standby = root_keys(11);
    weak_standby.ed25519 = ByteArray::from(ORDER_TWO_POINT);
    let mut g = genesis(0, 1);
    let KeyLogOp::Genesis {
        next_rotation_digest,
        ..
    } = &mut g.op
    else {
        unreachable!()
    };
    *next_rotation_digest = ByteArray::from(root_commitment(&weak_standby));
    let g = signed(vec![g]).remove(0);
    let mut rot = rotate(&g, 11, 1_700_000_600_000);
    let KeyLogOp::RootRotate {
        new_root_pubkeys, ..
    } = &mut rot.op
    else {
        unreachable!()
    };
    *new_root_pubkeys = weak_standby;
    assert_eq!(
        replay_key_log_entries(&[g, rot]),
        Err(CryptoError::IneligibleEd25519Key {
            log_seq: 1,
            reason: passband_crypto::KeyIneligibility::SmallOrder,
        })
    );

    // A root whose Ed25519 bytes are not a point at all (y^2 has no root).
    let mut g = genesis(0, 1);
    let KeyLogOp::Genesis { root_pubkeys, .. } = &mut g.op else {
        unreachable!()
    };
    let mut off_curve = [0u8; 32];
    off_curve[0] = 2;
    root_pubkeys.ed25519 = ByteArray::from(off_curve);
    assert_eq!(
        replay_key_log_entries(&[g]),
        Err(CryptoError::IneligibleEd25519Key {
            log_seq: 0,
            reason: passband_crypto::KeyIneligibility::NotAPoint,
        })
    );
}

#[test]
fn error_display_names_the_failure() {
    assert_eq!(
        CryptoError::BrokenHashLink { log_seq: 4 }.to_string(),
        "entry 4 does not hash-link to the previous entry"
    );
    assert_eq!(
        CryptoError::LogSeqOutOfOrder {
            expected: 1,
            found: 9
        }
        .to_string(),
        "expected log_seq 1, found 9"
    );
}
