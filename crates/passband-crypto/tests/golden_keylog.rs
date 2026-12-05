//! Replay of the committed cross-implementation key-log vectors.
//!
//! Two vectors, two different contracts:
//!
//! - `crates/passband-proto/testdata/identity/keylog-full.vec` is M1-01's
//!   **codec** vector (RFC 002 §2.5.3). Its keys and signatures are placeholder
//!   bytes: the root "Ed25519 key" is not even a curve point. It pins the CBOR
//!   and the `PrincipalId` preimage, and every implementation must decode it and
//!   derive the same `PrincipalId`. It is **not** a signed identity, so replay,
//!   which authenticates every entry, must refuse it. A verifier that replays it
//!   is accepting a forged log.
//! - `common::fixtures::KEY_LOG_CBOR` is this crate's **signed** vector, built by
//!   `examples/gen_fixtures.rs` from seeded real keys. It must replay to the
//!   committed identity.
//!
//! Both are read as literals and never regenerated here, so drift fails the
//! test rather than quietly updating a fixture.

mod common;

use std::path::PathBuf;

use passband_crypto::{
    CryptoError, KeyIneligibility, PrincipalId, PrincipalKeyLog, principal_id, replay_key_log,
};
use passband_proto::canonical_decode;

/// The committed codec vector.
const VECTOR: &str = "keylog-full.vec";

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../passband-proto/testdata/identity")
        .join(VECTOR)
}

fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines()
        .find_map(|line| {
            line.strip_prefix(key)
                .and_then(|rest| rest.strip_prefix('='))
        })
        .unwrap_or_else(|| panic!("vector {VECTOR} has no {key} field"))
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex must be whole bytes");
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex is ascii");
            u8::from_str_radix(pair, 16).expect("hex digits")
        })
        .collect()
}

// r[verify req-cry-11]
#[test]
fn the_codec_vector_derives_the_committed_principal_but_never_authenticates() {
    let text = std::fs::read_to_string(vector_path()).expect("committed keylog-full.vec");
    let bytes = from_hex(field(&text, "record"));

    let log: PrincipalKeyLog = canonical_decode(&bytes).expect("committed log decodes strictly");
    assert_eq!(
        log.entries().len(),
        5,
        "genesis, two issues, revoke, rotate"
    );

    // The committed PrincipalId is the genesis-entry digest under the domain
    // prefix: a pure function of bytes, so every implementation agrees on it
    // whether or not the log is signed.
    let committed = PrincipalId::from_hex(field(&text, "principal_id")).expect("hex id");
    assert_eq!(principal_id(&log.entries()[0]).expect("genesis"), committed);

    // Replay authenticates. The codec vector's genesis root is placeholder bytes
    // that do not decode to a point, so it is refused at the first entry,
    // before any signature work.
    assert_eq!(
        replay_key_log(&log),
        Err(CryptoError::IneligibleEd25519Key {
            log_seq: 0,
            reason: KeyIneligibility::NotAPoint,
        })
    );
}

// r[verify req-cry-11]
#[cfg(feature = "ml-dsa")]
#[test]
fn the_signed_vector_replays_to_the_committed_identity() {
    use common::fixtures::{KEY_LOG_CBOR, PRINCIPAL_ID};
    use passband_crypto::KeyLogOp;

    let log: PrincipalKeyLog =
        canonical_decode(&from_hex(KEY_LOG_CBOR)).expect("signed key-log fixture decodes");
    let state = replay_key_log(&log).expect("the signed fixture authenticates");

    assert_eq!(
        state.principal_id(),
        PrincipalId::from_hex(PRINCIPAL_ID).expect("hex id")
    );
    assert_eq!(state.head_seq(), 3, "genesis, issue A, revoke A, rotate");

    // Device A is certified, then revoked: the mark is kept, never deleted, so
    // pre-revocation records stay attributable (RFC 002 §2.5.4).
    let KeyLogOp::DeviceCertRevoke {
        device_seq,
        revoked_at_ms,
    } = log.entries()[2].op
    else {
        panic!("entry 2 is DeviceCertRevoke");
    };
    let device = state.device(device_seq).expect("device A stays on record");
    assert_eq!(device.revoked_at_ms(), Some(revoked_at_ms));
    assert!(device.is_active_at(revoked_at_ms - 1));
    assert!(!device.is_active_at(revoked_at_ms));

    // The rotation moved the active root to the pre-committed standby keys.
    let KeyLogOp::RootRotate {
        new_root_pubkeys, ..
    } = &log.entries()[3].op
    else {
        panic!("entry 3 is RootRotate");
    };
    assert_eq!(state.active_root(), new_root_pubkeys);
    assert_eq!(
        state.principal_id(),
        principal_id(&log.entries()[0]).expect("genesis"),
        "rotation never changes the PrincipalId"
    );
}
