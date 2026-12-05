//! Replay of the committed cross-implementation key-log vector.
//!
//! `crates/passband-proto/testdata/identity/keylog-full.vec` is the byte-level
//! agreement contract from M1-01 (RFC 002 §2.5.3): the same CBOR must replay to
//! the same `PrincipalId` and the same identity state in every implementation.
//! The vector is read from disk and never regenerated here, so a drift in the
//! preimage or a divergence in replay shows up as a failure rather than as a
//! quietly updated fixture.

use std::path::PathBuf;

use passband_crypto::{KeyLogOp, PrincipalId, PrincipalKeyLog, principal_id, replay_key_log};
use passband_proto::canonical_decode;

/// The committed vector, pinned by digest of its own contents.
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
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex is ascii");
            u8::from_str_radix(pair, 16).expect("hex digits")
        })
        .collect()
}

// r[verify req-cry-11]
#[test]
fn committed_full_log_replays_to_the_committed_identity() {
    let text = std::fs::read_to_string(vector_path()).expect("committed keylog-full.vec");
    let bytes = from_hex(field(&text, "record"));

    let log: PrincipalKeyLog = canonical_decode(&bytes).expect("committed log decodes strictly");
    assert_eq!(
        log.entries().len(),
        5,
        "genesis, two issues, revoke, rotate"
    );

    // The committed PrincipalId is the genesis-entry digest under the domain
    // prefix, so replay and the vector must agree on who this principal is.
    let committed = PrincipalId::from_hex(field(&text, "principal_id")).expect("hex id");
    let genesis = &log.entries()[0];
    assert_eq!(principal_id(genesis).expect("genesis"), committed);

    let state = replay_key_log(&log).expect("committed log replays");
    assert_eq!(state.principal_id(), committed);
    assert_eq!(state.head_seq(), 4);

    // Two devices certified, the first revoked, the second still trusted at the
    // vector's own timestamps. Revocation marks, never deletes.
    assert_eq!(state.devices().len(), 2);
    assert_eq!(
        state.device(1).expect("device 1").revoked_at_ms(),
        Some(1_700_000_001_000)
    );
    assert_eq!(state.device(2).expect("device 2").revoked_at_ms(), None);
    assert!(
        state
            .device(1)
            .expect("device 1")
            .is_active_at(1_700_000_000_999)
    );
    assert!(
        !state
            .device(1)
            .expect("device 1")
            .is_active_at(1_700_000_001_000)
    );

    // The log's last op is a rotation to the pre-committed standby key.
    assert!(matches!(log.entries()[4].op, KeyLogOp::RootRotate { .. }));
    let KeyLogOp::Genesis {
        root_pubkeys: genesis_root,
        ..
    } = &genesis.op
    else {
        panic!("entry 0 is the genesis entry");
    };
    assert_ne!(
        state.active_root().ed25519,
        genesis_root.ed25519,
        "the committed rotation actually moved the active root"
    );
}
