//! Ed25519 key eligibility is an enrollment rule, not a second verifier
//! (RFC 002 §2.5.3 "Key eligibility", issue #43).
//!
//! Two claims, both pinned here:
//!
//! 1. The raw ZIP 215 verdicts do not move. Every published vector keeps its
//!    reference verdict, including the rows that accept small-order keys.
//! 2. Those keys are exactly the ones enrollment must refuse, because a
//!    small-order key is one **anyone** can sign as: the cofactored equation
//!    `[8][s]B = [8]R + [8][k]A` loses its `A` term when `[8]A = O`, so
//!    `(R = [s]B, s)` verifies over every message. The test below forges such a
//!    signature with no secret at all.

use passband_crypto::{KeyIneligibility, check_ed25519_enrollment, verify_ed25519_zip215};

const PUBLISHED: &str = include_str!("../testdata/zip215/taming-the-many-eddsas.tsv");

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// `(index, accepted, message, public_key, signature)`.
type Row = (usize, bool, Vec<u8>, [u8; 32], [u8; 64]);

/// Every published row.
fn published_rows() -> Vec<Row> {
    PUBLISHED
        .lines()
        .filter(|row| !row.starts_with('#') && !row.trim().is_empty())
        .map(|row| {
            let columns: Vec<_> = row.trim_end().split('\t').collect();
            let &[index, verdict, message, key, signature] = columns.as_slice() else {
                panic!("malformed row {row:?}");
            };
            (
                index.parse().expect("index"),
                verdict == "1",
                from_hex(message),
                from_hex(key).try_into().expect("32-byte key"),
                from_hex(signature).try_into().expect("64-byte signature"),
            )
        })
        .collect()
}

/// Rows whose public key is small-order, computed once and pinned so a change to
/// the eligibility rule is a visible diff, not a silent drift.
///
/// Rows 0-1 share key `c7176a…`; rows 10-11 use `ecff…ff`, the order-2 point
/// `(0, -1)` written with the sign bit set. Row 9 is **not** here: its key is
/// `f7bade…`, the mixed-order key of rows 2 and 8, which ZIP 215 accepts and
/// enrollment deliberately keeps eligible (only small order is refused).
const SMALL_ORDER_KEY_ROWS: [usize; 4] = [0, 1, 10, 11];

// r[verify req-cry-07]
#[test]
fn enrollment_refuses_small_order_keys_without_moving_any_zip215_verdict() {
    let rows = published_rows();
    assert_eq!(rows.len(), 12);

    let mut small_order = Vec::new();
    for (index, accepted, message, key, signature) in &rows {
        // Claim 1: the raw verdict is still exactly the reference verdict.
        assert_eq!(
            verify_ed25519_zip215(key, message, signature).is_ok(),
            *accepted,
            "row {index}: raw ZIP 215 verdict moved"
        );
        // Claim 2: eligibility is decided independently of the verdict.
        match check_ed25519_enrollment(key) {
            Ok(()) => {},
            Err(KeyIneligibility::SmallOrder) => small_order.push(*index),
            Err(KeyIneligibility::NotAPoint) => {
                assert!(!*accepted, "row {index}: an accepted key must decode");
            },
        }
    }
    assert_eq!(small_order, SMALL_ORDER_KEY_ROWS);
    assert!(
        small_order.iter().any(|index| rows[*index].1),
        "the published set accepts at least one signature under a small-order key"
    );
}

/// Why the rule exists: with a small-order key, a signature verifies over any
/// message with no secret key involved.
// r[verify req-cry-07]
#[test]
fn a_small_order_key_is_universally_forgeable_under_zip215() {
    // A = identity, R = identity, s = 0: [8]0B = [8]O + [8][k]O for every k.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut forged = [0u8; 64];
    forged[..32].copy_from_slice(&identity);

    for message in [&b"approve HubFailover"[..], b"anything at all", b""] {
        assert_eq!(verify_ed25519_zip215(&identity, message, &forged), Ok(()));
    }
    assert_eq!(
        check_ed25519_enrollment(&identity),
        Err(KeyIneligibility::SmallOrder)
    );
}

/// An honest key, including one ZIP 215 accepts in non-canonical form, stays
/// eligible: the rule only removes small-order points.
#[test]
fn honest_keys_stay_eligible() {
    for seed in [1u8, 7, 0x42, 0xfe] {
        let key = ed25519_consensus::SigningKey::from([seed; 32])
            .verification_key()
            .to_bytes();
        assert_eq!(check_ed25519_enrollment(&key), Ok(()), "seed {seed}");
    }
}
