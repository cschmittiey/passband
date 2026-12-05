//! ZIP 215 agreement vectors (`REQ-CRY-07`).
//!
//! Two pinned sets (see `testdata/zip215/README.md`):
//!
//! 1. the twelve published *Taming the many EdDSAs* vectors with the reference
//!    (Zebra / ZIP 215) verdicts, and
//! 2. eleven rows that isolate each rule ZIP 215 changed, derived from the ZIP
//!    text and cross-checked against an independent implementation of it.
//!
//! A Rust build that disagrees with either set would accept on one Mirror what it
//! rejects on another, which splits the DAG (`REQ-SYN-04`).

use passband_crypto::{CryptoError, verify_ed25519_zip215};

/// Case vectors pinned in `testdata/zip215/`.
struct Vector {
    index: usize,
    accepted: bool,
    message: Vec<u8>,
    public_key: [u8; 32],
    signature: [u8; 64],
}

fn from_hex(text: &str) -> Vec<u8> {
    assert!(text.is_ascii());
    assert_eq!(text.len() % 2, 0, "hex must be byte-aligned");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn parse(tsv: &str, expected_len: usize) -> Vec<Vector> {
    let mut vectors = Vec::new();
    for row in tsv.lines().filter(|row| !row.starts_with('#')) {
        let row = row.trim_end();
        if row.is_empty() {
            continue;
        }
        let columns: Vec<_> = row.split('\t').collect();
        let &[index, verdict, message, public_key, signature] = columns.as_slice() else {
            panic!("malformed vector row: {row:?}");
        };
        let index: usize = index.parse().expect("vector index");
        assert_eq!(index, vectors.len(), "vectors must be in index order");
        let accepted = match verdict {
            "0" => false,
            "1" => true,
            other => panic!("malformed verdict {other:?}"),
        };
        vectors.push(Vector {
            index,
            accepted,
            message: from_hex(message),
            public_key: from_hex(public_key).try_into().expect("32-byte key"),
            signature: from_hex(signature).try_into().expect("64-byte signature"),
        });
    }
    assert_eq!(vectors.len(), expected_len, "vector count");
    vectors
}

fn assert_vector(vectors: &[Vector], source: &str) {
    for vector in vectors {
        let verdict = verify_ed25519_zip215(&vector.public_key, &vector.message, &vector.signature);
        assert_eq!(
            verdict.is_ok(),
            vector.accepted,
            "{source} vector {} ({}) expected {} but got {verdict:?}",
            vector.index,
            if vector.accepted { "accept" } else { "reject" },
            if vector.accepted { "accept" } else { "reject" },
        );
    }
}

// r[verify req-cry-07]
#[test]
fn published_taming_the_many_eddsas_vectors_match_zip215() {
    // The upstream set. Its rows 6, 7, and 8 are the non-canonical-`s` rejects;
    // 0-5 are cofactored-only accepts; 9-11 accept small-order and identity `A`.
    let vectors = parse(
        include_str!("../testdata/zip215/taming-the-many-eddsas.tsv"),
        12,
    );
    assert_vector(&vectors, "Taming the many EdDSAs");
}

// r[verify req-cry-07]
#[test]
fn each_zip215_rule_change_is_pinned() {
    // Indexed rows, because each one is a specific clause of the rule:
    //   0, 1  unreduced `y` for A and R is accepted (decoded mod p)
    //   2     an unreduced `y` still has to satisfy the group equation
    //   3     identity A and R with s = 0 satisfy the cofactored equation
    //   4     s == L is rejected (s must be < L)
    //   5     s == L + 1 is rejected: the s-malleability of a canonical s is not
    //         accepted even though `s mod L` would satisfy the equation
    //   6     s == L - 1 is canonical but the equation fails
    //   7, 8  A or R off the curve is rejected
    //   9, 10 `x == 0` with the sign bit set. ZIP 215 asks only that A and R be
    //         points and that the equation holds, so it accepts these; RFC 8032's
    //         decoding rule would not. The crate follows the pinned
    //         implementation, so the rows are accept (see the fixture's notes).
    let vectors = parse(include_str!("../testdata/zip215/zip215-rules.tsv"), 11);
    assert_vector(&vectors, "ZIP 215 rule");

    // Spell the important ones out, so a reader does not have to decode a TSV to
    // see what "accept" means here.
    let unreduced = &vectors[0];
    let canonical_identity = &vectors[3];
    assert!(unreduced.accepted && canonical_identity.accepted);
    assert_ne!(
        unreduced.public_key, canonical_identity.public_key,
        "row 0 must be a non-canonical encoding, not the canonical identity"
    );
    // The unreduced identity encoding is y = p + 1 = 2^255 - 18, little-endian.
    assert_eq!(unreduced.public_key[0], 0xee);
    assert_eq!(unreduced.public_key[31], 0x7f);

    assert!(!vectors[4].accepted, "s == L must be rejected");
    assert_eq!(
        vectors[4].signature[32..],
        // L little-endian
        from_hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")[..],
        "row 4 pins s to exactly L"
    );
    assert!(
        !vectors[7].accepted && !vectors[8].accepted,
        "off-curve points"
    );
}

/// The `s`-malleability rule against a real key pair, which no published vector
/// covers with honest keys.
///
/// This is the RFC 8032 test-vector 1 signing key (`9d61b1...`) signing a fixed
/// 32-byte message. Both `s` and `s + L` satisfy the cofactored group equation,
/// so only the `s < L` clause separates them; a verifier that skips it would
/// accept two distinct signatures for one message.
// r[verify req-cry-07]
#[test]
fn non_canonical_s_is_rejected_for_a_real_signature() {
    let public_key: [u8; 32] =
        from_hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .expect("32-byte key");
    let message = from_hex("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30");
    let r = from_hex("84ada3f2f683fda3bb815a042af905411d25e05d9e5417deda9271137950ba30");
    let s = from_hex("0acd4b59c44990537985c1e244880ea77b94c44651b28c15b5506f62f4d0070a");
    let s_plus_l = from_hex("f7a041b6deaca2ab4f22b9852382edbb7b94c44651b28c15b5506f62f4d0071a");

    let mut canonical: [u8; 64] = [0; 64];
    canonical[..32].copy_from_slice(&r);
    canonical[32..].copy_from_slice(&s);
    assert_eq!(
        verify_ed25519_zip215(&public_key, &message, &canonical),
        Ok(())
    );

    let mut malleable: [u8; 64] = canonical;
    malleable[32..].copy_from_slice(&s_plus_l);
    assert_eq!(
        verify_ed25519_zip215(&public_key, &message, &malleable),
        Err(CryptoError::InvalidEd25519Signature),
        "s + L satisfies the group equation but must be rejected by the s < L rule"
    );
}

// r[verify req-cry-07]
#[test]
fn refusal_variants_distinguish_a_bad_key_from_a_bad_signature() {
    let vectors = parse(include_str!("../testdata/zip215/zip215-rules.tsv"), 11);

    // Row 7: A is not a curve point, so the key itself is invalid.
    assert_eq!(
        verify_ed25519_zip215(
            &vectors[7].public_key,
            &vectors[7].message,
            &vectors[7].signature
        ),
        Err(CryptoError::InvalidEd25519PublicKey)
    );
    // Row 8: A is fine, R is not a point, so the signature is invalid.
    assert_eq!(
        verify_ed25519_zip215(
            &vectors[8].public_key,
            &vectors[8].message,
            &vectors[8].signature
        ),
        Err(CryptoError::InvalidEd25519Signature)
    );
    // Row 4: everything decodes; `s` is simply out of range.
    assert_eq!(
        verify_ed25519_zip215(
            &vectors[4].public_key,
            &vectors[4].message,
            &vectors[4].signature
        ),
        Err(CryptoError::InvalidEd25519Signature)
    );
}

// r[verify req-cry-07]
#[test]
fn a_honest_signature_over_the_same_bytes_verifies_and_one_bit_flip_does_not() {
    let signing_key = ed25519_consensus::SigningKey::from([0x5a; 32]);
    let key = signing_key.verification_key().to_bytes();
    let message = b"passband:v1:node\x00\x01\x02\x03";
    let signature = signing_key.sign(message).to_bytes();

    assert_eq!(verify_ed25519_zip215(&key, message, &signature), Ok(()));

    // Message, key, and signature are each load-bearing.
    assert!(verify_ed25519_zip215(&key, b"passband:v1:label\x00\x01\x02\x03", &signature).is_err());
    assert!(verify_ed25519_zip215(&[0x5b; 32], message, &signature).is_err());
    let mut flipped = signature;
    flipped[0] ^= 1;
    assert!(verify_ed25519_zip215(&key, message, &flipped).is_err());
}
