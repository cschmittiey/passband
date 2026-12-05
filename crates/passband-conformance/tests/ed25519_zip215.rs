//! The shared Ed25519 ZIP 215 vector set, run by the project oracle
//! (RFC 002 §2.4, RFC 007 §4, `REQ-CRY-07`).
//!
//! The vectors live as plain TSV in `crates/passband-crypto/testdata/zip215/` so
//! a Swift, Kotlin, or WASM verifier can consume the same bytes without Rust
//! tooling. This harness reads them from disk at test time (not `include_str!`),
//! the way an out-of-tree implementation would, and checks the Rust verifier
//! against every pinned verdict. A second verifier that wants the same claim runs
//! the same two files.

use std::path::PathBuf;

use passband_crypto::verify_ed25519_zip215;

fn vector_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../passband-crypto/testdata/zip215")
}

fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex must be byte-aligned");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Runs one TSV file and returns how many rows it checked.
fn run(file: &str) -> usize {
    let text = std::fs::read_to_string(vector_dir().join(file))
        .unwrap_or_else(|error| panic!("{file}: {error}"));
    let mut checked = 0;
    for row in text.lines() {
        let row = row.trim_end();
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let columns: Vec<_> = row.split('\t').collect();
        let &[index, verdict, message, public_key, signature] = columns.as_slice() else {
            panic!("{file}: malformed row {row:?}");
        };
        let expected = match verdict {
            "1" => true,
            "0" => false,
            other => panic!("{file} row {index}: verdict {other:?}"),
        };
        let public_key: [u8; 32] = from_hex(public_key).try_into().expect("32-byte key");
        let signature: [u8; 64] = from_hex(signature).try_into().expect("64-byte signature");
        let actual = verify_ed25519_zip215(&public_key, &from_hex(message), &signature);
        assert_eq!(
            actual.is_ok(),
            expected,
            "{file} row {index}: expected {} got {actual:?}",
            if expected { "accept" } else { "reject" }
        );
        checked += 1;
    }
    checked
}

// r[verify req-cry-07]
#[test]
fn the_shared_zip215_vectors_match_the_reference_verdicts() {
    assert_eq!(run("taming-the-many-eddsas.tsv"), 12);
    assert_eq!(run("zip215-rules.tsv"), 11);
}
