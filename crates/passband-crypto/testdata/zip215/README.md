# Ed25519 ZIP 215 interoperability vectors

Two files sit here. Both are plain TSV so a Swift, Kotlin, or WASM verifier can
consume them without any Rust tooling. Both are read by `tests/zip215.rs` in
this crate and, from disk the way an out-of-tree verifier would, by
`crates/passband-conformance/tests/ed25519_zip215.rs`.

Accepted verdicts are about signature *validity* only. Rows 0-1 and 10-11 accept
signatures under small-order keys; such keys are never *enrollable* (RFC 002
§2.5.3 "Key eligibility", `tests/key_eligibility.rs`), which leaves every verdict
here unchanged.

- `taming-the-many-eddsas.tsv` — the twelve published case vectors from
  *Taming the many EdDSAs* (the `ed25519-speccheck` project by the authors of
  that paper). Bytes and ordering are copied unchanged from
  `cases.json` at commit `65519336fda78a3d016e947df6d82848aca0c9da`; the
  accept/reject column is the **Zebra** row of `results.md` at the same commit —
  the ZIP 215 reference implementation — not the verdict of the library under
  test. Upstream material is Apache-2.0 (`LICENSE` beside this file).
- `zip215-rules.tsv` — eleven rows that isolate each rule ZIP 215 changed and
  that the published set does not separate: unreduced `y` accepted for `A` and
  `R`, `s >= L` rejected including the `s + L` malleability, small-order and
  identity points accepted when the cofactored equation holds, and off-curve or
  `x = 0, sign = 1` encodings rejected. These were composed from the ZIP 215
  specification text and cross-checked against an independent implementation of
  the rule written directly from that text; the derivation is recorded in each
  row's comment.

Columns in both files: a zero-based index, `1` for accept or `0` for reject, then
hexadecimal message, public key, and signature bytes. `signature` is the 64-byte
RFC 8032 layout, i.e. `R || s`. Lines beginning with `#` are comments.

The point of pinning both sets: RFC 002 §2.4 requires one Ed25519 rule everywhere.
A build of this crate that disagrees with ZIP 215 on any row would accept a
signature on one Mirror and reject it on another, which is exactly the partition
split `REQ-SYN-04` forbids.
