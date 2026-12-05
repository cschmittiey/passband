//! The pinned Ed25519 acceptance rule (ZIP 215) and the one context-carrying
//! verification helper every signed record goes through.
//!
//! # Why one rule, pinned
//!
//! RFC 002 §2.4 requires Hubs, Mirrors, and clients to verify Ed25519 with
//! exactly one rule: the ZIP 215 rule as implemented by `ed25519-consensus`.
//! Platform libraries disagree on edge cases, and in a replicated signed DAG a
//! signature that one Mirror accepts and another rejects splits the partition
//! (`REQ-SYN-04`). So this module never calls a system crypto library directly;
//! it calls [`ed25519_consensus::VerificationKey::verify`], whose acceptance
//! criteria are ZIP 215's, and the tests prove it against the published
//! *Taming the many EdDSAs* vectors.
//!
//! # The rule, exactly
//!
//! For an encoded public key `A` and signature `(R, s)` over message `M`, with
//! `k = SHA-512(R || A || M) mod L`, a signature is valid if and only if all
//! three hold ([ZIP 215] specification section):
//!
//! 1. `A` and `R` MUST decode to points on the complete twisted Edwards curve
//!    Ed25519 (`-x² + y² = 1 + d·x²·y²` over `GF(2²⁵⁵-19)`). The encoding is the
//!    RFC 8032 one: 255 bits of `y` little-endian plus a sign bit for `x`.
//!    **Non-canonical encodings are accepted**: `y` may be unreduced modulo
//!    `2²⁵⁵-19`, i.e. any encoding whose `y` lies in `[p, 2²⁵⁵)` decodes to
//!    `y mod p` exactly as if it were reduced. This is the rule that most
//!    platform libraries get wrong in the other direction (they reject
//!    unreduced `y`), and it is why the vectors below exist.
//! 2. `s` MUST represent an integer strictly less than `L`, the order of the
//!    prime-order subgroup. A non-canonical `s` (`s >= L`, including `s = L`
//!    itself and any `s` in `[L, 2²⁵⁶)`) is **rejected** — there is no
//!    "reduce `s` mod L and try again" path, because accepting both `s` and
//!    `s + L` would make signatures malleable.
//! 3. The **cofactored** group equation `[8][s]B = [8]R + [8][k]A` MUST hold.
//!    The cofactorless `[s]B = R + [k]A` equation that RFC 8032 also permits
//!    MUST NOT be used; the cofactored form admits more solutions (so it never
//!    rejects an honestly generated signature) and is what batch validation
//!    needs. The practical consequence for a verifier: a small-order `R` or `A`
//!    component can cancel in the cofactored equation, so signatures involving
//!    torsion points are accepted where a cofactorless verifier would reject
//!    them. Rows 0-5 of the published vector set are exactly that case.
//!
//! What this rule deliberately does **not** decide is whether the public key is
//! one a Passband principal is allowed to enroll. A key of small order, and even
//! the identity point, pass ZIP 215 — hence rows 0-1 and 10-11 of the published
//! set are accepted — but such a key is one anyone can sign as. Enrollment is a
//! separate rule, [`check_ed25519_enrollment`] (RFC 002 §2.5.3 "Key
//! eligibility"), applied by key-log replay to every key an entry enrolls. Keeping
//! the two apart is the point: folding eligibility into the verifier would reject
//! real signatures on some Mirrors (partition), and leaving it out entirely would
//! let a principal enroll a universally forgeable key.
//!
//! # Edge cases, explicitly
//!
//! | Case | Verdict |
//! | --- | --- |
//! | Non-canonical `A` or `R` (`y` ≥ `p`, unreduced) | accepted, decoded mod `p` |
//! | Non-canonical `s` (`s` ≥ `L`, including `s + L`) | rejected |
//! | Small-order (`[8]P = O`) `A` and/or `R`, equation holds cofactored | accepted |
//! | Identity-point `A` with a signature that holds under the cofactored equation | accepted |
//! | `A` or `R` not on the curve | rejected |
//! | `x = 0` with the sign bit set (`y = 1`, sign 1) | accepted here: see the note below |
//! | Any deviation from `ctx \|\| d`, including a swapped context | rejected |
//! | Signature over a different digest (mutated record) | rejected |
//!
//! The `x = 0, sign = 1` row is the one place where the ZIP 215 prose and the
//! pinned implementation differ. ZIP 215 requires only that `A` and `R` decode
//! to *points* on the curve, which accepts that byte pattern (it decodes to the
//! identity). RFC 8032 §5.1.3's decoding rule rejects it as non-canonical.
//! `ed25519-consensus` follows ZIP 215, and RFC 002 §2.4 pins
//! `ed25519-consensus` rather than the prose, so this crate accepts. No honest
//! signer emits the encoding, and the vector set pins the verdict so a library
//! swap that silently adopts the stricter reading fails the build instead of
//! changing consensus.
//!
//! # Domain separation
//!
//! Every signature in Passband covers `ctx || d` for Ed25519, where `ctx` is the
//! pinned per-record-type ASCII context ([`SignatureContext`], RFC 002 §2.4 and
//! §2.5.1) and `d` is a 32-byte signing digest. ML-DSA-65 signs the same `d` with
//! `ctx` as its FIPS 204 context string. No public API in this crate verifies a
//! *record* without naming its context: [`verify_signature`],
//! [`verify_with_signer`], [`verify_signed_object`], and
//! [`crate::Verifier::verify_node`] all build the message themselves, so a
//! signature minted for one record type cannot verify as another
//! (`REQ-CRY-08`). [`verify_ed25519_zip215`] is the raw primitive below that
//! layer: it takes whatever message the caller already built, which is why only
//! this crate's own record paths call it.
//!
//! [ZIP 215]: https://zips.z.cash/zip-0215

use passband_proto::{Signature, SignatureContext, SignedObject, signing_message};

use crate::error::{CryptoError, KeyIneligibility};

/// Checks one Ed25519 signature under the pinned ZIP 215 rule.
///
/// `message` is the full signed message: for Passband records that is
/// `ctx || d` from [`signing_message`], never a bare digest.
///
/// This checks *validity only*. It says nothing about whether `public_key` may
/// act for a principal — that is the device-certificate rule in
/// [`crate::Verifier`].
///
/// # Errors
///
/// Returns [`CryptoError::InvalidEd25519PublicKey`] when `public_key` does not
/// decode to a curve point, and [`CryptoError::InvalidEd25519Signature`] when
/// the ZIP 215 signature checks fail.
// r[impl req-cry-07]
pub fn verify_ed25519_zip215(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), CryptoError> {
    let key = ed25519_consensus::VerificationKey::try_from(*public_key)
        .map_err(|_| CryptoError::InvalidEd25519PublicKey)?;
    key.verify(&ed25519_consensus::Signature::from(*signature), message)
        .map_err(|_| CryptoError::InvalidEd25519Signature)
}

/// Decides whether an Ed25519 public key may be **enrolled** in a key log
/// (RFC 002 §2.5.3 "Key eligibility").
///
/// Eligible means: the bytes decode to a curve point under the same decoder the
/// pinned ZIP 215 verifier uses, and that point does not have small order.
/// Everything else ZIP 215 accepts stays accepted, including non-canonical `y`
/// encodings and mixed-order points.
///
/// This is not a second verifier. [`verify_ed25519_zip215`] still accepts a
/// valid signature under a small-order key, and the published vectors keep their
/// verdicts. What changes is that such a key can never become a principal's
/// root or device key, because with `[8]A = O` the cofactored equation
/// `[8][s]B = [8]R + [8][k]A` reduces to `[8][s]B = [8]R`, which `R = [s]B`
/// satisfies for every message. A small-order key is a key anyone can sign as.
///
/// # Errors
///
/// [`KeyIneligibility::NotAPoint`] or [`KeyIneligibility::SmallOrder`].
pub fn check_ed25519_enrollment(public_key: &[u8; 32]) -> Result<(), KeyIneligibility> {
    // Same decode as the verifier: anything it refuses can never verify anyway.
    ed25519_consensus::VerificationKey::try_from(*public_key)
        .map_err(|_| KeyIneligibility::NotAPoint)?;
    let point = curve25519_dalek_ng::edwards::CompressedEdwardsY(*public_key)
        .decompress()
        .ok_or(KeyIneligibility::NotAPoint)?;
    if point.is_small_order() {
        Err(KeyIneligibility::SmallOrder)
    } else {
        Ok(())
    }
}

/// Checks the ML-DSA-65 half of a hybrid signature (FIPS 204 pure ML-DSA,
/// message `d`, context `ctx`).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidMlDsa65Key`] for a wrong-width or undecodable
/// key, [`CryptoError::InvalidMlDsa65Signature`] for a malformed signature, and
/// [`CryptoError::InvalidHybridSignature`] when the signature simply does not
/// verify.
#[cfg(feature = "ml-dsa")]
fn verify_ml_dsa_65(
    public_key: &[u8],
    context: SignatureContext,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), CryptoError> {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey};

    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| CryptoError::InvalidMlDsa65Key)?;
    let key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let signature = ml_dsa::Signature::<MlDsa65>::try_from(signature)
        .map_err(|_| CryptoError::InvalidMlDsa65Signature)?;
    if key.verify_with_context(digest, context.as_str().as_bytes(), &signature) {
        Ok(())
    } else {
        Err(CryptoError::InvalidHybridSignature)
    }
}

/// The `ml-dsa` feature is off: refuse rather than skip the post-quantum half.
#[cfg(not(feature = "ml-dsa"))]
fn verify_ml_dsa_65(
    _public_key: &[u8],
    _context: SignatureContext,
    _digest: &[u8; 32],
    _signature: &[u8],
) -> Result<(), CryptoError> {
    Err(CryptoError::MlDsaUnsupported)
}

/// Verifies `signature` over the 32-byte digest `digest` under `context`, with
/// the signer's Ed25519 key and, for a hybrid signature, its ML-DSA-65 key.
///
/// This is the only record-signature verification entry point below
/// [`verify_signed_object`]. It always builds the message with
/// [`signing_message`], so no caller can verify a signature over a bare digest
/// or under the wrong context (`REQ-CRY-08`).
///
/// # Errors
///
/// Returns [`CryptoError::ReservedContext`] for `passband:v1:device-cert`,
/// [`CryptoError::MissingMlDsa65Key`] when a hybrid signature's signer has no
/// ML-DSA-65 key, [`CryptoError::MlDsaUnsupported`] when this build cannot check
/// ML-DSA-65 at all, and the Ed25519/ML-DSA-65 refusal variants otherwise. A
/// hybrid signature is valid only when **both** halves verify; there is no
/// Ed25519-only fallback (RFC 002 §2.5.1).
// r[impl req-cry-08]
pub fn verify_signature(
    context: SignatureContext,
    digest: &[u8; 32],
    signer_ed25519: &[u8; 32],
    signer_ml_dsa_65: Option<&[u8]>,
    signature: &Signature,
) -> Result<(), CryptoError> {
    if context == SignatureContext::DeviceCert {
        return Err(CryptoError::ReservedContext { context });
    }

    let (ed25519, ml_dsa_65) = match signature {
        Signature::Ed25519(bytes) => (bytes, None),
        Signature::Hybrid { ed25519, ml_dsa_65 } => (ed25519, Some(ml_dsa_65.as_slice())),
    };

    verify_ed25519_zip215(signer_ed25519, &signing_message(context, digest), ed25519)?;

    if let Some(ml_dsa_65) = ml_dsa_65 {
        let key = signer_ml_dsa_65.ok_or(CryptoError::MissingMlDsa65Key)?;
        verify_ml_dsa_65(key, context, digest, ml_dsa_65)?;
    }

    Ok(())
}

/// Verifies `signature` for an object whose signing digest is `digest`, using a
/// [`crate::Signer`] resolved by the caller.
///
/// A convenience wrapper over [`verify_signature`] for callers that already hold
/// the resolved public keys of the signing device.
///
/// # Errors
///
/// As [`verify_signature`].
pub fn verify_with_signer(
    context: SignatureContext,
    digest: &[u8; 32],
    signer: &crate::Signer,
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_signature(
        context,
        digest,
        &signer.ed25519,
        signer.ml_dsa_65.as_deref(),
        signature,
    )
}

/// Verifies a signed record, taking its digest and context from the record type
/// itself: `BLAKE3(canonical_cbor(record_without_signature))` under
/// [`SignedObject::CONTEXT`].
///
/// Every record type implements [`passband_proto::SignedObject`], which owns both
/// the signature-absent CBOR preimage (`signing_digest`) and the pinned context
/// (`CONTEXT`). Routing nodes, key-log entries, delegation certificates, grants,
/// handle claims, attestations, and governance approvals through this single
/// function is what makes divergence impossible: a caller cannot pass a
/// mismatched context, cannot hash the struct instead of its canonical
/// signature-absent encoding, and cannot skip the context prefix.
///
/// The signature itself is passed separately because [`SignedObject`] exposes the
/// preimage and context but not the signature accessor; the point of the
/// signature being a parameter is that it may be the *presented* one (for a
/// malleability check), which the record's own field cannot answer.
///
/// # Errors
///
/// As [`verify_signature`].
// r[impl req-cry-08]
pub fn verify_signed_object<T: SignedObject + ?Sized>(
    signer: &crate::Signer,
    object: &T,
    signature: &Signature,
) -> Result<(), CryptoError> {
    verify_with_signer(T::CONTEXT, &object.signing_digest(), signer, signature)
}
