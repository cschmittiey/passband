//! Portable identities and signature envelopes (RFC 002).
//!
//! This crate defines the byte-exact identity inputs and the M-of-N steward
//! threshold rule. The signature schemes themselves (`Ed25519`, `ML-DSA-65`,
//! OpenMLS X-Wing groups) arrive with M1-04/M1-05; nothing here claims to
//! verify a signature it cannot yet check.

use std::collections::BTreeSet;
use std::fmt;

use passband_proto::{PrincipalId, encode_hex};

/// Domain separation prefix for the principal identity digest (RFC 002 §2.1).
pub const PRINCIPAL_DOMAIN: &[u8] = b"passband:principal:v1";

/// Signature algorithm paired with a [`Signature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureScheme {
    /// `Ed25519`, the v0.1 default (RFC 002 §2.4).
    Ed25519,
    /// Hybrid `Ed25519 + ML-DSA-65`; reserved slot, wired in M1-04.
    Ed25519MlDsa65,
}

impl SignatureScheme {
    /// Wire length of a signature produced by this scheme, in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::Ed25519MlDsa65 => 64 + 3309,
        }
    }

    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
        }
    }
}

impl fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error raised when a signature envelope does not match its scheme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    /// The provided bytes are not the exact length this scheme mandates.
    Length {
        scheme: SignatureScheme,
        expected: usize,
        actual: usize,
    },
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length {
                scheme,
                expected,
                actual,
            } => {
                write!(f, "{scheme} signatures are {expected} bytes, got {actual}")
            },
        }
    }
}

impl std::error::Error for SignatureError {}

/// An author signature over `BLAKE3(canonical_cbor_without_sig)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    scheme: SignatureScheme,
    bytes: Vec<u8>,
}

impl Signature {
    /// Wraps scheme-tagged signature bytes after checking their width.
    ///
    /// # Errors
    ///
    /// Returns [`SignatureError::Length`] if `bytes` is not exactly
    /// [`SignatureScheme::signature_len`] long.
    ///
    /// Width checking is all this crate can do so far: the Ed25519 verifier
    /// REQ-CRY-01 needs arrives with M1-04, so the reference is `related`.
    // r[related req-cry-01]
    pub fn new(scheme: SignatureScheme, bytes: Vec<u8>) -> Result<Self, SignatureError> {
        let expected = scheme.signature_len();
        if bytes.len() != expected {
            return Err(SignatureError::Length {
                scheme,
                expected,
                actual: bytes.len(),
            });
        }
        Ok(Self { scheme, bytes })
    }

    /// The scheme this signature was produced with.
    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    /// Raw signature bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The exact byte string whose digest becomes a [`PrincipalId`].
///
/// `PRINCIPAL_DOMAIN || root_pubkeys`, in the order the identity document
/// declares them (RFC 002 §2.1). M1-04 hashes this with BLAKE3; keeping the
/// input construction here means every implementation agrees byte-for-byte.
#[must_use]
pub fn principal_signing_input(root_pubkeys: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PRINCIPAL_DOMAIN.len() + root_pubkeys.len() * 32);
    out.extend_from_slice(PRINCIPAL_DOMAIN);
    for key in root_pubkeys {
        out.extend_from_slice(key);
    }
    out
}

/// Renders the signing input as lowercase hex for golden-vector tests.
#[must_use]
pub fn principal_signing_hex(root_pubkeys: &[Vec<u8>]) -> String {
    encode_hex(&principal_signing_input(root_pubkeys))
}

/// Error raised when a steward keyset is itself ill-formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysetError {
    /// A threshold of zero can never express quorum.
    ZeroThreshold,
    /// The threshold exceeds the size of the steward set.
    ThresholdAboveStewards { threshold: usize, stewards: usize },
    /// The same principal is listed twice, which would double-count a vote.
    DuplicateSteward,
}

impl fmt::Display for KeysetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroThreshold => f.write_str("steward threshold must be at least 1"),
            Self::ThresholdAboveStewards {
                threshold,
                stewards,
            } => {
                write!(f, "threshold {threshold} exceeds {stewards} stewards")
            },
            Self::DuplicateSteward => f.write_str("steward set contains a duplicate principal"),
        }
    }
}

impl std::error::Error for KeysetError {}

/// M-of-N steward authority over a community's governance records (RFC 002 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StewardKeyset {
    threshold: u8,
    stewards: BTreeSet<PrincipalId>,
}

impl StewardKeyset {
    /// Builds a validated keyset.
    ///
    /// # Errors
    ///
    /// Returns [`KeysetError::ZeroThreshold`], [`KeysetError::ThresholdAboveStewards`],
    /// or [`KeysetError::DuplicateSteward`] when the input is not a valid keyset.
    pub fn new(
        threshold: u8,
        stewards: impl IntoIterator<Item = PrincipalId>,
    ) -> Result<Self, KeysetError> {
        if threshold == 0 {
            return Err(KeysetError::ZeroThreshold);
        }

        let mut set = BTreeSet::new();
        for steward in stewards {
            if !set.insert(steward) {
                return Err(KeysetError::DuplicateSteward);
            }
        }
        if usize::from(threshold) > set.len() {
            return Err(KeysetError::ThresholdAboveStewards {
                threshold: usize::from(threshold),
                stewards: set.len(),
            });
        }

        Ok(Self {
            threshold,
            stewards: set,
        })
    }

    /// The `M` in M-of-N.
    #[must_use]
    pub const fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Number of distinct stewards (`N`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.stewards.len()
    }

    /// Returns `true` when no steward can ever sign, which [`Self::new`] rejects.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stewards.is_empty()
    }

    /// Returns `true` when `principal` holds a seat.
    #[must_use]
    pub fn contains(&self, principal: &PrincipalId) -> bool {
        self.stewards.contains(principal)
    }

    /// Counts distinct in-seat signatures and reports whether they reach `M`.
    ///
    /// Signatures from principals outside the keyset are ignored, so a rogue
    /// signer can never inflate quorum (REQ-CRY-05).
    // r[impl req-cry-05]
    #[must_use]
    pub fn is_quorate(&self, signers: impl IntoIterator<Item = PrincipalId>) -> bool {
        let distinct: BTreeSet<PrincipalId> = signers
            .into_iter()
            .filter(|signer| self.stewards.contains(signer))
            .collect();
        distinct.len() >= usize::from(self.threshold)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(byte: u8) -> PrincipalId {
        PrincipalId::from_bytes([byte; 32])
    }

    #[test]
    fn signature_width_is_enforced_per_scheme() {
        let signature = Signature::new(SignatureScheme::Ed25519, vec![7; 64])
            .expect("64-byte ed25519 signature");
        assert_eq!(signature.scheme(), SignatureScheme::Ed25519);
        assert_eq!(signature.as_bytes().len(), 64);

        assert_eq!(
            Signature::new(SignatureScheme::Ed25519, vec![0; 63]),
            Err(SignatureError::Length {
                scheme: SignatureScheme::Ed25519,
                expected: 64,
                actual: 63
            })
        );
        assert!(
            SignatureScheme::Ed25519MlDsa65.signature_len()
                > SignatureScheme::Ed25519.signature_len()
        );
    }

    #[test]
    fn principal_input_is_domain_separated_and_ordered() {
        let a = vec![0x01, 0x02];
        let b = vec![0x03];
        let forward = principal_signing_input(&[a.clone(), b.clone()]);
        let reversed = principal_signing_input(&[b, a]);

        assert!(forward.starts_with(PRINCIPAL_DOMAIN));
        assert_eq!(forward.len(), PRINCIPAL_DOMAIN.len() + 3);
        assert_ne!(forward, reversed, "key order must be part of the identity");
    }

    // r[verify req-cry-05]
    #[test]
    fn quorum_counts_only_distinct_seated_stewards() {
        let keyset = StewardKeyset::new(2, [principal(1), principal(2), principal(3)])
            .expect("2-of-3 keyset");
        assert_eq!(keyset.threshold(), 2);
        assert_eq!(keyset.len(), 3);
        assert!(keyset.contains(&principal(1)));

        assert!(keyset.is_quorate([principal(1), principal(2)]));
        assert!(
            keyset.is_quorate([principal(1), principal(2), principal(2)]),
            "duplicate ballots collapse"
        );
        assert!(!keyset.is_quorate([principal(1)]));
        assert!(
            !keyset.is_quorate([principal(1), principal(9)]),
            "non-stewards cannot sign"
        );
    }

    // r[verify req-cry-05]
    #[test]
    fn malformed_keysets_are_refused() {
        assert_eq!(
            StewardKeyset::new(0, [principal(1)]),
            Err(KeysetError::ZeroThreshold)
        );
        assert_eq!(
            StewardKeyset::new(2, [principal(1)]),
            Err(KeysetError::ThresholdAboveStewards {
                threshold: 2,
                stewards: 1
            })
        );
        assert_eq!(
            StewardKeyset::new(1, [principal(1), principal(1)]),
            Err(KeysetError::DuplicateSteward)
        );
    }
}
