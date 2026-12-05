//! Portable identities and signature envelopes (RFC 002).
//!
//! Byte-exact identity records, derived IDs and signing messages live in
//! `passband-proto` (RFC 002 §2.5); this crate holds the M-of-N steward
//! threshold rule. The signature schemes themselves (`Ed25519`, `ML-DSA-65`,
//! OpenMLS X-Wing groups) arrive with M1-04/M1-05; nothing here claims to
//! verify a signature it cannot yet check.

use std::collections::BTreeSet;
use std::fmt;

pub use passband_proto::{
    PRINCIPAL_DOMAIN, PrincipalId, Signature, SignatureContext, SignatureError, SignatureScheme,
    SignedObject, encode_hex, signing_message,
};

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
    fn principal_and_signing_inputs_come_from_proto() {
        // RFC 002 §2.5: preimages are owned by `passband-proto`; this crate
        // only verifies signatures over the messages it builds.
        assert_eq!(PRINCIPAL_DOMAIN, b"passband:v1:principal");
        let message = signing_message(SignatureContext::Governance, &[7; 32]);
        assert!(message.starts_with(b"passband:v1:governance"));
        assert_eq!(message.len(), "passband:v1:governance".len() + 32);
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
