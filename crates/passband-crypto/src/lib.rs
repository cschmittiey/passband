//! Portable identities, author signatures and steward threshold governance
//! (RFC 002).
//!
//! Byte-exact identity records, derived IDs and signing messages live in
//! `passband-proto` (RFC 002 §2.5). This crate replays a principal's key log,
//! verifies signatures over those messages under the pinned contexts, decides
//! whether a node's signing device is authorized to author it, derives a
//! Space's permanent identifier from its genesis node, verifies human handles
//! against a root-signed claim, and holds the M-of-N steward counting rule.
//!
//! Three rules shape the verification half of the crate:
//!
//! - **One Ed25519 rule.** Every Ed25519 check goes through
//!   [`verify_ed25519_zip215`], the ZIP 215 acceptance rule (`REQ-CRY-07`), so
//!   Rust, Swift, Kotlin, and WASM verifiers cannot disagree on an edge case and
//!   split a partition.
//! - **One context-carrying path.** Every *record* signature is checked through
//!   [`verify_signature`] / [`verify_signed_object`] / [`Verifier::verify_node`],
//!   which build `ctx || d` themselves from the record's pinned context. The raw
//!   [`verify_ed25519_zip215`] primitive sits one layer below and only this
//!   crate's own paths use it (`REQ-CRY-08`).
//! - **Validity is not authorization.** [`verify_ed25519_zip215`] answers "is
//!   this signature valid"; [`Verifier::verify_node`] answers "did a device this
//!   principal certified, unexpired and unrevoked, sign this". Neither answer
//!   implies the other, and neither replays a key log — that is
//!   [`replay_key_log`].
//!
//! # The policy layer
//!
//! On top of those primitives sit the three authority rules RFC 002 defines:
//!
//! - `delegation` — is a `DelegationCert` real, in window, unrevoked, and
//!   in scope for this operation? (`REQ-CRY-10`)
//! - `agent` — is an agent principal's operator claim countersigned, and may
//!   it hold a human-only scope? (RFC 002 §2.3, §2.5.7, `REQ-AGT-06`)
//! - `governance` — do enough distinct seated stewards consent to this
//!   governance node? (`REQ-CRY-05`)
//!
//! Every one of them is fail-closed: a missing certificate, a missing key log, a
//! malformed keyset, or a signature that does not verify produces a typed refusal,
//! never a partial trust. None of them panics on attacker-supplied input, and none
//! re-derives a preimage — they all hash and verify through the same helpers as
//! everything else in the crate.

mod agent;
mod contexts;
mod delegation;
mod error;
mod governance;
mod handle;
mod identities;
mod keylog;
mod signatures;
mod spaceid;
mod verifier;

use std::collections::BTreeSet;
use std::fmt;

pub use agent::{
    VerifiedOperator, agent_metadata, is_agent, require_human_only, require_human_operator,
    verified_operator, verify_operator_attestation,
};
pub use delegation::{
    DelegatedOperation, authorize_delegation, can_delegate, check_delegation_reference,
    check_delegation_revoked, verify_delegation_cert, verify_delegation_revoke,
    verify_no_delegation_chain,
};
pub use error::{CryptoError, HumanOnlyScope};
pub use governance::{PriorKeyset, require_human_stewards, steward_identity, verify_governance};
pub use handle::{
    ForwardRecord, HandleProof, TXT_PREFIX, VerifiedHandle, WELL_KNOWN_PREFIX,
    current_handle_claim, is_homograph_safe, normalize_handle, resolve_dns_txt, resolve_well_known,
    verify_handle, verify_handle_claim,
};
pub use identities::{IdentityLookup, KeyLogResolver};
pub use keylog::{
    DeviceState, IdentityState, principal_id, replay_key_log, replay_key_log_entries,
    root_commitment,
};
pub use passband_proto::{
    AgentBadge, AgentMetadata, DelegatedAction, DelegationCert, DelegationId, DelegationRef,
    DelegationRevoke, DeviceCert, GovernanceApproval, GovernancePayload, KeyLogEntry, KeyLogOp,
    MlDsa65PublicKey, NEXT_ROOT_DOMAIN, Node, NodeKind, OperatorAttestation, PRINCIPAL_DOMAIN,
    PrincipalId, PrincipalKeyLog, PrincipalKind, ProposedAction, ProposedActionKind, RootPubKeys,
    RuntimeKind, Signature, SignatureContext, SignatureError, SignatureScheme, SignedObject,
    SpaceId, SpaceVisibility, agent_metadata_digest, encode_hex, signing_message,
};
pub use spaceid::{GENESIS_SENTINEL, genesis_space_id, space_id, space_id_from_signed_bytes};

pub use contexts::{
    ALL as CONTEXTS, CAPABILITY_GRANT, DELEGATION_CERT, DELEGATION_REVOKE, DEVICE_CERT, GOVERNANCE,
    HANDLE_CLAIM, HISTORY_REQUEST, KEY_LOG, LABEL, NAMING_OP, NODE, OPERATOR_ATTESTATION,
};
pub use signatures::{
    verify_ed25519_zip215, verify_signature, verify_signed_object, verify_with_signer,
};
pub use verifier::{
    AdmissionView, DeviceRecord, DeviceResolver, NoAdmissionEvidence, NodeBytesError, NodeVerifier,
    Signer, Verifier,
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
        assert_eq!(NEXT_ROOT_DOMAIN, b"passband:v1:next-root");
        let message = signing_message(SignatureContext::Governance, &[7; 32]);
        assert!(message.starts_with(b"passband:v1:governance"));
        assert_eq!(message.len(), "passband:v1:governance".len() + 32);
    }

    #[test]
    fn root_commitment_is_domain_separated() {
        // RFC 002 §2.5.3: the standby commitment is
        // BLAKE3("passband:v1:next-root" || canonical_cbor(root_pubkeys)), so it
        // must differ from a bare hash of the same CBOR.
        let keys = RootPubKeys {
            ed25519: minicbor::bytes::ByteArray::from([3; 32]),
            ml_dsa_65: MlDsa65PublicKey::new(vec![4; 1952]).expect("1952-byte key"),
        };
        let cbor = passband_proto::canonical_cbor(&keys);
        assert_eq!(
            root_commitment(&keys),
            passband_proto::next_rotation_digest(&keys)
        );
        assert_ne!(
            root_commitment(&keys).to_vec(),
            blake3::hash(&cbor).as_bytes().to_vec()
        );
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
