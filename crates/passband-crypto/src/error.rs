//! Typed refusals raised while deciding whether to trust an identity record.
//!
//! Every variant is a refuse-don't-guess outcome: a record that trips one of
//! these is rejected rather than partially trusted, and the variant names are
//! part of the public contract so callers branch on the exact failure instead of
//! parsing prose.
//!
//! Two families share one type because callers handle both in the same pass over
//! a record: [`CryptoError::EmptyLog`] and friends say a key log cannot be
//! replayed (RFC 002 §2.5.3), while [`CryptoError::InvalidEd25519Signature`] and
//! friends say a signature, or the device authorization behind it, is not
//! acceptable (RFC 002 §2.4, §2.5.2, §2.5.4). Splitting them would make every
//! caller write a two-arm error wrapper to answer one question.

use std::fmt;

use passband_proto::{PrincipalId, SignatureContext};

/// Why a key log cannot be replayed, or why a signature is not acceptable
/// (RFC 002 §2.4, §2.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// The log carries no entries, so there is no genesis entry to anchor it.
    EmptyLog,
    /// [`crate::principal_id`] was asked of an entry that is not `Genesis`.
    NotGenesis {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// Entry 0's op is not `Genesis` (RFC 002 §2.5.3: entry 0 is the genesis).
    GenesisNotFirst {
        /// The op actually found at index 0, named by its `log_seq`.
        log_seq: u64,
    },
    /// A `Genesis` op appears after `log_seq` 0; a principal has exactly one.
    GenesisAfterZero {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// The genesis entry carries a `prev_entry_hash`, but nothing precedes it.
    PrevHashAtGenesis,
    /// A non-genesis entry has `prev_entry_hash = null`, breaking the chain.
    MissingPrevHash {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// `log_seq` is not contiguous from 0: it skipped, repeated, or went back.
    LogSeqOutOfOrder {
        /// The `log_seq` the hash-linked sequence requires next.
        expected: u64,
        /// The `log_seq` the entry actually carries.
        found: u64,
    },
    /// `prev_entry_hash` does not equal the digest of the entry before it, so
    /// the log is not the hash-linked chain it claims to be (RFC 002 §2.5.3).
    BrokenHashLink {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// A key-log entry carries an Ed25519-only signature. Every key-log entry
    /// must be hybrid (`Ed25519 + ML-DSA-65`) per RFC 002 §2.5.3.
    NonHybridEntrySignature {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// A `RootRotate`'s `new_root_pubkeys` do not hash to the
    /// `next_rotation_digest` pre-committed by the entry before it
    /// (`REQ-CRY-11`, RFC 002 §2.5.3).
    RootRotationDigestMismatch {
        /// The offending entry's `log_seq`.
        log_seq: u64,
    },
    /// A committed `next_rotation_digest` is the all-zero placeholder rather
    /// than a real 32-byte BLAKE3 commitment, so the log commits to no standby
    /// key at all.
    MalformedNextRotationDigest {
        /// The entry carrying the empty commitment.
        log_seq: u64,
    },
    /// `DeviceCertIssue.device_seq` repeated or went backwards. Values are
    /// strictly increasing across a principal's log (gaps are allowed).
    DeviceSeqNotIncreasing {
        /// The highest `device_seq` issued so far.
        previous: u32,
        /// The `device_seq` this entry tried to issue.
        found: u32,
    },
    /// A `DeviceCertRevoke` names a `device_seq` that no earlier
    /// `DeviceCertIssue` certified.
    DeviceNotIssued {
        /// The unnamed device.
        device_seq: u32,
    },
    /// A `DeviceCertRevoke` names a device that is already revoked; revocation
    /// is forward-only and applied once (RFC 002 §2.5.4).
    DeviceAlreadyRevoked {
        /// The twice-revoked device.
        device_seq: u32,
    },

    /// The Ed25519 public key bytes do not decode to a point on the twisted
    /// Edwards curve (ZIP 215 rule 1). Non-canonical encodings are *not* this
    /// error: ZIP 215 accepts them.
    InvalidEd25519PublicKey,
    /// The 64 signature bytes fail the pinned ZIP 215 rule: `R` does not decode,
    /// `s` is not less than the group order `L`, or the cofactored group
    /// equation does not hold.
    InvalidEd25519Signature,
    /// The record carries `Signature::Hybrid` but the resolved signer has no
    /// ML-DSA-65 public key, so the post-quantum half cannot be checked
    /// (RFC 002 §2.5.1: a hybrid signature from a signer without one is
    /// rejected, never accepted on the strength of the Ed25519 half).
    MissingMlDsa65Key,
    /// The ML-DSA-65 public key bytes are not 1,952 bytes, or do not decode.
    InvalidMlDsa65Key,
    /// The ML-DSA-65 signature bytes are not 3,309 bytes, or do not decode.
    InvalidMlDsa65Signature,
    /// Either half of a hybrid signature failed to verify. Both components sign
    /// the same digest under the same context, so one clear verdict is enough.
    InvalidHybridSignature,
    /// This build has no ML-DSA-65 verifier compiled in, so it cannot check the
    /// post-quantum half of a hybrid signature. Returned instead of silently
    /// skipping the check (RFC 002 §2.5.1).
    MlDsaUnsupported,
    /// `passband:v1:device-cert` is reserved: no v1 record is signed under it,
    /// so a signature presented there is always refused (RFC 002 §2.5.1).
    ReservedContext {
        /// The reserved context that was used.
        context: SignatureContext,
    },
    /// No device certificate with this `device_seq` exists in the signer's key
    /// log, so there is no key to check the signature against (RFC 002 §2.5.2).
    UnknownDevice {
        /// The principal named by the record.
        principal: PrincipalId,
        /// The `device_seq` the record claims.
        device_seq: u32,
    },
    /// The device certificate exists but had already expired at the record's own
    /// timestamp (RFC 002 §2.5.2: `timestamp <= expires_at_ms`).
    DeviceExpired {
        /// The expired device.
        device_seq: u32,
        /// The certificate's `expires_at_ms`.
        expires_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The device is revoked under RFC 002 §2.5.4 rule 1: the record's timestamp
    /// is at or after `revoked_at_ms`, so it is rejected unconditionally.
    DeviceRevoked {
        /// The revoked device.
        device_seq: u32,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The resolver returned a certificate for a different principal than the
    /// record's author. A device key never authorizes another principal's nodes.
    WrongPrincipal {
        /// The principal the record names.
        expected: PrincipalId,
        /// The principal the resolved certificate belongs to.
        found: PrincipalId,
    },
    /// The device was revoked *after* the record's timestamp, but the caller
    /// supplied no prior-admission evidence (RFC 002 §2.5.4 rule 2). A holder of
    /// a stolen device key chooses its own timestamps, so `x < t` alone is never
    /// enough to accept a record: this refusal is the safe default.
    RevocationNeedsAdmissionEvidence {
        /// The revoked device.
        device_seq: u32,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },

    /// A node presented as a space genesis is not [`passband_proto::NodeKind::Governance`]
    /// (RFC 002 §4, `REQ-CRY-12`).
    GenesisNotGovernance {
        /// The kind the node actually carries.
        kind: passband_proto::NodeKind,
    },
    /// A space genesis node does not carry the all-zero `space_id` sentinel
    /// (RFC 002 §4, `REQ-CRY-12`): it is naming a space that must not exist yet,
    /// or its identifier was set from something other than its own `NodeId`.
    GenesisSpaceIdNotSentinel {
        /// The `space_id` the node carries.
        space_id: passband_proto::SpaceId,
    },
    /// A space genesis node carries parents. A genesis is the space's first node,
    /// and RFC 001 §2.5 rule 3 refuses a node whose parents are not already known
    /// (RFC 002 §4).
    GenesisHasParents {
        /// How many parents the node claims.
        parents: usize,
    },

    /// A `HandleClaim` breaks the pinned shape: a non-canonical or non-ascending
    /// handle, more than 8 entries, or a signature field of the wrong width
    /// (RFC 002 §2.5.6).
    MalformedHandleClaim,
    /// A `HandleClaim` carries an Ed25519-only signature. RFC 002 §2.5.6 requires
    /// the hybrid root key, so one half must never be accepted alone.
    HandleClaimNotHybrid,
    /// A `HandleClaim` signature does not verify under the principal's active root
    /// keys. Covers a tampered claim, a claim re-pointed at another principal, and
    /// a claim signed by a superseded root (RFC 002 §2.5.6).
    HandleClaimSignatureInvalid {
        /// The `claim_seq` of the refused claim.
        claim_seq: u64,
    },
    /// No `HandleClaim` is held for the principal, so there is no signed handle
    /// list to compare against (RFC 002 §2.5.6).
    HandleClaimMissing,
    /// Two different valid `HandleClaim`s share one `claim_seq`: equivocation. No
    /// handle of that principal verifies until a higher `claim_seq` appears
    /// (RFC 002 §2.5.6).
    HandleClaimEquivocation {
        /// The contested `claim_seq`.
        claim_seq: u64,
    },
    /// The handle does not map onto the canonical grammar (RFC 002 §2.5.6).
    HandleNotCanonical,
    /// The handle's namespace named no principal, named two different principals,
    /// or answered in a form the RFC does not accept (RFC 002 §2.5.6).
    HandleUnresolved,
    /// The forward record resolves to a different principal than the one whose
    /// claim was checked. The two directions disagree, so the handle is not
    /// verified (`REQ-CRY-09`).
    HandleForwardMismatch {
        /// The principal the signed claim belongs to.
        expected: PrincipalId,
        /// The principal the forward record named.
        found: PrincipalId,
    },
    /// The canonical handle is absent from the principal's current signed claim.
    /// A handle nobody signed is never verified (`REQ-CRY-09`, RFC 002 §2.5.6).
    HandleNotInClaim,
    /// The handle's display form fails the UTS #39 §5.2 *Highly Restrictive*
    /// level, so it may be a mixed-script lookalike and is never shown as
    /// verified (RFC 002 §2.5.6).
    HandleHomograph,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLog => f.write_str("a key log must contain its genesis entry"),
            Self::NotGenesis { log_seq } => {
                write!(f, "entry {log_seq} is not a genesis entry")
            },
            Self::GenesisNotFirst { log_seq } => {
                write!(f, "entry 0 must be the genesis entry, found {log_seq} op")
            },
            Self::GenesisAfterZero { log_seq } => {
                write!(
                    f,
                    "a genesis entry may only appear at log_seq 0, found {log_seq}"
                )
            },
            Self::PrevHashAtGenesis => {
                f.write_str("the genesis entry must not carry a prev_entry_hash")
            },
            Self::MissingPrevHash { log_seq } => {
                write!(f, "entry {log_seq} must link to its predecessor")
            },
            Self::LogSeqOutOfOrder { expected, found } => {
                write!(f, "expected log_seq {expected}, found {found}")
            },
            Self::BrokenHashLink { log_seq } => {
                write!(
                    f,
                    "entry {log_seq} does not hash-link to the previous entry"
                )
            },
            Self::NonHybridEntrySignature { log_seq } => {
                write!(f, "entry {log_seq} must carry a hybrid signature")
            },
            Self::RootRotationDigestMismatch { log_seq } => write!(
                f,
                "entry {log_seq} rotates to keys that do not match the committed next_rotation_digest"
            ),
            Self::MalformedNextRotationDigest { log_seq } => {
                write!(f, "entry {log_seq} commits to no standby root key")
            },
            Self::DeviceSeqNotIncreasing { previous, found } => {
                write!(f, "device_seq must increase past {previous}, found {found}")
            },
            Self::DeviceNotIssued { device_seq } => {
                write!(f, "device {device_seq} was never certified")
            },
            Self::DeviceAlreadyRevoked { device_seq } => {
                write!(f, "device {device_seq} is already revoked")
            },

            Self::InvalidEd25519PublicKey => {
                f.write_str("Ed25519 public key is not a point on the curve")
            },
            Self::InvalidEd25519Signature => {
                f.write_str("Ed25519 signature fails the ZIP 215 validation rule")
            },
            Self::MissingMlDsa65Key => {
                f.write_str("hybrid signature requires an ML-DSA-65 public key for the signer")
            },
            Self::InvalidMlDsa65Key => f.write_str("invalid ML-DSA-65 public key"),
            Self::InvalidMlDsa65Signature => f.write_str("invalid ML-DSA-65 signature"),
            Self::InvalidHybridSignature => {
                f.write_str("hybrid signature failed Ed25519 or ML-DSA-65 verification")
            },
            Self::MlDsaUnsupported => f.write_str(
                "this build has no ML-DSA-65 verifier; hybrid signatures cannot be checked",
            ),
            Self::ReservedContext { context } => {
                write!(
                    f,
                    "no v1 record is signed under the reserved context {context}"
                )
            },
            Self::UnknownDevice {
                principal,
                device_seq,
            } => write!(
                f,
                "principal {principal} has no certified device {device_seq}"
            ),
            Self::DeviceExpired {
                device_seq,
                expires_at_ms,
                at_ms,
            } => write!(
                f,
                "device {device_seq} expired at {expires_at_ms}, record claims {at_ms}"
            ),
            Self::DeviceRevoked {
                device_seq,
                revoked_at_ms,
                at_ms,
            } => write!(
                f,
                "device {device_seq} was revoked at {revoked_at_ms}, record claims {at_ms}"
            ),
            Self::WrongPrincipal { expected, found } => {
                write!(
                    f,
                    "device certificate belongs to {found}, record names {expected}"
                )
            },
            Self::RevocationNeedsAdmissionEvidence {
                device_seq,
                revoked_at_ms,
                at_ms,
            } => write!(
                f,
                "device {device_seq} was revoked at {revoked_at_ms} and the record claiming {at_ms} \
                 has no prior-admission evidence"
            ),

            Self::GenesisNotGovernance { kind } => {
                write!(
                    f,
                    "a space genesis must be a Governance node, found {kind:?}"
                )
            },
            Self::GenesisSpaceIdNotSentinel { space_id } => write!(
                f,
                "a space genesis must carry the all-zero space_id sentinel, found {space_id}"
            ),
            Self::GenesisHasParents { parents } => {
                write!(f, "a space genesis must have no parents, found {parents}")
            },

            Self::MalformedHandleClaim => {
                f.write_str("handle claim is not in the canonical RFC 002 §2.5.6 shape")
            },
            Self::HandleClaimNotHybrid => {
                f.write_str("a handle claim must carry a hybrid Ed25519 + ML-DSA-65 signature")
            },
            Self::HandleClaimSignatureInvalid { claim_seq } => write!(
                f,
                "handle claim {claim_seq} does not verify under the principal's active root keys"
            ),
            Self::HandleClaimMissing => f.write_str("no handle claim is held for this principal"),
            Self::HandleClaimEquivocation { claim_seq } => write!(
                f,
                "two different valid handle claims share claim_seq {claim_seq}"
            ),
            Self::HandleNotCanonical => f.write_str("handle is not in canonical form"),
            Self::HandleUnresolved => {
                f.write_str("the handle's forward record names no single principal")
            },
            Self::HandleForwardMismatch { expected, found } => write!(
                f,
                "handle resolves to {found} but the signed claim belongs to {expected}"
            ),
            Self::HandleNotInClaim => {
                f.write_str("the current signed handle claim does not list this handle")
            },
            Self::HandleHomograph => {
                f.write_str("handle fails the UTS #39 highly restrictive homograph check")
            },
        }
    }
}

impl std::error::Error for CryptoError {}
