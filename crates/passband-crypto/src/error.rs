//! Typed refusals raised while deciding whether to trust an identity record.
//!
//! Every variant is a refuse-don't-guess outcome: a log that trips one of these
//! is rejected whole rather than partially trusted, and the variant names are
//! part of the public contract so callers branch on the exact failure instead
//! of parsing prose.

use std::fmt;

/// Why a principal key log cannot be replayed (RFC 002 §2.5.3).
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
        }
    }
}

impl std::error::Error for CryptoError {}
