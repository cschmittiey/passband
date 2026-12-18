//! The E2EE surface on the UniFFI boundary (#168, RFC 002 §3, §3.2).
//!
//! Every method here is a thin conversion over [`crate::e2ee`]: ids and opaque
//! blobs cross as bytes, enums mirror the crypto refusals one-for-one, and no
//! protocol rule is decided here. The typed refusals are the point: a shell
//! branches on [`FfiE2eeError`] (and its nested fault enums) instead of parsing
//! a message string, and because the mapping is an exhaustive `match` a new
//! `CryptoError` variant fails the build rather than leaking out as unknown.
//!
//! ## What a shell hands in and gets back
//!
//! * `DeviceIdentity` is `FfiDeviceCert` + the Ed25519 seed, which stays in the
//!   platform keystore. The seed never enters persisted group state.
//! * Group state and pending-join state are **opaque bytes** the shell persists.
//!   They hold epoch secrets and must be stored as a secret. Every call that
//!   advances a ratchet or an epoch returns the new bytes; a refusal returns
//!   none, so persisted state is unchanged on failure.
//! * Key logs are `AuthorEvidence` CBOR (the public document a Hub serves at
//!   `/v1/keylogs/{principal}/{head}`), replayed through `passband-crypto` and
//!   cached; the shell never sees or constructs a device table itself.
//! * History recipient keys stay behind an opaque handle
//!   ([`FfiHistoryRecipient`]): the private half never crosses as bytes.

use std::sync::Arc;

use passband_crypto::{
    CryptoError, DeviceCert, DeviceIdentity, HistoryNodeFault, HistoryRecipientKey, HistoryRefusal,
    KeyIneligibility, MlsFault, RoomPolicy, RoomSecurityMode, SinceSpec, SpaceId as ProtoSpaceId,
};
use passband_proto::PrincipalId;
use uniffi::{Enum, Record};

use crate::e2ee::{E2eeError, VerifiedNode};
use crate::ffi::{FfiEntry, FfiError, PassbandCore};

// ---------------------------------------------------------------------------
// Fault mirror of `passband-crypto`'s typed refusals
// ---------------------------------------------------------------------------

/// Why an MLS operation was refused (mirror of `MlsFault`, RFC 002 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Enum)]
pub enum FfiMlsFault {
    /// A device secret does not produce the certificate's `device_ed25519`.
    SecretKeyMismatch,
    /// Bytes are not a well-formed MLS message, key package, or envelope.
    Malformed,
    /// A cipher suite other than X-Wing (`0x004D`, RFC 002 §2.4).
    UnsupportedCiphersuite,
    /// A key package's MLS signatures or lifetime do not verify.
    InvalidKeyPackage,
    /// A welcome does not open with this key package, or its tree is invalid.
    InvalidWelcome,
    /// A leaf credential is not `principal_id || device_seq`.
    MalformedCredential,
    /// A leaf's MLS signature key is not the certified `device_ed25519` of the
    /// device its credential names.
    LeafKeyNotCertified {
        /// 32-byte principal the leaf names.
        principal: Vec<u8>,
        /// The device the leaf names.
        device_seq: u32,
    },
    /// The message, commit or welcome is for another MLS group / space.
    GroupIdMismatch,
    /// A commit is not for the group's current epoch.
    WrongEpoch {
        /// The group's current epoch.
        expected: u64,
        /// The epoch the commit advances from.
        found: u64,
    },
    /// The ciphertext does not open (wrong or expired epoch, tampered bytes).
    DecryptFailed,
    /// A commit where an application message was expected, or vice versa.
    UnexpectedContent,
    /// A `PublicMessage` (including an external commit): groups are pure
    /// ciphertext (RFC 002 §3.1.1).
    NotPrivateMessage,
    /// The decrypted plaintext is not a canonical signed `WireNode` whose
    /// payload matches its digest.
    InnerNodeInvalid,
    /// The inner node names a different space than the group.
    WrongSpace,
    /// The inner node's `author`/`device_seq` is not the MLS sender's leaf.
    NodeNotFromSender,
    /// The principal has no leaf in the group.
    NotAMember {
        /// 32-byte principal that was looked up.
        principal: Vec<u8>,
    },
    /// A staged commit is waiting for the Hub's sequence.
    CommitPending,
    /// `commit_accepted` with nothing staged.
    NoPendingCommit,
    /// Persisted group state does not decode or does not belong to this device.
    StateCorrupt,
    /// OpenMLS refused for an internal reason.
    Library,
}

impl From<MlsFault> for FfiMlsFault {
    fn from(fault: MlsFault) -> Self {
        match fault {
            MlsFault::SecretKeyMismatch => Self::SecretKeyMismatch,
            MlsFault::Malformed => Self::Malformed,
            MlsFault::UnsupportedCiphersuite => Self::UnsupportedCiphersuite,
            MlsFault::InvalidKeyPackage => Self::InvalidKeyPackage,
            MlsFault::InvalidWelcome => Self::InvalidWelcome,
            MlsFault::MalformedCredential => Self::MalformedCredential,
            MlsFault::LeafKeyNotCertified {
                principal,
                device_seq,
            } => Self::LeafKeyNotCertified {
                principal: principal.0.to_vec(),
                device_seq,
            },
            MlsFault::GroupIdMismatch => Self::GroupIdMismatch,
            MlsFault::WrongEpoch { expected, found } => Self::WrongEpoch { expected, found },
            MlsFault::DecryptFailed => Self::DecryptFailed,
            MlsFault::UnexpectedContent => Self::UnexpectedContent,
            MlsFault::NotPrivateMessage => Self::NotPrivateMessage,
            MlsFault::InnerNodeInvalid => Self::InnerNodeInvalid,
            MlsFault::WrongSpace => Self::WrongSpace,
            MlsFault::NodeNotFromSender => Self::NodeNotFromSender,
            MlsFault::NotAMember { principal } => Self::NotAMember {
                principal: principal.0.to_vec(),
            },
            MlsFault::CommitPending => Self::CommitPending,
            MlsFault::NoPendingCommit => Self::NoPendingCommit,
            MlsFault::StateCorrupt => Self::StateCorrupt,
            MlsFault::Library => Self::Library,
        }
    }
}

/// Why a history request was refused before any history is packaged (mirror
/// of `HistoryRefusal`, RFC 002 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub enum FfiHistoryRefusal {
    /// The room is `EphemeralDeniable`: forwarding is off and never silently
    /// downgraded to unsigned history.
    EphemeralDeniable,
    /// The room policy is `Disabled`.
    PolicyDisabled,
    /// The room policy is `StewardsOnly` and the approver holds no steward seat.
    ApproverNotSteward,
    /// The request is for another space.
    WrongSpace,
    /// The requesting device holds no leaf in the group.
    RequesterNotMember,
    /// The approving device is no longer in the group.
    ApproverNotMember,
}

impl From<HistoryRefusal> for FfiHistoryRefusal {
    fn from(reason: HistoryRefusal) -> Self {
        match reason {
            HistoryRefusal::EphemeralDeniable => Self::EphemeralDeniable,
            HistoryRefusal::PolicyDisabled => Self::PolicyDisabled,
            HistoryRefusal::ApproverNotSteward => Self::ApproverNotSteward,
            HistoryRefusal::WrongSpace => Self::WrongSpace,
            HistoryRefusal::RequesterNotMember => Self::RequesterNotMember,
            HistoryRefusal::ApproverNotMember => Self::ApproverNotMember,
        }
    }
}

/// Why one node inside a `HistoryBundle` was rejected (mirror of
/// `HistoryNodeFault`, `REQ-CRY-04`).
#[derive(Debug, Clone, PartialEq, Eq, Enum)]
pub enum FfiHistoryNodeFault {
    /// The entry's bytes are not a canonical `WireNode`.
    Decode,
    /// The node's recomputed `NodeId` differs from the declared one.
    IdMismatch {
        /// 32-byte `NodeId` the bytes actually hash to.
        computed: Vec<u8>,
    },
    /// The same `NodeId` appears twice.
    Duplicate,
    /// The node names another space.
    WrongSpace,
    /// The author was not a member at `authored_at_ms`.
    NotAMember,
    /// The author signature does not verify.
    SignatureInvalid,
    /// The signing device is unknown, expired, revoked, or not the author's.
    DeviceUnauthorized,
}

impl From<HistoryNodeFault> for FfiHistoryNodeFault {
    fn from(fault: HistoryNodeFault) -> Self {
        match fault {
            HistoryNodeFault::Decode => Self::Decode,
            HistoryNodeFault::IdMismatch { computed } => Self::IdMismatch {
                computed: computed.as_bytes().to_vec(),
            },
            HistoryNodeFault::Duplicate => Self::Duplicate,
            HistoryNodeFault::WrongSpace => Self::WrongSpace,
            HistoryNodeFault::NotAMember => Self::NotAMember,
            HistoryNodeFault::SignatureInvalid => Self::SignatureInvalid,
            HistoryNodeFault::DeviceUnauthorized => Self::DeviceUnauthorized,
        }
    }
}

/// Why an Ed25519 key may not be enrolled in a key log (mirror of
/// `KeyIneligibility`, RFC 002 §2.5.3 "Key eligibility").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub enum FfiKeyIneligibility {
    /// The 32 bytes do not decode to a curve point.
    NotAPoint,
    /// The point has small order (`[8]A` is the identity).
    SmallOrder,
}

impl From<KeyIneligibility> for FfiKeyIneligibility {
    fn from(reason: KeyIneligibility) -> Self {
        match reason {
            KeyIneligibility::NotAPoint => Self::NotAPoint,
            KeyIneligibility::SmallOrder => Self::SmallOrder,
        }
    }
}

/// Device-authorization and signature refusals from the replayed key log
/// (RFC 002 §2.5.2, §2.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Enum)]
pub enum FfiDeviceFault {
    /// No device certificate with this `device_seq` exists in the signer's
    /// key log.
    UnknownDevice {
        /// 32-byte principal the record names.
        principal: Vec<u8>,
        /// The `device_seq` the record claims.
        device_seq: u32,
    },
    /// The device certificate had expired at the record's own timestamp.
    DeviceExpired {
        /// The expired device.
        device_seq: u32,
        /// The certificate's `expires_at_ms`.
        expires_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The device is revoked under RFC 002 §2.5.4 rule 1.
    DeviceRevoked {
        /// The revoked device.
        device_seq: u32,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The device was revoked after the record's timestamp, but no
    /// prior-admission evidence was supplied.
    RevocationNeedsAdmissionEvidence {
        /// The revoked device.
        device_seq: u32,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The resolved certificate belongs to a different principal.
    WrongPrincipal {
        /// 32-byte expected principal.
        expected: Vec<u8>,
        /// 32-byte principal the certificate belongs to.
        found: Vec<u8>,
    },
    /// The Ed25519 public key bytes do not decode to a curve point.
    InvalidEd25519PublicKey,
    /// The 64 signature bytes fail the pinned ZIP 215 rule.
    InvalidEd25519Signature,
    /// A hybrid signature was presented but the signer has no ML-DSA-65 key.
    MissingMlDsa65Key,
    /// The ML-DSA-65 public key bytes are not 1,952 bytes or do not decode.
    InvalidMlDsa65Key,
    /// The ML-DSA-65 signature bytes are not 3,309 bytes or do not decode.
    InvalidMlDsa65Signature,
    /// Either half of a hybrid signature failed to verify.
    InvalidHybridSignature,
    /// This build has no ML-DSA-65 verifier compiled in.
    MlDsaUnsupported,
    /// A signature was presented under the reserved `passband:v1:device-cert`
    /// context.
    ReservedContext,
    /// A key-log entry's hybrid signature does not verify.
    KeyLogSignatureInvalid {
        /// The entry whose signature failed.
        log_seq: u64,
    },
    /// A key-log entry enrolls an Ed25519 key that may not sign for a
    /// principal.
    IneligibleEd25519Key {
        /// The entry that tried to enroll the key.
        log_seq: u64,
        /// Why the key is ineligible.
        reason: FfiKeyIneligibility,
    },
    /// The key log cannot be replayed for a structural reason (broken hash
    /// link, out-of-order `log_seq`, non-genesis first entry, ...). `code`
    /// names the exact refusal.
    KeyLogInvalid {
        /// Stable refusal name (for example `broken-hash-link`).
        code: String,
    },
    /// A refusal outside the device/signature family; `code` names it, and
    /// this list grows only with `passband-crypto`'s own `CryptoError`.
    Other {
        /// Stable refusal name.
        code: String,
    },
}

/// Everything the E2EE surface can refuse, as typed values (#168).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, uniffi::Error)]
pub enum FfiE2eeError {
    /// An MLS group operation was refused (RFC 002 §3.1).
    #[error("MLS refused: {fault:?}")]
    Mls {
        /// The typed MLS fault.
        fault: FfiMlsFault,
    },
    /// A `HistoryRequest` was refused (RFC 002 §3.2).
    #[error("history request refused: {reason:?}")]
    HistoryRefused {
        /// The typed history refusal.
        reason: FfiHistoryRefusal,
    },
    /// One node in a `HistoryBundle` failed verification; nothing from the
    /// bundle is merged (`REQ-CRY-04`).
    #[error("history node {index} rejected: {fault:?}")]
    HistoryNodeRejected {
        /// Position of the entry in the bundle.
        index: u32,
        /// 32-byte `NodeId` the bundle declared for the entry.
        node_id: Vec<u8>,
        /// What was wrong with it.
        fault: FfiHistoryNodeFault,
    },
    /// A sealed `HistoryBundle` does not open for this request and key, or its
    /// plaintext is not a bundle.
    #[error("history bundle does not open")]
    HistoryBundleUnreadable,
    /// The `recipient_pub_key` of a history request is not a 1,216-byte X-Wing
    /// key.
    #[error("not a 1216-byte X-Wing public key")]
    MalformedXWingKey,
    /// A device or signature rule from the replayed key log refused the
    /// operation (RFC 002 §2.5.2, §2.5.3).
    #[error("device refused: {fault:?}")]
    Device {
        /// The typed device/signature/key-log fault.
        fault: FfiDeviceFault,
    },
    /// The shell-supplied device certificate is not the one the replayed key
    /// log certified for `(principal, device_seq)`.
    #[error("device certificate does not match the replayed key log for device {device_seq}")]
    DeviceCertMismatch {
        /// 32-byte principal the certificate names.
        principal: Vec<u8>,
        /// The device sequence the certificate names.
        device_seq: u32,
    },
    /// An older key-log head than the one already held was offered; evidence
    /// never rolls back.
    #[error("key log is already at head {held}; refusing older head {offered}")]
    StaleKeyLog {
        /// 32-byte principal whose log is held.
        principal: Vec<u8>,
        /// The head already installed.
        held: u64,
        /// The older head offered.
        offered: u64,
    },
    /// A group or history call named a Space that is registered and not E2EE.
    #[error("space is not end-to-end encrypted")]
    NotE2eeSpace {
        /// 32-byte space id.
        space: Vec<u8>,
    },
    /// A group or history call named a Space this cache has never seen.
    #[error("space is not registered in this cache")]
    UnknownSpace {
        /// 32-byte space id.
        space: Vec<u8>,
    },
    /// An argument was malformed before it could be checked.
    #[error("invalid input: {message}")]
    InvalidInput {
        /// Human-readable reason.
        message: String,
    },
    /// The engine itself could not complete the call (cache, signer, lock).
    #[error("{message}")]
    Core {
        /// Human-readable reason.
        message: String,
    },
}

impl From<FfiError> for FfiE2eeError {
    fn from(error: FfiError) -> Self {
        Self::Core {
            message: error.to_string(),
        }
    }
}

impl From<E2eeError> for FfiE2eeError {
    fn from(error: E2eeError) -> Self {
        match error {
            E2eeError::Crypto(crypto) => crypto.into(),
            E2eeError::DeviceCertMismatch {
                principal,
                device_seq,
            } => Self::DeviceCertMismatch {
                principal: principal.0.to_vec(),
                device_seq,
            },
            E2eeError::StaleKeyLog {
                principal,
                held,
                offered,
            } => Self::StaleKeyLog {
                principal: principal.0.to_vec(),
                held,
                offered,
            },
            E2eeError::NotE2eeSpace(space) => Self::NotE2eeSpace {
                space: space.0.to_vec(),
            },
            E2eeError::UnknownSpace(space) => Self::UnknownSpace {
                space: space.0.to_vec(),
            },
            E2eeError::InvalidInput(message) => Self::InvalidInput { message },
            E2eeError::Cache(message) => Self::Core { message },
        }
    }
}

impl From<crate::CoreError> for FfiE2eeError {
    fn from(error: crate::CoreError) -> Self {
        match error {
            crate::CoreError::E2ee(e2ee) => e2ee.into(),
            crate::CoreError::UnknownSpace(space) => Self::UnknownSpace {
                space: space.0.to_vec(),
            },
            crate::CoreError::InvalidDraft(message) => Self::InvalidInput { message },
            other => Self::Core {
                message: other.to_string(),
            },
        }
    }
}

impl From<CryptoError> for FfiE2eeError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Mls(fault) => Self::Mls {
                fault: fault.into(),
            },
            CryptoError::HistoryRefused(reason) => Self::HistoryRefused {
                reason: reason.into(),
            },
            CryptoError::HistoryBundleUnreadable => Self::HistoryBundleUnreadable,
            CryptoError::MalformedXWingKey => Self::MalformedXWingKey,
            CryptoError::HistoryNodeRejected {
                index,
                node_id,
                fault,
            } => Self::HistoryNodeRejected {
                index,
                node_id: node_id.0.to_vec(),
                fault: fault.into(),
            },
            CryptoError::UnknownDevice {
                principal,
                device_seq,
            } => Self::Device {
                fault: FfiDeviceFault::UnknownDevice {
                    principal: principal.0.to_vec(),
                    device_seq,
                },
            },
            CryptoError::DeviceExpired {
                device_seq,
                expires_at_ms,
                at_ms,
            } => Self::Device {
                fault: FfiDeviceFault::DeviceExpired {
                    device_seq,
                    expires_at_ms,
                    at_ms,
                },
            },
            CryptoError::DeviceRevoked {
                device_seq,
                revoked_at_ms,
                at_ms,
            } => Self::Device {
                fault: FfiDeviceFault::DeviceRevoked {
                    device_seq,
                    revoked_at_ms,
                    at_ms,
                },
            },
            CryptoError::RevocationNeedsAdmissionEvidence {
                device_seq,
                revoked_at_ms,
                at_ms,
            } => Self::Device {
                fault: FfiDeviceFault::RevocationNeedsAdmissionEvidence {
                    device_seq,
                    revoked_at_ms,
                    at_ms,
                },
            },
            CryptoError::WrongPrincipal { expected, found } => Self::Device {
                fault: FfiDeviceFault::WrongPrincipal {
                    expected: expected.0.to_vec(),
                    found: found.0.to_vec(),
                },
            },
            CryptoError::InvalidEd25519PublicKey => Self::Device {
                fault: FfiDeviceFault::InvalidEd25519PublicKey,
            },
            CryptoError::InvalidEd25519Signature => Self::Device {
                fault: FfiDeviceFault::InvalidEd25519Signature,
            },
            CryptoError::MissingMlDsa65Key => Self::Device {
                fault: FfiDeviceFault::MissingMlDsa65Key,
            },
            CryptoError::InvalidMlDsa65Key => Self::Device {
                fault: FfiDeviceFault::InvalidMlDsa65Key,
            },
            CryptoError::InvalidMlDsa65Signature => Self::Device {
                fault: FfiDeviceFault::InvalidMlDsa65Signature,
            },
            CryptoError::InvalidHybridSignature => Self::Device {
                fault: FfiDeviceFault::InvalidHybridSignature,
            },
            CryptoError::MlDsaUnsupported => Self::Device {
                fault: FfiDeviceFault::MlDsaUnsupported,
            },
            CryptoError::ReservedContext { .. } => Self::Device {
                fault: FfiDeviceFault::ReservedContext,
            },
            CryptoError::KeyLogSignatureInvalid { log_seq } => Self::Device {
                fault: FfiDeviceFault::KeyLogSignatureInvalid { log_seq },
            },
            CryptoError::IneligibleEd25519Key { log_seq, reason } => Self::Device {
                fault: FfiDeviceFault::IneligibleEd25519Key {
                    log_seq,
                    reason: reason.into(),
                },
            },
            // Key-log structural refusals: every one means the log cannot be
            // replayed, and the `code` names which rule failed. Listed
            // exhaustively so a new `CryptoError` cannot fall through unnamed.
            CryptoError::EmptyLog => key_log_invalid("empty-log"),
            CryptoError::NotGenesis { .. } => key_log_invalid("not-genesis"),
            CryptoError::GenesisNotFirst { .. } => key_log_invalid("genesis-not-first"),
            CryptoError::GenesisAfterZero { .. } => key_log_invalid("genesis-after-zero"),
            CryptoError::PrevHashAtGenesis => key_log_invalid("prev-hash-at-genesis"),
            CryptoError::MissingPrevHash { .. } => key_log_invalid("missing-prev-hash"),
            CryptoError::LogSeqOutOfOrder { .. } => key_log_invalid("log-seq-out-of-order"),
            CryptoError::BrokenHashLink { .. } => key_log_invalid("broken-hash-link"),
            CryptoError::NonHybridEntrySignature { .. } => {
                key_log_invalid("non-hybrid-entry-signature")
            },
            CryptoError::RootRotationDigestMismatch { .. } => {
                key_log_invalid("root-rotation-digest-mismatch")
            },
            CryptoError::MalformedNextRotationDigest { .. } => {
                key_log_invalid("malformed-next-rotation-digest")
            },
            CryptoError::DeviceSeqNotIncreasing { .. } => {
                key_log_invalid("device-seq-not-increasing")
            },
            CryptoError::DeviceNotIssued { .. } => key_log_invalid("device-not-issued"),
            CryptoError::DeviceAlreadyRevoked { .. } => key_log_invalid("device-already-revoked"),
            // The remaining families are identity/delegation/governance policy
            // refusals this E2EE surface never raises; carried as a named code
            // so nothing is silently dropped if that ever changes.
            other => Self::Device {
                fault: FfiDeviceFault::Other {
                    code: crypto_code(&other).to_owned(),
                },
            },
        }
    }
}

fn key_log_invalid(code: &str) -> FfiE2eeError {
    FfiE2eeError::Device {
        fault: FfiDeviceFault::KeyLogInvalid {
            code: code.to_owned(),
        },
    }
}

/// Stable name for a `CryptoError` variant outside the reasoned families.
fn crypto_code(error: &CryptoError) -> &'static str {
    match error {
        CryptoError::Mls(_) => "mls",
        CryptoError::HistoryRefused(_) => "history-refused",
        CryptoError::HistoryBundleUnreadable => "history-bundle-unreadable",
        CryptoError::MalformedXWingKey => "malformed-xwing-key",
        CryptoError::HistoryNodeRejected { .. } => "history-node-rejected",
        CryptoError::EmptyLog => "empty-log",
        CryptoError::NotGenesis { .. } => "not-genesis",
        CryptoError::GenesisNotFirst { .. } => "genesis-not-first",
        CryptoError::GenesisAfterZero { .. } => "genesis-after-zero",
        CryptoError::PrevHashAtGenesis => "prev-hash-at-genesis",
        CryptoError::MissingPrevHash { .. } => "missing-prev-hash",
        CryptoError::LogSeqOutOfOrder { .. } => "log-seq-out-of-order",
        CryptoError::BrokenHashLink { .. } => "broken-hash-link",
        CryptoError::NonHybridEntrySignature { .. } => "non-hybrid-entry-signature",
        CryptoError::RootRotationDigestMismatch { .. } => "root-rotation-digest-mismatch",
        CryptoError::MalformedNextRotationDigest { .. } => "malformed-next-rotation-digest",
        CryptoError::DeviceSeqNotIncreasing { .. } => "device-seq-not-increasing",
        CryptoError::DeviceNotIssued { .. } => "device-not-issued",
        CryptoError::DeviceAlreadyRevoked { .. } => "device-already-revoked",
        CryptoError::KeyLogSignatureInvalid { .. } => "key-log-signature-invalid",
        CryptoError::IneligibleEd25519Key { .. } => "ineligible-ed25519-key",
        CryptoError::InvalidEd25519PublicKey => "invalid-ed25519-public-key",
        CryptoError::InvalidEd25519Signature => "invalid-ed25519-signature",
        CryptoError::MissingMlDsa65Key => "missing-ml-dsa-65-key",
        CryptoError::InvalidMlDsa65Key => "invalid-ml-dsa-65-key",
        CryptoError::InvalidMlDsa65Signature => "invalid-ml-dsa-65-signature",
        CryptoError::InvalidHybridSignature => "invalid-hybrid-signature",
        CryptoError::MlDsaUnsupported => "ml-dsa-unsupported",
        CryptoError::ReservedContext { .. } => "reserved-context",
        CryptoError::UnknownDevice { .. } => "unknown-device",
        CryptoError::DeviceExpired { .. } => "device-expired",
        CryptoError::DeviceRevoked { .. } => "device-revoked",
        CryptoError::WrongPrincipal { .. } => "wrong-principal",
        CryptoError::RevocationNeedsAdmissionEvidence { .. } => {
            "revocation-needs-admission-evidence"
        },
        CryptoError::GenesisNotGovernance { .. } => "genesis-not-governance",
        CryptoError::GenesisSpaceIdNotSentinel { .. } => "genesis-space-id-not-sentinel",
        CryptoError::GenesisHasParents { .. } => "genesis-has-parents",
        CryptoError::MalformedHandleClaim => "malformed-handle-claim",
        CryptoError::HandleClaimNotHybrid => "handle-claim-not-hybrid",
        CryptoError::HandleClaimSignatureInvalid { .. } => "handle-claim-signature-invalid",
        CryptoError::HandleClaimMissing => "handle-claim-missing",
        CryptoError::HandleClaimEquivocation { .. } => "handle-claim-equivocation",
        CryptoError::HandleNotCanonical => "handle-not-canonical",
        CryptoError::HandleUnresolved => "handle-unresolved",
        CryptoError::HandleForwardMismatch { .. } => "handle-forward-mismatch",
        CryptoError::HandleNotInClaim => "handle-not-in-claim",
        CryptoError::HandleHomograph => "handle-homograph",
        CryptoError::DelegationCertIdMismatch { .. } => "delegation-cert-id-mismatch",
        CryptoError::DelegationSelfDelegation { .. } => "delegation-self-delegation",
        CryptoError::DelegationEmptyAllowList { .. } => "delegation-empty-allow-list",
        CryptoError::DelegationInvalidWindow { .. } => "delegation-invalid-window",
        CryptoError::DelegationNotYetValid { .. } => "delegation-not-yet-valid",
        CryptoError::DelegationExpired { .. } => "delegation-expired",
        CryptoError::DelegationSpaceScopeMismatch { .. } => "delegation-space-scope-mismatch",
        CryptoError::DelegationActionNotGranted { .. } => "delegation-action-not-granted",
        CryptoError::DelegationRevoked { .. } => "delegation-revoked",
        CryptoError::DelegationRevocationNeedsAdmissionEvidence { .. } => {
            "delegation-revocation-needs-admission-evidence"
        },
        CryptoError::DelegationWrongDelegate { .. } => "delegation-wrong-delegate",
        CryptoError::DelegationChainNotAllowed { .. } => "delegation-chain-not-allowed",
        CryptoError::DelegationRefMismatch { .. } => "delegation-ref-mismatch",
        CryptoError::DelegationRevokeDelegatorMismatch { .. } => {
            "delegation-revoke-delegator-mismatch"
        },
        CryptoError::AgentPrincipalRequired { .. } => "agent-principal-required",
        CryptoError::AgentAttestationWrongAgent { .. } => "agent-attestation-wrong-agent",
        CryptoError::AgentOperatorMismatch { .. } => "agent-operator-mismatch",
        CryptoError::AgentMetadataDigestMismatch { .. } => "agent-metadata-digest-mismatch",
        CryptoError::HumanOnlyScopeDenied { .. } => "human-only-scope-denied",
        CryptoError::NotGovernanceNode { .. } => "not-governance-node",
        CryptoError::GovernanceAuthorNotSteward { .. } => "governance-author-not-steward",
        CryptoError::GovernanceApprovalNodeMismatch { .. } => "governance-approval-node-mismatch",
        CryptoError::StewardBallotNotInKeyset { .. } => "steward-ballot-not-in-keyset",
        CryptoError::DuplicateStewardBallot { .. } => "duplicate-steward-ballot",
        CryptoError::StewardIdentityUnavailable { .. } => "steward-identity-unavailable",
        CryptoError::MalformedStewardKeyset { .. } => "malformed-steward-keyset",
        CryptoError::StewardThresholdNotMet { .. } => "steward-threshold-not-met",
    }
}

// ---------------------------------------------------------------------------
// Records and enums crossing the boundary
// ---------------------------------------------------------------------------

/// A device certificate (RFC 002 §2.5.3 `DeviceCertIssue` projection).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiDeviceCert {
    /// 32-byte principal that owns the key log this device is certified in.
    pub principal: Vec<u8>,
    /// Monotonic device index inside that key log.
    pub device_seq: u32,
    /// 32-byte certified Ed25519 signing key.
    pub device_ed25519: Vec<u8>,
    /// 1,952-byte ML-DSA-65 key, when the certificate carries one.
    pub device_ml_dsa_65: Option<Vec<u8>>,
    /// `expires_at_ms` from the issuing entry.
    pub expires_at_ms: i64,
}

/// One device's MLS identity: its certificate plus the Ed25519 seed behind
/// `cert.device_ed25519`.
///
/// The seed comes from the platform keystore and must not be persisted or
/// logged by core; it never enters group state.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiDeviceIdentity {
    /// The certified device certificate.
    pub cert: FfiDeviceCert,
    /// 32-byte Ed25519 seed that produces `cert.device_ed25519`.
    pub ed25519_secret: Vec<u8>,
}

/// Who may approve a `HistoryRequest` in a room (RFC 002 §3.2 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub enum FfiRoomPolicy {
    /// Only a steward may package history for a joiner.
    StewardsOnly,
    /// Any current member may.
    AnyMember,
    /// Nobody may: history catch-up is off.
    Disabled,
}

impl From<FfiRoomPolicy> for RoomPolicy {
    fn from(policy: FfiRoomPolicy) -> Self {
        match policy {
            FfiRoomPolicy::StewardsOnly => RoomPolicy::StewardsOnly,
            FfiRoomPolicy::AnyMember => RoomPolicy::AnyMember,
            FfiRoomPolicy::Disabled => RoomPolicy::Disabled,
        }
    }
}

impl From<RoomPolicy> for FfiRoomPolicy {
    fn from(policy: RoomPolicy) -> Self {
        match policy {
            RoomPolicy::StewardsOnly => Self::StewardsOnly,
            RoomPolicy::AnyMember => Self::AnyMember,
            RoomPolicy::Disabled => Self::Disabled,
        }
    }
}

/// Whether inner nodes carry transferable author signatures (RFC 002 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub enum FfiRoomSecurityMode {
    /// Default: every inner node carries its author's signature.
    VerifiableAuthorship,
    /// History forwarding is refused outright (not cryptographic deniability).
    EphemeralDeniable,
}

impl From<FfiRoomSecurityMode> for RoomSecurityMode {
    fn from(mode: FfiRoomSecurityMode) -> Self {
        match mode {
            FfiRoomSecurityMode::VerifiableAuthorship => RoomSecurityMode::VerifiableAuthorship,
            FfiRoomSecurityMode::EphemeralDeniable => RoomSecurityMode::EphemeralDeniable,
        }
    }
}

impl From<RoomSecurityMode> for FfiRoomSecurityMode {
    fn from(mode: RoomSecurityMode) -> Self {
        match mode {
            RoomSecurityMode::VerifiableAuthorship => Self::VerifiableAuthorship,
            RoomSecurityMode::EphemeralDeniable => Self::EphemeralDeniable,
        }
    }
}

/// The settings of one E2EE space's MLS group.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiMlsGroupConfig {
    /// 32-byte space id; the MLS `group_id` is exactly these bytes.
    pub space_id: Vec<u8>,
    /// Who may approve history catch-up.
    pub room_policy: FfiRoomPolicy,
    /// Whether history catch-up may exist at all.
    pub security_mode: FfiRoomSecurityMode,
}

/// Which device a leaf belongs to (RFC 002 §3.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiLeafIdentity {
    /// 32-byte principal the leaf names.
    pub principal: Vec<u8>,
    /// The certified device inside that principal's key log.
    pub device_seq: u32,
}

/// A staged membership change, to be sequenced by the Hub.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiCommit {
    /// 32-byte space the commit applies to.
    pub space_id: Vec<u8>,
    /// The epoch the commit advances *from*.
    pub epoch: u64,
    /// The MLS `PrivateMessage` carrying the commit.
    pub bytes: Vec<u8>,
}

/// The message that lets a newly added device join.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiWelcome {
    /// 32-byte space the welcome joins.
    pub space_id: Vec<u8>,
    /// The MLS `Welcome`, HPKE-encrypted to the new leaf's init key.
    pub bytes: Vec<u8>,
}

/// What processing or merging a commit did to this device's group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Record)]
pub struct FfiCommitOutcome {
    /// The epoch after the commit.
    pub epoch: u64,
    /// This device had its own commit staged for the same epoch and lost.
    pub superseded_own_commit: bool,
    /// The commit removed this device; the group is no longer usable.
    pub removed_self: bool,
}

/// New group-state bytes plus the outcome of a commit.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiGroupTransition {
    /// New group-state bytes; persist them before the next call.
    pub state: Vec<u8>,
    /// What the commit did.
    pub outcome: FfiCommitOutcome,
}

/// New group-state bytes plus a staged `Add`'s commit and Welcome.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiStagedAdd {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// The staged commit.
    pub commit: FfiCommit,
    /// The Welcome for the added device.
    pub welcome: FfiWelcome,
}

/// New group-state bytes plus a staged commit that adds nobody.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiStagedCommit {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// The staged commit.
    pub commit: FfiCommit,
}

/// One device's view of a group, read back from its persisted state.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiGroupInfo {
    /// 32-byte space the group protects.
    pub space_id: Vec<u8>,
    /// Current MLS epoch.
    pub epoch: u64,
    /// Devices in the group, in leaf order.
    pub members: Vec<FfiLeafIdentity>,
    /// Whether a staged commit awaits the Hub's sequence.
    pub has_pending_commit: bool,
    /// Whether this device is still a member.
    pub is_active: bool,
    /// Who signed the Welcome this device joined with, when known (#71).
    pub invited_by: Option<FfiLeafIdentity>,
    /// Who may approve history catch-up here.
    pub room_policy: FfiRoomPolicy,
    /// Whether history forwarding is on here.
    pub security_mode: FfiRoomSecurityMode,
}

/// One key package and its private pending-join state.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiKeyPackage {
    /// TLS-encoded MLS `KeyPackage`, to publish to the Hub.
    pub bytes: Vec<u8>,
    /// Opaque private state to persist as a secret until the Welcome arrives.
    pub pending_join: Vec<u8>,
}

/// New group-state bytes plus who signed the Welcome just joined with.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiJoinResult {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// Who signed the Welcome, for the caller to check against invite
    /// authority (RFC 002 §3.1.1, #71).
    pub invited_by: Option<FfiLeafIdentity>,
}

/// An encrypted application message, as the Hub stores it (RFC 002 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiCiphertextEnvelope {
    /// 32-byte space the message belongs to.
    pub space_id: Vec<u8>,
    /// The MLS epoch the message was encrypted in.
    pub epoch: u64,
    /// The MLS `PrivateMessage`.
    pub ciphertext: Vec<u8>,
}

/// New group-state bytes plus one encrypted application message.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiEncrypted {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// The ciphertext envelope.
    pub envelope: FfiCiphertextEnvelope,
}

/// New group-state bytes plus the verified inner node.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiDecrypted {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// 32-byte id of the verified inner node.
    pub node_id: Vec<u8>,
    /// Exact canonical `WireNode` bytes of the verified inner node.
    pub bytes: Vec<u8>,
    /// Renderable projection of the verified inner node (author, kind,
    /// parents, text, quotes), so a shell never decodes CBOR.
    pub entry: FfiEntry,
}

/// What a joiner asks for (RFC 002 §3.2 step 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Enum)]
pub enum FfiSinceSpec {
    /// Everything authored at or after this time (ms since the Unix epoch).
    SinceMs {
        /// Millisecond timestamp.
        ms: i64,
    },
    /// The most recent `n` nodes.
    Last {
        /// How many nodes.
        n: u32,
    },
}

impl From<FfiSinceSpec> for SinceSpec {
    fn from(since: FfiSinceSpec) -> Self {
        match since {
            FfiSinceSpec::SinceMs { ms } => SinceSpec::SinceMs(ms),
            FfiSinceSpec::Last { n } => SinceSpec::Last(n),
        }
    }
}

/// One membership span `(principal, joined_ms, left_ms)` for historical
/// membership verification (RFC 002 §3.2.1, #73).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiHistorySpan {
    /// 32-byte principal.
    pub principal: Vec<u8>,
    /// Joined at this instant (inclusive).
    pub joined_ms: i64,
    /// Left at this instant (exclusive), or `None` while still a member.
    pub left_ms: Option<i64>,
}

/// One verified node out of a `HistoryBundle`.
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiVerifiedNode {
    /// 32-byte declared `NodeId`.
    pub node_id: Vec<u8>,
    /// The exact signed `WireNode` bytes (never re-encoded).
    pub bytes: Vec<u8>,
    /// Renderable projection of the verified node, so a shell never decodes
    /// CBOR to show forwarded history.
    pub entry: FfiEntry,
}

/// The joiner's ephemeral X-Wing recipient key for one history catch-up.
///
/// The public half is readable; the private half never crosses back as bytes.
#[derive(uniffi::Object)]
pub struct FfiHistoryRecipient {
    inner: HistoryRecipientKey,
}

#[uniffi::export]
impl FfiHistoryRecipient {
    /// The 1,216-byte X-Wing public key to put in a `HistoryRequest`.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public().as_bytes().to_vec()
    }
}

/// A fork between valid key-log branches (RFC 002 §2.5.3).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiKeyLogFork {
    /// 32-byte principal whose log forked.
    pub principal: Vec<u8>,
    /// First `log_seq` where two held branches disagree.
    pub at_seq: u64,
    /// `true` when the log is frozen at the entry before the fork; `false`
    /// when one branch won by revealing the pre-committed standby root.
    pub frozen: bool,
}

/// The head of a key log just installed (#168).
#[derive(Debug, Clone, PartialEq, Eq, Record)]
pub struct FfiKeyLogHead {
    /// 32-byte principal.
    pub principal: Vec<u8>,
    /// `log_seq` of the last entry installed.
    pub head_log_seq: u64,
    /// `true` when two valid branches disagreed and the log is frozen at the
    /// last entry before the fork (RFC 002 §2.5.3); the shell should surface
    /// the conflict.
    pub frozen_at_fork: bool,
    /// The first `log_seq` where two held branches disagree, when forked.
    pub fork_log_seq: Option<u64>,
}

// ---------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------

fn space_of(bytes: &[u8], what: &str) -> Result<ProtoSpaceId, FfiE2eeError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| FfiE2eeError::InvalidInput {
        message: format!("{what} must be 32 bytes, got {}", bytes.len()),
    })?;
    Ok(ProtoSpaceId(arr))
}

fn principal_of(bytes: &[u8], what: &str) -> Result<PrincipalId, FfiE2eeError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| FfiE2eeError::InvalidInput {
        message: format!("{what} must be 32 bytes, got {}", bytes.len()),
    })?;
    Ok(PrincipalId(arr))
}

fn device_of(device: &FfiDeviceIdentity) -> Result<DeviceCert, FfiE2eeError> {
    let device_ed25519: [u8; 32] =
        device
            .cert
            .device_ed25519
            .as_slice()
            .try_into()
            .map_err(|_| FfiE2eeError::InvalidInput {
                message: format!(
                    "device_ed25519 must be 32 bytes, got {}",
                    device.cert.device_ed25519.len()
                ),
            })?;
    let device_ml_dsa_65 = match &device.cert.device_ml_dsa_65 {
        Some(key) => Some(
            passband_proto::MlDsa65PublicKey::new(key.clone()).map_err(|e| {
                FfiE2eeError::InvalidInput {
                    message: format!("device_ml_dsa_65 is not a 1952-byte key: {e}"),
                }
            })?,
        ),
        None => None,
    };
    Ok(DeviceCert {
        principal: principal_of(&device.cert.principal, "device principal")?,
        device_seq: device.cert.device_seq,
        device_ed25519: minicbor::bytes::ByteArray::from(device_ed25519),
        device_ml_dsa_65,
        expires_at_ms: device.cert.expires_at_ms,
    })
}

fn identity_of(
    core: &crate::engine::Core,
    device: &FfiDeviceIdentity,
) -> Result<DeviceIdentity, FfiE2eeError> {
    let cert = device_of(device)?;
    let seed: [u8; 32] =
        device
            .ed25519_secret
            .as_slice()
            .try_into()
            .map_err(|_| FfiE2eeError::InvalidInput {
                message: format!(
                    "ed25519_secret must be 32 bytes, got {}",
                    device.ed25519_secret.len()
                ),
            })?;
    Ok(core.e2ee().device_identity(&cert, seed)?)
}

fn config_of(config: &FfiMlsGroupConfig) -> Result<passband_crypto::MlsGroupConfig, FfiE2eeError> {
    Ok(passband_crypto::MlsGroupConfig {
        space_id: space_of(&config.space_id, "space id")?,
        ciphersuite: passband_crypto::Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519,
        room_policy: config.room_policy.into(),
        security_mode: config.security_mode.into(),
    })
}

fn leaf_of(leaf: passband_crypto::LeafIdentity) -> FfiLeafIdentity {
    FfiLeafIdentity {
        principal: leaf.principal.0.to_vec(),
        device_seq: leaf.device_seq,
    }
}

fn commit_of(commit: passband_crypto::Commit) -> FfiCommit {
    FfiCommit {
        space_id: commit.space_id.0.to_vec(),
        epoch: commit.epoch,
        bytes: commit.bytes,
    }
}

fn welcome_of(welcome: passband_crypto::Welcome) -> FfiWelcome {
    FfiWelcome {
        space_id: welcome.space_id.0.to_vec(),
        bytes: welcome.bytes,
    }
}

fn commit_from(commit: &FfiCommit) -> Result<passband_crypto::Commit, FfiE2eeError> {
    Ok(passband_crypto::Commit {
        space_id: space_of(&commit.space_id, "commit space id")?,
        epoch: commit.epoch,
        bytes: commit.bytes.clone(),
    })
}

fn outcome_of(outcome: passband_crypto::CommitOutcome) -> FfiCommitOutcome {
    FfiCommitOutcome {
        epoch: outcome.epoch,
        superseded_own_commit: outcome.superseded_own_commit,
        removed_self: outcome.removed_self,
    }
}

fn info_of(info: crate::e2ee::GroupInfo) -> FfiGroupInfo {
    FfiGroupInfo {
        space_id: info.space_id.0.to_vec(),
        epoch: info.epoch,
        members: info.members.into_iter().map(leaf_of).collect(),
        has_pending_commit: info.has_pending_commit,
        is_active: info.is_active,
        invited_by: info.invited_by.map(leaf_of),
        room_policy: info.room_policy.into(),
        security_mode: info.security_mode.into(),
    }
}

fn verified_of(node: VerifiedNode) -> FfiVerifiedNode {
    FfiVerifiedNode {
        node_id: node.node_id.0.to_vec(),
        bytes: node.bytes,
        entry: node.entry.into(),
    }
}

fn spans_of(spans: &[FfiHistorySpan]) -> Result<passband_crypto::MembershipAt, FfiE2eeError> {
    let mut parsed = Vec::with_capacity(spans.len());
    for span in spans {
        parsed.push((
            principal_of(&span.principal, "history span principal")?,
            span.joined_ms,
            span.left_ms,
        ));
    }
    Ok(crate::e2ee::membership_from_spans(parsed))
}

// ---------------------------------------------------------------------------
// Exported methods
// ---------------------------------------------------------------------------

#[uniffi::export]
impl PassbandCore {
    /// Installs a replayed key log (`AuthorEvidence` CBOR) into this core's
    /// trust state and cache (#168, RFC 002 §2.5.3).
    ///
    /// The document is replayed and authenticated here; a log that does not
    /// replay, names another principal, disagrees with its own head, or is
    /// older than the head already held is refused and changes nothing.
    ///
    /// # Errors
    /// [`FfiE2eeError::Device`] for replay/signature refusals,
    /// [`FfiE2eeError::StaleKeyLog`] for an older head, and
    /// [`FfiE2eeError::InvalidInput`] for malformed CBOR.
    pub fn install_key_log(&self, evidence: Vec<u8>) -> Result<FfiKeyLogHead, FfiE2eeError> {
        let mut core = self.core()?;
        let installed = core.install_key_log(&evidence)?;
        let fork = core.e2ee().fork(&installed.principal).cloned();
        Ok(FfiKeyLogHead {
            principal: installed.principal.0.to_vec(),
            head_log_seq: installed.head_log_seq,
            frozen_at_fork: fork.as_ref().is_some_and(|f| f.frozen),
            fork_log_seq: fork.map(|f| f.at_seq),
        })
    }

    /// The key-log fork recorded for `principal`, if any (#168, RFC 002
    /// §2.5.3). `None` means the log resolved to one branch with no conflict.
    ///
    /// # Errors
    /// [`FfiE2eeError::InvalidInput`] when the principal is not 32 bytes.
    pub fn key_log_fork(&self, principal: Vec<u8>) -> Result<Option<FfiKeyLogFork>, FfiE2eeError> {
        let principal = principal_of(&principal, "principal")?;
        let core = self.core()?;
        Ok(core.e2ee().fork(&principal).map(|fork| FfiKeyLogFork {
            principal: fork.principal.0.to_vec(),
            at_seq: fork.at_seq,
            frozen: fork.frozen,
        }))
    }

    /// The key-log head held for `principal`, if any (#168).
    ///
    /// # Errors
    /// [`FfiE2eeError::InvalidInput`] when the principal is not 32 bytes.
    pub fn key_log_head(&self, principal: Vec<u8>) -> Result<Option<u64>, FfiE2eeError> {
        let principal = principal_of(&principal, "principal")?;
        Ok(self.core()?.key_log_head(&principal))
    }

    /// Creates one key package and its private pending-join state for `device`
    /// to publish and later redeem (RFC 002 §3.1).
    ///
    /// # Errors
    /// [`FfiE2eeError::DeviceCertMismatch`] or [`FfiE2eeError::Device`] when
    /// the certificate is not the one the replayed key log certified, and
    /// [`FfiE2eeError::Mls`] for a library refusal.
    pub fn new_key_package(
        &self,
        device: FfiDeviceIdentity,
    ) -> Result<FfiKeyPackage, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let (bytes, pending_join) = core.e2ee().new_key_package(&identity)?;
        Ok(FfiKeyPackage {
            bytes,
            pending_join,
        })
    }

    /// Decodes and verifies a published `KeyPackage` at `now_ms`, returning the
    /// device it would add (RFC 002 §3.1).
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] for bad TLS bytes, a non-X-Wing suite, or invalid
    /// MLS signatures, and [`FfiE2eeError::Device`] when the leaf is not a
    /// certified live device.
    pub fn verify_key_package(
        &self,
        package: Vec<u8>,
        now_ms: i64,
    ) -> Result<FfiLeafIdentity, FfiE2eeError> {
        let core = self.core()?;
        Ok(leaf_of(core.e2ee().verify_key_package(&package, now_ms)?))
    }

    /// Creates a group for `config.space_id` with `device` as its only member.
    ///
    /// Returns the opaque group-state bytes; persist them as a secret.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] when OpenMLS cannot create the group,
    /// [`FfiE2eeError::Device`] for an uncertified device.
    pub fn create_group(
        &self,
        config: FfiMlsGroupConfig,
        device: FfiDeviceIdentity,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let core = self.core()?;
        let cfg = config_of(&config)?;
        let identity = identity_of(&core, &device)?;
        Ok(core.e2ee().create_group(cfg, &identity)?)
    }

    /// Joins a group from a `Welcome`, consuming `pending_join` (RFC 002 §3.1).
    ///
    /// `invited_by` names the device that signed the Welcome; the caller must
    /// check it against the space's invite authority (RFC 002 §3.1.1, #71).
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] for `GroupIdMismatch`, `InvalidWelcome`,
    /// `Malformed`, `UnexpectedContent` or `StateCorrupt`, and
    /// [`FfiE2eeError::Device`] for any tree leaf that is not certified and live.
    pub fn join_group(
        &self,
        pending_join: Vec<u8>,
        welcome: Vec<u8>,
        config: FfiMlsGroupConfig,
        device: FfiDeviceIdentity,
        now_ms: i64,
    ) -> Result<FfiJoinResult, FfiE2eeError> {
        let core = self.core()?;
        let cfg = config_of(&config)?;
        let identity = identity_of(&core, &device)?;
        let (state, invited_by) =
            core.e2ee()
                .join_group(&pending_join, &welcome, cfg, &identity, now_ms)?;
        Ok(FfiJoinResult {
            state,
            invited_by: invited_by.map(leaf_of),
        })
    }

    /// Restores a group from its persisted state and reads it back.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `StateCorrupt` when the bytes do not decode
    /// or belong to another device.
    pub fn group_info(
        &self,
        state: Vec<u8>,
        device: FfiDeviceIdentity,
    ) -> Result<FfiGroupInfo, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        Ok(info_of(core.e2ee().group_info(&state, &identity)?))
    }

    /// Verifies `package` against the replayed key log and stages a commit
    /// adding its device, returning the commit and Welcome to submit.
    ///
    /// The commit takes effect locally only after [`Self::commit_accepted`].
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `InvalidKeyPackage`, `CommitPending`,
    /// `StateCorrupt` or `Library`, and [`FfiE2eeError::Device`] for a leaf
    /// that is not a certified live device.
    pub fn add_member(
        &self,
        state: Vec<u8>,
        package: Vec<u8>,
        device: FfiDeviceIdentity,
        now_ms: i64,
    ) -> Result<FfiStagedAdd, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let staged = core
            .e2ee()
            .add_member(&state, &package, &identity, now_ms)?;
        Ok(FfiStagedAdd {
            state: staged.state,
            commit: commit_of(staged.commit),
            welcome: welcome_of(staged.welcome),
        })
    }

    /// Stages a commit removing **every** device of `principal` (RFC 002 §3.1
    /// post-compromise security).
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `NotAMember`, `CommitPending`, `StateCorrupt`
    /// or `Library`.
    pub fn remove_member(
        &self,
        state: Vec<u8>,
        principal: Vec<u8>,
        device: FfiDeviceIdentity,
    ) -> Result<FfiStagedCommit, FfiE2eeError> {
        let core = self.core()?;
        let member = principal_of(&principal, "member principal")?;
        let identity = identity_of(&core, &device)?;
        let staged = core.e2ee().remove_member(&state, member, &identity)?;
        Ok(FfiStagedCommit {
            state: staged.state,
            commit: commit_of(staged.commit),
        })
    }

    /// Stages a commit that refreshes this device's leaf key material.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `CommitPending`, `StateCorrupt` or `Library`.
    pub fn self_update(
        &self,
        state: Vec<u8>,
        device: FfiDeviceIdentity,
    ) -> Result<FfiStagedCommit, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let staged = core.e2ee().self_update(&state, &identity)?;
        Ok(FfiStagedCommit {
            state: staged.state,
            commit: commit_of(staged.commit),
        })
    }

    /// Merges this device's staged commit now that the Hub has sequenced it.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `NoPendingCommit`, `StateCorrupt` or
    /// `Library`.
    pub fn commit_accepted(
        &self,
        state: Vec<u8>,
        device: FfiDeviceIdentity,
    ) -> Result<FfiGroupTransition, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let transition = core.e2ee().commit_accepted(&state, &identity)?;
        Ok(FfiGroupTransition {
            state: transition.state,
            outcome: outcome_of(transition.outcome),
        })
    }

    /// Applies a sequenced commit in the Hub's order (RFC 002 §3.1.1).
    ///
    /// A commit for any epoch but the current one is refused with `WrongEpoch`
    /// and leaves the caller's state untouched.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] for `GroupIdMismatch`, `WrongEpoch`,
    /// `DecryptFailed`, `UnexpectedContent`, `NotPrivateMessage`, `Malformed`,
    /// `StateCorrupt` or `Library`, and [`FfiE2eeError::Device`] for a leaf the
    /// commit adds or updates that is not a certified live device.
    pub fn process_commit(
        &self,
        state: Vec<u8>,
        commit: FfiCommit,
        device: FfiDeviceIdentity,
        now_ms: i64,
    ) -> Result<FfiGroupTransition, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let commit = commit_from(&commit)?;
        let transition = core
            .e2ee()
            .process_commit(&state, &commit, &identity, now_ms)?;
        Ok(FfiGroupTransition {
            state: transition.state,
            outcome: outcome_of(transition.outcome),
        })
    }

    /// Signs an inner `WireNode` for an E2EE Space without touching the public
    /// outbox or the FTS index (#168).
    ///
    /// The returned bytes are the exact canonical node to encrypt with
    /// [`Self::encrypt_node`]. No plaintext is written to the public outbox or
    /// the plaintext search index.
    ///
    /// # Errors
    /// [`FfiE2eeError::NotE2eeSpace`] for a non-E2EE Space,
    /// [`FfiE2eeError::UnknownSpace`] for an unregistered one, and
    /// [`FfiE2eeError::InvalidInput`] for a draft the wire would refuse.
    pub fn e2ee_draft_text(
        &self,
        space: Vec<u8>,
        parents: Vec<Vec<u8>>,
        body: String,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let space_id = space_of(&space, "space id")?;
        let parents = parents
            .iter()
            .map(|id| {
                let arr: [u8; 32] =
                    id.as_slice()
                        .try_into()
                        .map_err(|_| FfiE2eeError::InvalidInput {
                            message: format!("parent node id must be 32 bytes, got {}", id.len()),
                        })?;
                Ok(passband_proto::NodeId(arr))
            })
            .collect::<Result<Vec<_>, FfiE2eeError>>()?;
        let draft = crate::engine::Draft::text(space_id, parents, &body);
        let mut core = self.core()?;
        Ok(core.e2ee_draft(draft)?)
    }

    /// Encrypts one signed `WireNode` to the group's current epoch (RFC 002
    /// §3.1).
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] with `InnerNodeInvalid`, `NodeNotFromSender`,
    /// `WrongSpace`, `CommitPending`, `StateCorrupt` or `Library`.
    pub fn encrypt_node(
        &self,
        state: Vec<u8>,
        node: Vec<u8>,
        device: FfiDeviceIdentity,
    ) -> Result<FfiEncrypted, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let encrypted = core.e2ee().encrypt(&state, &node, &identity)?;
        Ok(FfiEncrypted {
            state: encrypted.state,
            envelope: FfiCiphertextEnvelope {
                space_id: encrypted.envelope.space_id.0.to_vec(),
                epoch: encrypted.envelope.epoch,
                ciphertext: encrypted.envelope.ciphertext_bytes,
            },
        })
    }

    /// Decrypts one application message and returns the verified inner node.
    ///
    /// The inner node must decode canonically, match the MLS sender's leaf, and
    /// verify its author signature against the replayed key log.
    ///
    /// # Errors
    /// [`FfiE2eeError::Mls`] for `GroupIdMismatch`, `WrongEpoch`,
    /// `DecryptFailed`, `UnexpectedContent`, `NotPrivateMessage`, `Malformed`,
    /// `InnerNodeInvalid`, `WrongSpace`, `NodeNotFromSender`, `StateCorrupt` or
    /// `Library`, and [`FfiE2eeError::Device`] for a failed author signature or
    /// uncertified device.
    pub fn decrypt_message(
        &self,
        state: Vec<u8>,
        envelope: FfiCiphertextEnvelope,
        device: FfiDeviceIdentity,
    ) -> Result<FfiDecrypted, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let space_id = space_of(&envelope.space_id, "envelope space id")?;
        let decrypted = core.e2ee().decrypt(
            &core.cache,
            &state,
            space_id,
            envelope.epoch,
            &envelope.ciphertext,
            &identity,
        )?;
        Ok(FfiDecrypted {
            state: decrypted.state,
            node_id: decrypted.node_id.0.to_vec(),
            bytes: decrypted.bytes,
            entry: decrypted.entry.into(),
        })
    }

    /// Derives a joiner's ephemeral X-Wing recipient key from 32 bytes of
    /// caller-supplied freshness (RFC 002 §3.2 step 1).
    ///
    /// # Errors
    /// [`FfiE2eeError::InvalidInput`] when `ikm` is not 32 bytes, and
    /// [`FfiE2eeError::MalformedXWingKey`] if the KEM refuses.
    pub fn history_recipient(
        &self,
        ikm: Vec<u8>,
    ) -> Result<Arc<FfiHistoryRecipient>, FfiE2eeError> {
        let ikm: [u8; 32] = ikm
            .try_into()
            .map_err(|v: Vec<u8>| FfiE2eeError::InvalidInput {
                message: format!("ikm must be 32 bytes, got {}", v.len()),
            })?;
        let inner = HistoryRecipientKey::derive(&ikm)?;
        Ok(Arc::new(FfiHistoryRecipient { inner }))
    }

    /// Signs a joiner's `HistoryRequest`, binding the X-Wing key the bundle
    /// must be sealed to (RFC 002 §3.2 step 1, §3.2.1).
    ///
    /// Returns the canonical CBOR `SignedHistoryRequest`.
    ///
    /// # Errors
    /// [`FfiE2eeError::Device`] for an uncertified device and
    /// [`FfiE2eeError::MalformedXWingKey`] for a wrong-width recipient key.
    pub fn sign_history_request(
        &self,
        device: FfiDeviceIdentity,
        space: Vec<u8>,
        since: FfiSinceSpec,
        recipient_public_key: Vec<u8>,
        requested_at_ms: i64,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let space = space_of(&space, "space id")?;
        let signed = core.e2ee().sign_history_request(
            &identity,
            space,
            since.into(),
            &recipient_public_key,
            requested_at_ms,
        )?;
        Ok(signed.to_bytes())
    }

    /// Checks that this device may package history for `request` (RFC 002
    /// §3.2 step 2): room security mode, room policy, space, requesting leaf,
    /// and the request's device signature.
    ///
    /// Returns the canonical signed request bytes on approval; a caller's
    /// Preview-before-disclosure step sits between this and
    /// [`Self::seal_history_bundle`].
    ///
    /// # Errors
    /// [`FfiE2eeError::HistoryRefused`], [`FfiE2eeError::HistoryBundleUnreadable`]
    /// for a request that is not exact canonical bytes, and
    /// [`FfiE2eeError::Device`] for a failed request signature or device rule.
    pub fn approve_history_request(
        &self,
        state: Vec<u8>,
        device: FfiDeviceIdentity,
        approver_is_steward: bool,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let approved = core.e2ee().approve_history_request(
            &state,
            &identity,
            approver_is_steward,
            &request,
        )?;
        Ok(approved.to_bytes())
    }

    /// Approves `request` and seals the exact signed node bytes into a
    /// `SealedHistoryBundle` to the request's bound X-Wing key (RFC 002 §3.2
    /// steps 2–3).
    ///
    /// `nodes` are the exact `WireNode` bytes the approver holds; each must
    /// belong to the request's space or the whole call refuses before sealing.
    ///
    /// # Errors
    /// The refusals of [`Self::approve_history_request`], and
    /// [`FfiE2eeError::HistoryNodeRejected`] for a node that is not canonical
    /// or names another space.
    pub fn seal_history_bundle(
        &self,
        state: Vec<u8>,
        device: FfiDeviceIdentity,
        approver_is_steward: bool,
        request: Vec<u8>,
        nodes: Vec<Vec<u8>>,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let core = self.core()?;
        let identity = identity_of(&core, &device)?;
        let sealed = core.e2ee().seal_history_bundle(
            &state,
            &identity,
            approver_is_steward,
            &request,
            &nodes,
        )?;
        Ok(sealed.ciphertext)
    }

    /// Opens a sealed bundle with the joiner's recipient key, as the answer to
    /// `request`, and returns the canonical `HistoryBundle` plaintext
    /// (RFC 002 §3.2 step 4, first half).
    ///
    /// # Errors
    /// [`FfiE2eeError::HistoryBundleUnreadable`] when the bytes do not open for
    /// this key and request.
    pub fn open_history_bundle(
        &self,
        sealed: Vec<u8>,
        recipient: Arc<FfiHistoryRecipient>,
        request: Vec<u8>,
    ) -> Result<Vec<u8>, FfiE2eeError> {
        let core = self.core()?;
        Ok(core
            .e2ee()
            .open_history_bundle_bytes(&sealed, &recipient.inner, &request)?)
    }

    /// Verifies every node in an opened bundle against historical membership
    /// and each author's signature (RFC 002 §3.2 step 4, `REQ-CRY-04`).
    ///
    /// Returns the verified nodes exactly as the bundle carried them, oldest
    /// first, or the first bad entry's typed refusal naming its `NodeId`.
    ///
    /// # Errors
    /// [`FfiE2eeError::HistoryNodeRejected`] naming the offending entry, and
    /// [`FfiE2eeError::InvalidInput`] for a bundle that is not canonical CBOR.
    pub fn verify_history_bundle(
        &self,
        bundle: Vec<u8>,
        spans: Vec<FfiHistorySpan>,
    ) -> Result<Vec<FfiVerifiedNode>, FfiE2eeError> {
        let core = self.core()?;
        let membership = spans_of(&spans)?;
        let nodes = core
            .e2ee()
            .verify_history_bundle_bytes(&core.cache, &bundle, &membership)?;
        Ok(nodes.into_iter().map(verified_of).collect())
    }
}
