//! Typed refusals for the E2EE half of the crate: MLS groups (RFC 002 §3.1) and
//! verifiable history catch-up (RFC 002 §3.2). Carried inside
//! [`crate::CryptoError`].

use std::fmt;

use passband_proto::{NodeId, PrincipalId};

/// Why an MLS operation was refused (RFC 002 §3.1).
///
/// OpenMLS's own errors are not `Copy` and carry library internals, so they are
/// folded into these stable kinds; the operation that failed already tells the
/// caller which step it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsFault {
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
        /// The principal the leaf names.
        principal: PrincipalId,
        /// The device the leaf names.
        device_seq: u32,
    },
    /// The message, commit or welcome is for another MLS group / space.
    GroupIdMismatch,
    /// A commit is not for the group's current epoch: a duplicate, or one that
    /// arrived before an earlier commit it depends on.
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
        /// The principal that was looked up.
        principal: PrincipalId,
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

impl fmt::Display for MlsFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecretKeyMismatch => f.write_str("device secret does not match its certificate"),
            Self::Malformed => f.write_str("malformed MLS bytes"),
            Self::UnsupportedCiphersuite => f.write_str("cipher suite is not X-Wing (0x004D)"),
            Self::InvalidKeyPackage => f.write_str("key package does not verify"),
            Self::InvalidWelcome => f.write_str("welcome does not open"),
            Self::MalformedCredential => {
                f.write_str("leaf credential is not principal || device_seq")
            },
            Self::LeafKeyNotCertified {
                principal,
                device_seq,
            } => write!(
                f,
                "leaf key is not the certified key of {principal} device {device_seq}"
            ),
            Self::GroupIdMismatch => f.write_str("MLS group id is not this space"),
            Self::WrongEpoch { expected, found } => {
                write!(f, "commit is for epoch {found}, group is at {expected}")
            },
            Self::DecryptFailed => f.write_str("MLS message does not decrypt"),
            Self::UnexpectedContent => f.write_str("unexpected MLS content type"),
            Self::NotPrivateMessage => f.write_str("not an MLS PrivateMessage"),
            Self::InnerNodeInvalid => f.write_str("decrypted plaintext is not a valid signed node"),
            Self::WrongSpace => f.write_str("inner node belongs to another space"),
            Self::NodeNotFromSender => f.write_str("inner node was not authored by the MLS sender"),
            Self::NotAMember { principal } => write!(f, "{principal} is not a group member"),
            Self::CommitPending => f.write_str("a staged commit awaits the hub's sequence"),
            Self::NoPendingCommit => f.write_str("no staged commit"),
            Self::StateCorrupt => f.write_str("persisted MLS state is corrupt"),
            Self::Library => f.write_str("OpenMLS refused the operation"),
        }
    }
}

/// Why a history request is refused before any history is packaged
/// (RFC 002 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRefusal {
    /// The room is `RoomSecurityMode::EphemeralDeniable`: forwarding is off and
    /// is never silently downgraded to unsigned history.
    EphemeralDeniable,
    /// The room policy is `RoomPolicy::Disabled`.
    PolicyDisabled,
    /// The room policy is `RoomPolicy::StewardsOnly` and the approver holds no
    /// steward seat.
    ApproverNotSteward,
    /// The request is for another space.
    WrongSpace,
    /// The requesting device holds no leaf in the group, so it is not a joiner.
    RequesterNotMember,
    /// The approving device is no longer in the group (it was removed).
    ApproverNotMember,
}

impl fmt::Display for HistoryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EphemeralDeniable => {
                f.write_str("room is EphemeralDeniable: history forwarding is off")
            },
            Self::PolicyDisabled => f.write_str("room policy disables history forwarding"),
            Self::ApproverNotSteward => f.write_str("only stewards may approve history"),
            Self::WrongSpace => f.write_str("request is for another space"),
            Self::RequesterNotMember => f.write_str("requesting device is not a group member"),
            Self::ApproverNotMember => f.write_str("approving device is no longer a member"),
        }
    }
}

/// Why one node inside a `HistoryBundle` was rejected (RFC 002 §3.2,
/// `REQ-CRY-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryNodeFault {
    /// The entry's bytes are not a canonical `WireNode`. This includes a present
    /// payload that does not match the node's `payload_digest`/`payload_len`:
    /// `WireNode` decoding checks the payload itself (RFC 001 §2.1).
    Decode,
    /// The node's recomputed `NodeId` differs from the one declared for it.
    IdMismatch {
        /// The `NodeId` the bytes actually hash to.
        computed: NodeId,
    },
    /// The same `NodeId` appears twice.
    Duplicate,
    /// The node names another space.
    WrongSpace,
    /// The author was not a member at `authored_at_ms`.
    NotAMember,
    /// The signature does not verify.
    SignatureInvalid,
    /// The signing device is unknown, expired, revoked, or not the author's.
    DeviceUnauthorized,
}

impl fmt::Display for HistoryNodeFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode => f.write_str("not a canonical signed node"),
            Self::IdMismatch { computed } => write!(
                f,
                "bytes hash to {}",
                passband_proto::encode_hex(computed.as_bytes())
            ),
            Self::Duplicate => f.write_str("duplicate node"),
            Self::WrongSpace => f.write_str("node belongs to another space"),
            Self::NotAMember => f.write_str("author was not a member at authored_at_ms"),
            Self::SignatureInvalid => f.write_str("author signature does not verify"),
            Self::DeviceUnauthorized => f.write_str("signing device is not authorized"),
        }
    }
}
