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

#[cfg(feature = "mls")]
use passband_proto::NodeId;
use passband_proto::{
    DelegatedAction, DelegationId, NodeKind, PrincipalId, SignatureContext, SpaceId,
};

use crate::KeysetError;
#[cfg(feature = "mls")]
pub use crate::error_mls::{HistoryNodeFault, HistoryRefusal, MlsFault};

/// A scope the RFCs reserve to human principals.
///
/// This is deliberately a closed, tiny set rather than a capability bitmap. The
/// RFCs grant agents *identical* protocol capabilities to humans
/// (RFC 002 §2.3, RFC 005 §2, `REQ-AGT-01`), so "human-only" is not a general
/// permission tier: it is the specific places where an accountable person must
/// stand behind the action. [`crate::require_human_only`] enforces whichever
/// value a caller names; the two here are the ones the specification itself
/// states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HumanOnlyScope {
    /// Being the accountable `operator` named by an agent's `AgentMetadata`
    /// (RFC 005 §2: "Accountable human or steward council"). An agent cannot
    /// operate an agent, or no human is ever accountable.
    AgentOperator,
    /// Acting as a steward in the M-of-N governance keyset (RFC 002 §4): steward
    /// consent is the anti-rogue-admin root of the community, and a steward must
    /// be an accountable human rather than a runtime an operator can replace.
    StewardSeat,
}

impl fmt::Display for HumanOnlyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentOperator => f.write_str("agent operator"),
            Self::StewardSeat => f.write_str("steward seat"),
        }
    }
}

/// Why an Ed25519 public key may not be enrolled in a key log
/// (RFC 002 §2.5.3 "Key eligibility").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyIneligibility {
    /// The 32 bytes do not decode to a curve point under the decoder the
    /// pinned ZIP 215 verifier uses.
    NotAPoint,
    /// The point has small order (`[8]A` is the identity), which includes the
    /// identity point itself.
    SmallOrder,
}

impl fmt::Display for KeyIneligibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAPoint => f.write_str("not a curve point"),
            Self::SmallOrder => f.write_str("small-order point"),
        }
    }
}

/// Why a key log cannot be replayed, or why a signature is not acceptable
/// (RFC 002 §2.4, §2.5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// An MLS group operation was refused (RFC 002 §3.1).
    #[cfg(feature = "mls")]
    Mls(MlsFault),
    /// A `HistoryRequest` was refused (RFC 002 §3.2).
    #[cfg(feature = "mls")]
    HistoryRefused(HistoryRefusal),
    /// A sealed `HistoryBundle` does not open for this request and key, or its
    /// plaintext is not a bundle (RFC 002 §3.2.1).
    #[cfg(feature = "mls")]
    HistoryBundleUnreadable,
    /// The `recipient_pub_key` of a history request is not an X-Wing key.
    #[cfg(feature = "mls")]
    MalformedXWingKey,
    /// One node in a `HistoryBundle` failed verification; nothing from the
    /// bundle is merged (`REQ-CRY-04`).
    #[cfg(feature = "mls")]
    HistoryNodeRejected {
        /// Position of the entry in the bundle.
        index: u32,
        /// The `NodeId` the bundle declared for the entry.
        node_id: NodeId,
        /// What was wrong with it.
        fault: HistoryNodeFault,
    },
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
    /// A key-log entry's hybrid signature does not verify under the keys RFC 002
    /// §2.5.3 names for its operation: its own `root_pubkeys` for `Genesis`, the
    /// active root for `DeviceCertIssue` / `DeviceCertRevoke`, and its own
    /// `new_root_pubkeys` for `RootRotate`.
    ///
    /// The "cannot check" outcomes ([`CryptoError::MlDsaUnsupported`]) are not
    /// folded into this variant, so a verifier built without ML-DSA-65 support
    /// never reports a genuine log as forged.
    KeyLogSignatureInvalid {
        /// The entry whose signature failed.
        log_seq: u64,
    },
    /// A key-log entry enrolls an Ed25519 key that may not sign for a principal
    /// (RFC 002 §2.5.3 "Key eligibility"): the bytes are not an Edwards point
    /// under the pinned decoder, or the point has small order. A small-order
    /// key verifies a signature `(R = [s]B, s)` over every message under the
    /// cofactored ZIP 215 equation, so anyone could sign as it.
    ///
    /// This is an enrollment rule only. The raw ZIP 215 verifier
    /// ([`crate::verify_ed25519_zip215`]) and its vectors are unchanged.
    IneligibleEd25519Key {
        /// The entry that tried to enroll the key.
        log_seq: u64,
        /// Why the key is ineligible.
        reason: KeyIneligibility,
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

    /// A `DelegationCert`'s embedded `cert_id` is not `BLAKE3(unsigned(cert))`,
    /// so the certificate was relabelled after signing or is a replay of a
    /// different cert's ID (RFC 002 §2.5.2, §2.5.5).
    DelegationCertIdMismatch {
        /// The ID the certificate claims.
        claimed: DelegationId,
        /// The ID recomputed from its own fields.
        computed: DelegationId,
    },
    /// `delegator == delegate`: a principal cannot delegate to itself
    /// (RFC 002 §2.5.5 decode-time shape rule).
    DelegationSelfDelegation {
        /// The principal on both sides.
        principal: PrincipalId,
    },
    /// `allowed_actions` is empty, so the certificate permits nothing at all and
    /// cannot express authority (RFC 002 §2.5.5).
    DelegationEmptyAllowList {
        /// The delegating principal.
        delegator: PrincipalId,
    },
    /// `issued_at_ms >= expires_at_ms`, so the certificate was never (or is not
    /// yet) a valid window (RFC 002 §2.5.5).
    DelegationInvalidWindow {
        /// `issued_at_ms`.
        issued_at_ms: i64,
        /// `expires_at_ms`.
        expires_at_ms: i64,
    },
    /// The record being authorized predates the certificate's `issued_at_ms`; a
    /// delegation grants nothing before it exists.
    DelegationNotYetValid {
        /// `issued_at_ms` of the certificate.
        issued_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The record being authorized is later than the certificate's
    /// `expires_at_ms` (RFC 002 §2.3.1, `REQ-CRY-10`: no eternal delegations).
    DelegationExpired {
        /// `expires_at_ms` of the certificate.
        expires_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The certificate is pinned to one space and the operation targets another
    /// (or targets "any space", which cannot be confirmed against a pinned
    /// certificate). No wildcard inference: scope must match exactly
    /// (RFC 002 §2.3.1, `REQ-CRY-10`).
    DelegationSpaceScopeMismatch {
        /// The certificate's `space_scope` (`None` = any space).
        granted: Option<SpaceId>,
        /// The space the operation targets, when the caller named one.
        required: Option<SpaceId>,
    },
    /// The required action is not in `allowed_actions`. `allowed_actions` is an
    /// explicit allow-list; there is no prefix or wildcard match
    /// (RFC 002 §2.3.1, `REQ-CRY-10`).
    DelegationActionNotGranted {
        /// The action the operation needs.
        required: DelegatedAction,
    },
    /// A `DelegationRevoke` for this `cert_id` covers the record being
    /// authorized: its `revoked_at_ms` is at or before the record's timestamp,
    /// which RFC 002 §2.5.4 rule 1 rejects unconditionally.
    DelegationRevoked {
        /// The revoked certificate.
        cert_id: DelegationId,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// A `DelegationRevoke` covers this record by time but no ordered-stream
    /// admission evidence was supplied, so RFC 002 §2.5.4 rule 2 refuses it: the
    /// holder of a compromised delegate key chooses its own timestamps.
    DelegationRevocationNeedsAdmissionEvidence {
        /// The revoked certificate.
        cert_id: DelegationId,
        /// The `revoked_at_ms` cutoff.
        revoked_at_ms: i64,
        /// The record's own timestamp.
        at_ms: i64,
    },
    /// The presented certificate names a `delegate` other than the principal
    /// acting on it. A certificate cannot be replayed onto a different principal
    /// (RFC 002 §2.5.5: `DelegationRef` resolves exactly one cert whose
    /// `delegate == Node.author`).
    DelegationWrongDelegate {
        /// The certificate's `delegate`.
        expected: PrincipalId,
        /// The principal that presented it.
        found: PrincipalId,
    },
    /// Two certificates in the presented set form a chain: one cert's
    /// `delegator` is the other cert's `delegate`. v1 pins depth at 1, so a
    /// verifier handed such a set must refuse it rather than follow the chain
    /// (RFC 002 §2.3.1, §2.5.5: "Verifiers MUST NOT follow chains").
    DelegationChainNotAllowed {
        /// The intermediate principal that would make this a chain.
        delegator: PrincipalId,
    },
    /// A proposal's `on_behalf_of` names a different certificate or delegator
    /// than the one presented, so the attribution it asserts is not the
    /// authority being shown (RFC 005 §4.2, RFC 002 §2.5.5).
    DelegationRefMismatch {
        /// The `cert_id` the reference names; the certificate's own ID is the
        /// one the caller is holding.
        found_cert: DelegationId,
        /// The `delegator` the reference names; the certificate's own delegator
        /// is the one the caller is holding.
        found_delegator: PrincipalId,
    },
    /// A `DelegationRevoke` names a `delegator` and device that do not match the
    /// certificate it claims to revoke, so it cannot apply to it
    /// (RFC 002 §2.5.5: "It applies only if `delegator == cert.delegator`").
    DelegationRevokeDelegatorMismatch {
        /// The certificate's `delegator`.
        cert_delegator: PrincipalId,
        /// The revoke's `delegator`.
        revoke_delegator: PrincipalId,
    },

    /// The principal an `OperatorAttestation` is about is not an `Agent`
    /// principal, so it has no `AgentMetadata` to bind to (RFC 002 §2.5.7).
    AgentPrincipalRequired {
        /// The principal whose genesis was inspected.
        principal: PrincipalId,
    },
    /// The attestation names an `agent` other than the principal whose identity
    /// was supplied. An attestation binds to one agent identity
    /// (RFC 002 §2.5.7).
    AgentAttestationWrongAgent {
        /// The agent named by the attestation.
        expected: PrincipalId,
        /// The principal whose replayed identity was supplied.
        found: PrincipalId,
    },
    /// The attestation's `operator` differs from the `operator` in the agent's
    /// immutable `AgentMetadata` (RFC 002 §2.5.7, `REQ-AGT-06`).
    AgentOperatorMismatch {
        /// `AgentMetadata.operator` from the agent's genesis entry.
        declared: PrincipalId,
        /// `OperatorAttestation.operator`.
        attested: PrincipalId,
    },
    /// The attestation's `metadata_digest` is not
    /// `BLAKE3("passband:v1:agent-metadata" || canonical_cbor(AgentMetadata))`
    /// of the agent's genesis metadata, so it attests to a different agent
    /// description (RFC 002 §2.5.7).
    AgentMetadataDigestMismatch {
        /// Digest of the agent's genesis `AgentMetadata`.
        expected: [u8; 32],
        /// The digest the attestation claims.
        found: [u8; 32],
    },
    /// A non-human principal asked for a scope reserved to humans. Which
    /// capabilities are reserved is community policy (RFC 005 §2, `REQ-AGT-01`
    /// grants agents identical capabilities by default); this variant reports the
    /// refusal for whatever policy the caller supplied, plus the one reservation
    /// the RFCs make themselves: the accountable `operator` of an agent must be a
    /// human (RFC 005 §2 "Accountable human or steward council").
    HumanOnlyScopeDenied {
        /// The refusing principal.
        principal: PrincipalId,
        /// The reserved scope it asked for.
        scope: HumanOnlyScope,
    },

    /// A node passed to the steward-threshold gate is not a governance node, so
    /// M-of-N steward authority does not cover it (RFC 002 §4).
    NotGovernanceNode {
        /// The node's actual kind.
        kind: NodeKind,
    },
    /// The governance node's author is not a steward of the prior keyset
    /// (RFC 002 §4: "The `author` MUST also be a steward of the prior keyset").
    GovernanceAuthorNotSteward {
        /// The node's author.
        author: PrincipalId,
    },
    /// A `GovernanceApproval` signs a different node than the one being
    /// checked. Approvals are bound to one exact `NodeId`
    /// (RFC 002 §4, `REQ-CRY-05`).
    GovernanceApprovalNodeMismatch {
        /// The `NodeId` of the node under check.
        expected: [u8; 32],
        /// The `governance_node` the approval names.
        found: [u8; 32],
    },
    /// An approval's `steward` holds no seat in the keyset that governs this
    /// node — the shape a signature from a rotated-out steward takes
    /// (RFC 002 §4, `REQ-CRY-05`).
    StewardBallotNotInKeyset {
        /// The principal whose ballot does not count.
        steward: PrincipalId,
    },
    /// A further approval from a `steward` whose approval already counted.
    /// Distinctness is on `PrincipalId` (RFC 002 §4), so a repeat can never add a
    /// vote. It is reported in [`crate::GovernanceTally::ignored`], not raised
    /// against the node: approvals travel beside the node, and a duplicate must
    /// not let a relay veto a quorate one.
    DuplicateStewardBallot {
        /// The steward that signed twice.
        steward: PrincipalId,
    },
    /// No replayed key log was available for a steward whose ballot or author
    /// signature must be checked, so the vote cannot be attributed and the gate
    /// fails closed (RFC 002 §2.5.2, §4).
    StewardIdentityUnavailable {
        /// The steward with no replayed log in hand.
        steward: PrincipalId,
    },
    /// The prior keyset read from a governance payload is not a valid M-of-N
    /// keyset: threshold 0, threshold above the number of seats, or a repeated
    /// steward (RFC 002 §4, `REQ-CRY-05`).
    MalformedStewardKeyset {
        /// The declared threshold.
        threshold: u8,
        /// Number of seats declared.
        stewards: usize,
        /// Which shape rule failed.
        reason: KeysetError,
    },
    /// Fewer distinct, valid steward signatures than the prior keyset's
    /// threshold (RFC 002 §4, `REQ-CRY-05`).
    StewardThresholdNotMet {
        /// The prior keyset's `threshold`.
        required: u8,
        /// Distinct stewards whose ballots verified.
        distinct: usize,
    },
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "mls")]
            Self::Mls(fault) => write!(f, "MLS: {fault}"),
            #[cfg(feature = "mls")]
            Self::HistoryRefused(reason) => write!(f, "history request refused: {reason}"),
            #[cfg(feature = "mls")]
            Self::HistoryBundleUnreadable => f.write_str("history bundle does not open"),
            #[cfg(feature = "mls")]
            Self::MalformedXWingKey => f.write_str("not a 1216-byte X-Wing public key"),
            #[cfg(feature = "mls")]
            Self::HistoryNodeRejected {
                index,
                node_id,
                fault,
            } => write!(
                f,
                "history node {index} ({}) rejected: {fault}",
                passband_proto::encode_hex(node_id.as_bytes())
            ),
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
            Self::KeyLogSignatureInvalid { log_seq } => write!(
                f,
                "entry {log_seq} is not signed by the keys RFC 002 §2.5.3 names for its operation"
            ),
            Self::IneligibleEd25519Key { log_seq, reason } => {
                write!(
                    f,
                    "entry {log_seq} enrolls an ineligible Ed25519 key: {reason}"
                )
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

            Self::DelegationCertIdMismatch { claimed, computed } => write!(
                f,
                "delegation cert_id {claimed} does not match its own fields ({computed})"
            ),
            Self::DelegationSelfDelegation { principal } => {
                write!(f, "principal {principal} cannot delegate to itself")
            },
            Self::DelegationEmptyAllowList { delegator } => {
                write!(f, "delegation from {delegator} grants no action")
            },
            Self::DelegationInvalidWindow {
                issued_at_ms,
                expires_at_ms,
            } => write!(
                f,
                "delegation window {issued_at_ms}..{expires_at_ms} does not advance"
            ),
            Self::DelegationNotYetValid {
                issued_at_ms,
                at_ms,
            } => write!(
                f,
                "delegation issued at {issued_at_ms} does not cover a record at {at_ms}"
            ),
            Self::DelegationExpired {
                expires_at_ms,
                at_ms,
            } => write!(
                f,
                "delegation expired at {expires_at_ms}, record claims {at_ms}"
            ),
            Self::DelegationSpaceScopeMismatch { granted, required } => match (granted, required) {
                (Some(granted), Some(required)) => write!(
                    f,
                    "delegation is scoped to space {granted}, operation targets {required}"
                ),
                (Some(granted), None) => write!(
                    f,
                    "delegation is scoped to space {granted} and the operation names no space"
                ),
                (None, required) => write!(
                    f,
                    "delegation scope does not cover the required space {required:?}"
                ),
            },
            Self::DelegationActionNotGranted { required } => {
                write!(f, "delegation does not grant {required:?}")
            },
            Self::DelegationRevoked {
                cert_id,
                revoked_at_ms,
                at_ms,
            } => write!(
                f,
                "delegation {cert_id} was revoked at {revoked_at_ms}, record claims {at_ms}"
            ),
            Self::DelegationRevocationNeedsAdmissionEvidence {
                cert_id,
                revoked_at_ms,
                at_ms,
            } => write!(
                f,
                "delegation {cert_id} was revoked at {revoked_at_ms} and the record claiming \
                 {at_ms} has no prior-admission evidence"
            ),
            Self::DelegationWrongDelegate { expected, found } => write!(
                f,
                "delegation certificate names delegate {expected}, presented by {found}"
            ),
            Self::DelegationChainNotAllowed { delegator } => write!(
                f,
                "delegation chains are not allowed: {delegator} would delegate a delegation"
            ),
            Self::DelegationRefMismatch {
                found_cert,
                found_delegator,
            } => write!(
                f,
                "proposal cites delegation {found_cert} for {found_delegator}, which is not the \
                 certificate presented"
            ),
            Self::DelegationRevokeDelegatorMismatch {
                cert_delegator,
                revoke_delegator,
            } => write!(
                f,
                "delegation revoke names {revoke_delegator}, certificate belongs to {cert_delegator}"
            ),

            Self::AgentPrincipalRequired { principal } => {
                write!(f, "principal {principal} is not an agent principal")
            },
            Self::AgentAttestationWrongAgent { expected, found } => write!(
                f,
                "attestation names agent {expected}, identity supplied is {found}"
            ),
            Self::AgentOperatorMismatch { declared, attested } => write!(
                f,
                "agent metadata declares operator {declared}, attestation names {attested}"
            ),
            Self::AgentMetadataDigestMismatch { expected, found } => write!(
                f,
                "agent metadata digest {} does not match the attested {}",
                passband_proto::encode_hex(expected),
                passband_proto::encode_hex(found)
            ),
            Self::HumanOnlyScopeDenied { principal, scope } => write!(
                f,
                "principal {principal} may not hold the human-only {scope} scope"
            ),

            Self::NotGovernanceNode { kind } => {
                write!(f, "{kind:?} is not a governance node")
            },
            Self::GovernanceAuthorNotSteward { author } => {
                write!(f, "governance author {author} holds no steward seat")
            },
            Self::GovernanceApprovalNodeMismatch { expected, found } => write!(
                f,
                "approval signs node {}, check is for {}",
                passband_proto::encode_hex(found),
                passband_proto::encode_hex(expected)
            ),
            Self::StewardBallotNotInKeyset { steward } => {
                write!(f, "steward {steward} holds no seat in the prior keyset")
            },
            Self::DuplicateStewardBallot { steward } => {
                write!(f, "steward {steward} submitted more than one approval")
            },
            Self::StewardIdentityUnavailable { steward } => {
                write!(f, "no replayed key log is on hand for steward {steward}")
            },
            Self::MalformedStewardKeyset {
                threshold,
                stewards,
                reason,
            } => write!(
                f,
                "steward keyset is malformed ({threshold}-of-{stewards}): {reason}"
            ),
            Self::StewardThresholdNotMet { required, distinct } => write!(
                f,
                "steward threshold {required} not met: {distinct} distinct ballots"
            ),
        }
    }
}

impl std::error::Error for CryptoError {}
