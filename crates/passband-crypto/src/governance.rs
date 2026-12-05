//! The steward M-of-N rule that gates governance nodes (RFC 002 §4,
//! `REQ-CRY-05`).
//!
//! # What this gates
//!
//! RFC 002 §4 lists the root operations that require steward consent:
//! `Genesis`, `StewardRotation`, `HubUpdate`, `HubFailover`, `RevokeHub`, and
//! `RevokeSteward`. All six are `NodeKind::Governance` nodes carrying a
//! [`GovernancePayload`], so the gate is on the kind, not on a per-operation tag.
//!
//! That is a deliberate reading of the wire format, worth stating because it
//! looks like an omission: `GovernancePayload` (RFC 002 §2.5.5) carries
//! `visibility`, `steward_threshold`, `stewards`, `active_hubs`, `mirror_hubs`,
//! and `forked_from` — there is **no action tag**. Which operation a governance
//! node performs is implied by which fields changed relative to the node it
//! supersedes. Inventing a tag to single out `StewardRotation` and `HubFailover`
//! would add a wire field RFC 002 does not define (AGENTS.md rule 1), so this
//! module gates every governance node uniformly and lets the caller decide what a
//! given payload changes.
//!
//! # How counting works, exactly
//!
//! From RFC 002 §4 "Counting (`REQ-CRY-05`)":
//!
//! > an approval counts if its `governance_node` matches, its `steward` is in the
//! > prior keyset, and its signature verifies under the device rules of §2.5.2 at
//! > the node's `authored_at_ms`. Distinctness is on `steward` (`PrincipalId`),
//! > never on signature bytes or devices. […] The `author` MUST also be a steward
//! > of the prior keyset, and counts toward the threshold only through its own
//! > `GovernanceApproval`.
//!
//! "An approval counts if" is a filter, not a gate on the whole set. Approvals
//! are detached records that travel **beside** the node, so whoever relays them
//! can add to the set. If one non-counting approval refused the node, anyone
//! could veto a quorate `HubFailover` by appending a junk ballot, and two
//! verifiers holding different approval sets would reach different verdicts.
//! So each approval either counts or is set aside with its typed reason, and the
//! node is accepted exactly when the distinct counted stewards reach the
//! threshold. The reasons are returned in [`GovernanceTally::ignored`], so a
//! duplicated or forged ballot is still visible to the caller, just not fatal:
//!
//! - A ballot for a different node: [`CryptoError::GovernanceApprovalNodeMismatch`].
//! - A ballot from a principal with no seat, the shape a **rotated-out
//!   steward's** signature takes since the keyset is the prior one:
//!   [`CryptoError::StewardBallotNotInKeyset`].
//! - A second ballot from a steward already counted, from the same device or
//!   another one: [`CryptoError::DuplicateStewardBallot`]. Distinctness is on
//!   `PrincipalId`, so a steward approving from both phone and laptop counts
//!   once, and is not refused.
//! - A ballot whose signing device or signature does not verify: the device-rule
//!   and signature variants from the shared path.
//!
//! The node itself is different: a node of the wrong kind, a malformed prior
//! keyset, an author with no seat, or an author signature that does not verify
//! refuses the node outright, because those are properties of the node rather
//! than of one approval beside it.
//!
//! When the threshold is not met and some approval could not be *checked*
//! (no replayed key log for its steward, or a build without ML-DSA-65), the
//! cannot-check error is returned instead of
//! [`CryptoError::StewardThresholdNotMet`], so "could not decide" never reads as
//! "rejected".
//!
//! # The keyset is always the active one
//!
//! The threshold and the seats come from [`PriorKeyset`], which the caller reads
//! from the governance node this one supersedes — or, for the genesis node, from
//! the genesis payload itself (RFC 002 §4 "Applicable steward set"). Because a
//! governance node is authorized by stewards who were already seated, a keyset
//! can only ever be replaced by people the *old* keyset trusted. Taking the keyset
//! as an argument rather than reading it from the node under check is what makes
//! that true: the node cannot authorize itself.
//!
//! # One signature rule
//!
//! Ballots and the author signature both go through
//! [`crate::verify_signed_object`], so they are checked under
//! `passband:v1:governance` and `passband:v1:node` respectively, with the same
//! ZIP 215 rule as every other record (`REQ-CRY-07`, `REQ-CRY-08`). The author
//! signature never counts as a ballot, and a ballot never stands in for it
//! (RFC 002 §4).

use std::collections::BTreeSet;

use passband_proto::{
    GovernanceApproval, GovernancePayload, Node, NodeKind, PrincipalId, SignedObject,
};

use crate::error::CryptoError;
use crate::identities::{IdentityLookup, KeyLogResolver};
use crate::keylog::IdentityState;
use crate::signatures::verify_signed_object;
use crate::verifier::{AdmissionView, authorize_device_at};

/// The keyset a governance node is checked against (RFC 002 §4).
///
/// "The `(threshold, stewards)` of the governance node it supersedes", or for the
/// genesis node the payload's own keyset. This is a view over a
/// [`GovernancePayload`] rather than a bare `(u8, Vec<PrincipalId>)` so the
/// keyset provably came from a governance record instead of being typed in by a
/// caller.
#[derive(Debug, Clone, Copy)]
pub struct PriorKeyset<'a> {
    payload: &'a GovernancePayload,
}

impl<'a> PriorKeyset<'a> {
    /// Reads the keyset out of a governance payload.
    ///
    /// The caller is responsible for having authenticated `payload` — this
    /// constructor is shape-only, and authenticating the chain is the verifier's
    /// job (RFC 002 §4: "Consumers obtain it by verifying the chain from the
    /// genesis governance node forward").
    #[must_use]
    pub const fn of(payload: &'a GovernancePayload) -> Self {
        Self { payload }
    }

    /// The `M` in M-of-N.
    #[must_use]
    pub const fn threshold(&self) -> u8 {
        self.payload.steward_threshold
    }

    /// The seated principals.
    #[must_use]
    pub fn stewards(&self) -> &[PrincipalId] {
        &self.payload.stewards
    }

    /// Checks that the keyset is well-formed before any ballot is counted.
    ///
    /// A governance payload is attacker-supplied bytes until it is validated, so
    /// `threshold: 0` and `threshold > stewards.len()` must be refused here rather
    /// than producing a gate that is trivially satisfied or one that can never be
    /// satisfied. Duplicate seats are refused for the same reason duplicates are
    /// refused among ballots: a repeated principal would look like two voters.
    ///
    /// # Errors
    ///
    /// [`crate::KeysetError::ZeroThreshold`],
    /// [`crate::KeysetError::ThresholdAboveStewards`], or
    /// [`crate::KeysetError::DuplicateSteward`].
    pub fn validate(&self) -> Result<(), crate::KeysetError> {
        let mut seen = BTreeSet::new();
        for steward in self.stewards() {
            if !seen.insert(*steward) {
                return Err(crate::KeysetError::DuplicateSteward);
            }
        }
        if self.threshold() == 0 {
            return Err(crate::KeysetError::ZeroThreshold);
        }
        if usize::from(self.threshold()) > seen.len() {
            return Err(crate::KeysetError::ThresholdAboveStewards {
                threshold: usize::from(self.threshold()),
                stewards: seen.len(),
            });
        }
        Ok(())
    }

    /// Returns `true` when `principal` holds a seat.
    #[must_use]
    pub fn contains(&self, principal: &PrincipalId) -> bool {
        self.stewards().contains(principal)
    }
}

/// An approval that did not count, and why (RFC 002 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IgnoredApproval {
    /// Position of the approval in the slice passed to [`verify_governance`].
    pub index: usize,
    /// The `steward` the approval names.
    pub steward: PrincipalId,
    /// Why it does not count.
    pub reason: CryptoError,
}

/// What [`verify_governance`] counted on a quorate node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceTally {
    counted: BTreeSet<PrincipalId>,
    ignored: Vec<IgnoredApproval>,
}

impl GovernanceTally {
    /// The distinct stewards whose approvals counted.
    #[must_use]
    pub const fn counted(&self) -> &BTreeSet<PrincipalId> {
        &self.counted
    }

    /// Approvals that were set aside, in input order, with their reasons.
    #[must_use]
    pub fn ignored(&self) -> &[IgnoredApproval] {
        &self.ignored
    }
}

/// Counts the distinct, valid steward approvals on a governance node and decides
/// whether they reach the prior keyset's threshold (RFC 002 §4, `REQ-CRY-05`).
///
/// `identities` supplies the replayed key log of each steward whose approval is
/// checked, and of the node's author. An approval from a steward with no
/// replayed log cannot be attributed, so it does not count; if that leaves the
/// node short of quorum the result is
/// [`CryptoError::StewardIdentityUnavailable`] rather than
/// [`CryptoError::StewardThresholdNotMet`].
///
/// `node` must be a governance node. That is checked, not assumed: a `Message`
/// passed here would otherwise let a caller believe a non-governance record had
/// been quorum-checked.
///
/// # Errors
///
/// About the node: [`CryptoError::NotGovernanceNode`],
/// [`CryptoError::MalformedStewardKeyset`],
/// [`CryptoError::GovernanceAuthorNotSteward`], and the device-rule and signature
/// refusals for the author's own signature. About the count:
/// [`CryptoError::StewardThresholdNotMet`], or a cannot-check error
/// ([`CryptoError::StewardIdentityUnavailable`], [`CryptoError::MlDsaUnsupported`])
/// when an approval that could not be checked might have made the difference.
// r[impl req-cry-05]
pub fn verify_governance(
    node: &Node,
    approvals: &[GovernanceApproval],
    keyset: PriorKeyset<'_>,
    identities: &dyn IdentityLookup,
    admission: &dyn AdmissionView,
) -> Result<GovernanceTally, CryptoError> {
    if node.kind != NodeKind::Governance {
        return Err(CryptoError::NotGovernanceNode { kind: node.kind });
    }
    keyset
        .validate()
        .map_err(|reason| CryptoError::MalformedStewardKeyset {
            threshold: keyset.threshold(),
            stewards: keyset.stewards().len(),
            reason,
        })?;

    // The author must hold a seat, and counts only through its own approval
    // (RFC 002 §4). Checked before the approvals so a node authored by a
    // non-steward is refused even when enough stewards signed it: otherwise a
    // non-steward could choose what the stewards are voting on.
    if !keyset.contains(&node.author) {
        return Err(CryptoError::GovernanceAuthorNotSteward {
            author: node.author,
        });
    }

    let node_id = node.signing_digest();
    let devices = KeyLogResolver(identities);

    // The author's own signature over the node (RFC 001 §2.1). It never counts as
    // an approval: a separate `GovernanceApproval` from the author is required.
    if identities.identity(&node.author).is_none() {
        return Err(CryptoError::StewardIdentityUnavailable {
            steward: node.author,
        });
    }
    let author_device = authorize_device_at(
        &devices,
        admission,
        node.author,
        node.device_seq,
        node.authored_at_ms,
    )?;
    verify_signed_object(&author_device.signer, node, &node.signature)?;

    let mut tally = GovernanceTally {
        counted: BTreeSet::new(),
        ignored: Vec::new(),
    };
    for (index, approval) in approvals.iter().enumerate() {
        match check_approval(
            approval,
            node_id,
            node.authored_at_ms,
            keyset,
            &tally.counted,
            identities,
            &devices,
            admission,
        ) {
            Ok(()) => {
                tally.counted.insert(approval.steward);
            },
            Err(reason) => tally.ignored.push(IgnoredApproval {
                index,
                steward: approval.steward,
                reason,
            }),
        }
    }

    if tally.counted.len() >= usize::from(keyset.threshold()) {
        return Ok(tally);
    }
    // Short of quorum. "Could not decide" is only the honest answer when the
    // approvals that could not be checked might have made the difference: the
    // counted stewards plus the distinct, not-yet-counted stewards behind
    // uncheckable approvals must be able to reach the threshold. Otherwise the
    // node is rejected outright, so a relay cannot turn a definitive rejection
    // into a retryable one by attaching an approval for an unknown steward.
    let uncheckable: BTreeSet<PrincipalId> = tally
        .ignored
        .iter()
        .filter(|ignored| is_cannot_check(ignored.reason))
        .map(|ignored| ignored.steward)
        .filter(|steward| !tally.counted.contains(steward))
        .collect();
    if tally.counted.len() + uncheckable.len() >= usize::from(keyset.threshold()) {
        if let Some(cannot_check) = tally
            .ignored
            .iter()
            .map(|ignored| ignored.reason)
            .find(|reason| is_cannot_check(*reason))
        {
            return Err(cannot_check);
        }
    }
    Err(CryptoError::StewardThresholdNotMet {
        required: keyset.threshold(),
        distinct: tally.counted.len(),
    })
}

/// An approval the verifier could not check, as opposed to one that failed.
const fn is_cannot_check(reason: CryptoError) -> bool {
    matches!(
        reason,
        CryptoError::StewardIdentityUnavailable { .. } | CryptoError::MlDsaUnsupported
    )
}

/// Whether one approval counts (RFC 002 §4 "Counting"). `Err` is the reason it
/// does not; it never refuses the node by itself.
#[allow(clippy::too_many_arguments)]
fn check_approval(
    approval: &GovernanceApproval,
    node_id: [u8; 32],
    authored_at_ms: i64,
    keyset: PriorKeyset<'_>,
    counted: &BTreeSet<PrincipalId>,
    identities: &dyn IdentityLookup,
    devices: &KeyLogResolver<'_>,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
    let steward = approval.steward;
    if !keyset.contains(&steward) {
        return Err(CryptoError::StewardBallotNotInKeyset { steward });
    }
    if approval.governance_node.0 != node_id {
        return Err(CryptoError::GovernanceApprovalNodeMismatch {
            expected: node_id,
            found: approval.governance_node.0,
        });
    }
    // Only an approval that already *counted* makes a later one a duplicate, so
    // a forged first ballot cannot shadow the steward's real one.
    if counted.contains(&steward) {
        return Err(CryptoError::DuplicateStewardBallot { steward });
    }
    if identities.identity(&steward).is_none() {
        return Err(CryptoError::StewardIdentityUnavailable { steward });
    }
    // Approvals are checked at the governance node's `authored_at_ms`
    // (RFC 002 §2.5.2, §4), not at a timestamp of the approval's own choosing:
    // a `GovernanceApproval` carries none, which is exactly why it cannot pick
    // one.
    let device = authorize_device_at(
        devices,
        admission,
        steward,
        approval.device_seq,
        authored_at_ms,
    )?;
    verify_signed_object(&device.signer, approval, &approval.signature)
}

/// Refuses a keyset whose stewards include an agent principal.
///
/// Steward consent is the anti-rogue-admin root of a community (RFC 002 §4), and
/// RFC 002 §4's whole argument rests on identifiable people who cannot be swapped
/// out by redeploying a runtime. This applies
/// [`crate::HumanOnlyScope::StewardSeat`] to every seat, using the replayed
/// identity the gate already needs.
///
/// A steward whose key log the caller does not hold is
/// [`CryptoError::StewardIdentityUnavailable`]: the seat's kind cannot be
/// confirmed, so it cannot be confirmed to be human.
///
/// # Errors
///
/// [`CryptoError::StewardIdentityUnavailable`],
/// [`CryptoError::HumanOnlyScopeDenied`].
pub fn require_human_stewards(
    keyset: PriorKeyset<'_>,
    identities: &dyn IdentityLookup,
) -> Result<(), CryptoError> {
    for steward in keyset.stewards() {
        let state = identities
            .identity(steward)
            .ok_or(CryptoError::StewardIdentityUnavailable { steward: *steward })?;
        crate::agent::require_human_only(state, crate::error::HumanOnlyScope::StewardSeat)?;
    }
    Ok(())
}

/// A steward's replayed state, for callers that hold the lookup already.
///
/// # Errors
///
/// [`CryptoError::StewardIdentityUnavailable`] when no replayed log is held.
pub fn steward_identity(
    steward: PrincipalId,
    identities: &dyn IdentityLookup,
) -> Result<&IdentityState, CryptoError> {
    identities
        .identity(&steward)
        .ok_or(CryptoError::StewardIdentityUnavailable { steward })
}
