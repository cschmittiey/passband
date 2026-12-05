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
//! Every clause is a separate refusal here, and none of them is inferable from
//! another:
//!
//! - A ballot for a different node is [`CryptoError::GovernanceApprovalNodeMismatch`].
//! - A ballot from a principal with no seat — the shape a **rotated-out steward's**
//!   signature takes, since the keyset is the prior one — is
//!   [`CryptoError::StewardBallotNotInKeyset`].
//! - A steward that signs twice is [`CryptoError::DuplicateStewardBallot`]. The
//!   RFC says a duplicate cannot *count* twice; this crate refuses the node
//!   outright. Both satisfy "does not double-count", but only the refusal is
//!   visible: a duplicated ballot is either a bug in the collector or an attempt
//!   at equivocation, and silently collapsing it hides the signal. A caller that
//!   wants the lenient reading can deduplicate before calling.
//! - An approval whose signature does not verify is
//!   [`CryptoError::InvalidEd25519Signature`] and friends from the shared
//!   signature path.
//! - Too few distinct stewards is [`CryptoError::StewardThresholdNotMet`].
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

/// Counts the distinct, valid steward ballots on a governance node and decides
/// whether they reach the prior keyset's threshold (RFC 002 §4, `REQ-CRY-05`).
///
/// `identities` supplies the replayed key log of each steward whose ballot is
/// checked, and of the node's author. A steward with no replayed log in hand is
/// [`CryptoError::StewardIdentityUnavailable`] — the gate cannot attribute the
/// ballot, so it fails closed rather than trusting signature bytes on their own.
///
/// `node` must be a governance node. That is checked, not assumed: a `Message`
/// passed here would otherwise let a caller believe a non-governance record had
/// been quorum-checked.
///
/// # Errors
///
/// [`CryptoError::NotGovernanceNode`],
/// [`CryptoError::MalformedStewardKeyset`],
/// [`CryptoError::GovernanceAuthorNotSteward`],
/// [`CryptoError::GovernanceApprovalNodeMismatch`],
/// [`CryptoError::StewardBallotNotInKeyset`],
/// [`CryptoError::DuplicateStewardBallot`],
/// [`CryptoError::StewardIdentityUnavailable`],
/// [`CryptoError::StewardThresholdNotMet`], the device-rule variants for any
/// signing device, and the signature refusals of [`crate::verify_signature`].
// r[impl req-cry-05]
pub fn verify_governance(
    node: &Node,
    approvals: &[GovernanceApproval],
    keyset: PriorKeyset<'_>,
    identities: &dyn IdentityLookup,
    admission: &dyn AdmissionView,
) -> Result<(), CryptoError> {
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

    // The author must hold a seat, and counts only through its own ballot
    // (RFC 002 §4). Checked before the ballots so a node authored by a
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
    // a ballot: a separate `GovernanceApproval` from the author is required.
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

    let mut counted: BTreeSet<PrincipalId> = BTreeSet::new();
    for approval in approvals {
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
        if !counted.insert(steward) {
            return Err(CryptoError::DuplicateStewardBallot { steward });
        }

        if identities.identity(&steward).is_none() {
            return Err(CryptoError::StewardIdentityUnavailable { steward });
        }
        // Ballots are checked at the governance node's `authored_at_ms`
        // (RFC 002 §2.5.2, §4), not at a timestamp of the ballot's own choosing:
        // a `GovernanceApproval` carries none, which is exactly why it cannot
        // pick one.
        let device = authorize_device_at(
            &devices,
            admission,
            steward,
            approval.device_seq,
            node.authored_at_ms,
        )?;
        verify_signed_object(&device.signer, approval, &approval.signature)?;
    }

    if counted.len() < usize::from(keyset.threshold()) {
        return Err(CryptoError::StewardThresholdNotMet {
            required: keyset.threshold(),
            distinct: counted.len(),
        });
    }
    Ok(())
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
