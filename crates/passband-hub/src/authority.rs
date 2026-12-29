// SPDX-License-Identifier: AGPL-3.0-only

//! The authority a Space actually has, rebuilt from its own signed stream
//! (RFC 005 §2.1, §4; RFC 002 §2.5.4).
//!
//! # What this adds
//!
//! `passband_hub::{agents, proposals, prompts}` are pure and in-memory: they take
//! a `GrantBook`, an `Evidence` and a `SpacePolicy` from the caller and never
//! touch a database. That is what makes them testable, and it is also why
//! nothing on a running Hub used them (#78). [`SpaceAuthority`] is the missing
//! half: the state those engines act on, assembled from the Space's own
//! committed stream.
//!
//! # Why the stream and not a table
//!
//! Every input here is a signed object the Hub already stores:
//!
//! * `CapabilityGrant`, `DelegationCert` and `DelegationRevoke` are
//!   `SignedRecord`s in the Space stream (kind 4,
//!   [`crate::store::HubStore::records`]),
//! * `Proposal`, `ProposalDecision` and `Vote` are Layer 1 nodes (kinds 5, 8, 9),
//! * the stewards and their threshold come from the quorate `Governance` head.
//!
//! So the grants in force and the proposals open right now are a *function of the
//! signed log*, never a denormalised copy that can drift from the bytes that
//! justify it. Issue #78 offered "persist grants, proposal status and ballots, or
//! rebuild them from the stream on startup. Pick one and write it down." This is
//! the second: nothing about authority is persisted separately, and
//! [`crate::hub::LiveHub`] recomputes it from the stream on every write.
//!
//! The cost is one indexed read per write path, on rows whose count for one Space
//! is the number of grants and delegations it has ever had. That is the same
//! order as the Layer 2 replay a live Post already pays for, and it buys an
//! invariant no cache can: what the Hub enforces is exactly what its own signed
//! log says, including after a crash, a restart or a reseed.
//!
//! # Where proposal status comes from
//!
//! Re-running `ProposalEngine::decide` on replay would need the approver's exact
//! `SignedNamingOp` and the Layer 2 state at that instant, and the engine's
//! execution path mutates a graph rather than describing one. The status a
//! proposal has is therefore read from the append-only modlog, which holds one row
//! per decided proposal and is written in the same transaction as the decision
//! node (`REQ-AGT-04`). [`SpaceAuthority::restore_status`] seeds the engine from
//! it, so `AlreadyApproved` / `AlreadyDismissed` keep their meaning across a
//! restart without a second copy of the transition rule.
//!
//! # Admission evidence, and the gap that stays open
//!
//! RFC 002 §2.5.4 requires prior-admission evidence for a record whose own
//! timestamp predates its signer's revocation. [`StreamAdmission`] answers that
//! from the Space stream: an object is previously admitted only if the row for its
//! `(signer, device_seq, authored_at_ms)` sits earlier than the earliest
//! revocation the Hub holds for that device.
//!
//! That is exact for a node signed by the revoked device. It is **not**
//! expressible for a *delegated* record: `AdmissionView` identifies the covered
//! record by its signer (`Node.author`, the delegate), while
//! `check_delegation_revoked` asks about the **delegator's** device, and no
//! argument carries the delegate's identity through. Rather than invent a
//! signature `passband-crypto` does not have, this module:
//!
//! * uses [`StreamAdmission`] for live admission, so a covered record the Hub has
//!   not already admitted is refused (rule 1 of §2.5.4, "admission live");
//! * uses [`passband_crypto::RuleOneOnly`] when replaying the Hub's own committed
//!   history, which is §2.5.4's "no stream evidence" fallback — those positions
//!   are being *re-derived*, so treating them as evidence would be circular.
//!
//! Device revocations have the same shape: they are key-log rows keyed by
//! `(principal, log_seq)` in `principal_key_log`, which has no per-Space stream
//! position, so a covered record is refused. That is the fail-closed direction and
//! matches "a Hub that already holds a revocation MUST refuse every covered record
//! it has not yet admitted".

use std::collections::{BTreeMap, BTreeSet};

use passband_crypto::{
    AdmissionView, CryptoError, DeviceResolver, IdentityLookup, NodeVerifier, Verifier,
    verify_delegation_cert, verify_delegation_revoke, verify_delegation_revoke_signature,
};
use passband_proto::{
    DelegationCert, DelegationRevoke, GovernancePayload, Node, NodeId, PrincipalId,
    ProposalPayload, RefusalCode, SignedRecord, SpaceId, VotePayload,
};

use crate::agents::{GrantBook, GrantError};
use crate::modlog::ModlogEntry;
use crate::proposals::{Evidence, ProposalEngine, ProposalError, ProposalStatus};

/// How many revocations one delegator may have pending against certificates this
/// Hub has not been shown.
///
/// RFC 002 §2.5.5 keeps a revoke for an unknown certificate so it applies when the
/// certificate arrives. That is necessary for a reordered stream and dangerous as
/// storage: `load_authority` re-reads and re-admits the whole record log on every
/// governance write, so N pending revokes are N signature verifications on every
/// later write of the Space. A delegator signs its own revocations, so the bound
/// is per delegator rather than per Space, and a revocation beyond it is refused
/// rather than stored — the delegator re-sends it once the certificate is present,
/// which is the one case where it can be checked in full.
pub const MAX_PENDING_REVOKES_PER_DELEGATOR: usize = 64;

/// What a Space's governance head says its quorum is.
///
/// A Space with no governance head yet has no stewards and no threshold. That is
/// an honest empty authority: `GrantBook::new(space, [])` admits no grant
/// (nothing may issue one) and `ProposalEngine` has no steward, so nothing can be
/// approved. It is not a bypass and it is not an error — a Space whose genesis the
/// Hub has not verified has no authority to serve yet.
///
/// # Grant issuance is not proposal approval
///
/// A single grant issuer can satisfy the steward route only at threshold one.
/// Higher thresholds need consent to the grant itself, not to the genesis.
///
/// `is_satisfiable` decides whether a head can be met *at all*, and
/// [`crate::store::HubStore::quorum`] fails closed on a head that cannot. What this
/// version does **not** do is count votes against `threshold`: RFC 005 §4 reads as
/// one authorized approver per `ProposalDecision`, so approval is single-approver
/// today. That is a stated v1 limitation, not an omission — a quorum-gated approval needs a ballot tally this
/// engine does not yet keep (see #80).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quorum {
    pub threshold: u8,
    pub stewards: BTreeSet<PrincipalId>,
}

impl Quorum {
    /// The quorum a governance payload names.
    #[must_use]
    pub fn of(payload: &GovernancePayload) -> Self {
        Self {
            threshold: payload.steward_threshold,
            stewards: payload.stewards.iter().copied().collect(),
        }
    }

    /// Whether the head names a quorum that can be met at all.
    ///
    /// A threshold of zero, or one larger than the steward set, cannot be met by
    /// any vote. `passband_crypto::verify_governance` refuses such a head when a
    /// governance node is accepted (RFC 002 §4), so a conforming Hub never stores
    /// one; [`crate::store::HubStore::quorum`] re-checks before acting on the row,
    /// which keeps a hand-written or migrated row from rooting a `GrantBook` in
    /// stewards whose quorum nobody could ever reach.
    #[must_use]
    pub fn is_satisfiable(&self) -> bool {
        self.threshold > 0 && usize::from(self.threshold) <= self.stewards.len()
    }

    /// All steward seats, including those that cannot issue a grant alone.
    pub fn governors(&self) -> impl Iterator<Item = PrincipalId> + '_ {
        self.stewards.iter().copied()
    }
}

/// Ordered-stream admission evidence for one Space (RFC 002 §2.5.4).
///
/// Built from the Space's committed rows: every object the Hub admitted is indexed
/// by `(signer, device_seq, authored_at_ms)` against the stream position it holds,
/// and every revocation by the device that signed it.
///
/// The comparison is against the **earliest** revocation held for a device: a
/// later revoke can never un-cover a record an earlier one already covered.
#[derive(Debug, Clone, Default)]
pub struct StreamAdmission {
    /// `(signer, device_seq, authored_at_ms)` -> the seq that admitted it.
    admitted: BTreeMap<(PrincipalId, u32, i64), u64>,
    /// `(signer, device_seq)` -> the seq of the earliest revocation it signed.
    revoked: BTreeMap<(PrincipalId, u32), u64>,
}

impl StreamAdmission {
    /// Records that `seq` admitted an object signed by `(signer, device_seq)` at
    /// `authored_at_ms`.
    pub fn admit(&mut self, signer: PrincipalId, device_seq: u32, authored_at_ms: i64, seq: u64) {
        let slot = self
            .admitted
            .entry((signer, device_seq, authored_at_ms))
            .or_insert(seq);
        // The earliest position wins: a re-upload at a later seq must not make the
        // object look newer than the first copy did.
        *slot = (*slot).min(seq);
    }

    /// Records that `seq` admitted a revocation signed by `(signer, device_seq)`.
    pub fn revoke(&mut self, signer: PrincipalId, device_seq: u32, seq: u64) {
        let slot = self.revoked.entry((signer, device_seq)).or_insert(seq);
        *slot = (*slot).min(seq);
    }
}

impl AdmissionView for StreamAdmission {
    /// `true` only when the exact object sits earlier than the earliest
    /// revocation for its signer.
    ///
    /// A lookup miss is `false`: the Hub holds no evidence, and "no evidence" is a
    /// refusal under rule 2 of §2.5.4, never an assumption of innocence.
    fn admitted_before_revocation(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
        authored_at_ms: i64,
    ) -> bool {
        let Some(admitted) = self.admitted.get(&(*principal, device_seq, authored_at_ms)) else {
            return false;
        };
        self.revoked
            .get(&(*principal, device_seq))
            .is_some_and(|revoked| admitted < revoked)
    }
}

/// Everything one Space's governance needs, rebuilt from its signed stream.
#[derive(Debug, Clone)]
pub struct SpaceAuthority {
    space: SpaceId,
    quorum: Quorum,
    grants: GrantBook,
    engine: ProposalEngine,
    certs: Vec<DelegationCert>,
    revokes: Vec<DelegationRevoke>,
    /// Admission evidence accumulated while replaying, so a record is judged
    /// against exactly the stream prefix that precedes it.
    evidence: StreamAdmission,
}

impl SpaceAuthority {
    /// An empty authority for `space`, rooted in `quorum`.
    #[must_use]
    pub fn new(space: SpaceId, quorum: Quorum) -> Self {
        Self {
            space,
            // RFC 005 section 2.1: a CapabilityGrant has one issuer. A lone
            // steward is not an M-of-N quorum when M exceeds one. The normal
            // ManageCapabilities path is checked separately by GrantBook.
            grants: GrantBook::new(space, quorum.governors().filter(|_| quorum.threshold == 1)),
            engine: ProposalEngine::new(space, Default::default(), quorum.governors()),
            quorum,
            certs: Vec::new(),
            revokes: Vec::new(),
            evidence: StreamAdmission::default(),
        }
    }

    /// The Space this authority governs.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    /// The quorum the Space's governance head names.
    #[must_use]
    pub const fn quorum(&self) -> &Quorum {
        &self.quorum
    }

    /// The active grants.
    #[must_use]
    pub const fn grants(&self) -> &GrantBook {
        &self.grants
    }

    /// The proposal engine, with its stewards and its restored statuses.
    #[must_use]
    pub const fn engine(&self) -> &ProposalEngine {
        &self.engine
    }

    /// The admission evidence a live write hands to `Evidence`.
    #[must_use]
    pub const fn evidence(&self) -> &StreamAdmission {
        &self.evidence
    }

    /// The delegation certificates the Hub holds.
    #[must_use]
    pub fn certs(&self) -> &[DelegationCert] {
        &self.certs
    }

    /// Every delegation revocation the Hub holds.
    #[must_use]
    pub fn revokes(&self) -> &[DelegationRevoke] {
        &self.revokes
    }

    /// How many revocations this Hub holds that name a certificate it does not.
    ///
    /// Bounded by [`MAX_PENDING_REVOKES_PER_DELEGATOR`] per delegator, so a member
    /// cannot turn an unverifiable-cert case into unbounded storage.
    #[must_use]
    pub fn pending_revokes_for(&self, delegator: PrincipalId) -> usize {
        self.revokes
            .iter()
            .filter(|revoke| {
                revoke.delegator == delegator
                    && !self.certs.iter().any(|cert| cert.cert_id == revoke.cert_id)
            })
            .count()
    }

    /// One `Evidence` bundle for the pure engines.
    ///
    /// `now_ms` is always the caller's admission clock, never a signer's
    /// timestamp: authority is judged when a record arrives, so a lapsed grant
    /// cannot be revived by backdating (RFC 002 §2.5.4, RFC 005 §4).
    #[must_use]
    pub fn evidence_for<'a>(
        &'a self,
        devices: &'a dyn DeviceResolver,
        nodes: &'a dyn Verifier,
        admission: &'a dyn AdmissionView,
        now_ms: i64,
    ) -> Evidence<'a> {
        Evidence {
            nodes,
            devices,
            admission,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms,
        }
    }

    /// Admits one signed authority record into the rebuilt state.
    ///
    /// `seq` is the stream position it was committed at, which is what makes the
    /// evidence ordered. `admission` is the evidence of what the stream already
    /// held; pass [`passband_crypto::RuleOneOnly`] while replaying the Hub's own
    /// log (see the module docs).
    ///
    /// # Errors
    /// [`AdmissionError`] naming the rule that refused it.
    pub fn admit_record(
        &mut self,
        record: &SignedRecord,
        seq: u64,
        devices: &dyn DeviceResolver,
        admission: &dyn AdmissionView,
        now_ms: i64,
    ) -> Result<(), AdmissionError> {
        match record {
            SignedRecord::CapabilityGrant { grant } => {
                self.evidence.admit(
                    grant.issued_by,
                    grant.issuer_device_seq,
                    grant.issued_at_ms,
                    seq,
                );
                self.grants
                    .admit(grant.clone(), devices, admission, now_ms)?;
            },
            SignedRecord::DelegationCert { cert } => {
                verify_delegation_cert(cert, devices, admission)?;
                if cert.space_scope.is_some_and(|space| space != self.space) {
                    // A certificate pinned to another Space grants nothing here.
                    return Err(AdmissionError::WrongSpace);
                }
                // Idempotent: a re-upload of the same certificate is not a second
                // certificate.
                if !self.certs.iter().any(|held| held.cert_id == cert.cert_id) {
                    self.certs.push(cert.clone());
                }
                self.evidence.admit(
                    cert.delegator,
                    cert.delegator_device_seq,
                    cert.issued_at_ms,
                    seq,
                );
            },
            SignedRecord::DelegationRevoke { revoke } => {
                // A revoke names its certificate, but only the *delegator* half of
                // its check needs that certificate: the device rule and the
                // signature do not (RFC 002 §2.5.5: a revoke "names `delegator` and
                // its device, so a verifier can check it before it holds the
                // cert"). So the signature is verified **first and always**, and a
                // revoke for a certificate the Hub does not hold is kept only once
                // it is a properly signed record from its own delegator. Doing this
                // after the `find` made every unknown-cert revoke an unauthenticated
                // row any member could append.
                verify_delegation_revoke_signature(revoke, devices, admission)?;
                let cert = self
                    .certs
                    .iter()
                    .find(|cert| cert.cert_id == revoke.cert_id);
                if let Some(cert) = cert {
                    // The delegator comparison: a revoke naming a different
                    // delegator than the certificate it cites is a forgery by a
                    // third party, not a revocation (RFC 002 §2.5.5).
                    verify_delegation_revoke(revoke, cert, devices, admission)?;
                } else {
                    // Growth bound. A revoke for a certificate the Hub does not hold
                    // is kept because it applies when the certificate arrives (RFC 002
                    // §2.5.5), and the signature above is what makes keeping it safe.
                    // What it must not become is unlimited storage: `load_authority`
                    // re-reads and re-admits this whole log on every governance write,
                    // so N rows is N signature verifications on every later write. A
                    // delegator can only revoke certificates it issued, so the pending
                    // set per delegator is bounded and a flood is refused rather than
                    // kept.
                    let already_held = self.revokes.iter().any(|held| {
                        held.cert_id == revoke.cert_id && held.revoked_at_ms == revoke.revoked_at_ms
                    });
                    if !already_held
                        && self.pending_revokes_for(revoke.delegator)
                            >= MAX_PENDING_REVOKES_PER_DELEGATOR
                    {
                        return Err(AdmissionError::TooManyPendingRevokes);
                    }
                }
                if !self.revokes.iter().any(|held| {
                    held.cert_id == revoke.cert_id && held.revoked_at_ms == revoke.revoked_at_ms
                }) {
                    self.revokes.push(revoke.clone());
                }
                self.evidence
                    .revoke(revoke.delegator, revoke.delegator_device_seq, seq);
            },
            // Everything below is verified by its own path and carries no
            // capability. A lone key-log entry in particular has no chain to
            // authenticate it; key logs travel whole and are stored per principal.
            SignedRecord::KeyLogEntry { .. }
            | SignedRecord::HandleClaim { .. }
            | SignedRecord::OperatorAttestation { .. }
            | SignedRecord::GovernanceApproval { .. } => {
                return Err(AdmissionError::NotSpaceAuthority);
            },
        }
        Ok(())
    }

    /// Re-admits one already-committed `Proposal` node so the engine knows it.
    ///
    /// `admitted_at_ms` is when the Hub took it, not when its author dated it.
    ///
    /// # Errors
    /// [`ProposalError`] for a stored proposal that no longer admits, which is a
    /// defect in the Hub's own log rather than a client's fault.
    pub fn admit_proposal(
        &mut self,
        node: &Node,
        payload: &ProposalPayload,
        devices: &dyn DeviceResolver,
        admission: &dyn AdmissionView,
        admitted_at_ms: i64,
    ) -> Result<(), ProposalError> {
        let verifier = NodeVerifier::with_admission(devices, admission);
        // Built field by field rather than through `evidence_for`, because that
        // helper borrows all of `self` and `submit` needs `&mut self.engine`.
        let evidence = Evidence {
            nodes: &verifier,
            devices,
            admission,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms: admitted_at_ms,
        };
        self.engine.submit(node, payload, &self.grants, &evidence)?;
        Ok(())
    }

    /// Re-admits one already-committed `Vote` node.
    ///
    /// # Errors
    /// [`ProposalError`] for a ballot whose proposal this Hub does not hold.
    pub fn admit_vote(
        &mut self,
        node: &Node,
        vote: &VotePayload,
        devices: &dyn DeviceResolver,
        admission: &dyn AdmissionView,
        admitted_at_ms: i64,
    ) -> Result<(), ProposalError> {
        let verifier = NodeVerifier::with_admission(devices, admission);
        let evidence = Evidence {
            nodes: &verifier,
            devices,
            admission,
            certs: &self.certs,
            revokes: &self.revokes,
            now_ms: admitted_at_ms,
        };
        self.engine.record_vote(node, vote, &evidence)
    }

    /// Seeds one proposal's status from the modlog.
    ///
    /// A no-op for a proposal the engine does not know (a decision whose proposal
    /// predates this Hub's history), so a partial log cannot invent a record.
    pub fn restore_status(&mut self, proposal: NodeId, status: ProposalStatus) {
        self.engine.set_status(proposal, status);
    }

    /// The capability check every direct write path calls (RFC 005 §2.1).
    ///
    /// # Errors
    /// `PermissionDenied { capability }` naming what was missing.
    pub fn require(
        &self,
        subject: PrincipalId,
        scope: &passband_proto::CapabilityScope,
        capability: passband_proto::Capability,
        at_ms: i64,
    ) -> Result<(), RefusalCode> {
        self.grants.require(subject, scope, capability, at_ms)
    }
}

/// The status the modlog implies for one proposal (`REQ-AGT-04`).
#[must_use]
pub const fn status_from_modlog(entry: &ModlogEntry) -> ProposalStatus {
    match entry.decision {
        passband_proto::Decision::Approve => ProposalStatus::Approved,
        passband_proto::Decision::Dismiss => ProposalStatus::Dismissed,
        passband_proto::Decision::Enacted { .. } => ProposalStatus::Enacted,
    }
}

/// Why one signed authority record was not admitted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionError {
    /// A grant the book refuses: malformed, forged, or from a non-manager.
    #[error("grant refused: {0}")]
    Grant(#[from] GrantError),
    /// A certificate or revocation whose own bytes do not verify.
    #[error("record did not verify: {0:?}")]
    Forged(CryptoError),
    /// A certificate pinned to a different Space.
    #[error("record is for a different space")]
    WrongSpace,
    /// The record type carries no capability in a Space stream.
    #[error("this record type is not part of a space's authority")]
    NotSpaceAuthority,
    /// A revoke for a certificate the Hub does not hold, beyond the per-delegator
    /// bound ([`MAX_PENDING_REVOKES_PER_DELEGATOR`]).
    #[error("too many revocations pending against unknown certificates")]
    TooManyPendingRevokes,
}

impl From<CryptoError> for AdmissionError {
    fn from(error: CryptoError) -> Self {
        Self::Forged(error)
    }
}

/// The `ProposalPayload` of a stored proposal node, or `None` when the payload is
/// absent (purged) or a different kind.
#[must_use]
pub fn proposal_payload(bytes: &[u8]) -> Option<ProposalPayload> {
    match passband_proto::canonical_decode::<passband_proto::NodePayload>(bytes).ok()? {
        passband_proto::NodePayload::Proposal(payload) => Some(payload),
        _ => None,
    }
}

/// The `VotePayload` of a stored ballot node.
#[must_use]
pub fn vote_payload(bytes: &[u8]) -> Option<VotePayload> {
    match passband_proto::canonical_decode::<passband_proto::NodePayload>(bytes).ok()? {
        passband_proto::NodePayload::Vote(payload) => Some(payload),
        _ => None,
    }
}

/// The steward identities a governance check needs, when the Hub holds none.
///
/// A named type rather than passing `&[]`, so a call site states which it holds.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoIdentities;

impl IdentityLookup for NoIdentities {
    fn identity(&self, _principal: &PrincipalId) -> Option<&passband_crypto::IdentityState> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsatisfiable_quorum_is_representable_but_never_quorate() {
        assert!(!Quorum::default().is_satisfiable());
        let impossible = Quorum {
            threshold: 3,
            stewards: [PrincipalId([1; 32])].into_iter().collect(),
        };
        assert!(!impossible.is_satisfiable());
        let good = Quorum {
            threshold: 2,
            stewards: [PrincipalId([1; 32]), PrincipalId([2; 32])]
                .into_iter()
                .collect(),
        };
        assert!(good.is_satisfiable());
    }

    #[test]
    fn a_space_with_no_head_has_no_governors_and_grants_nothing() {
        let space = SpaceId([7; 32]);
        let authority = SpaceAuthority::new(space, Quorum::default());
        assert!(!authority.quorum().is_satisfiable());
        assert_eq!(authority.grants().space(), space);
        assert_eq!(
            authority.require(
                PrincipalId([1; 32]),
                &passband_proto::CapabilityScope::Space { id: space },
                passband_proto::Capability::NameTopic,
                0,
            ),
            Err(RefusalCode::PermissionDenied {
                capability: passband_proto::Capability::NameTopic
            })
        );
    }

    #[test]
    fn evidence_needs_a_position_before_the_revocation() {
        let mut evidence = StreamAdmission::default();
        let signer = PrincipalId([3; 32]);
        evidence.admit(signer, 1, 1_000, 4);
        assert!(
            !evidence.admitted_before_revocation(&signer, 1, 1_000),
            "no revocation held: absence is not evidence"
        );
        evidence.revoke(signer, 1, 9);
        assert!(evidence.admitted_before_revocation(&signer, 1, 1_000));
        // A later timestamp is not the object we hold a position for.
        assert!(!evidence.admitted_before_revocation(&signer, 1, 1_001));
        // Nor is another device's.
        assert!(!evidence.admitted_before_revocation(&signer, 2, 1_000));
    }

    #[test]
    fn the_earliest_revocation_binds() {
        let mut evidence = StreamAdmission::default();
        let signer = PrincipalId([3; 32]);
        // Admitted at 5, which is *after* the earlier revocation at 3 and *before*
        // the later one at 9. Judged against 9 alone the record would look
        // previously admitted; the earliest revocation is what binds.
        evidence.admit(signer, 1, 1_000, 5);
        evidence.revoke(signer, 1, 9);
        evidence.revoke(signer, 1, 3);
        assert!(
            !evidence.admitted_before_revocation(&signer, 1, 1_000),
            "a later revocation must not un-cover what an earlier one covered"
        );
        // And the reverse ordering of the same two revocations reaches the same
        // answer, because the map keeps the minimum position, not the last one.
        let mut reversed = StreamAdmission::default();
        reversed.admit(signer, 1, 1_000, 5);
        reversed.revoke(signer, 1, 3);
        reversed.revoke(signer, 1, 9);
        assert!(!reversed.admitted_before_revocation(&signer, 1, 1_000));
    }
}
