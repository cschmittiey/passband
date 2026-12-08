// SPDX-License-Identifier: AGPL-3.0-only

//! Protocol-native proposals, decisions and votes (RFC 005 §4).
//!
//! [`ProposalEngine`] is pure: it holds the proposals, their status and the
//! ballots of one space, and every dependency (grants, the Layer 2 state, the
//! prompt book, the signature and delegation verifiers) arrives as a
//! parameter. Every check runs before anything is mutated, and execution runs
//! on clones that are committed only once all of it succeeded, so a refusal
//! has zero side effects (`REQ-AGT-02`).
//!
//! # Identity
//!
//! A Proposal is a Layer 1 node, so its id is the envelope's `NodeId`
//! (RFC 005 §4). The embedded `ProposalPayload.proposal_id` sits inside the
//! bytes that `NodeId` hashes, so no producer can fill it honestly yet
//! (issue #60). The engine therefore never reads it: whichever way #60
//! resolves, the envelope id is the identity.
//!
//! # Execution
//!
//! The Hub holds no signing key, so it cannot author the naming op that
//! carries out an approved `NameTopic`/`MoveRun`/`RenameTopic`/`UnnameTopic`.
//! The approver supplies it: a `SignedNamingOp` by the approver whose
//! `proposal_ref` is the Proposal and whose op is exactly the proposed one.
//! `UpdateTopicPrompt` executes into the [`PromptBook`]. `Advisory` and
//! `Poll` execute nothing. `CrystallizeToBoard`, `ApplyLabel`, `Moderate`
//! (OQ-AGT-2) and `KnockToJoin` are admitted and can be dismissed, but
//! approving them is refused with [`ProposalError::ExecutionUnavailable`]
//! rather than recorded as done.

use std::collections::{BTreeMap, BTreeSet};

use passband_crypto::{
    AdmissionView, CryptoError, DelegatedAction, DelegatedOperation, DeviceResolver, Verifier,
    authorize_delegation, authorize_device_at, check_delegation_reference,
    check_delegation_revoked, verify_signed_object,
};
use passband_dag::{CarvePlan, OpContext, SpaceState};
use passband_proto::{
    Capability, CapabilityScope, Decision, DelegationCert, DelegationId, DelegationRevoke,
    MAX_FUTURE_SKEW_MS, NamingOpKind, Node, NodeId, NodePayload, PrincipalId, ProposalDecision,
    ProposalId, ProposalPayload, ProposalRefusal, ProposedAction, ProposedActionKind, RefusalCode,
    SignedNamingOp, SpaceId, TopicId, VotePayload, canonical_cbor, node_id, payload_digest,
};
use thiserror::Error;

use crate::agents::GrantBook;
use crate::modlog::ModlogDraft;
use crate::prompts::PromptBook;

/// Domain for [`dry_run`]'s digest.
///
/// RFC 005 §4 does not pin how `plan_digest` is computed, so clients that
/// want to sign one must take it from the Hub's dry run for now.
pub const PLAN_DIGEST_DOMAIN: &[u8] = b"passband:v1:hub-plan-digest";

/// Per-space proposal policy (RFC 005 §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacePolicy {
    /// `SpacePolicy::delegated_proposals`; enabled by default.
    pub delegated_proposals: bool,
}

impl Default for SpacePolicy {
    fn default() -> Self {
        Self {
            delegated_proposals: true,
        }
    }
}

/// Where a proposal stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalStatus {
    Open,
    Approved,
    Dismissed,
    Enacted,
}

/// An admitted proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecord {
    /// The Proposal node's `NodeId`.
    pub id: ProposalId,
    /// `Node.author`: the principal that actually signed.
    pub author: PrincipalId,
    pub authored_at_ms: i64,
    pub payload: ProposalPayload,
    pub status: ProposalStatus,
}

impl ProposalRecord {
    /// The principal whose authority the proposal uses: the delegator when
    /// delegated, otherwise the author.
    #[must_use]
    pub fn proposer(&self) -> PrincipalId {
        self.payload
            .on_behalf_of
            .as_ref()
            .map_or(self.author, |r| r.delegator)
    }
}

/// What a successful decision did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalOutcome {
    pub proposal: ProposalId,
    pub status: ProposalStatus,
    /// `true` only when the Hub applied a mutation.
    pub executed: bool,
    /// The one log row this decision writes (`REQ-AGT-04`).
    pub modlog: ModlogDraft,
}

/// What [`dry_run`] would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRun {
    /// The carve, for `NameTopic` and `MoveRun`.
    pub carve: Option<CarvePlan>,
    pub plan_digest: [u8; 32],
}

/// The non-secret tally of one proposal's ballots (RFC 005 §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteTally {
    pub proposal: ProposalId,
    /// Index-aligned with `Poll.options`; empty for a temperature check.
    pub per_option: Vec<u32>,
    /// Counted non-abstaining ballots on a non-`Poll` proposal.
    pub support: u32,
    pub abstain: u32,
    /// Superseded, after-close, duplicate-principal and malformed ballots.
    pub invalidated: u32,
    pub closed: bool,
    pub closes_at_ms: Option<i64>,
}

/// Why a proposal, decision or vote was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProposalError {
    /// A typed wire refusal (`PermissionDenied`, `Proposal(..)`, ...).
    #[error("refused: {0:?}")]
    Refused(RefusalCode),
    /// The node is not the claimed kind, or the payload is not the one its
    /// envelope commits to.
    #[error("payload does not match the signed node")]
    PayloadMismatch,
    /// The node's (or naming op's) signature or device did not verify.
    #[error("signature did not verify: {0:?}")]
    Forged(CryptoError),
    /// `target_space` and the node's space disagree, or it is another space.
    #[error("record targets a different space")]
    WrongSpace,
    /// `on_behalf_of` names a certificate the Hub does not hold.
    #[error("unknown delegation certificate")]
    UnknownDelegation(DelegationId),
    /// The delegation certificate refused (expired, revoked, out of scope, ...).
    #[error("delegation refused: {0:?}")]
    Delegation(CryptoError),
    /// The action is malformed (e.g. a `Poll` without options).
    #[error("malformed action: {0}")]
    MalformedAction(&'static str),
    /// `Enacted` on anything but an `Advisory`, or `Approve` on one.
    #[error("decision does not apply to this action")]
    DecisionNotApplicable,
    /// Only a steward or an assignee closes an `Advisory` (RFC 005 §4.3).
    #[error("only a steward or an assignee may close an Advisory")]
    NotStewardOrAssignee,
    /// The Hub cannot carry this action out yet.
    #[error("execution of {0:?} is not available")]
    ExecutionUnavailable(ProposedActionKind),
    /// The approver's naming op is missing or does not match the proposal.
    #[error("execution record mismatch: {0}")]
    ExecutionMismatch(&'static str),
}

impl From<RefusalCode> for ProposalError {
    fn from(code: RefusalCode) -> Self {
        Self::Refused(code)
    }
}

const fn refusal(code: ProposalRefusal) -> ProposalError {
    ProposalError::Refused(RefusalCode::Proposal(code))
}

/// Verification inputs, injected so tests and the Hub share one path.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    /// Node author signatures (RFC 002 §2.5.2).
    pub nodes: &'a dyn Verifier,
    /// Certified devices, for delegation certs and naming ops.
    pub devices: &'a dyn DeviceResolver,
    pub admission: &'a dyn AdmissionView,
    /// Delegation certificates the Hub holds.
    pub certs: &'a [DelegationCert],
    /// Every `DelegationRevoke` the Hub holds.
    pub revokes: &'a [DelegationRevoke],
    /// The Hub's admission time. Authority, expiry and revocation are judged
    /// here, never at a signer-chosen timestamp.
    pub now_ms: i64,
}

/// The mutable state an approval may touch.
pub struct Targets<'a> {
    pub graph: &'a mut SpaceState,
    pub prompts: &'a mut PromptBook,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Ballot {
    node: NodeId,
    voter: PrincipalId,
    at_ms: i64,
    vote: VotePayload,
}

/// Proposals, decisions and ballots for one space.
#[derive(Debug, Clone)]
pub struct ProposalEngine {
    space: SpaceId,
    policy: SpacePolicy,
    /// Stewards, who may close an `Advisory` (RFC 005 §4.3).
    stewards: BTreeSet<PrincipalId>,
    proposals: BTreeMap<ProposalId, ProposalRecord>,
    ballots: BTreeMap<ProposalId, Vec<Ballot>>,
}

impl ProposalEngine {
    #[must_use]
    pub fn new(
        space: SpaceId,
        policy: SpacePolicy,
        stewards: impl IntoIterator<Item = PrincipalId>,
    ) -> Self {
        Self {
            space,
            policy,
            stewards: stewards.into_iter().collect(),
            proposals: BTreeMap::new(),
            ballots: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn proposal(&self, id: &ProposalId) -> Option<&ProposalRecord> {
        self.proposals.get(id)
    }

    /// Restores one proposal's status from durable evidence.
    ///
    /// The Hub writes a modlog row in the same transaction as every decision
    /// node (`REQ-AGT-04`), so on a restart the log — not this engine — is the
    /// authority on what has already been decided. Seeding the status from it
    /// keeps `AlreadyApproved` / `AlreadyDismissed` honest without a second copy
    /// of the transition rule, and without replaying `decide`, which would need
    /// the approver's exact naming op and the Layer 2 state at that instant.
    ///
    /// A no-op for an unknown proposal: a decision whose proposal this engine
    /// never admitted cannot be invented by its status.
    pub fn set_status(&mut self, proposal: ProposalId, status: ProposalStatus) {
        if let Some(record) = self.proposals.get_mut(&proposal) {
            record.status = status;
        }
    }

    /// The status of every proposal this engine holds, for a caller that wants to
    /// report or diff it.
    pub fn statuses(&self) -> impl Iterator<Item = (ProposalId, ProposalStatus)> + '_ {
        self.proposals
            .iter()
            .map(|(id, record)| (*id, record.status))
    }

    /// Admits a signed Proposal node.
    ///
    /// Order: payload binding, the author's signature, space, action shape,
    /// then authority. A direct proposal needs `Propose` held by its author.
    /// A delegated one (`on_behalf_of`) needs the space policy, a cert the
    /// Hub holds that `on_behalf_of` names exactly, `authorize_delegation`
    /// for `Node.author` at `authored_at_ms` (unexpired, unrevoked, scoped to
    /// this space and this action kind), and `Propose` held by the
    /// *delegator*: a delegate never exceeds what its delegator holds.
    /// Resubmitting an admitted proposal returns it unchanged.
    ///
    /// Authority is judged at `now_ms`, the Hub's admission time, never at
    /// the signer-chosen `authored_at_ms`: a lapsed grant or certificate
    /// cannot be revived by backdating. The signed timestamp still drives
    /// the delegation's own validity window and revocation rule.
    ///
    /// # Errors
    /// [`ProposalError`] naming the first rule that refused.
    // r[impl req-agt-07]
    pub fn submit(
        &mut self,
        node: &Node,
        payload: &ProposalPayload,
        grants: &GrantBook,
        evidence: &Evidence<'_>,
    ) -> Result<&ProposalRecord, ProposalError> {
        let now_ms = evidence.now_ms;
        bind(node, &NodePayload::Proposal(payload.clone()))?;
        evidence
            .nodes
            .verify_node(node)
            .map_err(ProposalError::Forged)?;
        not_from_the_future(node, now_ms)?;
        if node.space_id != self.space || payload.target_space != node.space_id {
            return Err(ProposalError::WrongSpace);
        }
        let id = node_id(node);
        if self.proposals.contains_key(&id) {
            return Ok(&self.proposals[&id]);
        }
        validate_action(&payload.action)?;
        let proposer = match &payload.on_behalf_of {
            None => node.author,
            Some(reference) => {
                if !self.policy.delegated_proposals {
                    return Err(RefusalCode::PermissionDenied {
                        capability: Capability::Propose,
                    }
                    .into());
                }
                let cert = evidence
                    .certs
                    .iter()
                    .find(|cert| cert.cert_id == reference.cert_id)
                    .ok_or(ProposalError::UnknownDelegation(reference.cert_id))?;
                check_delegation_reference(Some(reference), cert)
                    .map_err(ProposalError::Delegation)?;
                authorize_delegation(
                    cert,
                    &DelegatedOperation {
                        delegate: node.author,
                        at_ms: node.authored_at_ms,
                        action: DelegatedAction::Propose {
                            action_kind: payload.action.kind(),
                        },
                        space: Some(payload.target_space),
                    },
                    evidence.revokes,
                    evidence.devices,
                    evidence.admission,
                )
                .map_err(ProposalError::Delegation)?;
                // ...and still live now: expiry and revocation at admission.
                if now_ms > cert.expires_at_ms {
                    return Err(ProposalError::Delegation(CryptoError::DelegationExpired {
                        expires_at_ms: cert.expires_at_ms,
                        at_ms: now_ms,
                    }));
                }
                check_delegation_revoked(
                    cert,
                    evidence.revokes,
                    evidence.devices,
                    evidence.admission,
                    now_ms,
                )
                .map_err(ProposalError::Delegation)?;
                reference.delegator
            },
        };
        let scope = action_scope(self.space, &payload.action);
        grants.require(proposer, &scope, Capability::Propose, now_ms)?;
        Ok(self.proposals.entry(id).or_insert(ProposalRecord {
            id,
            author: node.author,
            authored_at_ms: node.authored_at_ms,
            payload: payload.clone(),
            status: ProposalStatus::Open,
        }))
    }

    /// Applies a signed `ProposalDecision` node.
    ///
    /// Every check runs before any mutation, in this order: binding and
    /// signature, the proposal exists, decision authority (paired
    /// `DecideProposals` + the action's own capability in every scope it
    /// touches), no self-approval, terminal status, expiry, graph
    /// staleness, and the execution record. Only then is the action
    /// applied, the status moved and the log row drafted. Authority and
    /// expiry are judged at `now_ms`, the Hub's admission time.
    ///
    /// An `Advisory` closes only through `Enacted` or `Dismiss` by a steward
    /// or an assignee (RFC 005 §4.3); `Enacted` reports what humans did, so
    /// the self-approval rule applies to `Approve` alone.
    ///
    /// # Errors
    /// [`ProposalError`]; the typed refusals are `PermissionDenied` and
    /// `ProposalRefusal::{AlreadyApproved, AlreadyDismissed, Expired,
    /// GraphStale, SelfApproval}`.
    // r[impl req-agt-02]
    pub fn decide(
        &mut self,
        node: &Node,
        decision: &ProposalDecision,
        execution: Option<&SignedNamingOp>,
        grants: &GrantBook,
        evidence: &Evidence<'_>,
        targets: &mut Targets<'_>,
    ) -> Result<ProposalOutcome, ProposalError> {
        let now_ms = evidence.now_ms;
        bind(node, &NodePayload::ProposalDecision(decision.clone()))?;
        evidence
            .nodes
            .verify_node(node)
            .map_err(ProposalError::Forged)?;
        not_from_the_future(node, now_ms)?;
        if node.space_id != self.space {
            return Err(ProposalError::WrongSpace);
        }
        let record = self
            .proposals
            .get(&decision.proposal)
            .ok_or(RefusalCode::UnknownNode {
                node_id: decision.proposal,
            })?;
        let approver = node.author;
        let at_ms = node.authored_at_ms;
        let action = &record.payload.action;
        let closes = !matches!(decision.decision, Decision::Dismiss);
        let advisory = matches!(action, ProposedAction::Advisory { .. });

        match (&decision.decision, advisory) {
            (Decision::Enacted { .. }, false) | (Decision::Approve, true) => {
                return Err(ProposalError::DecisionNotApplicable);
            },
            _ => {},
        }
        self.require_authority(record, approver, now_ms, grants, targets.graph)?;
        // r[impl req-agt-05+2]
        if matches!(decision.decision, Decision::Approve)
            && (approver == record.author || approver == record.proposer())
        {
            return Err(refusal(ProposalRefusal::SelfApproval));
        }
        match record.status {
            ProposalStatus::Open => {},
            ProposalStatus::Approved | ProposalStatus::Enacted => {
                return Err(refusal(ProposalRefusal::AlreadyApproved));
            },
            ProposalStatus::Dismissed => return Err(refusal(ProposalRefusal::AlreadyDismissed)),
        }
        if closes
            && record
                .payload
                .expires_at_ms
                .is_some_and(|expires| now_ms >= expires)
        {
            return Err(refusal(ProposalRefusal::Expired));
        }
        if closes {
            // Staleness: the approver signed a digest of a plan; re-run it.
            let current =
                dry_run(targets.graph, action).map_err(|_| refusal(ProposalRefusal::GraphStale))?;
            if current.plan_digest != *decision.plan_digest {
                return Err(refusal(ProposalRefusal::GraphStale));
            }
        }

        let executes = matches!(decision.decision, Decision::Approve);
        let mut graph = None;
        let mut prompt = None;
        if executes {
            match action {
                ProposedAction::NameTopic { .. }
                | ProposedAction::MoveRun { .. }
                | ProposedAction::RenameTopic { .. }
                | ProposedAction::UnnameTopic { .. } => {
                    let op = execution.ok_or(ProposalError::ExecutionMismatch(
                        "a naming action needs the approver's signed naming op",
                    ))?;
                    self.check_execution(op, record.id, approver, action, evidence)?;
                    let mut next = targets.graph.clone();
                    apply_naming(&mut next, op)?;
                    graph = Some(next);
                },
                ProposedAction::UpdateTopicPrompt {
                    topic_id,
                    new_prompt,
                } => {
                    if execution.is_some() {
                        return Err(ProposalError::ExecutionMismatch(
                            "UpdateTopicPrompt takes no naming op",
                        ));
                    }
                    prompt = Some((*topic_id, new_prompt.clone()));
                },
                // r[impl req-agt-09] Advisory and Poll: no automated mutation.
                ProposedAction::Advisory { .. } | ProposedAction::Poll { .. } => {
                    if execution.is_some() {
                        return Err(ProposalError::ExecutionMismatch(
                            "Advisory and Poll execute nothing",
                        ));
                    }
                },
                ProposedAction::CrystallizeToBoard { .. }
                | ProposedAction::ApplyLabel { .. }
                | ProposedAction::Moderate { .. }
                | ProposedAction::KnockToJoin { .. } => {
                    return Err(ProposalError::ExecutionUnavailable(action.kind()));
                },
            }
        } else if execution.is_some() {
            return Err(ProposalError::ExecutionMismatch(
                "only an approval executes",
            ));
        }

        // Every check passed: commit.
        let executed = graph.is_some() || prompt.is_some();
        if let Some(next) = graph {
            *targets.graph = next;
        }
        if let Some((topic, text)) = prompt {
            targets
                .prompts
                .set_from_proposal(topic, text, approver, at_ms, decision.proposal);
        }
        let status = match decision.decision {
            Decision::Approve => ProposalStatus::Approved,
            Decision::Dismiss => ProposalStatus::Dismissed,
            Decision::Enacted { .. } => ProposalStatus::Enacted,
        };
        let record = self
            .proposals
            .get_mut(&decision.proposal)
            .expect("looked up above");
        record.status = status;
        Ok(ProposalOutcome {
            proposal: record.id,
            status,
            executed,
            modlog: ModlogDraft {
                signer: record.author,
                on_behalf_of: record.payload.on_behalf_of.clone(),
                approver,
                proposal: record.id,
                decision_node: node_id(node),
                decision: decision.decision.clone(),
                plan_digest: *decision.plan_digest,
            },
        })
    }

    /// Checks the paired approval authority for `approver` against `record`
    /// (`REQ-AGT-08`), without deciding anything.
    ///
    /// [`Self::decide`] runs exactly this before it touches any state, so a
    /// caller that has to rule on an approver *before* the decision arrives — the
    /// Hub holding the approver's execution op, say — cannot drift from what the
    /// decision will later enforce. One definition, two call sites.
    ///
    /// # Errors
    /// `PermissionDenied { capability }` naming what the approver lacks.
    pub fn check_approval_authority(
        &self,
        record: &ProposalRecord,
        approver: PrincipalId,
        now_ms: i64,
        grants: &GrantBook,
        graph: &SpaceState,
    ) -> Result<(), ProposalError> {
        self.require_authority(record, approver, now_ms, grants, graph)
    }

    // r[impl req-agt-08]
    fn require_authority(
        &self,
        record: &ProposalRecord,
        approver: PrincipalId,
        now_ms: i64,
        grants: &GrantBook,
        graph: &SpaceState,
    ) -> Result<(), ProposalError> {
        let action = &record.payload.action;
        if let ProposedAction::Advisory { assignees, .. } = action {
            return if self.stewards.contains(&approver) || assignees.contains(&approver) {
                Ok(())
            } else {
                Err(ProposalError::NotStewardOrAssignee)
            };
        }
        // Every scope the action touches: its own, plus the source topic of
        // a `MoveRun`, which moving the run out of can consume.
        let mut scopes = vec![action_scope(self.space, action)];
        if let ProposedAction::MoveRun { tops, .. } = action
            && let Ok(plan) = passband_dag::solve(graph, tops)
        {
            scopes.push(CapabilityScope::Topic {
                space_id: self.space,
                topic_id: plan.home,
            });
        }
        for scope in &scopes {
            grants.require(approver, scope, Capability::DecideProposals, now_ms)?;
            if let Some(capability) = underlying_capability(action) {
                grants.require(approver, scope, capability, now_ms)?;
            }
        }
        Ok(())
    }

    /// Checks the approver's `SignedNamingOp` against the action it executes
    /// (`REQ-AGT-02`), without deciding anything.
    ///
    /// Exposed for the same reason as [`Self::check_approval_authority`]: the Hub
    /// holds an execution op before the decision arrives, and a hold it can prove
    /// the decision will reject must be refused at the frame, not promised. One
    /// definition, two call sites.
    ///
    /// # Errors
    /// [`ProposalError::ExecutionMismatch`] when the op is not the action, not
    /// signed by `approver`, or does not name `proposal`; [`ProposalError::Forged`]
    /// for a signature that does not verify.
    pub fn check_execution_record(
        &self,
        op: &SignedNamingOp,
        proposal: ProposalId,
        approver: PrincipalId,
        action: &ProposedAction,
        evidence: &Evidence<'_>,
    ) -> Result<(), ProposalError> {
        self.check_execution(op, proposal, approver, action, evidence)
    }

    fn check_execution(
        &self,
        op: &SignedNamingOp,
        proposal: ProposalId,
        approver: PrincipalId,
        action: &ProposedAction,
        evidence: &Evidence<'_>,
    ) -> Result<(), ProposalError> {
        op.validate()
            .map_err(|_| ProposalError::ExecutionMismatch("naming op_id mismatch"))?;
        let device = authorize_device_at(
            evidence.devices,
            evidence.admission,
            op.actor,
            op.device_seq,
            op.authored_at_ms,
        )
        .map_err(ProposalError::Forged)?;
        verify_signed_object(&device.signer, op, &op.signature).map_err(ProposalError::Forged)?;
        if op.space_id != self.space {
            return Err(ProposalError::WrongSpace);
        }
        if op.proposal_ref != Some(proposal) {
            return Err(ProposalError::ExecutionMismatch(
                "naming op does not reference the proposal",
            ));
        }
        if op.actor != approver {
            return Err(ProposalError::ExecutionMismatch(
                "naming op is not signed by the approver",
            ));
        }
        let same = match (action, &op.op) {
            (
                ProposedAction::NameTopic {
                    tops,
                    slug,
                    default_lens,
                },
                NamingOpKind::Name {
                    tops: t,
                    slug: s,
                    default_lens: l,
                    ..
                },
            ) => tops == t && slug == s && default_lens == l,
            (
                ProposedAction::MoveRun { tops, dest_topic },
                NamingOpKind::Move {
                    tops: t,
                    dest_topic: d,
                },
            ) => tops == t && dest_topic == d,
            (
                ProposedAction::RenameTopic { topic_id, slug },
                NamingOpKind::Rename {
                    topic_id: t,
                    slug: s,
                },
            ) => topic_id == t && slug == s,
            (ProposedAction::UnnameTopic { topic_id }, NamingOpKind::Unname { topic_id: t }) => {
                topic_id == t
            },
            _ => false,
        };
        if same {
            Ok(())
        } else {
            Err(ProposalError::ExecutionMismatch(
                "naming op differs from the proposed action",
            ))
        }
    }

    /// Admits a signed `Vote` annotation targeting a known proposal.
    ///
    /// Admission only checks the envelope; whether the ballot counts is the
    /// tally's decision, so an after-close ballot is still a valid DAG node.
    ///
    /// # Errors
    /// Binding, signature, space, or `UnknownNode` for an unknown target.
    pub fn record_vote(
        &mut self,
        node: &Node,
        vote: &VotePayload,
        evidence: &Evidence<'_>,
    ) -> Result<(), ProposalError> {
        bind(node, &NodePayload::Vote(vote.clone()))?;
        evidence
            .nodes
            .verify_node(node)
            .map_err(ProposalError::Forged)?;
        if node.space_id != self.space {
            return Err(ProposalError::WrongSpace);
        }
        let target = node.target.ok_or(ProposalError::PayloadMismatch)?;
        if !self.proposals.contains_key(&target) {
            return Err(RefusalCode::UnknownNode { node_id: target }.into());
        }
        let id = node_id(node);
        let ballots = self.ballots.entry(target).or_default();
        if !ballots.iter().any(|ballot| ballot.node == id) {
            ballots.push(Ballot {
                node: id,
                voter: node.author,
                at_ms: node.authored_at_ms,
                vote: vote.clone(),
            });
        }
        Ok(())
    }

    /// Tallies one proposal's ballots at `now_ms` (RFC 005 §4.3).
    ///
    /// Each principal counts at most once. With `allow_change_until_close`
    /// its latest valid in-window ballot counts; without it, its first. A
    /// ballot after `closes_at_ms`, a superseded or repeated one, and a
    /// malformed one (out-of-range or repeated choices, several choices on
    /// a single-select poll, choices with abstain, nothing chosen) all land
    /// in `invalidated` and never count partially.
    ///
    /// # Errors
    /// `UnknownNode` for an unknown proposal.
    // r[impl req-agt-09]
    pub fn tally_votes(
        &self,
        proposal: ProposalId,
        now_ms: i64,
    ) -> Result<VoteTally, ProposalError> {
        let record = self
            .proposals
            .get(&proposal)
            .ok_or(RefusalCode::UnknownNode { node_id: proposal })?;
        let poll = match &record.payload.action {
            ProposedAction::Poll {
                options,
                multi_select,
                allow_change_until_close,
                closes_at_ms,
                ..
            } => Some((
                options.len(),
                *multi_select,
                *allow_change_until_close,
                *closes_at_ms,
            )),
            _ => None,
        };
        let closes_at_ms = poll.map(|(.., closes)| closes);
        let mut tally = VoteTally {
            proposal,
            per_option: vec![0; poll.map_or(0, |(n, ..)| n)],
            support: 0,
            abstain: 0,
            invalidated: 0,
            closed: closes_at_ms.is_some_and(|closes| now_ms > closes),
            closes_at_ms,
        };
        let mut ordered: Vec<&Ballot> = self
            .ballots
            .get(&proposal)
            .map(|ballots| ballots.iter().collect())
            .unwrap_or_default();
        ordered.sort_by_key(|ballot| (ballot.at_ms, ballot.node));

        let mut counted: BTreeMap<PrincipalId, &Ballot> = BTreeMap::new();
        for ballot in ordered {
            let valid = match poll {
                Some((options, multi, _, closes)) => {
                    if ballot.at_ms > closes {
                        false
                    } else {
                        well_formed(&ballot.vote, Some((options, multi)))
                    }
                },
                None => well_formed(&ballot.vote, None),
            };
            if !valid {
                tally.invalidated += 1;
                continue;
            }
            // A temperature check has no change policy: the first ballot stands.
            let latest_wins = poll.is_some_and(|(_, _, allow_change, _)| allow_change);
            match counted.entry(ballot.voter) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(ballot);
                },
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    // One ballot per principal: the other one is dropped.
                    tally.invalidated += 1;
                    if latest_wins {
                        slot.insert(ballot);
                    }
                },
            }
        }
        for ballot in counted.values() {
            if ballot.vote.abstain {
                tally.abstain += 1;
            } else if poll.is_some() {
                for choice in &ballot.vote.choices {
                    tally.per_option[usize::from(*choice)] += 1;
                }
            } else {
                tally.support += 1;
            }
        }
        Ok(tally)
    }
}

/// The plan a proposal's action would apply to `graph`, and its digest.
///
/// `NameTopic` runs the same `preview` as `Name`; `MoveRun` the same solver
/// as `Move`; `RenameTopic`/`UnnameTopic` run the op on a clone. The digest
/// covers the canonical action plus the graph facts the op depends on, so
/// it changes exactly when the plan would (RFC 001 §3.3, RFC 005 §4).
///
/// # Errors
/// The `RefusalCode` the op itself would return.
pub fn dry_run(graph: &SpaceState, action: &ProposedAction) -> Result<DryRun, RefusalCode> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PLAN_DIGEST_DOMAIN);
    hasher.update(&canonical_cbor(action));
    let carve = match action {
        ProposedAction::NameTopic { tops, .. } => Some(passband_dag::preview(graph, tops)?),
        ProposedAction::MoveRun { tops, dest_topic } => {
            let plan = passband_dag::solve(graph, tops)?;
            // Whether the source survives is part of the effect (RFC 001
            // §3.3: a carved source that loses its last node is consumed).
            let mut probe = graph.clone();
            passband_dag::move_run(&mut probe, tops, *dest_topic, probe_ctx())?;
            hasher.update(&[u8::from(probe.topics.contains_key(&plan.home))]);
            Some(plan)
        },
        ProposedAction::RenameTopic { topic_id, slug } => {
            let mut probe = graph.clone();
            passband_dag::rename(&mut probe, *topic_id, slug)?;
            // Only the slug changes: replies landing in the topic do not
            // make a rename stale.
            hasher.update(&canonical_cbor(&graph.topics[topic_id].slug));
            None
        },
        ProposedAction::UnnameTopic { topic_id } => {
            let mut probe = graph.clone();
            passband_dag::unname(&mut probe, *topic_id)?;
            // The effect is where the unnamed topic's runs land.
            for (id, after) in &probe.topics {
                if graph
                    .topics
                    .get(id)
                    .is_none_or(|before| before.origins != after.origins)
                {
                    hasher.update(&canonical_cbor(id));
                    hasher.update(&canonical_cbor(&after.origins));
                }
            }
            for (node, parent) in &probe.merge_homes {
                if graph.merge_homes.get(node) != Some(parent) {
                    hasher.update(&canonical_cbor(node));
                    hasher.update(&canonical_cbor(parent));
                }
            }
            None
        },
        ProposedAction::UpdateTopicPrompt { topic_id, .. } => {
            topic_exists(graph, *topic_id)?;
            None
        },
        ProposedAction::CrystallizeToBoard { dest_board, .. } => {
            topic_exists(graph, *dest_board)?;
            None
        },
        _ => None,
    };
    if let Some(plan) = &carve {
        hasher.update(&canonical_cbor(&plan.home));
        hasher.update(&canonical_cbor(&plan.run_root));
        for node in &plan.nodes {
            hasher.update(&canonical_cbor(node));
        }
    }
    Ok(DryRun {
        carve,
        plan_digest: *hasher.finalize().as_bytes(),
    })
}

/// The digest never depends on who executes or when.
fn probe_ctx() -> OpContext {
    OpContext::new(PrincipalId([0; 32]), 0)
}

/// Live admission refuses records dated beyond the allowed clock skew.
fn not_from_the_future(node: &Node, now_ms: i64) -> Result<(), ProposalError> {
    if node.authored_at_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
        return Err(RefusalCode::ClockSkew { hub_now_ms: now_ms }.into());
    }
    Ok(())
}

fn topic_exists(graph: &SpaceState, topic_id: TopicId) -> Result<(), RefusalCode> {
    if graph.topics.contains_key(&topic_id) {
        Ok(())
    } else {
        Err(RefusalCode::UnknownTopic { topic_id })
    }
}

/// The capability an action needs besides `DecideProposals`
/// (`REQ-AGT-08`). `Advisory` and `Poll` need none.
#[must_use]
pub const fn underlying_capability(action: &ProposedAction) -> Option<Capability> {
    Some(match action {
        ProposedAction::NameTopic { .. } => Capability::NameTopic,
        ProposedAction::MoveRun { .. } => Capability::MoveRun,
        ProposedAction::RenameTopic { .. } => Capability::RenameTopic,
        ProposedAction::UnnameTopic { .. } => Capability::UnnameTopic,
        ProposedAction::CrystallizeToBoard { .. } => Capability::Crystallize,
        ProposedAction::ApplyLabel { .. } => Capability::ApplyLabel,
        ProposedAction::Moderate { .. } => Capability::Moderate,
        ProposedAction::UpdateTopicPrompt { .. } => Capability::UpdatePrompt,
        ProposedAction::KnockToJoin { .. } => Capability::Invite,
        ProposedAction::Advisory { .. } | ProposedAction::Poll { .. } => return None,
    })
}

/// The scope an action's capabilities are checked in: the topic it names,
/// otherwise the space. Topic scope includes space-level grants.
#[must_use]
pub fn action_scope(space: SpaceId, action: &ProposedAction) -> CapabilityScope {
    let topic = match action {
        ProposedAction::MoveRun { dest_topic, .. } => Some(*dest_topic),
        ProposedAction::RenameTopic { topic_id, .. }
        | ProposedAction::UnnameTopic { topic_id }
        | ProposedAction::UpdateTopicPrompt { topic_id, .. } => Some(*topic_id),
        ProposedAction::CrystallizeToBoard { dest_board, .. } => Some(*dest_board),
        _ => None,
    };
    topic.map_or(CapabilityScope::Space { id: space }, |topic_id| {
        CapabilityScope::Topic {
            space_id: space,
            topic_id,
        }
    })
}

fn validate_action(action: &ProposedAction) -> Result<(), ProposalError> {
    if let ProposedAction::Poll { options, .. } = action
        && (options.is_empty() || options.len() > usize::from(u16::MAX) + 1)
    {
        return Err(ProposalError::MalformedAction(
            "a Poll needs 1..=65536 options",
        ));
    }
    Ok(())
}

fn well_formed(vote: &VotePayload, poll: Option<(usize, bool)>) -> bool {
    if vote.abstain {
        return vote.choices.is_empty();
    }
    let Some((options, multi)) = poll else {
        return vote.choices.is_empty();
    };
    let distinct: BTreeSet<u16> = vote.choices.iter().copied().collect();
    !vote.choices.is_empty()
        && distinct.len() == vote.choices.len()
        && (multi || vote.choices.len() == 1)
        && vote
            .choices
            .iter()
            .all(|choice| usize::from(*choice) < options)
}

/// The envelope must be `payload`'s kind and commit to its exact bytes.
fn bind(node: &Node, payload: &NodePayload) -> Result<(), ProposalError> {
    let bytes = canonical_cbor(payload);
    if node.kind != payload.kind()
        || node.payload_digest != payload_digest(&bytes)
        || usize::try_from(node.payload_len).ok() != Some(bytes.len())
    {
        return Err(ProposalError::PayloadMismatch);
    }
    Ok(())
}

fn apply_naming(graph: &mut SpaceState, op: &SignedNamingOp) -> Result<(), RefusalCode> {
    let ctx = OpContext::new(op.actor, op.authored_at_ms);
    match &op.op {
        NamingOpKind::Name {
            topic_id,
            tops,
            slug,
            default_lens,
        } => passband_dag::name(graph, tops, slug, *default_lens, ctx, *topic_id).map(|_| ()),
        NamingOpKind::Move { tops, dest_topic } => {
            passband_dag::move_run(graph, tops, *dest_topic, ctx)
        },
        NamingOpKind::Rename { topic_id, slug } => passband_dag::rename(graph, *topic_id, slug),
        NamingOpKind::Unname { topic_id } => passband_dag::unname(graph, *topic_id),
        NamingOpKind::CreateTopic { .. } => Err(RefusalCode::DisconnectedRun),
    }
}
