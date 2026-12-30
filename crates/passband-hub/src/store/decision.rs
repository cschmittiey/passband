// SPDX-License-Identifier: AGPL-3.0-only

//! The locked write path for a governance decision (RFC 005 §4, `REQ-AGT-02`,
//! `REQ-AGT-04`).
//!
//! # The requirement this exists for
//!
//! Approving a naming action has to leave the Space either fully consistent or
//! unchanged:
//!
//! * the `ProposalDecision` node,
//! * the approver's `SignedNamingOp` carrying `proposal_ref` = the proposal,
//! * the Layer 2 ref changes that naming op implies,
//! * and the modlog row recording who signed, on whose behalf, and who approved.
//!
//! Issue #78: "Append the decision node, the approver's `SignedNamingOp` (with
//! `proposal_ref`), its Layer 2 refs and the `append_modlog` row in **one** locked
//! transaction, so a decision either fully lands or doesn't."
//!
//! # Why one transaction and not four writes
//!
//! Each of the four objects is invisible to a different reader, so a partial write
//! is not a failure a client can see — it is a state that lies:
//!
//! * a decision node with no naming op is a decision whose execution vanished:
//!   re-submitting it hits `AlreadyApproved` on a Space where nothing moved;
//! * a naming op with no Layer 2 rows is a topic that exists in the log and not in
//!   the database, so every later delta describes a partition the refs disagree
//!   with;
//! * a modlog row without its decision node is provenance for an action nobody
//!   signed, and the table's own foreign key would refuse it anyway.
//!
//! PostgreSQL gives the atomicity; the Space advisory lock (`write_space`) is what
//! makes the plan the decision was made against still true when the rows land.
//! The cursor only moves under that lock, and [`DecisionCommit::base`] is checked
//! before anything is written.
//!
//! # What is not here
//!
//! No engine logic. `ProposalEngine::decide` already ran, on a clone of the graph,
//! and returned the outcome plus the exact `RefChanges`. This module only persists
//! what it produced. That split is what keeps `REQ-AGT-02`'s "zero side effects on
//! refusal" true: a refusal happens in the pure engine, before any transaction
//! opens.

use passband_dag::SpaceState;
use passband_proto::{NodeId, NodePayload, SignedNamingOp, SpaceId};

use super::{
    HubStore, Layer2Allowance, RefChanges, StoreError, VerifiedNamingOp, VerifiedNode, read_seq,
};
use crate::modlog::ModlogDraft;
use crate::proposals::ProposalOutcome;

/// Everything one decided proposal commits, already verified and derived.
///
/// Built by [`crate::hub::LiveHub`] from the pure engine's outcome; nothing is
/// re-derived inside the transaction, so what lands is exactly what the engine
/// approved.
pub struct DecisionCommit<'a> {
    /// The decision node, verified against the author's certified device.
    pub decision: &'a VerifiedNode<'a>,
    /// The approver's naming op, when the action executes one. `None` for
    /// `Dismiss`, for `Enacted`, and for actions that mutate nothing.
    pub execution: Option<&'a VerifiedNamingOp>,
    /// The Layer 2 rows the execution changes, already justified by `execution`.
    pub refs: RefChanges,
    /// The one log row this decision writes (`REQ-AGT-04`).
    pub modlog: &'a ModlogDraft,
    /// The Space cursor the decision was planned against. The commit refuses if
    /// the Space moved.
    pub base: crate::StreamCursor,
}

/// What one committed decision holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionAck {
    /// The decision node's stream position.
    pub decision_seq: u64,
    /// The naming op's stream position, when one was committed.
    pub naming_seq: Option<u64>,
    /// The modlog row's `applied_seq`, which is the decision node's position.
    pub modlog_seq: u64,
    /// The Space cursor after the write.
    pub cursor: crate::StreamCursor,
    /// The governance head this Hub believed current when it wrote, so the
    /// client can refuse an ack from a deposed Hub (RFC 003 §1.3, `REQ-SYN-09`).
    pub governance_head: Option<NodeId>,
}

impl HubStore {
    /// Commits a decided proposal's objects atomically, under the Space write
    /// lock.
    ///
    /// This is the self-contained form: it opens the lock and then commits. A
    /// caller that has to *decide* against the same prefix must use
    /// [`Self::commit_decision_in`] instead, with a lock it took before the
    /// verdict — otherwise the decision is planned against one prefix and written
    /// against another.
    ///
    /// The order inside the transaction is the order a reader replays: the
    /// decision node first, so a stream reader sees the decision before the effect
    /// it authorized; then the naming op; then the modlog row. Reversing it would
    /// let a delta deliver a topic that already exists to a client whose state has
    /// no proposal for it.
    ///
    /// # Errors
    /// [`StoreError::StalePlan`] when the Space moved since the decision was
    /// planned, [`StoreError::InvalidPlan`] when the carried rows are not
    /// justified by the carried op, [`StoreError::UnknownNode`] when the proposal
    /// is not stored, or a database failure. Every error rolls the whole
    /// transaction back, so a refusal leaves all four tables untouched.
    // r[impl req-agt-02]
    // r[impl req-agt-04+2]
    pub async fn commit_decision(
        &self,
        space: SpaceId,
        commit: &DecisionCommit<'_>,
    ) -> Result<DecisionAck, StoreError> {
        let locked = self.lock_one(space, crate::hub::clock_ms()).await?;
        self.commit_decision_in(locked, commit).await
    }

    /// [`Self::commit_decision`] on a lock the caller already holds.
    ///
    /// The live decision path uses this so the graph and authority it planned
    /// against, the cursor it checked, and the transaction it writes are one
    /// prefix. `commit.base` must be the cursor that lock was taken at.
    ///
    /// # Errors
    /// As [`Self::commit_decision`].
    pub(crate) async fn commit_decision_in(
        &self,
        locked: crate::store::LockedSpace,
        commit: &DecisionCommit<'_>,
    ) -> Result<DecisionAck, StoreError> {
        let space = locked.space();
        let envelope = &commit.decision.wire().envelope;
        if envelope.space_id != space {
            return Err(StoreError::WrongSpace);
        }
        // The lock already checked visibility and the governance fence
        // (`lock_spaces_at`); re-checking here would read the fence a second time
        // for no extra safety.
        let mut write = locked.into_write();
        write.require_cursor(commit.base)?;

        // The proposal the decision names must already be stored: a decision for a
        // proposal this Space does not hold is a decision about nothing, and the
        // modlog's own foreign key would say so less precisely.
        let proposal = decision_proposal(commit.decision)?;
        write
            .require_stored_kind(proposal, passband_proto::NodeKind::Proposal)
            .await?;

        let decision_seq = write.insert_node(commit.decision).await?;

        let naming_seq = match commit.execution {
            Some(execution) => {
                if execution.record().space_id != space {
                    return Err(StoreError::WrongSpace);
                }
                let mut allowance = Layer2Allowance::from_op(execution.record());
                let existing = write.topic_ids().await?;
                // The pre-execution graph, so a `Move` that consumes a carved
                // topic can prove the deletion is the move's own effect rather
                // than something the plan smuggled in. Read only for a `Move`,
                // which is the one op whose legal write set depends on the graph.
                if matches!(
                    execution.record().op,
                    passband_proto::NamingOpKind::Move { .. }
                ) {
                    let before = super::sync::load_state(&mut write.tx, space).await?;
                    allowance.consume(execution.record(), &before);
                }
                allowance.assert_justified(&commit.refs, &existing)?;
                allowance.assert_removals_consumed(&commit.refs)?;
                write.apply_refs(&commit.refs, &allowance).await?;
                let seq = write.next_seq().await?;
                write.naming_event(seq, execution).await?;
                Some(read_seq(seq)?)
            },
            None => {
                if !commit.refs.is_empty() {
                    return Err(StoreError::InvalidPlan(
                        "a decision with no execution carries no Layer 2 changes",
                    ));
                }
                None
            },
        };

        let modlog_seq = write.modlog_row(commit.modlog).await?;
        let cursor = crate::StreamCursor::new(write.cursor.epoch, modlog_seq);
        let governance_head = write.head();
        write.tx.commit().await?;
        Ok(DecisionAck {
            decision_seq: read_seq(decision_seq)?,
            naming_seq,
            modlog_seq,
            cursor,
            governance_head,
        })
    }
}

/// The proposal a stored decision node names.
fn decision_proposal(decision: &VerifiedNode<'_>) -> Result<NodeId, StoreError> {
    let payload = decision
        .wire()
        .payload
        .as_deref()
        .ok_or(StoreError::InvalidPlan("a decision must carry its payload"))?;
    match passband_proto::canonical_decode::<NodePayload>(payload) {
        Ok(NodePayload::ProposalDecision(payload)) => Ok(payload.proposal),
        _ => Err(StoreError::InvalidPlan(
            "decision payload is not a ProposalDecision",
        )),
    }
}

/// What one committed decision changed, for a caller that wants to announce it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionEffect {
    /// The proposal's status moved but no Layer 2 row did.
    StatusOnly(crate::proposals::ProposalStatus),
    /// The proposal's status moved and a naming action executed.
    Executed(crate::proposals::ProposalStatus),
}

impl From<&ProposalOutcome> for DecisionEffect {
    fn from(outcome: &ProposalOutcome) -> Self {
        if outcome.executed {
            Self::Executed(outcome.status)
        } else {
            Self::StatusOnly(outcome.status)
        }
    }
}

/// The Layer 2 rows a naming op would produce, derived by replaying it on a clone
/// of `before`.
///
/// The same diff a seed uses ([`RefChanges::diff`]), so a live execution and a
/// rebuilt one cannot disagree about what a signed op implies. An op that does not
/// apply is exactly the stale plan `REQ-AGT-02` names.
///
/// # Errors
/// The `RefusalCode` the op itself returned.
pub fn plan_execution(
    before: &SpaceState,
    op: &SignedNamingOp,
) -> Result<RefChanges, passband_proto::RefusalCode> {
    let mut after = before.clone();
    apply_op(&mut after, op)?;
    Ok(RefChanges::diff(before, &after))
}

/// Applies one naming op to a graph, through `passband_dag`'s public operations.
///
/// Replay uses the same functions, which is what makes "the plan a seeder computes"
/// and "the plan a live approval commits" one definition rather than two.
fn apply_op(
    graph: &mut SpaceState,
    op: &SignedNamingOp,
) -> Result<(), passband_proto::RefusalCode> {
    use passband_proto::NamingOpKind;
    let ctx = passband_dag::OpContext::new(op.actor, op.authored_at_ms);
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
        // A `CreateTopic` is a Post's companion, never a decision's execution; the
        // engine refuses it before reaching here.
        NamingOpKind::CreateTopic { .. } => Err(passband_proto::RefusalCode::DisconnectedRun),
    }
}

/// The topics a diff would insert, for a caller that has to say which one a
/// decision opened.
#[must_use]
pub fn opened_topics(before: &SpaceState, refs: &RefChanges) -> Vec<passband_proto::Topic> {
    refs.topics
        .iter()
        .filter(|(id, topic)| topic.is_some() && !before.topics.contains_key(id))
        .filter_map(|(_, topic)| topic.clone())
        .collect()
}
