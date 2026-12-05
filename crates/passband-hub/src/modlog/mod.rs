// SPDX-License-Identifier: AGPL-3.0-only

//! The append-only moderation log (RFC 005 §4, `REQ-AGT-04`).
//!
//! Every decided Proposal leaves exactly one row carrying the three
//! principals a reader needs: `signer` (the Proposal's `Node.author`),
//! `on_behalf_of` (the represented delegator and the certificate, when
//! delegated) and `approver` (the `ProposalDecision`'s `Node.author`).
//!
//! The row is keyed on the stream sequence at which the decision node was
//! admitted, and the database itself checks that `signer` and `approver`
//! are the authors of the stored nodes, so a writer cannot record someone
//! else's name. A trigger refuses `UPDATE`, `DELETE` and `TRUNCATE`. The
//! writer is [`crate::store::HubStore::append_modlog`].

use passband_proto::{Decision, DelegationRef, NodeId, PrincipalId, ProposalId};

/// A decision's log row before it has a stream position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModlogDraft {
    /// `Node.author` of the Proposal.
    pub signer: PrincipalId,
    pub on_behalf_of: Option<DelegationRef>,
    /// `Node.author` of the `ProposalDecision`.
    pub approver: PrincipalId,
    pub proposal: ProposalId,
    pub decision_node: NodeId,
    pub decision: Decision,
    pub plan_digest: [u8; 32],
}

/// A persisted log row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModlogEntry {
    pub signer: PrincipalId,
    pub on_behalf_of: Option<DelegationRef>,
    pub approver: PrincipalId,
    pub proposal: ProposalId,
    pub decision_node: NodeId,
    pub decision: Decision,
    pub plan_digest: [u8; 32],
    /// Stream sequence of the decision node.
    pub applied_seq: u64,
}
