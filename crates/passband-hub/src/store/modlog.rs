// SPDX-License-Identifier: AGPL-3.0-only

//! Persistence for the append-only modlog (see [`crate::modlog`]).

use passband_proto::{
    Decision, DelegationId, DelegationRef, NodeId, NodePayload, PrincipalId, SpaceId,
    canonical_decode,
};

use super::{HubStore, StoreError};
use crate::modlog::{ModlogDraft, ModlogEntry};

type Row = (
    i64,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    i16,
    Option<String>,
    Vec<u8>,
);

impl HubStore {
    /// Appends the row for one decision, returning its `applied_seq`.
    ///
    /// Both the Proposal and the decision node must already be stored in
    /// `space` with their payloads. The row is checked against what was
    /// signed: `signer` and `approver` are the node authors, `on_behalf_of`
    /// is the Proposal's, and `proposal`, `decision` and `plan_digest` are
    /// the decision's. A retry with the identical draft returns the original
    /// sequence; a different draft for the same decision is refused.
    // r[impl req-agt-04+2]
    pub async fn append_modlog(
        &self,
        space: SpaceId,
        draft: &ModlogDraft,
    ) -> Result<u64, StoreError> {
        let mut write = self.write_space(space).await?;
        // Plaintext summaries and notes must not land server-side for E2EE.
        write.require_visibility(false)?;
        let author = |kind: i16, node: NodeId| {
            sqlx::query_as::<_, (Vec<u8>, i64, Option<Vec<u8>>)>(
                "SELECT author_id, seq, payload_cbor FROM dag_nodes
                  WHERE space_id = $1 AND node_id = $2 AND kind = $3",
            )
            .bind(space.0.as_slice())
            .bind(node.0.to_vec())
            .bind(kind)
        };
        let (signer, _, proposal_cbor) = author(5, draft.proposal)
            .fetch_optional(&mut *write.tx)
            .await?
            .ok_or(StoreError::UnknownNode(draft.proposal))?;
        let (approver, seq, decision_cbor) = author(8, draft.decision_node)
            .fetch_optional(&mut *write.tx)
            .await?
            .ok_or(StoreError::UnknownNode(draft.decision_node))?;
        if signer != draft.signer.0 || approver != draft.approver.0 {
            return Err(StoreError::InvalidPlan(
                "modlog principals differ from the stored node authors",
            ));
        }
        // Stored payloads were verified against their envelopes on append.
        let (Some(proposal_cbor), Some(decision_cbor)) = (proposal_cbor, decision_cbor) else {
            return Err(StoreError::InvalidPlan(
                "a purged payload cannot vouch for a modlog row",
            ));
        };
        let (NodePayload::Proposal(proposal), NodePayload::ProposalDecision(decision)) = (
            canonical_decode::<NodePayload>(&proposal_cbor)?,
            canonical_decode::<NodePayload>(&decision_cbor)?,
        ) else {
            return Err(StoreError::InvalidRow("node payload kind"));
        };
        if proposal.on_behalf_of != draft.on_behalf_of
            || decision.proposal != draft.proposal
            || decision.decision != draft.decision
            || *decision.plan_digest != draft.plan_digest
        {
            return Err(StoreError::InvalidPlan(
                "modlog row differs from the signed proposal or decision",
            ));
        }
        let (kind, note) = decision_columns(&draft.decision);
        let existing: Option<Row> = sqlx::query_as(SELECT_ROW_BY_DECISION)
            .bind(space.0.as_slice())
            .bind(draft.decision_node.0.to_vec())
            .fetch_optional(&mut *write.tx)
            .await?;
        if let Some(row) = existing {
            let entry = entry_from_row(row)?;
            write.tx.commit().await?;
            return if draft_of(&entry) == *draft {
                Ok(entry.applied_seq)
            } else {
                Err(StoreError::InvalidPlan(
                    "decision already logged differently",
                ))
            };
        }
        sqlx::query(
            "INSERT INTO modlog (space_id, applied_seq, decision_node, proposal_id, signer_id,
                 on_behalf_of_id, on_behalf_of_cert, approver_id, decision, decision_note, plan_digest)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(space.0.as_slice())
        .bind(seq)
        .bind(draft.decision_node.0.to_vec())
        .bind(draft.proposal.0.to_vec())
        .bind(draft.signer.0.to_vec())
        .bind(draft.on_behalf_of.as_ref().map(|r| r.delegator.0.to_vec()))
        .bind(draft.on_behalf_of.as_ref().map(|r| r.cert_id.0.to_vec()))
        .bind(draft.approver.0.to_vec())
        .bind(kind)
        .bind(note)
        .bind(draft.plan_digest.to_vec())
        .execute(&mut *write.tx)
        .await?;
        write.tx.commit().await?;
        u64::try_from(seq).map_err(|_| StoreError::InvalidRow("stream seq"))
    }

    /// The space's log, oldest first.
    pub async fn modlog(&self, space: SpaceId) -> Result<Vec<ModlogEntry>, StoreError> {
        self.modlog_in(&self.pool, space).await
    }

    /// [`Self::modlog`] through the caller's transaction.
    ///
    /// The in-lock authority rebuild uses this: it must read the log it replays
    /// without taking a second pooled connection while the Space lock is held.
    ///
    /// # Errors
    /// A database failure, or an unrepresentable stored row.
    pub(super) async fn modlog_in<'c, E>(
        &self,
        executor: E,
        space: SpaceId,
    ) -> Result<Vec<ModlogEntry>, StoreError>
    where
        E: sqlx::PgExecutor<'c>,
    {
        let rows: Vec<Row> = sqlx::query_as(SELECT_ROWS)
            .bind(space.0.as_slice())
            .fetch_all(executor)
            .await?;
        rows.into_iter().map(entry_from_row).collect()
    }
}

const SELECT_ROWS: &str = "SELECT applied_seq, decision_node, on_behalf_of_id, on_behalf_of_cert,
        proposal_id, signer_id, approver_id, decision, decision_note, plan_digest
   FROM modlog WHERE space_id = $1 ORDER BY applied_seq";
const SELECT_ROW_BY_DECISION: &str =
    "SELECT applied_seq, decision_node, on_behalf_of_id, on_behalf_of_cert,
        proposal_id, signer_id, approver_id, decision, decision_note, plan_digest
   FROM modlog WHERE space_id = $1 AND decision_node = $2";

pub(super) fn decision_columns(decision: &Decision) -> (i16, Option<&str>) {
    match decision {
        Decision::Approve => (0, None),
        Decision::Dismiss => (1, None),
        Decision::Enacted { note } => (2, note.as_deref()),
    }
}

fn draft_of(entry: &ModlogEntry) -> ModlogDraft {
    ModlogDraft {
        signer: entry.signer,
        on_behalf_of: entry.on_behalf_of.clone(),
        approver: entry.approver,
        proposal: entry.proposal,
        decision_node: entry.decision_node,
        decision: entry.decision.clone(),
        plan_digest: entry.plan_digest,
    }
}

fn bytes32(bytes: Vec<u8>, what: &'static str) -> Result<[u8; 32], StoreError> {
    bytes.try_into().map_err(|_| StoreError::InvalidRow(what))
}

fn entry_from_row(row: Row) -> Result<ModlogEntry, StoreError> {
    let (seq, decision_node, delegator, cert, proposal, signer, approver, kind, note, digest) = row;
    let on_behalf_of = match (delegator, cert) {
        (Some(delegator), Some(cert)) => Some(DelegationRef {
            cert_id: DelegationId::from_bytes(bytes32(cert, "delegation cert")?),
            delegator: PrincipalId(bytes32(delegator, "delegator")?),
        }),
        (None, None) => None,
        _ => return Err(StoreError::InvalidRow("on_behalf_of")),
    };
    let decision = match kind {
        0 => Decision::Approve,
        1 => Decision::Dismiss,
        2 => Decision::Enacted { note },
        _ => return Err(StoreError::InvalidRow("decision")),
    };
    Ok(ModlogEntry {
        signer: PrincipalId(bytes32(signer, "signer")?),
        on_behalf_of,
        approver: PrincipalId(bytes32(approver, "approver")?),
        proposal: NodeId(bytes32(proposal, "proposal")?),
        decision_node: NodeId(bytes32(decision_node, "decision node")?),
        decision,
        plan_digest: bytes32(digest, "plan digest")?,
        applied_seq: u64::try_from(seq).map_err(|_| StoreError::InvalidRow("stream seq"))?,
    })
}
