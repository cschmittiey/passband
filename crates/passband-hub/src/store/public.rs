// SPDX-License-Identifier: AGPL-3.0-only

use minicbor::Decoder;
use passband_proto::{
    DecodeError, EditPayload, Node, NodeId, NodeKind, NodePayload, SpaceId, WireNode,
    canonical_cbor, canonical_decode, decode_node, decode_wire_node, node_id_from_signed_bytes,
};

use crate::StreamCursor;
use crate::modlog::ModlogDraft;

use super::modlog::decision_columns;
use super::{
    EventKind, HubStore, PostPlan, SignatureVerifier, SpaceWrite, StoreError, id_from_row,
    read_seq, timestamp,
};

/// Canonical signed node bound to the original envelope bytes. The ordinary
/// `WireNode` value alone cannot be persisted without re-encoding the envelope.
pub struct VerifiedNode<'a> {
    wire: WireNode,
    envelope_cbor: &'a [u8],
    node_id: NodeId,
    search_text: Option<String>,
}

impl<'a> VerifiedNode<'a> {
    /// Parses the received wire node, checks its payload commitment and kind,
    /// and verifies its signature against the caller's trusted key resolver.
    pub fn verify(
        wire_cbor: &'a [u8],
        verifier: &impl SignatureVerifier,
    ) -> Result<Self, StoreError> {
        let wire = decode_wire_node(wire_cbor)?;
        let mut decoder = Decoder::new(wire_cbor);
        decoder.array().map_err(DecodeError::from)?;
        let start = decoder.position();
        decoder.skip().map_err(DecodeError::from)?;
        let envelope_cbor = &wire_cbor[start..decoder.position()];
        let node_id = node_id_from_signed_bytes(envelope_cbor)?;
        let node = &wire.envelope;
        if !verifier.verify(
            node.author,
            node.device_seq,
            b"passband:v1:node",
            &node_id.0,
            &node.signature,
        ) {
            return Err(StoreError::UnverifiedSignature);
        }
        let search_text = wire
            .payload
            .as_deref()
            .map(|bytes| {
                let payload = canonical_decode::<NodePayload>(bytes)?;
                if node.kind != payload.kind() {
                    return Err(DecodeError::KindMismatch {
                        envelope: node.kind,
                        payload: payload.kind(),
                    });
                }
                let text = match payload {
                    NodePayload::Message(m) | NodePayload::Edit(EditPayload::Message(m)) => {
                        Some(m.body)
                    },
                    NodePayload::Post(p) | NodePayload::Edit(EditPayload::Post(p)) => {
                        Some(format!("{} {}", p.title, p.body))
                    },
                    _ => None,
                };
                // PostgreSQL's text type cannot represent NUL, but the signed body
                // can. Strip it only from the derived search vector input.
                Ok(text.map(|text| text.replace('\0', " ")))
            })
            .transpose()?
            .flatten();
        Ok(Self {
            wire,
            envelope_cbor,
            node_id,
            search_text,
        })
    }

    /// Decoded view for admission/authorization before append.
    pub fn wire(&self) -> &WireNode {
        &self.wire
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendAck {
    pub node_id: NodeId,
    pub seq: u64,
    pub deduplicated: bool,
    /// The governance head this Hub believed current when it wrote, so a
    /// client can refuse an ack from a deposed Hub (RFC 003 §1.3,
    /// `REQ-SYN-09`). `None` before any head is recorded.
    pub governance_head: Option<NodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredNode {
    pub node_id: NodeId,
    pub seq: u64,
    pub envelope: Node,
    /// Forward or verify these bytes; do not re-encode `envelope`.
    pub envelope_cbor: Vec<u8>,
    pub payload: Option<Vec<u8>>,
    pub payload_purged: bool,
}

/// The caller's policy decision. Purge does not retain an audit body or
/// allocate a new event; a signed Redact, when present, is its own DAG node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PurgeReason {
    Retention,
    LegalTakedown,
    Redaction,
}

impl HubStore {
    /// Appends a verified Layer 1 record without modifying materialized topic
    /// refs. For a live Post use [`Self::append_post`] instead.
    pub async fn append_node(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
    ) -> Result<AppendAck, StoreError> {
        self.append_signed(space, verified, None, None).await
    }

    /// Appends a verified Layer 1 node that must commit against `base`.
    ///
    /// The governance paths use this: a `Proposal` or a `Vote` is admitted against
    /// the authority of one stream prefix, and appending it after a concurrent
    /// writer moved the cursor would commit it against another. The check is
    /// unconditional here — unlike [`Self::append_post`], where the cursor rides on
    /// the `PostPlan` — because a governance node carries no plan to hang it on.
    ///
    /// # Errors
    /// [`StoreError::StalePlan`] when the Space moved since `base` was read, plus
    /// every error [`Self::append_node`] returns.
    pub async fn append_node_at(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        base: StreamCursor,
    ) -> Result<AppendAck, StoreError> {
        self.append_signed(space, verified, None, Some(base)).await
    }

    /// Persists a live Post and the caller's admitted Layer 2 changes under
    /// the same lock. If this opens a topic, the signed CreateTopic is the
    /// next event in the same transaction; the ack identifies the node event.
    pub async fn append_post(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        plan: PostPlan<'_>,
    ) -> Result<AppendAck, StoreError> {
        self.append_signed(space, verified, Some(plan), None).await
    }

    async fn append_signed(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        plan: Option<PostPlan<'_>>,
        base: Option<StreamCursor>,
    ) -> Result<AppendAck, StoreError> {
        let node = &verified.wire.envelope;
        if node.space_id != space {
            return Err(StoreError::WrongSpace);
        }
        let mut write = self.write_space(space).await?;
        // r[impl req-cry-06]
        write.require_visibility(false)?;
        // r[impl req-syn-09]
        write.require_active().await?;
        if let Some(ack) = write.stored_node(verified).await? {
            write.tx.commit().await?;
            return Ok(ack);
        }

        if let Some(plan) = plan {
            write.require_cursor(plan.base)?;
        }
        // A governance append names the prefix it was admitted against directly.
        // `plan` and `base` are mutually exclusive by construction (a Post carries
        // its base inside the plan; a governance node has no plan), and this check
        // is what makes the two arrive at the same guarantee.
        if let Some(base) = base {
            write.require_cursor(base)?;
        }
        let ack = write.insert_post(verified, plan).await?;
        write.tx.commit().await?;
        Ok(ack)
    }

    /// Reads a single page of public DAG nodes from the shared Space sequence.
    /// Naming and MLS events are not returned by this node-only query.
    pub async fn nodes_since(
        &self,
        space: SpaceId,
        after_seq: u64,
        limit: u32,
    ) -> Result<Vec<StoredNode>, StoreError> {
        let Ok(after_seq) = i64::try_from(after_seq) else {
            return Ok(Vec::new());
        };
        let rows = sqlx::query_as::<_, NodeRow>(
            "SELECT node_id, seq, envelope_cbor, payload_cbor, payload_purged
             FROM dag_nodes WHERE space_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
        )
        .bind(space.0.as_slice())
        .bind(after_seq)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(NodeRow::into_stored).collect()
    }

    /// Drops a payload and its derived search vector, retaining the original
    /// signed envelope and immutable graph/ref data. The caller authorizes the
    /// purge. Object GC and physical database/backup retention are separate.
    // r[impl req-dag-12]
    pub async fn purge_payload(
        &self,
        node_id: NodeId,
        _reason: PurgeReason,
    ) -> Result<(), StoreError> {
        // Node-to-space association is immutable; resolve it before taking the
        // space lock, then match both keys in the transaction.
        let bytes: Vec<u8> =
            sqlx::query_scalar("SELECT space_id FROM dag_nodes WHERE node_id = $1")
                .bind(node_id.0.as_slice())
                .fetch_optional(&self.pool)
                .await?
                .ok_or(StoreError::UnknownNode(node_id))?;
        let space = SpaceId(
            bytes
                .try_into()
                .map_err(|_| StoreError::InvalidRow("space ID"))?,
        );
        let mut write = self.write_space(space).await?;
        write.require_visibility(false)?;
        let result = sqlx::query(
            "UPDATE dag_nodes SET payload_cbor = NULL, payload_purged = TRUE, search_tsv = NULL
             WHERE node_id = $1 AND space_id = $2",
        )
        .bind(node_id.0.as_slice())
        .bind(space.0.as_slice())
        .execute(&mut *write.tx)
        .await?;
        if result.rows_affected() != 1 {
            return Err(StoreError::UnknownNode(node_id));
        }
        write.tx.commit().await?;
        Ok(())
    }
}

impl SpaceWrite {
    /// The ack a node already stored under its `(author, client_nonce)` gets, or
    /// `None` for a new one. Backfills a payload the first copy lacked.
    ///
    /// # Errors
    /// [`StoreError::NonceReuse`] when the nonce belongs to a different node, or a
    /// database failure.
    pub(super) async fn stored_node(
        &mut self,
        verified: &VerifiedNode<'_>,
    ) -> Result<Option<AppendAck>, StoreError> {
        let node = &verified.wire.envelope;
        let head = self.head();
        let existing: Option<StoredNonceRow> = sqlx::query_as(
            "SELECT node_id, seq, payload_cbor, payload_purged
             FROM dag_nodes WHERE space_id = $1 AND author_id = $2 AND client_nonce = $3",
        )
        .bind(self.id.0.as_slice())
        .bind(node.author.0.as_slice())
        .bind(node.client_nonce.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?;
        // r[impl req-syn-01]
        // r[impl req-syn-07]
        if let Some((id, seq, stored_payload, purged)) = existing {
            let existing = id_from_row(id)?;
            if existing != verified.node_id {
                return Err(StoreError::NonceReuse { existing });
            }
            // Cross-push payload backfill (RFC 003 §3.1 `payload_purged`): a
            // header-only copy can land first (a delta stream sends `None` for a
            // purged payload, and a HealPush may carry the envelope before its
            // body), and then the real copy arrives later. An explicitly purged
            // row stays purged — that is a Hub decision, not a gap to fill — so
            // only a row with `payload_purged = FALSE` and no stored body is
            // backfilled, and only from a copy whose body verifies against the
            // envelope's own commitment (checked by `VerifiedNode::verify`).
            if stored_payload.is_none()
                && !purged
                && let Some(payload) = verified.wire.payload.as_deref()
            {
                sqlx::query(
                    "UPDATE dag_nodes SET payload_cbor = $3,
                        search_tsv = to_tsvector('simple', $4)
                     WHERE node_id = $1 AND space_id = $2 AND payload_purged = FALSE",
                )
                .bind(verified.node_id.0.as_slice())
                .bind(self.id.0.as_slice())
                .bind(payload)
                .bind(verified.search_text.as_deref())
                .execute(&mut *self.tx)
                .await?;
            }
            return Ok(Some(AppendAck {
                node_id: existing,
                seq: read_seq(seq)?,
                deduplicated: true,
                governance_head: head,
            }));
        }
        Ok(None)
    }

    /// Stores a new node, then the Layer 2 rows `plan` derived for it.
    pub(super) async fn insert_post(
        &mut self,
        verified: &VerifiedNode<'_>,
        plan: Option<PostPlan<'_>>,
    ) -> Result<AppendAck, StoreError> {
        let seq = self.insert_node(verified).await?;
        if let Some(plan) = plan {
            self.apply_post_refs(plan, verified).await?;
        }
        Ok(AppendAck {
            node_id: verified.node_id,
            seq: read_seq(seq)?,
            deduplicated: false,
            governance_head: self.head(),
        })
    }
}

/// The idempotency lookup: the row an existing `(author, client_nonce)` holds.
/// `payload_purged` matters because a purged row must not be backfilled.
type StoredNonceRow = (Vec<u8>, i64, Option<Vec<u8>>, bool);

#[derive(sqlx::FromRow)]
struct NodeRow {
    node_id: Vec<u8>,
    seq: i64,
    envelope_cbor: Vec<u8>,
    payload_cbor: Option<Vec<u8>>,
    payload_purged: bool,
}

impl NodeRow {
    fn into_stored(self) -> Result<StoredNode, StoreError> {
        Ok(StoredNode {
            node_id: id_from_row(self.node_id)?,
            seq: read_seq(self.seq)?,
            envelope: decode_node(&self.envelope_cbor)?,
            envelope_cbor: self.envelope_cbor,
            payload: self.payload_cbor,
            payload_purged: self.payload_purged,
        })
    }
}

impl SpaceWrite {
    /// Refuses unless `node` is stored in this Space with `kind`.
    ///
    /// Used by the decision path, where the object a write names has to be
    /// present before the write means anything: a decision about a proposal the
    /// Space does not hold is a decision about nothing.
    pub(super) async fn require_stored_kind(
        &mut self,
        node: NodeId,
        kind: NodeKind,
    ) -> Result<(), StoreError> {
        let found: Option<i16> = sqlx::query_scalar(
            "SELECT kind FROM dag_nodes WHERE space_id = $1 AND node_id = $2 AND target_id IS NULL",
        )
        .bind(self.id.0.as_slice())
        .bind(node.0.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?;
        match found {
            Some(found) if found == kind as i16 => Ok(()),
            _ => Err(StoreError::UnknownNode(node)),
        }
    }

    /// Appends one modlog row inside the caller's transaction.
    ///
    /// The checks are the same ones [`HubStore::append_modlog`] makes, and for the
    /// same reason: every column of the row has to be readable from the stored,
    /// signed nodes, so a writer cannot record someone else's name. They are here
    /// as well because the decision path commits the row in the same transaction as
    /// the decision node, where the standalone entry point cannot reach.
    ///
    /// Returns the row's `applied_seq`.
    pub(super) async fn modlog_row(&mut self, draft: &ModlogDraft) -> Result<u64, StoreError> {
        let (signer, _, proposal_cbor) = self
            .modlog_author(draft.proposal, passband_proto::NodeKind::Proposal)
            .await?
            .ok_or(StoreError::UnknownNode(draft.proposal))?;
        let (approver, seq, decision_cbor) = self
            .modlog_author(
                draft.decision_node,
                passband_proto::NodeKind::ProposalDecision,
            )
            .await?
            .ok_or(StoreError::UnknownNode(draft.decision_node))?;
        if signer != draft.signer.0 || approver != draft.approver.0 {
            return Err(StoreError::InvalidPlan(
                "modlog principals differ from the stored node authors",
            ));
        }
        // A purged payload cannot vouch for a row: the bytes that justified it are
        // gone, so the row would assert provenance nothing can check.
        let (Some(proposal_cbor), Some(decision_cbor)) = (proposal_cbor, decision_cbor) else {
            return Err(StoreError::InvalidPlan(
                "a purged payload cannot vouch for a modlog row",
            ));
        };
        let (NodePayload::Proposal(proposal), NodePayload::ProposalDecision(decision)) = (
            passband_proto::canonical_decode::<NodePayload>(&proposal_cbor)?,
            passband_proto::canonical_decode::<NodePayload>(&decision_cbor)?,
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
        let existing: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT applied_seq, decision_node FROM modlog
             WHERE space_id = $1 AND decision_node = $2",
        )
        .bind(self.id.0.as_slice())
        .bind(draft.decision_node.0.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?;
        // A decision is logged once. A second write for the same decision node is a
        // retry, so the row it already has is the answer.
        if let Some((applied, _)) = existing {
            return read_seq(applied);
        }
        sqlx::query(
            "INSERT INTO modlog (space_id, applied_seq, decision_node, proposal_id, signer_id,
                 on_behalf_of_id, on_behalf_of_cert, approver_id, decision, decision_note, plan_digest)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(draft.decision_node.0.as_slice())
        .bind(draft.proposal.0.as_slice())
        .bind(draft.signer.0.as_slice())
        .bind(draft.on_behalf_of.as_ref().map(|r| r.delegator.0.as_slice()))
        .bind(draft.on_behalf_of.as_ref().map(|r| r.cert_id.0.as_slice()))
        .bind(draft.approver.0.as_slice())
        .bind(kind)
        .bind(note)
        .bind(draft.plan_digest.as_slice())
        .execute(&mut *self.tx)
        .await?;
        read_seq(seq)
    }

    /// The author, stream position and payload of one stored node of `kind`.
    async fn modlog_author(
        &mut self,
        node: NodeId,
        kind: passband_proto::NodeKind,
    ) -> Result<Option<(Vec<u8>, i64, Option<Vec<u8>>)>, StoreError> {
        Ok(sqlx::query_as::<_, (Vec<u8>, i64, Option<Vec<u8>>)>(
            "SELECT author_id, seq, payload_cbor FROM dag_nodes
              WHERE space_id = $1 AND node_id = $2 AND kind = $3",
        )
        .bind(self.id.0.as_slice())
        .bind(node.0.as_slice())
        .bind(kind as i16)
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    /// Appends one verified node as a new event, returning its sequence.
    ///
    /// Split out of `append_signed` so a write that has to commit several
    /// objects together — a live decision plus the approver's naming op, for
    /// instance — can build one transaction out of the same primitives instead
    /// of a second copy of this SQL. Every check here is scoped to the node
    /// itself: parent/target existence, the payload range, the timestamp range.
    /// Policy (visibility, fence, cursor, nonce) stays with the caller, which is
    /// the only place that knows what else the write is committing.
    pub(super) async fn insert_node(
        &mut self,
        verified: &VerifiedNode<'_>,
    ) -> Result<i64, StoreError> {
        let node = &verified.wire.envelope;
        let seq = self.next_seq().await?;
        // r[related req-eco-09] Both signed tiers store vectors. An eventual
        // search API must apply read/membership scope before it ranks hits.
        let new_search = verified.search_text.as_deref();
        // r[related req-dag-09] This initial store supports same-space edges.
        // Fork-ancestor edges require a verified lineage store, not a lookup
        // in arbitrary Spaces. Full Post admission belongs to the caller.
        for parent in &node.parents {
            self.check_reference(*parent, false).await?;
        }
        if let Some(target) = node.target {
            self.check_reference(target, node.kind == NodeKind::Vote)
                .await?;
        }
        sqlx::query(
            "INSERT INTO dag_nodes (node_id, space_id, author_id, device_seq, kind, target_id, authored_at, seq,
             client_nonce, envelope_cbor, payload_cbor, search_tsv)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, to_tsvector('simple', $12))",
        )
        .bind(verified.node_id.0.as_slice())
        .bind(self.id.0.as_slice())
        .bind(node.author.0.as_slice())
        .bind(i32::from_ne_bytes(node.device_seq.to_ne_bytes()))
        .bind(node.kind as i16)
        .bind(node.target.as_ref().map(|id| id.0.as_slice()))
        .bind(timestamp(node.authored_at_ms)?)
        .bind(seq)
        .bind(node.client_nonce.as_slice())
        .bind(verified.envelope_cbor)
        .bind(verified.wire.payload.as_deref())
        .bind(new_search)
        .execute(&mut *self.tx)
        .await?;

        if !node.parents.is_empty() {
            let parents = node
                .parents
                .iter()
                .map(|id| id.0.to_vec())
                .collect::<Vec<_>>();
            sqlx::query(
                "INSERT INTO dag_edges (child_id, parent_id, ord)
                 SELECT $1, parent_id, (ord - 1)::smallint FROM unnest($2::bytea[]) WITH ORDINALITY AS p(parent_id, ord)",
            )
            .bind(verified.node_id.0.as_slice())
            .bind(parents)
            .execute(&mut *self.tx)
            .await?;
        }

        // Event replay resolves the node by reference, so a purge does not
        // leave its old payload behind in a second table.
        self.event(seq, EventKind::Node, &canonical_cbor(&verified.node_id))
            .await?;
        Ok(seq)
    }

    pub(super) async fn check_reference(
        &mut self,
        id: NodeId,
        proposal_only: bool,
    ) -> Result<(), StoreError> {
        let kind: Option<i16> = sqlx::query_scalar(
            "SELECT kind FROM dag_nodes WHERE node_id = $1 AND space_id = $2 AND target_id IS NULL",
        )
        .bind(id.0.as_slice())
        .bind(self.id.0.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?;
        match kind {
            Some(kind) if !proposal_only || kind == NodeKind::Proposal as i16 => Ok(()),
            _ => Err(StoreError::UnknownNode(id)),
        }
    }
}
