// SPDX-License-Identifier: AGPL-3.0-only

//! Governance head storage and the write-side fence (RFC 003 §1.3,
//! `REQ-SYN-09`).
//!
//! `spaces.governance_head` holds the `NodeId` of the newest verified
//! governance node. A registered genesis lives in `governance_nodes`, not
//! `dag_nodes`. The fence and quorum read the same signed payload whether
//! the head lives in the chain or the DAG.
//!
//! The fence is checked **inside the Space write lock**, after the head row is
//! read in the same transaction, so a head that arrives while a client is
//! connected still refuses the next write. Checking an earlier read would let a
//! write slip through between the read and the commit.

use passband_proto::{
    GovernanceApproval, NodeId, NodeKind, NodePayload, SpaceId, WireNode, canonical_cbor,
    canonical_decode, decode_wire_node, node_id,
};

use crate::governance::{FenceDenial, GovernanceHead};
use crate::store::{HubStore, SpaceWrite, StoreError, id_from_row};

/// One node of a Space's governance chain and the detached steward approvals
/// consenting to it (RFC 002 §4).
///
/// The chain starts at the genesis governance node — which lives in the
/// all-zero sentinel Space and whose `NodeId` *is* the Space's identity
/// (`REQ-CRY-12`) — and walks forward through in-Space successors, each
/// parented on the one it supersedes. `approvals` are the `GovernanceApproval`
/// records that reached quorum for this node; the reader counts them itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceChainNode {
    /// The exact signed `WireNode` bytes, as the steward signed them.
    pub wire: WireNode,
    /// Detached steward approvals consenting to [`Self::wire`]'s `NodeId`.
    pub approvals: Vec<GovernanceApproval>,
}

impl HubStore {
    /// The governance head this Hub currently believes, with the Active Hub
    /// URLs the signed payload names. `None` before any governance node has
    /// been recorded (a Space whose genesis has not been verified yet).
    pub async fn governance_head(
        &self,
        space: SpaceId,
    ) -> Result<Option<GovernanceHead>, StoreError> {
        // Two nested `Option`s on purpose: `fetch_optional` is "no such Space"
        // and the inner one is "a Space with no head yet". Collapsing them would
        // turn an unknown Space into an empty head, and a NULL column into a
        // decode error.
        let head: Option<Vec<u8>> = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT governance_head FROM spaces WHERE space_id = $1",
        )
        .bind(space.0.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::UnknownSpace(space))?;
        let Some(head) = head else {
            return Ok(None);
        };
        let node_id = id_from_row(head)?;
        let mut conn = self.pool.acquire().await?;
        let payload = head_payload(&mut conn, space, node_id).await?;
        Ok(Some(GovernanceHead::new(
            node_id,
            active_hubs(payload.as_deref())?,
        )))
    }

    /// Records `head` as the newest verified governance node for the Space.
    ///
    /// The caller owns head verification (the governance chain is RFC 002 §4);
    /// this only stores the pointer. Re-recording the current head is a no-op,
    /// so a replayed governance frame cannot thrash the row.
    // r[impl req-syn-09]
    pub async fn set_governance_head(
        &self,
        space: SpaceId,
        head: NodeId,
    ) -> Result<(), StoreError> {
        let node: Option<(i16, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT kind, payload_cbor FROM dag_nodes WHERE node_id = $1 AND space_id = $2",
        )
        .bind(head.0.as_slice())
        .bind(space.0.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        match node {
            Some((kind, Some(payload))) if kind == NodeKind::Governance as i16 => {
                // Decoding here keeps a malformed payload out of the head row,
                // where every later write would pay for it.
                active_hubs(Some(&payload))?;
            },
            Some((kind, _)) if kind == NodeKind::Governance as i16 => {
                return Err(StoreError::InvalidRow(
                    "governance head carries no payload to read Active Hubs from",
                ));
            },
            Some(_) => {
                return Err(StoreError::InvalidRow(
                    "governance head is not a Governance node",
                ));
            },
            None => {
                // A head that lives in the stored governance chain (the chain is
                // kept apart from `dag_nodes` because its genesis is in the
                // sentinel Space and successors parent on it) is a valid head
                // too. Validate its payload the same way.
                let wire: Option<Vec<u8>> = sqlx::query_scalar(
                    "SELECT wire_cbor FROM governance_nodes WHERE node_id = $1 AND space_id = $2",
                )
                .bind(head.0.as_slice())
                .bind(space.0.as_slice())
                .fetch_optional(&self.pool)
                .await?;
                let Some(wire) = wire else {
                    return Err(StoreError::UnknownNode(head));
                };
                let node = decode_wire_node(&wire)?;
                if node.envelope.kind != NodeKind::Governance {
                    return Err(StoreError::InvalidRow(
                        "governance head is not a Governance node",
                    ));
                }
                match node.payload.as_deref() {
                    Some(payload) => {
                        active_hubs(Some(payload))?;
                    },
                    None => {
                        return Err(StoreError::InvalidRow(
                            "governance head carries no payload to read Active Hubs from",
                        ));
                    },
                }
            },
        }
        let mut write = self.write_space(space).await?;
        sqlx::query("UPDATE spaces SET governance_head = $2 WHERE space_id = $1")
            .bind(space.0.as_slice())
            .bind(head.0.as_slice())
            .execute(&mut *write.tx)
            .await?;
        write.tx.commit().await?;
        Ok(())
    }

    /// Stores `nodes` as `space`'s governance chain, genesis first, with each
    /// node's detached steward approvals.
    ///
    /// Storage only: the caller owns chain verification (RFC 002 §4). The
    /// `WireNode` bytes are stored verbatim so a verifier reads exactly what
    /// was signed (`REQ-WIRE-02`), and re-storing a node updates its approvals
    /// in place — a seed that later collects more consents rewrites the same
    /// chain position rather than appending a second copy.
    ///
    /// # Errors
    /// Unknown Space, an E2EE Space, a deposed Hub, or a database failure.
    pub async fn store_governance_chain(
        &self,
        space: SpaceId,
        nodes: &[GovernanceChainNode],
    ) -> Result<(), StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(false)?;
        write.require_active().await?;
        for (index, node) in nodes.iter().enumerate() {
            let id = node_id(&node.wire.envelope);
            let seq = i64::try_from(index).map_err(|_| StoreError::InvalidRow("chain seq"))?;
            let approvals = canonical_cbor(&node.approvals);
            sqlx::query(
                "INSERT INTO governance_nodes
                    (space_id, node_id, seq, wire_cbor, approvals_cbor)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (space_id, node_id) DO UPDATE SET
                    seq = EXCLUDED.seq,
                    wire_cbor = EXCLUDED.wire_cbor,
                    approvals_cbor = EXCLUDED.approvals_cbor",
            )
            .bind(space.0.as_slice())
            .bind(id.0.as_slice())
            .bind(seq)
            .bind(canonical_cbor(&node.wire))
            .bind(approvals)
            .execute(&mut *write.tx)
            .await?;
        }
        write.tx.commit().await?;
        Ok(())
    }

    /// Commits `nodes` as `space`'s governance chain and installs `head`, all
    /// under one Space write lock and one transaction.
    ///
    /// The stored-prefix check, the chain write and the head-pointer update are
    /// atomic: a failure part-way can never leave a chain stored without its
    /// head, and two concurrent extending imports serialize so a longer chain
    /// cannot carry a regressed head. Replaying an older or identical prefix
    /// never truncates the chain or rolls the head back (`REQ-SYN-09`). An
    /// identical chain whose head pointer is missing or lags inside the chain
    /// gets its chain-derived `head` installed, so an ordinary retry repairs
    /// that state.
    ///
    /// Storage only: the caller owns chain verification (RFC 002 §4).
    ///
    /// # Errors
    /// Unknown Space, an E2EE Space, a deposed Hub, or a database failure.
    pub async fn commit_governance_chain(
        &self,
        space: SpaceId,
        nodes: &[GovernanceChainNode],
        head: Option<NodeId>,
    ) -> Result<(), StoreError> {
        let mut write = self.write_space(space).await?;
        Self::apply_governance_chain(&mut write, nodes, head).await?;
        write.tx.commit().await?;
        Ok(())
    }

    pub(super) async fn apply_governance_chain(
        write: &mut SpaceWrite,
        nodes: &[GovernanceChainNode],
        head: Option<NodeId>,
    ) -> Result<(), StoreError> {
        let space = write.id;
        write.require_visibility(false)?;
        write.require_active().await?;
        let stored: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT node_id FROM governance_nodes WHERE space_id = $1 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .fetch_all(&mut *write.tx)
        .await?;
        let stored_ids: Vec<NodeId> = stored
            .into_iter()
            .map(id_from_row)
            .collect::<Result<_, _>>()?;
        let accepted_ids: Vec<NodeId> = nodes
            .iter()
            .map(|node| node_id(&node.wire.envelope))
            .collect();
        let extends = accepted_ids.len() > stored_ids.len()
            && accepted_ids.get(..stored_ids.len()) == Some(stored_ids.as_slice());
        let recover_head = accepted_ids == stored_ids
            && head.is_some()
            && head != write.head()
            && write
                .head()
                .is_none_or(|current| accepted_ids.contains(&current));
        if !extends && !recover_head {
            return Ok(());
        }
        if extends {
            for (index, node) in nodes.iter().enumerate() {
                let id = node_id(&node.wire.envelope);
                let seq = i64::try_from(index).map_err(|_| StoreError::InvalidRow("chain seq"))?;
                let approvals = canonical_cbor(&node.approvals);
                sqlx::query(
                    "INSERT INTO governance_nodes
                        (space_id, node_id, seq, wire_cbor, approvals_cbor)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (space_id, node_id) DO UPDATE SET
                        seq = EXCLUDED.seq,
                        wire_cbor = EXCLUDED.wire_cbor,
                        approvals_cbor = EXCLUDED.approvals_cbor",
                )
                .bind(space.0.as_slice())
                .bind(id.0.as_slice())
                .bind(seq)
                .bind(canonical_cbor(&node.wire))
                .bind(approvals)
                .execute(&mut *write.tx)
                .await?;
            }
        }
        if let Some(head) = head {
            sqlx::query("UPDATE spaces SET governance_head = $2 WHERE space_id = $1")
                .bind(space.0.as_slice())
                .bind(head.0.as_slice())
                .execute(&mut *write.tx)
                .await?;
        }
        Ok(())
    }

    /// This Space's stored governance chain, genesis first. Empty when no chain
    /// has been stored.
    ///
    /// # Errors
    /// A stored atom that will not decode, or a database failure.
    pub async fn governance_chain(
        &self,
        space: SpaceId,
    ) -> Result<Vec<GovernanceChainNode>, StoreError> {
        Self::read_governance(&mut *self.pool.acquire().await?, space).await
    }

    pub(super) async fn read_governance(
        conn: &mut sqlx::PgConnection,
        space: SpaceId,
    ) -> Result<Vec<GovernanceChainNode>, StoreError> {
        let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT wire_cbor, approvals_cbor FROM governance_nodes
             WHERE space_id = $1 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .fetch_all(conn)
        .await?;
        rows.into_iter()
            .map(|(wire, approvals)| {
                Ok(GovernanceChainNode {
                    wire: decode_wire_node(&wire)?,
                    approvals: canonical_decode(&approvals)?,
                })
            })
            .collect()
    }

    /// A governance-chain node's exact stored `WireNode` bytes and the Space
    /// whose chain it belongs to, or `None` when `node` is not a governance
    /// node this Hub holds.
    ///
    /// Governance nodes are stored apart from `dag_nodes` (the genesis lives in
    /// the sentinel Space and successors cannot link to it through `dag_edges`),
    /// so a reader that wants to verify `/policy`'s chain needs this path to
    /// fetch the signed bytes.
    ///
    /// # Errors
    /// A database failure.
    pub async fn governance_node_wire(
        &self,
        node: NodeId,
    ) -> Result<Option<(SpaceId, Vec<u8>)>, StoreError> {
        let row: Option<(Vec<u8>, Vec<u8>)> =
            sqlx::query_as("SELECT space_id, wire_cbor FROM governance_nodes WHERE node_id = $1")
                .bind(node.0.as_slice())
                .fetch_optional(&self.pool)
                .await?;
        let Some((space, wire)) = row else {
            return Ok(None);
        };
        let space = SpaceId(
            space
                .try_into()
                .map_err(|_| StoreError::InvalidRow("governance chain space ID"))?,
        );
        Ok(Some((space, wire)))
    }

    /// A governance-chain node's canonical envelope bytes and the Space whose
    /// chain it belongs to, for the header-only `/envelope` URL.
    ///
    /// # Errors
    /// A stored atom that will not decode, or a database failure.
    pub async fn governance_node_envelope(
        &self,
        node: NodeId,
    ) -> Result<Option<(SpaceId, Vec<u8>)>, StoreError> {
        let Some((space, wire)) = self.governance_node_wire(node).await? else {
            return Ok(None);
        };
        let wire = decode_wire_node(&wire)?;
        Ok(Some((space, canonical_cbor(&wire.envelope))))
    }
}

impl SpaceWrite {
    /// The head as read under this transaction's lock.
    pub(super) const fn head(&self) -> Option<NodeId> {
        self.governance_head
    }

    /// Refuses the write if the head at write time does not name this Hub.
    ///
    /// `self_url` is this Hub's own configured URL (see
    /// [`HubStore::with_url`]). Without one the Hub cannot decide it has been
    /// deposed, so it only reports the head — a local or single-Hub
    /// deployment, not a bypass.
    // r[impl req-syn-09]
    pub(super) async fn require_active(&mut self) -> Result<(), StoreError> {
        let (Some(head), Some(self_url)) = (self.governance_head, self.self_url.as_deref()) else {
            return Ok(());
        };
        let payload = head_payload(&mut self.tx, self.id, head).await?;
        let head = GovernanceHead::new(head, active_hubs(payload.as_deref())?);
        match crate::governance::check(Some(&head), Some(self_url)) {
            Ok(_) => Ok(()),
            Err(FenceDenial::Deposed { head }) => Err(StoreError::Deposed { head }),
        }
    }
}

/// `GovernancePayload::active_hubs` from a stored payload. A header-only
/// (purged) governance node names nobody.
fn active_hubs(payload: Option<&[u8]>) -> Result<Vec<String>, StoreError> {
    let Some(payload) = payload else {
        return Ok(Vec::new());
    };
    match canonical_decode::<NodePayload>(payload)? {
        NodePayload::Governance(governance) => Ok(governance.active_hubs),
        _ => Err(StoreError::InvalidRow(
            "governance head payload is not a Governance payload",
        )),
    }
}

/// The stored payload bytes of a Space's governance head, whether the node
/// lives in `dag_nodes` or in the separate `governance_nodes` chain table.
///
/// A purged (`dag_nodes.payload_cbor IS NULL`) head yields `None`, which is the
/// legal header-only state. A chain node always carries its payload.
pub(super) async fn head_payload(
    conn: &mut sqlx::PgConnection,
    space: SpaceId,
    head: NodeId,
) -> Result<Option<Vec<u8>>, StoreError> {
    let payload: Option<Option<Vec<u8>>> = sqlx::query_scalar(
        "SELECT payload_cbor FROM dag_nodes WHERE node_id = $1 AND space_id = $2",
    )
    .bind(head.0.as_slice())
    .bind(space.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(payload) = payload {
        return Ok(payload);
    }
    let wire: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT wire_cbor FROM governance_nodes WHERE node_id = $1 AND space_id = $2",
    )
    .bind(head.0.as_slice())
    .bind(space.0.as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(wire) = wire else {
        return Ok(None);
    };
    let node = decode_wire_node(&wire)?;
    // The chain was authenticated on write. Bind the bytes read back to the
    // installed head before using them for either authority or fencing.
    if node_id(&node.envelope) != head
        || node.envelope.kind != NodeKind::Governance
        || node.verify_payload().is_err()
    {
        return Err(StoreError::InvalidRow("governance head commitment"));
    }
    Ok(node.payload)
}
