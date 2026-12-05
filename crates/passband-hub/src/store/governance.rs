// SPDX-License-Identifier: AGPL-3.0-only

//! Governance head storage and the write-side fence (RFC 003 §1.3,
//! `REQ-SYN-09`).
//!
//! `spaces.governance_head` holds the `NodeId` of the newest verified
//! governance node. The node itself is an ordinary signed `Node` in
//! `dag_nodes`, so the Active Hub list is read from its signed payload rather
//! than duplicated into a column that could drift from those bytes.
//!
//! The fence is checked **inside the Space write lock**, after the head row is
//! read in the same transaction, so a head that arrives while a client is
//! connected still refuses the next write. Checking an earlier read would let a
//! write slip through between the read and the commit.

use passband_proto::{NodeId, NodeKind, NodePayload, SpaceId, canonical_decode};

use crate::governance::{FenceDenial, GovernanceHead};
use crate::store::{HubStore, SpaceWrite, StoreError, id_from_row};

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
        // A purged head is header-only, so the column may be NULL. Reading it as
        // non-nullable would turn a legal purge into a decode error.
        let payload: Option<Vec<u8>> = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT payload_cbor FROM dag_nodes WHERE node_id = $1 AND space_id = $2",
        )
        .bind(node_id.0.as_slice())
        .bind(space.0.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .flatten();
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
            None => return Err(StoreError::UnknownNode(head)),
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
        let payload: Option<Vec<u8>> = sqlx::query_scalar::<_, Option<Vec<u8>>>(
            "SELECT payload_cbor FROM dag_nodes WHERE node_id = $1 AND space_id = $2",
        )
        .bind(head.0.as_slice())
        .bind(self.id.0.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?
        .flatten();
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
