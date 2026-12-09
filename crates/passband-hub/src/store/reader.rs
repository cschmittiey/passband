// SPDX-License-Identifier: AGPL-3.0-only

//! Store reads that only the Tier 1 reader needs (RFC 008 §4.1.1).
//!
//! Kept apart from `store/sync.rs` because these are shaped by a *reader's*
//! constraints rather than the stream's: a page is one ordered scan by
//! `(seq, node)` with a cursor predicate, never a per-post lookup, and the
//! authorship evidence is addressed by `(principal, head)` so a key log can be
//! served immutably per head (`REQ-RDR-01`, `REQ-RDR-02`, `REQ-RDR-09`).

use std::collections::BTreeMap;

use passband_proto::{KeyLogEntry, NodeId, PrincipalId, ReaderCursor, SpaceId};

use super::{EntryBytes, HubStore, StoreError, id_from_row, read_seq, wire_node_cbor};

/// `(space_id, envelope_cbor, payload_cbor)` as `dag_nodes` stores them.
type StoredWireRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// One node's stored envelope bytes and payload, plus its Space.
///
/// The envelope is the signed bytes the store holds, and the payload is `None`
/// when it was purged: a reader must receive both verbatim (`REQ-WIRE-02`).
pub type StoredWire = (SpaceId, Vec<u8>, Option<Vec<u8>>);

/// Each principal's current key-log head, for one page's author set.
///
/// A named type so the reader's per-author join has one shape rather than an
/// inline nested generic.
pub type KeyLogHeads = BTreeMap<PrincipalId, u64>;

impl HubStore {
    /// One page of post entries, ordered by `(seq, node)` **strictly descending**
    /// (RFC 008 §4.1.1 `Cursor`).
    ///
    /// Descending is the contract, not a preference: the RFC pins the cursor as
    /// "opaque resume point, strictly descending", and `passband_proto::ReaderCursor`
    /// says the same. A reader pages *back* from the newest entry, so the first
    /// page is the live head of the board and `after` means "older than this".
    ///
    /// `candidates` is the node set the page may draw from — the topic's
    /// ownership members, a node's descendants, or `None` for the whole Space.
    /// Passing it explicitly is what keeps the served set equal to
    /// `passband_dag::ownership::resolve`'s partition instead of a second SQL rule
    /// (AGENTS.md rule 2, `REQ-RDR-04`).
    ///
    /// Every entry's `wire_node` is built from the **stored** `envelope_cbor` and
    /// `payload_cbor`, so the bytes a reader verifies are the bytes that were
    /// signed (`REQ-WIRE-02`, `REQ-RDR-03`).
    ///
    /// # Errors
    /// A row that will not decode, or a database failure.
    pub async fn page_rows(
        &self,
        space: SpaceId,
        candidates: Option<&[NodeId]>,
        after: Option<ReaderCursor>,
        limit: u32,
    ) -> Result<Vec<EntryBytes>, StoreError> {
        let candidate_bytes: Option<Vec<Vec<u8>>> =
            candidates.map(|ids| ids.iter().map(|id| id.0.to_vec()).collect());
        let (after_seq, after_node): (Option<i64>, Option<Vec<u8>>) = match after {
            Some(cursor) => (
                Some(i64::try_from(cursor.seq).map_err(|_| StoreError::InvalidRow("cursor"))?),
                Some(cursor.node.0.to_vec()),
            ),
            None => (None, None),
        };
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT n.node_id, n.envelope_cbor, n.payload_cbor, n.payload_purged, n.author_id,
                    n.device_seq, n.seq,
                    (SELECT count(*) FROM dag_edges e
                       JOIN dag_nodes c ON c.node_id = e.child_id AND c.space_id = n.space_id
                      WHERE e.parent_id = n.node_id AND c.target_id IS NULL) AS replies
             FROM dag_nodes n
             WHERE n.space_id = $1
               AND n.target_id IS NULL
               AND ($2::bytea[] IS NULL OR n.node_id = ANY($2::bytea[]))
               AND ($3::bigint IS NULL
                    OR n.seq < $3
                    OR (n.seq = $3 AND n.node_id < $4))
             ORDER BY n.seq DESC, n.node_id DESC
             LIMIT $5",
        )
        .bind(space.0.as_slice())
        .bind(candidate_bytes.as_ref())
        .bind(after_seq)
        .bind(after_node.as_ref())
        .bind(i64::from(limit))
        .fetch_all(self.pool())
        .await?;
        rows.into_iter().map(Row::into_entry).collect()
    }

    /// One post entry by id, for a thread's ancestors.
    ///
    /// # Errors
    /// A row that will not decode, or a database failure.
    pub async fn entry_row(
        &self,
        space: SpaceId,
        node: NodeId,
    ) -> Result<Option<EntryBytes>, StoreError> {
        let rows = self.entries_by_ids(space, &[node]).await?;
        Ok(rows.into_iter().next())
    }

    /// The requested entries, in **one** statement.
    ///
    /// A thread's ancestor chain is up to `MAX_THREAD_DEPTH` nodes; asking for
    /// them one at a time is exactly the per-edge fan-out `REQ-RDR-01` forbids, so
    /// the whole chain is one `= ANY(...)` read and the caller restores order.
    ///
    /// A missing id is simply absent from the result — a parent the Space no
    /// longer holds must not remove the child that named it.
    ///
    /// # Errors
    /// A row that will not decode, or a database failure.
    pub async fn entries_by_ids(
        &self,
        space: SpaceId,
        nodes: &[NodeId],
    ) -> Result<Vec<EntryBytes>, StoreError> {
        if nodes.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<Vec<u8>> = nodes.iter().map(|id| id.0.to_vec()).collect();
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT n.node_id, n.envelope_cbor, n.payload_cbor, n.payload_purged, n.author_id,
                    n.device_seq, n.seq,
                    (SELECT count(*) FROM dag_edges e
                       JOIN dag_nodes c ON c.node_id = e.child_id AND c.space_id = n.space_id
                      WHERE e.parent_id = n.node_id AND c.target_id IS NULL) AS replies
             FROM dag_nodes n
             WHERE n.space_id = $1 AND n.node_id = ANY($2::bytea[])",
        )
        .bind(space.0.as_slice())
        .bind(&ids)
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(Row::into_entry)
            .collect::<Result<Vec<_>, _>>()
    }

    /// One node's **stored** envelope bytes and payload, plus its Space.
    ///
    /// Distinct from [`HubStore::wire_node`], which returns a decoded
    /// `WireNode`: a reader must receive the exact stored bytes, so re-encoding a
    /// decoded envelope would be the one thing the contract forbids
    /// (`REQ-WIRE-02`).
    ///
    /// # Errors
    /// A database failure.
    pub async fn stored_wire(&self, node: NodeId) -> Result<Option<StoredWire>, StoreError> {
        let row: Option<StoredWireRow> = sqlx::query_as(
            "SELECT space_id, envelope_cbor, payload_cbor FROM dag_nodes WHERE node_id = $1",
        )
        .bind(node.0.as_slice())
        .fetch_optional(self.pool())
        .await?;
        let Some((space, envelope, payload)) = row else {
            return Ok(None);
        };
        let space = SpaceId(
            space
                .try_into()
                .map_err(|_| StoreError::InvalidRow("space ID"))?,
        );
        Ok(Some((space, envelope, payload)))
    }

    /// The key log of `principal` up to and including `head`, as stored.
    ///
    /// `None` when this Hub holds no entry at `head`, which is the honest answer
    /// for a head a rotation has moved past on a Hub that never saw it
    /// (`REQ-RDR-02`).
    ///
    /// # Errors
    /// A stored atom that will not decode, or a database failure.
    pub async fn key_log_at(
        &self,
        principal: PrincipalId,
        head: u64,
    ) -> Result<Option<Vec<KeyLogEntry>>, StoreError> {
        let Ok(head) = i64::try_from(head) else {
            return Ok(None);
        };
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT entry_cbor FROM principal_key_log
             WHERE principal_id = $1 AND log_seq <= $2 ORDER BY log_seq",
        )
        .bind(principal.0.as_slice())
        .bind(head)
        .fetch_all(self.pool())
        .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let entries: Vec<KeyLogEntry> = rows
            .iter()
            .map(|bytes| passband_proto::canonical_decode(bytes).map_err(StoreError::from))
            .collect::<Result<_, _>>()?;
        // The head must actually be present: serving a shorter log at a longer
        // head would let a reader resolve the wrong device set.
        if entries.last().map(|entry| entry.log_seq)
            != Some(u64::try_from(head).unwrap_or(u64::MAX))
        {
            return Ok(None);
        }
        Ok(Some(entries))
    }

    /// The current key-log head this Hub holds for `principal`.
    ///
    /// `None` when the Hub holds no log, which makes the entry unverifiable and
    /// therefore not serveable (`REQ-RDR-02`).
    ///
    /// # Errors
    /// A database failure, or a `log_seq` outside the supported range.
    pub async fn key_log_head(&self, principal: PrincipalId) -> Result<Option<u64>, StoreError> {
        let head: Option<Option<i64>> = sqlx::query_scalar(
            "SELECT max(log_seq) FROM principal_key_log WHERE principal_id = $1",
        )
        .bind(principal.0.as_slice())
        .fetch_optional(self.pool())
        .await?;
        head.flatten().map(read_seq).transpose()
    }

    /// The current key-log head this Hub holds for each of `principals`.
    ///
    /// One statement for the whole page's author set, which is what keeps the
    /// per-author term a single query rather than a query per post
    /// (`REQ-RDR-01`). A principal with no stored log is absent from the map.
    ///
    /// # Errors
    /// A database failure, or a `log_seq` outside the supported range.
    pub async fn key_log_heads(
        &self,
        principals: &[PrincipalId],
    ) -> Result<KeyLogHeads, StoreError> {
        let mut out = BTreeMap::new();
        let ids: Vec<Vec<u8>> = principals.iter().map(|id| id.0.to_vec()).collect();
        if ids.is_empty() {
            return Ok(out);
        }
        let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT principal_id, max(log_seq) FROM principal_key_log
             WHERE principal_id = ANY($1::bytea[])
             GROUP BY principal_id",
        )
        .bind(&ids)
        .fetch_all(self.pool())
        .await?;
        for (principal, head) in rows {
            let principal = PrincipalId(
                principal
                    .try_into()
                    .map_err(|_| StoreError::InvalidRow("key-log principal"))?,
            );
            out.insert(principal, read_seq(head)?);
        }
        Ok(out)
    }

    /// The `(seq, node)` an entry starts from, used to build a cursor.
    ///
    /// # Errors
    /// Unknown node, or a database failure.
    pub async fn cursor_of(
        &self,
        space: SpaceId,
        node: NodeId,
    ) -> Result<ReaderCursor, StoreError> {
        let seq: Option<i64> =
            sqlx::query_scalar("SELECT seq FROM dag_nodes WHERE space_id = $1 AND node_id = $2")
                .bind(space.0.as_slice())
                .bind(node.0.as_slice())
                .fetch_optional(self.pool())
                .await?;
        let seq = seq.ok_or(StoreError::UnknownNode(node))?;
        Ok(ReaderCursor::new(read_seq(seq)?, node))
    }
}

/// One `dag_nodes` row as the reader query returns it.
#[derive(sqlx::FromRow)]
struct Row {
    node_id: Vec<u8>,
    envelope_cbor: Vec<u8>,
    payload_cbor: Option<Vec<u8>>,
    payload_purged: bool,
    author_id: Vec<u8>,
    device_seq: i32,
    seq: i64,
    replies: i64,
}

impl Row {
    fn into_entry(self) -> Result<EntryBytes, StoreError> {
        let node = id_from_row(self.node_id)?;
        let purged = self.payload_purged || self.payload_cbor.is_none();
        // A purged payload is served as `payload: null`; the envelope is the
        // stored bytes either way.
        let payload = if purged {
            None
        } else {
            self.payload_cbor.as_deref()
        };
        Ok(EntryBytes {
            node,
            wire_node: wire_node_cbor(&self.envelope_cbor, payload),
            purged,
            author: PrincipalId(
                self.author_id
                    .try_into()
                    .map_err(|_| StoreError::InvalidRow("node author"))?,
            ),
            device_seq: u32::from_ne_bytes(self.device_seq.to_ne_bytes()),
            seq: read_seq(self.seq)?,
            advisory_reply_count: Some(u32::try_from(self.replies).unwrap_or(u32::MAX)),
        })
    }
}
