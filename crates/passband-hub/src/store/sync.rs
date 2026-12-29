// SPDX-License-Identifier: AGPL-3.0-only

//! Read side of the Space stream for delta sync and frontier diff
//! (RFC 003 §2.3). Every read here resolves the stored event index back into
//! the signed objects a client verifies; nothing is re-signed or synthesized.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{
    Frame, NodeId, NodeKind, PrincipalId, SignedNamingOp, SpaceId, SpaceVisibility, TopicId,
    WireNode, canonical_decode, decode_node,
};

use super::{EventKind, HubStore, StoreError, cursor_from_row, id_from_row, read_seq};
use crate::StreamCursor;

/// `(seq, event_kind, event payload, node envelope, node payload)`.
type EventRow = (i64, i16, Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
/// `(space_id, envelope, payload)`.
type NodeWithSpace = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// `(node_id, envelope, payload)`.
type NodeRow = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// `(node_id, kind, target_id, authored_at_ms)` from `dag_nodes`.
type HeaderRow = (Vec<u8>, i16, Option<Vec<u8>>, i64, i64);
/// `(topic_id, slug, default_lens, original_origin)` from `topics`.
type TopicRow = (sqlx::types::Uuid, String, String, Vec<u8>);
/// `(topic_id, node_id)` from `topic_origins` / `topic_leaves`.
type RefRow = (sqlx::types::Uuid, Vec<u8>);

const NAMING_LOG: &str = "SELECT payload_cbor, seq FROM space_events WHERE space_id = $1 AND event_kind = 1 ORDER BY seq";

/// `naming_log()` reads only the ops themselves; the snapshot needs the `seq`
/// too, so the two queries are separate.
const NAMING_LOG_OPS: &str =
    "SELECT payload_cbor FROM space_events WHERE space_id = $1 AND event_kind = 1 ORDER BY seq";

/// Nodes of a Space outside the ancestor closure of the given leaves, in
/// stream order.
const OUTSIDE_CLOSURE: &str = "WITH RECURSIVE known(node_id) AS (
         SELECT node_id FROM dag_nodes WHERE space_id = $1 AND node_id = ANY($2::bytea[])
         UNION
         SELECT e.parent_id FROM dag_edges e JOIN known k ON e.child_id = k.node_id
     )
     SELECT n.node_id, n.seq FROM dag_nodes n
     WHERE n.space_id = $1 AND NOT EXISTS (SELECT 1 FROM known k WHERE k.node_id = n.node_id)
     ORDER BY n.seq";

/// One consistent read for a frontier diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierSnapshot {
    /// Authority and governance from the same repeatable read as the cursor.
    pub records: Vec<(passband_proto::SignedRecord, i64)>,
    pub governance: Vec<super::GovernanceChainNode>,
    pub cursor: StreamCursor,
    /// The requested leaves this Space has stored.
    pub known: BTreeSet<NodeId>,
    /// The nodes a client is missing, each with its position in the Space's stream.
    pub outside_closure: Vec<(NodeId, i64)>,
    /// The naming log, each op with its stream position.
    pub naming_log: Vec<(SignedNamingOp, i64)>,
    /// `node -> the parent it continues`, for every recorded merge (RFC 001 §3.4).
    pub merge_anchors: Vec<(NodeId, NodeId)>,
}

/// One topic row of a board index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardTopic {
    pub topic_id: TopicId,
    pub slug: String,
    pub leaves: BTreeSet<NodeId>,
}

impl HubStore {
    /// Visibility tier fixed at Space registration.
    pub async fn space_visibility(&self, space: SpaceId) -> Result<SpaceVisibility, StoreError> {
        Self::space_visibility_in(&self.pool, space).await
    }

    pub(super) async fn space_visibility_in<'c>(
        executor: impl sqlx::PgExecutor<'c>,
        space: SpaceId,
    ) -> Result<SpaceVisibility, StoreError> {
        let kind: i16 = sqlx::query_scalar("SELECT kind FROM spaces WHERE space_id = $1")
            .bind(space.0.as_slice())
            .fetch_optional(executor)
            .await?
            .ok_or(StoreError::UnknownSpace(space))?;
        u8::try_from(kind)
            .ok()
            .and_then(SpaceVisibility::from_discriminant)
            .ok_or(StoreError::InvalidRow("space visibility"))
    }

    /// Returns the signed frames for events `after_seq < seq <= to_seq`, in
    /// sequence order. Node events resolve to the stored envelope bytes and
    /// current payload (a purged payload is sent header-only); naming events
    /// are the original `SignedNamingOp` bytes. MLS rows are not delivered by
    /// this path (M1-08 owns the ciphertext stream), so it refuses E2EE Spaces
    /// instead of silently skipping their events.
    pub async fn frames_between(
        &self,
        space: SpaceId,
        after_seq: u64,
        to_seq: u64,
    ) -> Result<Vec<(u64, Frame)>, StoreError> {
        if self.space_visibility(space).await? == SpaceVisibility::E2eePrivate {
            return Err(StoreError::WrongVisibility);
        }
        let (Ok(after), Ok(to)) = (i64::try_from(after_seq), i64::try_from(to_seq)) else {
            return Ok(Vec::new());
        };
        let rows: Vec<EventRow> = sqlx::query_as(
            "SELECT e.seq, e.event_kind, e.payload_cbor, n.envelope_cbor, n.payload_cbor
             FROM space_events e
             LEFT JOIN dag_nodes n ON e.event_kind = 0 AND n.space_id = e.space_id AND n.seq = e.seq
             WHERE e.space_id = $1 AND e.seq > $2 AND e.seq <= $3
             ORDER BY e.seq",
        )
        .bind(space.0.as_slice())
        .bind(after)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        let mut frames = Vec::with_capacity(rows.len());
        let mut previous = after_seq;
        for (seq, kind, event, envelope, payload) in rows {
            // Checked here, on the rows themselves: a skipped label leaves a hole
            // in the returned frames, so a caller can no longer tell it from a
            // lost event.
            let seq = read_seq(seq)?;
            if seq != previous + 1 {
                return Err(StoreError::InvalidRow("gap in the Space event stream"));
            }
            previous = seq;
            // A signed Space's stream also carries authority records (kind 4)
            // and label records (kind 5). A record is delivered as
            // `Frame::Record`: RFC 002 §2.5.4 requires a revocation to sit on the
            // ordered stream so every verifier agrees what was admitted before
            // it, and dropping it here would hide revocations from clients.
            // A label has no `Frame` variant (labels are served through the
            // Tier 1 `/labels` feed, RFC 004 §3), so its position is skipped.
            // Refusing either (as this used to) meant one grant or one
            // delegation revoke made `plan_sync` fail and parked the Space's
            // live fan-out forever: a single record frame from any member halted
            // every subscriber and refused every returning client's `Hello`
            // until the Hub restarted.
            let frame = if kind == EventKind::Node as i16 {
                let envelope = envelope.ok_or(StoreError::InvalidRow("node event without node"))?;
                let node_id: NodeId = canonical_decode(&event)?;
                let node = decode_node(&envelope)?;
                if passband_proto::node_id(&node) != node_id {
                    return Err(StoreError::InvalidRow("node event points at another node"));
                }
                Frame::Node(WireNode {
                    envelope: node,
                    payload,
                })
            } else if kind == EventKind::Naming as i16 {
                Frame::NamingOp(canonical_decode::<SignedNamingOp>(&event)?)
            } else if kind == EventKind::Record as i16 {
                Frame::Record(canonical_decode::<passband_proto::SignedRecord>(&event)?)
            } else if kind == EventKind::Label as i16 {
                continue;
            } else {
                return Err(StoreError::InvalidRow("MLS event in a signed Space"));
            };
            frames.push((seq, frame));
        }
        if previous < to_seq {
            return Err(StoreError::InvalidRow("gap in the Space event stream"));
        }
        Ok(frames)
    }

    /// Every signed naming op of the Space in stream order: the Layer 2 suffix
    /// a frontier diff delivers (RFC 003 §2.3).
    pub async fn naming_log(&self, space: SpaceId) -> Result<Vec<SignedNamingOp>, StoreError> {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(NAMING_LOG_OPS)
            .bind(space.0.as_slice())
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|bytes| canonical_decode(bytes).map_err(StoreError::from))
            .collect()
    }

    /// Node IDs of `candidates` that this Space has stored.
    pub async fn known_nodes(
        &self,
        space: SpaceId,
        candidates: &[NodeId],
    ) -> Result<BTreeSet<NodeId>, StoreError> {
        let ids: Vec<Vec<u8>> = candidates.iter().map(|id| id.0.to_vec()).collect();
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT node_id FROM dag_nodes WHERE space_id = $1 AND node_id = ANY($2::bytea[])",
        )
        .bind(space.0.as_slice())
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter().map(id_from_row).collect()
    }

    /// Authors of the nodes among `candidates` this Space has stored.
    ///
    /// The authorship evidence the `Edit`/`Redact` rule needs for targets that
    /// arrived in an earlier push (RFC 001 §2.3). A target the Space does not
    /// hold is absent from the map, which is what tells the admission to leave
    /// the verdict to the merge's `MissingParent` check instead.
    pub async fn node_authors(
        &self,
        space: SpaceId,
        candidates: &[NodeId],
    ) -> Result<BTreeMap<NodeId, PrincipalId>, StoreError> {
        let ids: Vec<Vec<u8>> = candidates.iter().map(|id| id.0.to_vec()).collect();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT node_id, author_id FROM dag_nodes WHERE space_id = $1 AND node_id = ANY($2::bytea[])",
        )
        .bind(space.0.as_slice())
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(node, author)| {
                Ok((
                    id_from_row(node)?,
                    PrincipalId(
                        author
                            .try_into()
                            .map_err(|_| StoreError::InvalidRow("node author"))?,
                    ),
                ))
            })
            .collect()
    }

    /// Everything a frontier diff needs, read from one `REPEATABLE READ`
    /// snapshot so the cursor, node sets and naming log agree with each other
    /// even while writers commit. `outside_closure` is what the client is
    /// missing: a client that holds a leaf holds every ancestor of it, because
    /// it cannot have verified the leaf's parent chain otherwise.
    pub async fn frontier_snapshot(
        &self,
        space: SpaceId,
        leaves: &[NodeId],
    ) -> Result<FrontierSnapshot, StoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let (epoch, seq): (i64, i64) =
            sqlx::query_as("SELECT current_epoch, current_seq FROM spaces WHERE space_id = $1")
                .bind(space.0.as_slice())
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(StoreError::UnknownSpace(space))?;
        let ids: Vec<Vec<u8>> = leaves.iter().map(|id| id.0.to_vec()).collect();
        let known: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT node_id FROM dag_nodes WHERE space_id = $1 AND node_id = ANY($2::bytea[])",
        )
        .bind(space.0.as_slice())
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?;
        let outside: Vec<(Vec<u8>, i64)> = sqlx::query_as(OUTSIDE_CLOSURE)
            .bind(space.0.as_slice())
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
        let naming: Vec<(Vec<u8>, i64)> = sqlx::query_as(NAMING_LOG)
            .bind(space.0.as_slice())
            .fetch_all(&mut *tx)
            .await?;
        // Replay needs the parent chosen at admission, even if later naming
        // operations reunited the parents and pruned the live merge_homes row.
        let anchors: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT node_id, continued_parent FROM dag_node_merge_anchors WHERE space_id = $1",
        )
        .bind(space.0.as_slice())
        .fetch_all(&mut *tx)
        .await?;
        let records:Vec<(Vec<u8>,i64)>=sqlx::query_as("SELECT payload_cbor, seq FROM space_events WHERE space_id=$1 AND event_kind=$2 ORDER BY seq")
            .bind(space.0.as_slice()).bind(EventKind::Record as i16).fetch_all(&mut *tx).await?;
        let governance = Self::read_governance(&mut tx, space).await?;
        tx.commit().await?;
        Ok(FrontierSnapshot {
            governance,
            records: records
                .into_iter()
                .map(|(bytes, seq)| Ok((canonical_decode(&bytes)?, seq)))
                .collect::<Result<_, StoreError>>()?,
            cursor: cursor_from_row(epoch, seq)?,
            known: known
                .into_iter()
                .map(id_from_row)
                .collect::<Result<_, _>>()?,
            outside_closure: outside
                .into_iter()
                .map(|(id, seq)| Ok((id_from_row(id)?, seq)))
                .collect::<Result<Vec<_>, StoreError>>()?,
            naming_log: naming
                .into_iter()
                .map(|(bytes, seq)| Ok((canonical_decode(&bytes).map_err(StoreError::from)?, seq)))
                .collect::<Result<Vec<_>, StoreError>>()?,
            merge_anchors: anchors
                .into_iter()
                .map(|(node, parent)| Ok((id_from_row(node)?, id_from_row(parent)?)))
                .collect::<Result<Vec<_>, StoreError>>()?,
        })
    }

    /// The stored wire form of one node, plus its Space, for content-addressed
    /// reads. A purged payload comes back as `None`.
    pub async fn wire_node(
        &self,
        node_id: NodeId,
    ) -> Result<Option<(SpaceId, WireNode)>, StoreError> {
        let row: Option<NodeWithSpace> = sqlx::query_as(
            "SELECT space_id, envelope_cbor, payload_cbor FROM dag_nodes WHERE node_id = $1",
        )
        .bind(node_id.0.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some((space, envelope, payload)) = row else {
            return Ok(None);
        };
        let space = SpaceId(
            space
                .try_into()
                .map_err(|_| StoreError::InvalidRow("space ID"))?,
        );
        Ok(Some((
            space,
            WireNode {
                envelope: decode_node(&envelope)?,
                payload,
            },
        )))
    }

    /// The stored wire form of each of `ids` this Space holds. A purged payload comes
    /// back as `None`.
    pub async fn wire_nodes(
        &self,
        space: SpaceId,
        ids: &[NodeId],
    ) -> Result<BTreeMap<NodeId, WireNode>, StoreError> {
        let ids: Vec<Vec<u8>> = ids.iter().map(|id| id.0.to_vec()).collect();
        let rows: Vec<NodeRow> = sqlx::query_as(
            "SELECT node_id, envelope_cbor, payload_cbor FROM dag_nodes
             WHERE space_id = $1 AND node_id = ANY($2::bytea[])",
        )
        .bind(space.0.as_slice())
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(id, envelope, payload)| {
                let envelope = decode_node(&envelope)?;
                Ok((id_from_row(id)?, WireNode { envelope, payload }))
            })
            .collect()
    }

    /// Board index for a Space (or one topic): topics with their slugs and
    /// persisted leaves, plus the cursor the read was taken at.
    pub async fn board(
        &self,
        space: SpaceId,
        topic: Option<TopicId>,
    ) -> Result<(StreamCursor, Vec<BoardTopic>), StoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let (epoch, seq): (i64, i64) =
            sqlx::query_as("SELECT current_epoch, current_seq FROM spaces WHERE space_id = $1")
                .bind(space.0.as_slice())
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(StoreError::UnknownSpace(space))?;
        let rows: Vec<(sqlx::types::Uuid, String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT t.topic_id, t.slug, l.node_id FROM topics t
             LEFT JOIN topic_leaves l USING (topic_id)
             WHERE t.space_id = $1 AND ($2::uuid IS NULL OR t.topic_id = $2)
             ORDER BY t.topic_id, l.node_id",
        )
        .bind(space.0.as_slice())
        .bind(topic.map(|t| sqlx::types::Uuid::from_bytes(*t.as_bytes())))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut topics: Vec<BoardTopic> = Vec::new();
        for (id, slug, leaf) in rows {
            let topic_id = TopicId::from_bytes(*id.as_bytes());
            if topics.last().is_none_or(|t| t.topic_id != topic_id) {
                topics.push(BoardTopic {
                    topic_id,
                    slug,
                    leaves: BTreeSet::new(),
                });
            }
            if let Some(leaf) = leaf {
                topics
                    .last_mut()
                    .expect("pushed above")
                    .leaves
                    .insert(id_from_row(leaf)?);
            }
        }
        if let Some(topic) = topic
            && topics.is_empty()
        {
            return Err(StoreError::UnknownTopic(topic));
        }
        Ok((cursor_from_row(epoch, seq)?, topics))
    }

    /// Rebuilds the pure DAG engine's view of a Space: every topology header in
    /// stream order, then the persisted Layer 2 rows.
    ///
    /// This is what a live write needs, because Layer 2 is derived rather than
    /// stored per node: admission replays the new node into this state and hands
    /// the resulting ref changes to [`crate::store::append_post`], which commits
    /// them in the same transaction and under the same Space lock as the node.
    ///
    /// Read in one `REPEATABLE READ READ ONLY` transaction, so a concurrent
    /// commit cannot yield a state where a ref names a node the header list is
    /// missing. The write then takes the Space lock and refuses a plan whose base
    /// cursor moved, so this snapshot only ever produces a *proposal*.
    ///
    /// A purged payload is not a problem here: headers come from `dag_nodes`
    /// columns and `dag_edges`, never from a body.
    ///
    /// # Errors
    /// Unknown Space, or a row whose bytes do not decode.
    pub async fn space_state(
        &self,
        space: SpaceId,
    ) -> Result<passband_dag::SpaceState, StoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let state = load_state(&mut tx, space).await?;
        tx.commit().await?;
        Ok(state)
    }

    /// Mints a new stream epoch (Hub stream reset or failover promotion).
    /// Sequence numbers keep counting; clients on the old epoch must take the
    /// frontier-diff path regardless of how small their gap is.
    pub async fn reset_epoch(&self, space: SpaceId, epoch: u64) -> Result<(), StoreError> {
        let mut write = self.write_space(space).await?;
        sqlx::query("UPDATE spaces SET current_epoch = $2 WHERE space_id = $1")
            .bind(space.0.as_slice())
            .bind(i64::from_ne_bytes(epoch.to_ne_bytes()))
            .execute(&mut *write.tx)
            .await?;
        write.tx.commit().await?;
        Ok(())
    }
}

/// Rebuilds a [`passband_proto::LensKind`] from the string `topics.default_lens`
/// stores.
///
/// `store/naming.rs` writes it as `LensKind::as_str()` or `custom:<hex>`; this is
/// the inverse, kept here so the read path owns the pair with the writer rather
/// than depending on a parser the proto crate does not expose.
fn lens_from_stored(stored: &str) -> Result<passband_proto::LensKind, StoreError> {
    use passband_proto::LensKind;
    match stored {
        "stream" => Ok(LensKind::Stream),
        "topic_stream" => Ok(LensKind::TopicStream),
        "board" => Ok(LensKind::Board),
        other => {
            let Some(hex) = other.strip_prefix("custom:") else {
                return Err(StoreError::InvalidRow("topic lens"));
            };
            let bytes = passband_proto::decode_hex_into::<32>(hex)
                .map_err(|_| StoreError::InvalidRow("custom topic lens"))?;
            Ok(LensKind::Custom(bytes))
        },
    }
}

/// Rebuilds a [`passband_dag::SpaceState`] inside the caller's transaction.
///
/// Shared by the read-only snapshot ([`HubStore::space_state`]) and by the
/// seeding writer, which must read the state it is about to extend *under the
/// same lock* it writes with — otherwise a concurrent commit could slip between
/// the two and the diff would be computed against a stale partition.
pub(crate) async fn load_state(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space: SpaceId,
) -> Result<passband_dag::SpaceState, StoreError> {
    let cursor: Option<(i64, i64)> =
        sqlx::query_as("SELECT current_epoch, current_seq FROM spaces WHERE space_id = $1")
            .bind(space.0.as_slice())
            .fetch_optional(&mut **tx)
            .await?;
    let (epoch, seq) = cursor.ok_or(StoreError::UnknownSpace(space))?;
    let _ = cursor_from_row(epoch, seq)?;

    // Headers in stream order; `dag_edges` is the authority for parents.
    //
    // `received_at` rides along because RFC 001 §4.1 clamps every rhythm value to
    // `min(authored_at_ms, receipt)`: the client-asserted time alone would let a
    // skewed clock keep a topic looking alive forever.
    let headers: Vec<HeaderRow> = sqlx::query_as(
        "SELECT node_id, kind, target_id,
                (EXTRACT(EPOCH FROM authored_at) * 1000)::bigint,
                (EXTRACT(EPOCH FROM received_at) * 1000)::bigint
         FROM dag_nodes WHERE space_id = $1 ORDER BY seq",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let edges: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT e.child_id, e.parent_id FROM dag_edges e
         JOIN dag_nodes n ON n.node_id = e.child_id AND n.space_id = $1
         ORDER BY e.child_id, e.ord",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    // `default_lens` round-trips as the stored string; the proto type is
    // rebuilt from it without re-deriving a slug or a hash.
    let topics: Vec<TopicRow> = sqlx::query_as(
        "SELECT topic_id, slug, default_lens, original_origin FROM topics
         WHERE space_id = $1 ORDER BY topic_id",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let origins: Vec<RefRow> = sqlx::query_as(
        "SELECT o.topic_id, o.node_id FROM topic_origins o JOIN topics t USING (topic_id)
         WHERE t.space_id = $1",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let leaves: Vec<RefRow> = sqlx::query_as(
        "SELECT l.topic_id, l.node_id FROM topic_leaves l JOIN topics t USING (topic_id)
         WHERE t.space_id = $1",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let merge_homes: Vec<(Vec<u8>, Vec<u8>)> =
        sqlx::query_as("SELECT node_id, continued_parent FROM merge_homes WHERE space_id = $1")
            .bind(space.0.as_slice())
            .fetch_all(&mut **tx)
            .await?;
    let move_ledger: Vec<LedgerRow> = sqlx::query_as(
        "SELECT run_root, from_topic, to_topic, from_seat, to_seat, node_ids, actor_id,
                (EXTRACT(EPOCH FROM moved_at) * 1000)::bigint AS moved_at_ms
         FROM move_ledger WHERE space_id = $1 ORDER BY run_root",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;

    let mut parents: std::collections::BTreeMap<NodeId, Vec<NodeId>> = Default::default();
    for (child, parent) in edges {
        parents
            .entry(id_from_row(child)?)
            .or_default()
            .push(id_from_row(parent)?);
    }
    let mut state = passband_dag::SpaceState::new();
    for (id, kind, target, authored_at_ms, received_at_ms) in headers {
        let id = id_from_row(id)?;
        let kind = u16::try_from(kind)
            .ok()
            .and_then(NodeKind::from_u16)
            .ok_or(StoreError::InvalidRow("node kind"))?;
        state.nodes.insert(
            id,
            passband_dag::NodeHeader {
                node_id: id,
                parents: parents.remove(&id).unwrap_or_default(),
                kind,
                target: target.map(id_from_row).transpose()?,
                authored_at_ms,
                // The Hub's own commit instant, which is the `receipt` half of
                // RFC 001 §4.1's clamp. Stored, never signed.
                received_at_ms: Some(received_at_ms),
            },
        );
    }

    let mut rows: std::collections::BTreeMap<TopicId, passband_proto::Topic> = Default::default();
    for (id, slug, lens, origin) in topics {
        let topic_id = TopicId::from_bytes(*id.as_bytes());
        rows.insert(
            topic_id,
            passband_proto::Topic {
                topic_id,
                slug,
                default_lens: lens_from_stored(&lens)?,
                origins: passband_proto::SortedSet::new(),
                leaves: passband_proto::SortedSet::new(),
                original_origin: id_from_row(origin)?,
            },
        );
    }
    for (id, node) in origins {
        if let Some(row) = rows.get_mut(&TopicId::from_bytes(*id.as_bytes())) {
            row.origins.insert(id_from_row(node)?);
        }
    }
    for (id, node) in leaves {
        if let Some(row) = rows.get_mut(&TopicId::from_bytes(*id.as_bytes())) {
            row.leaves.insert(id_from_row(node)?);
        }
    }
    state.topics = rows;
    for (node, parent) in merge_homes {
        state
            .merge_homes
            .insert(id_from_row(node)?, id_from_row(parent)?);
    }
    state.move_ledger = move_ledger
        .into_iter()
        .map(LedgerRow::into_entry)
        .collect::<Result<_, _>>()?;
    Ok(state)
}

/// One `move_ledger` row.
#[derive(sqlx::FromRow)]
struct LedgerRow {
    run_root: Vec<u8>,
    from_topic: sqlx::types::Uuid,
    to_topic: sqlx::types::Uuid,
    from_seat: Option<Vec<u8>>,
    to_seat: Option<Vec<u8>>,
    node_ids: Vec<Vec<u8>>,
    actor_id: Vec<u8>,
    moved_at_ms: i64,
}

impl LedgerRow {
    /// Rebuilds the wire form. `moved_at` is read as milliseconds since the
    /// epoch in SQL so no timezone conversion can shift it.
    fn into_entry(self) -> Result<passband_proto::MoveEntry, StoreError> {
        Ok(passband_proto::MoveEntry {
            run_root: id_from_row(self.run_root)?,
            from_topic: TopicId::from_bytes(*self.from_topic.as_bytes()),
            to_topic: TopicId::from_bytes(*self.to_topic.as_bytes()),
            from_seat: self.from_seat.map(id_from_row).transpose()?,
            to_seat: self.to_seat.map(id_from_row).transpose()?,
            node_ids: self
                .node_ids
                .into_iter()
                .map(id_from_row)
                .collect::<Result<_, _>>()?,
            actor: passband_proto::PrincipalId(
                self.actor_id
                    .try_into()
                    .map_err(|_| StoreError::InvalidRow("move ledger actor"))?,
            ),
            moved_at_ms: self.moved_at_ms,
        })
    }
}

#[cfg(test)]
mod lens_round_trip {
    use super::*;
    use passband_proto::{LensKind, encode_hex};

    /// The read path must be able to rebuild every lens `naming.rs` can write.
    #[test]
    fn every_stored_lens_string_reads_back() {
        for kind in [LensKind::Stream, LensKind::TopicStream, LensKind::Board] {
            assert_eq!(lens_from_stored(kind.as_str()).unwrap(), kind);
        }
        let custom = LensKind::Custom([0xAB; 32]);
        let stored = format!("custom:{}", encode_hex(&[0xAB; 32]));
        assert_eq!(lens_from_stored(&stored).unwrap(), custom);
        assert!(lens_from_stored("custom:not-hex").is_err());
        assert!(lens_from_stored("mystery").is_err());
    }
}
