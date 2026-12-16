//! Shared client engine used by every native shell through UniFFI and by the
//! web viewer through `wasm-bindgen` (RFC 000 §3).
//!
//! This crate is the local mirror of a Space: a SQLite cache of authored
//! headers, the Layer 2 rows they imply, an FTS5 index over public bodies, and
//! the optimistic outbox. It deliberately contains **no** partition logic of its
//! own. Layer 1 headers and verified `SignedNamingOp`s are rebuilt through the
//! same `passband-dag` functions a Hub uses, so a client and a Hub cannot
//! disagree about who owns a node (AGENTS.md rule 2, RFC 001 §3.1).
//!
//! What is here:
//!
//! * [`SpaceCache`] — the SQLite mirror, migrations, causal reads, search.
//! * [`outbox`] — crash-safe, idempotent optimistic writes (RFC 003 §2.3).
//! * [`sync::apply_log`] — replay of a recorded frame log with exactness
//!   guarantees (`REQ-SYN-02`).
//! * [`Core`] — the engine a shell drives: signs and queues drafts, renders
//!   them before the Hub answers, flushes the outbox, and runs the delta /
//!   frontier-diff sync loop over a [`transport::HubTransport`].
//! * [`wire`] — the client half of the Hub's zstd frame-batch codec.
//! * `ffi` (feature `uniffi`) — the generated Swift/Kotlin surface.
//!
//! What is not here yet: a concrete QUIC/WebSocket client (the transport is a
//! trait a shell or a later crate implements) and the `wasm-bindgen` shim
//! (`rusqlite`'s bundled SQLite does not build for `wasm32-unknown-unknown`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use passband_dag::ownership::{Ownership, resolve};
use passband_dag::state::{NodeHeader, SpaceState};
use passband_dag::{Dag, replay};
use passband_proto::{
    LensKind, MoveEntry, Node, NodeId, SignedNamingOp, SpaceId, SpaceVisibility, StreamCursor,
    Topic, TopicId,
};
use rusqlite::{Connection, OptionalExtension, params};

pub mod engine;
pub mod error;
#[cfg(feature = "uniffi")]
pub mod ffi;
pub mod outbox;
pub mod search;
pub mod sync;
pub mod target;
pub mod transport;
pub mod unfurl;
pub mod wire;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("passband_core");

pub use engine::{
    Ack, Core, Draft, EntryStatus, Environment, FlushReport, NodeSigner, SpaceSync, SyncPath,
    SyncResult, SystemEnvironment, TimelineEntry,
};
pub use error::CoreError;
pub use outbox::PendingWrite;
pub use search::SearchHit;
pub use sync::{FrameLog, SyncOutcome};
pub use transport::{
    FrontierReply, FrontierRequest, HubTransport, PostTarget, SignedPost, SubmitOutcome, SyncReply,
    TransportError,
};

/// Space metadata the cache needs before it may store anything.
///
/// `visibility` gates the FTS index: an E2EE Space's bodies are decrypted by the
/// shell and never handed to the cache as searchable text (AGENTS.md rule 3,
/// `REQ-ECO-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceConfig {
    /// Stable Space id.
    pub space_id: SpaceId,
    /// Visibility from the genesis record.
    pub visibility: SpaceVisibility,
}

/// Result of one ingest call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ingest {
    /// The object was new and is now stored.
    Inserted,
    /// The object was already stored; nothing changed (idempotent replay).
    AlreadyPresent,
    /// A naming op verified but no longer applies to the current state
    /// (RFC 001 §3.6), so the partition is unchanged.
    Skipped,
}

/// Whether a naming op's position in this cache is the Hub's `seq` order
/// (RFC 001 §3.6).
///
/// The cache stores no `seq` of its own: `naming_ops` orders by `rowid`, which is
/// insertion order. That is the Hub's total order only while every op entered from
/// a stream the Hub sequenced end to end. The caller knows which kind of input it
/// is handing over, so it says — this is not something the cache can infer.
///
/// This is separate from whether the caller also knows the *number*: a delta batch
/// knows it is in stream order even if the transport could not say where the run
/// started. See [`SpaceCache::ingest_naming_op_at`](crate::SpaceCache) for the
/// position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamingOrder {
    /// The op arrived in the Hub's `seq` order (a delta batch or a frontier
    /// reply, RFC 003 §2.3), so storage order is stream order.
    Stream,
    /// The op has no Hub position in this input: an optimistic local apply, or an
    /// archive whose frame order is whatever the exporter wrote. Replay uses the
    /// seq-less recovery rule (RFC 003 §1.4).
    Recovery,
}

/// The three persisted Layer 2 tables, already typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer2Snapshot {
    /// Named partitions.
    pub topics: BTreeMap<TopicId, Topic>,
    /// `node -> the parent it continues` split records.
    pub merge_homes: BTreeMap<NodeId, NodeId>,
    /// Move ledger rows, oldest first.
    pub move_ledger: Vec<MoveEntry>,
}

/// Everything the cache holds for one Space, as stored bytes.
///
/// Two caches with equal snapshots hold byte-identical DAG, Layer 2, and search
/// rows; this is what `REQ-SYN-02`'s "byte-identical local state" compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheSnapshot {
    /// `(node_id, envelope CBOR, payload)` sorted by id.
    pub nodes: Vec<(NodeId, Vec<u8>, Option<Vec<u8>>)>,
    /// `(op_id, canonical CBOR)` sorted by id.
    pub naming_ops: Vec<([u8; 32], Vec<u8>)>,
    /// Persisted Layer 2 rows.
    pub layer2: Layer2Snapshot,
    /// `(node_id, body)` rows of the FTS index, sorted by id.
    pub fts: Vec<(NodeId, String)>,
    /// `(topic_id, stored body)` rows of the layer 2 table, sorted by id.
    ///
    /// These are compared as bytes because `REQ-SYN-02` is about the stored
    /// state, not just the derived one: a row whose bytes depend on whether
    /// nodes arrived before or after a naming op would break byte-identity
    /// between a continuously synced client and a replayed one.
    pub topic_rows: Vec<(TopicId, Vec<u8>)>,
}

/// A SQLite-backed local mirror of one or more Spaces.
///
/// One `SpaceCache` is one database file, and every read takes a Space id, so a
/// caller cannot accidentally read across Spaces.
pub struct SpaceCache {
    conn: Connection,
}

impl SpaceCache {
    /// Opens (or creates) the cache at `path`, runs migrations, and enables WAL.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] when the file cannot be opened or the schema
    /// cannot be created, and [`CoreError::NoFts5`] when the linked SQLite lacks
    /// FTS5 — search must not silently degrade to `LIKE`.
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        Self::init(Connection::open(path)?)
    }

    /// Opens a private in-memory cache (tests, throwaway sessions).
    ///
    /// # Errors
    /// As [`SpaceCache::open`].
    pub fn open_in_memory() -> Result<Self, CoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, CoreError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let fts5: i64 = conn.query_row(
            "SELECT sqlite_compileoption_used('ENABLE_FTS5')",
            [],
            |row| row.get(0),
        )?;
        if fts5 != 1 {
            return Err(CoreError::NoFts5);
        }
        migrations(&conn)?;
        outbox::migrate(&conn)?;
        Ok(Self { conn })
    }

    /// Registers a Space and its visibility. Idempotent.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn register_space(&self, cfg: SpaceConfig) -> Result<(), CoreError> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO spaces (space_id, visibility) VALUES (?1, ?2)
             ON CONFLICT(space_id) DO UPDATE SET visibility = excluded.visibility",
            params![cfg.space_id.0.as_slice(), cfg.visibility as u8],
        )?;
        if cfg.visibility == SpaceVisibility::E2eePrivate {
            // A Space that becomes end-to-end encrypted must not keep the
            // plaintext it was mirrored with, nor its search index: the rule
            // is that an E2EE body is never stored server-side *or* indexed
            // as public text (AGENTS.md rule 3). The signed envelopes stay,
            // because the DAG shape and the audit trail do.
            tx.execute(
                "UPDATE nodes SET payload = NULL WHERE space_id = ?1 AND payload IS NOT NULL",
                params![cfg.space_id.0.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM nodes_fts WHERE space_id = ?1",
                params![cfg.space_id.0.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Runs `f` as one atomic unit: every write inside commits together, or
    /// none does.
    ///
    /// A sync pass applies hundreds of frames; committing each one separately
    /// costs an fsync per frame on a phone, and a crash halfway would leave a
    /// prefix applied with the cursor still behind it. One savepoint fixes
    /// both. Nested calls nest.
    ///
    /// # Errors
    /// Whatever `f` returns (after rolling back), or [`CoreError::Sqlite`].
    pub fn atomically<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.conn.execute_batch("SAVEPOINT passband_batch")?;
        match f(self) {
            Ok(value) => {
                self.conn.execute_batch("RELEASE passband_batch")?;
                Ok(value)
            },
            Err(error) => {
                self.conn
                    .execute_batch("ROLLBACK TO passband_batch; RELEASE passband_batch")?;
                Err(error)
            },
        }
    }

    /// Every registered Space, in id order.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn spaces(&self) -> Result<Vec<SpaceConfig>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT space_id, visibility FROM spaces ORDER BY space_id")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, raw) = row?;
            let visibility = u8::try_from(raw)
                .ok()
                .and_then(SpaceVisibility::from_discriminant)
                .ok_or_else(|| CoreError::Corrupt("space visibility out of range".to_owned()))?;
            out.push(SpaceConfig {
                space_id: SpaceId(id_of(&id)?.0),
                visibility,
            });
        }
        Ok(out)
    }

    /// The last Hub cursor this cache fully applied for a Space.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn cursor(&self, space: SpaceId) -> Result<Option<StreamCursor>, CoreError> {
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT epoch, seq FROM sync_cursors WHERE space_id = ?1",
                params![space.0.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(epoch, seq)| StreamCursor {
            // Stored as the two's-complement bit pattern; SQLite has no u64.
            epoch: epoch as u64,
            seq: seq as u64,
        }))
    }

    /// Records that every frame up to `cursor` is applied.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn set_cursor(&self, space: SpaceId, cursor: StreamCursor) -> Result<(), CoreError> {
        self.conn.execute(
            "INSERT INTO sync_cursors (space_id, epoch, seq) VALUES (?1, ?2, ?3)
             ON CONFLICT(space_id) DO UPDATE SET epoch = excluded.epoch, seq = excluded.seq",
            params![space.0.as_slice(), cursor.epoch as i64, cursor.seq as i64,],
        )?;
        Ok(())
    }

    /// Records `node -> the parent it continues` for merges a Hub told us about
    /// (RFC 001 §3.4).
    ///
    /// A multi-parent merge's continuing side is a client choice no signature
    /// carries (`Frame` has no field for it, issue #69), so a client that
    /// receives such a node from a Hub cannot derive its home on its own. The
    /// Hub's `merge_homes` rows are the record; this stores what it sent, so a
    /// later rebuild lands on the same partition the Hub did.
    ///
    /// Idempotent: re-sending the same anchor is a no-op.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write, and
    /// [`CoreError::UnknownSpace`] for an unregistered Space.
    pub fn record_merge_anchors(
        &mut self,
        space: SpaceId,
        anchors: &[(NodeId, NodeId)],
    ) -> Result<usize, CoreError> {
        if self.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        if anchors.is_empty() {
            return Ok(0);
        }
        // Which anchors name a node this cache actually holds. A Hub's row for a
        // node outside this client's closure is not yet meaningful, and storing
        // it would be a home for a node the partition does not contain.
        let held: Vec<(NodeId, NodeId)> = anchors
            .iter()
            .filter(|(node, _)| self.has_node(space, *node).unwrap_or(false))
            .copied()
            .collect();
        if held.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.savepoint()?;
        let mut written = 0;
        for (node, parent) in &held {
            written += tx.execute(
                "INSERT INTO merge_homes (space_id, node_id, home_node_id) VALUES (?1, ?2, ?3)
                 ON CONFLICT(space_id, node_id) DO UPDATE SET home_node_id = excluded.home_node_id",
                params![space.0.as_slice(), node.0.as_slice(), parent.0.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(written)
    }

    /// One cached node with its payload, or `None`.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn node(
        &self,
        space: SpaceId,
        node: NodeId,
    ) -> Result<Option<passband_proto::WireNode>, CoreError> {
        let row: Option<(Vec<u8>, Option<Vec<u8>>)> = self
            .conn
            .query_row(
                "SELECT envelope, payload FROM nodes WHERE space_id = ?1 AND node_id = ?2",
                params![space.0.as_slice(), node.0.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((envelope, payload)) = row else {
            return Ok(None);
        };
        Ok(Some(passband_proto::WireNode {
            envelope: passband_proto::decode_node(&envelope)?,
            payload,
        }))
    }

    /// Every stored row for a Space, for exact state comparison.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn snapshot(&self, space: SpaceId) -> Result<CacheSnapshot, CoreError> {
        let key = space.0.as_slice();
        let mut nodes = Vec::new();
        let mut stmt = self.conn.prepare(
            "SELECT node_id, envelope, payload FROM nodes WHERE space_id = ?1 ORDER BY node_id",
        )?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?;
        for row in rows {
            let (id, envelope, payload) = row?;
            nodes.push((id_of(&id)?, envelope, payload));
        }
        let mut naming_ops = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT op_id, body FROM naming_ops WHERE space_id = ?1 ORDER BY op_id")?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (id, body) = row?;
            naming_ops.push((id_of(&id)?.0, body));
        }
        let mut fts = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT node_id, body FROM nodes_fts WHERE space_id = ?1 ORDER BY node_id")?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, body) = row?;
            fts.push((id_of(&id)?, body));
        }
        let mut topic_rows = Vec::new();
        let mut stmt = self
            .conn
            .prepare("SELECT topic_id, body FROM topics WHERE space_id = ?1 ORDER BY topic_id")?;
        let rows = stmt.query_map(params![key], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (id, body) = row?;
            let id: [u8; 16] = id
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Corrupt("topic id is not 16 bytes".to_owned()))?;
            topic_rows.push((TopicId::from_bytes(id), body));
        }
        Ok(CacheSnapshot {
            nodes,
            naming_ops,
            layer2: self.layer2(space)?,
            fts,
            topic_rows,
        })
    }

    /// Stores the payload (and FTS row) of a node that is only known by its
    /// header, returning [`Ingest::AlreadyPresent`] otherwise.
    fn upgrade_payload(
        &mut self,
        space: SpaceId,
        node_id: NodeId,
        node: &passband_proto::WireNode,
        visibility: SpaceVisibility,
    ) -> Result<Ingest, CoreError> {
        let Some(payload) = node.payload.as_deref() else {
            return Ok(Ingest::AlreadyPresent);
        };
        let stored: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT payload FROM nodes WHERE space_id = ?1 AND node_id = ?2",
                params![space.0.as_slice(), node_id.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if stored.is_some_and(|payload| payload.is_some()) {
            return Ok(Ingest::AlreadyPresent);
        }
        let body = match visibility {
            SpaceVisibility::E2eePrivate => None,
            _ => search::payload_text(payload),
        };
        let tx = self.conn.savepoint()?;
        tx.execute(
            "UPDATE nodes SET payload = ?3 WHERE space_id = ?1 AND node_id = ?2",
            params![space.0.as_slice(), node_id.0.as_slice(), payload],
        )?;
        if let Some(text) = body {
            tx.execute(
                "DELETE FROM nodes_fts WHERE node_id = ?1 AND space_id = ?2",
                params![node_id.0.as_slice(), space.0.as_slice()],
            )?;
            tx.execute(
                "INSERT INTO nodes_fts (node_id, space_id, body) VALUES (?1, ?2, ?3)",
                params![node_id.0.as_slice(), space.0.as_slice(), text],
            )?;
        }
        tx.commit()?;
        Ok(Ingest::Inserted)
    }

    /// Visibility of a Space, or `None` when this cache has never seen it.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn visibility(&self, space: SpaceId) -> Result<Option<SpaceVisibility>, CoreError> {
        let raw: Option<i64> = self
            .conn
            .query_row(
                "SELECT visibility FROM spaces WHERE space_id = ?1",
                params![space.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let raw = u8::try_from(raw)
            .map_err(|_| CoreError::Corrupt("space visibility out of range".to_owned()))?;
        SpaceVisibility::from_discriminant(raw)
            .map(Some)
            .ok_or_else(|| CoreError::Corrupt("space visibility out of range".to_owned()))
    }

    /// Stores one already-verified node.
    ///
    /// The caller is responsible for signature and payload verification; a Hub
    /// verified nothing into the client either. Re-ingesting a node already
    /// stored is a no-op, which makes a replayed frame log safe (`REQ-SYN-02`).
    ///
    /// # Errors
    /// - [`CoreError::UnknownSpace`] when the Space was never registered.
    /// - [`CoreError::ParentMissing`] when a parent is not cached yet; ingest in
    ///   causal order ([`sync::causal_order`] does that for a batch).
    /// - [`CoreError::NonceReuse`] when `(space, author, nonce)` already holds a
    ///   different node (RFC 003 §2.3, `REQ-SYN-07`).
    pub fn ingest_node(&mut self, node: &passband_proto::WireNode) -> Result<Ingest, CoreError> {
        self.ingest_node_at(node, None)
    }

    /// [`Self::ingest_node`], recording the Hub's `dag_nodes.seq` for this node.
    ///
    /// `seq` is what lets a later catch-up replay the Space **interleaved**
    /// instead of laying the naming log over every cached node (RFC 001 §3.6,
    /// finding 1 on #131). It is `None` for a node with no Hub position — an
    /// optimistic local write, or an archive that carries no positions — and the
    /// cache never invents one.
    ///
    /// # Errors
    /// See [`Self::ingest_node`].
    pub fn ingest_node_at(
        &mut self,
        node: &passband_proto::WireNode,
        seq: Option<u64>,
    ) -> Result<Ingest, CoreError> {
        let space = node.envelope.space_id;
        let Some(visibility) = self.visibility(space)? else {
            return Err(CoreError::UnknownSpace(space));
        };
        let node_id = passband_proto::node_id(&node.envelope);
        if self.has_node(space, node_id)? {
            // A purged node arrives as a header with `payload: None`, and a
            // NodeId does not cover the payload, so the same id can show up
            // again carrying its body (a re-fetch, or a replay of an archive
            // that holds both). Storing "whichever came first" would make the
            // bytes depend on arrival order (REQ-SYN-02), so upgrade a
            // header-only row when the body finally appears.
            let outcome = self.upgrade_payload(space, node_id, node, visibility)?;
            // A node first seen from a position-less source gains its position
            // when the stream finally carries it; that only adds information.
            if let Some(seq) = seq {
                self.conn.execute(
                    "UPDATE nodes SET stream_seq = ?3
                     WHERE space_id = ?1 AND node_id = ?2 AND stream_seq IS NULL",
                    params![
                        space.0.as_slice(),
                        node_id.0.as_slice(),
                        i64::from_ne_bytes(seq.to_ne_bytes())
                    ],
                )?;
            }
            return Ok(outcome);
        }
        self.check_nonce(space, node)?;
        self.check_parents(space, &node.envelope.parents)?;

        // Public bodies only. An E2EE Space's text is decrypted by the shell and
        // indexed there; it must never enter this plaintext index.
        let body = match visibility {
            SpaceVisibility::E2eePrivate => None,
            _ => node.payload.as_deref().and_then(search::payload_text),
        };

        let tx = self.conn.savepoint()?;
        tx.execute(
            "INSERT INTO nodes (
                space_id, node_id, author_id, device_seq, kind, target_id,
                authored_at_ms, client_nonce, envelope, payload, stream_seq
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                space.0.as_slice(),
                node_id.0.as_slice(),
                node.envelope.author.0.as_slice(),
                i64::from(node.envelope.device_seq),
                node.envelope.kind as i64,
                node.envelope.target.map(|t| t.0.to_vec()),
                node.envelope.authored_at_ms,
                node.envelope.client_nonce.as_slice(),
                passband_proto::canonical_cbor(&node.envelope),
                node.payload,
                seq.map(|seq| i64::from_ne_bytes(seq.to_ne_bytes())),
            ],
        )?;
        if let Some(text) = body {
            tx.execute(
                "INSERT INTO nodes_fts (node_id, space_id, body) VALUES (?1, ?2, ?3)",
                params![node_id.0.as_slice(), space.0.as_slice(), text],
            )?;
        }
        tx.commit()?;
        Ok(Ingest::Inserted)
    }

    /// Applies one already-verified naming op and persists the resulting Layer 2
    /// rows.
    ///
    /// # Where the op's order comes from
    ///
    /// RFC 001 §3.6 fixes the total order of `SignedNamingOp`s by space `seq`, and
    /// this cache does not store `seq`: `naming_ops` orders by `rowid`, which is
    /// insertion order. The two agree only when every op entered from a Hub frame
    /// in the order the Hub sent it — which is the common case, and not the only
    /// one:
    ///
    /// * an op applied optimistically here (a carve the user just made) is stored
    ///   *before* the Hub sequences it, so later-arriving ops the Hub sequenced
    ///   earlier land above it;
    /// * an op that arrived ahead of its node is stored unapplied, and a later
    ///   pass replays the whole table.
    ///
    /// So the parameter is the caller's statement about provenance, not something
    /// this function can infer:
    ///
    /// * [`NamingOrder::Stream`] — this op's position is the Hub's `seq` order.
    ///   The stored table is then a stream, and it is replayed **in storage
    ///   order** ([`passband_dag::replay_seq`]).
    /// * [`NamingOrder::Recovery`] — this op has no Hub position in this input:
    ///   an optimistic local apply, a `FrontierReply`, or an archive whose frame
    ///   order is whatever the exporter wrote. The table is then not a stream,
    ///   so replay uses the seq-less rule ([`passband_dag::replay`], RFC 003
    ///   §1.4).
    ///
    /// Once any recovery-positioned op is stored, every later replay of the
    /// Space takes the recovery path until the Hub's stream arrives and the
    /// cursor proves the client is current. That is the honest reading: a table
    /// mixing two orders is not ordered by either.
    ///
    /// One whose preconditions are gone is *skipped* rather than corrupting the
    /// partition. Applying the same op twice is a no-op.
    ///
    /// # Errors
    /// Returns [`CoreError::UnknownSpace`] for an unregistered Space, and
    /// [`CoreError::Refused`] when replay rejects the log outright.
    pub fn ingest_naming_op(
        &mut self,
        op: &SignedNamingOp,
        order: NamingOrder,
    ) -> Result<Ingest, CoreError> {
        self.ingest_naming_op_at(op, order, None)
    }

    /// [`Self::ingest_naming_op`], also recording the Hub's `space_events.seq`.
    ///
    /// `seq` is optional and independent of `order`: a delta batch knows it is in
    /// stream order even when the transport could not say where the run started.
    /// With it the table holds real positions, and a catch-up replays the Space
    /// **interleaved** — nodes and ops at their one Hub order — instead of laying
    /// the op log over every cached node, which is what let a later op reapply an
    /// earlier carve over an already-cached node (finding 1 on #131).
    ///
    /// # Errors
    /// See [`Self::ingest_naming_op`].
    pub fn ingest_naming_op_at(
        &mut self,
        op: &SignedNamingOp,
        order: NamingOrder,
        seq: Option<u64>,
    ) -> Result<Ingest, CoreError> {
        if self.visibility(op.space_id)?.is_none() {
            return Err(CoreError::UnknownSpace(op.space_id));
        }
        if let Some(applied) = self.naming_op_applied(op.space_id, *op.op_id)? {
            // Stored: already applied is a duplicate; stored-but-not-applied
            // is an op that arrived before its node and gets another chance.
            if applied {
                return Ok(Ingest::AlreadyPresent);
            }
            return Ok(if self.replay_naming_log(op.space_id)? > 0 {
                Ingest::Inserted
            } else {
                Ingest::Skipped
            });
        }
        // The pending op is handed to the replay explicitly: it is not in the
        // table yet, and the interleaved pass has to include its position.
        let (state, applied_ops) = self.replay_from_topology(op.space_id, Some((op, seq)))?;
        let applied = applied_ops.contains(&*op.op_id);
        // The table is a stream only if every op already stored arrived in stream
        // order **and** this one did. One locally-authored op makes the table a
        // mixture of two orders, and neither is the Space's total order
        // (RFC 001 §3.6).
        let stream_ordered =
            order == NamingOrder::Stream && self.naming_log_is_stream_ordered(op.space_id)?;
        let tx = self.conn.savepoint()?;
        tx.execute(
            "INSERT INTO naming_ops (space_id, op_id, body, applied, stream_ordered, stream_seq)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                op.space_id.0.as_slice(),
                op.op_id.as_slice(),
                passband_proto::canonical_cbor(op),
                i64::from(applied),
                i64::from(stream_ordered),
                seq.map(|seq| i64::from_ne_bytes(seq.to_ne_bytes())),
            ],
        )?;
        if applied {
            write_layer2(&tx, op.space_id, &state)?;
        }
        tx.commit()?;
        Ok(if applied {
            Ingest::Inserted
        } else {
            Ingest::Skipped
        })
    }

    /// Replays the Space from its node topology and returns the resulting Layer 2
    /// state plus the op ids that applied.
    ///
    /// **Interleaved wherever the cache holds Hub positions** (finding 1 on #131):
    /// `dag_nodes.seq` and `space_events.seq` come from one Hub counter, so an op
    /// log laid over the final node set lets an earlier carve take a node the Hub
    /// sequenced after it, silently moving it. When a position is missing for
    /// either half the stream cannot be claimed, and the rule that *can* be
    /// supported is used: seq order if the op log is stream-ordered, otherwise the
    /// seq-less recovery rule (RFC 003 §1.4).
    ///
    /// Replay always starts from [`Self::topology_only_state`], never from the
    /// stored rows: the rows are this pass's output, so replaying over them would
    /// let every op see what a later op produced (`REQ-DAG-13`).
    fn replay_from_topology(
        &self,
        space: SpaceId,
        pending: Option<(&SignedNamingOp, Option<u64>)>,
    ) -> Result<(SpaceState, Vec<[u8; 32]>), CoreError> {
        let mut state = self.topology_only_state(space)?;
        if let Some(steps) = self.stream_steps(space, pending)? {
            let report = passband_dag::replay_stream(&mut state, &steps);
            return Ok((state, report.applied_ops));
        }
        let mut log = self.naming_ops(space)?;
        let ordered = self.naming_log_is_stream_ordered(space)?;

        if let Some((op, _)) = pending {
            log.push(op.clone());
        }
        let report = if ordered {
            replay::replay_seq(&mut state, &log)
        } else {
            replay::replay(&mut state, &log)
        }
        .map_err(CoreError::Refused)?;
        Ok((state, report.applied))
    }

    /// Whether every stored naming op of `space` is at its Hub stream position.
    ///
    /// `false` as soon as one op was applied locally before the Hub sequenced it:
    /// the table then mixes two orders, and neither is the Space's total order
    /// (RFC 001 §3.6). Callers use this to decide between
    /// [`passband_dag::replay_seq`] and the seq-less recovery rule.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn naming_order_is_stream_order(&self, space: SpaceId) -> Result<bool, CoreError> {
        self.naming_log_is_stream_ordered(space)
    }

    fn naming_log_is_stream_ordered(&self, space: SpaceId) -> Result<bool, CoreError> {
        let unordered: i64 = self.conn.query_row(
            "SELECT count(*) FROM naming_ops WHERE space_id = ?1 AND stream_ordered = 0",
            params![space.0.as_slice()],
            |row| row.get(0),
        )?;
        Ok(unordered == 0)
    }

    /// The Layer 2 rows for a Space, with every topic's `leaves` derived from
    /// the current partition.
    ///
    /// `leaves` is a pure function of the nodes and the partition
    /// (`REQ-DAG-03`), so the cache never stores it: a stored copy would only
    /// be refreshed when a naming op applied, and its bytes would then depend
    /// on whether nodes arrived before or after that op — exactly the
    /// arrival-order dependence `REQ-SYN-02` forbids.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn layer2(&self, space: SpaceId) -> Result<Layer2Snapshot, CoreError> {
        let state = self.space_state(space)?;
        Ok(Layer2Snapshot {
            topics: state.topics,
            merge_homes: state.merge_homes,
            move_ledger: state.move_ledger,
        })
    }

    /// Node ids of a Space in deterministic causal order: every parent before
    /// its children (RFC 001 §4.2).
    ///
    /// A real topological sort over stored headers, so a flat reader still sees
    /// a merge's parents first — an `ORDER BY seq` would not.
    ///
    /// Among the nodes that are ready at the same moment (siblings, a reply
    /// against a newer message authored elsewhere) the tie-break is
    /// `(authored_at_ms, NodeId)`, so a stream reads in the order people wrote
    /// rather than in hash order. RFC 001 §4.2 only requires
    /// parents-before-children, so this stays conformant and stays
    /// deterministic: the key is entirely inside the signed envelope.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read, and [`CoreError::Corrupt`]
    /// when the cached headers contain a cycle or a missing parent.
    pub fn linear_stream(&self, space: SpaceId) -> Result<Vec<NodeId>, CoreError> {
        let headers = self.headers(space)?;
        let authored: BTreeMap<NodeId, i64> = headers
            .iter()
            .map(|header| (header.node_id, header.authored_at_ms))
            .collect();
        let dag = Self::dag_of(headers)?;
        Ok(dag.topological_order_by(|id, _| (authored.get(id).copied().unwrap_or(0), *id)))
    }

    /// Full-text search over public, non-E2EE bodies (`REQ-ECO-09`).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read, including an FTS5 syntax
    /// error in `q`, which the caller should show as "bad query" rather than
    /// swallowing.
    pub fn search(&self, space: SpaceId, q: &str, limit: u32) -> Result<Vec<SearchHit>, CoreError> {
        search::query(&self.conn, space, q, limit)
    }

    /// Ownership of every node in a Space, from the single pure resolver
    /// (AGENTS.md rule 2).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn ownership(&self, space: SpaceId) -> Result<Ownership, CoreError> {
        Ok(resolve(&self.space_state(space)?))
    }

    /// Leaves of one topic (`REQ-DAG-03`), derived, never stored twice.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn topic_leaves(
        &self,
        space: SpaceId,
        topic: TopicId,
    ) -> Result<BTreeSet<NodeId>, CoreError> {
        let state = self.space_state(space)?;
        let ownership = resolve(&state);
        Ok(passband_dag::ownership::leaves_for(
            &ownership, topic, &state,
        ))
    }

    /// Rebuilds an in-memory [`SpaceState`] from the cache.
    ///
    /// This is the bridge that lets every derived read reuse `passband-dag`
    /// instead of reimplementing the partition.
    ///
    /// # Why the nodes come back without the Layer 2 rows
    ///
    /// The returned state holds the cached node headers and **no** topics,
    /// `merge_homes` or `move_ledger`. That is deliberate: `topics` is not data,
    /// it is the *result* of replaying the naming log in an order, so a caller
    /// that is about to replay a log has to start from a state where the
    /// partition has not been decided yet. Handing it the stored rows would let
    /// each op see rows a later op had produced, which both hides the order
    /// (`REQ-DAG-13`) and makes a "replay" a no-op that merely re-asserts what
    /// is on disk.
    ///
    /// Use [`Self::stored_state`] to read what the cache actually holds, and
    /// [`Self::space_state`] to read the derived view (topics plus `leaves`).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn topology_only_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = SpaceState::new();
        for header in self.headers(space)? {
            state.nodes.insert(header.node_id, header);
        }
        // The anchors are not derived from the op order — a merge's continuing
        // side is a client choice no signature carries (issue #69) — so they are
        // restored, not recomputed.
        state.merge_homes = read_merge_homes(&self.conn, space)?;
        Ok(state)
    }

    /// The Layer 2 rows exactly as stored, with no re-derivation.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn stored_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = self.topology_only_state(space)?;
        state.topics = read_topics(&self.conn, space)?;
        state.move_ledger = read_move_ledger(&self.conn, space)?;
        Ok(state)
    }

    /// The cache's own view of a Space: stored rows plus the derived `leaves`.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn space_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = self.stored_state(space)?;
        // Stored topics carry no leaves (see `layer2`); derive them with the
        // same pure resolver a Hub uses.
        let ownership = resolve(&state);
        let leaves: Vec<(TopicId, BTreeSet<NodeId>)> = state
            .topics
            .keys()
            .map(|id| {
                (
                    *id,
                    passband_dag::ownership::leaves_for(&ownership, *id, &state),
                )
            })
            .collect();
        for (id, set) in leaves {
            if let Some(topic) = state.topics.get_mut(&id) {
                topic.leaves = set.into();
            }
        }
        Ok(state)
    }

    /// Every cached node of a Space with its payload, keyed by id.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn nodes(
        &self,
        space: SpaceId,
    ) -> Result<BTreeMap<NodeId, passband_proto::WireNode>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT node_id, envelope, payload FROM nodes WHERE space_id = ?1")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, envelope, payload) = row?;
            out.insert(
                id_of(&id)?,
                passband_proto::WireNode {
                    envelope: passband_proto::decode_node(&envelope)?,
                    payload,
                },
            );
        }
        Ok(out)
    }

    /// Queues an optimistic draft, returning `true` when it was newly queued.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn enqueue(&self, write: &PendingWrite) -> Result<bool, CoreError> {
        outbox::enqueue(&self.conn, write)
    }

    /// Number of queued drafts, without materializing them.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn outbox_len(&self) -> Result<usize, CoreError> {
        outbox::len(&self.conn)
    }

    /// Unacknowledged drafts in authoring order, surviving restarts.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad row.
    pub fn outbox(&self) -> Result<Vec<PendingWrite>, CoreError> {
        outbox::pending(&self.conn)
    }

    /// Records a failed delivery attempt, returning the new count.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn record_attempt(
        &self,
        space: SpaceId,
        author: passband_proto::PrincipalId,
        nonce: [u8; 16],
    ) -> Result<Option<u32>, CoreError> {
        outbox::record_attempt(&self.conn, space, author, nonce)
    }

    /// Marks a queued draft as refused by the Hub, returning `true` when a row
    /// was updated. Refused drafts stay visible and are never resubmitted.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn refuse(
        &self,
        space: SpaceId,
        author: passband_proto::PrincipalId,
        nonce: [u8; 16],
        code: &passband_proto::RefusalCode,
    ) -> Result<bool, CoreError> {
        outbox::refuse(&self.conn, space, author, nonce, code)
    }

    /// Applies stored naming ops whose node has since arrived, returning
    /// `true` when anything changed.
    ///
    /// # Errors
    /// Returns [`CoreError`] on a failed replay or write.
    pub fn retry_unapplied_ops(&mut self, space: SpaceId) -> Result<u64, CoreError> {
        self.replay_naming_log(space)
    }

    /// Drops an acknowledged draft, returning `true` when a row was removed.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn acknowledge(
        &self,
        space: SpaceId,
        author: passband_proto::PrincipalId,
        nonce: [u8; 16],
    ) -> Result<bool, CoreError> {
        outbox::acknowledge(&self.conn, space, author, nonce)
    }

    pub(crate) fn cached_node_ids(&self, space: SpaceId) -> Result<Vec<NodeId>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT node_id FROM nodes WHERE space_id = ?1")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(id_of(&row?)?);
        }
        Ok(out)
    }

    /// Builds the causal graph from already-read headers, so a caller that
    /// needs both the rows and the graph shape reads the table once.
    fn dag_of(mut pending: Vec<NodeHeader>) -> Result<Dag, CoreError> {
        let mut dag = Dag::new();
        pending.sort_by_key(|header| header.node_id);
        let mut stalled = false;
        loop {
            let mut progress = false;
            let mut still_pending = Vec::with_capacity(pending.len());
            for header in pending {
                match dag.insert(header.node_id, header.parents.clone()) {
                    Ok(()) => progress = true,
                    Err(passband_dag::DagError::DuplicateNode(_)) => {},
                    Err(passband_dag::DagError::UnknownParent(_)) => still_pending.push(header),
                }
            }
            pending = still_pending;
            if pending.is_empty() {
                break;
            }
            if !progress {
                if stalled {
                    return Err(CoreError::Corrupt(
                        "cached headers contain a parent cycle or an uncached parent".to_owned(),
                    ));
                }
                stalled = true;
            }
        }
        Ok(dag)
    }

    fn headers(&self, space: SpaceId) -> Result<Vec<NodeHeader>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT node_id, kind, target_id, authored_at_ms, envelope
             FROM nodes WHERE space_id = ?1",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, target, authored_at_ms, envelope) = row?;
            let node: Node = passband_proto::decode_node(&envelope)?;
            let node_id = id_of(&id)?;
            if node.kind as i64 != kind {
                return Err(CoreError::Corrupt(
                    "stored kind disagrees with the signed envelope".to_owned(),
                ));
            }
            out.push(NodeHeader {
                node_id,
                parents: node.parents,
                kind: node.kind,
                target: target.as_deref().map(id_of).transpose()?,
                authored_at_ms,
            });
        }
        Ok(out)
    }

    /// `Some(true)` when the op is stored and applied, `Some(false)` when it is
    /// stored but its node had not arrived yet, `None` when it is new.
    fn naming_op_applied(
        &self,
        space: SpaceId,
        op_id: [u8; 32],
    ) -> Result<Option<bool>, CoreError> {
        let row: Option<i64> = self
            .conn
            .query_row(
                "SELECT applied FROM naming_ops WHERE space_id = ?1 AND op_id = ?2",
                params![space.0.as_slice(), op_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(row.map(|applied| applied != 0))
    }

    /// Replays the whole naming log and rewrites Layer 2 if any stored op can
    /// now apply.
    ///
    /// An op is stored before its effect (a crash-free archive, a frontier
    /// diff that sent the log first), so an op that arrived ahead of its node
    /// must not be lost. Replay is idempotent by `op_id`, so re-running the
    /// log costs one pass and converges.
    ///
    /// How many ops are stored but not yet reflected in Layer 2.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn unapplied_op_count(&self, space: SpaceId) -> Result<u64, CoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT count(*) FROM naming_ops WHERE space_id = ?1 AND applied = 0",
            params![space.0.as_slice()],
            |row| row.get(0),
        )?;
        u64::try_from(count).map_err(|_| CoreError::Corrupt("negative op count".to_owned()))
    }

    pub(crate) fn replay_naming_log(&mut self, space: SpaceId) -> Result<u64, CoreError> {
        let waiting = self.unapplied_ops(space)?;
        let (state, applied_ids) = self.replay_from_topology(space, None)?;
        let applied: Vec<[u8; 32]> = waiting
            .iter()
            .filter(|id| applied_ids.contains(*id))
            .copied()
            .collect();
        if applied.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.savepoint()?;
        write_layer2(&tx, space, &state)?;
        for op_id in &applied {
            tx.execute(
                "UPDATE naming_ops SET applied = 1 WHERE space_id = ?1 AND op_id = ?2",
                params![space.0.as_slice(), op_id.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(u64::try_from(applied.len()).unwrap_or(u64::MAX))
    }

    /// The Space's stream as `passband_dag` steps, in Hub `seq` order, when every
    /// cached node and op carries a position.
    ///
    /// `None` means the cache cannot claim the interleaving: at least one node or
    /// op has no known Hub position (a node that only ever existed locally, or an
    /// optimistic op the Hub has not sequenced yet). The caller then falls back to
    /// the op-log rule it can honestly support.
    ///
    /// A multi-parent merge's continuing side is not a function of the op order —
    /// no signature carries it (#69) — so it is read from the stored
    /// `merge_homes` rows rather than derived at the position.
    fn stream_steps(
        &self,
        space: SpaceId,
        pending: Option<(&SignedNamingOp, Option<u64>)>,
    ) -> Result<Option<Vec<passband_dag::StreamStep>>, CoreError> {
        let mut steps: Vec<(i64, passband_dag::StreamStep)> = Vec::new();
        let anchors = read_merge_homes(&self.conn, space)?;
        let mut stmt = self.conn.prepare(
            "SELECT node_id, authored_at_ms, envelope, stream_seq
             FROM nodes WHERE space_id = ?1",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        })?;
        for row in rows {
            let (id, authored_at_ms, envelope, seq) = row?;
            let Some(seq) = seq else {
                return Ok(None);
            };
            let node: passband_proto::Node = passband_proto::decode_node(&envelope)?;
            let header = passband_dag::NodeHeader {
                node_id: id_of(&id)?,
                parents: node.parents.clone(),
                kind: node.kind,
                target: node.target,
                authored_at_ms,
            };
            let step = if node.parents.len() > 1 {
                match anchors.get(&header.node_id).copied() {
                    Some(anchor) => passband_dag::StreamStep::merge(header, anchor),
                    // A merge with no recorded continuing side cannot be placed,
                    // and guessing one would move the node.
                    None => return Ok(None),
                }
            } else {
                passband_dag::StreamStep::node(header)
            };
            steps.push((seq, step));
        }
        let mut stmt = self
            .conn
            .prepare("SELECT body, stream_seq FROM naming_ops WHERE space_id = ?1")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
        })?;
        for row in rows {
            let (body, seq) = row?;
            let Some(seq) = seq else {
                return Ok(None);
            };
            let op: SignedNamingOp = passband_proto::canonical_decode(&body)?;
            steps.push((seq, passband_dag::StreamStep::naming(op)));
        }
        // The op being ingested is not stored yet, so its position is supplied by
        // the caller rather than read back. An op with no Hub position means the
        // interleaving cannot be claimed at all.
        if let Some((op, seq)) = pending {
            let Some(seq) = seq else {
                return Ok(None);
            };
            steps.push((
                i64::from_ne_bytes(seq.to_ne_bytes()),
                passband_dag::StreamStep::naming(op.clone()),
            ));
        }
        steps.sort_by_key(|(seq, _)| *seq);
        Ok(Some(steps.into_iter().map(|(_, step)| step).collect()))
    }

    /// Op ids stored but not yet reflected in the layer 2 tables.
    fn unapplied_ops(&self, space: SpaceId) -> Result<Vec<[u8; 32]>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id FROM naming_ops WHERE space_id = ?1 AND applied = 0 ORDER BY rowid",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let id: [u8; 32] = row?
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Corrupt("op id is not 32 bytes".to_owned()))?;
            out.push(id);
        }
        Ok(out)
    }

    /// The `op_id` of the most recently applied naming op in `space`, if any.
    ///
    /// Local naming ops chain `prev_op_id` onto this head so rapid sequences
    /// (including same-millisecond `Undo` that restores the same `TopicId` and
    /// slug) stay causally ordered under `replay::deterministic_order` and
    /// never collide on `op_id` (RFC 001 §3.6).
    pub(crate) fn last_applied_naming_op_id(
        &self,
        space: SpaceId,
    ) -> Result<Option<[u8; 32]>, CoreError> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT op_id FROM naming_ops
                 WHERE space_id = ?1 AND applied = 1
                 ORDER BY rowid DESC LIMIT 1",
                params![space.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match row {
            Some(bytes) => {
                let id: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| CoreError::Corrupt("op id is not 32 bytes".to_owned()))?;
                Ok(Some(id))
            },
            None => Ok(None),
        }
    }

    fn naming_ops(&self, space: SpaceId) -> Result<Vec<SignedNamingOp>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM naming_ops WHERE space_id = ?1 ORDER BY rowid")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(passband_proto::canonical_decode(&row?)?);
        }
        Ok(out)
    }

    fn has_node(&self, space: SpaceId, node: NodeId) -> Result<bool, CoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM nodes WHERE space_id = ?1 AND node_id = ?2",
                params![space.0.as_slice(), node.0.as_slice()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    fn check_nonce(
        &self,
        space: SpaceId,
        node: &passband_proto::WireNode,
    ) -> Result<(), CoreError> {
        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT node_id FROM nodes
                 WHERE space_id = ?1 AND author_id = ?2 AND client_nonce = ?3",
                params![
                    space.0.as_slice(),
                    node.envelope.author.0.as_slice(),
                    node.envelope.client_nonce.as_slice(),
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(existing) = existing else {
            return Ok(());
        };
        // A re-delivery of the *same* node never reaches here: the id is a
        // content address, so `has_node` above already answered `AlreadyPresent`.
        // Arriving with a stored nonce therefore always means a different node.
        Err(CoreError::NonceReuse {
            existing: id_of(&existing)?,
        })
    }

    fn check_parents(&self, space: SpaceId, parents: &[NodeId]) -> Result<(), CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT 1 FROM nodes WHERE space_id = ?1 AND node_id = ?2")?;
        for parent in parents {
            let present = stmt
                .query_row(params![space.0.as_slice(), parent.0.as_slice()], |_| Ok(()))
                .optional()?
                .is_some();
            if !present {
                return Err(CoreError::ParentMissing(*parent));
            }
        }
        Ok(())
    }
}

fn id_of(bytes: &[u8]) -> Result<NodeId, CoreError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CoreError::Corrupt("id is not 32 bytes".to_owned()))?;
    Ok(NodeId(arr))
}

fn write_layer2(
    tx: &rusqlite::Savepoint<'_>,
    space: SpaceId,
    state: &SpaceState,
) -> Result<(), CoreError> {
    for table in ["topics", "merge_homes", "move_ledger"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE space_id = ?1"),
            params![space.0.as_slice()],
        )?;
    }
    for (topic_id, topic) in &state.topics {
        // `leaves` is derived on read, never stored (see `SpaceCache::layer2`).
        let mut stored = topic.clone();
        stored.leaves = BTreeSet::new().into();
        tx.execute(
            "INSERT INTO topics (space_id, topic_id, body) VALUES (?1, ?2, ?3)",
            params![
                space.0.as_slice(),
                topic_id.as_bytes().as_slice(),
                passband_proto::canonical_cbor(&stored),
            ],
        )?;
    }
    for (node, home) in &state.merge_homes {
        tx.execute(
            "INSERT INTO merge_homes (space_id, node_id, home_node_id) VALUES (?1, ?2, ?3)",
            params![space.0.as_slice(), node.0.as_slice(), home.0.as_slice()],
        )?;
    }
    for entry in &state.move_ledger {
        tx.execute(
            "INSERT INTO move_ledger (space_id, body) VALUES (?1, ?2)",
            params![space.0.as_slice(), passband_proto::canonical_cbor(entry)],
        )?;
    }
    Ok(())
}

fn read_topics(conn: &Connection, space: SpaceId) -> Result<BTreeMap<TopicId, Topic>, CoreError> {
    let mut stmt = conn.prepare("SELECT body FROM topics WHERE space_id = ?1")?;
    let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let mut out = BTreeMap::new();
    for row in rows {
        let topic: Topic = passband_proto::canonical_decode(&row?)?;
        out.insert(topic.topic_id, topic);
    }
    Ok(out)
}

fn read_merge_homes(
    conn: &Connection,
    space: SpaceId,
) -> Result<BTreeMap<NodeId, NodeId>, CoreError> {
    let mut stmt =
        conn.prepare("SELECT node_id, home_node_id FROM merge_homes WHERE space_id = ?1")?;
    let rows = stmt.query_map(params![space.0.as_slice()], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (node, home) = row?;
        out.insert(id_of(&node)?, id_of(&home)?);
    }
    Ok(out)
}

fn read_move_ledger(conn: &Connection, space: SpaceId) -> Result<Vec<MoveEntry>, CoreError> {
    let mut stmt =
        conn.prepare("SELECT body FROM move_ledger WHERE space_id = ?1 ORDER BY rowid")?;
    let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(passband_proto::canonical_decode(&row?)?);
    }
    Ok(out)
}

fn migrations(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        r"
        BEGIN;
        CREATE TABLE IF NOT EXISTS spaces (
            space_id   BLOB PRIMARY KEY CHECK (length(space_id) = 32),
            visibility INTEGER NOT NULL CHECK (visibility BETWEEN 0 AND 2)
        );

        CREATE TABLE IF NOT EXISTS nodes (
            space_id       BLOB    NOT NULL REFERENCES spaces (space_id),
            node_id        BLOB    NOT NULL CHECK (length(node_id) = 32),
            author_id      BLOB    NOT NULL CHECK (length(author_id) = 32),
            device_seq     INTEGER NOT NULL CHECK (device_seq BETWEEN 0 AND 4294967295),
            kind           INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 10),
            target_id      BLOB    CHECK (target_id IS NULL OR length(target_id) = 32),
            authored_at_ms INTEGER NOT NULL,
            client_nonce   BLOB    NOT NULL CHECK (length(client_nonce) = 16),
            envelope       BLOB    NOT NULL,
            payload        BLOB,
            -- The Hub's `dag_nodes.seq` for this node, when the client learned it
            -- (RFC 001 §3.6). NULL for a node that only ever existed locally.
            --
            -- The cache needs it because replay is a *stream* problem: a node
            -- posted after a carve was not present when the carve ran, so
            -- replaying the naming log over the whole node set places it in the
            -- wrong room. `rowid` cannot stand in for this, for the same reason it
            -- cannot for ops: an optimistic local write lands first.
            stream_seq     INTEGER,
            PRIMARY KEY (space_id, node_id),
            -- The client half of REQ-SYN-01/07: one nonce, one node.
            UNIQUE (space_id, author_id, client_nonce)
        );

        -- `applied` is 0 while an op is stored but its effect is not in the
        -- layer 2 tables: it arrived before the node it names. Such an op is
        -- retried, never silently forgotten.
        CREATE TABLE IF NOT EXISTS naming_ops (
            space_id BLOB    NOT NULL REFERENCES spaces (space_id),
            op_id    BLOB    NOT NULL CHECK (length(op_id) = 32),
            body     BLOB    NOT NULL,
            applied  INTEGER NOT NULL DEFAULT 1,
            -- 1 when this op's position in this table is the Hub's `seq` order,
            -- 0 when it is merely where the client happened to store it.
            --
            -- RFC 001 §3.6 fixes the total order by space `seq`, and this table
            -- has no `seq` column: `rowid` is insertion order. An op applied
            -- optimistically (a carve the user just made, before the Hub saw it)
            -- inserts at the end while ops the Hub sequenced earlier may still
            -- arrive, so `rowid` order is not stream order. Replay consults this
            -- flag rather than assuming.
            stream_ordered INTEGER NOT NULL DEFAULT 1,
            -- The Hub's `space_events.seq` for this op, when the client learned
            -- it. NULL for an op with no Hub position (an optimistic local apply),
            -- which keeps the table from claiming an order it does not have.
            stream_seq     INTEGER,
            PRIMARY KEY (space_id, op_id)
        );

        CREATE TABLE IF NOT EXISTS topics (
            space_id BLOB NOT NULL REFERENCES spaces (space_id),
            -- A topic id is a UUIDv7, so 16 bytes, not a digest (RFC 001 §3.1).
            topic_id BLOB NOT NULL CHECK (length(topic_id) = 16),
            body     BLOB NOT NULL,
            PRIMARY KEY (space_id, topic_id)
        );

        CREATE TABLE IF NOT EXISTS merge_homes (
            space_id     BLOB NOT NULL REFERENCES spaces (space_id),
            node_id      BLOB NOT NULL CHECK (length(node_id) = 32),
            home_node_id BLOB NOT NULL CHECK (length(home_node_id) = 32),
            PRIMARY KEY (space_id, node_id)
        );

        -- Last fully applied Hub cursor per Space (RFC 003 §2.3). u64s are
        -- stored as their two's-complement bit pattern.
        CREATE TABLE IF NOT EXISTS sync_cursors (
            space_id BLOB    PRIMARY KEY REFERENCES spaces (space_id),
            epoch    INTEGER NOT NULL,
            seq      INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS move_ledger (
            space_id BLOB NOT NULL REFERENCES spaces (space_id),
            body     BLOB NOT NULL
        );

        -- Only public, non-E2EE bodies are ever inserted here (AGENTS.md rule 3).
        CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
            node_id  UNINDEXED,
            space_id UNINDEXED,
            body
        );
        COMMIT;
        ",
    )?;
    // A cache created before `naming_ops.applied` existed keeps its rows and
    // treats every stored op as applied, which is what it was.
    let present: bool = conn
        .prepare("SELECT 1 FROM pragma_table_info('naming_ops') WHERE name = 'applied'")?
        .exists([])?;
    if !present {
        conn.execute_batch("ALTER TABLE naming_ops ADD COLUMN applied INTEGER NOT NULL DEFAULT 1")?;
    }
    // A cache created before `naming_ops.stream_ordered` existed cannot prove its
    // rows are in stream order, so it starts pessimistic. A row that is really in
    // stream order replays the same under recovery order, so the only cost is a
    // sort; claiming stream order it does not have would reorder the Hub.
    let ordered: bool = conn
        .prepare("SELECT 1 FROM pragma_table_info('naming_ops') WHERE name = 'stream_ordered'")?
        .exists([])?;
    if !ordered {
        conn.execute_batch(
            "ALTER TABLE naming_ops ADD COLUMN stream_ordered INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    // A cache created before `stream_seq` existed knows no Hub positions, so the
    // columns start NULL — the honest answer, not a made-up order.
    for (table, column) in [("nodes", "stream_seq"), ("naming_ops", "stream_seq")] {
        let present: bool = conn
            .prepare(&format!(
                "SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{column}'"
            ))?
            .exists([])?;
        if !present {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} INTEGER"))?;
        }
    }
    Ok(())
}

/// Default lens for a topic created by a client, so callers do not have to reach
/// into `passband-proto` for one constant.
pub const DEFAULT_LENS: LensKind = LensKind::Stream;
