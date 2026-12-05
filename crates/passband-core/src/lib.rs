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
//! * [`Outbox`] — crash-safe, idempotent optimistic writes (RFC 003 §2.3).
//! * [`sync::apply_log`] — replay of a recorded frame log with exactness
//!   guarantees (`REQ-SYN-02`).
//!
//! What is not here yet: the Hub transport (QUIC/WS session, M1-07), and the
//! UniFFI/wasm bindings. Those land in M1-10b; shipping a binding that exposes a
//! transport-less core would be a stub, and a stub is worse than an absence.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use passband_dag::ownership::{Ownership, resolve};
use passband_dag::state::{NodeHeader, SpaceState};
use passband_dag::{Dag, replay};
use passband_proto::{
    LensKind, MoveEntry, Node, NodeId, SignedNamingOp, SpaceId, SpaceVisibility, Topic, TopicId,
};
use rusqlite::{Connection, OptionalExtension, params};

pub mod error;
pub mod outbox;
pub mod search;
pub mod sync;

pub use error::CoreError;
pub use outbox::PendingWrite;
pub use search::SearchHit;
pub use sync::{FrameLog, SyncOutcome};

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
        self.conn.execute(
            "INSERT INTO spaces (space_id, visibility) VALUES (?1, ?2)
             ON CONFLICT(space_id) DO UPDATE SET visibility = excluded.visibility",
            params![cfg.space_id.0.as_slice(), cfg.visibility as u8],
        )?;
        Ok(())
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
        let space = node.envelope.space_id;
        let Some(visibility) = self.visibility(space)? else {
            return Err(CoreError::UnknownSpace(space));
        };
        let node_id = passband_proto::node_id(&node.envelope);
        if self.has_node(space, node_id)? {
            return Ok(Ingest::AlreadyPresent);
        }
        self.check_nonce(space, node)?;
        self.check_parents(space, &node.envelope.parents)?;

        // Public bodies only. An E2EE Space's text is decrypted by the shell and
        // indexed there; it must never enter this plaintext index.
        let body = match visibility {
            SpaceVisibility::E2eePrivate => None,
            _ => node.payload.as_deref().and_then(search::payload_text),
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO nodes (
                space_id, node_id, author_id, device_seq, kind, target_id,
                authored_at_ms, client_nonce, envelope, payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
    /// The op is replayed through [`passband_dag::replay`], so one whose
    /// preconditions are gone is *skipped* rather than corrupting the partition
    /// (RFC 001 §3.6). Applying the same op twice is a no-op.
    ///
    /// # Errors
    /// Returns [`CoreError::UnknownSpace`] for an unregistered Space, and
    /// [`CoreError::Refused`] when replay rejects the log outright.
    pub fn ingest_naming_op(&mut self, op: &SignedNamingOp) -> Result<Ingest, CoreError> {
        if self.visibility(op.space_id)?.is_none() {
            return Err(CoreError::UnknownSpace(op.space_id));
        }
        if self.has_naming_op(op.space_id, *op.op_id)? {
            return Ok(Ingest::AlreadyPresent);
        }
        let mut log = self.naming_ops(op.space_id)?;
        let mut state = self.space_state(op.space_id)?;
        log.push(op.clone());
        let report = replay::replay(&mut state, &log).map_err(CoreError::Refused)?;
        let applied = report.applied.contains(&op.op_id);

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO naming_ops (space_id, op_id, body) VALUES (?1, ?2, ?3)",
            params![
                op.space_id.0.as_slice(),
                op.op_id.as_slice(),
                passband_proto::canonical_cbor(op),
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

    /// Reads the persisted Layer 2 rows for a Space.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn layer2(&self, space: SpaceId) -> Result<Layer2Snapshot, CoreError> {
        Ok(Layer2Snapshot {
            topics: read_topics(&self.conn, space)?,
            merge_homes: read_merge_homes(&self.conn, space)?,
            move_ledger: read_move_ledger(&self.conn, space)?,
        })
    }

    /// Node ids of a Space in deterministic causal order: every parent before
    /// its children (RFC 001 §4.2).
    ///
    /// A real topological sort over stored headers, so a flat reader still sees
    /// a merge's parents first — an `ORDER BY seq` would not.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read, and [`CoreError::Corrupt`]
    /// when the cached headers contain a cycle or a missing parent.
    pub fn linear_stream(&self, space: SpaceId) -> Result<Vec<NodeId>, CoreError> {
        self.dag(space).map(|dag| dag.topological_order())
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
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn space_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = SpaceState::new();
        for header in self.headers(space)? {
            state.nodes.insert(header.node_id, header);
        }
        let snapshot = self.layer2(space)?;
        state.topics = snapshot.topics;
        state.merge_homes = snapshot.merge_homes;
        state.move_ledger = snapshot.move_ledger;
        Ok(state)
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

    fn dag(&self, space: SpaceId) -> Result<Dag, CoreError> {
        let mut dag = Dag::new();
        let mut pending = self.headers(space)?;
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

    fn has_naming_op(&self, space: SpaceId, op_id: [u8; 32]) -> Result<bool, CoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM naming_ops WHERE space_id = ?1 AND op_id = ?2",
                params![space.0.as_slice(), op_id.as_slice()],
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
    tx: &rusqlite::Transaction<'_>,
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
        tx.execute(
            "INSERT INTO topics (space_id, topic_id, body) VALUES (?1, ?2, ?3)",
            params![
                space.0.as_slice(),
                topic_id.as_bytes().as_slice(),
                passband_proto::canonical_cbor(topic),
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
            PRIMARY KEY (space_id, node_id),
            -- The client half of REQ-SYN-01/07: one nonce, one node.
            UNIQUE (space_id, author_id, client_nonce)
        );

        CREATE TABLE IF NOT EXISTS naming_ops (
            space_id BLOB NOT NULL REFERENCES spaces (space_id),
            op_id    BLOB NOT NULL CHECK (length(op_id) = 32),
            body     BLOB NOT NULL,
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
    Ok(())
}

/// Default lens for a topic created by a client, so callers do not have to reach
/// into `passband-proto` for one constant.
pub const DEFAULT_LENS: LensKind = LensKind::Stream;
