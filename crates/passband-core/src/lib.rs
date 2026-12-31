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
//! * `net` (feature `net`) — a [`transport::HubTransport`] over a real Hub's
//!   WebSocket listener. WebTransport is not implemented on the client yet.
//! * `ffi` (feature `uniffi`) — the generated Swift/Kotlin surface.
//!
//! The browser build compiles this same source with its own SQLite (`browser/`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use passband_dag::Dag;
use passband_dag::ownership::{Ownership, resolve};
use passband_dag::state::{NodeHeader, SpaceState};
use passband_proto::{
    LensKind, MoveEntry, Node, NodeId, SignedNamingOp, SpaceId, SpaceVisibility, StreamCursor,
    Topic, TopicId,
};
use rusqlite::{Connection, OptionalExtension, params};

pub mod authority;
pub mod engine;
pub mod error;
#[cfg(feature = "uniffi")]
pub mod ffi;
pub mod intake;
#[cfg(feature = "net")]
pub mod net;
pub mod outbox;
pub mod search;
pub mod sync;
pub mod target;
pub mod transport;
pub mod unfurl;
pub mod wire;

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!("passband_core");

pub use authority::{GovernanceChainEntry, GovernanceState, Grants, Keyset};
pub use engine::{
    Ack, AppliedNaming, ApplyExpectation, Core, Draft, EntryStatus, Environment, FlushReport,
    NodeSigner, RestoreOutcome, SpaceSync, SyncPath, SyncResult, SystemEnvironment, TimelineEntry,
};
pub use error::CoreError;
pub use intake::{Admission, IntakeVerifier, Verified};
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
    /// A naming op was newly stored but did not (yet) change Layer 2: it is
    /// waiting for a prerequisite node, or it verified and no longer applies
    /// to the current state (RFC 001 §3.6). Never returned for a row the cache
    /// already held — that is [`Ingest::AlreadyPresent`].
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

/// One stored naming op with its persisted status: `(op_id, body, status)`.
type StoredOp = ([u8; 32], SignedNamingOp, NamingStatus);

/// Whether a stored naming op is reflected in Layer 2.
///
/// The old two-state `applied` column could not tell "waiting for a node"
/// apart from "deterministically effect-free / permanently skipped", so a
/// retry could time-travel an old same-slug `Rename` past later history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamingStatus {
    /// Stored but its prerequisite (a node or topic) is missing; retried.
    Waiting = 0,
    /// Applied and reflected in Layer 2.
    Applied = 1,
    /// Legitimately effect-free (`Ok(false)`) or permanently skipped; never
    /// retried.
    Settled = 2,
}

impl NamingStatus {
    fn from_code(code: i64) -> Result<Self, CoreError> {
        match code {
            0 => Ok(Self::Waiting),
            1 => Ok(Self::Applied),
            2 => Ok(Self::Settled),
            _ => Err(CoreError::Corrupt(
                "naming op status out of range".to_owned(),
            )),
        }
    }

    fn code(self) -> i64 {
        self as i64
    }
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

    /// Runs `f` in one IMMEDIATE database transaction: the write lock is
    /// taken before the first statement, every write inside commits together,
    /// and any error rolls the whole unit back.
    ///
    /// Unlike [`Self::atomically`], a deferred savepoint cannot stop another
    /// handle on the same database from committing between a check and the
    /// write that follows it. `BEGIN IMMEDIATE` takes the write lock up front,
    /// so another handle's write blocks (or fails `SQLITE_BUSY`) until this
    /// transaction ends. When a transaction/savepoint is already open, this
    /// nests as one instead of failing to start a transaction.
    ///
    /// # Errors
    /// Whatever `f` returns (after rolling back), or [`CoreError::Sqlite`].
    pub fn immediately<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        if !self.conn.is_autocommit() {
            return self.atomically(f);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(value) => match self.conn.execute_batch("COMMIT") {
                Ok(()) => Ok(value),
                Err(error) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                    Err(error.into())
                },
            },
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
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

    /// Extends one principal's stored key log to match `entries`, the
    /// signed chain a verifier just accepted (#191).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub(crate) fn store_key_log(
        &self,
        principal: passband_proto::PrincipalId,
        entries: &[passband_proto::KeyLogEntry],
    ) -> Result<(), CoreError> {
        // A SAVEPOINT (not BEGIN): a sync pass calls this inside
        // `SpaceCache::atomically`, where `BEGIN` is illegal.
        self.conn.execute_batch("SAVEPOINT passband_key_log")?;
        let result = (|| -> Result<(), CoreError> {
            let mut previous = self.conn.prepare(
                "SELECT body FROM key_log_entries WHERE principal = ?1 ORDER BY log_seq",
            )?;
            let held = previous.query_map(params![principal.0.as_slice()], |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
            let mut next = entries.iter();
            for row in held {
                let existing = row?;
                if next.next().map(passband_proto::canonical_cbor).as_ref() != Some(&existing) {
                    return Err(CoreError::Unverified("key log fork or rollback".into()));
                }
            }
            let mut insert = self.conn.prepare(
                "INSERT INTO key_log_entries (principal, log_seq, body) VALUES (?1, ?2, ?3)",
            )?;
            for entry in next {
                insert.execute(params![
                    principal.0.as_slice(),
                    i64::try_from(entry.log_seq).unwrap_or(i64::MAX),
                    passband_proto::canonical_cbor(entry),
                ])?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.execute_batch("RELEASE passband_key_log")?,
            Err(error) => {
                self.conn
                    .execute_batch("ROLLBACK TO passband_key_log; RELEASE passband_key_log")?;
                return Err(error);
            },
        }
        Ok(())
    }

    /// Every stored key log, one `(principal, entries)` pair each, ordered by
    /// principal and `log_seq`.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn stored_key_logs(
        &self,
    ) -> Result<
        Vec<(
            passband_proto::PrincipalId,
            Vec<passband_proto::KeyLogEntry>,
        )>,
        CoreError,
    > {
        let mut stmt = self
            .conn
            .prepare("SELECT principal, body FROM key_log_entries ORDER BY principal, log_seq")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out: Vec<(
            passband_proto::PrincipalId,
            Vec<passband_proto::KeyLogEntry>,
        )> = Vec::new();
        for row in rows {
            let (principal, body) = row?;
            let principal = passband_proto::PrincipalId(id_of(&principal)?.0);
            let entry: passband_proto::KeyLogEntry = passband_proto::canonical_decode(&body)?;
            match out.last_mut() {
                Some((existing, entries)) if *existing == principal => entries.push(entry),
                _ => out.push((principal, vec![entry])),
            }
        }
        Ok(out)
    }

    /// Verifies a principal's full key log and appends only new entries.
    /// Forks and rollbacks return [`CoreError::Unverified`] without changing the log.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub fn store_principal_key_log(
        &self,
        log: &passband_proto::PrincipalKeyLog,
    ) -> Result<(), CoreError> {
        let state = passband_crypto::replay_key_log_entries(log.entries())
            .map_err(|e| CoreError::Unverified(format!("invalid key log: {e}")))?;
        if state.principal_id() != log.principal_id() {
            return Err(CoreError::Unverified("key log identity mismatch".into()));
        }
        self.store_key_log(log.principal_id(), log.entries())
    }

    /// The admission evidence for a Space's current stream as an [`Admission`]
    /// view: admitted objects keyed by `(principal, device_seq,
    /// authored_at_ms)` and revocations keyed by `(principal, device_seq)`,
    /// all scoped to the `(space, epoch)` the rows were recorded in
    /// (RFC 002 §2.5.4).
    ///
    /// Evidence from a previous epoch is never mixed into the current one: a
    /// failover restarts `seq`, so comparing numbers across epochs would be
    /// meaningless. The current epoch is the highest one stored for the Space.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn stored_admission(&self, space: SpaceId) -> Result<crate::intake::Admission, CoreError> {
        let epoch = self.admission_epoch(space)?;
        let key = i64::from_ne_bytes(epoch.to_ne_bytes());
        let mut admitted = BTreeMap::new();
        let mut stmt = self
            .conn
            .prepare("SELECT object_id,seq FROM admitted_objects WHERE space_id=?1 AND epoch=?2")?;
        for row in stmt.query_map(params![space.0.as_slice(), key], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
        })? {
            let (id, seq) = row?;
            admitted.insert(id_of(&id)?.0, seq as u64);
        }
        let mut revoked = BTreeMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT principal, device_seq, seq FROM stream_revocations
             WHERE space_id = ?1 AND epoch = ?2",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice(), key], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (principal, device_seq, seq) = row?;
            revoked.insert(
                (
                    passband_proto::PrincipalId(id_of(&principal)?.0),
                    u32::try_from(device_seq).unwrap_or(0),
                ),
                seq as u64,
            );
        }
        Ok(crate::intake::Admission::from_rows(
            space, epoch, admitted, revoked,
        ))
    }

    /// The epoch the stored admission evidence belongs to (0 when none is
    /// stored).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn admission_epoch(&self, space: SpaceId) -> Result<u64, CoreError> {
        let key: Option<i64> = self
            .conn
            .query_row(
                "SELECT epoch FROM stream_epoch WHERE space_id=?1",
                params![space.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(key.map_or(0, |i| u64::from_ne_bytes(i.to_ne_bytes())))
    }

    /// Writes an admission view's evidence for `space` in the view's own
    /// `(space, epoch)` stream, keeping the earliest recorded position for any
    /// key already present.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write, or
    /// [`CoreError::Unverified`] when the view names another Space.
    pub(crate) fn store_admission(
        &self,
        space: SpaceId,
        admission: &crate::intake::Admission,
    ) -> Result<(), CoreError> {
        let scope = admission.scope().ok_or_else(|| {
            CoreError::Unverified("admission evidence has no stream scope".to_owned())
        })?;
        if scope.space != space {
            return Err(CoreError::Unverified(
                "admission evidence belongs to another Space".to_owned(),
            ));
        }
        let epoch = i64::from_ne_bytes(scope.epoch.to_ne_bytes());
        self.conn.execute_batch("SAVEPOINT passband_admission")?;
        let result = (|| -> Result<(), CoreError> {
            {
                let mut insert = self.conn.prepare(
                    "INSERT INTO admitted_objects(space_id,epoch,object_id,seq) VALUES (?1,?2,?3,?4)
                     ON CONFLICT(space_id,epoch,object_id) DO UPDATE SET seq=MIN(seq,excluded.seq)",
                )?;
                for (id, seq) in admission.admitted_rows() {
                    insert.execute(params![
                        space.0.as_slice(),
                        epoch,
                        id.as_slice(),
                        i64::try_from(*seq)
                            .map_err(|_| CoreError::Corrupt("invalid stream position".into()))?
                    ])?;
                }
            }
            {
                let mut insert = self.conn.prepare(
                    "INSERT INTO stream_revocations (space_id, epoch, principal, device_seq, seq)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(space_id, epoch, principal, device_seq)
                     DO UPDATE SET seq = MIN(seq, excluded.seq)",
                )?;
                for (principal, device_seq, seq) in admission.revoked_rows() {
                    insert.execute(params![
                        space.0.as_slice(),
                        epoch,
                        principal.0.as_slice(),
                        i64::from(device_seq),
                        i64::try_from(seq).unwrap_or(i64::MAX),
                    ])?;
                }
            }
            {
                // Record the epoch so an empty but current stream still names
                // its own scope.
                self.conn.execute(
                    "INSERT INTO stream_epoch (space_id, epoch) VALUES (?1, ?2)
                     ON CONFLICT(space_id) DO UPDATE SET epoch = excluded.epoch",
                    params![space.0.as_slice(), epoch],
                )?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.execute_batch("RELEASE passband_admission")?,
            Err(error) => {
                self.conn
                    .execute_batch("ROLLBACK TO passband_admission; RELEASE passband_admission")?;
                return Err(error);
            },
        }
        Ok(())
    }

    /// `(node_id, home topic)` for every node the cache already holds, from the
    /// stored Layer 2 rows (the single ownership resolver, AGENTS.md rule 2).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read, or the resolver's errors.
    pub fn node_homes(&self, space: SpaceId) -> Result<BTreeMap<NodeId, TopicId>, CoreError> {
        let state = self.space_state(space)?;
        Ok(resolve(&state).home)
    }

    /// `(node_id, author)` for every node the cache already holds.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn node_authors(
        &self,
        space: SpaceId,
    ) -> Result<BTreeMap<NodeId, passband_proto::PrincipalId>, CoreError> {
        let mut out = BTreeMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT node_id, author_id FROM nodes WHERE space_id = ?1 AND target_id IS NULL",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (node, author) = row?;
            out.insert(
                id_of(&node)?,
                passband_proto::PrincipalId(id_of(&author)?.0),
            );
        }
        Ok(out)
    }

    /// The Space's stored governance state: verified chain entries, every
    /// governance node's authored time, and every retained approval
    /// (RFC 002 §4).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn stored_governance(
        &self,
        space: SpaceId,
    ) -> Result<crate::authority::GovernanceState, CoreError> {
        use std::collections::BTreeMap;
        let mut state = crate::authority::GovernanceState::default();
        let mut stmt = self.conn.prepare(
            "SELECT node_id, wire, authored_at_ms, chain_index FROM governance_nodes
             WHERE space_id = ?1 ORDER BY chain_index IS NULL, chain_index, node_id",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        })?;
        let mut chain_entries: Vec<(i64, passband_proto::WireNode)> = Vec::new();
        for row in rows {
            let (node, wire, authored_at_ms, chain_index) = row?;
            let node = id_of(&node)?;
            state.times.insert(node, authored_at_ms);
            if let Some(chain_index) = chain_index {
                let wire: passband_proto::WireNode = passband_proto::canonical_decode(&wire)?;
                chain_entries.push((chain_index, wire));
            } else if !wire.is_empty() {
                let wire: passband_proto::WireNode = passband_proto::canonical_decode(&wire)?;
                state.pending.insert(node, wire);
            }
        }
        let mut approvals: BTreeMap<NodeId, Vec<passband_proto::GovernanceApproval>> =
            BTreeMap::new();
        let mut stmt = self.conn.prepare(
            "SELECT governance_node, body FROM governance_approvals WHERE space_id = ?1",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        for row in rows {
            let (node, body) = row?;
            let approval: passband_proto::GovernanceApproval =
                passband_proto::canonical_decode(&body)?;
            approvals.entry(id_of(&node)?).or_default().push(approval);
        }
        state.approvals = approvals;
        chain_entries
            .sort_by_key(|(index, wire)| (*index, passband_proto::node_id(&wire.envelope)));
        for (_, wire) in chain_entries {
            let id = passband_proto::node_id(&wire.envelope);
            let entry_approvals = state.approvals.get(&id).cloned().unwrap_or_default();
            state.chain.push(crate::authority::GovernanceChainEntry {
                wire,
                approvals: entry_approvals,
            });
        }
        Ok(state)
    }

    /// Writes a governance state: the chain (indexed genesis first), every
    /// governance node's authored time, and every retained approval.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub(crate) fn store_governance(
        &self,
        space: SpaceId,
        governance: &crate::authority::GovernanceState,
    ) -> Result<(), CoreError> {
        self.conn.execute_batch("SAVEPOINT passband_governance")?;
        let result = (|| -> Result<(), CoreError> {
            self.conn.execute(
                "DELETE FROM governance_nodes WHERE space_id = ?1",
                params![space.0.as_slice()],
            )?;
            {
                let mut insert = self.conn.prepare(
                    "INSERT INTO governance_nodes (space_id, node_id, chain_index, wire, authored_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for (index, entry) in governance.chain.iter().enumerate() {
                    let id = passband_proto::node_id(&entry.wire.envelope);
                    insert.execute(params![
                        space.0.as_slice(),
                        id.0.as_slice(),
                        i64::try_from(index).unwrap_or(i64::MAX),
                        passband_proto::canonical_cbor(&entry.wire),
                        entry.wire.envelope.authored_at_ms,
                    ])?;
                }
                for (id, at_ms) in &governance.times {
                    let in_chain = governance
                        .chain
                        .iter()
                        .any(|entry| passband_proto::node_id(&entry.wire.envelope) == *id);
                    if in_chain {
                        continue;
                    }
                    let pending_wire = governance
                        .pending
                        .get(id)
                        .map(passband_proto::canonical_cbor)
                        .unwrap_or_default();
                    insert.execute(params![
                        space.0.as_slice(),
                        id.0.as_slice(),
                        Option::<i64>::None,
                        pending_wire,
                        at_ms,
                    ])?;
                }
            }
            self.conn.execute(
                "DELETE FROM governance_approvals WHERE space_id = ?1",
                params![space.0.as_slice()],
            )?;
            {
                let mut insert = self.conn.prepare(
                    "INSERT OR IGNORE INTO governance_approvals (space_id, governance_node, body)
                     VALUES (?1, ?2, ?3)",
                )?;
                for (node, list) in &governance.approvals {
                    for approval in list {
                        insert.execute(params![
                            space.0.as_slice(),
                            node.0.as_slice(),
                            passband_proto::canonical_cbor(approval),
                        ])?;
                    }
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.execute_batch("RELEASE passband_governance")?,
            Err(error) => {
                self.conn.execute_batch(
                    "ROLLBACK TO passband_governance; RELEASE passband_governance",
                )?;
                return Err(error);
            },
        }
        Ok(())
    }

    fn capability_receipts(&self, space: SpaceId) -> Result<BTreeSet<[u8; 32]>, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT object_id FROM capability_receipts WHERE space_id = ?1")?;
        let rows = stmt.query_map([space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        rows.map(|row| Ok(id_of(&row?)?.0)).collect()
    }

    fn store_capability_receipts(
        &self,
        space: SpaceId,
        objects: &[[u8; 32]],
    ) -> Result<(), CoreError> {
        let mut insert = self.conn.prepare(
            "INSERT INTO capability_receipts (space_id, object_id) VALUES (?1, ?2)
             ON CONFLICT (space_id, object_id) DO NOTHING",
        )?;
        for object in objects {
            insert.execute(params![space.0.as_slice(), object.as_slice()])?;
        }
        Ok(())
    }

    /// Rebuilds a Space's grant book from storage, rooted in `governance`'s
    /// chain head.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn stored_grants(
        &self,
        space: SpaceId,
        governance: &crate::authority::GovernanceState,
    ) -> Result<crate::authority::Grants, CoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM grants WHERE space_id = ?1 ORDER BY subject, scope_key")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut grants = Vec::new();
        for row in rows {
            grants.push(passband_proto::canonical_decode(&row?)?);
        }
        crate::authority::Grants::from_grants(space, governance.governors(), grants)
    }

    /// Replaces a Space's stored effective grant set with `grants`.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub(crate) fn store_grants(
        &self,
        space: SpaceId,
        grants: &crate::authority::Grants,
    ) -> Result<(), CoreError> {
        self.conn.execute_batch("SAVEPOINT passband_grants")?;
        let result = (|| -> Result<(), CoreError> {
            self.conn.execute(
                "DELETE FROM grants WHERE space_id = ?1",
                params![space.0.as_slice()],
            )?;
            let mut insert = self.conn.prepare(
                "INSERT INTO grants (space_id, subject, scope_key, body) VALUES (?1, ?2, ?3, ?4)",
            )?;
            for grant in grants.active_grants() {
                let scope_key = match grant.scope {
                    passband_proto::CapabilityScope::Space { .. } => "space".to_owned(),
                    passband_proto::CapabilityScope::Topic { topic_id, .. } => {
                        format!("topic:{}", topic_id.to_hex())
                    },
                };
                insert.execute(params![
                    space.0.as_slice(),
                    grant.subject.0.as_slice(),
                    scope_key,
                    passband_proto::canonical_cbor(&grant),
                ])?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.execute_batch("RELEASE passband_grants")?,
            Err(error) => {
                self.conn
                    .execute_batch("ROLLBACK TO passband_grants; RELEASE passband_grants")?;
                return Err(error);
            },
        }
        Ok(())
    }

    /// The Space's retained delegation certificates and revocations
    /// (RFC 002 §2.5.5).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn stored_delegations(
        &self,
        space: SpaceId,
    ) -> Result<crate::authority::Delegations, CoreError> {
        let mut delegations = crate::authority::Delegations::default();
        let mut stmt = self
            .conn
            .prepare("SELECT body FROM delegations WHERE space_id = ?1 ORDER BY cert_id")?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        for row in rows {
            delegations.insert_cert(passband_proto::canonical_decode(&row?)?)?;
        }
        let mut stmt = self.conn.prepare(
            "SELECT body FROM delegation_revokes WHERE space_id = ?1 ORDER BY cert_id, revoked_at_ms",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        for row in rows {
            delegations.insert_revoke(passband_proto::canonical_decode(&row?)?);
        }
        Ok(delegations)
    }

    /// Writes a Space's delegation state.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write.
    pub(crate) fn store_delegations(
        &self,
        space: SpaceId,
        delegations: &crate::authority::Delegations,
    ) -> Result<(), CoreError> {
        self.conn.execute_batch("SAVEPOINT passband_delegations")?;
        let result = (|| -> Result<(), CoreError> {
            self.conn.execute(
                "DELETE FROM delegations WHERE space_id = ?1",
                params![space.0.as_slice()],
            )?;
            {
                let mut insert = self.conn.prepare(
                    "INSERT INTO delegations (space_id, cert_id, body) VALUES (?1, ?2, ?3)",
                )?;
                for cert in delegations.certs() {
                    insert.execute(params![
                        space.0.as_slice(),
                        cert.cert_id.0.as_slice(),
                        passband_proto::canonical_cbor(&cert),
                    ])?;
                }
            }
            self.conn.execute(
                "DELETE FROM delegation_revokes WHERE space_id = ?1",
                params![space.0.as_slice()],
            )?;
            {
                let mut insert = self.conn.prepare(
                    "INSERT INTO delegation_revokes (space_id, cert_id, revoked_at_ms, body)
                     VALUES (?1, ?2, ?3, ?4)",
                )?;
                for revoke in delegations.revokes() {
                    insert.execute(params![
                        space.0.as_slice(),
                        revoke.cert_id.0.as_slice(),
                        revoke.revoked_at_ms,
                        passband_proto::canonical_cbor(revoke),
                    ])?;
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.execute_batch("RELEASE passband_delegations")?,
            Err(error) => {
                self.conn.execute_batch(
                    "ROLLBACK TO passband_delegations; RELEASE passband_delegations",
                )?;
                return Err(error);
            },
        }
        Ok(())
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

    /// Stores one node that passed [`IntakeVerifier::verify_node`].
    ///
    /// The [`Verified`] wrapper is the check: a value of this type can only
    /// come from a verifier that checked the payload commitment, the author's
    /// certified device at `authored_at_ms` and the author signature (#191).
    /// Re-ingesting a node already stored is a no-op, which makes a replayed
    /// frame log safe (`REQ-SYN-02`).
    ///
    /// # Errors
    /// - [`CoreError::UnknownSpace`] when the Space was never registered.
    /// - [`CoreError::ParentMissing`] when a parent is not cached yet; ingest in
    ///   causal order ([`sync::causal_order`] does that for a batch).
    /// - [`CoreError::NonceReuse`] when `(space, author, nonce)` already holds a
    ///   different node (RFC 003 §2.3, `REQ-SYN-07`).
    pub fn ingest_node(
        &mut self,
        node: &Verified<passband_proto::WireNode>,
    ) -> Result<Ingest, CoreError> {
        let node = node.get();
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
            return self.upgrade_payload(space, node_id, node, visibility);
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

    /// Records the continuing parent each multi-parent merge was **admitted**
    /// with, returning how many held nodes gained or changed one.
    ///
    /// This is replay input, not a projection: a merge's continuing side is a
    /// client choice no signature carries (issue #69), and the live
    /// `merge_homes` rows are derived records that `prune_merge_homes` deletes
    /// once the parents reunite (RFC 001 §3.4). Keeping the admission anchor on
    /// the node is what lets a rebuild place the merge at its own earlier
    /// position (#131). Idempotent: re-sending the same anchor is a no-op.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed write, and
    /// [`CoreError::UnknownSpace`] for an unregistered Space.
    pub fn record_merge_anchors(
        &mut self,
        space: SpaceId,
        anchors: &[(NodeId, NodeId)],
    ) -> Result<usize, CoreError> {
        self.atomically(|cache| {
            let written = cache.stage_merge_anchors(space, anchors)?;
            if written > 0 {
                cache.reproject_merge_homes(space)?;
            }
            Ok(written)
        })
    }

    /// Writes admission anchors onto the held node rows without touching the
    /// live projection. Callers that apply a whole batch call
    /// [`Self::reproject_merge_homes`] once afterwards.
    pub(crate) fn stage_merge_anchors(
        &mut self,
        space: SpaceId,
        anchors: &[(NodeId, NodeId)],
    ) -> Result<usize, CoreError> {
        if self.visibility(space)?.is_none() {
            return Err(CoreError::UnknownSpace(space));
        }
        let mut written = 0;
        for (node, parent) in anchors {
            // An anchor for a node this cache does not hold matches no row: a
            // Hub's row outside this client's closure is not yet meaningful.
            written += self.conn.execute(
                "UPDATE nodes SET merge_anchor = ?3
                 WHERE space_id = ?1 AND node_id = ?2 AND merge_anchor IS NOT ?3",
                params![space.0.as_slice(), node.0.as_slice(), parent.0.as_slice()],
            )?;
        }
        Ok(written)
    }

    /// Persists the derived `merge_homes` rows that admission anchors just made
    /// placeable.
    ///
    /// The live projection is derived: a multi-parent node whose parents share
    /// a home keeps no row, and a later carve may legitimately move a row to a
    /// different parent (RFC 001 §3.4, `REQ-DAG-04`). Recording an admission
    /// anchor therefore only adds the row the projection is still missing; it
    /// never overwrites a newer live split decision.
    pub(crate) fn reproject_merge_homes(&mut self, space: SpaceId) -> Result<(), CoreError> {
        let projection = self.space_state(space)?;
        let tx = self.conn.savepoint()?;
        for (node, home) in &projection.merge_homes {
            tx.execute(
                "INSERT OR IGNORE INTO merge_homes (space_id, node_id, home_node_id)
                 VALUES (?1, ?2, ?3)",
                params![space.0.as_slice(), node.0.as_slice(), home.0.as_slice()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Applies one already-verified naming op and persists the resulting Layer 2
    /// rows.
    ///
    /// The op is applied through the single pure transition
    /// [`passband_dag::apply_one`] — the same code path a live write and a
    /// post-hoc whole-log replay run (`REQ-DAG-13`) — against the *current*
    /// stored Layer 2 rows, in the order the Hub's `seq` stream delivered it
    /// (RFC 001 §3.6: "total order is fixed by space seq"). No stored op is
    /// re-run, so:
    ///
    /// * a client never reorders a live, Hub-sequenced stream by timestamp
    ///   (a racing `Move` whose author's clock is skewed still applies in the
    ///   Hub's order, matching the active Hub's partition), and
    /// * a historical `Move` keeps the `MoveEntry.node_ids` it recorded at the
    ///   time: replies that arrived later never join an old move's ledger row,
    ///   even on a cache upgraded from a schema with no watermarks.
    ///
    /// Post-hoc recovery ordering (topological/timestamp, for a union of
    /// caches without a `seq` stream) lives in [`passband_dag::replay`], not
    /// here. A row's status is one of:
    ///
    /// * `0` — **waiting** for a prerequisite node (`UnknownNode`), so it is
    ///   retried, in stored order, when more nodes arrive;
    /// * `1` — **applied** and reflected in Layer 2;
    /// * `2` — **settled**: either legitimately effect-free (`Ok(false)`, e.g.
    ///   renaming a topic to the slug it already has) or permanently skipped (a
    ///   refusal later arrivals cannot undo — every refusal but `UnknownNode`,
    ///   including `UnknownTopic`, which the Hub's recovery replay skips and no
    ///   later node can resolve). A waiting `UnknownNode` op in a **complete**
    ///   Hub-sequenced stream is settled too (see
    ///   [`SpaceCache::settle_terminal_waiting_ops`]): the client already holds
    ///   every node the Hub has up to that cursor, so a node it still cannot
    ///   see is one the Hub skipped the op for, not one still in flight.
    ///   Settled rows are never retried, so an old effect-free op can never
    ///   time-travel past later history and rewrite the partition.
    ///
    /// # Errors
    /// Returns [`CoreError::UnknownSpace`] for an unregistered Space, and
    /// [`CoreError::Refused`] when replay rejects the log outright.
    pub fn ingest_naming_op(&mut self, op: &Verified<SignedNamingOp>) -> Result<Ingest, CoreError> {
        let op = op.get();
        if self.visibility(op.space_id)?.is_none() {
            return Err(CoreError::UnknownSpace(op.space_id));
        }
        if let Some(status) = self.naming_op_status(op.space_id, *op.op_id)? {
            return match status {
                NamingStatus::Applied | NamingStatus::Settled => Ok(Ingest::AlreadyPresent),
                // Stored but waiting for a prerequisite: a new node may have
                // made it applicable, so retry the waiting set in stored order
                // rather than dropping the arrival. Nothing newly stored means
                // this re-delivery is a duplicate, not new information — the
                // frontier loop relies on that to tell a confirmation round
                // from a round that carried a row it had never seen.
                NamingStatus::Waiting => Ok(if self.retry_waiting_ops(op.space_id, false)? > 0 {
                    Ingest::Inserted
                } else {
                    Ingest::AlreadyPresent
                }),
            };
        }
        // Strict seq barrier (#134-5, review round 8): the log is one
        // Hub-sequenced stream, so an op can only be evaluated once every
        // earlier stored op has resolved. Evaluating it against an incomplete
        // Layer 2 takes it down a path the Hub never took — e.g. taking a slug
        // an earlier waiting CreateTopic would have held first — and turns a
        // temporary prerequisite gap into a permanently settled refusal that no
        // later arrival can correct. Store it `Waiting`; `retry_waiting_ops`
        // walks the stream in stored order and stops at the first op still
        // missing a prerequisite.
        if self.has_waiting_ops(op.space_id)? {
            let tx = self.conn.savepoint()?;
            Self::store_naming_op(&tx, op, NamingStatus::Waiting)?;
            tx.commit()?;
            return Ok(Ingest::Skipped);
        }
        let mut state = self.space_state(op.space_id)?;
        // `has_waiting_ops` is false here, so no stored op can still create a
        // topic for this one: a missing *node* is a temporary archive gap and
        // waits, a missing *topic* is a refusal nothing in the stream can undo
        // (the Hub's recovery replay skips such an op, RFC 001 §3.6) and
        // settles rather than wedging every op behind it.
        let status = match passband_dag::apply_one(&mut state, op) {
            Ok(true) => NamingStatus::Applied,
            // Legitimately effect-free (`Ok(false)`), or a refusal later
            // arrivals cannot undo: settled, never retried.
            Ok(false) => NamingStatus::Settled,
            // Waiting for a prerequisite node: stored so a later arrival can
            // give it a retry, but Layer 2 is untouched.
            Err(passband_proto::RefusalCode::UnknownNode { .. }) => NamingStatus::Waiting,
            Err(_) => NamingStatus::Settled,
        };
        // One savepoint covers the op row and the Layer 2 rows it produced: a
        // crash leaves either both or neither, never an Applied row whose
        // partition is stale.
        let tx = self.conn.savepoint()?;
        Self::store_naming_op(&tx, op, status)?;
        if status == NamingStatus::Applied {
            write_layer2(&tx, op.space_id, &state)?;
        }
        tx.commit()?;
        Ok(if status == NamingStatus::Applied {
            Ingest::Inserted
        } else {
            Ingest::Skipped
        })
    }

    /// Writes (or updates) `op`'s row with `status`, mirroring it into the
    /// legacy `applied` column. Does not touch Layer 2.
    fn store_naming_op(
        tx: &rusqlite::Savepoint<'_>,
        op: &SignedNamingOp,
        status: NamingStatus,
    ) -> Result<(), CoreError> {
        tx.execute(
            "INSERT INTO naming_ops (space_id, op_id, body, applied, status)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(space_id, op_id) DO UPDATE SET status = excluded.status,
                 applied = excluded.applied",
            params![
                op.space_id.0.as_slice(),
                op.op_id.as_slice(),
                passband_proto::canonical_cbor(op),
                i64::from(status != NamingStatus::Waiting),
                status.code(),
            ],
        )?;
        Ok(())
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

    /// The Layer 2 rows exactly as stored, with no re-derivation.
    ///
    /// [`Self::space_state`] derives `leaves` and applies the admission-anchor
    /// fallback; this is what the `merge_homes` table itself holds, for tests
    /// that must tell the live projection apart from replay history (#227).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Decode`] on a bad row.
    pub fn stored_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = self.baseline_state(space)?;
        state.topics = read_topics(&self.conn, space)?;
        state.merge_homes = read_merge_homes(&self.conn, space)?;
        state.move_ledger = read_move_ledger(&self.conn, space)?;
        Ok(state)
    }

    /// Rebuilds an in-memory [`SpaceState`] from the cache.
    ///
    /// This is the bridge that lets every derived read reuse `passband-dag`
    /// instead of reimplementing the partition.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn space_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = self.baseline_state(space)?;
        state.topics = read_topics(&self.conn, space)?;
        // The live partition is the stored `merge_homes` projection: a later
        // split moves an anchor to a different parent, and `prune_merge_homes`
        // drops a row whose parents reunited (RFC 001 §3.4, `REQ-DAG-04`). The
        // admission anchors (`nodes.merge_anchor`) are replay history, never
        // this read — except as a *per-node* fallback for a node the
        // projection cannot place at all (a cache written before its anchor
        // was received). Reading anchors wholesale here would hand `Unname`
        // and resolve a stale parent (#227).
        state.merge_homes = read_merge_homes(&self.conn, space)?;
        let anchors = read_admission_anchors(&self.conn, space)?;
        if !anchors.is_empty() {
            loop {
                let defects = passband_dag::ownership::resolve_with_defects(&state).defects;
                let mut filled = false;
                for defect in defects {
                    let passband_dag::OwnershipDefect::SplitWithoutMergeHome { node_id } = defect
                    else {
                        continue;
                    };
                    if let Some(parent) = anchors.get(&node_id)
                        && !state.merge_homes.contains_key(&node_id)
                    {
                        state.merge_homes.insert(node_id, *parent);
                        filled = true;
                    }
                }
                if !filled {
                    break;
                }
            }
        }
        state.move_ledger = read_move_ledger(&self.conn, space)?;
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

    /// Layer 1 only: every cached header of a Space with no Layer 2 rows.
    ///
    /// This is the baseline a post-hoc whole-log replay starts from
    /// (`REQ-DAG-13`, [`passband_dag::replay`]): a union of caches without an
    /// unbroken `seq` stream rebuilds Layer 2 from headers plus the verified
    /// naming log, never from the stored partition it is meant to derive.
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] or [`CoreError::Corrupt`] on a bad row.
    fn baseline_state(&self, space: SpaceId) -> Result<SpaceState, CoreError> {
        let mut state = SpaceState::new();
        for header in self.headers(space)? {
            state.nodes.insert(header.node_id, header);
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
    /// Returns [`CoreError`] on a failed read or write.
    pub fn retry_unapplied_ops(&mut self, space: SpaceId) -> Result<u64, CoreError> {
        self.retry_waiting_ops(space, false)
    }

    /// Settles `Waiting` ops whose prerequisite node is provably absent, after
    /// the client has ingested a **complete** Hub-sequenced stream (a delta
    /// batch up to a cursor, or a converged frontier diff).
    ///
    /// A client that has applied every frame the Hub had up to the cursor
    /// holds every node the Hub holds. So an op that still refuses
    /// `UnknownNode` at that point references a node the Hub does not have
    /// either — the Hub's recovery replay skipped that op too (RFC 001 §3.6),
    /// yet still sequenced it. Settling it and walking on (rather than
    /// holding the strict barrier forever) is what makes the client converge
    /// on the Hub's state instead of wedging every later naming op and local
    /// action behind a refusal nothing can clear.
    ///
    /// This is *not* the temporary two-log archive case: a cursorless archive
    /// log keeps `UnknownNode` ops `Waiting` (`retry_unapplied_ops`) because a
    /// later log can still supply the node.
    ///
    /// # Errors
    /// Returns [`CoreError`] on a failed read or write.
    pub(crate) fn settle_terminal_waiting_ops(&mut self, space: SpaceId) -> Result<u64, CoreError> {
        self.retry_waiting_ops(space, true)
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
                // A client cache records no receipt instant of its own: it either
                // observed the node as a live frame or synced it later, and it does
                // not store which. `rhythm` then clamps against the caller's
                // observation instant, which is still a true upper bound.
                received_at_ms: None,
            });
        }
        Ok(out)
    }

    /// The stored status of one naming op, or `None` when it is new.
    fn naming_op_status(
        &self,
        space: SpaceId,
        op_id: [u8; 32],
    ) -> Result<Option<NamingStatus>, CoreError> {
        let row: Option<i64> = self
            .conn
            .query_row(
                "SELECT status FROM naming_ops WHERE space_id = ?1 AND op_id = ?2",
                params![space.0.as_slice(), op_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        row.map(NamingStatus::from_code).transpose()
    }

    /// How many ops are stored but not yet reflected in Layer 2 (still
    /// `Waiting` for a prerequisite node or topic).
    ///
    /// # Errors
    /// Returns [`CoreError::Sqlite`] on a failed read.
    pub fn unapplied_op_count(&self, space: SpaceId) -> Result<u64, CoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT count(*) FROM naming_ops WHERE space_id = ?1 AND status = 0",
            params![space.0.as_slice()],
            |row| row.get(0),
        )?;
        u64::try_from(count).map_err(|_| CoreError::Corrupt("negative op count".to_owned()))
    }

    /// Whether this Space's stored naming log has an op still `Waiting` for a
    /// prerequisite. When it does, the strict seq barrier holds later ops too.
    pub(crate) fn has_waiting_ops(&self, space: SpaceId) -> Result<bool, CoreError> {
        let found: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM naming_ops WHERE space_id = ?1 AND status = 0 LIMIT 1",
                params![space.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Retries `Waiting` ops in stored (Hub `seq`) order against the live
    /// Layer 2 state, returning how many newly applied.
    ///
    /// Only ops that have never taken effect are retried, and each runs
    /// exactly once against the current state — a settled op (effect-free or
    /// permanently refused) is never revisited, so an old same-slug `Rename`
    /// can never time-travel past a later one, and applied history is never
    /// re-executed over replies that arrived after it.
    ///
    /// Strict seq barrier: the walk stops at the first op still waiting for
    /// its prerequisite node. Every later op in the stream stays `Waiting`
    /// behind it, because evaluating it now would be evaluating it against a
    /// Layer 2 the Hub had already advanced past. A refusal other than
    /// `UnknownNode` (including `UnknownTopic`) has no arriving node that can
    /// resolve it — the Hub's recovery replay skips it — so it settles and the
    /// walk continues rather than wedging the stream behind it.
    ///
    /// When `complete` is true the caller has ingested a complete Hub-sequenced
    /// stream (see [`Self::settle_terminal_waiting_ops`]): a missing node is
    /// then permanent, so an `UnknownNode` op settles and the walk continues
    /// instead of stopping at the barrier. With `complete` false (a partial or
    /// cursorless archive log) the missing node may still arrive, so the walk
    /// stops at the first `UnknownNode` op.
    fn retry_waiting_ops(&mut self, space: SpaceId, complete: bool) -> Result<u64, CoreError> {
        let ops = self.naming_ops_with_status(space)?;
        let waiting: Vec<&SignedNamingOp> = ops
            .iter()
            .filter(|(_, _, status)| *status == NamingStatus::Waiting)
            .map(|(_, op, _)| op)
            .collect();
        if waiting.is_empty() {
            return Ok(0);
        }
        let mut state = self.space_state(space)?;
        let mut applied = 0_u64;
        let mut outcomes: Vec<(&SignedNamingOp, NamingStatus)> = Vec::new();
        for op in waiting {
            let next = match passband_dag::apply_one(&mut state, op) {
                Ok(true) => NamingStatus::Applied,
                Ok(false) => NamingStatus::Settled,
                Err(passband_proto::RefusalCode::UnknownNode { .. }) if complete => {
                    // The stream is complete up to the Hub's cursor: this node
                    // is not on its way. The Hub skipped this op in recovery
                    // replay and still sequenced it, so settle it and keep
                    // walking so later ops converge on the Hub's state.
                    NamingStatus::Settled
                },
                Err(passband_proto::RefusalCode::UnknownNode { .. }) => {
                    // Barrier: this op is still missing its prerequisite node,
                    // so every later op must wait behind it rather than run
                    // against a Layer 2 the Hub had already moved past.
                    break;
                },
                // A missing topic has no node that can arrive to resolve it:
                // the Hub's recovery replay skips such an op (RFC 001 §3.6),
                // and holding the barrier here would wedge every later op in
                // the stream behind a refusal that can never clear. Settle it
                // and continue so the client converges on the Hub's log.
                Err(_) => NamingStatus::Settled,
            };
            if next == NamingStatus::Applied {
                applied += 1;
            }
            outcomes.push((op, next));
        }
        if outcomes.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.savepoint()?;
        write_layer2(&tx, space, &state)?;
        for (op, status) in &outcomes {
            Self::store_naming_op(&tx, op, *status)?;
        }
        tx.commit()?;
        Ok(applied)
    }

    /// Every stored naming op in stored (arrival / Hub `seq`) order with its
    /// persisted status.
    fn naming_ops_with_status(&self, space: SpaceId) -> Result<Vec<StoredOp>, CoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT op_id, body, status FROM naming_ops
             WHERE space_id = ?1 ORDER BY rowid",
        )?;
        let rows = stmt.query_map(params![space.0.as_slice()], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, body, status) = row?;
            let id: [u8; 32] = id
                .as_slice()
                .try_into()
                .map_err(|_| CoreError::Corrupt("op id is not 32 bytes".to_owned()))?;
            out.push((
                id,
                passband_proto::canonical_decode(&body)?,
                NamingStatus::from_code(status)?,
            ));
        }
        Ok(out)
    }

    /// The `op_id` of the most recently stored naming op that is not waiting
    /// for a prerequisite, if any.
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
                 WHERE space_id = ?1 AND status != 0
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

/// `node -> parent` as the Hub admitted each merge (`nodes.merge_anchor`).
fn read_admission_anchors(
    conn: &Connection,
    space: SpaceId,
) -> Result<BTreeMap<NodeId, NodeId>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT node_id, merge_anchor FROM nodes
         WHERE space_id = ?1 AND merge_anchor IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![space.0.as_slice()], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (node, anchor) = row?;
        out.insert(id_of(&node)?, id_of(&anchor)?);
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

        -- `status` is 0 while an op waits for its node, 1 once applied, and 2
        -- once settled (effect-free or permanently refused, never retried).
        CREATE TABLE IF NOT EXISTS naming_ops (
            space_id       BLOB    NOT NULL REFERENCES spaces (space_id),
            op_id          BLOB    NOT NULL CHECK (length(op_id) = 32),
            body           BLOB    NOT NULL,
            applied        INTEGER NOT NULL DEFAULT 1,
            status         INTEGER NOT NULL DEFAULT 1,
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

        -- One row per verified key-log entry (`principal`, `log_seq`), the
        -- bytes its signer produced (#191). A verifier replays the chain whole;
        -- the cache never holds a partial or unverified log.
        CREATE TABLE IF NOT EXISTS key_log_entries (
            principal BLOB    NOT NULL CHECK (length(principal) = 32),
            log_seq   INTEGER NOT NULL CHECK (log_seq >= 0),
            body      BLOB    NOT NULL,
            PRIMARY KEY (principal, log_seq)
        );

        -- Never promote legacy unscoped positions to a known stream.
        CREATE TABLE IF NOT EXISTS admitted_objects (
            space_id BLOB NOT NULL REFERENCES spaces (space_id),
            epoch INTEGER NOT NULL, object_id BLOB NOT NULL CHECK(length(object_id)=32),
            seq INTEGER NOT NULL, PRIMARY KEY(space_id, epoch, object_id)
        );
        CREATE TABLE IF NOT EXISTS stream_revocations (
            space_id BLOB NOT NULL REFERENCES spaces (space_id), epoch INTEGER NOT NULL,
            principal BLOB NOT NULL CHECK(length(principal)=32), device_seq INTEGER NOT NULL,
            seq INTEGER NOT NULL, PRIMARY KEY(space_id, epoch, principal, device_seq)
        );

        -- The stream epoch the admission evidence belongs to (RFC 002 §2.5.4
        -- scopes evidence per `(space_id, epoch)`).
        CREATE TABLE IF NOT EXISTS stream_epoch (
            space_id BLOB NOT NULL REFERENCES spaces (space_id),
            epoch    INTEGER NOT NULL,
            PRIMARY KEY (space_id)
        );

        -- The Space's verified governance chain and retained steward
        -- approvals (RFC 002 §4), so an approval split from its node across
        -- batches still checks, and a chain advance survives a restart.
        CREATE TABLE IF NOT EXISTS governance_nodes (
            space_id       BLOB    NOT NULL REFERENCES spaces (space_id),
            node_id        BLOB    NOT NULL CHECK (length(node_id) = 32),
            chain_index    INTEGER,
            wire           BLOB    NOT NULL,
            authored_at_ms INTEGER NOT NULL,
            PRIMARY KEY (space_id, node_id)
        );
        CREATE TABLE IF NOT EXISTS governance_approvals (
            space_id        BLOB    NOT NULL REFERENCES spaces (space_id),
            governance_node BLOB    NOT NULL CHECK (length(governance_node) = 32),
            body            BLOB    NOT NULL,
            PRIMARY KEY (space_id, governance_node, body)
        );

        -- A verified capability decision survives replacement of the live
        -- grant. It carries no seq and cannot prove device admission.
        CREATE TABLE IF NOT EXISTS capability_receipts (
            space_id  BLOB NOT NULL REFERENCES spaces (space_id),
            object_id BLOB NOT NULL CHECK (length(object_id) = 32),
            PRIMARY KEY (space_id, object_id)
        ) WITHOUT ROWID;

        -- The Space's effective capability grants (RFC 005 §2.1), one active
        -- grant per (subject, scope).
        CREATE TABLE IF NOT EXISTS grants (
            space_id   BLOB NOT NULL REFERENCES spaces (space_id),
            subject    BLOB NOT NULL CHECK (length(subject) = 32),
            scope_key  TEXT NOT NULL,
            body       BLOB NOT NULL,
            PRIMARY KEY (space_id, subject, scope_key)
        );

        -- Delegation certificates and revocations the stream carried
        -- (RFC 002 §2.5.5).
        CREATE TABLE IF NOT EXISTS delegations (
            space_id  BLOB NOT NULL REFERENCES spaces (space_id),
            cert_id   BLOB NOT NULL CHECK (length(cert_id) = 32),
            body      BLOB NOT NULL,
            PRIMARY KEY (space_id, cert_id)
        );
        CREATE TABLE IF NOT EXISTS delegation_revokes (
            space_id       BLOB    NOT NULL REFERENCES spaces (space_id),
            cert_id        BLOB    NOT NULL CHECK (length(cert_id) = 32),
            revoked_at_ms  INTEGER NOT NULL,
            body           BLOB    NOT NULL,
            PRIMARY KEY (space_id, cert_id, revoked_at_ms)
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
    let has_status: bool = conn
        .prepare("SELECT 1 FROM pragma_table_info('naming_ops') WHERE name = 'status'")?
        .exists([])?;
    if !has_status {
        conn.execute_batch(
            "ALTER TABLE naming_ops ADD COLUMN status INTEGER NOT NULL DEFAULT 1;
             UPDATE naming_ops SET status = 0 WHERE applied = 0;",
        )?;
    }
    // The continuing side a multi-parent merge was **admitted** with, kept as
    // history rather than as the live `merge_homes` projection (#131). It is
    // replay input: no signature carries it (issue #69) and `merge_homes` is a
    // derived record that `prune_merge_homes` deletes once the parents reunite.
    let has_anchor: bool = conn
        .prepare("SELECT 1 FROM pragma_table_info('nodes') WHERE name = 'merge_anchor'")?
        .exists([])?;
    if !has_anchor {
        conn.execute_batch(
            "ALTER TABLE nodes ADD COLUMN merge_anchor BLOB CHECK (merge_anchor IS NULL OR length(merge_anchor) = 32);",
        )?;
    }
    // A cache that briefly carried the retracted `node_watermark` column keeps
    // it (SQLite cannot drop a column without rebuilding the table); no code
    // reads or writes it. Every stored op is applied exactly once against the
    // live partition, in Hub `seq` order, so no watermark is needed to keep a
    // historical `Move` from sweeping later replies.
    Ok(())
}

/// Default lens for a topic created by a client, so callers do not have to reach
/// into `passband-proto` for one constant.
pub const DEFAULT_LENS: LensKind = LensKind::Stream;
