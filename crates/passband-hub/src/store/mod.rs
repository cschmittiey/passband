// SPDX-License-Identifier: AGPL-3.0-only

//! PostgreSQL persistence for admitted Hub records (RFC 003 §3).
//!
//! This is not a network admission API. The caller resolves certified device
//! keys, enforces authorization/clock/lineage policy and computes Layer 2
//! changes before writing. No plaintext write path accepts an E2EE Space.
//!
//! `space_events` is an internal index, not a wire format. A node event holds
//! only a CBOR `NodeId`; its current envelope/payload are in `dag_nodes`.
//! Naming events carry the original `SignedNamingOp` bytes, and MLS events
//! point to the ciphertext row by `(space_id, seq)`. A node-only cursor scan
//! is therefore not an implementation of the complete delta stream.
//!
//! Run migrations through a direct database pool, then use PostgreSQL or a
//! transaction-mode PgBouncer pool for writes. The latter must support SQLx
//! prepared statements, or the caller must disable its statement cache.
//! Integration tests use `DATABASE_URL` with an isolated development role
//! allowed to create test databases (the Compose role works).

mod authority_load;
mod decision;
mod governance;
mod keylog;
mod labels;
mod modlog;
mod naming;
mod private;
mod public;
mod reader;
mod records;
mod sync;

use chrono::{DateTime, Utc};
use passband_crypto::IdentityState;
use passband_proto::{
    DecodeError, NodeId, PrincipalId, PrincipalKeyLog, Signature, SignedRecord, SpaceId,
    SpaceVisibility, TopicId,
};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use thiserror::Error;

use crate::StreamCursor;
use crate::store::sync::load_state;

pub use authority_load::{
    LoadedAuthority, LoadedDecision, StoredProposal, naming_capability, naming_scope,
};
pub use decision::{DecisionAck, DecisionCommit, DecisionEffect, opened_topics, plan_execution};
pub use governance::GovernanceChainNode;
pub use keylog::KeyLogDevices;
pub use labels::{EntryBytes, StoredLabel, distinct_authors, labels_for, wire_node_cbor};
pub use naming::{
    Layer2Allowance, NamingAck, NamingPlan, PostPlan, RefChanges, SeededNaming, VerifiedNamingOp,
};
pub use private::{EncryptedBlob, MlsAppendAck, MlsCommit, MlsEnvelope};
pub use public::{AppendAck, PurgeReason, StoredNode, VerifiedNode};
pub use reader::{KeyLogHeads, StoredWire};
pub use sync::{BoardTopic, FrontierSnapshot};

/// PostgreSQL-backed Hub store.
#[derive(Debug, Clone)]
pub struct HubStore {
    pool: PgPool,
    /// This Hub's own public URL, as a governance head names it. `None` on a
    /// local or single-Hub deployment, where the Hub cannot decide it has been
    /// deposed (RFC 003 §1.3, `REQ-SYN-09`).
    self_url: Option<Arc<str>>,
}

/// Resolves the certified device key for the exact principal/sequence and
/// verifies the supplied signature scheme using RFC 002 §2.4. Implementations
/// must enforce the configured scheme and verify every component of a hybrid
/// signature. The store supplies the signed object's domain and digest.
pub trait SignatureVerifier {
    fn verify(
        &self,
        principal: PrincipalId,
        device_seq: u32,
        context: &'static [u8],
        digest: &[u8; 32],
        signature: &Signature,
    ) -> bool;
}

/// Persistence errors. These are not wire refusal codes.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("PostgreSQL operation failed")]
    Database(#[from] sqlx::Error),
    #[error("Hub schema migration failed")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("invalid canonical record: {0}")]
    Decode(#[from] DecodeError),
    #[error("object signature did not verify")]
    UnverifiedSignature,
    #[error("unknown space {0}")]
    UnknownSpace(SpaceId),
    #[error("record is for a different space")]
    WrongSpace,
    #[error("this record is not allowed for the space's visibility")]
    WrongVisibility,
    #[error("unknown or ineligible node {0}")]
    UnknownNode(NodeId),
    #[error("unknown topic {0}")]
    UnknownTopic(TopicId),
    #[error("plan cursor {expected} no longer matches live cursor {actual}")]
    StalePlan {
        expected: StreamCursor,
        actual: StreamCursor,
    },
    #[error("invalid naming changes: {0}")]
    InvalidPlan(&'static str),
    #[error("client nonce belongs to a different node: {existing}")]
    NonceReuse { existing: NodeId },
    #[error("MLS envelope nonce belongs to a different ciphertext at seq {existing_seq}")]
    MlsNonceReuse { existing_seq: u64 },
    #[error("MLS epoch mismatch: expected {expected}, got {got}")]
    MlsEpoch { expected: u64, got: u64 },
    #[error("MLS epoch exceeds PostgreSQL storage range")]
    MlsEpochRange,
    #[error("MLS KeyPackage is registered to another delivery queue")]
    KeyPackageScopeConflict,
    #[error("ciphertext blob length exceeds PostgreSQL storage range")]
    BlobSizeRange,
    #[error("blob already exists with incompatible metadata")]
    BlobConflict,
    #[error("timestamp does not fit the supported range")]
    TimestampRange,
    #[error("invalid persisted {0}")]
    InvalidRow(&'static str),
    /// A newer governance head exists and does not name this Hub, so this Hub
    /// is deposed for the Space (RFC 003 §1.3, `REQ-SYN-09`).
    #[error("deposed: the current governance head {head} does not name this Hub")]
    Deposed { head: NodeId },
    /// Two key-log entries claim the same `(principal, log_seq)` with different
    /// bytes. Arrival order is not evidence about which one the principal
    /// signed, so the conflict is surfaced rather than resolved (#61).
    #[error("key log for {principal} forks at log_seq {log_seq}")]
    KeyLogFork {
        principal: PrincipalId,
        log_seq: u64,
    },
    /// A label does not verify against the labeler's key log, so storing it would
    /// serve a record no reader could accept (`REQ-RDR-06`).
    #[error("label rejected: {0:?}")]
    LabelRejected(crate::labels::LabelDenial),
}

impl HubStore {
    /// Uses the caller's connection pool. The Hub has no governance identity,
    /// so it never refuses a write for being deposed (`REQ-SYN-09` stays
    /// report-only).
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            self_url: None,
        }
    }

    /// Same store, with this Hub's own public URL so a governance head can be
    /// checked against it (`REQ-SYN-09`).
    #[must_use]
    pub fn with_url(pool: PgPool, self_url: impl Into<Arc<str>>) -> Self {
        Self {
            pool,
            self_url: Some(self_url.into()),
        }
    }

    /// The URL this Hub publishes as, if configured.
    #[must_use]
    pub fn self_url(&self) -> Option<&str> {
        self.self_url.as_deref()
    }

    /// The connection pool, for a read that is a single statement over the
    /// stored stream and needs no lock — e.g. the label join a board page does.
    ///
    /// Deliberately `pub(crate)`: handing a pool to callers outside this crate
    /// would let them write around the Space lock and the visibility fence.
    #[must_use]
    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Installs pending schema versions. Use a direct connection pool for
    /// bootstrap: SQLx's migration lock is session-scoped, unlike our write locks.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::migrate!().run(&self.pool).await?;
        Ok(())
    }

    /// Registers an already accepted Space at the start of its stream. The
    /// governance layer owns genesis validation and initial epoch generation.
    pub async fn create_space(
        &self,
        space: SpaceId,
        visibility: SpaceVisibility,
        stream_epoch: u64,
    ) -> Result<(), StoreError> {
        let mut tx = lock_space(&self.pool, space).await?;
        Self::insert_space(&mut tx, space, visibility, stream_epoch).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn insert_space(
        conn: &mut sqlx::PgConnection,
        space: SpaceId,
        visibility: SpaceVisibility,
        stream_epoch: u64,
    ) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO spaces (space_id, kind, current_epoch) VALUES ($1, $2, $3)")
            .bind(space.0.as_slice())
            .bind(i16::from(visibility as u8))
            .bind(i64::from_ne_bytes(stream_epoch.to_ne_bytes()))
            .execute(conn)
            .await?;
        Ok(())
    }

    /// Serialize even the first existence check: a racing registration must
    /// see the winner's signed tier and epoch, not attempt another insert.
    pub(crate) async fn begin_registration(
        &self,
        space: SpaceId,
        signed: SpaceVisibility,
        epoch: impl FnOnce() -> u64,
    ) -> Result<(SpaceWrite, Option<SpaceVisibility>), StoreError> {
        let mut tx = lock_space(&self.pool, space).await?;
        let previous = match Self::space_visibility_in(&mut *tx, space).await {
            Ok(stored) => Some(stored),
            Err(StoreError::UnknownSpace(_)) => {
                Self::insert_space(&mut tx, space, signed, epoch()).await?;
                None
            },
            Err(error) => return Err(error),
        };
        Ok((self.write_space_in(tx, space).await?, previous))
    }

    /// Returns the current revision for a Space. A naming planner must use a
    /// state snapshot at this revision; the write checks it again under lock.
    pub async fn space_cursor(&self, space: SpaceId) -> Result<StreamCursor, StoreError> {
        let (epoch, seq): (i64, i64) =
            sqlx::query_as("SELECT current_epoch, current_seq FROM spaces WHERE space_id = $1")
                .bind(space.0.as_slice())
                .fetch_optional(&self.pool)
                .await?
                .ok_or(StoreError::UnknownSpace(space))?;
        cursor_from_row(epoch, seq)
    }

    pub(super) async fn write_space(&self, id: SpaceId) -> Result<SpaceWrite, StoreError> {
        let tx = lock_space(&self.pool, id).await?;
        self.write_space_in(tx, id).await
    }

    async fn write_space_in(
        &self,
        mut tx: Transaction<'static, Postgres>,
        id: SpaceId,
    ) -> Result<SpaceWrite, StoreError> {
        let (kind, epoch, seq, governance_head): (i16, i64, i64, Option<Vec<u8>>) = sqlx::query_as(
            "SELECT kind, current_epoch, current_seq, governance_head FROM spaces WHERE space_id = $1",
        )
        .bind(id.0.as_slice())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(StoreError::UnknownSpace(id))?;
        Ok(SpaceWrite {
            tx,
            id,
            kind,
            cursor: cursor_from_row(epoch, seq)?,
            governance_head: governance_head.map(id_from_row).transpose()?,
            self_url: self.self_url.clone(),
            admitted_at_ms: None,
        })
    }
}

async fn lock_space(
    pool: &PgPool,
    space: SpaceId,
) -> Result<Transaction<'static, Postgres>, StoreError> {
    // The first read *after* the lock must see the preceding writer's commit,
    // even if the server or role defaults to REPEATABLE READ.
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea, 'hex'), 0))")
        .bind(space.0.as_slice())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub(super) struct SpaceWrite {
    tx: Transaction<'static, Postgres>,
    id: SpaceId,
    kind: i16,
    cursor: StreamCursor,
    /// The governance head read under this transaction's lock, so the fence
    /// cannot be raced by a head that arrived after the session opened.
    governance_head: Option<NodeId>,
    /// This Hub's own URL, copied from the store.
    self_url: Option<Arc<str>>,
    /// The Hub clock the governance verdict for this write ran on, when the
    /// write is a governance one.
    ///
    /// Every event this write appends carries it as `space_events.admitted_at_ms`
    /// so a rebuild judges the row at the *same* millisecond the verdict did, not
    /// at the database's transaction-start `created_at` (which is later, on
    /// another clock). See `crate::store::authority_load`. `None` for a write
    /// that makes no governance verdict — a Post, a seed, an MLS append — and
    /// then replay falls back to `created_at`, which is what it always meant for
    /// those rows.
    admitted_at_ms: Option<i64>,
}

/// One Space's write lock, held open while a caller decides and appends.
///
/// A governance frame that has to *verify* something and then *write* it must do
/// both under one lock, or a concurrent writer can commit between the verdict and
/// the append and the write lands against a prefix that refuses it. [`HubStore`]
/// opens these, the caller computes verdicts and appends, and [`Self::commit`]
/// releases the lock. Nothing written survives a refusal: every append happens
/// inside this transaction, so dropping it rolls the Space back.
pub struct LockedSpace {
    write: SpaceWrite,
    /// The cursor read under the lock, at the moment the lock was taken.
    base: StreamCursor,
}

impl LockedSpace {
    /// The Space this lock covers.
    pub fn space(&self) -> SpaceId {
        self.write.id
    }

    /// The governance head read under this lock (RFC 003 §1.3, `REQ-SYN-09`).
    ///
    /// `None` before any head is recorded. A write answered with this value
    /// tells the client which head the Hub believed current when it wrote, so
    /// the client can refuse an ack from a Hub it has seen deposed.
    #[must_use]
    pub const fn head(&self) -> Option<passband_proto::NodeId> {
        self.write.head()
    }

    /// The cursor this Space stood at when the lock was taken.
    ///
    /// A verdict computed from [`Self::authority`] describes exactly this prefix,
    /// which is why the appends below can check it against the state they write.
    pub fn base(&self) -> StreamCursor {
        self.base
    }

    /// The Hub clock the verdict for this write ran on.
    ///
    /// Recorded on every event the write appends, so a rebuild judges the row at
    /// the same millisecond the verdict did
    /// ([`crate::store::authority_load`]). It is taken when the lock is opened,
    /// which is the only place that can guarantee it is not later than the
    /// verdict that reads [`Self::authority`] — the verdict runs under this lock.
    pub fn admitted_at_ms(&self) -> i64 {
        self.write
            .admitted_at_ms
            .expect("a locked Space always records its verdict clock")
    }

    /// Rebuilds this Space's authority inside the lock.
    ///
    /// The rebuild is the state the lock protects, so a verdict taken from it and
    /// the append that follows describe one stream position — there is no window
    /// for a grant to be revoked between the two.
    ///
    /// # Errors
    /// As [`HubStore::load_authority`].
    pub(crate) async fn authority(
        &mut self,
        store: &HubStore,
        devices: &(dyn passband_crypto::DeviceResolver + Sync),
    ) -> Result<crate::authority::SpaceAuthority, StoreError> {
        store
            .rebuild_authority(&mut self.write.tx, self.write.id, devices)
            .await
    }

    /// The Layer 2 graph this Space stood at when the lock was taken.
    ///
    /// Read through the locked transaction, so the graph a plan is derived from is
    /// the same instant as the authority that authorizes it.
    ///
    /// # Errors
    /// A database failure or an unrepresentable stored row.
    pub(crate) async fn state(&mut self) -> Result<passband_dag::SpaceState, StoreError> {
        load_state(&mut self.write.tx, self.write.id).await
    }

    /// Appends one verified authority record, if `base` is still the cursor.
    ///
    /// # Errors
    /// [`StoreError::StalePlan`] when the Space moved since `base`, or a database
    /// failure.
    pub async fn append_record(
        &mut self,
        record: &SignedRecord,
        base: StreamCursor,
    ) -> Result<u64, StoreError> {
        HubStore::commit_record(&mut self.write, record, base).await
    }

    /// Stores an already-replayed key log inside this Space's lock, so the
    /// identity and the grant that authorizes it commit or roll back together
    /// (`crate::enroll`).
    ///
    /// # Errors
    /// [`StoreError::KeyLogFork`] when a stored entry at the same position
    /// differs, or a database failure.
    pub(crate) async fn store_key_log(
        &mut self,
        state: &passband_crypto::IdentityState,
        log: &passband_proto::PrincipalKeyLog,
    ) -> Result<usize, StoreError> {
        HubStore::store_key_log_in(&mut self.write.tx, state, log).await
    }

    /// Appends one verified Layer 1 node, if `base` is still the cursor.
    ///
    /// # Errors
    /// As [`Self::append_record`], plus the node's own duplicate/nonce rules.
    pub(crate) async fn append_node(
        &mut self,
        verified: &VerifiedNode<'_>,
    ) -> Result<AppendAck, StoreError> {
        let base = self.base;
        HubStore::commit_node(&mut self.write, verified, base).await
    }

    /// The ack a node this Space already holds gets, or `None` for a new one.
    ///
    /// # Errors
    /// [`StoreError::NonceReuse`], or a database failure.
    pub(crate) async fn stored_node(
        &mut self,
        verified: &VerifiedNode<'_>,
    ) -> Result<Option<AppendAck>, StoreError> {
        self.write.stored_node(verified).await
    }

    /// Appends a new Post with the Layer 2 changes (and any `CreateTopic`) its
    /// plan carries. The caller has ruled out a duplicate with
    /// [`Self::stored_node`].
    ///
    /// # Errors
    /// [`StoreError::StalePlan`] when `plan.base` is not this lock's cursor, an
    /// unjustified plan, or a database failure.
    pub(crate) async fn append_post(
        &mut self,
        verified: &VerifiedNode<'_>,
        plan: PostPlan<'_>,
    ) -> Result<AppendAck, StoreError> {
        self.write.require_cursor(plan.base)?;
        self.write.insert_post(verified, Some(plan)).await
    }

    /// Commits this Space's transaction, releasing the lock.
    ///
    /// # Errors
    /// A database failure. The rows written under this lock are lost.
    pub async fn commit(self) -> Result<(), StoreError> {
        self.write.tx.commit().await?;
        Ok(())
    }

    /// Unwraps the locked write, so a store writer that owns its own commit can run
    /// inside this lock instead of opening a second one.
    pub(crate) fn into_write(self) -> SpaceWrite {
        self.write
    }
}

impl HubStore {
    /// Takes the write locks of `spaces`, in ascending `SpaceId` order, recording
    /// the Hub clock the caller's verdicts will run on.
    ///
    /// Ascending order is the deadlock rule: two sessions that lock the same pair
    /// always take them in the same sequence, so neither can wait on the other's
    /// half-held set. Every lock is held until the caller commits, which is what
    /// makes a multi-Space frame's all-or-nothing rule hold against concurrency and
    /// not merely against the sequential cases a test can script.
    ///
    /// `now_ms` is the verdict clock. It is written on every event these locks
    /// append, so a rebuild judges the row at the same millisecond the verdict did
    /// rather than at the database's later transaction-start `created_at`. It is
    /// taken **by the caller before the locks** so every Space in one frame shares
    /// it — a frame is one verdict, so it is one admission time.
    ///
    /// # Errors
    /// Unknown Space, an E2EE Space, a deposed Hub, or a database failure. No lock
    /// is left held on error: the already-opened transactions are dropped.
    pub async fn lock_spaces_at(
        &self,
        spaces: &[SpaceId],
        now_ms: i64,
    ) -> Result<Vec<LockedSpace>, StoreError> {
        let mut ordered = spaces.to_vec();
        ordered.sort_unstable();
        ordered.dedup();
        let mut locked = Vec::with_capacity(ordered.len());
        for space in ordered {
            let mut write = self.write_space(space).await?;
            write.require_visibility(false)?;
            write.require_active().await?;
            write.admitted_at_ms = Some(now_ms);
            let base = write.cursor();
            locked.push(LockedSpace { write, base });
        }
        Ok(locked)
    }
}

#[repr(i16)]
pub(super) enum EventKind {
    Node = 0,
    Naming = 1,
    MlsMessage = 2,
    MlsCommit = 3,
    /// A signed authority record — a `CapabilityGrant`, `DelegationCert` or
    /// `DelegationRevoke` — carrying no Layer 1 node (RFC 002 §2.5.4, §2.5.8).
    Record = 4,
    /// A signed `SignedLabel` (RFC 004 §3.3). Never a DAG node, so it needs its
    /// own stream position — and specifically a *Space* one, which is the counter
    /// `/labels?after=` filters on (RFC 008 §4.1.1).
    Label = 5,
}

impl SpaceWrite {
    /// Publish the Space, verified identities and genesis together. Keep the
    /// ordinary key-log fork checks and governance fence inside this transaction.
    pub(crate) async fn commit_registration(
        mut self,
        mut logs: Vec<(&IdentityState, &PrincipalKeyLog)>,
        genesis: &GovernanceChainNode,
    ) -> Result<StreamCursor, StoreError> {
        // Two Spaces can share founders listed in opposite bundle orders.
        // Take their principal locks in one order after the Space lock.
        logs.sort_by_key(|(state, _)| state.principal_id());
        for (state, log) in logs {
            HubStore::store_key_log_in(&mut self.tx, state, log).await?;
        }
        HubStore::apply_governance_chain(&mut self, std::slice::from_ref(genesis), None).await?;
        // Registration, unlike a partial recovery import, establishes a new
        // Space. Its verified genesis is authoritative without a DAG event.
        // Repair an earlier headless registration on retry, but never replace
        // a DAG head or revive the founders over a longer chain missing its tip.
        sqlx::query(
            "UPDATE spaces AS s SET governance_head = g.node_id
             FROM governance_nodes AS g
             WHERE s.space_id = $1 AND s.governance_head IS NULL
               AND g.space_id = s.space_id AND g.seq = 0 AND g.node_id = s.space_id
               AND NOT EXISTS (SELECT 1 FROM governance_nodes AS later
                               WHERE later.space_id = s.space_id AND later.seq > 0)",
        )
        .bind(self.id.0.as_slice())
        .execute(&mut *self.tx)
        .await?;
        self.tx.commit().await?;
        Ok(self.cursor)
    }

    /// The cursor this write was opened at, read under the Space lock.
    ///
    /// The governance paths rebuild authority under the lock and then check the
    /// cursor they rebuilt at against this — the two must be one state, or the write
    /// lands against a prefix it did not verify.
    pub(super) const fn cursor(&self) -> StreamCursor {
        self.cursor
    }

    fn require_visibility(&self, encrypted: bool) -> Result<(), StoreError> {
        if (self.kind == SpaceVisibility::E2eePrivate as i16) != encrypted {
            return Err(StoreError::WrongVisibility);
        }
        Ok(())
    }

    fn require_cursor(&self, expected: StreamCursor) -> Result<(), StoreError> {
        if self.cursor != expected {
            return Err(StoreError::StalePlan {
                expected,
                actual: self.cursor,
            });
        }
        Ok(())
    }

    // No sequence objects: releasing the lock on rollback also rolls back the
    // counter update. Every successful allocation must accompany one event.
    async fn next_seq(&mut self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("UPDATE spaces SET current_seq = current_seq + 1 WHERE space_id = $1 RETURNING current_seq")
            .bind(self.id.0.as_slice())
            .fetch_one(&mut *self.tx)
            .await?)
    }

    async fn event(&mut self, seq: i64, kind: EventKind, cbor: &[u8]) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO space_events (space_id, seq, event_kind, payload_cbor, admitted_at_ms)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(kind as i16)
        .bind(cbor)
        .bind(self.admitted_at_ms)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }
}

pub(super) fn id_from_row(bytes: Vec<u8>) -> Result<NodeId, StoreError> {
    Ok(NodeId(
        bytes
            .try_into()
            .map_err(|_| StoreError::InvalidRow("node ID"))?,
    ))
}

pub(super) fn read_seq(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::InvalidRow("stream seq"))
}

fn timestamp(millis: i64) -> Result<DateTime<Utc>, StoreError> {
    DateTime::from_timestamp_millis(millis).ok_or(StoreError::TimestampRange)
}

fn cursor_from_row(epoch: i64, seq: i64) -> Result<StreamCursor, StoreError> {
    Ok(StreamCursor::new(
        u64::from_ne_bytes(epoch.to_ne_bytes()),
        read_seq(seq)?,
    ))
}
