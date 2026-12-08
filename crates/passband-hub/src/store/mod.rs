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
mod modlog;
mod naming;
mod private;
mod public;
mod records;
mod sync;

use chrono::{DateTime, Utc};
use passband_proto::{
    DecodeError, NodeId, PrincipalId, Signature, SpaceId, SpaceVisibility, TopicId,
};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use thiserror::Error;

use crate::StreamCursor;

pub use authority_load::{
    LoadedAuthority, LoadedDecision, StoredProposal, naming_capability, naming_scope,
};
pub use decision::{DecisionAck, DecisionCommit, DecisionEffect, opened_topics, plan_execution};
pub use keylog::KeyLogDevices;
pub use naming::{
    Layer2Allowance, NamingPlan, PostPlan, RefChanges, SeededNaming, VerifiedNamingOp,
};
pub use private::{EncryptedBlob, MlsAppendAck, MlsCommit, MlsEnvelope};
pub use public::{AppendAck, PurgeReason, StoredNode, VerifiedNode};
pub use sync::{BoardTopic, FrontierSnapshot};

/// PostgreSQL-backed Hub store.
#[derive(Clone)]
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
        sqlx::query("INSERT INTO spaces (space_id, kind, current_epoch) VALUES ($1, $2, $3)")
            .bind(space.0.as_slice())
            .bind(i16::from(visibility as u8))
            .bind(i64::from_ne_bytes(stream_epoch.to_ne_bytes()))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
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
        let mut tx = lock_space(&self.pool, id).await?;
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
}

impl SpaceWrite {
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
        sqlx::query("INSERT INTO space_events (space_id, seq, event_kind, payload_cbor) VALUES ($1, $2, $3, $4)")
            .bind(self.id.0.as_slice())
            .bind(seq)
            .bind(kind as i16)
            .bind(cbor)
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
