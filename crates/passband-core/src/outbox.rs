//! The optimistic outbox: drafts are rendered before the Hub ever sees them and
//! are retried idempotently (RFC 003 §2.3, `REQ-SYN-01`, `REQ-SYN-07`).
//!
//! Two properties matter and both are enforced by the schema, not by care:
//!
//! * **Survives a crash.** Rows live in SQLite, so a process killed between
//!   `enqueue` and `flush` reopens with the same queue and posts exactly once.
//! * **Never double-posts.** `(space, author, client_nonce)` is `UNIQUE`, so a
//!   retry either finds the queued row or is rejected as a nonce reuse. The Hub
//!   dedupes on the same key, which is what makes the retry safe on its side too.

use passband_dag::PostTarget;
use passband_proto::{
    NodeId, NodeKind, PrincipalId, RefusalCode, SpaceId, WireNode, canonical_cbor, canonical_decode,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::error::CoreError;

/// A message committed locally but not yet acknowledged by the Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWrite {
    /// Space the write targets.
    pub space_id: SpaceId,
    /// Author of the write.
    pub author: PrincipalId,
    /// Idempotency key the Hub deduplicates on.
    pub client_nonce: [u8; 16],
    /// Node the write is attached to, as the client asserted it.
    pub parents: Vec<NodeId>,
    /// Number of delivery attempts made so far.
    pub attempts: u32,
    /// Node kind of the draft.
    pub kind: NodeKind,
    /// Annotation target, `Some` for `Edit`/`Redact`/`Reaction`/`Vote`.
    pub target: Option<NodeId>,
    /// The `target_topic` this draft must be submitted with (RFC 001 §2.4).
    ///
    /// Stored, not derived: a draft queued offline is submitted after a
    /// restart, hours later, by which time the partition may have changed.
    /// Re-deriving it then would submit the node into a different topic than
    /// the one the user wrote it for.
    pub target_topic: Option<PostTarget>,
    /// Body bytes as authored locally.
    pub payload: Vec<u8>,
    /// Client-asserted authoring time.
    pub authored_at_ms: i64,
    /// The signed node, fixed at enqueue time. Every retry submits these exact
    /// bytes, so a resubmission after a crash can only ever be the *same*
    /// `NodeId` (never a re-signed sibling the Hub would refuse as
    /// `NonceReuse`). `None` for a bare draft queued through
    /// [`crate::SpaceCache::enqueue`] without a signer.
    pub wire: Option<WireNode>,
    /// The Hub's refusal, once it refused this write. A refused row is kept so a
    /// shell can show "not sent" instead of silently dropping the message, and
    /// it is never resubmitted.
    pub refusal: Option<RefusalCode>,
}

impl PendingWrite {
    /// Creates an outbox entry that has not been attempted yet.
    #[must_use]
    pub fn new(
        space_id: SpaceId,
        author: PrincipalId,
        client_nonce: [u8; 16],
        parents: Vec<NodeId>,
    ) -> Self {
        Self {
            space_id,
            author,
            client_nonce,
            parents,
            attempts: 0,
            kind: NodeKind::Message,
            target: None,
            target_topic: None,
            payload: Vec::new(),
            authored_at_ms: 0,
            wire: None,
            refusal: None,
        }
    }

    /// Attaches the body, kind, and timestamp a real draft carries.
    #[must_use]
    pub fn with_body(
        mut self,
        kind: NodeKind,
        target: Option<NodeId>,
        payload: Vec<u8>,
        authored_at_ms: i64,
    ) -> Self {
        self.kind = kind;
        self.target = target;
        self.payload = payload;
        self.authored_at_ms = authored_at_ms;
        self
    }

    /// Content address of the signed node, when this write carries one.
    #[must_use]
    pub fn node_id(&self) -> Option<NodeId> {
        self.wire
            .as_ref()
            .map(|wire| passband_proto::node_id(&wire.envelope))
    }

    /// Dedupe key: `(space_id, author, client_nonce)` (RFC 003 §2.3).
    #[must_use]
    pub fn key(&self) -> (SpaceId, PrincipalId, [u8; 16]) {
        (self.space_id, self.author, self.client_nonce)
    }
}

/// Creates the outbox table.
pub(crate) fn migrate(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        r"
        CREATE TABLE IF NOT EXISTS outbox (
            -- Monotonic authoring order. AUTOINCREMENT because a reused rowid
            -- would silently reorder a queue that drains by this column.
            ord          INTEGER PRIMARY KEY AUTOINCREMENT,
            space_id     BLOB    NOT NULL CHECK (length(space_id) = 32),
            author_id    BLOB    NOT NULL CHECK (length(author_id) = 32),
            client_nonce BLOB    NOT NULL CHECK (length(client_nonce) = 16),
            kind         INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 10),
            target_id    BLOB    CHECK (target_id IS NULL OR length(target_id) = 32),
            parents      BLOB    NOT NULL,
            -- Canonical CBOR of the Layer 2 request field (RFC 001 §2.4),
            -- `NULL` for a node that names no topic (a detached annotation).
            target_topic BLOB,
            authored_at_ms INTEGER NOT NULL,
            payload      BLOB    NOT NULL,
            attempts     INTEGER NOT NULL DEFAULT 0,
            -- Canonical CBOR of the signed WireNode, written once at enqueue.
            wire         BLOB,
            -- Canonical CBOR of the Hub's RefusalCode, once refused.
            refusal      BLOB,
            UNIQUE (space_id, author_id, client_nonce)
        );
        ",
    )?;
    // Files created before the signed outbox existed get the two columns
    // added in place; `CREATE TABLE IF NOT EXISTS` alone would leave them out.
    for column in ["wire", "refusal", "target_topic"] {
        let present: bool = conn
            .prepare("SELECT 1 FROM pragma_table_info('outbox') WHERE name = ?1")?
            .exists(params![column])?;
        if !present {
            conn.execute_batch(&format!("ALTER TABLE outbox ADD COLUMN {column} BLOB"))?;
        }
    }
    Ok(())
}

/// Queues a draft, returning `true` when it was newly queued.
///
/// Re-queueing the same `(space, author, nonce)` is a no-op, which makes a
/// double-tap on send safe.
pub(crate) fn enqueue(conn: &Connection, write: &PendingWrite) -> Result<bool, CoreError> {
    let changed = conn.execute(
        "INSERT OR IGNORE INTO outbox (
            space_id, author_id, client_nonce, kind, target_id, parents,
            target_topic, authored_at_ms, payload, wire
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            write.space_id.0.as_slice(),
            write.author.0.as_slice(),
            write.client_nonce.as_slice(),
            write.kind as i64,
            write.target.map(|t| t.0.to_vec()),
            canonical_cbor(&write.parents),
            write.target_topic.as_ref().map(crate::target::encode),
            write.authored_at_ms,
            write.payload,
            write.wire.as_ref().map(canonical_cbor),
        ],
    )?;
    Ok(changed == 1)
}

/// Unacknowledged writes in authoring order.
pub(crate) fn pending(conn: &Connection) -> Result<Vec<PendingWrite>, CoreError> {
    let mut stmt = conn.prepare(
        "SELECT space_id, author_id, client_nonce, kind, target_id, parents,
                authored_at_ms, payload, attempts, wire, refusal, target_topic
         FROM outbox ORDER BY ord",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Vec<u8>>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, Option<Vec<u8>>>(4)?,
            row.get::<_, Vec<u8>>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, Vec<u8>>(7)?,
            row.get::<_, i64>(8)?,
            row.get::<_, Option<Vec<u8>>>(9)?,
            row.get::<_, Option<Vec<u8>>>(10)?,
            row.get::<_, Option<Vec<u8>>>(11)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (
            space,
            author,
            nonce,
            kind,
            target,
            parents,
            authored_at_ms,
            payload,
            attempts,
            wire,
            refusal,
            target_topic,
        ) = row?;
        out.push(PendingWrite {
            space_id: space_of(&space)?,
            author: principal_of(&author)?,
            client_nonce: array16(&nonce)?,
            kind: NodeKind::from_u16(
                u16::try_from(kind)
                    .map_err(|_| CoreError::Corrupt("outbox kind out of range".to_owned()))?,
            )
            .ok_or_else(|| CoreError::Corrupt("outbox kind out of range".to_owned()))?,
            target: target.as_deref().map(node_of).transpose()?,
            parents: passband_proto::canonical_decode::<Vec<NodeId>>(&parents)?,
            target_topic: target_topic
                .as_deref()
                .map(crate::target::decode)
                .transpose()?,
            authored_at_ms,
            payload,
            attempts: u32::try_from(attempts)
                .map_err(|_| CoreError::Corrupt("negative attempt count".to_owned()))?,
            wire: wire.as_deref().map(canonical_decode).transpose()?,
            refusal: refusal.as_deref().map(canonical_decode).transpose()?,
        });
    }
    Ok(out)
}

/// Records a failed delivery attempt, returning the new count.
pub(crate) fn record_attempt(
    conn: &Connection,
    space: SpaceId,
    author: PrincipalId,
    nonce: [u8; 16],
) -> Result<Option<u32>, CoreError> {
    conn.execute(
        "UPDATE outbox SET attempts = attempts + 1
         WHERE space_id = ?1 AND author_id = ?2 AND client_nonce = ?3",
        params![space.0.as_slice(), author.0.as_slice(), nonce.as_slice()],
    )?;
    let attempts: Option<i64> = conn
        .query_row(
            "SELECT attempts FROM outbox
             WHERE space_id = ?1 AND author_id = ?2 AND client_nonce = ?3",
            params![space.0.as_slice(), author.0.as_slice(), nonce.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(attempts
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        .filter(|_| attempts.is_some()))
}

/// Marks a write as refused by the Hub. It stays visible, and is never retried.
pub(crate) fn refuse(
    conn: &Connection,
    space: SpaceId,
    author: PrincipalId,
    nonce: [u8; 16],
    code: &RefusalCode,
) -> Result<bool, CoreError> {
    let changed = conn.execute(
        "UPDATE outbox SET refusal = ?4
         WHERE space_id = ?1 AND author_id = ?2 AND client_nonce = ?3",
        params![
            space.0.as_slice(),
            author.0.as_slice(),
            nonce.as_slice(),
            canonical_cbor(code),
        ],
    )?;
    Ok(changed == 1)
}

/// Drops an acknowledged write, returning `true` when a row was removed.
pub(crate) fn acknowledge(
    conn: &Connection,
    space: SpaceId,
    author: PrincipalId,
    nonce: [u8; 16],
) -> Result<bool, CoreError> {
    let changed = conn.execute(
        "DELETE FROM outbox WHERE space_id = ?1 AND author_id = ?2 AND client_nonce = ?3",
        params![space.0.as_slice(), author.0.as_slice(), nonce.as_slice()],
    )?;
    Ok(changed == 1)
}

/// Number of queued writes.
pub(crate) fn len(conn: &Connection) -> Result<usize, CoreError> {
    let n: i64 = conn.query_row("SELECT COUNT(*) FROM outbox", [], |row| row.get(0))?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

fn array16(bytes: &[u8]) -> Result<[u8; 16], CoreError> {
    bytes
        .try_into()
        .map_err(|_| CoreError::Corrupt("nonce is not 16 bytes".to_owned()))
}

fn node_of(bytes: &[u8]) -> Result<NodeId, CoreError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CoreError::Corrupt("node id is not 32 bytes".to_owned()))?;
    Ok(NodeId(arr))
}

fn space_of(bytes: &[u8]) -> Result<SpaceId, CoreError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CoreError::Corrupt("space id is not 32 bytes".to_owned()))?;
    Ok(SpaceId(arr))
}

fn principal_of(bytes: &[u8]) -> Result<PrincipalId, CoreError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| CoreError::Corrupt("principal id is not 32 bytes".to_owned()))?;
    Ok(PrincipalId(arr))
}
