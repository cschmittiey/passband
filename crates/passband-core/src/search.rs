//! Local full-text search over public bodies (`REQ-ECO-09`).
//!
//! Two rules keep this honest:
//!
//! 1. Only Spaces whose visibility is `PublicSigned` or `UnlistedAuthGated` are
//!    indexed. [`crate::SpaceCache::ingest_node`] is the only writer, and it
//!    never hands E2EE text to this module. A ciphertext room's plaintext lives
//!    in the shell's own decrypted store, not here.
//! 2. A body is indexed only when it decodes as text. Media, MLS envelopes, and
//!    any other opaque payload stay out of the index instead of being shredded
//!    into meaningless tokens.

use passband_proto::{NodeId, SpaceId};
use rusqlite::{Connection, params};

use crate::error::CoreError;

/// One search result.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// Node whose body matched.
    pub node_id: NodeId,
    /// FTS5 snippet with `<b>` around the matching terms.
    pub snippet: String,
    /// BM25 relevance, lower is better (SQLite's convention).
    pub rank: f64,
}

/// Extracts indexable text from a payload, or `None` when it is not text.
///
/// A payload is a canonical CBOR string for every text-ish node kind in
/// M1 (`Message`, `Post`, `Edit`, `Redact`, `SystemEvent`). Anything else —
/// media references, proposal blobs, MLS ciphertext — is deliberately not
/// indexed: keyword search over binary is noise, not recall.
#[must_use]
pub fn payload_text(payload: &[u8]) -> Option<String> {
    // RFC 001 §2.2: `payload` is canonical CBOR of a `NodePayload`, which is a
    // `[tag, value]` array. A bare CBOR string here would index nothing and,
    // worse, describe a node a Hub refuses at admission (M1-10 review).
    let text = match passband_proto::canonical_decode::<passband_proto::NodePayload>(payload) {
        Ok(passband_proto::NodePayload::Message(message)) => message.body,
        Ok(passband_proto::NodePayload::Post(post)) => format!("{} {}", post.title, post.body),
        Ok(passband_proto::NodePayload::Edit(passband_proto::EditPayload::Message(message))) => {
            message.body
        },
        Ok(passband_proto::NodePayload::Edit(passband_proto::EditPayload::Post(post))) => {
            format!("{} {}", post.title, post.body)
        },
        _ => return None,
    };
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Runs an FTS5 query scoped to one Space.
///
/// # Errors
/// Returns [`CoreError::Sqlite`] for a rejected query (including FTS5 syntax
/// errors, which are the caller's to surface) or a failed read.
pub(crate) fn query(
    conn: &Connection,
    space: SpaceId,
    q: &str,
    limit: u32,
) -> Result<Vec<SearchHit>, CoreError> {
    if q.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT node_id, snippet(nodes_fts, 2, '<b>', '</b>', '…', 12), bm25(nodes_fts)
         FROM nodes_fts
         WHERE nodes_fts MATCH ?1 AND space_id = ?2
         ORDER BY bm25(nodes_fts)
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![q, space.0.as_slice(), i64::from(limit)], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, f64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (id, snippet, rank) = row?;
        let id: [u8; 32] = id
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Corrupt("fts node id is not 32 bytes".to_owned()))?;
        out.push(SearchHit {
            node_id: NodeId(id),
            snippet,
            rank,
        });
    }
    Ok(out)
}
