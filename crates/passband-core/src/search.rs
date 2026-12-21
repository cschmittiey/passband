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
/// A payload is canonical CBOR of a `NodePayload` (RFC 001 §2.2) for every
/// text-ish node kind in M1 (`Message`, `Post`, `Edit`, `SystemEvent`).
/// Anything else — media references, proposal blobs, MLS ciphertext — is
/// deliberately not indexed: keyword search over binary is noise, not recall.
///
/// A `SystemEvent` has no body, but it still carries meaning, so it renders as a
/// short human-readable line (see [`system_event_text`]). Without that a join
/// notice is a row with nothing in it — the state the macOS shell shipped with
/// before #92.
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
        Ok(passband_proto::NodePayload::SystemEvent(event)) => system_event_text(&event),
        _ => return None,
    };
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

/// A one-line human rendering of a room lifecycle event (RFC 001 §2.3).
///
/// This lives in core so every shell shows the same words for the same event;
/// a per-platform sentence would drift. Principal ids are shortened to a stable
/// 8-hex prefix because the full 64-hex is unreadable inline — a shell with a
/// people directory should prefer its own display name and use this as the
/// fallback.
#[must_use]
pub fn system_event_text(event: &passband_proto::SystemEventPayload) -> String {
    use passband_proto::SystemEventPayload as Event;
    let who = |principal: &passband_proto::PrincipalId| -> String {
        format!("{}…", passband_proto::encode_hex(&principal.0[..4]))
    };
    match event {
        Event::Joined { principal } => format!("{} joined", who(principal)),
        Event::Left { principal } => format!("{} left", who(principal)),
        Event::Kicked { principal, reason } => {
            with_reason(format!("{} was removed", who(principal)), reason.as_deref())
        },
        Event::Banned { principal, reason } => {
            with_reason(format!("{} was banned", who(principal)), reason.as_deref())
        },
        Event::Muted { principal, reason } => {
            with_reason(format!("{} was muted", who(principal)), reason.as_deref())
        },
        Event::CapabilityChanged { .. } => "permissions changed".to_owned(),
        Event::ModRemoved { reason, .. } => {
            with_reason("a message was removed".to_owned(), Some(reason))
        },
        Event::HistoryRequested { .. } => "history was requested".to_owned(),
        Event::VoiceStarted { .. } => "a voice call started".to_owned(),
        Event::VoiceEnded { .. } => "the voice call ended".to_owned(),
        Event::TopicEvent { summary, .. } => summary.clone(),
    }
}

fn with_reason(base: String, reason: Option<&str>) -> String {
    match reason.map(str::trim).filter(|reason| !reason.is_empty()) {
        Some(reason) => format!("{base}: {reason}"),
        None => base,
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
        "SELECT node_id, snippet(nodes_fts, 2, char(2), char(3), '…', 12), bm25(nodes_fts)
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
            snippet: highlight_escaped(&snippet),
            rank,
        });
    }
    Ok(out)
}

/// Turns the `char(2)`/`char(3)` match sentinels FTS5 inserted into `<b>`/`</b>`
/// highlight tags, HTML-escaping everything else.
///
/// The snippet is documented as `<b>`-marked markup, and the body it comes from
/// is attacker-authored. Inserting raw body text next to the highlight tags is
/// therefore stored XSS in the first shell that renders it as HTML.
///
/// A body may contain the sentinel characters itself. The worst that does is
/// highlight the wrong words, because the tags are kept balanced here.
fn highlight_escaped(snippet: &str) -> String {
    let mut out = String::with_capacity(snippet.len() + 16);
    let mut open = false;
    for ch in snippet.chars() {
        match ch {
            '\u{2}' | '\u{3}' => {
                let start = ch == '\u{2}';
                if start != open {
                    out.push_str(if start { "<b>" } else { "</b>" });
                    open = start;
                }
            },
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    if open {
        out.push_str("</b>");
    }
    out
}
