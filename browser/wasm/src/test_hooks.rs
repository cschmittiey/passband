//! Browser test-harness hooks behind the `test-ingest` feature (#89).
//!
//! The default reader artifact exports **no** write path at all. This module
//! exists only so the Chromium harness can drive the real `SpaceCache` through
//! production APIs:
//!
//! * register a `PublicSigned` Space and ingest the sealed Tier 1 fixture's
//!   signed records (`ingest_node`, `ingest_naming_op`, `atomically`) — the
//!   same path the Hub fixture loader and `Core::replay` drive, not a spike SQL
//!   path. A record flagged `"purge": true` is ingested with `payload: null`,
//!   which is exactly the `WireNode` a Tier 1 reader receives for a purged
//!   entry (`payload_state = Purged`, `REQ-RDR-05`);
//! * queue two outbox drafts through `SpaceCache::enqueue` (production
//!   statement) to prove order and idempotence across a reload;
//! * run a forced rollback and a committed transaction through
//!   `SpaceCache::atomically`;
//! * report `journal_mode` honestly from the SQLite pragma;
//! * install an OPFS pool with a chosen directory (the harness opens a tiny
//!   pool to provoke `SQLITE_FULL`, the persistence-failure probe).
//!
//! Everything here is compiled out unless `--features test-ingest` is on, and
//! `scripts/check-exports.py` asserts none of these names exist in the default
//! reader `.d.ts`.

use std::path::Path;

use passband_core::{
    CoreError, NodeSigner, PendingWrite, SpaceCache, SpaceConfig, SyncOutcome, SystemEnvironment,
};
use passband_proto::{
    MessagePayload, NodeKind, NodePayload, PrincipalId, Signature, SignedNamingOp, SpaceId,
    SpaceVisibility, StreamCursor, canonical_cbor, canonical_decode, decode_wire_node,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// A no-op signer: the browser reader never signs anything.
struct NoSigner;

impl NodeSigner for NoSigner {
    fn author(&self) -> PrincipalId {
        PrincipalId([0; 32])
    }

    fn device_seq(&self) -> u32 {
        0
    }

    fn sign(&self, _message: &[u8]) -> Result<Signature, String> {
        Err("the browser reader never signs".to_owned())
    }
}

/// Registers `space` in the cache at `path` with an explicit visibility
/// (`0` E2EE, `1` unlisted, `2` public), for the fail-closed open check.
#[wasm_bindgen]
pub fn test_register_space(path: &str, space_hex: &str, visibility: u8) -> Result<(), JsError> {
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let visibility = visibility_of(visibility)?;
    let cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    cache
        .register_space(SpaceConfig {
            space_id: space,
            visibility,
        })
        .map_err(err)?;
    Ok(())
}

#[derive(Serialize)]
struct JournalReport {
    journal_mode: String,
    pragma_attempt: String,
    fts5: bool,
    /// `PRAGMA foreign_keys` read on this fresh connection (per-connection, so
    /// this reports the reader's own default, not SpaceCache's connection).
    foreign_keys: i64,
}

/// Reports what durability this SQLite build actually has.
///
/// `SpaceCache::init` does a `PRAGMA journal_mode = WAL`; the OPFS VFS
/// silently degrades it to `delete`. This opens the cache at `path` through
/// `SpaceCache::open` and then reads the pragma back on a fresh connection, so
/// the reported value is observed rather than assumed.
#[wasm_bindgen]
pub fn test_journal_mode(path: &str) -> Result<String, JsError> {
    let _cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    let conn = rusqlite::Connection::open(Path::new(path)).map_err(sqlite_err)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(sqlite_err)?;
    let attempt: String = match conn.pragma_update(None, "journal_mode", "WAL") {
        Ok(()) => conn
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
            .unwrap_or_else(|error| format!("error: {error}")),
        Err(error) => format!("error: {error}"),
    };
    let fts5: i64 = conn
        .query_row(
            "SELECT sqlite_compileoption_used('ENABLE_FTS5')",
            [],
            |row| row.get(0),
        )
        .map_err(sqlite_err)?;
    let foreign_keys: i64 = conn
        .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
        .map_err(sqlite_err)?;
    let report = JournalReport {
        journal_mode: mode,
        pragma_attempt: attempt,
        fts5: fts5 == 1,
        foreign_keys,
    };
    serde_json::to_string(&report).map_err(json_err)
}

#[derive(Serialize)]
struct IngestReport {
    space: String,
    nodes: usize,
    naming_ops: usize,
    duplicates: usize,
    skipped_ops: usize,
    timeline: usize,
    placed: usize,
    unplaced: usize,
    defects: usize,
    fts_rows: usize,
    purged_in_timeline: usize,
}

#[derive(serde::Deserialize)]
struct Record {
    kind: String,
    cbor: String,
    #[serde(default)]
    purge: bool,
}

#[derive(serde::Deserialize)]
struct KeyLog {
    cbor: String,
}

#[derive(serde::Deserialize)]
struct AuthorityChainEntry {
    wire: String,
    approvals: Vec<String>,
}

#[derive(serde::Deserialize)]
struct Authority {
    governance: Vec<AuthorityChainEntry>,
    records: Vec<String>,
}

/// Registers `space` with `PublicSigned` visibility and ingests the supplied
/// record batch through production cache APIs inside one savepoint.
///
/// `fixture_json` is a JSON array of
/// `{ "kind": "node" | "naming_op", "cbor": "<hex>", "purge": false }`.
/// A `"node"` with `"purge": true` is stored header-only (`payload: null`),
/// matching what a Tier 1 reader gets for a purged entry.
///
/// Records are supplied in the fixture's stream order (parents first); the
/// cache's own parent check enforces causality, so a mis-ordered batch fails
/// loudly instead of being silently reordered.
#[wasm_bindgen]
pub fn test_ingest_fixture(
    path: &str,
    space_hex: &str,
    visibility: u8,
    fixture_json: &str,
    keylogs_json: &str,
    authority_json: &str,
) -> Result<String, JsError> {
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let visibility = visibility_of(visibility)?;
    let records: Vec<Record> = serde_json::from_str(fixture_json).map_err(json_err)?;
    let keylogs: Vec<KeyLog> = serde_json::from_str(keylogs_json).map_err(json_err)?;
    let authority: Authority = serde_json::from_str(authority_json).map_err(json_err)?;
    let mut cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    cache
        .register_space(SpaceConfig {
            space_id: space,
            visibility,
        })
        .map_err(err)?;

    // Verified intake (#191): a Tier 1 guest has no ordered stream, so the
    // verifier uses RFC 002 §2.5.4's evidence-free fallback (`RuleOneOnly`) and
    // checks each node's author device against the key logs the reader fetched.
    let mut verifier = passband_core::IntakeVerifier::load(&cache, space).map_err(err)?;
    verifier.allow_evidence_free();
    (|| -> Result<(), CoreError> {
        for log in &keylogs {
            let bytes = decode_hex(&log.cbor)?;
            let key_log: passband_proto::PrincipalKeyLog =
                canonical_decode(&bytes).map_err(core_decode)?;
            // A rotating principal's longer log supersedes its stored head; the
            // install merges prefixes and extends, refusing any fork.
            verifier.install_key_log(&key_log)?;
        }
        if !authority.governance.is_empty() {
            let chain = authority
                .governance
                .iter()
                .map(|entry| {
                    let wire = decode_wire_node(&decode_hex(&entry.wire)?).map_err(core_decode)?;
                    let approvals = entry
                        .approvals
                        .iter()
                        .map(|bytes| {
                            match canonical_decode::<passband_proto::SignedRecord>(&decode_hex(
                                bytes,
                            )?)
                            .map_err(core_decode)?
                            {
                                passband_proto::SignedRecord::GovernanceApproval { approval } => {
                                    Ok(approval)
                                },
                                _ => Err(CoreError::Corrupt("expected governance approval".into())),
                            }
                        })
                        .collect::<Result<Vec<_>, CoreError>>()?;
                    Ok(passband_core::GovernanceChainEntry { wire, approvals })
                })
                .collect::<Result<Vec<_>, CoreError>>()?;
            verifier.install_governance_chain(&chain)?;
        }
        for record in &authority.records {
            let signed: passband_proto::SignedRecord =
                canonical_decode(&decode_hex(record)?).map_err(core_decode)?;
            verifier.verify_record(&signed, None)?;
        }

        Ok(())
    })()
    .map_err(err)?;
    let mut outcome = SyncOutcome::default();
    let mut stored = verifier;
    cache
        .atomically(|cache| {
            for record in &records {
                match record.kind.as_str() {
                    "node" => {
                        let bytes = decode_hex(&record.cbor)?;
                        let mut wire = decode_wire_node(&bytes).map_err(core_decode)?;
                        if record.purge {
                            wire.payload = None;
                            let canonical = canonical_cbor(&wire);
                            wire = decode_wire_node(&canonical).map_err(core_decode)?;
                        }
                        match stored.ingest_node(cache, &wire, None)? {
                            passband_core::Ingest::Inserted => outcome.nodes += 1,
                            passband_core::Ingest::AlreadyPresent => outcome.duplicates += 1,
                            passband_core::Ingest::Skipped => outcome.skipped_ops += 1,
                        }
                    },
                    "naming_op" => {
                        let bytes = decode_hex(&record.cbor)?;
                        let op: SignedNamingOp = canonical_decode(&bytes).map_err(core_decode)?;
                        match stored.ingest_naming_op(cache, &op, None)? {
                            passband_core::Ingest::Inserted => outcome.naming_ops += 1,
                            passband_core::Ingest::AlreadyPresent => outcome.duplicates += 1,
                            passband_core::Ingest::Skipped => outcome.skipped_ops += 1,
                        }
                    },
                    other => {
                        return Err(CoreError::Corrupt(format!(
                            "unknown fixture record kind {other:?}"
                        )));
                    },
                }
            }
            stored.commit(cache)?;
            Ok(())
        })
        .map_err(err)?;

    let state = cache.space_state(space).map_err(err)?;
    let resolution = passband_dag::ownership::resolve_with_defects(&state);
    let snapshot = cache.snapshot(space).map_err(err)?;
    let timeline = cache.linear_stream(space).map_err(err)?;
    let purged_in_timeline = timeline
        .iter()
        .filter(|id| {
            cache
                .node(space, **id)
                .ok()
                .flatten()
                .is_some_and(|wire| wire.payload.is_none())
        })
        .count();
    let report = IngestReport {
        space: space.to_hex(),
        nodes: outcome.nodes,
        naming_ops: outcome.naming_ops,
        duplicates: outcome.duplicates,
        skipped_ops: outcome.skipped_ops,
        timeline: timeline.len(),
        placed: resolution.ownership.home.len(),
        unplaced: state
            .nodes
            .len()
            .saturating_sub(resolution.ownership.home.len()),
        defects: resolution.defects.len(),
        fts_rows: snapshot.fts.len(),
        purged_in_timeline,
    };
    serde_json::to_string(&report).map_err(json_err)
}

#[derive(Serialize)]
struct TimelineRow {
    node_id: String,
    kind: String,
    authored_at_ms: i64,
    parent_count: usize,
    payload_state: &'static str,
    status: &'static str,
}

/// `Core::timeline(space)` through the engine, as JSON rows.
#[wasm_bindgen]
pub fn test_core_timeline(path: &str, space_hex: &str) -> Result<String, JsError> {
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let core = passband_core::Core::open(
        Path::new(path),
        std::sync::Arc::new(NoSigner),
        std::sync::Arc::new(SystemEnvironment),
    )
    .map_err(err)?;
    let entries = core.timeline(space).map_err(err)?;
    let rows: Vec<TimelineRow> = entries
        .into_iter()
        .map(|entry| TimelineRow {
            node_id: entry.node_id.to_hex(),
            kind: format!("{:?}", entry.kind).to_lowercase(),
            authored_at_ms: entry.authored_at_ms,
            parent_count: entry.parents.len(),
            payload_state: if entry.payload.is_some() {
                "present"
            } else {
                "purged"
            },
            status: match entry.status {
                passband_core::EntryStatus::Confirmed => "confirmed",
                passband_core::EntryStatus::Pending { .. } => "pending",
                passband_core::EntryStatus::Refused(_) => "refused",
            },
        })
        .collect();
    serde_json::to_string(&rows).map_err(json_err)
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
struct CursorView {
    epoch: u64,
    seq: u64,
}

#[derive(Serialize)]
struct RollbackReport {
    forced_error: String,
    node_present_after_rollback: bool,
    timeline_after_rollback: usize,
    cursor_after_rollback: Option<CursorView>,
    retry_committed: bool,
    node_present_after_commit: bool,
    timeline_after_commit: usize,
    cursor_after_commit: Option<CursorView>,
}

/// Runs one node + cursor through `SpaceCache::atomically` twice: the first
/// closure returns an error after ingesting, which must roll both writes back
/// (`ROLLBACK TO passband_batch; RELEASE passband_batch`); the second commits a
/// different node and cursor, which must both persist.
#[wasm_bindgen]
pub fn test_atomically_rollback(
    path: &str,
    space_hex: &str,
    node_hex: &str,
    epoch: f64,
    seq: f64,
) -> Result<String, JsError> {
    let epoch = js_u64(epoch, "epoch")?;
    let seq = js_u64(seq, "seq")?;
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let bytes = decode_hex(node_hex)?;
    let wire = decode_wire_node(&bytes).map_err(core_decode)?;
    let node = passband_proto::node_id(&wire.envelope);
    let mut cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    // Verified intake (#191): the 499-node database already holds every
    // author's key log (ingested through `test_ingest_fixture`), so the verifier
    // resolves this node's device against it. A Tier 1 guest has no stream.
    let mut verifier = passband_core::IntakeVerifier::load(&cache, space).map_err(err)?;
    verifier.allow_evidence_free();
    let verified = verifier.verify_node(&wire, None).map_err(err)?;

    let forced: Result<(), CoreError> = cache.atomically(|cache| {
        cache.ingest_node(&verified)?;
        cache.set_cursor(space, StreamCursor { epoch, seq })?;
        Err(CoreError::Corrupt("forced rollback probe".to_owned()))
    });
    let forced_error = match forced {
        Ok(()) => "<unexpectedly committed>".to_owned(),
        Err(error) => error.to_string(),
    };
    let after_rollback_node = cache.node(space, node).map_err(err)?.is_some();
    let after_rollback_timeline = cache.linear_stream(space).map_err(err)?.len();
    let after_rollback_cursor = cache.cursor(space).map_err(err)?.map(view_cursor);

    let committed: Result<(), CoreError> = cache.atomically(|cache| {
        cache.ingest_node(&verified)?;
        cache.set_cursor(space, StreamCursor { epoch, seq })?;
        Ok(())
    });
    let retry_committed = committed.is_ok();
    let after_commit_node = cache.node(space, node).map_err(err)?.is_some();
    let after_commit_timeline = cache.linear_stream(space).map_err(err)?.len();
    let after_commit_cursor = cache.cursor(space).map_err(err)?.map(view_cursor);

    let report = RollbackReport {
        forced_error,
        node_present_after_rollback: after_rollback_node,
        timeline_after_rollback: after_rollback_timeline,
        cursor_after_rollback: after_rollback_cursor,
        retry_committed,
        node_present_after_commit: after_commit_node,
        timeline_after_commit: after_commit_timeline,
        cursor_after_commit: after_commit_cursor,
    };
    serde_json::to_string(&report).map_err(json_err)
}

/// The cache's cursor for `space`, as JSON (`null` when unset).
#[wasm_bindgen]
pub fn test_cursor(path: &str, space_hex: &str) -> Result<String, JsError> {
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    let cursor = cache.cursor(space).map_err(err)?.map(view_cursor);
    serde_json::to_string(&cursor).map_err(json_err)
}

#[derive(Serialize)]
struct OutboxMutation {
    first_queued: bool,
    duplicate_queued: bool,
    second_queued: bool,
    outbox_len: usize,
    rows: Vec<OutboxRow>,
}

#[derive(Serialize)]
struct OutboxRow {
    nonce: String,
    authored_at_ms: i64,
    attempts: u32,
    body: Option<String>,
}

/// Queues two drafts via the production `SpaceCache::enqueue` statement, with
/// a duplicate attempt in between, and reports what the queue holds.
#[wasm_bindgen]
pub fn test_outbox_enqueue(
    path: &str,
    space_hex: &str,
    author_hex: &str,
    nonce_a_hex: &str,
    nonce_b_hex: &str,
) -> Result<String, JsError> {
    let space =
        SpaceId::from_hex(space_hex).map_err(|error| JsError::new(&format!("space: {error}")))?;
    let author = PrincipalId::from_hex(author_hex)
        .map_err(|error| JsError::new(&format!("author: {error}")))?;
    let nonce_a = decode_nonce(nonce_a_hex)?;
    let nonce_b = decode_nonce(nonce_b_hex)?;
    let cache = SpaceCache::open(Path::new(path)).map_err(err)?;

    let draft_a = draft(space, author, nonce_a, "queued offline A", 1_000);
    let draft_b = draft(space, author, nonce_b, "queued offline B", 2_000);
    let first = cache.enqueue(&draft_a).map_err(err)?;
    let duplicate = cache.enqueue(&draft_a).map_err(err)?;
    let second = cache.enqueue(&draft_b).map_err(err)?;
    let report = OutboxMutation {
        first_queued: first,
        duplicate_queued: duplicate,
        second_queued: second,
        outbox_len: cache.outbox_len().map_err(err)?,
        rows: outbox_rows(&cache)?,
    };
    serde_json::to_string(&report).map_err(json_err)
}

/// The outbox as the production `SpaceCache::outbox` returns it (authoring
/// order), for the reload assertion.
#[wasm_bindgen]
pub fn test_outbox(path: &str) -> Result<String, JsError> {
    let cache = SpaceCache::open(Path::new(path)).map_err(err)?;
    let rows = outbox_rows(&cache)?;
    serde_json::to_string(&rows).map_err(json_err)
}

fn outbox_rows(cache: &SpaceCache) -> Result<Vec<OutboxRow>, JsError> {
    let mut rows = Vec::new();
    for write in cache.outbox().map_err(err)? {
        let body = match passband_proto::canonical_decode::<NodePayload>(&write.payload) {
            Ok(NodePayload::Message(message)) => Some(message.body),
            _ => None,
        };
        rows.push(OutboxRow {
            nonce: passband_proto::encode_hex(&write.client_nonce),
            authored_at_ms: write.authored_at_ms,
            attempts: write.attempts,
            body,
        });
    }
    Ok(rows)
}

fn draft(
    space: SpaceId,
    author: PrincipalId,
    nonce: [u8; 16],
    body: &str,
    authored_at_ms: i64,
) -> PendingWrite {
    PendingWrite::new(space, author, nonce, Vec::new()).with_body(
        NodeKind::Message,
        None,
        canonical_cbor(&NodePayload::Message(MessagePayload {
            body: body.to_owned(),
            quotes: Vec::new(),
            cross_posts: Vec::new(),
            attachments: Vec::new(),
            emote_refs: Vec::new(),
        })),
        authored_at_ms,
    )
}

/// Converts a JS number to `u64` (wasm-bindgen maps `u64` params to BigInt,
/// which a query-string harness cannot pass directly).
fn js_u64(value: f64, name: &str) -> Result<u64, JsError> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > 9_007_199_254_740_991.0
    {
        return Err(JsError::new(&format!(
            "{name} must be a non-negative integer"
        )));
    }
    Ok(value as u64)
}

fn visibility_of(value: u8) -> Result<SpaceVisibility, JsError> {
    match value {
        0 => Ok(SpaceVisibility::E2eePrivate),
        1 => Ok(SpaceVisibility::UnlistedAuthGated),
        2 => Ok(SpaceVisibility::PublicSigned),
        other => Err(JsError::new(&format!("unknown visibility {other}"))),
    }
}

fn view_cursor(cursor: StreamCursor) -> CursorView {
    CursorView {
        epoch: cursor.epoch,
        seq: cursor.seq,
    }
}

fn decode_nonce(hex: &str) -> Result<[u8; 16], JsError> {
    let bytes = decode_hex(hex)?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| JsError::new("nonce must be 16 bytes of hex"))
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, CoreError> {
    if !hex.len().is_multiple_of(2) {
        return Err(CoreError::Corrupt("hex string has odd length".to_owned()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi =
            nibble(pair[0]).ok_or_else(|| CoreError::Corrupt("invalid hex digit".to_owned()))?;
        let lo =
            nibble(pair[1]).ok_or_else(|| CoreError::Corrupt("invalid hex digit".to_owned()))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn err(error: CoreError) -> JsError {
    JsError::new(&error.to_string())
}

fn sqlite_err(error: rusqlite::Error) -> JsError {
    JsError::new(&error.to_string())
}

fn core_decode(error: passband_proto::DecodeError) -> CoreError {
    CoreError::Decode(error)
}

fn json_err(error: serde_json::Error) -> JsError {
    JsError::new(&format!("json: {error}"))
}
