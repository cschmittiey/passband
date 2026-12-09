//! Spike: the shared reader's storage surface on `wasm32-unknown-unknown` (#89).
//!
//! This crate exists to answer one question with execution evidence rather than
//! argument: *can the browser reader run the same SQLite cache the native shells
//! run, including FTS5 search and the durable outbox, and persist it?*
//!
//! It is deliberately standalone (see `Cargo.toml`) and is **not** the
//! implementation. `docs/browser-storage.md` records why the real change cannot
//! land in `passband-core` yet, and lists the remaining acceptance gaps.
//!
//! # What is copied from the real cache, and what is not
//!
//! The SQL strings in [`schema`], [`search_quick`], and [`outbox_enqueue`] are
//! copied **unmodified** from `crates/passband-core/src/lib.rs`,
//! `outbox.rs`, and `search.rs` — including `snippet(nodes_fts, 2, '<b>',
//! '</b>', '…', 12)` and the `bm25(nodes_fts)` ordering. They are string
//! literals here rather than imports only because the real functions are
//! `pub(crate)` and the crate does not compile for this target yet; the point of
//! the spike is that these exact statements run unchanged.
//!
//! `passband-proto` and `passband-dag` **are** imported for real, because they do
//! build for this target and their presence is part of the result.
//!
//! # Entry points
//!
//! * [`install_opfs`] — await once per dedicated worker, then databases are real
//!   files in OPFS.
//! * [`run_phase`] — `"write"` then `"read"` across two page loads demonstrates
//!   persistence; the same call in one page demonstrates the rest.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use wasm_bindgen::prelude::*;

/// Installs the OPFS sync-access-handle pool as SQLite's default VFS.
///
/// Must be awaited once per **dedicated worker** before opening a database:
/// OPFS sync-access handles are unavailable on a page's main thread and outside
/// a secure context, and the platform says so rather than failing silently.
///
/// # Errors
/// The platform's message, as a JavaScript exception.
#[wasm_bindgen]
pub async fn install_opfs() -> Result<String, JsError> {
    sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
        &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
        true,
    )
    .await
    .map_err(|error| JsError::new(&format!("OPFS pool: {error}")))?;
    Ok("installed".to_owned())
}

/// Runs one phase against `name` and reports what happened as a JSON object.
///
/// `"write"` creates the schema, ingests three public bodies through the cache's
/// own insert statement, runs the real search query, exercises a savepoint, an
/// `optional()` miss, and an outbox enqueue. `"read"` opens the same file and
/// reports what a *previous page load* left behind — the persistence claim.
///
/// # Errors
/// A JavaScript exception carrying the failing step, so a harness failure names
/// its cause instead of reporting "undefined".
#[wasm_bindgen]
pub fn run_phase(name: &str, phase: &str) -> Result<String, JsError> {
    let mut report = Report::default();

    let mut conn = Connection::open(Path::new(name)).map_err(|error| step("open", error))?;

    // Exactly what SpaceCache::init does. `journal_mode` is *reported* rather
    // than assumed: the OPFS VFS degrades WAL to `delete`, so a shell must not
    // claim WAL durability it does not have.
    match conn.pragma_update(None, "journal_mode", "WAL") {
        Ok(()) => report.journal_mode = query_string(&conn, "PRAGMA journal_mode"),
        Err(error) => report.journal_mode = format!("error: {error}"),
    }
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| step("foreign_keys", error))?;

    let fts5: i64 = conn
        .query_row("SELECT sqlite_compileoption_used('ENABLE_FTS5')", [], |row| {
            row.get(0)
        })
        .map_err(|error| step("fts5 probe", error))?;
    report.fts5 = fts5 == 1;

    if fts5 != 1 {
        // The cache refuses to pretend search works, and so does this probe.
        report.notes.push("ENABLE_FTS5 is missing".to_owned());
        return Ok(report.to_json());
    }

    match phase {
        "write" => write_phase(&mut conn, &mut report)?,
        "read" => read_phase(&conn, &mut report)?,
        other => {
            return Err(JsError::new(&format!(
                "unknown phase {other:?}; expected \"write\" or \"read\""
            )));
        }
    }

    // Proves the shared crates are real dependencies of a wasm32 build, not
    // decorative: a topic id round-trips through its real CBOR codec.
    //
    // `new_topic_id` takes the clock and entropy as arguments rather than
    // reading them, which is why `passband-dag` has no RNG dependency to
    // resolve on this target — a small but real wasm-readiness property.
    let topic = passband_dag::new_topic_id(1_700_000_000_000, [0x5A; 10]);
    let encoded = passband_proto::canonical_cbor(&topic);
    match passband_proto::canonical_decode::<passband_proto::TopicId>(&encoded) {
        Ok(decoded) if decoded == topic => {
            report.notes.push(format!("topic_id_cbor_roundtrip={topic}"));
        }
        Ok(_) => report.notes.push("topic_id_cbor_roundtrip=MISMATCH".to_owned()),
        Err(error) => report.notes.push(format!("topic_id_cbor_roundtrip=error {error}")),
    }

    Ok(report.to_json())
}

/// Creates the cache schema and content, then reads it back.
fn write_phase(conn: &mut Connection, report: &mut Report) -> Result<(), JsError> {
    conn.execute_batch(schema()).map_err(|error| step("migrations", error))?;

    let space = [0x11_u8; 32];
    conn.execute(
        "INSERT OR REPLACE INTO spaces (space_id, visibility) VALUES (?1, ?2)",
        params![space.as_slice(), 0_u8],
    )
    .map_err(|error| step("register space", error))?;

    // Three public bodies, inserted with the cache's own node statement so the
    // CHECK constraints and the UNIQUE nonce key are exercised too.
    let bodies = [
        "the quick brown fox jumps",
        "an unrelated remark",
        "another quick note",
    ];
    for (index, body) in bodies.iter().enumerate() {
        let node_id = [u8::try_from(index).unwrap_or(0) + 1; 32];
        conn.execute(
            "INSERT INTO nodes (
                space_id, node_id, author_id, device_seq, kind, target_id,
                authored_at_ms, client_nonce, envelope, payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)",
            params![
                space.as_slice(),
                node_id.as_slice(),
                [0x22_u8; 32].as_slice(),
                i64::try_from(index).unwrap_or(0),
                0_i64,
                1_000_i64 + i64::try_from(index).unwrap_or(0),
                [u8::try_from(index).unwrap_or(0); 16].as_slice(),
                [0_u8; 2].as_slice(),
                [1_u8, 2, 3].as_slice(),
            ],
        )
        .map_err(|error| step("ingest node", error))?;
        conn.execute(
            "INSERT INTO nodes_fts (node_id, space_id, body) VALUES (?1, ?2, ?3)",
            params![node_id.as_slice(), space.as_slice(), body],
        )
        .map_err(|error| step("ingest fts", error))?;
    }

    report.search = search_quick(conn, &space, "quick")?;

    // The cache's atomicity primitive: `atomically()` brackets work in a
    // savepoint. Dropping the savepoint releases it, which is what
    // `SpaceCache::atomically` does on success.
    {
        let tx = conn.savepoint().map_err(|error| step("savepoint", error))?;
        let changed = tx
            .execute(
                "DELETE FROM nodes_fts WHERE space_id = ?1 AND body LIKE '%unrelated%'",
                params![space.as_slice()],
            )
            .map_err(|error| step("savepoint delete", error))?;
        report.savepoint_deleted = changed;
    }

    // `register_space`/`record_attempt` rely on this exact shape: a miss that
    // must be `None`, not an error.
    let missing: Option<i64> = conn
        .query_row(
            "SELECT attempts FROM outbox WHERE client_nonce = ?1",
            params![[0xEE_u8; 16].as_slice()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| step("optional", error))?;
    report.optional_miss_is_none = missing.is_none();

    report.outbox_queued = outbox_enqueue(conn, &space)?;
    report.outbox_len = count(conn, "SELECT COUNT(*) FROM outbox")?;
    report.nodes = count(conn, "SELECT COUNT(*) FROM nodes")?;
    report.fts_rows = count(conn, "SELECT COUNT(*) FROM nodes_fts")?;
    Ok(())
}

/// Reads what a previous page load left behind, without writing anything.
fn read_phase(conn: &Connection, report: &mut Report) -> Result<(), JsError> {
    report.nodes = count(conn, "SELECT COUNT(*) FROM nodes")?;
    report.fts_rows = count(conn, "SELECT COUNT(*) FROM nodes_fts")?;
    report.outbox_len = count(conn, "SELECT COUNT(*) FROM outbox")?;
    report.search = search_quick(conn, &[0x11_u8; 32], "quick")?;
    Ok(())
}

/// The cache's real search statement, scoped to one Space.
///
/// Copied from `crates/passband-core/src/search.rs::query`. `snippet()` and
/// `bm25()` are the two FTS5 features that make an IndexedDB substitute
/// unattractive: both would have to be reimplemented, and their results would
/// then diverge from native.
fn search_quick(
    conn: &Connection,
    space: &[u8; 32],
    query: &str,
) -> Result<Vec<String>, JsError> {
    let mut stmt = conn
        .prepare(
            "SELECT node_id, snippet(nodes_fts, 2, '<b>', '</b>', '…', 12), bm25(nodes_fts)
             FROM nodes_fts
             WHERE nodes_fts MATCH ?1 AND space_id = ?2
             ORDER BY bm25(nodes_fts)
             LIMIT ?3",
        )
        .map_err(|error| step("prepare search", error))?;
    let hits = stmt
        .query_map(params![query, space.as_slice(), 10_i64], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, f64>(2)?,
            ))
        })
        .map_err(|error| step("search", error))?;
    let mut out = Vec::new();
    for hit in hits {
        let (id, snippet, rank) = hit.map_err(|error| step("search row", error))?;
        out.push(format!(
            "{}|{snippet}|{rank:.6}",
            passband_proto::encode_hex(&id)
        ));
    }
    Ok(out)
}

/// The cache's real outbox enqueue statement, returning `true` when it queued.
///
/// Copied from `crates/passband-core/src/outbox.rs::enqueue`, minus the columns
/// this probe does not populate.
fn outbox_enqueue(conn: &Connection, space: &[u8; 32]) -> Result<bool, JsError> {
    let nonce = [0xAB_u8; 16];
    let changed = conn
        .execute(
            "INSERT OR IGNORE INTO outbox (
                space_id, author_id, client_nonce, kind, target_id, parents,
                target_topic, authored_at_ms, payload, wire
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                space.as_slice(),
                [0x22_u8; 32].as_slice(),
                nonce.as_slice(),
                0_i64,
                Option::<Vec<u8>>::None,
                passband_proto::canonical_cbor(&Vec::<[u8; 32]>::new()),
                Option::<Vec<u8>>::None,
                1_234_i64,
                [1_u8, 2, 3].as_slice(),
                Option::<Vec<u8>>::None,
            ],
        )
        .map_err(|error| step("outbox enqueue", error))?;
    Ok(changed == 1)
}

/// The cache's real schema, verbatim from `crates/passband-core/src/lib.rs`
/// (`migrations`) and `outbox.rs` (`migrate`).
///
/// Kept as one string so it is obvious that nothing was simplified for wasm: if
/// these statements run here, they run in the browser.
fn schema() -> &'static str {
    r"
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
        UNIQUE (space_id, author_id, client_nonce)
    );
    CREATE TABLE IF NOT EXISTS outbox (
        ord          INTEGER PRIMARY KEY AUTOINCREMENT,
        space_id     BLOB    NOT NULL CHECK (length(space_id) = 32),
        author_id    BLOB    NOT NULL CHECK (length(author_id) = 32),
        client_nonce BLOB    NOT NULL CHECK (length(client_nonce) = 16),
        kind         INTEGER NOT NULL CHECK (kind BETWEEN 0 AND 10),
        target_id    BLOB    CHECK (target_id IS NULL OR length(target_id) = 32),
        parents      BLOB    NOT NULL,
        target_topic BLOB,
        authored_at_ms INTEGER NOT NULL,
        payload      BLOB    NOT NULL,
        attempts     INTEGER NOT NULL DEFAULT 0,
        wire         BLOB,
        refusal      BLOB,
        UNIQUE (space_id, author_id, client_nonce)
    );
    CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
        node_id  UNINDEXED,
        space_id UNINDEXED,
        body
    );
    "
}

fn count(conn: &Connection, sql: &str) -> Result<i64, JsError> {
    conn.query_row(sql, [], |row| row.get(0))
        .map_err(|error| step("count", error))
}

fn query_string(conn: &Connection, sql: &str) -> String {
    conn.query_row(sql, [], |row| row.get::<_, String>(0))
        .unwrap_or_else(|error| format!("error: {error}"))
}

fn step(what: &str, error: rusqlite::Error) -> JsError {
    JsError::new(&format!("{what}: {error}"))
}

/// Everything the harness reports, serialized by hand.
///
/// Hand-written rather than derived: this crate has no `serde`, and adding one
/// to a spike whose point is bundle size would be self-defeating. Every value
/// here is either a number, a bool, or a string this crate produced, so the only
/// escaping needed is for JSON's own control characters and quotes.
#[derive(Default)]
struct Report {
    journal_mode: String,
    fts5: bool,
    nodes: i64,
    fts_rows: i64,
    outbox_len: i64,
    outbox_queued: bool,
    savepoint_deleted: usize,
    optional_miss_is_none: bool,
    search: Vec<String>,
    notes: Vec<String>,
}

impl Report {
    fn to_json(&self) -> String {
        let search = self
            .search
            .iter()
            .map(|hit| format!("\"{}\"", escape(hit)))
            .collect::<Vec<_>>()
            .join(",");
        let notes = self
            .notes
            .iter()
            .map(|note| format!("\"{}\"", escape(note)))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            concat!(
                "{{",
                "\"journal_mode\":\"{}\",",
                "\"fts5\":{},",
                "\"nodes\":{},",
                "\"fts_rows\":{},",
                "\"outbox_len\":{},",
                "\"outbox_queued\":{},",
                "\"savepoint_deleted\":{},",
                "\"optional_miss_is_none\":{},",
                "\"search_hits\":{},",
                "\"search\":[{}],",
                "\"notes\":[{}]",
                "}}"
            ),
            escape(&self.journal_mode),
            self.fts5,
            self.nodes,
            self.fts_rows,
            self.outbox_len,
            self.outbox_queued,
            self.savepoint_deleted,
            self.optional_miss_is_none,
            self.search.len(),
            search,
            notes,
        )
    }
}

/// JSON string escaping for the subset of characters this crate can emit.
fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
