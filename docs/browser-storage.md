# Browser storage for the shared reader core (#89)

**Status: spike complete, implementation blocked on a workspace dependency
realignment.** This document records the storage decision, the evidence behind
it, and the exact remaining work. `#89` stays open.

Why this exists: `apps/web` (M1-14, #14) needs the same reader the native shells
use — the timeline, a thread's ancestors, search, and the durable outbox — but it
runs in a browser, where the bundled SQLite that `passband-core` links on
macOS/iOS/Android cannot be compiled. The work is therefore a second storage
backend behind the cache's existing queries, not a `#[wasm_bindgen]` wrapper.

## The constraint, measured

`passband-core` links `rusqlite` with the `bundled` feature, which compiles the
SQLite C amalgamation with `cc`. Probes on this machine
(`wasm32-unknown-unknown`, rustc 1.100.1) settled what that means:

* `rusqlite` + `bundled` **cannot** build for `wasm32-unknown-unknown`.
  `libsqlite3-sys` only special-cases `wasm32-wasi`; here the C build dies with
  `fatal error: 'stdio.h' file not found` — there is no libc for the amalgamation
  to compile against.
* `sqlite-wasm-rs` — SQLite compiled for `wasm32-unknown-unknown` against a
  musl-derived shim instead of libc — builds fine, and its build script enables
  `SQLITE_ENABLE_FTS5`.

So there is no `Core` on that target until a storage backend exists.

## The choice: keep SQLite, change only how SQLite is linked

Candidates, judged against the cache's *actual* queries (`search.rs` uses FTS5
`MATCH`, `snippet()`, and `bm25()` ordering; the outbox needs a durable,
crash-safe queue):

1. **IndexedDB with a hand-written query layer.** IndexedDB has no SQL dialect and
   no ranking. It would mean writing a tokenizer and a scorer to replace
   `snippet()`/`bm25()`, whose results would then silently diverge from native,
   plus a second implementation of every one of the ~76 SQL call sites across
   `lib.rs`, `outbox.rs`, and `search.rs`. Rejected: two storage semantics that
   can disagree.
2. **In-memory SQLite with a manual save/restore blob.** Works, but durability
   becomes JavaScript's job: every write must be followed by a serialize and an
   IndexedDB put, and a crash between them loses the write — re-implementing
   `REQ-SYN-01` outside the code the tests cover. Rejected for the durable path.
3. **`sqlite-wasm-rs` behind `rusqlite`'s own wasm backend.** `rusqlite` 0.42
   ships `ffi-sqlite-wasm-rs`: on `wasm32-unknown-unknown` it routes
   `libsqlite3-sys` to `sqlite-wasm-rs` and keeps the *identical* `rusqlite` API —
   same `Connection`, `prepare`, `params!`, `Savepoint`, `OptionalExtension`. All
   existing SQL stays byte-for-byte unchanged on both targets, and FTS5 comes
   along. **Chosen.**

Durable storage on top is **OPFS via the sync-access-handle pool**
(`sqlite-wasm-vfs` `sahpool`), so `SpaceCache::open(path)` keeps taking a path;
on wasm that path is a file in OPFS.

## What was proved, not assumed

Everything below was executed here, against `wasm32-unknown-unknown` and in real
Chromium (`chrome-headless-shell` 1255 via Playwright). The reproducible harness
lives in `spikes/wasm-reader-probe/`.

* `rusqlite` 0.42 + `ffi-sqlite-wasm-rs` compiles for `wasm32-unknown-unknown`.
  It needs `AR=llvm-ar` from `rustup component add llvm-tools`: Apple `ar` writes
  an empty archive for wasm objects (`ranlib: warning: archive member ... not a
  mach-o file`, 96-byte archive), so the link fails on every `sqlite3_*` symbol.
* The consuming crate must also enable `sqlite-wasm-rs`'s `wasm-bindgen`
  feature, which supplies the host hooks (`..._host_sleep`, `_random`,
  `_epoch_timestamp_in_ms`, `_fill_entropy`, `_localtime`) that are otherwise
  undefined symbols.
* In Chromium, the cache's schema subset and its real statements run against
  OPFS: `CREATE VIRTUAL TABLE ... USING fts5`,
  `snippet(nodes_fts, 2, '<b>', '</b>', '…', 12)`, `bm25(nodes_fts)` ordering,
  both savepoint spellings the cache uses (`savepoint()`+`commit()`, and
  `SAVEPOINT … / RELEASE … / ROLLBACK TO …; RELEASE …`), `optional()`,
  `INSERT OR IGNORE` into `outbox` with a duplicate nonce ignored, and drain in
  `ORDER BY ord`. A real page navigation (persistent profile, same origin) then
  returned the same rows, the same FTS index, the same outbox order, and the
  same ranked hits — including a payload written inside a released savepoint and
  an FTS row a rolled-back savepoint had deleted.
* OPFS sync-access handles require a **dedicated worker** in a secure context.
  Installing on the main thread fails: "OPFS sync access handles require a
  supported dedicated worker in a secure context".

### One behavioural difference that must not be papered over

`PRAGMA journal_mode = WAL` **silently degrades to `delete`** on the OPFS VFS
(shared-memory WAL is unsupported there). `SpaceCache::init` ignores the pragma's
return value, so nothing breaks — but a browser build must not claim WAL
durability. The probe reports and asserts `delete` on wasm; native still reports
`wal`, unchanged.

## Why the implementation is blocked

Adopting (3) inside the workspace is currently impossible for a Cargo reason, not
a design one:

```
openmls 0.9.2 ──> openmls_sqlite_storage 0.3.0 ──> rusqlite 0.37 ──> libsqlite3-sys 0.35
                                                                    links = "sqlite3"
passband-core (wanted) ──> rusqlite 0.42 ──> libsqlite3-sys 0.40    links = "sqlite3"
```

Cargo permits **one** package per `links` value in a resolve graph, and the
resolver considers all targets, so `[target.'cfg(...)'.dependencies]` does not
dodge it — verified with a minimal two-target crate, which fails identically.
`openmls_sqlite_storage` is an *optional* openmls dependency but is still
resolved into `Cargo.lock`, which is enough to trip the constraint.

This is exactly what the issue anticipated ("either `sqlite-wasm-rs`
(OPFS-backed) or IndexedDB"). Note that naming **`sqlite-wasm-rs` directly**
does *not* conflict — it declares `links = "wsqlite3"`, a different value — which
is why the probe builds. What cannot be added is `rusqlite`'s wasm backend, and
that is the only option that keeps the existing queries unchanged.

Clearing it requires realigning openmls, which touches `passband-crypto` and
`passband-hub` and raises those crates' MSRV:

* `openmls_sqlite_storage` 0.4.0-rc.2 uses `rusqlite 0.41` (compatible with the
  wasm backend's range) but needs `openmls` 0.10.0-rc.2 and rustc 1.94.
  `crates/passband-hub` already declares `rust-version = "1.94"`; the workspace
  floor is 1.85.

That is a deliberate dependency decision for the maintainer, not something to
smuggle into a `crates/passband-core` card.

## What this change does

* `crates/passband-proto` now builds for `wasm32-unknown-unknown` (target-gated
  `uuid` `js` randomness). `passband-dag` already did once this is in place;
  `zstd` and `passband-sdk-handler` build as-is. Native output is unchanged
  because the dependency is target-gated.
* `spikes/wasm-reader-probe/` — an excluded, standalone crate plus a Chromium
  harness that reproduces every claim above. It exercises search, both savepoint
  branches, and the outbox. It does **not** run the timeline query or thread
  ancestor reads: the probe schema contains `spaces`, `nodes`, `outbox`, and
  `nodes_fts` only, and those reads need the `topics`/`naming`/`merge`/`move`
  tables. They remain acceptance gaps (below).

## Remaining acceptance gaps for #89

1. **Storage backend in `passband-core`.** Blocked on the openmls realignment
   above. Then: `browser.rs` (a `wasm_bindgen` reader surface over
   `SpaceCache`) and `wasm.rs` (OPFS install) behind a `wasm` feature.
2. **Timeline and thread reads, unproven in a browser.** The probe never ran
   `timeline` or `thread_ancestors`; those need the
   `topics`/`naming`/`merge`/`move` tables and the full `nodes` query set. Proving
   them is part of the backend work, not the spike.
3. **`SpaceCache::journal_mode()`** — a small accessor so a shell can report what
   durability it actually has, instead of assuming WAL.
4. **Worker packaging.** The reader must run in a dedicated worker; #14 owns the
   page and worker split.
5. **HTTP contract.** Still pending (#106). The browser surface ingests
   already-verified frames through `apply_log`; it does not fetch them, and no
   client for the public-reader contract is invented here.
6. **`apps/web` wiring** (#14) and its 1.5 MiB gzip budget, which the measured
   probe — 1.29 MiB raw, 0.52 MiB gzipped — already fits.
