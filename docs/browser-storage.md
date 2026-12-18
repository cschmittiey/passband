# Browser storage for the shared reader core (#89)

**Status: implemented in a standalone browser workspace.** The same
`crates/passband-core/src/lib.rs` source now compiles for
`wasm32-unknown-unknown` against SQLite-on-wasm, and a read-only `#14`
`wasm-bindgen` surface runs in real Chromium against the sealed Tier 1
fixture. `#89` stays open until its PR lands; `#14` stays blocked until then.

Why this exists: `apps/web` (M1-14, #14) needs the same reader the native
shells use — the timeline, a thread's ancestors, search, and the durable
outbox — but it runs in a browser, where the bundled SQLite that
`passband-core` links on macOS/iOS/Android cannot be compiled. The work is
therefore a browser build of the cache core behind its existing queries, not
a `#[wasm_bindgen]` wrapper over a different storage engine.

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
Chromium (`chrome-headless-shell` via Playwright). The reproducible harness
lives in `browser/tests/` and the earlier spike remains in
`spikes/wasm-reader-probe/` as the storage-decision record.

* `rusqlite` 0.42 + `ffi-sqlite-wasm-rs` compiles for `wasm32-unknown-unknown`.
  It needs `AR=llvm-ar` from `rustup component add llvm-tools`: Apple `ar` writes
  an empty archive for wasm objects (`ranlib: warning: archive member ... not a
  mach-o file`, 96-byte archive), so the link fails on every `sqlite3_*` symbol.
  (`browser/scripts/build.sh` finds the toolchain's `llvm-ar` and sets it.)
* The consuming crate must also enable `sqlite-wasm-rs`'s `wasm-bindgen`
  feature, which supplies the host hooks (`..._host_sleep`, `_random`,
  `_epoch_timestamp_in_ms`, `_fill_entropy`, `_localtime`) that are otherwise
  undefined symbols.
* OPFS sync-access handles require a **dedicated worker** in a secure context.
  Installing on the main thread fails: "OPFS sync access handles require a
  supported dedicated worker in a secure context".

### One behavioural difference that must not be papered over

`PRAGMA journal_mode = WAL` **silently degrades to `delete`** on the OPFS VFS
(shared-memory WAL is unsupported there). `SpaceCache::init` ignores the pragma's
return value, so nothing breaks — but a browser build must not claim WAL
durability. The harness reports and asserts `delete` on wasm with the pragma's
own answer; native still reports `wal`, unchanged.

## Why the workspace is standalone

Adopting (3) inside the root workspace is a Cargo dependency conflict, not a
design one:

```
openmls 0.9.2 ──> openmls_sqlite_storage 0.3.0 ──> rusqlite 0.37 ──> libsqlite3-sys 0.35
                                                                    links = "sqlite3"
passband-core (wanted) ──> rusqlite 0.41+ ──> libsqlite3-sys 0.40   links = "sqlite3"
```

Cargo permits **one** package per `links` value in a resolve graph, and the
resolver considers all targets, so `[target.'cfg(...)'.dependencies]` does not
dodge it. `openmls_sqlite_storage` is an *optional* openmls dependency but is
still resolved into `Cargo.lock`, which is enough to trip the constraint.

Naming **`sqlite-wasm-rs` directly** does *not* conflict — it declares
`links = "wsqlite3"`, a different value — which is why a standalone workspace
can name `rusqlite` 0.42 without touching the native lockfile or OpenMLS.

So `browser/` is its own workspace with its own pinned `Cargo.lock`, and
`browser/core/Cargo.toml` sets `[lib] path = "../../crates/passband-core/src/lib.rs"`.
That compiles the **exact** core source — every module, migration, SQL
statement and DAG call — with two documented substitutions (`rusqlite` backend
and `getrandom` `wasm_js`). Nothing is copied. Native-only features are mirrored
as empty features and never enabled: `uniffi` (the UniFFI bridge) and, since
#168, `e2ee` (native core's default feature that pulls in
`passband-crypto`/OpenMLS for MLS and history). `passband-crypto` is therefore
named as an optional native-only dependency in `crates/passband-core/Cargo.toml`,
absent from `browser/core` and from `browser/Cargo.lock`; the shared source
guards every E2EE path with `#[cfg(feature = "e2ee")]`.
`scripts/check-manifest-drift.py` fails when native core's manifest changes
shape without the browser manifest following, and when a source copy appears
under `browser/core/src/`.

`browser/core` compiles the same `#[cfg(test)] mod tests` blocks as native core,
and the wasm clippy run builds that lib test target (`--all-targets`), so the
drift gate also covers `[dev-dependencies]` (#167). Native core's dev-deps are
split into two kinds:

* **native integration-only** — `NATIVE_ONLY_DEV` in `scripts/check-manifest-drift.py`,
  an explicit reviewed set (`tempfile`, `passband-conformance`,
  `ed25519-consensus`, and `ml-dsa` for the E2EE key-log fixtures) used only by
  `tests/`, `examples/` or `benches/`. Each
  entry is re-verified against the source tree on every run: it must exist in
  native core's `[dev-dependencies]`, be referenced from a native-only target,
  not be referenced from shared `src/**` code, and not be mirrored in
  `browser/core`. A stale exception or a shared unit-test reference fails with
  the file:line cited.
* **everything else** — must already be available to the browser workspace,
  either as an ordinary `browser/core` dependency or a matching
  `browser/core` `[dev-dependencies]` entry (same alias key, effective package,
  version when native pins one, and features). Effective `default-features` are
  compared after unifying the ordinary and dev entries for the package's
  effective package on each side — across all matching aliases, because Cargo
  enables defaults when any matching entry leaves them on.
  When an ordinary `browser/core` dependency covers a native dev-dependency,
  the browser spec must also enable every feature the dev entry requires and
  not disable default features it needs — native feature unification does not
  reach the separate browser manifest. Effective `default-features` are
  compared for equality on each side (including the ordinary-coverage path),
  and a native dev-only crate may use that ordinary-coverage path instead of a
  mirrored `[dev-dependencies]` entry, in which case its features must match
  the native requirement exactly outside the documented substitution delta.
  `ALLOWED_DIFFS` packages exempt only their named per-package delta (for
  rusqlite: `bundled` → `ffi-sqlite-wasm-rs`, the 0.37 → 0.42 version bump and
  `default-features = false`); every other native dev feature or default
  requirement on a substituted package (for example a dev-only rusqlite
  `functions`) is still compared and must be covered by the browser entry.
  The version exemption is the exact documented pair — native `0.37` (or
  `0.37.0`) against browser `0.42`/`0.42.0` — not a blanket flag: a native
  dev-dependency pinned at any other version (for example `0.38`) fails with
  `version drifts` in both the ordinary-coverage and mirrored-dev paths.
* **target-specific dependency tables** — the gate fails closed on any
  `[target.'cfg(...)'.dev-dependencies]` (or `.dependencies`) table in either
  manifest until `check-manifest-drift.py` learns to classify them, so a
  `cfg(not(target_arch = "wasm32"))` entry cannot hide from the check.

Aliases are compared by their effective package (`foo = { package = "bar" }`
must name `bar` on both sides), including dotted field syntax
(`foo.package = "bar"`), and a second browser alias of a package native core
already names ordinarily is still rejected as an extra dependency (the old
gate is preserved). Grouped `use` trees and renames (`use {tempfile as tf};`,
`use ::{std::io, tempfile as tf};`) count as shared unit-test references to
the crate. The gate deliberately does not claim every dev
dependency must compile on wasm32: integration-test-only crates stay native-only
through the reviewed exception list, and the check runs the same logic in both
Python parser paths (`tomllib` on 3.11+, the line fallback on macOS's 3.9,
including root-level dotted `dev-dependencies.<name> = ...` tables).
`scripts/test_check_manifest_drift.py` proves a `tempfile` reference in
`engine.rs` fails before the std-only `TempDir` fix and passes after, and
covers the target-table, ordinary+dev unified `default-features`,
dev-feature-coverage, grouped-use, root-dotted-table and dotted-alias
regressions.

Clearing the conflict for a future *in-tree* wasm feature would require
realigning openmls (`openmls_sqlite_storage` 0.4.0-rc.2 uses `rusqlite 0.41` but
needs `openmls` 0.10.0-rc.2 and rustc 1.94); that remains a maintainer
dependency decision, not something this change smuggles in.

## What was implemented

* **`browser/core`** — `passband-core-browser`: the real core source for
  `wasm32-unknown-unknown` (rusqlite 0.42 `ffi-sqlite-wasm-rs`, sqlite-wasm-rs
  0.6.3 `wasm-bindgen`, getrandom 0.3 `wasm_js`, sdk-handler default features
  off).
* **`browser/wasm`** — `passband-browser`, the read-only `#14` surface behind
  `wasm-bindgen`:
  * `install_opfs(directory?, capacity?)` — awaits the OPFS `sahpool` install
    once per dedicated worker;
  * `open_space(path, space)` — opens a `PublicSigned` Space or refuses
    malformed/unknown/unlisted/E2EE with one identical message (`REQ-RDR-07`);
  * `list_board_posts(sort)`, `get_thread(node)`, `search(q)` — JSON over the
    real `SpaceCache` (`new`/`top`/`unanswered`/`hot` sorts from
    `ownership::resolve` + `rhythm`; the permalink's causal ancestors capped at
    64 and its **placed** descendants; FTS5 `snippet`+`bm25`). Both the free
    functions (the #14 contract names) and the matching `Reader` methods
    exist and share one implementation.
  * The default artifact exports **no** write path. A separate
    `--features test-ingest` build adds harness hooks (fixture ingestion,
    outbox enqueue, `atomically` rollback, `journal_mode`, visibility
    registration); `scripts/check-exports.py` fails if any leaks into the
    reader `.d.ts` or JS.
* **`browser/tests/`** — the harness: the sealed Tier 1 fixture is converted
  (`prepare-fixture.mjs`) from `crates/passband-hub/testdata/tier1/` and
  ingested through production cache APIs. The purged post is ingested
  header-only (`payload: null`), matching the wire a Tier 1 reader receives.
  `run.mjs` drives real Chromium with a persistent profile so each phase is a
  genuine reload from OPFS.
* **`browser/scripts/`** — `build.sh` (locked release builds + `wasm-bindgen
  --target web`), `check-manifest-drift.py` (deps + dev-deps + shared-test
  reference guard, #89/#167), `test_check_manifest_drift.py` (its temp-fixture
  regression suite), `check-exports.py`, `check.sh` (all gates), and
  `.github/workflows/browser-wasm.yml` to run them in CI.

## Measured results (real Chromium, `browser/tests/run.mjs`)

`node browser/tests/run.mjs` — **116/116 checks, exit 0**, headless Chromium
with a persistent profile:

* `journal_mode` reports **`delete`** (not WAL); `ENABLE_FTS5` is present.
* Ingesting the sealed fixture through `SpaceCache`: **500 nodes**, 3 naming
  ops, timeline 500, **390 placed / 110 unplaced**, FTS 499 rows, 1 purged
  entry header-only.
* After reloads, the default read-only artifact serves:
  * all four board sorts over the 390 placed posts; `new` starts at the
    rotated post (`d8af0c42…`) and ends at the first root (`5e3ab570…`); `top`
    starts at the most-replied placed post (`e78e5e18…`, 2 replies);
    `unanswered` holds 2 rows; `hot` starts in the most recently active topic.
  * topic index with slugs, leaves and raw rhythm: `general` gaps 57, `q-and-a`
    gaps 166, `release-notes` gaps 164, all `basis: author_clamped`.
  * a thread's causal ancestors: root0 has 0 ancestors and 57 placed
    descendants; the purged post keeps its 29 ancestors and 137 placed
    descendants with `payload_state: "purged"`; the unplaced merge reports
    `placed: false`, `entry: null`, its ancestor chain capped at 64, and 0
    placed replies (all 109 descendants are the #88 unreachable set).
  * FTS5 search: `Merging` → the merge post with `<b>Merging</b>` snippet and
    bm25 rank; `arithmetic` → 50 capped hits; `opener` → the three openers;
    `identical` → only the body-bearing post (the purged one is absent);
    `"unclosed` → an error, not empty results.
* `Core::timeline` after reload: 500 confirmed rows in causal order, both merge
  parents (`8bcc6209…`, `e78e5e18…`) at indices 171–172 before the merge at 173.
* Outbox: enqueue A, duplicate A (ignored), enqueue B → 2 rows in enqueue
  order `abab…`, `cdcd…`; the same two rows with bodies survive a reload.
* `atomically()` over the 500th post in a 499-node database: the failed batch
  leaves the node and cursor absent (timeline 499); the committed retry leaves
  node + cursor `{epoch:7, seq:42}` present (timeline 500), both surviving a
  reload.
* Fail-closed: unlisted, E2EE, unknown and malformed Space ids all refused with
  the same message (`space is not a public Space in this cache`).
* Persistence failure: a 1-slot OPFS pool fails with `sqlite: unable to open
  database file` surfaced to the caller, not swallowed.

### Bundle size (#14 budget)

The **default reader** wasm (read-only surface) is:

* **~2.13 MB raw (~2.03 MiB)**
* **~688–691 KB gzipped `-9` (0.66 MiB)** (moves by a few bytes between builds)

inside #14's **1.5 MiB gzipped** budget. The `--features test-ingest` artifact
is larger (≈0.74 MiB gzipped) and is harness-only; it is not shipped and is not
a budget input. `run.mjs` asserts the reader gzip figure against the budget on
every run.

## Trust boundary with #106

The browser surface **reads a cache it does not fill**. Ingestion of verified
Tier 1 bytes is the host's job: it fetches `/v1/keylogs/{principal}/{head_log_seq}`,
replays the key log, verifies `passband:v1:node`, checks the served
`home_topic` against `ownership::resolve` (`REQ-RDR-04`), and only then feeds
the cache through production code (`SpaceCache::ingest_node` /
`ingest_naming_op` / `Core::replay`). `SpaceCache::ingest_node` trusts its
caller's verification by design — a Hub verified nothing into the native client
either — so signature verification must not be assumed from this adapter.
Nothing here invents a client for the HTTP contract.

## Remaining acceptance gaps for #89 / follow-ups

1. **Label rendering.** `SpaceCache` has no `SignedLabel` table; the board
   feed carries no label fields. `apps/web` (#14) must resolve verified labels
   from `/labels` and `/policy` (layering, `neg`, expiry, blur/collapse per
   RFC 004 §3.2) itself until a shared labels cache exists.
2. **`SpaceCache::journal_mode()`** — a native-core accessor so any shell can
   report the durability it actually has. Out of this card's write scope
   (no edits to `crates/*`); the harness reads the pragma directly.
3. **Tier 1 ingestion client** — decoding `BoardPage`/`ThreadView` and feeding
   the cache (including a `home_topic` disagreement check) belongs to `apps/web`
   (#14) or a shared client module, not this card.
4. **`apps/web` wiring** (#14): page, worker split, DOM rendering, the 1.5 MiB
   gzip budget gate on the built artifact, and the throttled 500-post
   load/render timing.
5. **Merge placement (#88)** — 110 of the fixture's 500 posts are unplaced
   because the cross-topic merge anchor is not on the wire. When #88 lands,
   `ownership::resolve` places them and this adapter needs no change: it already
   renders only what `resolve` places and reports the defects.
