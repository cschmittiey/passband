# `browser/` — the real SpaceCache on `wasm32-unknown-unknown` (#89)

This is the browser implementation of the shared reader: the **same**
`crates/passband-core/src/lib.rs` source compiled for `wasm32-unknown-unknown`
against SQLite-on-wasm (`rusqlite` 0.42 + `ffi-sqlite-wasm-rs`, backed by
`sqlite-wasm-rs` and OPFS), plus a small `wasm-bindgen` adapter exposing the
read-only `#14` surface.

It is a standalone Cargo workspace on purpose. The native workspace pins
`rusqlite` 0.37 through `openmls`'s `openmls_sqlite_storage` (both declare
`links = "sqlite3"`, and Cargo allows one per resolve graph), so `browser/`
keeps its own `Cargo.lock` and compiles the core source via `[lib] path`
rather than copying it. `docs/browser-storage.md` records why.

## Layout

| Path | What it is |
| --- | --- |
| `Cargo.toml` | Standalone workspace: `members = ["core", "wasm"]` |
| `Cargo.lock` | Pinned; `cargo check --locked` is a gate |
| `core/Cargo.toml` | `passband-core-browser`: `[lib] path = "../../crates/passband-core/src/lib.rs"`, rusqlite 0.42 + `ffi-sqlite-wasm-rs`, getrandom `wasm_js`, sqlite-wasm-rs 0.6.3 `wasm-bindgen` |
| `wasm/src/lib.rs` | `passband-browser`: the read-only `#14` `wasm-bindgen` surface (methods + free-function aliases) |
| `wasm/src/test_hooks.rs` | `--features test-ingest` hooks for the Chromium harness only |
| `tests/prepare-fixture.mjs` | Turns `crates/passband-hub/testdata/tier1/` into the harness's `fixture.json` |
| `tests/page/` | Harness page + dedicated worker (OPFS needs a worker) |
| `tests/run.mjs` | Real-Chromium assertions (116 checks) |
| `scripts/build.sh` | Builds both artifacts with `wasm-bindgen --target web` |
| `scripts/check.sh` | All browser gates (drift, fmt, clippy, build, exports, Chromium) |
| `scripts/check-exports.py` | Default reader `.d.ts` is read-only; test hooks only in the separate build |
| `scripts/check-manifest-drift.py` | `browser/core` still compiles the real source and matches native core's deps + dev-deps (#89, #167) |
| `scripts/test_check_manifest_drift.py` | Regression suite for the drift checker on a temporary fixture, in both Python parser paths |
| `scripts/test_check_exports.py` | Regression suite for the export gate: modifier-prefixed members (`static`/`async`/`get`/`set`/field) must fail |

## The read-only API (#14)

The default artifact exports only:

```ts
class Reader {
  list_board_posts(sort: "new" | "top" | "unanswered" | "hot"): string; // JSON
  get_thread(node: string): string;                                      // JSON
  search(q: string): string;                                             // JSON
  free(): void;
}
// The #14 contract's own names, as free functions over a Reader (same
// implementation as the methods above — no second path):
function list_board_posts(reader: Reader, sort: string): string;
function get_thread(reader: Reader, node: string): string;
function search(reader: Reader, q: string): string;
function install_opfs(directory?: string | null, capacity?: number | null): Promise<void>;
function open_space(path: string, space: string): Reader;
```

No authoring, no E2EE, no outbox mutator, no naming-op writer. A second
artifact built with `--features test-ingest` carries the harness's seeding /
rollback / outbox hooks; it is never shipped and `scripts/check-exports.py`
fails if any of its names appear in the reader build.

`open_space` refuses a malformed id, an unknown Space, an `UnlistedAuthGated`
Space and an `E2eePrivate` Space with the **same** message, so a caller cannot
tell which it hit (`REQ-RDR-07` applied at the client boundary).

### What the reads return

`list_board_posts(sort)` returns `{ space, sort, counts, topics, posts }`:

- `posts` are only nodes `passband_dag::ownership::resolve` placed in a home
  topic; each carries `node_id`, `author`, `authored_at_ms`, `kind`, decoded
  `title`/`tags`/`summary`/`body_preview`, `home_topic`, local `reply_count`,
  `payload_state` (`"present"`/`"purged"`), `parents`, and its home topic's
  raw `rhythm` block.
- `counts.placed` / `counts.unplaced` / `counts.defects` report the partition
  honestly. On the sealed Tier 1 fixture that is **390 placed, 110 unplaced**
  — one `SplitWithoutMergeHome` (the cross-topic merge, #88) and 109
  `Unreachable` descendants — and none of them is ever given a guessed topic.
- `topics` carries per-topic `slug`, `default_lens`, `leaves` and the raw
  `TopicRhythm` (`last_authored_ms`, `median_gap_ms`, `gap_count`, histogram,
  `window`, `basis: "author_clamped"`).
- Sort keys: `new` = authored time desc, id desc; `top` = reply count desc,
  authored desc, id asc; `unanswered` = reply count 0 in `new` order; `hot` =
  the home topic's latest `last_authored_ms` desc, then authored desc, id asc.
  Reply counts and rhythm blocks are **local, advisory** derivations from the
  cached signed records — they carry no verification mark.

`get_thread(node)` returns `{ space, root, ancestors, replies, order_of_root }`:
`ancestors` is the permalink's causal ancestor chain in `linear_stream` order,
capped to the nearest `MAX_THREAD_DEPTH` (64) entries; `replies` are the
node's **placed** descendants, newest first. An unplaced root (the merge)
reports `placed: false`, `home_topic: null` and `entry: null` instead of a
synthesised home (`REQ-RDR-04`). A purged node keeps its position and reports
`payload_state: "purged"`.

`search(q)` runs the cache's FTS5 `snippet(nodes_fts, 2, '<b>', '</b>', '…', 12)`
+ `bm25(nodes_fts)` query, capped at 50 hits; a malformed query is an error,
not an empty result. Only bodies the cache indexed are searchable — a purged
node's body is absent from the index, exactly as `search.rs` specifies.

## What this is not

- **No fetching.** Ingestion of verified #106 Tier 1 bytes (`BoardPage`,
  `ThreadView`, `/v1/nodes/...`) is the host's job: the host decodes the
  contract's frames and feeds the cache through production code
  (`SpaceCache::ingest_node`/`ingest_naming_op` or `Core::replay`). This
  workspace does not invent a client for the HTTP contract.
- **No label resolution.** `SpaceCache` holds no `SignedLabel` table, and this
  adapter adds none. `apps/web` (#14) must resolve verified label records from
  `/labels` and `/policy` itself; the board feed therefore has no label fields
  yet.
- **No authoring or E2EE.**
- **Not a full reader.** It exposes the shared cache's reads for a public
  Space; a complete #14 page still needs the ingestion client, label
  resolution, and the DOM renderer.

## Trust boundary with #106

The cache accepts **already-verified records** — `ingest_node` and
`ingest_naming_op` document that the caller verified signatures (a Hub verified
nothing into the native client either). In the browser, that verification
belongs to the host: it fetches `/v1/keylogs/{principal}/{head_log_seq}`,
replays the key log, verifies `passband:v1:node`, checks the #106 `home_topic`
claim against `ownership::resolve`, and only then feeds the cache. This
adapter reads what the cache holds and reports ownership defects rather than
trusting a served `home_topic`; it does not itself verify signatures.

## Running the gates

```sh
# Local
bash browser/scripts/check.sh            # all gates including Chromium
bash browser/scripts/check.sh --skip-browser  # no browser needed

# CI
# .github/workflows/browser-wasm.yml runs the same script on ubuntu-latest
# with rustup wasm32-unknown-unknown + llvm-tools, wasm-bindgen-cli 0.2.130,
# and Playwright's Chromium.
```

Prerequisites: `rustup target add wasm32-unknown-unknown`,
`rustup component add llvm-tools` (for `llvm-ar`; Apple's `/usr/bin/ar`
writes empty archives for wasm objects), `wasm-bindgen-cli` **0.2.130**
(matching `Cargo.lock`; `build.sh` checks), Node 22+, and Playwright with a
Chromium build. `tests/run.mjs` locates Playwright and Chromium from
`PASSBAND_PLAYWRIGHT`/`PASSBAND_CHROMIUM` or common local caches.

## Measured results (local, macOS arm64, rustc 1.100.1)

- Real Chromium (headless shell, Playwright persistent profile): **116/116
  checks**, exit 0.
- `journal_mode` on the OPFS VFS reports **`delete`**, not WAL; FTS5 present.
- Fixture ingest through the real `SpaceCache`: 500 nodes, 3 naming ops,
  timeline 500, placed 390, unplaced 110 (1 split + 109 unreachable), FTS 499
  rows, 1 purged entry preserved header-only.
- Default reader wasm: **~2.13 MB raw (~2.03 MiB), ~688–691 KB gzipped -9
  (~0.66 MiB)** — inside #14's 1.5 MiB gzip budget. (The test-ingest artifact
  is larger and is not shipped; its size is not a budget input.)
- Non-public/unknown/malformed Space ids all refused with one identical
  message; a 1-slot OPFS pool surfaces `sqlite: unable to open database file`
  instead of hiding the failure.

## Notes for future work

- `passband-core`'s `SpaceCache::init` does `PRAGMA journal_mode = WAL` and
  discards the pragma's answer; on the OPFS VFS it silently degrades to
  `delete`. A shell must report what `journal_mode` actually says (this
  adapter's test hook does) and must not claim WAL durability. A
  `SpaceCache::journal_mode()` accessor is still a good native-core addition
  (it is out of this card's write scope).
- The #88 merge-anchor gap is why 110 of 500 fixture posts are unplaced. When
  the wire carries the merge anchor, `resolve` will place them without any
  change here — the adapter already trusts `resolve` and reports defects.
