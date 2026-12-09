# `wasm-reader-probe` — browser storage evidence for `#89`

A standalone spike proving a browser reader can run the native shells' SQLite
cache — a subset of its schema, its ranked FTS5 search, and its durable outbox —
in real Chromium, and that the database persists across a page reload.
`docs/browser-storage.md` explains the storage choice and why the real change in
`passband-core` is still blocked.

This crate is intentionally outside the workspace (`[workspace]` in its
`Cargo.toml`) so its newer `rusqlite` cannot enter the library crates' dependency
graph. It is a probe, not the implementation.

## What it proves

Run in a real Chromium against `wasm32-unknown-unknown`:

| Claim | Where it comes from |
| --- | --- |
| SQLite here is built with `ENABLE_FTS5` | `sqlite_compileoption_used` |
| The cache's schema subset applies — `spaces`, `nodes`, `outbox`, `nodes_fts` with their CHECK constraints, `UNIQUE (space_id, author_id, client_nonce)`, and the FTS5 virtual table. The `topics`/`naming`/`merge`/`move` tables are **not** created here | `schema()` — copied verbatim from `lib.rs`/`outbox.rs` |
| Real ranked search: `snippet(nodes_fts, 2, '<b>', '</b>', '…', 12)` + `bm25()` ordering | `search_quick()` — copied verbatim from `search.rs` |
| A savepoint's write survives a `commit()`/`RELEASE`, and a `ROLLBACK TO … RELEASE` undoes a delete. Both are re-checked after a page reload | `write_phase`, `read_phase` |
| `optional()` returns `None` on a miss, not an error | `write_phase` |
| Outbox inserts run; re-enqueuing the same `client_nonce` is an `INSERT OR IGNORE` no-op; the queue drains in `ORDER BY ord` | `outbox_enqueue()`, `outbox_order()` |
| The database survives a **second page load** with rows, FTS index, outbox, released payload, and ranked hits intact | `read` phase after a real navigation |
| `passband-dag` + `passband-proto` compile and interoperate on wasm | topic-id CBOR round-trip |

What this probe does **not** run: the timeline query, thread ancestor reads, or
the `topics`/`naming`/`merge`/`move` tables those need. They are listed as
remaining acceptance gaps in `docs/browser-storage.md`.

Recorded behaviour worth knowing:

* `PRAGMA journal_mode = WAL` **degrades to `delete`** under the OPFS VFS. The
  probe asserts `delete` rather than pretending otherwise, because a reader must
  not claim WAL durability it does not have.
* A duplicate `client_nonce` is silently ignored by `INSERT OR IGNORE` (as
  `outbox::enqueue` intends), **but it still consumes an `AUTOINCREMENT`
  value**: the measured queue was `ord` 1 then 3, not 1 then 2. Nothing depends
  on consecutive ids — `outbox::pending` only needs `ORDER BY ord` to be
  monotonic in authoring order — and the harness asserts that, not adjacency.
  Worth knowing before someone asserts "no gaps" in a durable-queue test.
* A `rusqlite::Savepoint` is constructed with `DropBehavior::Rollback`, so
  *dropping* one rolls back. Release is `Savepoint::commit()` or an explicit
  `RELEASE`. An earlier version of this probe dropped its savepoint and called
  the result a release; both branches are now asserted by row presence.

## Running it

```sh
# One-time: the wasm target, llvm-ar (Apple `ar` writes empty wasm archives),
# and the bindgen CLI at the same version as the `wasm-bindgen` crate.
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools
cargo install wasm-bindgen-cli --version 0.2.130

# Build, bindgen, and run in a headless Chromium.
cd spikes/wasm-reader-probe

# `cargo install` puts wasm-bindgen in ~/.cargo/bin, which a non-login shell
# (or a CI step) may not have on PATH.
export PATH="$HOME/.cargo/bin:$PATH"

# The artifact directory follows Cargo's own resolution, which is
# CARGO_TARGET_DIR when it is set (the shared build cache) and `.target`
# otherwise. Hard-coding a path is wrong in both cases; ask Cargo.
TARGET_DIR="$(cargo metadata --offline --no-deps --format-version 1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
echo "artifact dir: $TARGET_DIR"

PATH="$(rustup run stable bash -c 'dirname "$(command -v llvm-ar)"'):$PATH" \
  AR=llvm-ar RANLIB=llvm-ranlib \
  cargo build --target wasm32-unknown-unknown --release

wasm-bindgen --target web --out-dir web --out-name wasm_reader_probe \
  "$TARGET_DIR/wasm32-unknown-unknown/release/wasm_reader_probe.wasm"

node run.cjs web
```

`TARGET_DIR` is also what the `.gitignore`d `web/*.wasm` bundle is generated
from, so nothing here assumes a particular checkout layout. `run.cjs` needs
Playwright and a Chromium binary; point it at them with `PASSBAND_PLAYWRIGHT` (a
module path or package name) and `PASSBAND_CHROMIUM` (an executable path) when
the defaults do not resolve. It exits non-zero on any failed assertion, so it
works as a gate.

`web/` build output is not committed: the wasm bundle is **1,354,261 bytes raw
(1.29 MiB)** and **~545 KB gzipped `-9` (0.52 MiB)**, against `#14`'s 1.5 MiB
gzipped budget. The raw size is stable across rebuilds; the gzip figure moves by
a few bytes between builds. Those are the only size numbers in this document set
— anything else is stale.
