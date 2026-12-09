# `wasm-reader-probe` — browser storage evidence for `#89`

A standalone spike proving the browser reader can run the *same* SQLite cache the
native shells run — including FTS5 search and the durable outbox — and that it
persists. `docs/browser-storage.md` explains the storage choice and why the real
change in `passband-core` is still blocked.

This crate is intentionally outside the workspace (`[workspace]` in its
`Cargo.toml`) so its newer `rusqlite` cannot enter the library crates' dependency
graph. It is a probe, not the implementation.

## What it proves

Run in a real Chromium against `wasm32-unknown-unknown`:

| Claim | Where it comes from |
| --- | --- |
| SQLite here is built with `ENABLE_FTS5` | `sqlite_compileoption_used` |
| The cache's real schema applies (CHECK constraints, `UNIQUE` nonce key, FTS5 virtual table) | `schema()` — copied verbatim from `lib.rs`/`outbox.rs` |
| Real ranked search: `snippet(nodes_fts, 2, '<b>', '</b>', '…', 12)` + `bm25()` ordering | `search_quick()` — copied verbatim from `search.rs` |
| Savepoints behave (`atomically()`) | `write_phase` |
| `optional()` returns `None` on a miss, not an error | `write_phase` |
| `INSERT OR IGNORE` outbox enqueue + `AUTOINCREMENT` ordering | `outbox_enqueue()` — copied verbatim from `outbox.rs` |
| The database survives a **second page load** with rows, FTS index, outbox, and ranked hits intact | `read` phase after a real navigation |
| `passband-dag` + `passband-proto` compile and interoperate on wasm | topic-id CBOR round-trip |

Recorded behaviour worth knowing: `PRAGMA journal_mode = WAL` **degrades to
`delete`** under the OPFS VFS. The probe asserts `delete` rather than pretending
otherwise, because a reader must not claim WAL durability it does not have.

## Running it

```sh
# One-time: the wasm target, llvm-ar (Apple `ar` writes empty wasm archives),
# and the bindgen CLI at the same version as the `wasm-bindgen` crate.
rustup target add wasm32-unknown-unknown
rustup component add llvm-tools
cargo install wasm-bindgen-cli --version 0.2.130

# Build, bindgen, and run in a headless Chromium.
cd spikes/wasm-reader-probe
PATH="$(rustup run stable bash -c 'dirname "$(command -v llvm-ar)"'):$PATH" \
  AR=llvm-ar RANLIB=llvm-ranlib \
  cargo build --target wasm32-unknown-unknown --release

wasm-bindgen --target web --out-dir web --out-name wasm_reader_probe \
  ../../target/wasm32-unknown-unknown/release/wasm_reader_probe.wasm

node run.cjs web
```

`run.cjs` needs Playwright and a Chromium binary; point it at them with
`PASSBAND_PLAYWRIGHT` (a module path or package name) and `PASSBAND_CHROMIUM` (an
executable path) when the defaults do not resolve. It exits non-zero on any
failed assertion, so it works as a gate.

`web/` is build output and is not committed: the wasm bundle is ~1.29 MiB raw,
~0.52 MiB gzipped, against `#14`'s 1.5 MiB gzipped budget.
