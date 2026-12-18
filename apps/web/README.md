# Passband public web reader

A shared link opens a public signed board or conversation without an account or
an app install. The reader can display built-in Board and Stream views. It has no
authoring, credentials, direct messages, private spaces, or E2EE decryption.

## Build and serve

From the repository root, with the Rust `wasm32-unknown-unknown` target and
`llvm-tools` component, `wasm-pack` 0.15.2, `wasm-bindgen-cli` 0.2.130, and Node:

```bash
bash apps/web/tests/check-wasm.sh
```

This runs the locked release build (`wasm-pack build apps/web --target web
--release --locked`) and checks the JS, TypeScript and raw WASM export surfaces
and the actual generated `.wasm` against 1.5 MiB gzip-9. `apps/web/pkg` contains
generated files; do not commit them. Deploy these static files:

| Request | Response |
|---|---|
| `/s/<64-char space hex>/board` | `index.html` |
| `/s/<64-char space hex>/t/<32-char topic hex>` | `index.html` |
| `/n/<64-char node hex>` | `index.html` |
| `/reader.css`, `/reader.mjs`, `/pkg/passband_web.js`, `/pkg/passband_web_bg.wasm` | Matching static asset (serve WASM as `application/wasm`) |
| `/v1/*` | Same-origin Passband Hub Tier 1 guest endpoints |
| `/source.git` | Corresponding source for the deployed revision |

Use HTTPS per the Hub's transport rules. Do not rewrite `/v1` errors as HTML or
forward user credentials on the public reader's behalf. Preserve Hub cache
controls and conditional request handling. Compress static assets and CBOR at
the proxy; version or revalidate static files between releases. Query, body, and
label text are rendered as plain text. No production server, signing keys, or
PostgreSQL database is part of the web artifact. The reader is AGPL-3.0-only; the
Source link should resolve to the corresponding source of the deployed reader.

## Verification boundary

The four application bindings are `open_space`, `list_board_posts`, `get_thread`,
and `search`. `list_board_posts(sort, notify)` takes an optional second
argument: a callback that receives each verified batch as JSON while the first
New-sorted board load is still hydrating, so the first viewport can paint before
all 500 posts are checked. It is display-only (it gets the same projected,
moderated rows the final snapshot returns) and is ignored for other sorts, Stream
topics and later refreshes. The guest WASM uses the shared `passband-core` search/display helpers,
`passband-proto` codecs, and the original public verification modules from
`passband-crypto`. The verifier facade selects those sources without resolving
native OpenMLS and its incompatible SQLite link dependency. The web reader has
no persistent graph or outbox: a partial served page is not a complete local DAG.
Placement, reply counts, and the rhythm histogram are Hub advisory; they never
substitute for a valid signature. Permalinks preserve causal order in the served
subgraph and indicate when earlier history is outside the response bounds.

Posts are projected only after exact envelope, payload, and author key-log
verification. Each label is verified against its own issuer, not the post author;
Hide omits the entry and Blur/Collapse keep the body out of the DOM until reveal.
The signed policy chain is checked separately. Unsigned sidecar defaults do not
become authoritative (RFC 008 OQ-RDR-1). An open board periodically revalidates
labels and refreshes the snapshot before the body cache window ends. Search is
local to loaded, currently visible posts and does not match hidden or wrapped
bodies.

## Real browser acceptance

Use an empty disposable PostgreSQL database and Playwright 1.61.1 with Chromium
installed. Set `PASSBAND_PLAYWRIGHT` to the installed module's absolute directory
and `TIER1_DATABASE_URL` to the disposable database. From the repository root:

```bash
cargo build --locked -p passband-hub --example time_tier1_reader --message-format=json \
  | python3 apps/web/tests/build-fixture.py "$TMPDIR/passband-web-fixture"
node apps/web/tests/run.mjs "$TMPDIR/passband-web-fixture"
```

The test serves the sealed 500-post fixture from the actual Hub guest router
and the actual shipped web artifact from a loopback reverse proxy. Chromium
throttles traffic to 1,000,000 bit/s (no extra RTT or CPU throttle). The first
verified, moderated viewport must paint in under 1.5 s with only static assets
cached and all board/evidence reads cold. It separately reports first-ever
navigation and full 500-post verification at the same throttle, the gzip body
bytes, label schemes, and cumulative layout shift. A `Hide` contributes to the
verified count but never to the displayed post count. CI also checks causal
permalinks, guest visibility, label handling, and local search/sort.

A final tamper phase, separate from the timing runs, proves the verifier fails
closed. For each case the proxy passes one genuine router response to the
fixture process, which decodes it with `passband-proto`, checks it re-encodes
to the exact served bytes, changes one field, and returns the canonical result.
The page must then refuse with the reason from the check that case targets:

| Case | Mutation | Expected result |
|---|---|---|
| `entry-signature` | One byte of a board entry's node signature | Board refused (signature) |
| `entry-node` | Entry `node` names another entry's id | Board refused (entry/envelope) |
| `forged-hide` | A real labeler's effective label copied onto a visible post as `Hide`; the Hub resolver confirms it is refused for its signature only | Post still visible, label not listed |
| `keylog-principal` / `keylog-head` | Key-log wrapper names another principal / head | Refused (reference mismatch) |
| `keylog-rollback` | Last key-log entry dropped, wrapper unchanged | Refused (replayed head mismatch) |
| `keylog-entry` | One byte of a key-log entry signature | Refused (key-log authentication) |
| `node-substituted` | `/v1/nodes/X` serves node Y's bytes | Permalink refused (id mismatch) |
| `node-signature` | One byte of the permalink node's signature | Permalink refused (signature) |

The page exposes the refusal as `#posts[data-reason]` for diagnosis; the user
only sees "Could not verify or load this public view."
