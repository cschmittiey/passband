# `apps/macos` — Native macOS client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

The reference client and the first shipping shell (Milestone 1, issue #13). A
genuine `SwiftUI` + `AppKit` app — no webview chrome, no Electron — over the
`passband-core` engine through its generated UniFFI Swift bindings.

## Build and run

Needs Xcode 27.2+, macOS 26+, Apple silicon, and a Rust toolchain with the
`aarch64-apple-darwin` target.

```shell
open apps/macos/Passband.xcodeproj           # then Run (⌘R)

# or from a terminal:
xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband \
  -destination 'platform=macOS' build
xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband \
  -destination 'platform=macOS' test
```

The first build phase runs `scripts/build-core.sh`, which compiles
`passband-core` as a static library (release, `--features uniffi`) and
generates `Generated/PassbandCore/`: the Swift bindings, C header, module map
and `libpassband_core.a`. Nothing in `Generated/` is committed; the bindings
are always regenerated from the core they link against. The binding generator
is `tools/uniffi-bindgen`, a tiny crate pinned to the exact `uniffi` release
`passband-core` uses and kept outside the Cargo workspace.

The app stores its database in `~/Library/Application Support/Passband/Demo/`.
Delete that folder to start over; set `PASSBAND_DATA_DIR` to use another one.

## What this build is (M1-13a)

The **Quiet Instrument** shell (`docs/ui-direction.md` §2):

- **Left rail** with only a tuned working set: pinned rooms, a DM, the Saved
  Vault and Reader.
- **Stream lens** in core's causal order, with the short encryption label in
  the title bar.
- **Composer** with optimistic send: core signs and queues the draft, the row
  appears at once with an honest delivery state (`In outbox`, `Sending…`,
  `Failed · retrying`, then settled), and the outbox survives a relaunch.
- **Replies and merge replies.** Reply on any row; Option-click Reply on more
  rows to make one message with several parents. A plain message continues the
  stream from its newest row, because RFC 001 §2.5 refuses empty parents on a
  topic that already has a frontier.
- **Replyable system events.** Rows of `NodeKind::SystemEvent` render compact
  but keep every action a message has.
- **One inspector, closed by default**, switching between Structure, Context
  (node id, author, kind, delivery, custody, hub) and Attention.
- **Keyboard:** `j`/`k` move through rows, `r` replies (`⌥r` adds a parent),
  `⌥↑`/`⌥↓` cycle rooms, `⌥⌘I` toggles the inspector, `Esc` pops the
  innermost layer (reply, then inspector, then selection). `⇧Return` adds a
  newline at the end of the draft, not at the caret, for now.
- **One main window.** The model belongs to it; reopening the window keeps
  the draft and selection.

### The demo hub

There is no Hub connection yet. A `DemoHub` inside the app stands in for one
so the app runs on its own: it accepts what core submits and verifies
nothing. A "Demo hub" badge stays in the toolbar the whole time, and the
Context inspector explains it; toggle it off there to watch messages wait in
the outbox. The demo hub cannot read the frames it is handed (the app has no
codec, by design), so the app tells it which node ids to acknowledge, in
core's outbox order. If that order were ever wrong, core refuses the
acknowledgement and the row shows `Failed · retrying`, never a false
success. The demo cast (Ada,
Ines, Rook, and you) sign with real Ed25519 keys from CryptoKit, but each key
is derived from the person's name, so it protects nothing; passkey onboarding
replaces it.

The opening conversation is written through core exactly like a typed
message: each person's own core handle signs and queues it, and the demo hub
acknowledges it.

### Not in this build, and why

| Feature | Waits on |
| --- | --- |
| Partial-text quotes | `enqueue_text` has no `quotes` field over the FFI |
| Reply context on rows, carve, move, rename | `FfiEntry` has no parents; no `preview_carve` or naming ops over the FFI |
| Frontier-exact parents for a plain message | topic leaves and `target_topic` are not on the FFI |
| Reactions, edits (`↑` to edit) | the FFI only enqueues text messages |
| "Payload purged" vs other missing bodies | `FfiEntry.text == nil` does not say why |
| Typed refusal reasons | refusals cross as CBOR bytes; the app has no codec, by design |
| E2EE DMs, Saved Vault | core refuses to enqueue in E2EE Spaces; MLS is not on the FFI |
| Real Hub connection | a WebSocket/WebTransport session client (the Hub side landed in #67) |
| Unread modes, `⌘K` | M1-13b |

These are core-side gaps, collected in #92 rather than patched from the app.

## Design tokens

`Passband/Theme/Theme.swift` is **generated** from `docs/design-tokens.json`
by `scripts/generate-theme.py`; never edit it by hand. Semantic roles
(`Roles.canvas`, `Roles.ink`, `Roles.encrypted`, ...) in `ThemeRoles.swift`
are built only from those tokens. `scripts/check-theme.sh` (also a CI job)
fails when:

- `Theme.swift` differs from a fresh export,
- any other Swift file under `Passband/` contains a hex color literal, a
  numeric `Color`/`NSColor`/`CGColor` constructor, a named system color, or a
  literal font size in the common forms (`.system(size:)`, `Font.custom`,
  `NSFont ofSize:`). It is a line-based grep, not a parser: a value split
  across lines would slip past it,
- anything other than `EncryptionLabel.swift` (and the roles file that
  defines them) reads the purple tokens, or any file uses the system purple. Purple means end-to-end encryption and nothing
  else, and the window tint is pinned to the primary accent so a purple system
  accent cannot leak into ordinary controls.

The token export has no dark-mode accent values and no line heights yet
(#93). In dark mode the app uses the exported dark surfaces and ink, and it
uses the system's line spacing, until the export carries them.

## Screenshots for review

`PassbandTests/SnapshotTests.swift` renders the real window content offscreen
when asked:

```shell
TEST_RUNNER_PASSBAND_SNAPSHOT_DIR=/tmp/passband-snaps \
  xcodebuild -project apps/macos/Passband.xcodeproj -scheme Passband \
  -destination 'platform=macOS' test -only-testing:PassbandTests/SnapshotTests
```

Offscreen capture cannot see window-server materials, so the Liquid Glass
sidebar comes out black in these images; the live window draws it.

## Where it is going (the rest of M1-13)

- **Stream, Board, and DAG rail.** Linear chat, asymmetric board feed, and the
  `mux`-style graph rail that makes after-the-fact carving legible.
- **Carving.** `Name`, `Move`, `Rename`, and `Unname` against the local DAG,
  with `Preview` running the same refusals the Hub would return (RFC 001 §3.3).
- **Saved Vault and DMs.** OpenMLS X-Wing groups hosted locally, keys in the
  Secure Enclave / Keychain rather than in app storage.
- **Lens and handler host.** Renders `passband_sdk_lens` `LensNode` trees with
  `SwiftUI` components and runs `passband_sdk_handler` extractors sandboxed.
- **Share extension and notifications.** Media import, thumbhash previews, and
  native notification delivery.

## How it binds to `passband-core`

Swift sees the generated `PassbandCore` object and `Ffi*` records and owns only
presentation plus platform services. The shell never re-implements ownership
resolution, signature checking, ordering, or sync policy — `AGENTS.md` §2
requires those exist in exactly one place, in `passband-dag` and
`passband-core`. Every FFI call blocks, so they all run on the `CoreClient`
actor, off the main thread.

## License consequence

Because the app is AGPL-3.0-only, a distributed build must ship its complete
corresponding source. The binary also links `Apache-2.0 OR MIT` crates; those
keep their own licenses, and the AGPL applies to the combined work. Do not copy
code from this directory into `crates/*` — that would drag AGPL into the
dual-licensed protocol surface.
