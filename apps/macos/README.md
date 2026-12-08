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

## What this build is (M1-13a, M1-13b and M1-13c)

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
- **Unread display** (ui-direction §1.2). Counts by default, with global
  **Counts / Dots / Rhythm / Off** in the Attention inspector and a per-room
  override beside it; "Always count mentions" keeps a number for mentions
  even when the room is on Dots or Off. (Every DM is end-to-end encrypted and
  does not open in this build, so the DM half of the rule is implemented but
  cannot show a number yet; inside a room no mention number exists either,
  because no field on the wire says which message mentions you.) The Dock
  badge follows the global mode. Counts are computed on this device from rows
  core already returned; nothing is summarised or sent anywhere.
- **`New · N` divider and the Catch-up card.** Launching into a room with
  something new draws the boundary once, between the rows last read and the
  first new one; three or more arrivals also offer a card with the on-device
  author counts, **Jump to the new messages** and **Mark read**. Both say the
  position is device-local (ui-direction §3.6) because the shared Saved Vault
  cursors are M2 (RFC 008 §5).
- **Structure inspector (M1-13c).** The pane shows the reply's parents, the
  partial quote being composed with its exact UTF-8 byte span, and what the
  selected message answers (a merge says so, and a parent this device does not
  hold is named as missing rather than faked). Selection mode `S` records the
  rows a carve would start from; **committing a carve waits on core** (see the
  table below), and the pane says which call it needs instead of offering a
  button that does nothing.
- **Preview before Approve, as a rule of the model.** `CarveFlow` binds a
  `Plan` to the selection and slug it was computed for, so `canCommitCarve` is
  false before a Preview, after a refusal, and whenever either input changes —
  a view cannot offer a commit the model would refuse. This is the part of the
  carve flow that does not need core, and it is tested.
- **Refusals inline, never a toast.** `FfiStatus::Refused` carries core's decoded
  `FfiRefusal`, and `RefusalExplanation` turns every one of the sixteen codes
  into a sentence, a short chip label and — where the app can really do it — the
  one-click recovery ui-direction §3.5 names (`StrandedReply` → "Include it",
  `WholeTopic` → "Rename topic instead", `DuplicateSlug` → a slug fix).
- **Partial-text quotes.** Select text in a row, then **Quote in reply**; the
  span travels as UTF-8 **bytes** (RFC 001 §2.2), so an emoji or an accent keeps
  its exact length. Quoting a message also answers it, because a span with no
  parent is a draft a real hub refuses. `q` quotes the selected row's body.
- **One inspector, closed by default**, switching between Structure, Context
  (node id, author, kind, delivery, custody, hub) and Attention (unread mode,
  mentions, per-room override, read position).
- **`⌘K` Command Deck.** A room navigator plus the typed verbs `carve`,
  `move`, `crystallize`, `propose`, the same vocabulary `passband-mcp` gives an
  agent (RFC 005 §5). A verb the app cannot finish yet is listed with the
  reason — and the reason names the system that actually lacks the piece, so
  `carve`/`move` point at this app's missing Preview surface (M1-13c) while
  `crystallize`/`propose` point at core (#92). An unavailable verb does nothing
  when chosen; no fake action.
- **Keyboard:** `j`/`k` move through rows, `r` replies (`⌥r` adds a parent),
  `s` toggles carve selection mode (`r` extends the selection while it is on),
  `q` quotes the selected row, `⌥↑`/`⌥↓` cycle rooms, `⌘K` opens the Command
  Deck, `⌥⌘I` toggles the inspector, `Esc` pops the innermost layer (deck,
  reply, inspector, then selection). `⇧Return` adds a newline at the end of the
  draft, not at the caret, for now.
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

### The read position

The read cursor and the display policy live in `read-state.json` beside
`core.sqlite` in the data directory, not in `passband-core`: the FFI has no
read cursor yet (#92), and ui-direction §3.6 allows an app-side file for M1
until the Saved Vault cursors ship in M2. The file is written
atomically, and a missing, corrupt or unknown entry degrades to the defaults
(Counts, no override) rather than throwing the state away. A fresh install
adopts the newest row of every room it finds, so the seeded conversation is
history rather than a badge; a room seen for the first time later counts from
its first message. Arriving in a room marks it read and keeps that boundary
for the visit only, so nothing is badged for a room you are looking at.

### Not in this build, and why

| Feature | Waits on |
| --- | --- |
| Committing a carve (`Name`/`Move`), and its departure stubs + Undo | `passband-core` exposing `CreateTopic` on the FFI. A client derives Layer 2 only from replayed naming ops, so a fresh store has **no topics at all** and `preview_carve` answers `UnknownNode` for every selection. The surface itself (selection mode `S`, Preview→Approve gate, live slug check) is in this build. Tracked as a core follow-up card. |
| In-topic descendant closure for a selection | a containment-only closure call on the FFI. `preview_carve` post-processes with `WholeTopic`/`ParentlessRoot`, so it refuses where a selection needs a node set; walking parents in Swift would duplicate the solver `AGENTS.md` §2 forbids. |
| A per-row home topic ("which topic is this in") | the same core card (node→topic homes over the FFI). The app will not derive the partition itself. |
| Reactions, edits (`↑` to edit) | the app has no edit or reaction UI yet, M1-13d — core enqueues both since #97 |
| E2EE DMs, Saved Vault | core refuses to enqueue in E2EE Spaces; MLS is not on the FFI (#92, M1-13e) |
| Real Hub connection | a WebSocket/WebTransport session client (the Hub side landed in #67) |
| Rhythm sparkline | `TopicRhythm` (RFC 001 §4.1) is not on the FFI (#92 item 12); `passband-dag::rhythm` already computes it, and the app will not compute liveness from timestamps |
| Mention detection inside a room | nothing on the wire says which message mentions you (#92) |
| DM mention numbers | every DM is E2EE and opens with the Saved Vault (M1-13e) |
| Running `crystallize` / `propose` from the deck | core cannot enqueue a Crystallize node or a Proposal over the FFI yet (#92) |
| `move` and `crystallize` as MCP tools | RFC 005 §5's tool list has `preview_carve` and `submit_proposal` but neither of these; the deck keeps ui-direction §2's names |
| Shared, multi-device read cursors | RFC 008 §5 Saved Vault cursors (M2); this build's are device-local |

The rows that name `#92` are core-side gaps, collected there rather than patched
from the app. The rest are this app's own remaining work, listed with the build
that does them so nothing here reads as a core limitation it no longer has.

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

It always renders the whole set (the shell frames *and* every later letter's),
so point it at a scratch directory and copy in only the frames the letter you
are working on actually changes — rendering straight into
`docs/screenshots/<letter>/` would leave the older letters' frames rewritten
with new clock times.

Offscreen capture cannot see window-server materials, so the Liquid Glass
sidebar comes out black in these images; the live window draws it. That is why
the four unread modes, plus the mentions number, are also rendered on their own
(`7-unread-modes.png`): the rail row that draws them is a sidebar material and
would come out black.

Committed review sets live under `docs/screenshots/<letter>/`: `m1-13a/` is the
shell, and `m1-13b/` is the arrival boundary, the Catch-up card, the Attention
inspector and the Command Deck.

A frame is evidence for the commit it was rendered at and nothing later. These
are pictures, not assertions: nothing fails when a later commit changes a string
a frame quotes. Known case today: `m1-13b/8-command-deck.png` and
`m1-13b/9-command-deck-verb-unavailable.png` both show the `carve` reason as it
read at `924dbeb`; `5bb88ea` and `fec8ac4` rewrote it twice since (`8` also
shows a superseded `move` reason). Re-render before reviewing copy in them, and
see `../../docs/ui-review-checklist.md` rule 13.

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
