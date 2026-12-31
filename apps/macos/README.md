# `apps/macos` — Native macOS client

**License:** AGPL-3.0-only (`../../LICENSE-AGPL-3.0`)

The reference client and the first shipping shell (Milestone 1, issue #13). A
genuine `SwiftUI` + `AppKit` app — no webview chrome, no Electron — over the
`passband-core` engine through its generated UniFFI Swift bindings.

## Try a tangent

This is a local demo with sample conversations. The people in them are not online, and the demo Hub does not verify messages. You can try this without an account or another person.

After you [run the app](#build-and-run), open `general`. Imagine a reply has grown into a club of its own. Open the Command Deck with Command-K, choose `carve`, select a reply rather than the opening message, and give the topic a name. Choose Preview. Which other replies would go with it? Stop there if you only want to look. Approving changes the local demo.

### Find your way back

Before you carve, right-click a reply and choose **Copy Node ID**. After you approve the carve, rename the topic and switch rooms. Press Command-K, paste the ID, and check the current topic in the result. Press Return to select the original reply. This searches only messages already loaded on this Mac. It does not fetch missing history or give anyone access to a room.

## Live Hub profile

A directory with `profile.json` opens a **real Hub profile** instead of the demo
— two fresh profiles on one self-hosted Hub actually talk (issue #230). The
window is labelled `Live Hub · <origin>` in the Context inspector, posts and
replies through the shared Rust `HubConnection`, and never falls back to
`DemoHub`. Read [Two profiles on a self-hosted Hub](../../docs/two-profiles.md)
for the file shape, the invite/enroll steps and the two-profile checks.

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

# Opt-in live two-profile check (needs DATABASE_URL for a disposable database;
# starts its own loopback Hub and skips nothing):
bash apps/macos/scripts/live-two-profiles.sh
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

## What this build is (M1-13a through M1-13d)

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
  hold is named as missing rather than faked).
- **Selection mode `S`, resolved by core.** A click selects the row *and every
  in-topic descendant*, because the run comes from
  `passband_core.carve_closure` — the same containment + descendant-closure walk
  `Preview` and `Name` run, minus the two refusals that only concern committing
  (`WholeTopic`, `ParentlessRoot`). `⇧`-click selects a range as tips; every row
  the solver includes is outlined, and the one that was clicked stays marked as
  the top. System events select like any other row. The app never walks the
  graph itself (`AGENTS.md` rule 2), and `nodeHomes` — the one ownership
  resolver's answer — labels each row with the topic that owns it.
- **`New topic` / `Move` / `Rename` / `Dissolve`, all four wired.** A room's
  first message posts a `NewTopic` root and applies the signed `CreateTopic` op
  for the same id (RFC 001 §2.4, §3.6), so a store really has topics. `Name`
  mints its UUIDv7 topic id on this device; `Move` picks an existing topic;
  `Rename` rewrites the slug; `Dissolve` fans a carved topic's runs back to where
  they came from. `carve` and `move` in the Command Deck open this pane rather
  than pretending to act.
- **Preview before Approve, as a rule of the model.** `CarveFlow` binds a plan to
  the selection, slug, destination *and* verb it was computed for, so
  `canCommitCarve` is false before a Preview, after a refusal, and whenever any
  input changes — a view cannot offer a commit the model would refuse. A
  whole-topic run is refused for `Name` (RFC 001 §3.3 offers `Rename` instead)
  but permitted for `Move`. `Rename` needs no Preview because it structurally
  cannot alter a topic's extent; `Dissolve` previews from `nodeHomes`, since
  `preview_carve` answers about a carve and not about a dissolve.
- **Departure stubs and Undo.** Every commit leaves a stub in the stream — `N
  messages moved to #slug · Show here · Undo` — whose count and destinations are
  **measured** by comparing core's partition before and after, never repeated from
  the preview. Undo applies the real inverse op: `Name` → `Unname`, `Move` → a
  `Move` back (RFC 001 §3.3 keeps the pair lossless), `Rename` → `Rename` back. A
  `Dissolve` says out loud that it has no inverse, because its runs went to
  different topics and rebuilding it would make a different topic.
- **Refusals inline, never a toast, with a recovery that works.** `FfiStatus::Refused`
  carries core's decoded `FfiRefusal`, and `RefusalExplanation` turns every one of
  the sixteen codes into a sentence, a short chip label and — where the app can
  really do it — the one-click recovery ui-direction §3.5 names. `StrandedReply`'s
  "Include it" adds the stranded reply to the selection and re-solves, so the flow
  continues where it was; `WholeTopic` / `TopLevelTopic` switch the pane to
  `Rename`; `DuplicateSlug` is caught while the field is still being typed.
- **Partial-text quotes.** Select text in a row, then **Quote in reply**; the
  span travels as UTF-8 **bytes** (RFC 001 §2.2), so an emoji or an accent keeps
  its exact length. Quoting a message also answers it, because a span with no
  parent is a draft a real hub refuses. `q` quotes the selected row's body.
- **One inspector, closed by default**, switching between Structure, Context
  (node id, author, kind, delivery, custody, hub) and Attention (unread mode,
  mentions, per-room override, read position).
- **`⌘K` Command Deck.** A room navigator plus the typed verbs `carve`,
  `move`, `crystallize`, `propose`, the same vocabulary `passband-mcp` gives an
  agent (RFC 005 §5). `carve`/`move` open the Structure pane, where the flow
  actually runs, and `crystallize` opens the Duplex split from the selected run.
  `propose` is listed with a plain reason and does nothing when chosen; that
  reason is written for the person pressing ⌘K, and the system that owns the gap
  is named in the table below (ui-review-checklist rule 6). No fake action.
- **Keyboard:** `j`/`k` move through rows, `r` replies (`⌥r` adds a parent),
  `s` toggles carve selection mode (`r` adds the selected row to the selection
  while it is on), `q` quotes the selected row, `⌥↑`/`⌥↓` cycle rooms, `⌘K`
  opens the Command Deck, `⌥⌘I` toggles the inspector, `Esc` pops the innermost
  layer (deck, the Duplex split, reply, inspector, then selection).
  `⇧Return` adds a newline at the end of the draft, not at the caret, for now.
  In the stream, a click selects a row's run in selection mode and `⇧`-click
  selects a range.
- **One main window.** The model belongs to it; reopening the window keeps
  the draft and selection.

### Proposals, agents and crystallization (M1-13d)

- **Proposal cards** (`Views/ProposalCardView.swift`, `Model/Governance.swift`).
  A card leads with what the proposal asks for, then who signed it — including
  "on behalf of" when a delegation verified, and a claim rendered as a claim when
  one did not. Unreadable or purged contents leave delegation unknown, not
  absent. Then come the expiry, Preview, and decisions.
  Approve is drawn disabled whenever the gate blocks it, with the gate's own
  sentence beside it: never a bright button that fails on press, and never a
  disabled button with no reason.
- **The gate is a rule of the model, not view order.** `ProposalGate.gate` is the
  only definition of "may approve": no preview → `previewRequired`; an action this
  build has no plan for at all → `actionPlanUnavailable` in the action's own words;
  a preview whose plan no longer matches the room → `planStale` with both counts; a
  re-check that now *refuses* the same question → `planNoLongerApplies` in the
  solver's words; a re-check that could not answer → `planUnchecked`; the author or
  the represented delegator → `selfApproval` (`REQ-AGT-05`); half of the paired
  authority → `missingDecideProposals` or `missingActionCapability`
  (`REQ-AGT-08`); a closed proposal → `notOpen`. A card cannot offer a control the
  model would refuse.
- **The lifecycle is read from the clock, once.** `ProposalCard.effectivePhase(now:)`
  is the single answer for "is this open", and the header chip, the closing line and
  the gate all read it. A stored `.proposed` card whose `expiresAt` has passed is
  `.expired`; a poll whose `closesAt` has passed is `.pollClosed`; both use the
  Hub's own boundaries (a proposal expiry closes at `now >= expiresAt`, a poll at
  `now > closesAt`). Before this the header said "Open for discussion" above a gate
  that said Expired, and a closed poll printed its closing time in the future tense.
  Dismiss is the one decision a clock closure leaves open, because the Hub's expiry
  check is `closes` and a dismissal is not — and that exemption now applies to both
  representations of expiry, which used to disagree.
- **A proposal the device cannot attribute a decision to is not called open.** A
  `ProposalDecision` names its proposal in payload data, which a shell cannot read,
  so the projection cannot tell whether a proposal was already approved. It used to
  project `.proposed` and render "Open for discussion"; it now projects
  `.decisionUnreadable`, which says so and closes every decision in the gate.
- **Preview is a real solver call, and its result is bound to the card.**
  `AppModel.previewProposal` drives the same `carveClosure` + `preview_carve`
  path the Structure pane runs, then records the plan on that proposal's
  `ProposalReview` — so "Preview first" clears only because a preview really ran,
  and the card shows what would move plus this device's reading of the plan. A
  review also remembers the rows, the verb and the slug it was asked about: a
  plan cannot answer a different run, and a refused Preview drops the plan rather
  than leaving one beside a refusal. Staleness is *observed*, not assumed — after
  a reload the model asks the same question again through the full Preview, and
  the card reports both counts ("The preview is out of date"), the solver's
  refusal when the action can no longer be previewed at all, or "needs checking"
  when the re-check could not answer. All three close Approve; comparing closure
  members alone would have missed the middle case, because a run that has since
  become its whole carved topic keeps the same members while `Name` refuses it.
  **Only `Name` is previewable**, and that is deliberate: a `Move` Preview has to
  answer where the messages land *and* whether the source topic would be consumed
  (the Hub folds both into its move dry run), and this build has no read-only move
  solver ([#151](https://github.com/cschmittiey/passband/issues/151)) — only
  `apply_naming_op`, which mutates. So a Move card draws no Preview
  control, says why, and keeps Approve shut rather than approving half a plan.
- **Advisory and Poll** are drawn as what they are. An advisory has nothing to
  approve — a steward or an assignee closes it, and approving says so
  (`REQ-AGT-09`). Being able to decide other proposals does not stand in for
  either role, which is the rule the Hub applies before it looks at a grant at
  all. A poll has no Approve, Dismiss or Mark enacted: ballots and its own closing
  time decide it. Every card explains the controls it *actually offers* — an
  advisory's reasons panel used to lead with "Nothing to approve" and the
  approval's digest wall while Mark enacted and Dismiss were the controls on
  screen. Neither card draws a Preview section; each says its own reason (no plan
  exists for an advisory or a poll), and only a card whose contents this build
  cannot read says that.
- **A poll's tally is counted one way** (`PollTally`), matching the Hub's
  `tally_votes` rule for rule: one valid ballot per principal, ordered by
  `(authored_at_ms, NodeId)` so "the first ballot" is a fact rather than an array
  position, latest-wins only when the poll allows changes, malformed ballots
  counted for nothing at all rather than partly, and the close boundary at
  `now > closes_at`. But no ballot reaches this device — a vote's target is
  payload data — so the card does **not** draw a count at all. It says the count
  is unavailable, because an empty list is not evidence that nobody voted and
  "0 people have voted" would be a claim about ballots nothing here can see.
  Masked-until-you-vote remains the policy where a count is known, with the
  caption saying that is a courtesy rather than a secret ballot.
- **Agent badges** (`Views/AgentBadge.swift`). The badge always appears on the
  profile/identity card in Context, and inline beside a name only when the
  Attention pane's switch is on — default **off** (ui-direction §1.4). An
  operator is named only when an `OperatorAttestation` verified; an unverified
  one cannot even be stored as a name (`REQ-AGT-06`).
- **The Duplex split** (`Views/DuplexPane.swift`). Choosing `crystallize`, or
  **Crystallize this run** in Structure, opens immutable sources on the left and
  a living board post with exact citations on the right. It opens only from a
  resolved run, `Esc` closes it first, and it is *not* a stream row — so closing
  it restores the stream unchanged, which a test asserts. The sources column
  reads in the stream's order, not core's id-sorted closure
  (`DuplexSession.sources(in:)`), because `NodeId`s are per-install random and
  drawing them as they come would show a different order on every machine.
- **Agent prose on the card.** The card names a verified operator (`Run by …`)
  beside the badge when an attestation verified, exactly as the profile card
  does; an unverified claim has nowhere to be stored, so it cannot appear.
- **Governance refusals** (`Model/ProposalRefusal.swift`) go through one mapping
  beside `Refusal.swift`: each `ProposalRefusal` gets a sentence, and the two
  whose fix the card can run (`AlreadyApproved`/`AlreadyDismissed`/`Expired` →
  reload, `GraphStale` → preview again) offer it. A refusal attaches to the card
  that caused it, never the page-wide strip.

#### What governance cannot do in this build, and why

Three separate facts, each shown in the UI and named here:

| Not available | Why |
| --- | --- |
| Reading a proposal's contents; previewing its action | Core holds a proposal node and its payload, but `FfiEntry.text` decodes messages, posts and system events only — so a proposal reaches a shell as kind `5` with `payload_present = true` and no body. The card therefore shows the signer, time and identity, and says what cannot be read, including delegation and decision state. Typed proposal decoding is tracked in [#152](https://github.com/cschmittiey/passband/issues/152). Separately, a `Proposal` enqueue does not exist on the FFI. |
| An approval that means anything | RFC 005 §4 has an approval carry the `plan_digest` the approver was shown, and how that digest is encoded is still being settled for every client. A fingerprint computed here could not be checked elsewhere, so the card says exactly that rather than signing one. |
| Recording a decision, and voting | A decision is a signed node the Hub stores and acts on atomically. A live Hub profile has a real session (`HubConnection`), but core's FFI has no proposal-decision or ballot endpoint yet, so the card has nothing honest to submit and `DecisionEndpoint` stays `.none`. A ballot is a `Vote` whose target is payload data, which cannot be read here either. Execution of approved proposals is #79; the digest encoding is #80. |

`DeckVerb.propose` therefore stays listed-and-unavailable with a person's words,
and `crystallize` is available because it really opens the split (what it cannot
do — publish — is said in the pane).

An unknown `ProposalRefusal` discriminant is not mapped onto a known one:
`FfiRefusal.proposal(reason:)` carries the number, `ProposalRefusalExplanation`
answers `nil` for one it does not know, and the app says so instead of inventing
an explanation.

### The demo hub

In the demo profile (a data directory with no `profile.json`) there is no Hub
connection: a `DemoHub` inside the app stands in for one so the app runs on its
own. A directory with `profile.json` is a live Hub profile instead (see
[Live Hub profile](#live-hub-profile) above) and never uses this. `DemoHub`
accepts what core submits and verifies nothing. A "Demo hub" badge stays in the toolbar the whole time, and the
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
read cursor yet, and ui-direction §3.6 allows an app-side file for M1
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
| Reactions, edits (`↑` to edit) | the app has no edit or reaction UI yet, M1-13d — core enqueues both since #97 |
| E2EE DMs, Saved Vault | core refuses to enqueue in E2EE Spaces and MLS is not on the FFI yet (#92 item 11, M1-13e) |
| Uninvited join, single-use bearer invite tokens | enrollment is a founder-signed, subject-bound `CapabilityGrant` + key log enrolled by the operator (`passband-hub space enroll`), see [Two profiles on a self-hosted Hub](../../docs/two-profiles.md) |
| Rhythm sparkline | the numbers are on the FFI now (`topic_rhythm`, #113); the sparkline that draws them is M1-13b's remaining half, and the app will not compute liveness from timestamps |
| Mention detection inside a room | nothing on the wire says which message mentions you (#92) |
| DM mention numbers | every DM is E2EE and opens with the Saved Vault (M1-13e) |
| Publishing a board post, and authoring a proposal | core cannot enqueue a Crystallize node or a Proposal over the FFI yet (#92). The Duplex draft and the proposal card are in this build; submitting either is not. |
| `move` and `crystallize` as MCP tools | RFC 005 §5's tool list has `preview_carve` and `submit_proposal` but neither of these; the deck keeps ui-direction §2's names |
| Shared, multi-device read cursors | RFC 008 §5 Saved Vault cursors (M2); this build's are device-local |

The rows that name `#92` are the core-side gaps that issue tracked; it is closed
for everything the app needs except E2EE/MLS (item 11), and the rest of that
list is this app's own remaining work, listed with the build that does it so
nothing here reads as a core limitation it no longer has.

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

`docs/design-tokens.json` is generated from `DESIGN.md` by
`scripts/export-design-tokens.sh` (the exporter is pinned to
`@google/design.md@0.4.0`); `--check` fails when the export drifts, and
`check-theme.sh` runs it where `npx` exists.

Dark appearance uses DESIGN.md's documented dark accents — `primary-dark`,
`primary-fill-dark`, `private-dark`, `signed-ok-dark`, `warning-dark`,
`danger-dark` — plus the dark sidebar and grouped surfaces, so each accent is
an exported token rather than a single light value reused on a dark canvas.
Every type scale carries DESIGN.md's `lineHeight` and the view modifier lays
text out at it, by adding the difference between that target and the font's own
line, measured on the font actually used.

What DESIGN.md still does not state, and therefore what the app does not
invent: a dark secondary/tertiary gray (dark appearance uses the separator gray,
10-13:1 on the surfaces it is drawn on), a dark soft chip for the warning and
encryption labels (those chips stay light in both appearances, as DESIGN.md
pairs them only with the light ink), and a dark selection fill that is visible
against a card — `accentSoft` still resolves to `surface-dark-elevated` there,
which is #123's decision to make now that the tokens exist.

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
shell, `m1-13b/` is the arrival boundary, the Catch-up card, the Attention
inspector and the Command Deck, `m1-13c/` is the Structure pane: selection
resolved by core, Preview, the departure stub with its Undo, Rename/Dissolve,
and the typed refusals inline, and `m1-13d/` is a proposal card (before and after
a real Preview, and with that preview gone stale), the gate's disabled state, the
agent badge and the Duplex split. `93-dark-tokens/` is not a letter: it is the #93
design-token evidence — every type scale and a warning chip, in both
appearances, rendered from the theme sources by
`scripts/render-theme-samples.swift` (no cargo, no Xcode, so it reproduces at a
review head where a build is not allowed):

```shell
swiftc -o /tmp/render-theme-samples \
  apps/macos/Passband/Theme/Theme.swift \
  apps/macos/Passband/Theme/ThemeRoles.swift \
  apps/macos/Passband/Theme/ThemeSupport.swift \
  apps/macos/scripts/render-theme-samples.swift
/tmp/render-theme-samples /tmp/theme-samples
```

The `m1-13d/4z-duplex-alone-560.png` frame is the Duplex pane on its own at a
narrow width. It is not the window: it exists to tell a pane that overflows from
a split that mis-sizes it, which is a question the whole-window frames cannot
answer.

The `m1-13c/14-refusals-inline.png` frame is a card sheet rather than the whole
window: it draws all the refusals ui-direction §3.5 names by hand, at a fixed
size, because no single run can produce them at once.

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
- **Carving over a real connection, done for naming ops.** On a live profile the
  four verbs and their Preview go to the Hub before this device applies them
  (`applyNamingOpOnHub`), so a Hub refusal leaves the local partition untouched.
  Restore undo over a live Hub is still local-only and says so.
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
