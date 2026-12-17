# Passband UI Direction & Design Handoff Lessons

This document synthesizes the **2026-12-04 design exploration** (18 desktop/mobile canvas concepts, interactive macOS prototype, four Round-2 brand explorations, and the independent RFC-grounded design audit) into durable product guidance for `apps/macos`, `apps/ios`, `apps/android`, and `apps/web`.

For machine-readable color, typography, shape, spacing, and component tokens, see [`DESIGN.md`](../DESIGN.md) and [`docs/design-tokens.json`](./design-tokens.json). Where this doc conflicts with an RFC (`rfcs/000`–`008`), **the RFC wins** — raise an RFC PR rather than inventing wire fields in UI code.

---

## 1. Settled Product & UX Decisions (Ellie's Overrides)

These decisions override all earlier mockups and canvas boards:

1. **Everything in a room is replyable.** System and lifecycle events — joins, leaves, kicks, bans, mutes, role/capability changes, labeler/mod removals, Proposals (pending, approved, or dismissed), E2EE history requests, voice room start/end notices, carve/move/rename markers, and crystallization notices — MUST be addressable DAG nodes (`NodeId`) that support replies, reactions, quotes, and carving. Clients may visually compact them, never make them inert.
   - *RFC follow-up noted:* RFC 001 / RFC 003 currently list `Message`, `Post`, `Edit`, `Redact`, `Reaction`, `Proposal`, `Governance`, `Crystallize`, `ProposalDecision`, `Vote`. A dedicated `NodeKind::SystemEvent` (or mapping lifecycle notices cleanly into Layer 1 nodes) should be added via a small RFC amendment before M1-13 ships.
2. **Unread counts are shown by default; calm is a setting, not a rule.** Early drafts banned unread numbers entirely — reversed. Users want to see counts in familiar places (sidebar rows, Dock/app badge, room headers), with global and per-room display overrides: **Counts / Dots / Rhythm (activity sparkline) / Off**, plus `"Always count mentions"` (DMs count as mentions). Arriving in a room shows a `"New · N"` divider and, for large gaps, an optional on-device **Catch up** summary card with jump links and `"Mark read"`.
3. **Short, plain encryption labels.** Public spaces display `"Public · unencrypted"`; E2EE spaces display `"Encrypted"` with a purple lock (**purple means E2EE and nothing else**); `UnlistedAuthGated` spaces (RFC 008 §2) display `"Private · hub-hosted"`. Longer custody explanations belong in room info / Context inspector, never crammed into every header.
4. **Flexible Agent badge placement.** The Agent badge (with verified `OperatorAttestation`, capabilities, and signed prompt layers) MUST always appear on the agent's profile/identity card. Inline badges next to names inside the message stream are an opt-in display setting (default off).
5. **Voice controls modeled on FaceTime / iOS Phone (M2).** Not a Discord control clutter bar. Must include: Mute (`M`), Deafen (`D`, implies mute and restores prior mute state on undeafen), red Leave button, latency/connection quality bars + ms expanding into full SFU telemetry (latency, jitter, packet loss, Opus/RED/FEC bitrate, active simulcast layer, honest encryption state), live input/output switching with mic meter, mic mode (Standard / Voice Isolation backed by single active DeepFilterNet3 or RNNoise denoiser / Wide Spectrum), global push-to-talk hotkey, per-person 0–200% volume & mute-for-me, screen & camera share, and pre-join popover with mic check + `"Listen muted"`.
6. **Native-first craft.** Follow macOS 26/27 Liquid Glass idioms (while remaining completely legible when the transparency slider is fully opaque), Dynamic Type, VoiceOver, Focus filters, Spotlight, Share Sheet, CallKit/Live Activity, and standard OS controls. Never mistake traffic lights and frosted gray cards for native behavior.

---

## 2. Core Architectural Lesson: Composing the 10+ Concepts

Do **not** pick a single concept out of the 10 desktop mockups as the whole app. The exploration proved that they are **complementary layers** serving different user intents:

| Role | Chosen Direction | Why |
| --- | --- | --- |
| **Default macOS Shell (M1)** | **01 Quiet Instrument** | Native 3-pane utility; left rail holds only the user's tuned working set (~6–12 pins, DMs, Saved Vault, Reader/Discover) instead of a 200-channel Discord sidebar. |
| **Contextual Right Inspector (M1)** | **Unified 3-Mode Inspector** (closed by default) | Replaces permanently mixed right rails with one contextual pane switching cleanly between **Structure** (carve/move/crystallize/proposals), **Context** (custody/people/hub/citations), and **Attention** (per-room unread/rhythm rules). |
| **Return-Home & iOS Default (M1.5/M2)** | **09 Salience Tide / Resonance** | Calm single-column return surface separating direct replies, consequential proposals, and security/history decisions from ambient room rhythm. |
| **Crystallization Workflow (M1)** | **10 Duplex / Palimpsest** (transient split) | Daily chat stays fast and full-width; when crystallizing a run into a Board post, a transient split pane opens showing immutable source messages on the left and the living editorial post with citations on the right. |
| **Graph & Carve Debugger (M1.5)** | **07 Thread Loom** (on-demand toggle) | Visual lane/merge-edge view toggled on when auditing complex multi-parent carves; paired with an exact boundary-edge list rather than relying on lasso heuristics alone. |
| **Global Action Layer (M1)** | **06 Command Deck (`⌘K`)** | Shared keyboard navigator + typed verbs (`carve`, `move`, `crystallize`, `propose`) matching the exact MCP / Agent verb set. |
| **Board-Heavy / Discovery Modes (M2)** | **03 Newsreader**, **05 Broadsheet**, **15 Community Conditions**, **02 Spectrum Strip**, **04 Atlas** | Optional community lenses and discovery modes — always backed by a fast searchable list so visualization never traps lookup or screen readers. |
| **Voice Everywhere (M2)** | **11 Native Voice** + **12 Voice Everywhere** | Screen-first stage, pre-join popover, floating PiP, menu bar extra, CallKit/Live Activity, and Continuity handoff. Opt-in experimental surfaces (Notch island, Spatial voice stage, Peel-to-carve haptics) require keyboard/VoiceOver parity and non-experimental fallbacks. |

---

## 3. Critical Pitfalls Caught During Design Review

These lessons must be enforced in every UI PR across `apps/*`:

1. **Hierarchy of intent over feature-inventory soup.** Do not render selected tangents, Curator proposals, E2EE history requests, link unfurls, labeler blurs, and voice cards simultaneously in one static room. Daily chat is fast and quiet; transformation chrome appears only when invoked.
2. **Never promise semantics the RFCs do not define.**
   - Do not claim `"Updates when the chat does"` for crystallized posts — RFC 001/005 define immutable citations, explicit edits, and proposals, not silent automatic rewrites. Prefer `"3 relevant messages since revision 2 · Review new evidence"`.
   - Do not promise `"nothing you sent gets lost"` — show honest delivery states (`Draft` → `In outbox` → `Sending…` / `Encrypting…` → `Hub accepted` → `Mirrored` → `Failed / Retrying`).
   - Do not conflate **Payload purged** (`WireNode.payload = None`, envelope + signatures intact, `REQ-DAG-12`) with **Author/Mod redaction** or a missing network packet.
3. **Preview before Approve (never backwards).** On graph restructurings (`Name`/`Move`/`Crystallize`) and E2EE `HistoryBundle` disclosure, **Preview** must be equal or primary ahead of **Approve**. Show signer, `on_behalf_of` delegation, verified `OperatorAttestation`, expiry, `plan_digest` staleness, and paired `DecideProposals` + action capability (`REQ-AGT-08`). Visibly disable/explain self-approval (`REQ-AGT-05+2`) rather than offering a bright button that fails on tap.
4. **Privacy is a boundary, not a color.** Purple is a helpful redundant cue, not the whole safety model. Every cross-space forward, copy, or crystallization must display source audience vs destination audience and enforce the RFC 008 §3.2 private-to-public guard. For E2EE `HistoryRequest`s, default to the smallest useful window with explicit device verification and a clear Decline option.
5. **Typed refusal recovery inline.** Never bury `StrandedReply`, `WholeTopic`, `DuplicateSlug`, or `DisconnectedRun` in generic error toasts — highlight the exact offending node with its one-click recovery (`"Include stranded reply"`, `"Rename topic instead"`), driven directly by `passband-dag`'s shared `Preview` solver.
6. **Read-state boundary.** Until multi-device Saved Vault read cursors (RFC 008 §5) ship in M2, M1 uses a local-only read cursor in SQLite and labels catch-up boundaries honestly as device-local.
7. **Every interactive state must be designed, not just happy paths.** Before coding any surface, check its state matrix: offline / 1 Mbps, unauthorized, stale plan, revoked delegation, purged payload, partial history bundle with detected DAG gaps, Dynamic Type XL, keyboard-only navigation, VoiceOver, and Reduce Motion.

---

## 4. Interaction Checklist (Must Survive into `apps/macos` M1)

Carried directly from the verified interactive prototype (`prototype/index.html` + `prototype/app.js`):

- **Partial-text quote reply:** Select any text span inside a message → `"Quote in reply"` highlights the exact UTF-8 span in the reply preview.
- **Multi-parent replies:** `⌥`-click Reply on additional messages to build a merge node showing every parent and its home topic.
- **Fast composer ergonomics:** `Enter` sends, `⇧Enter` inserts newline, `↑` in an empty composer edits your last message (preserving viewable edit history), deletes leave a tombstone with Undo, optimistic send states (`Sending…` / `Encrypting…` / `In outbox`).
- **Carve selection mode (`S`):** Clicking a message auto-includes its in-topic descendants; deselecting a descendant surfaces `StrandedReply` inline with an `"Include it"` fix; `⇧`-click selects ranges; actions: **New topic** (live slug validation), **Move to…**, **Crystallize**, or **Propose instead** (automatic fallback when lacking direct capability).
- **Reversible provenance:** Every carve, move, and approval exposes Undo (toast + inline departure stub `"N messages moved to #slug · Show here · Undo"`).
- **Honest search & unfurl provenance:** Search results explicitly tag `"found by hub search"` (public/unlisted) vs `"found on this device"` (E2EE local FTS5); E2EE link previews display `"built on this device"`.
- **Keyboard ergonomics:** `⌘K` palette (rooms, actions, message search), `⌥↑` / `⌥↓` room cycling, `Esc` pops the innermost transient layer (`popover → sheet → selection → edit → reply → post`).

---

## 5. Brand Status (Decision Pending)

The first brand pass (dark ink `#0F1B24` + mint/teal `#2BD4A8` + cream paper + Inter/Source Serif + thin line glyph in squircle) was **rejected as generic AI-default design**.

**Do not use:** mint/teal + dark ink + cream serif combos, Inter/Space Grotesk/Geist/Fraunces/Instrument Serif clichés as a default brand identity, or trend-dated gradient washes.

Six candidate directions remain open for Ellie's eventual brand pick (M1 apps stay system-native and brand-neutral until chosen):

- **Direction A — Rhythm:** Morse `"P"` (`· — — ·`, raised dashes echoing a band-pass plateau) + highlighter accent (`#E4FF3A` / `#3A3AF4` / `#FF4A1C`), Schibsted Grotesk + Fragment Mono. Embodies scale-free topic liveness.
- **Direction B — QSL:** Ham-radio confirmation postcards + top-down tuning dial (`#2E5AA8` / `#C43D0A`), Archivo + Martian Mono. Warm, tactile, collectible voice/contact artifacts.
- **Direction C — Sticker Club:** Die-cut band-pass sticker mark (`#FF4D2E` / `#2F5BFF` / `#FFD84D` / `#FF8FC7`), Recursive variable font. Playful, directly embodies portable custom reacji/sticker culture (RFC 004 §4.4).
- **Direction D — Afterglow:** Dark-first oscilloscope phosphor decay (`#150E1D` / `#5CE1E6`), Chivo + Chivo Mono. Liveness rendered literally as trace persistence.
- **Conceptual Alt E — Attest:** Signed bound register, matte paper + vermilion seal, *"cite-peel"* interaction revealing source runs behind board citations.
- **Conceptual Alt F — Notice:** Environmental wayfinding / departure-board signage grammar for Community Home rhythm, labeler severity, and work-order proposals.

---

## 6. Suggested `apps/macos` Build Order (M1 → M2)

1. **Shell + Stream + Composer (M1-13a):** 3-pane Quiet Instrument layout (native SwiftUI + AppKit list), optimistic send/outbox, partial quotes, multi-parent replies, replyable system events.
2. **Unread + Display + Context Inspector (M1-13b):** Local read cursor, Counts/Dots/Rhythm/Off toggles, `"New · N"` divider, honest `"Public · unencrypted"` / `"Encrypted"` labels, `⌘K` palette.
3. **Structure Inspector & Carve Flow (M1-13c):** Selection mode (`S`) wired strictly to `passband-dag`'s `Preview` solver, inline typed refusal recovery, `Name`/`Move`/`Rename`/`Unname` with departure stubs & Undo.
4. **Proposals & Crystallization (M1-13d):** Proposal cards (Preview-first, delegation/capability checks, Advisory + Poll/Vote support) and transient Duplex/Palimpsest split pane for Board crystallization.
5. **E2EE DMs, Saved Vault, & Resilience (M1-13e):** Purple-locked E2EE spaces, `HistoryRequest`/`HistoryBundle` verification flow, Hub offline/outbox/Mirror failover banners, local FTS5 search.
6. **Reader / Discover & Boards (M1-13f):** Top-level Reader/Discover surface, guest mode + Passkey lazy signup, Board lens with serif headlines and source citations, unified AVIF/WebP/WebM reacji/stickers.
7. **Voice & Mobile (M2):** FaceTime-style voice card, pre-join popover, PiP, menu bar extra, CallKit/Live Activity, native iOS (Salience Tide home) and Android (Jetpack Compose).

---

## 7. Would this still be a good place if it never got bigger?

This section is **non-normative**. It adds no requirements and changes none of the settled decisions in §1–6 or the invariants in `rfcs/000`–`008`. It is a recurring design-review lens: whenever a surface is proposed, ask whether it would still feel worth returning to for a small community with no growth path, not only whether it scales to a large one. A "yes" here should be visible in the UI, not just claimed in a pitch.

| Area | Review question | What to look for in a design review |
| --- | --- | --- |
| **Discovery** | Can a stranger become a regular without a vouch? | Public Reader / Discover and the guest-mode + Passkey lazy-signup path let someone read and then join on their own terms (`M1-13f`). No invite-only gate, personal vouch, or follow-back before a newcomer can read a public board or room. |
| **Shared rooms** | Does personalization change how people find the room rather than silently reorder the conversation? | Recommendation, local reranking, and opt-in feedback (`M2`) act on entry points — Discover, search, suggestions — never on the chronological order of messages inside a room. If a view changes conversation order, it must be an explicit lens the reader chose. |
| **Identity** | Can someone be known without exposing their contacts? | A Principal (`PrincipalId`) and its profile card carry the recognizable identity — handle, attestation, capabilities. Importing an address book or linking phone/social contacts is never a prerequisite for having a name, profile, or history people can recognize. |
| **Agents** | Can readers tell when an agent participates without promising AI detection? | Agent status comes from a first-class cryptographic Principal and its `OperatorAttestation`, shown on the profile/identity card, with the inline badge an opt-in display setting (default off). Copy states who posted, never that the app "detects AI" or classifies human authors. |
| **Absence** | Can an old message lead back to its current room after a carve or rename without exposing unavailable history? | Carve, move, and rename markers are replyable DAG nodes; departure stubs (`"N messages moved to #slug · Show here · Undo"`) keep old links traceable to the current room. The hop must not imply access to content the viewer cannot load — a purged payload stays visibly purged, and an E2EE room does not leak history through the redirect. |
| **Presence** | Can people quietly hang out without broadcasting last seen? | There is no mandatory last-seen or online-status broadcast. Voice and hanging out are opt-in surfaces (FaceTime-style voice card, pre-join popover, PiP), and a quiet reader can stay a regular without emitting presence to the room. |
| **Gatherings** | Can people take plans offline without publishing a private location? | Plans and gatherings are arranged in ordinary messages, board posts, and voice rooms. A gathering surface, if added, stays text-first and does not require or expose a map pin, home address, or precise location to be useful; sharing a place is a separate, deliberate act.
