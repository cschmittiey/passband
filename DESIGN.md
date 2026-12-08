---
version: alpha
name: Passband
description: Calm, native-first community chat and durable boards on one signed DAG — Panic!-grade platform craft, honest encryption cues, and brand-neutral system tokens while brand direction is finalized.
colors:
  primary: "#0062C4"
  primary-fill: "#0071E3"
  primary-soft: "#E8F2FC"
  primary-dark: "#5EB1FF"
  primary-fill-dark: "#0A84FF"
  secondary: "#6E6E73"
  tertiary: "#636368"
  neutral: "#FFFFFF"
  surface-grouped: "#F5F5F7"
  surface-sidebar: "#F0F0F2"
  surface-grouped-dark: "#262628"
  surface-sidebar-dark: "#2A2A2D"
  surface-dark: "#1E1E20"
  surface-dark-elevated: "#2C2C2F"
  ink: "#1D1D1F"
  ink-inverse: "#F5F5F7"
  private: "#8944AB"
  private-fill: "#7D39A0"
  private-soft: "#F6EFFB"
  private-dark: "#D9A6F5"
  private-fill-dark: "#BF5AF2"
  signed-ok: "#1F7A36"
  signed-ok-soft: "#E8F7EC"
  signed-ok-dark: "#30D158"
  warning: "#8A4B00"
  warning-soft: "#FFF4E5"
  warning-dark: "#FFCC80"
  danger: "#D70015"
  danger-dark: "#FF3B30"
  highlight: "#FFE58F"
  separator: "#D8D8DC"
typography:
  h1:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Display', system-ui, sans-serif"
    fontSize: 1.5rem
    fontWeight: 700
    lineHeight: "1.2"
    letterSpacing: "-0.02em"
  h2:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif"
    fontSize: 1.0625rem
    fontWeight: 700
    lineHeight: "1.3"
    letterSpacing: "-0.01em"
  title-bar:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif"
    fontSize: 0.9375rem
    fontWeight: 700
    lineHeight: "1.3"
  board-headline:
    fontFamily: "'New York', ui-serif, Georgia, serif"
    fontSize: 1.375rem
    fontWeight: 600
    lineHeight: "1.25"
    letterSpacing: "-0.01em"
  body-md:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif"
    fontSize: 0.875rem
    fontWeight: 400
    lineHeight: "1.45"
  body-sm:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif"
    fontSize: 0.78125rem
    fontWeight: 400
    lineHeight: "1.4"
  caption:
    fontFamily: "-apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif"
    fontSize: 0.71875rem
    fontWeight: 600
    lineHeight: "1.3"
  mono:
    fontFamily: "'SF Mono', ui-monospace, Menlo, monospace"
    fontSize: 0.78125rem
    fontWeight: 400
    lineHeight: "1.5"
rounded:
  xs: 5px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 20px
  pill: 999px
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 22px
components:
  window-canvas:
    backgroundColor: "{colors.neutral}"
    textColor: "{colors.ink}"
  sidebar-panel:
    backgroundColor: "{colors.surface-sidebar}"
    textColor: "{colors.ink}"
    rounded: "{rounded.lg}"
    padding: "{spacing.sm}"
  inspector-panel:
    backgroundColor: "{colors.surface-grouped}"
    textColor: "{colors.ink}"
    padding: "{spacing.lg}"
  surface-card:
    backgroundColor: "{colors.surface-grouped}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
    padding: "{spacing.md}"
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.neutral}"
    typography: "{typography.body-md}"
    rounded: "{rounded.pill}"
    padding: "{spacing.sm}"
  button-primary-hover:
    backgroundColor: "{colors.primary-fill}"
    textColor: "{colors.neutral}"
    typography: "{typography.body-md}"
    rounded: "{rounded.pill}"
    padding: "{spacing.sm}"
  button-secondary:
    backgroundColor: "{colors.surface-sidebar}"
    textColor: "{colors.ink}"
    typography: "{typography.body-md}"
    rounded: "{rounded.pill}"
    padding: "{spacing.sm}"
  button-danger:
    backgroundColor: "{colors.danger}"
    textColor: "{colors.neutral}"
    typography: "{typography.body-md}"
    rounded: "{rounded.pill}"
    padding: "{spacing.sm}"
  badge-encrypted:
    backgroundColor: "{colors.private-soft}"
    textColor: "{colors.private}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  badge-encrypted-solid:
    backgroundColor: "{colors.private}"
    textColor: "{colors.neutral}"
    typography: "{typography.caption}"
    rounded: "{rounded.pill}"
    padding: "{spacing.xs}"
  badge-signed:
    backgroundColor: "{colors.signed-ok-soft}"
    textColor: "{colors.signed-ok}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  badge-warning:
    backgroundColor: "{colors.warning-soft}"
    textColor: "{colors.warning}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  badge-unread-mention:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.neutral}"
    typography: "{typography.caption}"
    rounded: "{rounded.pill}"
    padding: "{spacing.xs}"
  quote-highlight:
    backgroundColor: "{colors.highlight}"
    textColor: "{colors.ink}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.xs}"
  selection-tint:
    backgroundColor: "{colors.primary-soft}"
    textColor: "{colors.primary}"
    rounded: "{rounded.md}"
  meta-label:
    backgroundColor: "{colors.neutral}"
    textColor: "{colors.secondary}"
    typography: "{typography.body-sm}"
  section-header:
    backgroundColor: "{colors.surface-sidebar}"
    textColor: "{colors.tertiary}"
    typography: "{typography.caption}"
  dark-window:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.ink-inverse}"
  dark-card:
    backgroundColor: "{colors.surface-dark-elevated}"
    textColor: "{colors.ink-inverse}"
    rounded: "{rounded.md}"
    padding: "{spacing.md}"
  dark-sidebar-panel:
    backgroundColor: "{colors.surface-sidebar-dark}"
    textColor: "{colors.ink-inverse}"
    rounded: "{rounded.lg}"
    padding: "{spacing.sm}"
  dark-surface-card:
    backgroundColor: "{colors.surface-grouped-dark}"
    textColor: "{colors.ink-inverse}"
    rounded: "{rounded.md}"
    padding: "{spacing.md}"
  dark-button-primary:
    backgroundColor: "{colors.primary-fill-dark}"
    textColor: "{colors.ink}"
    typography: "{typography.body-md}"
    rounded: "{rounded.pill}"
    padding: "{spacing.sm}"
  dark-selection-tint:
    backgroundColor: "{colors.primary-fill-dark}"
    textColor: "{colors.ink}"
    rounded: "{rounded.md}"
  dark-link:
    textColor: "{colors.primary-dark}"
  dark-badge-encrypted:
    backgroundColor: "{colors.surface-dark-elevated}"
    textColor: "{colors.private-dark}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  dark-badge-encrypted-solid:
    backgroundColor: "{colors.private-fill-dark}"
    textColor: "{colors.ink}"
    typography: "{typography.caption}"
    rounded: "{rounded.pill}"
    padding: "{spacing.xs}"
  dark-badge-signed:
    backgroundColor: "{colors.surface-dark-elevated}"
    textColor: "{colors.signed-ok-dark}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  dark-badge-warning:
    backgroundColor: "{colors.surface-dark-elevated}"
    textColor: "{colors.warning-dark}"
    typography: "{typography.caption}"
    rounded: "{rounded.xs}"
    padding: "{spacing.xs}"
  dark-danger:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.danger-dark}"
    typography: "{typography.body-sm}"
  divider-hairline:
    backgroundColor: "{colors.separator}"
    height: 1px
  private-accent-swatch:
    backgroundColor: "{colors.private-fill}"
    textColor: "{colors.neutral}"
---

## Overview

Passband is a fast, native-first community application (macOS, iOS/iPadOS, Android, plus a thin WASM public web reader) that unifies real-time chat and durable forum boards on a single signed, content-addressed Merkle DAG (`rfcs/000`–`008`).

**Core design philosophy:**
- **Native behavior over cosmetic styling.** Official desktop and mobile shells are genuine SwiftUI/AppKit/UIKit and Kotlin/Jetpack Compose apps backed by `passband-core` (Rust), not webviews wearing traffic-light chrome. Native quality means Dynamic Type, 120fps virtualized scrolling, VoiceOver, Focus filters, CallKit/Telecom, Quick Look, undo, and graceful offline/1 Mbps behavior.
- **Quiet by default; transformation on demand.** Daily chat stays fast and clean. Passband's distinctive machinery (after-the-fact thread carving, multi-parent merges, board crystallization, DAG provenance) surfaces only at the moment of transformation rather than crowding every room simultaneously.
- **Brand status (pending final pick):** In-app chrome deliberately stays brand-neutral and system-native so Milestone 1 can ship cleanly while the visual brand identity is finalized. The earlier "dark ink + mint/teal + cream serif" pass was explicitly rejected as generic AI-default styling. Four active brand candidates (**Rhythm**, **QSL**, **Sticker Club**, **Afterglow**) plus two conceptual alternatives (**Attest**, **Notice**) are documented in `docs/ui-direction.md`.
- **Voice & copy:** Calm, plain, honest, slightly dry. Short sentences. Zero hype, zero guilt/urgency copy, zero emoji in UI chrome. State plainly what is encrypted and what is not.

## Colors

In-app UI follows the host OS's light and dark appearance (and macOS Liquid Glass / transparency slider, remaining legible when fully opaque):

- **Primary (`#0062C4` text / `#0071E3` fill; dark `#5EB1FF` / `#0A84FF`):** Standard system interaction accent for active sidebar rows, links, primary actions, and mention pills. Always meets WCAG AA >= 4.5:1 on light surfaces (`#0062C4` on `#FFFFFF` is 6.0:1).
- **Private / E2EE (`#8944AB` text / `#7D39A0` filled pill / `#F6EFFB` soft; dark `#D9A6F5` / `#BF5AF2`):** **Reserved strictly for end-to-end encrypted spaces** (DMs, private MLS groups, Saved Vault) and nothing else. Purple is a redundant cue paired with a lock glyph and the short label `"Encrypted"` — never the sole privacy boundary. `#7D39A0` gives white pill labels WCAG AA+ contrast (`>= 6.7:1`) on light mode instead of raw `#AF52DE` (`4.07:1`).
- **Signed / Healthy (`#1F7A36` text / `#E8F7EC` soft; dark `#30D158`):** Hub connected, mirror verified, call active meter, verified signatures.
- **Warning (`#8A4B00` text / `#FFF4E5` soft; dark `#FFCC80`):** Hub outage/failover banner, queued outbox state, labeler blur chips, and `StrandedReply` carve refusal outline.
- **Danger (`#D70015` light / `#FF3B30` dark):** Leave call button and destructive moderation/revocation actions.
- **Surfaces & Ink:** Light mode uses `#FFFFFF` canvas, `#F0F0F2` floating sidebar, `#F5F5F7` grouped inspector/cards, `#1D1D1F` primary ink, `#6E6E73` secondary ink, and `#636368` tertiary headers. Dark mode maps to `#1E1E20` canvas, `#2A2A2D` sidebar, `#262628` grouped surfaces, and `#2C2C2F` elevated cards.

Every dark value above is a token, not only prose: `primary-dark` / `primary-fill-dark`, `private-dark` / `private-fill-dark`, `signed-ok-dark`, `warning-dark`, `danger-dark`, `surface-sidebar-dark` and `surface-grouped-dark` (with `surface-dark`, `surface-dark-elevated` and `ink-inverse` as before). A client pairs each light token with its `-dark` sibling so a mode switch is one token lookup, and the pair is what carries the contrast claim — take `#0062C4` above into dark and it is 2.35:1 on an elevated card.

Not yet stated, and so not yet tokens: a dark secondary/tertiary gray, a dark `*-soft` chip (the soft chips stay light in both appearances and are paired only with the light ink), and a dark selection fill. Those are open on purpose — inventing a value here would move the design decision into a generator.

## Typography

Use native system typography for all body UI so platform metrics, optical sizing, and Dynamic Type work automatically:

- **UI Sans (`body-md` 14px, `body-sm` 12.5px, `title-bar` 15px, `caption` 11.5px):** SF Pro on Apple platforms, Roboto/system sans on Android, system-ui stack on `apps/web`. Timestamps and unread counters use `tabular-nums`.
- **Editorial Serif (`board-headline` 22px):** `'New York'` / system serif reserved strictly for durable Board posts and crystallized living write-ups — never used for fast chat chrome.
- **Monospace (`mono` 12.5px):** `'SF Mono'` / system monospace for code blocks, NodeId/commit citations, latency/bitrate telemetry, and diagnostic CBOR inspection.

Each scale's `lineHeight` (1.2 to 1.5, a multiple of the size) is exported with it. A client that sets line spacing should apply the *difference* between that target and the font's own line box — not the multiple minus one times the size, which over-spaces every scale whose font is taller than 1em (SF Pro's line box is about 1.18x the size, so body-md's 1.45 needs 3.3pt of extra spacing at 14px, not 6.3pt).

## Layout

Passband uses a **modular three-pane desktop shell** (**Quiet Instrument** baseline) paired with contextual lenses and a phone-first return surface (**Salience Tide / Resonance**):

1. **Left Rail (248px floating sidebar):** Shows ONLY the user's tuned working set (pinned rooms/boards, DMs, Saved Vault, active voice card, and top-level **Reader / Discover** + **For You** entries) — never a 200-channel Discord tree. Collapses to a slide-over drawer below 700px.
2. **Center Stage (`minmax(0, 1fr)`, max reading width 900px):** Active room rendered through its chosen Lens (`Stream`, `TopicStream`, `Board`, or a sandboxed Native Lens), with an optional toggleable **Thread Loom** DAG view when carving and a transient **Duplex / Palimpsest** split pane during board crystallization.
3. **Contextual Right Inspector (320px, closed by default):** Switches cleanly between three focused jobs rather than dumping unrelated notifications into one rail:
   - **Structure:** Carve/Move/Rename/Unname/Crystallize selection, exact boundary edges, live `Preview` solver output, typed refusal recovery, and Proposal review/approval.
   - **Context:** Room info, honest encryption/custody details, Hub/Mirror status, participants, labeler provenance, and source citations.
   - **Attention:** Per-room unread display override (Counts / Dots / Rhythm sparkline / Off) and notification rules.
4. **Global Navigation:** `⌘K` command palette searches rooms, messages (clearly labeled `"found by hub search"` vs `"found on this device"`), and typed verbs; `⌥↑` / `⌥↓` cycles rooms; `Esc` backs out of the innermost transient surface.

## Elevation & Depth

- **Flat structure with 0.5px hairlines** (`colors.separator`) separates header, stream, and inspector without heavy box borders.
- **Floating surfaces:** On macOS 26/27, the left sidebar, floating message hover toolbar, `⌘K` palette, selection bar, and voice PiP panel use translucent Liquid Glass material (`rgba` surface fills + soft depth shadow `0 10px 40px rgba(0,0,0,0.18)`), while remaining completely sharp and legible when macOS's transparency slider is set to fully opaque.
- **Reduced Motion:** Honor `prefers-reduced-motion` / OS Reduce Motion everywhere — replace spatial gather/peel transitions with instant state changes plus VoiceOver announcements, and collapse animated or peel-stuck stickers into the uniform pill row (`REQ-EXT-07`).

## Shapes

- **Sidebar rows & menu items:** `rounded.sm` (`8px`)
- **Cards, stubs, banners, voice widget:** `rounded.md` (`12px`–`14px`)
- **Floating sidebar, composer box, sheets:** `rounded.lg` (`16px`–`18px`)
- **Command palette & modals:** `rounded.xl` (`20px`–`22px`)
- **Buttons, segmented lens switcher, reaction pills, unread counters:** `rounded.pill` (`height / 2`)
- **Inline badges & code spans:** `rounded.xs` (`5px`)

## Components

- **Messages & Replyable Events:** Every item in a room — chat messages, board posts, system lifecycle events (joins, leaves, bans, mod actions, voice started, carve notices), Proposals, and E2EE history requests — is a real DAG node that supports replies, partial-text quotes (`Quote in reply`), multi-parent replies (`⌥`-click), reactions, and carving.
- **Unread & Catch-Up Controls:** Unread counts are **shown by default** (familiar numbers in sidebar rows, Dock/app badge, room headers) with global and per-room overrides (**Counts / Dots / Rhythm sparkline / Off**), `"Always count mentions"` (DMs count as mentions), a `"New · N"` arrival divider, and an optional on-device **Catch up** summary card for large gaps.
- **Short Encryption Labels:** Public rooms display `"Public · unencrypted"`; E2EE rooms display `"Encrypted"` with the purple lock; Unlisted auth-gated rooms display `"Private · hub-hosted"` (longer custody explanations live in the Context inspector).
- **Proposals & Carve Previews:** **Preview** is always equal or primary ahead of **Approve** so users inspect the exact solver plan, boundary edges, audience change, signer, `on_behalf_of` delegation, and independent-approver requirement before committing. Every carve, move, and approval exposes a clear Undo path and departure stub (`"N messages moved to #slug · Show here · Undo"`).
- **Agent Identity:** Agent badges ALWAYS appear on the agent's profile/identity card (showing verified `OperatorAttestation`, capabilities, and signed prompt layers). Inline badges next to names in the message stream are an opt-in display setting (default off).
- **Unified Reacji & Stickers (`REQ-EXT-07`):** Standard emoji and custom AVIF/WebP/WebM reacji share one uniform height (`18–20pt`) inside the tapback pill row; standalone 1–3 reacji render jumbo (`128–192pt`); optional iMessage-style peel-and-stick bubble stickers peek on hover/tap and collapse into the pill row under Tidy / Reduce Motion mode.
- **Voice Call Card & Everywhere Surfaces (M2):** Modeled on FaceTime / iOS Phone — Mute (`M`), Deafen (`D`, implies mute and restores prior state), red Leave button, latency/quality indicator expanding to SFU/jitter/loss/Opus/simulcast/encryption telemetry, live input/output switcher with mic meter, mic mode (Standard / Voice Isolation backed by DeepFilterNet3 or RNNoise / Wide Spectrum), global push-to-talk, per-person 0–200% volume & mute-for-me, pre-join popover with mic check & `"Listen muted"`, floating PiP, menu bar extra, and CallKit/Live Activity.

## Do's and Don'ts

- **Do** keep daily chat fast and quiet; unfold Structure/Carve/Crystallize UI only when the user initiates or inspects a transformation.
- **Do** surface honest delivery and failure states (`Sending…`, `Encrypting…`, `In outbox`, `Hub offline · Mirror read-only`, `Payload purged`, `Stale plan`, `Self-approval blocked`) — never promise `"nothing gets lost"` or automatic living-doc rewrites that the RFCs do not define.
- **Do** call the shared `passband-dag` Preview solver for carve previews and place typed refusal recovery (`StrandedReply` → `"Include it"`, `WholeTopic` → `"Rename instead"`) inline on the affected nodes rather than burying errors in generic toasts.
- **Do** require explicit audience & custody confirmation before moving, forwarding, or crystallizing content across E2EE/Unlisted/Public boundaries.
- **Don't** render a permanent 200-channel Discord sidebar or mix unrelated proposals, history requests, and ambient feeds permanently into one noisy right rail.
- **Don't** use purple for anything other than end-to-end encryption.
- **Don't** ship "AI-default" aesthetics (dark ink + mint/teal + cream serif + thin glyph in squircle) or custom-draw standard OS controls merely to look different.
- **Don't** make Approve the brightest button ahead of Preview on consequential graph or E2EE history-disclosure actions, and never show an enabled Approve button to a principal lacking paired `DecideProposals` + action capability.
