# Passband

**Community chat and boards for people who want to keep in touch.**

You join a radio group to figure out how to receive weather satellite images. Someone asks about the clouds in one of your pictures. Six months later, the same handful of people are getting up at 4 a.m. to photograph a storm together.

Nobody knew to make a photography channel on day one.

## Why Passband exists

We want you to be able to give that conversation a name after it starts, without asking everyone to move and repeat themselves. You should be able to turn the antenna instructions into a guide, keep the replies that got you there, and come back years later to see what became of the photography club.

A dozen friends who never need a bigger room would be a success. [What we're building for](docs/internet-friends.md) explains how that shapes discovery, privacy, and the role of agents.

**Try it today:** Passband is in Milestone 1.

- The [macOS demo](apps/macos/README.md) lets you preview which replies would move into a new topic. It uses a local stand-in for the server, so you can try it alone but can't invite a friend to that demo.
- The [public web reader](apps/web/README.md) shows a `PublicSigned` board served by a Passband Hub in any browser, with no account and no install. Every post and label is checked against its author's key log before it is shown.
- The [iOS app](apps/ios/README.md) is an offline preview of the native shell.

See [where things stand](#where-things-stand-today).

The name comes from radio: a *passband* is the range of frequencies a filter lets through. The signal we care about is someone on the other end saying, "Hey, you're into this too?"

---

## Intended goals and features

Passband's full target design spans Milestone 1 (a dogfoodable vertical slice) and Milestone 2 (full platform). Each area below is specified in `rfcs/000`–`008` and tagged with its milestone so plans stay distinct from shipped code.

### 1. Chat and boards on one conversation graph (`rfcs/001-dag-and-naming.md`)

Communities should not have to choose up front between fast, symmetrical chat and slower, longform forum threads.

- **One signed DAG, three layers.** Every message and board post is an immutable, author-signed node linked to its parents in a content-addressed Merkle DAG (heavily inspired by [`mux`](https://git.devhack.net/mux/server)). Replies are parent links; replying to multiple messages at once creates a merge node.
- **After-the-fact thread carving.** Nobody has to predict whether a casual side comment will turn into a 40-message debugging session. Using zero-mutation naming operations (`Name`, `Move`, `Rename`, `Unname`), a tangent can be carved out into its own topic after the fact, moved, or undone completely without altering underlying message history.
- **Crystallizing chat into living board posts.** Any carved tangent can be promoted into a durable, Reddit/Usenet-style Board post (`NodeKind::Crystallize`) with cryptographic citations pointing back to the original messages, and replies on the board post link right back into the same graph.
- **Rhythm-based liveness.** Instead of letting every slow, thoughtful thread drown next to a busy channel, a topic's liveness is measured relative to its own historical pace.
- **Everything in a room is replyable.** Joins, leaves, moderation actions, carve notices, proposals, and E2EE history requests are real addressable DAG nodes (`NodeKind::SystemEvent`, `NodeKind::Proposal`, etc.) that users can reply to, quote, react to, or carve — never inert status banners.

### 2. Killing everyday chat workarounds (`rfcs/004-lenses-labelers-and-handlers.md`, `rfcs/008-visibility-onboarding-safety-and-interop.md`)

Wherever people have invented awkward workarounds to fight existing chat apps, Passband makes the clean behavior native or cleanly pluggable:

- **`fxtwitter` / `vxtwitter` / `ddinstagram` link rewriting** -> **Pluggable Link Handlers** (`crates/passband-sdk-handler`) supporting OpenGraph/oEmbed plus domain-specific media extractors. In public rooms, the Hub caches previews so slow phones do not fetch 20 third-party pages; in E2EE rooms, handlers run strictly on the client so the Hub never sees shared URLs.
- **`8mb.video` compression sites** -> Adaptive media compression with an explicit "send uncompressed" toggle, operator-configured blob budgets, and no artificial client-side file-size paywalls.
- **Pastebin links and text screenshots** -> Seamless longform posts, collapsible sections, syntax-highlighted code blocks, LaTeX math, and Reddit/GFM-compatible Markdown in the same DAG.
- **Solo servers for bookmarks and notes** -> A built-in **E2EE Saved Vault** (a single-user, multi-device encrypted MLS group) that holds personal notes, links, and synced private UX state (read cursors, folders, pins, mute schedules, unsent drafts, and private blocklists) without leaking your social graph or reading habits to any server.
- **Bot sprawl for starboards, modlogs, and intake** -> Native board crystallization, signed modlogs, knock-to-join proposals, unified custom reacji/stickers (AVIF/WebP/WebM), and first-class agent accounts.

### 3. Speed on a 1 Mbps cell link (`rfcs/003-hubs-sync-and-mirrors.md`)

Fast performance on degraded mobile connections is a load-bearing constraint from day one:

- **Local-first client engine.** `passband-core` keeps a local SQLite + FTS5 cache so scrollback and search work immediately offline.
- **Optimistic writes.** Messages render the instant you hit send and retry idempotently (`client_nonce`) until the Hub accepts them, surfacing honest states (`In outbox`, `Sending`, `Hub accepted`, `Mirrored`) instead of silent drops.
- **Compact binary wire protocol.** Canonical CBOR with small integer keys over QUIC/WebTransport (with WebSocket-over-HTTP/2 fallback) and delta-cursor sync instead of heavy JSON room reloads.
- **Progressive media.** Blurred ThumbHash placeholders render immediately while full images load progressively, and voice/screen-share uses simulcast so a listener on a poor link degrades gracefully without pulling down everyone else's stream.

### 4. Honest cryptography and three-tier visibility (`rfcs/002-identity-and-crypto.md`, `rfcs/008-visibility-onboarding-safety-and-interop.md`)

Passband uses hybrid post-quantum TLS 1.3 / QUIC (`X25519MLKEM768`) and author signatures (`Ed25519` verified under strict ZIP 215 rules, with hybrid `ML-DSA-65` support) everywhere, and separates spaces into three explicit privacy tiers rather than pretending one mode fits all:

| Visibility tier | Confidentiality | Search & link previews | Public discovery / guest read | Typical use |
| --- | --- | --- | --- | --- |
| `E2eePrivate` | OpenMLS with X-Wing (`ML-KEM-768 + X25519`); per-sender SFrame for calls | Client-only (SQLite FTS5 & local Link Handlers) | Never | DMs, private invite-only groups (soft cap ~256 members / 1024 devices), personal Saved Vault |
| `UnlistedAuthGated` | Hybrid PQC transport + signed DAG (not E2EE); strict Hub membership ACL | Member-scoped Hub Postgres FTS & Hub Link Handlers | Never | Mid-to-large private communities (e.g., a 500-member closed community or hackerspace) |
| `PublicSigned` | Hybrid PQC transport + signed DAG (not E2EE) | Hub Postgres FTS & cached Hub Link Handlers | Yes (public firehose, Recommenders, anonymous guest read) | Open communities, public boards, discoverable discussions |

- **Verifiable E2EE history catch-up.** When someone joins an `E2eePrivate` group, they can request prior history; an authorized existing member can approve and forward an encrypted slice of already-signed messages (`HistoryBundle`). The joiner decrypts it and verifies every original author's signature directly — no room-wide re-encryption, and the forwarder cannot forge quotes.
- **Zero-seed-phrase portable identity.** Users own their `PrincipalId` (anchored by a KERI-style pre-rotated key log so even a stolen root key can be rotated cleanly). Normal onboarding takes seconds with a Passkey and platform-encrypted key backup (iCloud Keychain / Android Block Store), with optional 3-of-5 friend social recovery (Shamir Secret Sharing) or full raw hardware-key self-custody for power users.

### 5. Multiplayer realtime Usenet resilience (`rfcs/002-identity-and-crypto.md`, `rfcs/003-hubs-sync-and-mirrors.md`)

A community is a cryptographic root (`SpaceId`), not a landlord's server.

- **M-of-N Stewards.** Community governance (changing moderators, rotating the authoritative server, failover) requires a threshold of Steward signatures so a single rogue admin cannot hijack a community.
- **Active Hub + Mirror Hubs.** Each room talks to one fast **Active Hub** over a single hop for low latency, while **Mirror Hubs** asynchronously replicate signed DAG packs in the background (like Usenet feeds meets `git fetch`). If the Active Hub dies, clients fail over to a Mirror with identical history and IDs. If the Stewards themselves go rogue, anyone can fork the community cleanly at the last good commit.
- **Multi-hub and multi-identity.** One client connects to many Hubs simultaneously without "switching servers," and supports isolated local identities (separate transport connections, TLS tickets, and local databases) so work, main, and pseudonymous accounts do not leak into each other.

### 6. Native platform craft and safe extensibility (`DESIGN.md`, `rfcs/004-lenses-labelers-and-handlers.md`)

- **Real native apps, one shared engine.** Official clients are genuine SwiftUI/AppKit (macOS), SwiftUI/UIKit (iOS/iPadOS), and Kotlin/Jetpack Compose (Android) apps backed by `passband-core` via UniFFI, plus a thin WASM web viewer (`apps/web`) so anyone clicking a shared board link can read immediately without installing an app.
- **Calm by default, powerful on demand.** Daily chat stays fast and clean (three-pane desktop shell with only your tuned working set in the sidebar — never a 200-channel wall). Carving, graph inspection, and crystallization UI unfold only when invoked.
- **Sandboxed WASM Lenses.** Communities and users should not have to maintain forked binaries just to get a Kanban view over `#bugs`, a dense IRC layout, or a newsreader board. Sandboxed WASM **Lenses** emit a declarative UI tree (`LensNode`) that SwiftUI and Compose render as native controls, while every action routes through typed, host-mediated verbs.
- **Composable Labelers.** Moderation, vouching, and anti-slop signals live in signed, subscribable **Labelers** rather than one central trust-and-safety authority. Communities and users subscribe to the labelers they trust, with per-account overrides instead of all-or-nothing blocklists.

### 7. Anti-surveillance discovery and Reader Mode (`rfcs/006-discovery-and-vc.md`, `rfcs/008-visibility-onboarding-safety-and-interop.md`)

Discovery should help you find a room worth returning to. Once you get there, you and your friends should be able to follow the same conversation, even if you took different routes to it.

- **Two-stage discovery (Milestone 2).** Pluggable open **Recommenders** index public boards, replies, and public engagement signals (semantic embeddings, collaborative filtering, vouch graphs, and Labelers) to produce candidate feeds. An optional **on-device local reranker** then personalizes that feed against your private bookmarks and reading habits without ever uploading a private clickstream.
- **Zero-account Reader Mode and Starter Packs.** Anyone can browse public boards, subscribe to specific boards or authors across Hubs, search offline, and open curated **Starter Packs** before ever creating an account — then promote all local subscriptions seamlessly into an E2EE Saved Vault if and when they sign up.

### 8. Voice, video, and screen sharing (`rfcs/006-discovery-and-vc.md`, Milestone 2)

- **Built on LiveKit SFU (Apache-2.0).** Rather than writing a brittle custom WebRTC media server, Passband integrates self-hostable LiveKit for drop-in voice rooms, high-framerate screen sharing, simulcast, and per-sender SFrame E2EE in private spaces.
- **Pluggable open noise cancellation.** An `AudioProcessor` trait wraps **DeepFilterNet3** (48 kHz full-band speech) with **RNNoise** as a low-power fallback, designed so newer open models can swap in cleanly without protocol changes.
- **Focused native call UX.** Modeled on FaceTime / iOS Phone (Mute, Deafen, Leave, live device/mic switcher, per-person volume, pre-join mic check, CallKit/Telecom, and expandable SFU telemetry) rather than cluttered control bars.

### 9. Agents as equal citizens, not bolted-on bots (`rfcs/005-agents-and-proposals.md`)

- **First-class identities.** An agent holds a standard `PrincipalId` with signed `AgentMetadata` and a verifiable `OperatorAttestation` (so nobody can falsely pin a bot on someone else's name). Agents receive capabilities through the exact same closed `Capability` grant system as humans.
- **Layered prompts.** Space, topic, and agent prompt layers compose cleanly instead of burying behavior in ad-hoc bot configs.
- **Protocol-native Proposals.** Borrowing `mux`'s invariant *"views propose; authoring records"*, both agents and humans can submit typed `Proposal` nodes (for carving a thread, crystallizing a board post, applying a moderation action, or approving a knock-to-join). Proposals always preview the exact solver plan before approval and cannot be self-approved (`REQ-AGT-05`).
- **Thin integration surface.** `passband-hub` never embeds LLM provider SDKs. Agents connect through thin MCP / OAuth / API-key bridges (`passband-mcp`, `passband-agent-bridge`) so people can plug in Claude, Codex/OpenAI, local models, or their own stateful agent runtime without Passband reinventing an AI framework.

---

## Why we're doing it this way

Several architectural choices in Passband are deliberate rejections of common defaults. These are the main trade-offs and the reasoning behind them:

### Active Hub + Mirror Hubs instead of pure P2P or Matrix federation
Pure peer-to-peer chat drains mobile batteries, breaks iOS/Android background push delivery, and makes catching up after a flight slow on a weak cell link. Full-mesh homeserver federation (like Matrix) adds multi-hop latency and complex distributed state resolution that degrades UX in large rooms. Putting each room on one authoritative **Active Hub** gives clients single-hop, Telegram-class speed, while author-signed DAG nodes, M-of-N Steward roots, and asynchronous **Mirror Hubs** preserve portability, failover, and clean forking without locking anyone to one host.

### Three visibility tiers instead of "E2EE everywhere"
True end-to-end encryption on a 5,000-person public community is mostly theater — anyone can join and scrape it — while simultaneously breaking instant scrollback, server-side search, cached link previews, zero-account reading, and discovery. Conversely, a binary choice between small E2EE rooms and globally public boards leaves a 500-person private community homeless. Separating `E2eePrivate`, `UnlistedAuthGated`, and `PublicSigned` keeps real hybrid-PQC E2EE strict where confidentiality actually holds while making medium private communities and public boards fast and honest about their threat model.

### Shared Rust core + true native shells instead of Electron or Tauri
Webview wrappers are fast to prototype, but they leak through everywhere users notice: scroll physics, memory overhead, menu bars, keyboard navigation, Quick Look, CallKit/Telecom, Dynamic Type, VoiceOver, and cold launch time. Putting all protocol, DAG, crypto, SQLite/FTS5, and sync code in `passband-core` (Rust) and exposing it via UniFFI (native) and `wasm-bindgen` (thin web viewer) lets us keep one single source of truth for hard systems logic while building genuine native macOS, iOS, and Android apps — and sandboxed declarative WASM Lenses still let communities customize views without maintaining app forks.

### Pure Rust Hub + PostgreSQL only (SQLite on clients only)
We considered Elixir/BEAM and Gleam for the Hub server, and we considered supporting SQLite as a second server database. Keeping `passband-hub` in Rust means server and client share the exact same `passband-proto`, `passband-dag`, and `passband-crypto` crates with zero FFI glue or partition-logic drift, keeps the server footprint small enough for a cheap VPS, and keeps the core workspace single-language for contributors. Standardizing the Hub on **PostgreSQL 19 (18+ supported, CloudNativePG-ready)** avoids subtle locking and full-text-search divergence between two server engines; SQLite + FTS5 stays strictly inside `passband-core` on client devices.

### Dual-boundary licensing (`Apache-2.0 OR MIT` + `AGPL-3.0-only`, no CLA, no BSL)
We want an open ecosystem where anyone can write third-party clients, Lenses, Labelers, Link Handlers, and agent bridges with zero legal friction — so all RFCs, protocol/core crates, and SDKs are dual-licensed `Apache-2.0 OR MIT`. At the same time, we do not want a company to strip-mine the Hub server into a closed proprietary SaaS — so `passband-hub` and official apps (`apps/*`) are `AGPL-3.0-only` (with a self-served `/source.git` endpoint inspired by `mux`). No source-available BSL gimmicks and no CLA wall; sustainable commercial options remain open through managed hosting, global LiveKit/mirror infrastructure, and Panic!-style native app craft.

### Spec-driven RFCs, `tracey` traceability, and conformance fuzzing
Passband is intentionally designed so both human engineers and contributor-directed coding agents can claim issues and ship PRs without drowning the repository in low-signal changes. Every subsystem has a normative RFC with `REQ-*` requirement markers (`rfcs/001`–`008`), CI validates code-to-spec links (`r[impl ...]`, `r[verify ...]`) using `tracey`, wire formats are pinned by strict canonical CBOR golden/negative vectors, and DAG ownership is checked by an exhaustive op-sequence invariant fuzzer.

---

## Where things stand today

Passband is in active **Milestone 1** development. Nothing is pretending to be shipped before it passes its own tests.

| Component | Status on `main` | What exists now / what is next |
| --- | --- | --- |
| Protocol specs (`rfcs/000`–`008`) | **Written & CI-validated** | Authoritative contracts with `tracey` markers; remaining open questions (`OQ-*`) are tracked explicitly as GitHub issues. |
| UI design tokens & direction (`DESIGN.md`, `docs/ui-direction.md`) | **Written** | System-native, brand-neutral M1 tokens and interaction specs; final visual brand identity pick is still open. |
| `crates/passband-proto` | **Implemented** (`#1` closed) | Core IDs, `Node`/`WireNode`, strict canonical CBOR codec, wire frames, signed identity records, golden and negative test vectors. Hub search frame tracked in `#42`. |
| `crates/passband-dag` | **Implemented** (`#2` closed) | Pure Merkle DAG, single-home ownership partition (`ownership::resolve`), carve solver & `preview`, naming ops (`post`, `name`, `move_run`, `rename`, `unname`), deterministic `SignedNamingOp` replay, and rhythm liveness. The edge cases found by conformance fuzzing (`#44`, `#46`, `#52`) are fixed. Cross-topic merge placement is open in `#88`. |
| `crates/passband-crypto` | **Implemented** (`#4`, `#5` closed) | Principal key log replay, ZIP 215 Ed25519 + domain-separated signature contexts, `SpaceId` genesis, handle verification, delegations, agent attestations, steward M-of-N governance, and OpenMLS X-Wing E2EE with verifiable history bundles. The RFC 002 §2.5.3 key-log fork rule is still open in `#61`. |
| `crates/passband-hub` | **Running server** (`#6`, `#8` closed; `#7`, `#9` have open acceptance items) | PostgreSQL 19 (CNPG-ready) schema and advisory-locked store; MLS delivery service and blob store (`#8`); the `passband-hub serve` binary with a TLS 1.3 listener, QUIC/WebTransport and WebSocket frame sessions with delta sync and `HealPush`, Tier 1 guest HTTP reads, `/version`, and `/source.git` (`#7`); agent principals, capability grants, prompt layers, proposals, polls and the append-only modlog (`#9`, live path in `#78`). Still open: executing approved proposals (`#79`) and the remaining `#7`/`#9` acceptance items. |
| `crates/passband-conformance` | **Implemented** (`#3` closed) | The exhaustive bounded op-sequence `dag_sweep` fuzzer, ZIP 215 vectors, and the 1 Mbps framing budget. The sweep gate is on, with its depth wired into CI. |
| `crates/passband-core` | **Implemented** (`#10` closed) | Local SQLite + FTS5 cache, optimistic outbox, delta sync, search, the UniFFI surface for the native apps, and one live Hub session over WebSocket that every client shares (`net` feature). Not yet: WebTransport on the client, and MLS/E2EE on the UniFFI surface (`#168`, draft PR `#176`). |
| `crates/passband-sdk-handler` | **Implemented** (`#11` closed) | Least-authority `CapabilitySet`, SSRF guard, OpenGraph/oEmbed extractors, and the Link Handler registry. |
| `crates/passband-sdk-lens` | **Schema landed** (M2 runtime) | Declarative `LensNode` and `LensAction` schema types exist; the `wasm32-wasip2` runner and `SignedLabel` wire objects come later. |
| `crates/passband-mcp` (+ `agent-bridge` binary) | **Implemented** (`#12` closed) | MCP stdio server with the seven RFC 005 §5 tools over `passband-core`, structured untrusted context records (`REQ-AGT-03`), and the quick-prompt bridge (mention / thread-settle triggers, operator-supplied responder command, no provider SDK). Both programs run against a real Hub ([`docs/agents.md`](docs/agents.md)). Give a bot its own identity with `passband-founder identity`, a founder-signed scoped invitation and `passband-hub space enroll` ([`docs/first-space.md`](docs/first-space.md) §6). |
| `crates/passband-founder` | **Implemented** (`#229`, `#230`) | Creates a founder identity offline, then grants, opens a topic and posts over a live Hub session. `identity` makes a second person's bare identity and `invite` signs a scoped `CapabilityGrant` for it; `passband-hub space enroll` installs the pair on a running Hub. [Host a public Space](docs/first-space.md) walks through it. No device renewal yet. |
| `apps/macos` | **Native app in progress** (`#13` open) | SwiftUI/AppKit shell over the UniFFI bindings: Stream, Board, Command Deck, Structure inspector with the full carve flow, proposal cards, polls and votes. A directory with `profile.json` opens a **real Hub profile** over the shared Rust session (read, post, reply, carve, reconnect, outbox retry) — [Two profiles on a self-hosted Hub](docs/two-profiles.md); a directory without it stays the clearly separate `DemoHub` demo. Next: E2EE DMs and Saved Vault (M1-13e, waiting on `#168`), then Reader/Discover and guest mode (M1-13f). |
| `apps/web` | **Read-only public reader** (`#14` closed) | Static WASM reader for `PublicSigned` boards, threads and post permalinks served by a Hub's Tier 1 endpoints. Verifies signatures, key logs, the signed policy chain, labels and causal order before showing anything; no accounts, writing or private content. |
| `apps/ios` | **Offline preview** (`#99` closed; `#102` open) | Bootable native SwiftUI/UIKit shell with a Core-backed offline demo. Live Hub, guest-to-passkey signup, encrypted spaces and signed decisions are tracked in `#102`. |
| `apps/android`, LiveKit VC, Mirror failover, Discovery Recommenders, Push Relay | **Planned** (Milestone 2) | Specified in RFCs 003, 004, 006, and 008; native Linux and Windows desktop shells are explicitly deferred until post-M2. |

---

## Repository layout

| Path | Purpose | License |
| --- | --- | --- |
| `rfcs/` | Authoritative protocol and architecture RFCs (`000`–`008`). Read these before coding. | `Apache-2.0 OR MIT` |
| `DESIGN.md`, `docs/` | Machine-readable UI tokens (`DESIGN.md`, `docs/design-tokens.json`), UX direction (`docs/ui-direction.md`), the UI review checklist (`docs/ui-review-checklist.md`), the M1 issue graph (`docs/MILESTONE-1-ISSUES.md`), and the security review and threat model (`docs/security/2026-12-21-security-review.md`). | — |
| `crates/passband-proto/` | Wire frames, strict canonical CBOR codecs, typed IDs, identity records, refusal codes. | `Apache-2.0 OR MIT` |
| `crates/passband-dag/` | Pure Merkle DAG, single-home partition, carve solver, naming ops, replay, rhythm liveness. | `Apache-2.0 OR MIT` |
| `crates/passband-crypto/` | Portable identities, key logs, ZIP 215 / hybrid signatures, steward governance, OpenMLS X-Wing E2EE. | `Apache-2.0 OR MIT` |
| `crates/passband-core/` | Shared client engine (SQLite + FTS5, optimistic outbox, delta sync, media, UniFFI / WASM bindings). | `Apache-2.0 OR MIT` |
| `crates/passband-conformance/` | Exhaustive DAG naming invariant sweep, wire compatibility vectors, 1 Mbps link-budget checks. | `Apache-2.0 OR MIT` |
| `crates/passband-sdk-lens/` | Sandboxed WASM Lens & Labeler SDK and declarative native UI schema. | `Apache-2.0 OR MIT` |
| `crates/passband-sdk-handler/` | Pluggable Link Handler / unfurler SDK with capability declarations and SSRF guard. | `Apache-2.0 OR MIT` |
| `crates/passband-mcp/` | MCP server adapter and the `agent-bridge` quick-prompt sidecar; unprivileged clients of the Hub protocol. | `Apache-2.0 OR MIT` |
| `crates/passband-founder/` | Command-line client that founds a public Space and starts its first conversation. | `Apache-2.0 OR MIT` |
| `crates/passband-hub/` | Authoritative Rust Hub server, PostgreSQL migrations/store, sync, and Mirror replication. | `AGPL-3.0-only` |
| `apps/` | Native client shells (`macos/`, `ios/`, `android/` scaffold) and the read-only WASM public reader (`browser/wasm`, `apps/web`). | `AGPL-3.0-only` |
| `scripts/` | Portable Bash verification and tooling scripts (`check-all.sh`, `check-licenses.sh`, `install-tracey.sh`). | — |

---

## Quick start (Development)

### Prerequisites

- **With Nix:** `flake.nix` provides the pinned Rust toolchain (`rustc`, `cargo`, `clippy`, `rustfmt`), `pkg-config`, `openssl`, `sqlite`, `postgresql_19`, `git`, and `gh`.
- **Without Nix:** Rust 1.95+ (edition 2024; the locked dependency graph needs 1.95, while the manifests themselves declare 1.85, `passband-crypto` 1.91 and `passband-hub` 1.94), PostgreSQL 19 (18+ supported, or Docker Compose via `compose.yaml`), and for the apps Xcode 27.2+ with a Rust `aarch64-apple-darwin` target on Apple silicon.

### Run local checks

1. Start the local PostgreSQL 19 dev database (required for `passband-hub` database tests):

   ```bash
   docker compose up -d postgres
   ```

2. Run the full local gate (license boundary check, `cargo fmt`, `cargo clippy`, `cargo test --workspace`, and `tracey query validate` when `tracey` is installed):

   ```bash
   # With Nix
   DATABASE_URL=postgres://passband:passband@localhost:5432/passband_dev \
     nix develop --command ./scripts/check-all.sh

   # Without Nix
   DATABASE_URL=postgres://passband:passband@localhost:5432/passband_dev \
     ./scripts/check-all.sh
   ```

3. Optional: install the pinned `tracey` binary to validate RFC-to-code coverage locally (enforced in CI):

   ```bash
   eval "$(scripts/install-tracey.sh --export)"
   tracey query validate
   tracey query status
   ```

4. Optional: run the DAG conformance sweep directly:

   ```bash
   PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
   ```

---

## Contributing (Humans and coding agents)

Passband is structured so both humans and coding agents can pick up well-scoped jobs cleanly.

1. Read `AGENTS.md` and `CONTRIBUTING.md` before modifying code.
2. Read `rfcs/000-overview.md` and the specific RFC referenced by the issue (plus `DESIGN.md` and `docs/ui-direction.md` for UI work).
3. Pick an open `agent-ready` or `good-first-job` issue (see `docs/MILESTONE-1-ISSUES.md` and GitHub Issues), comment `/claim`, work in a branch or repo-local `.worktrees/<name>` worktree, and open a PR that starts with a plain-English **Why this matters to humans** section.

---

## Licensing and inspirations

- **Protocol RFCs, SDKs, `passband-proto`, `passband-dag`, `passband-crypto`, `passband-core`, `passband-conformance`, `passband-sdk-*`, `passband-mcp` (including its `agent-bridge` binary):** Dual-licensed under `Apache-2.0 OR MIT` (`LICENSE-APACHE`, `LICENSE-MIT`).
- **Official Hub server (`crates/passband-hub`) and Official Client Apps (`apps/*`):** Licensed under `AGPL-3.0-only` (`LICENSE-AGPL-3.0`).

Passband's three-layer conversation DAG, reversible naming operations, rhythm-based liveness, and self-served `/source.git` pattern are directly inspired by [`mux`](https://git.devhack.net/mux/server). Its cryptography, voice/video, and denoising architecture build on open standards and projects including OpenMLS (X-Wing), LiveKit, DeepFilterNet3, and RNNoise.
