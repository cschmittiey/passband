# RFC 004: Native Lenses, Composable Labelers, and Link Handlers

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002

## 1. Philosophy: Safe Extensibility Without Fork Fatigue

Passband empowers communities and individual users to customize how their chat and boards look, how content is moderated, and how external links render — often by describing what they want to an AI agent — **without requiring everyone to compile and maintain a separate native app fork**.

Three first-class extension primitives share one sandboxed WASM capability model (`passband-sdk-lens` and `passband-sdk-handler`):
1. **Lenses** — custom views/layouts over DAG nodes and topics rendered as **genuine native UI controls** (SwiftUI / Jetpack Compose).
2. **Labelers** — composable moderation, anti-slop, trust-graph, and content-warning annotators subscribed per-community or per-user.
3. **Link Handlers** — pluggable URL unfurlers and media extractors that eliminate third-party link-rewriting rituals (`fxtwitter`, `vxtwitter`, `ddinstagram`, etc.).

## 2. Lenses (Declarative Native UI Trees over WASM)

### 2.1 Why Declarative Native UI Instead of Web Iframes
Official clients aim for Panic!-grade macOS/iOS/Android polish. Rendering third-party extensions inside embedded webviews breaks typography, Dynamic Type, VoiceOver/accessibility, HIG menus, scroll physics, and memory budgets.

Instead, a **Lens** is a pure, deterministic WASM component (`wasm32-wasip2` / Wasmtime component model with zero ambient filesystem/network access) that receives a read-only slice of DAG state and outputs a typed **Declarative Native UI Tree (`LensNode`)**:
- `Stack { axis, spacing, children }`
- `Card { header, body_markdown, media, badges, actions }`
- `BoardRow { title, tags, author, reply_count, rhythm_weight, preview }`
- `KanbanBoard { columns: Vec<KanbanColumn> }`
- `DenseMessageRow { timestamp, author, inline_body, lane_color }` (e.g., IRC / terminal-dense mode)
- `FilterBar { chips, sort_options }`
- `ActionButton { label, icon, action: LensAction }` (actions can only invoke explicit host-mediated verbs: `OpenTopic`, `ReplyTo`, `FilterBy`, or `Propose(...)` — never arbitrary writes!)

Native SwiftUI and Jetpack Compose shells map `LensNode` directly onto first-party platform components, inheriting system fonts, Liquid Glass / HIG chrome, dark mode, keyboard navigation, and accessibility automatically.

- **Identity:** `LensId := BLAKE3(component bytes)`. A topic's `default_lens` (RFC 001 §3.1) pins an exact component, and replacing it is an explicit, attributable topic update, so a Lens never changes behavior silently under a community.
- **Author identity stays with the host:** Lens output references authors only by `PrincipalId`. The host renders names, avatars, agent badges, and verification marks itself, so a Lens cannot make one person's message appear to come from someone else.
- **iOS:** third-party iOS apps get no JIT, so Lenses there run in an interpreter. Wasmtime's Pulley interpreter is documented at roughly 10x slower than native code, so render budgets (`REQ-EXT-01`) must be calibrated per execution tier. Downloadable Lenses also have to clear App Store review (OQ-EXT-1).

### 2.2 Built-In First-Party Lenses
Every client ships with three core built-in lenses (implemented against the same data model):
1. **`Stream`** — Telegram/Discord-fast linear chat with optional collapsible `mux`-style DAG rail, swipe-to-reply, partial-quote highlighting, and inline reactions.
2. **`TopicStream`** — Zulip-inspired grouped topic view over carved and emergent threads.
3. **`Board`** — Reddit/Usenet-style asymmetric feed of `NodeKind::Post` and crystallized threads with titles, tags, longform previews, threaded comments, and sort modes (Hot/Liveness, New, Top/Bookmarked, Unanswered).

*(Escape Hatch: For niche visualizers like a live canvas or custom audio widget, a Lens may declare `requires_canvas_sandbox: true`, which requires explicit user opt-in and runs in a network-isolated, CSP-locked WebView.)*

## 3. Composable Labelers & Trust Layer

Open communities cannot rely on a single global moderation authority, nor can they survive unmitigated spam/slop. Passband borrows Bluesky's composable labeler model and Lobsters' vouch provenance and unifies them with Lenses:

### 3.1 Label Wire Object
```rust
pub struct SignedLabel {
    pub labeler: PrincipalId,           // Cryptographic identity of the Labeler service/person
    pub target: LabelTarget,            // NodeId | PrincipalId | SpaceId | Domain(String)
    pub code: String,                   // e.g. "spam", "ai-slop", "spoiler", "nsfw", "verified-dev"
    pub severity: LabelSeverity,        // Inform | Warn | Blur | Collapse | Hide
    pub confidence_bp: Option<u16>,     // Optional 0..=10_000 basis points (no floats in signed CBOR)
    pub reason: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub issued_at_ms: i64,
    pub neg: bool,                      // true retracts this labeler's earlier label for (target, code)
    pub signature: Signature,           // Over the label's digest, `passband:v1:label` context (RFC 002 §2.4)
}
```

- `confidence` was an `f32`. Floats are a canonicalization hazard in signed deterministic CBOR (NaN payloads, `-0.0`, and preferred-serialization width all have to match byte-for-byte), so it is now fixed-point.
- A labeler updates or retracts a label by issuing a newer one for the same `(labeler, target, code)`. Clients apply only the newest `issued_at_ms` for each tuple; `neg: true` withdraws it.

### 3.2 Layered Policy Resolution
- **Community Default Labelers:** A community's governance document may attach default Labelers (e.g., an anti-spam labeler or domain-specific content tagger).
- **Personal Labeler Subscriptions:** Any user can subscribe to additional independent Labelers (for personal safety, anti-slop filtering, ideological/taste filters, or trusted friend-group vouches) and override soft-label display behavior (`Inform` / `Blur` / `Hide`) locally in their client.
- **Vouch Graph:** Communities may optionally require an invite/vouch edge from an existing member to join or post publicly, giving Labelers and Discovery Recommenders a verifiable Sybil-resistance graph without central gatekeepers. A vouch MAY be expressed as a `SignedLabel` with `target: PrincipalId` and `code: "vouch"`, reusing label signing, expiry, and retraction. Vouch edges are public by construction, and the UI should say so before a user vouches.
- **Lens Integration:** The host enforces `Hide`, `Collapse`, and `Blur` itself. Hidden nodes are never passed to a Lens, and blurred or collapsed nodes are wrapped in host chrome around whatever the Lens renders. Lenses receive the resolved `Vec<SignedLabel>` per node for badges and styling, but cannot override a moderation decision (`REQ-EXT-05`).

### 3.3 Label bytes and signer

§3.1's struct was prose-only: it had no wire encoding, no `device_seq`, and no row in RFC 002 §2.5.2, so a reader could not verify a label it received, and two implementations could not agree on what a label's signature covered. Tier 1 reads (RFC 008 §4.1.1) ship labels to anonymous readers, so the bytes are pinned here.

```text
SignedLabel = [labeler: PrincipalId, labeler_device_seq: u32, target: LabelTarget,
               code: tstr, severity: LabelSeverity, confidence_bp: u16 / null,
               reason: tstr / null, expires_at_ms: i64 / null, issued_at_ms: i64,
               neg: bool, signature: Signature]
LabelTarget = [0, node: NodeId] / [1, principal: PrincipalId]
            / [2, space: SpaceId] / [3, domain: tstr]
```

- **Digest and signer.** `d = BLAKE3(canonical_cbor(unsigned(label)))` over the ten elements without `signature` (RFC 002 §2.5.2), signed under `passband:v1:label` by `labeler`'s certified device `labeler_device_seq`. A label therefore obeys the same device-signed-record rules as every other record: the device must be issued, unexpired, and unrevoked at `issued_at_ms` (§2.5.2, §2.5.4), and `Signature::Hybrid` is accepted only when that device carries an ML-DSA-65 key.
- **Why `device_seq` is new.** RFC 002 §2.5.2 accepts a device-signed record only against the signer's replayed key log, which needs the device index. Without it a verifier could only check the signature against "some device of that principal", which is not the rule the rest of the protocol uses, and `REQ-CRY-11` revocation would not reach labels.
- **`severity` and `confidence_bp`.** `severity` is the RFC 001 §2.2 small-integer enum (`Inform = 0` … `Hide = 4`); `confidence_bp` is basis points `0..=10_000`, and a value above `10_000` is a decode error.
- **Freshness.** A label is superseded by the newest `issued_at_ms` for its `(labeler, target, code)` tuple, and `neg: true` withdraws it (§3.1). An expired label is dropped, not downgraded to a weaker severity (`REQ-EXT-02`).
- **Domain targets** are canonical ASCII-lowercase LDH labels (the same grammar as RFC 002 §2.5.6's `domain`), so `X.Com` and `x.com` cannot be two different label targets.
- Separation from nodes: a label is never a DAG node and never in `topic_leaves`, so labeling a node cannot change `NodeId`s, ownership, or `leaves` (`REQ-DAG-01..03`).

RFC 002 §2.5.2 gains the matching row, and `passband-proto`'s `SignedLabel` type and vectors follow in the implementation PR.

## 4. Pluggable Link Handlers (Killing `fxtwitter` Forever)

Users should never have to manually edit URLs to `fxtwitter.com`, `vxtwitter.com`, or `ddinstagram.com` just to share a video or image thread with friends.

### 4.1 Handler Registry & Execution Model
A **Link Handler** is a small sandboxed module (`passband-sdk-handler`) declaring URL match patterns (e.g. `x.com/*/status/*`, `twitter.com/*/status/*`, `instagram.com/p/*`, `bsky.app/profile/*/post/*`, `github.com/*/*/pull/*`, `arxiv.org/abs/*`, plus fallback `OpenGraph / oEmbed`) and returning a canonical `UnfurlCard`. Patterns use WHATWG URLPattern syntax, so every host matches them identically:
```rust
pub struct UnfurlCard {
    pub canonical_url: String,
    pub provider: String,
    pub author_name: Option<String>,
    pub author_handle: Option<String>,
    pub title: Option<String>,
    pub body_excerpt: Option<String>,
    pub media: Vec<UnfurledMedia>,      // Direct image/video/audio streams + dimensions + thumbhash
    pub published_at_ms: Option<i64>,
    pub interactive_kind: Option<String>, // e.g. "pr_status", "arxiv_paper", "audio_clip"
}
```

### 4.2 Privacy-Respecting Execution Boundary
- **Public Rooms & Boards:** The Active Hub runs community-enabled Link Handlers server-side, proxies/transcodes media into thumbhashed cached blobs (so a 1 Mbps mobile client receives a tiny progressive WebP/MP4 instead of fetching 15 MB from third-party CDNs!), and caches `UnfurlCard`s with strict SSRF protection (no private IP ranges, strict byte/timeout budgets).
  - Every fetch goes through the guard: each redirect hop, oEmbed endpoints discovered in page markup, and `og:image` / media URLs. The guard resolves the name, checks every resolved address, and connects to the address it checked rather than resolving again, which defeats DNS rebinding.
  - Hub-side handlers are community-supplied WASM running on the Hub, so they get the same sandbox limits as Lenses (memory, fuel, wall-clock) and reach the network only through the host's guarded fetch (`REQ-EXT-06`).
  - Caching third-party media makes the Hub operator its host, so operators need cache TTLs, per-domain enablement, and a takedown path.
- **E2EE Rooms (DMs & Private Groups):** Hubs NEVER see shared URLs. Clients execute enabled Link Handlers locally (or via a user-configured oblivious/personal unfurl proxy) and may optionally attach the resulting encrypted `UnfurlCard` + thumbhash inside the MLS message envelope so recipients see an instant preview with zero extra requests!

### 4.3 Killing Other Common Chat Workarounds (Native Win List)
- **Longform & Code:** No arbitrary 2,000-char cliff; long messages gracefully fold behind an inline "Expand / Read as Post" affordance with syntax highlighting and one-tap copy.
- **Unified Reacji, Tapbacks, & Downloadable Stickers (§4.4):** No proprietary sticker silos or Nitro paywalls; custom emoji and stickers share one BLAKE3 content-addressed modern-codec image primitive.
- **Personal Saved Vault:** First-class E2EE single-user multi-device room pinned in the client for notes, bookmarks, cross-device file drops, and encrypted personal state sync (RFC 008 §5), fully indexed in local SQLite FTS5.
- **Unified Markdown:** CommonMark + GFM (tables, task lists, fenced code) + Reddit-compatible conventions (`>!spoilers!<` alongside `||spoilers||`, `^superscript`, blockquotes, collapsible sections, and `$...$` LaTeX math) + Telegram-style highlight-to-format popover and raw-markdown toggle. Inline math follows pandoc's `tex_math_dollars` delimiter rules (the opening `$` must be followed by a non-space; the closing `$` must follow a non-space and must not be followed by a digit), so "it costs $5 and $10" stays text in casual chat.

### 4.4 Unified Custom Reacji, Tapbacks, and Stickers
Passband treats custom emoji ("reacji") and stickers as **one unified, downloadable, content-addressed image primitive** — never a walled-garden DRM format:

1. **Modern Codecs & Size Budgets (1 Mbps Rule):**
   - **Static:** **AVIF** or **WebP** with alpha channel.
   - **Animated:** **Animated WebP / AVIF** or **WebM (AV1/VP9 with alpha)**. Legacy `.gif` is NOT carried on the wire for custom reacji/stickers; clients transcode uploaded `.gif`s to animated WebP/AVIF automatically.
   - **Defaults (Hub-configurable caps):** max **128 KiB** / `256×256` for inline & tapback reacji; max **512 KiB** / `512×512` for standalone/peel stickers. Every entry carries a ~25-byte **ThumbHash** inline and an `alt_text` string for accessibility.
   - **Always downloadable & portable:** Every custom reacji/sticker is a normal BLAKE3 content-addressed blob that any user can save as an image or add to a personal/community Pack (`{ pack_id, entries: [{ shortcode, blob_hash, mime, width, height, thumbhash, alt_text }] }`) with zero paywalls. Native iOS/macOS clients MAY integrate VisionKit subject-lift to turn photos into WebP/AVIF stickers in one gesture.
2. **Three Clean Visual Slots (No Mixed-Size Chaos):**
   - **Uniform Tapback Pill Row:** Any Unicode emoji OR any custom reacji (subject to size/codec limits) renders at one uniform size (~18–20pt) inside tidy reaction pills below a message (`Reaction.placement == None`).
   - **Standalone Jumbo / Big Reacji:** Sending 1–3 reacji or a sticker with no surrounding prose renders borderless and large (~128–192pt), while inline reacji inside prose stay line-height sized (~20–24pt).
   - **Optional Peel-and-Stick Placement (iMessage-style):** A `Reaction` MAY carry `placement: Some(StickerPlacement { x_bp: u16, y_bp: u16, scale_bp: u16, rot_deg: i16 })` in integer basis points (`0..=10_000` relative to the target bubble, deterministic CBOR with no floats) to stick an image directly onto a message bubble. Clients MUST support peek-underneath / inspect-and-save AND a **Tidy / Reduce Motion** toggle (and dense Lens override) that cleanly folds peel-stuck stickers down into the uniform pill row below (`REQ-EXT-07`).

## 5. Conformance Requirements

> r[req-ext-01]
> - **`REQ-EXT-01` Lens sandbox isolation:** A malicious WASM Lens attempting filesystem access, network sockets, unbounded memory (> 32 MiB), or infinite loops MUST be terminated safely by the host without crashing or stalling the client. Loops are bounded two ways: a per-render *fuel* budget (an instruction count, calibrated per execution tier) and a 16 ms wall-clock deadline enforced by epoch interruption. Fuel is not a unit of time, so the two limits are configured separately.

> r[req-ext-02]
> - **`REQ-EXT-02` Label signature verification:** Clients MUST reject any `SignedLabel` whose signature does not verify against `labeler` or whose `expires_at_ms` has passed, and MUST apply only the newest label per `(labeler, target, code)` (§3.1).

> r[req-ext-03]
> - **`REQ-EXT-03` SSRF defense in Hub Link Handlers:** Hub-side unfurlers MUST refuse every destination that the IANA IPv4 and IPv6 Special-Purpose Address Registries mark as not globally reachable (including loopback, RFC 1918, link-local, CGNAT `100.64.0.0/10`, `0.0.0.0/8`, `198.18.0.0/15`, `240.0.0.0/4`, multicast, and ULA `fc00::/7`) plus cloud metadata endpoints. IPv6 forms that embed an IPv4 address (IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32`) pass only if the embedded address passes the IPv4 rules. Checks run on the address actually connected (resisting DNS rebinding) and on every redirect hop, with strict response-size and redirect caps.

> r[req-ext-04]
> - **`REQ-EXT-04` E2EE link privacy:** Posting a URL in an E2EE room MUST trigger zero outbound HTTP requests from the Hub.

> r[req-ext-05]
> - **`REQ-EXT-05` Host-enforced moderation:** A Lens never receives a node labeled `Hide`, and a `Blur` or `Collapse` node is wrapped in host chrome whatever the Lens outputs.

> r[req-ext-06]
> - **`REQ-EXT-06` Hub handler sandbox:** A Hub-side Link Handler that opens a direct socket, exceeds its memory or fuel budget, or requests a guarded-out address is terminated or refused without affecting the Hub.

> r[req-ext-07]
> - **`REQ-EXT-07` Reacji & sticker codec/size bounds:** Hubs and clients MUST enforce configured byte-size, dimension, and modern-codec allowlists (AVIF/WebP/WebM; rejecting oversized blobs or raw GIFs) on custom reacji/stickers, MUST validate integer basis-point `StickerPlacement` ranges (`0..=10_000`), and MUST provide a client fallback folding peel-stuck stickers into the uniform pill row under Tidy / Reduce Motion mode.

## 6. Open Questions

- **OQ-EXT-1 Lenses on iOS.** App Store Review Guideline 2.5.2 bars downloaded code that changes an app's features. Guideline 4.7 admits plug-ins only with extra obligations: filtering and reporting of objectionable content, an index of offered software, and age gating. 4.7.2 also forbids exposing native platform APIs or technologies to such software without Apple's permission, which a native `LensNode` renderer may run into. Options: ship vetted Lenses inside the app bundle on iOS, or treat downloadable Lenses as 4.7 plug-ins with those obligations. Decide before the M2 Lens runtime.
- **OQ-EXT-2 Label distribution.** How clients fetch labels from a Labeler (a push subscription, a pull endpoint, or labels as DAG nodes), and how Hubs cache a community's default Labelers for clients on slow links.
