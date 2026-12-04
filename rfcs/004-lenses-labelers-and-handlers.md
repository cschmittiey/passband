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
    pub confidence: Option<f32>,        // Optional 0.0..=1.0
    pub reason: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub issued_at_ms: i64,
    pub signature: Signature,
}
```

### 3.2 Layered Policy Resolution
- **Community Default Labelers:** A community's governance document may attach default Labelers (e.g., an anti-spam labeler or domain-specific content tagger).
- **Personal Labeler Subscriptions:** Any user can subscribe to additional independent Labelers (for personal safety, anti-slop filtering, ideological/taste filters, or trusted friend-group vouches) and override soft-label display behavior (`Inform` / `Blur` / `Hide`) locally in their client.
- **Vouch Graph:** Communities may optionally require an invite/vouch edge from an existing member to join or post publicly, giving Labelers and Discovery Recommenders a verifiable Sybil-resistance graph without central gatekeepers.
- **Lens Integration:** Lenses receive the resolved `Vec<SignedLabel>` per node so any custom view automatically honors blur/collapse/badge rules without reimplementing moderation logic.

## 4. Pluggable Link Handlers (Killing `fxtwitter` Forever)

Users should never have to manually edit URLs to `fxtwitter.com`, `vxtwitter.com`, or `ddinstagram.com` just to share a video or image thread with friends.

### 4.1 Handler Registry & Execution Model
A **Link Handler** is a small sandboxed module (`passband-sdk-handler`) declaring URL match patterns (e.g. `x.com/*/status/*`, `twitter.com/*/status/*`, `instagram.com/p/*`, `bsky.app/profile/*/post/*`, `github.com/*/*/pull/*`, `arxiv.org/abs/*`, plus fallback `OpenGraph / oEmbed`) and returning a canonical `UnfurlCard`:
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
- **E2EE Rooms (DMs & Private Groups):** Hubs NEVER see shared URLs. Clients execute enabled Link Handlers locally (or via a user-configured oblivious/personal unfurl proxy) and may optionally attach the resulting encrypted `UnfurlCard` + thumbhash inside the MLS message envelope so recipients see an instant preview with zero extra requests!

### 4.3 Killing Other Common Chat Workarounds (Native Win List)
- **Longform & Code:** No arbitrary 2,000-char cliff; long messages gracefully fold behind an inline "Expand / Read as Post" affordance with syntax highlighting and one-tap copy.
- **Portable Emote & Sticker Packs:** Content-addressed community packs (static PNG/WebP + optional WebM/Lottie animations) usable across every space with zero paywalls, plus a per-user/per-room "reduce motion / tame stickers" toggle.
- **Personal Saved Vault:** First-class E2EE single-user multi-device room pinned in the client for notes, bookmarks, and cross-device file drops, fully indexed in local SQLite FTS5.
- **Unified Markdown:** CommonMark + GFM (tables, task lists, fenced code) + Reddit-compatible conventions (`>!spoilers!<` alongside `||spoilers||`, `^superscript`, blockquotes, collapsible sections, and `$...$` LaTeX math) + Telegram-style highlight-to-format popover and raw-markdown toggle.

## 5. Conformance Requirements

- **`REQ-EXT-01` Lens sandbox isolation:** A malicious WASM Lens attempting filesystem access, network sockets, unbounded memory (> 32 MiB), or infinite loops (> 16ms fuel budget per render frame) MUST be terminated safely by the host without crashing or stalling the client.
- **`REQ-EXT-02` Label signature verification:** Clients MUST reject any `SignedLabel` whose signature does not verify against `labeler` or whose `expires_at_ms` has passed.
- **`REQ-EXT-03` SSRF defense in Hub Link Handlers:** Hub-side unfurlers MUST block loopback, RFC 1918, link-local, CGNAT, and cloud metadata IP ranges (post-DNS resolution, resisting DNS rebinding) and enforce strict response size & redirect caps.
- **`REQ-EXT-04` E2EE link privacy:** Posting a URL in an E2EE room MUST trigger zero outbound HTTP requests from the Hub.
