# RFC 006: Algorithmic Discovery, Privacy-Preserving Reranking, and Voice/Video (LiveKit)

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 003, RFC 004

## 1. Algorithmic Discovery Without Surveillance Capitalism

Open-source platforms fail non-technical users when "discovery" means raw chronological firehoses, follower counts, or "you might know someone from your phone contacts." Megacorp platforms feel magical because they combine **semantic embeddings** with **collaborative filtering** across rich interaction graphs — and become toxic because they optimize rage-bait dwell time inside an opaque monopoly.

Passband decouples **Discovery Recommenders** from Hubs so users get genuinely uncanny content and community discovery with full transparency, swappable algorithms, and privacy.

### 1.1 Two-Stage Hybrid Architecture (Public Recommender + On-Device Reranker)

```text
Public Signed Events (Boards, Public Rooms, Follows, Public Bookmarks, Vouches)
                           |
                           v
        +-------------------------------------+
        |  Pluggable Open Recommender(s)      |  Stage 1: Candidate Generation
        |  - Semantic Embeddings (Posts/Topics)|  (Public signals + optional
        |  - Collaborative Filtering (Graph)  |   user-opted-in LDP feedback)
        |  - Composable Labeler / Vouch Filter|
        +------------------+------------------+
                           | Top-K Candidate Pool + Explainability Reasons
                           v
        +-------------------------------------+
        |  On-Device Local Reranker           |  Stage 2: Private Personalization
        |  (inside passband-core, offline-ok) |  (Private bookmarks, reading
        |  - Tiny local embeddings / affinity |   habits, muted topics, never
        |  - User-steerable sliders           |   uploaded without consent!)
        +-------------------------------------+
```

### 1.2 Signals & Anti-Rage Mechanics
- **High-signal positive public inputs:** Public board posts, deep multi-turn replies, crystallizations, public bookmarks/endorsements, follows, community memberships, and optional vouch-graph distance.
- **Explicitly NOT optimized:** Raw angry clickbait ratio or passive scroll-dwell traps.
- **Steerable transparency:** Every recommended post, topic, or community carries a structured `DiscoveryReason` (e.g., `"Semantically close to threads you bookmarked in #nix-homelab"`, `"Endorsed by 4 people in your vouch neighborhood"`) plus user-adjustable controls:
  - Swappable / blendable Recommender endpoints (like Bluesky Custom Feeds).
  - **Exploration / Serendipity dial** (familiar niche <-> adjacent weird rabbit holes).
  - **Composable Labeler filters** (strip spam/slop before ranking).
- **Optional Privacy-Preserving Feedback:** Users who want to help improve their chosen Recommender without handing over raw history may opt into **local differential privacy (LDP)** noisy cluster-interest sketches or stick purely to Stage 2 local reranking.

### 1.3 Zoomable Community Discovery (Scaling to Hundreds of Small Groups)
Inside a large community (e.g., 2 big hubs, hundreds of small topical groups, 1–2 major boards, dozens of niche boards), the **Community Home** uses the exact same rhythm + recommendation engine scoped to that `SpaceId`:
- Users' left rail stays calm (pinned rooms + active DMs + quick `Cmd+K` switcher).
- Community Home surfaces hot board posts, active voice hangouts, and rising small groups ranked by rhythm liveness and personal affinity, while quiet small groups gracefully recede into the searchable Community Map instead of turning the sidebar into a graveyard.

## 2. Voice, Video, and Screen Sharing (LiveKit SFU)

Passband reuses **LiveKit** (Apache-2.0 self-hostable Go WebRTC SFU) rather than inventing a custom WebRTC stack.

### 2.1 Room & Media Topology
- Any `Topic` (or dedicated Voice Room inside a Space) can host a persistent **drop-in voice/video session**.
- The Active Hub mints short-lived, capability-scoped LiveKit access tokens (`can_publish`, `can_subscribe`, `can_publish_screen`) after verifying the principal's room membership and permissions.
- Hub operators may colocate a self-hosted LiveKit SFU node, point at a federated/community SFU pool, or use managed edge SFUs (with zero lock-in — just a URL + signing key in Hub config).
- **Presence:** Lightweight ephemeral voice-room participant state (who is currently hanging out, streaming screen, muted/deafened) flows over the Hub's real-time stream so users see who is in voice *before* clicking to join.

### 2.2 1 Mbps Resilience & Screen Sharing
- **Simulcast & Dynacast:** Publishers encode multi-layer video/screen-share streams (`1080p60` / `720p30` / `360p15` or crisp low-framerate text-optimized screen codec) so a listener on a 1 Mbps cellular link smoothly steps down video quality while keeping Opus audio crystal-clear (`RED` + `DTX` + `FEC` enabled) without dragging down fiber viewers.
- **Audio + Screen Capture:** Native macOS (`ScreenCaptureKit`), iOS (`ReplayKit`), and Android (`MediaProjection`) capture application/window/display video + system audio cleanly.
- **Native Call Integration:** macOS/iOS integrate `CallKit` / `PushKit` (proper Bluetooth routing, lock-screen controls, phone-call handoff); Android integrates `Telecom` / foreground media service + PiP.

### 2.3 End-to-End Encrypted Voice & Video
- For E2EE spaces (DMs & private groups), Passband enables **WebRTC Encoded Transform / SFrame E2EE** via LiveKit's E2EE pipeline.
- Media frame keys are derived directly from the room's current **OpenMLS epoch exporter secret** (`MLS-Exporter("passband-sframe-v1", room_id, 32)`), rotating automatically whenever a member joins or leaves! The LiveKit SFU routes packets and switches simulcast layers without ever possessing media decryption keys.

### 2.4 Pluggable Open-Source Noise Cancellation (`AudioProcessor` Trait)
Because open-source speech enhancement models improve rapidly, Passband isolates noise suppression behind a clean `AudioProcessor` trait inside `passband-core`:
- **Default High-Quality Backend (Desktop & Modern Mobile):** **DeepFilterNet3** (48 kHz full-band Rust/WASM speech enhancement — eliminates mechanical keyboards, fans, and background chatter with zero proprietary licensing).
- **Low-Power / Fallback Backend:** **RNNoise** (48 kHz, ~1% CPU, 10ms latency) for battery saver mode or older hardware.
- **Model Review Cadence:** Maintainers periodically benchmark emerging open-weight real-time denoisers (e.g., GTCRN, next-gen DeepFilterNet) and ship new backends behind the same trait without touching UI or signaling code.
- **Rule:** Never chain two neural denoisers sequentially on the same audio path (causes metallic distortion); run WebRTC AEC (echo cancellation) + AGC cleanly ahead of a single active denoiser.

## 3. Conformance Requirements

- **`REQ-DSC-01` Public-only indexing:** Discovery Recommender ingest MUST reject any event from an E2EE `SpaceId` and MUST verify author signatures on every indexed public node.
- **`REQ-DSC-02` Local reranker privacy:** Running Stage 2 on-device reranking with network traffic captured MUST emit zero outbound packets containing user bookmarks or reading history.
- **`REQ-VC-01` SFrame MLS key binding:** In an E2EE voice room, removing a participant from the MLS group MUST rotate the SFrame media key within one epoch so the removed client can no longer decode subsequent audio/video frames.
- **`REQ-VC-02` Single-denoiser invariant:** Audio pipeline configuration MUST enforce at most one active neural `AudioProcessor` stage per microphone capture stream.
- **`REQ-VC-03` Token scope enforcement:** A principal lacking `Capability::Speak` MUST receive a LiveKit token with `can_publish = false`.
