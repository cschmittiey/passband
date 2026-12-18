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
  - An LDP claim needs its parameters: the randomizer, the ε spent per report, and a per-user lifetime budget. Repeated reports of a stable interest leak it over time unless responses are memoized (RAPPOR's permanent randomized response is the standard fix). These MUST be specified before the feature ships (OQ-DSC-1).
- **Undefined inputs:** "Follows" and "Public Bookmarks" in the diagram above are not defined as wire objects anywhere yet, and publishing them creates a public social graph (OQ-DSC-2).

### 1.3 Zoomable Community Discovery (Scaling to Hundreds of Small Groups)
Inside a large community (e.g., 2 big hubs, hundreds of small topical groups, 1–2 major boards, dozens of niche boards), the **Community Home** uses the exact same rhythm + recommendation engine scoped to that `SpaceId`:
- Users' left rail stays calm (pinned rooms + active DMs + quick `Cmd+K` switcher).
- Community Home surfaces hot board posts, active voice hangouts, and rising small groups ranked by rhythm liveness and personal affinity, while quiet small groups gracefully recede into the searchable Community Map instead of turning the sidebar into a graveyard.

### Finding a place, then sharing it (informative)

Consider two readers who find a public topic through different recommenders. With the same visible history, lens and moderation choices, they should be able to follow the same exchange in the same order. Personalization helps choose the destination; it is not an input to DAG ownership or a reason to silently rearrange a shared stream.

A useful test is a newcomer with no contacts or vouches. Can they follow a hand-picked link to a quiet group, see what it is about and find it again without a recommendation? A group that meets once a month can be healthy between meetings. A vouch is neither proof of personhood nor permission to publish a relationship. This example defines no new social-graph objects and leaves OQ-DSC-2 open.

## 2. Voice, Video, and Screen Sharing (LiveKit SFU)

Passband reuses **LiveKit** (Apache-2.0 self-hostable Go WebRTC SFU) rather than inventing a custom WebRTC stack.

### 2.1 Room & Media Topology
- Any `Topic` (or dedicated Voice Room inside a Space) can host a persistent **drop-in voice/video session**.
- The Active Hub mints short-lived, capability-scoped LiveKit access tokens after verifying the principal's room membership and permissions.
  - LiveKit has no `can_publish_screen` grant. Publishing is scoped with `canPublish` plus `canPublishSources` (`camera`, `microphone`, `screen_share`, `screen_share_audio`), and receiving with `canSubscribe`. So `Capability::Speak` maps to `microphone`, video to `camera`, and screen sharing to `screen_share` + `screen_share_audio`.
  - A LiveKit token's expiry gates only the initial connection; the server keeps refreshing tokens for connected participants. Revoking membership or a capability MUST therefore also call LiveKit's server API immediately, removing the participant or updating their permissions (`REQ-VC-05`).
  - With a third-party or managed SFU, LiveKit room names and participant identities SHOULD be opaque (e.g. an HMAC under a Hub secret of `space_id`/`topic_id` and of `PrincipalId`), so the SFU operator learns no Passband identifiers.
- Hub operators may colocate a self-hosted LiveKit SFU node, point at a federated/community SFU pool, or use managed edge SFUs (with zero lock-in — just a URL + signing key in Hub config).
- **Presence:** Lightweight ephemeral voice-room participant state (who is currently hanging out, streaming screen, muted/deafened) flows over the Hub's real-time stream so users see who is in voice *before* clicking to join.

### 2.2 1 Mbps Resilience & Screen Sharing
- **Simulcast & Dynacast:** Publishers encode multi-layer video/screen-share streams (`1080p60` / `720p30` / `360p15` or crisp low-framerate text-optimized screen codec) so a listener on a 1 Mbps cellular link smoothly steps down video quality while keeping Opus audio crystal-clear (`RED` + `DTX` + `FEC` enabled) without dragging down fiber viewers.
  - LiveKit's JS and Rust client SDKs turn RED off when E2EE is enabled (check the Swift and Android SDKs too). In E2EE voice rooms, loss resilience therefore comes from Opus in-band FEC and DTX alone, and the link-budget harness should measure that configuration separately.
- **Audio + Screen Capture:** Native macOS (`ScreenCaptureKit`), iOS (`ReplayKit`), and Android (`MediaProjection`) capture application/window/display video + system audio cleanly.
- **Native Call Integration:** macOS/iOS integrate `CallKit` / `PushKit` (proper Bluetooth routing, lock-screen controls, phone-call handoff); Android integrates `Telecom` / foreground media service + PiP.
  - Since iOS 13, every PushKit VoIP push must be reported to CallKit as an incoming call right away, or iOS terminates the app and may stop delivering VoIP pushes to it. VoIP pushes are therefore only for real incoming calls. Message notifications use regular APNs alerts, with a Notification Service Extension decrypting E2EE previews on the device.

### 2.3 End-to-End Encrypted Voice & Video
- For E2EE spaces (DMs & private groups), Passband enables **WebRTC Encoded Transform / SFrame E2EE** via LiveKit's E2EE pipeline.
  - LiveKit's frame cryptor is AES-GCM with LiveKit's own IV and trailer format: SFrame-like, but not RFC 9605 wire-compatible. In this RFC, "SFrame" means frame-level E2EE keyed from MLS; RFC 9605 interop would need a custom frame cryptor.
- Media frame keys are derived directly from the room's current **OpenMLS epoch exporter secret** (`MLS-Exporter("passband-sframe-v1", room_id, 32)`), rotating automatically whenever a member joins or leaves! The LiveKit SFU routes packets and switches simulcast layers without ever possessing media decryption keys.
  - The exported secret MUST NOT serve as one shared encryption key for every sender. RFC 9605 §4.4.1 forbids multiple senders encrypting under one base key, because their independent counters can collide on nonces, which breaks AES-GCM. Derive a per-sender key, `HKDF-Expand(exported_secret, sender_leaf_index, Nk)`, install it through LiveKit's per-participant key mode, and let the key index carry the MLS epoch (modulo the key ring size) so frames in flight across a commit still decrypt (`REQ-VC-04`).
  - `room_id` here means `(space_id, topic_id)`.

### 2.4 Pluggable Open-Source Noise Cancellation (`AudioProcessor` Trait)
Because open-source speech enhancement models improve rapidly, Passband isolates noise suppression behind a clean `AudioProcessor` trait inside `passband-core`:
- **Default High-Quality Backend (Desktop & Modern Mobile):** **DeepFilterNet3** (48 kHz full-band Rust/WASM speech enhancement — eliminates mechanical keyboards, fans, and background chatter with zero proprietary licensing).
- **Low-Power / Fallback Backend:** **RNNoise** (48 kHz, ~1% CPU, 10ms latency) for battery saver mode or older hardware.
- **Model Review Cadence:** Maintainers periodically benchmark emerging open-weight real-time denoisers (e.g., GTCRN, next-gen DeepFilterNet) and ship new backends behind the same trait without touching UI or signaling code.
- **Rule:** Never chain two neural denoisers sequentially on the same audio path (causes metallic distortion). Order the chain AEC (echo cancellation) → the single active denoiser → AGC, as WebRTC's own audio processing module does (its gain controller runs after noise suppression), so AGC never amplifies noise into the denoiser.
  - While a neural `AudioProcessor` is active, disable WebRTC's built-in noise suppressor.
  - Detect OS-level voice isolation (Apple's Mic Mode, `AVCaptureDevice.activeMicrophoneMode == .voiceIsolation`) and bypass the in-app neural denoiser while it is on. The user controls that mode, and the app cannot switch it off.

## 3. Conformance Requirements

> r[req-dsc-01]
> - **`REQ-DSC-01` Public-only indexing:** Discovery Recommender ingest MUST reject any event from an E2EE `SpaceId` and MUST verify author signatures on every indexed public node.

> r[req-dsc-02]
> - **`REQ-DSC-02` Local reranker privacy:** Stage 2 on-device reranking MUST run without network capability (sandboxed, or with sockets denied), and a harness that fails on any socket opened during Stage 2 MUST pass. Inspecting captured packets cannot prove that encrypted traffic carries no bookmarks or reading history.

> r[req-vc-01]
> - **`REQ-VC-01` SFrame MLS key binding:** In an E2EE voice room, removing a participant from the MLS group MUST rotate the SFrame media key within one epoch so the removed client can no longer decode subsequent audio/video frames.

> r[req-vc-02]
> - **`REQ-VC-02` Single-denoiser invariant:** Audio pipeline configuration MUST enforce at most one active neural `AudioProcessor` stage per microphone capture stream, counting OS-level voice isolation as one.

> r[req-vc-03]
> - **`REQ-VC-03` Token scope enforcement:** A principal lacking `Capability::Speak` MUST receive a LiveKit token whose `canPublishSources` excludes `microphone` (and with `canPublish = false` if it holds no other publish capability).

> r[req-vc-04]
> - **`REQ-VC-04` Per-sender media keys:** In an E2EE room, no two senders ever encrypt under the same key; each sender's frame key is derived from the MLS exporter secret and that sender's leaf index.

> r[req-vc-05]
> - **`REQ-VC-05` Immediate revocation:** Removing a member, or their `Speak` capability, stops their published media within 5 s through LiveKit's server API, without waiting for any token to expire.

## 4. Open Questions

- **OQ-DSC-1 LDP parameters.** Choose the randomizer (e.g. RAPPOR-style permanent plus instantaneous randomized response over a public cluster dictionary), the ε per report, and the per-user lifetime budget, and say what the client does once the budget is spent.
- **OQ-DSC-2 Follows and public bookmarks.** Define them as signed records, say who can read them, and make it explicit in the UI that following or bookmarking publicly is visible to everyone, since together they form a public social graph that discovery consumes.
