# RFC 008: Space Visibility, Onboarding & Reader Mode, Safety, Push, Presence, and Interop

- **Status:** Draft (Foundational — primarily Milestone 2 unless noted)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002, RFC 003, RFC 004, RFC 005, RFC 006

## 1. Purpose

RFCs 001–007 define Passband's core DAG, cryptography, Hub sync, extensibility, agents, and voice/discovery engines. This RFC specifies the surrounding product and operational primitives required for real communities and non-technical users to adopt Passband safely at scale without bolt-on workarounds:

1. Three-tier Space visibility (adding **Unlisted / Auth-Gated** communities between E2EE and Public).
2. **Multi-Identity Isolation** and **Cross-Space / Cross-Hub Reposting (`CrossPostRef`)**.
3. **Zero-Account Passive Reader Mode**, **Passkey-First Onboarding**, **Starter Packs**, and **Aggregator Spaces**.
4. **Multi-Device Personal State Sync** inside the E2EE Saved Vault.
5. **Zero-Knowledge Mobile Push Notifications** (APNs Push Relay + Android UnifiedPush).
6. **Anti-Raid Admission, Knock-to-Join, Personal Safety, and Multi-Target Reporting**.
7. **Ephemeral Presence Lane** (typing, status, live viewers — never persisted).
8. **Blob Economics & S3/R2 Lifecycle**, plus **Chat Archive Importers & Matrix Bridging**.

---

## 2. Three-Tier Space Visibility

A binary split between E2EE small groups and globally public boards leaves mid-to-large private communities (e.g., a 500-member marginalized community or hackerspace) with nowhere to live. Every `Space` declares one of three visibility tiers in its signed Genesis Governance node:

| Tier | Confidentiality | Search & Hub Unfurling | Public Firehose / Discovery | Anonymous Guest Read |
| --- | --- | --- | --- | --- |
| `E2eePrivate` | **OpenMLS X-Wing + per-sender SFrame** (soft cap ~256 members / 1024 devices) | Client-only | **NEVER** | **NEVER** |
| `UnlistedAuthGated` | Transport PQC + signed DAG (Non-E2EE); Hub enforces strict membership ACL | Hub Postgres FTS (members only, `REQ-ECO-09`) + Hub Link Handlers | **NEVER** (excluded from Recommenders & public firehose) | **NEVER** |
| `PublicSigned` | Transport PQC + signed DAG (Non-E2EE) | Hub Postgres FTS + Hub Link Handlers | **Yes** (emits signed public firehose) | **Yes** |

- **Isolation rule (`REQ-ECO-01`):** A Hub MUST NOT emit events from `UnlistedAuthGated` or `E2eePrivate` spaces onto any public firehose or Recommender ingest stream, and MUST refuse unauthenticated (`Guest`) reads on those spaces.
- Mirror Hubs replicating an `UnlistedAuthGated` Space MUST enforce the same membership ACL and MUST NOT expose its DAG Packs or search index publicly.
- **Member-scoped Hub search (`REQ-ECO-09`):** An `UnlistedAuthGated` Space keeps its `search_tsv` vectors on the same `dag_nodes` rows as a `PublicSigned` Space (RFC 003 §3.1). The boundary is who may query them, not where they are stored: the Hub already holds the plaintext payload, so a separate index would protect nothing. Every Hub search is limited, before ranking, to the Spaces the caller may read: `PublicSigned` Spaces, plus `UnlistedAuthGated` Spaces of which the authenticated caller is a current member. A `Guest` or non-member search that names an `UnlistedAuthGated` Space is refused exactly as a read of that Space would be, whether or not anything matches. A search across several Spaces silently leaves out the ones the caller cannot read. Mirror Hubs apply the same rule, and unlisted search results never feed the public firehose or Recommenders (`REQ-ECO-01`).
- **Search after a visibility change:** Every governance node carries `visibility`, but whether a later node may change it is still open (OQ-ECO-3). Until that is settled, a Hub decides whether a Space is searchable from its newest verified governance head. If that head sets `E2eePrivate`, the Hub MUST set `search_tsv = NULL` on every `dag_nodes` row of the Space in the same transaction that applies the head, so `REQ-CRY-06` still holds.

---

## 3. Multi-Identity Isolation & Cross-Space Reposting

### 3.1 Multiple Hubs & Multiple Identities Simultaneously
- **Multi-Hub:** `passband-core` maintains one multiplexed QUIC/WebTransport (or TCP WS fallback) connection per distinct Active Hub URL, tracking per-Space cursors simultaneously. Users never "switch servers."
- **Multi-Identity (`REQ-ECO-02`):** `passband-core` supports multiple independent `PrincipalId`s in one client (e.g., main, work, pseudonymous alt), with an explicit per-Space default identity binding and a visible composer identity badge so users never post under the wrong identity by accident.
- **Connection & storage isolation:** If two local identities connect to the **same** Hub, `passband-core` MUST use separate transport connections, separate TLS resumption tickets, separate `Hello` handshakes, and isolated local SQLite/MLS namespaces so the Hub cannot correlate them over a shared socket. Optional per-identity proxy/VPN routing MAY be configured for IP-level separation.

### 3.2 Cross-Space / Cross-Hub Reposting (`CrossPostRef`)
Because DAG `parents` MUST stay within one `SpaceId` (RFC 001 §2.5), quoting or reposting a message across Spaces, Hubs, or Identities uses an optional `cross_posts: Vec<CrossPostRef>` field inside `NodePayload` (`Message` and `Post` — additive inside the detached payload, leaving `Node` envelope keys `0..11` unchanged):

```rust
pub struct CrossPostRef {
    pub source_space_id: SpaceId,
    pub source_node_id: NodeId,
    pub source_hub_hint: Option<String>,
    pub embedded_snapshot: Option<WireNode>, // Optional self-verifying signed snapshot
}
```

- **Public -> Public:** Carrying `embedded_snapshot` lets readers on another Hub verify the original author's ZIP-215 signature directly (defeating doctored screenshots) and still render the quote if the source Hub later goes offline. When the source Hub is reachable, clients offer jump-to-source and honor subsequent redactions/purges.
- **E2EE / Unlisted -> Public boundary (`REQ-ECO-03`):** Clients MUST NOT populate `CrossPostRef` with `source_space_id` or a transferable signed `embedded_snapshot` when copying/forwarding out of an `E2eePrivate` or `UnlistedAuthGated` space into a `PublicSigned` space by default. Instead, the client displays a clear *"Leaving private space"* warning and creates an unlinked copy unless the user explicitly opts in and the source space policy allows transferable quotes. Cross-Hub media copies re-upload blobs by BLAKE3 hash to the destination Hub seamlessly.

---

## 4. Zero-Account Reader Mode, Passkey Onboarding, & Starter Packs

Adoption follows the 90-9-1 curve: readers become posters. Passband MUST be genuinely useful on day one before a user joins a private server or creates an account.

### 4.1 Anonymous Read-Only Guest Sync & Granular Subscriptions
At the Hub layer, Guest Reader Mode creates **no pseudo-account or server-side tracking cookie** — it simply allows unauthenticated reads of `PublicSigned` Spaces while `passband-core` delivers full local-first Reader UX (offline SQLite + FTS5 cache, read watermarks, local bookmarks, folders, subscribed Labelers/Lenses, and private on-device Stage 2 reranking) before a user ever creates a `PrincipalId`.

To protect small self-hosted Hubs from viral traffic spikes (e.g., a board post hitting the front page of Hacker News with 50,000 casual visitors), unauthenticated public reads split cleanly into **two tiers** (`REQ-ECO-04`):
1. **Tier 1 — Stateless CDN-Cacheable HTTP `GET` Reads:** Hubs expose read-only HTTP endpoints for `PublicSigned` board indexes, thread snapshots, content-addressed `WireNode`s, DAG Packs, and blobs with proper HTTP cache headers (`ETag`, short `Cache-Control` on live board indexes, `immutable` on content-addressed nodes/blobs). Casual `apps/web` link clicks, crawlers, and traffic spikes absorb cleanly at the CDN/reverse-proxy edge at near-zero Hub cost.
2. **Tier 2 — Live `Hello::Guest` Delta Stream:** Native clients and active web readers may open an unauthenticated read-only `Hello::Guest` QUIC/WebTransport/WS stream (subject to per-IP rate limits and optional adaptive PoW) for live real-time updates. Hubs MAY cap concurrent guest streams and shed excess guests cleanly (`GuestStreamShed { retry_after_s }`), instructing clients to fall back automatically to polling Tier 1 CDN-cached snapshots without dropping read access.

- **Zero-Loss Passkey-First Lazy Signup:** Prompt for 10-second Passkey identity creation ("Passkey Passband", RFC 002 §2.2) only when the user first takes a stateful action (reply, react, vote, DM, join an `UnlistedAuthGated`/`E2eePrivate` space, or enable cross-device Vault sync). Creating a `PrincipalId` seamlessly promotes all local guest subscriptions, read watermarks, bookmarks, and Labeler/Lens settings into the user's new E2EE Saved Vault (§5) with zero starting over.
- **Granular Subscriptions:** Users MAY subscribe to individual **Boards**, **Topics**, or **Principals** across arbitrary Hubs in a top-level **Reader / Discover** surface without joining the enclosing Space's full chat sidebar.
- **Aggregator Spaces & Cross-Board URL Discussion:** External feeds (RSS/Atom, Hacker News, Lobsters, arXiv, release feeds) run cleanly as **Agent Principals** posting native `NodeKind::Post` items into public Board Spaces. Optional Recommender/Indexer endpoints MAY index `canonical_url` across public boards so any shared link surfaces active discussions elsewhere in the network.

### 4.2 Onboarding Links ("Passband Starter Packs")
Any user or community can mint a shareable, signed **Starter Pack** (`passband://pack/...` or HTTPS link handled by `apps/web`):
- Bundles a curated set of recommended public **Spaces / Boards**, optional scoped **Invite Tokens** for `UnlistedAuthGated` spaces, suggested **Principals** (mutuals who already joined), and optional recommended **Labelers / Lenses / Recommenders**.
- Opens immediately in Guest Reader mode with one-tap *"Follow All / Select & Join"*.
- Official clients ship a small, user-editable **Default Bootstrap List** of public Hubs, Recommenders, and Labelers (like DNS root hints — zero permanent monopoly; replaceable in one click).

---

## 5. Multi-Device Personal State Sync (Saved Vault CRDT)

To deliver Telegram-class continuity across macOS, iOS, and Android without leaking a user's social graph or reading habits to any Hub:
- Personal UX state — **read cursors / unread watermarks**, **Chat Folders**, **pinned Spaces/Boards/Topics**, **mute schedules**, **unsent drafts**, **private blocklist & mute list**, **subscribed Labelers & Recommender sliders**, and **installed Reacji/Sticker Packs** — syncs as an encrypted state op-log inside the user's single-user multi-device **Saved Vault** (`E2eePrivate` MLS group, RFC 002 §1).
- Hubs observe only opaque MLS ciphertexts for personal state sync (`REQ-ECO-05`).

---

## 6. Mobile Push Notifications (Decentralized Multi-Hub)

Because Apple APNs binds push certificates to an app's bundle ID, self-hosted Hubs cannot push directly to the App Store iOS app.

- **Android:** Native **UnifiedPush** support (plus optional FCM fallback via the Push Relay for users without a UnifiedPush distributor).
- **iOS / macOS:** A thin, stateless, open-source **Zero-Knowledge Push Relay** (`passband-push-relay`, AGPL-3.0-only, self-hostable for custom builds):
  1. Client registers an opaque `push_endpoint` + encrypted wake-up token with each Hub it cares about.
  2. When a salient event arrives (mention, DM, reply, incoming call), the Hub sends a tiny **opaque encrypted wake-up payload** (containing zero plaintext message text, sender handle, or topic slug) to the Push Relay.
  3. The Push Relay forwards the wake-up via APNs (`mutable-content: 1`); the iOS **Notification Service Extension** wakes `passband-core`, fetches the delta directly from the Hub, decrypts (if E2EE), and renders the rich local notification.
  4. VoIP PushKit pushes are reserved strictly for real incoming LiveKit calls (RFC 006 §2.2).
- **Privacy guarantee (`REQ-ECO-06`):** The Push Relay MUST NEVER receive plaintext message bodies, topic slugs, or decrypted sender identities.

---

## 7. Anti-Raid Admission, Personal Safety, & Multi-Target Reporting

Cryptographic identities are free to mint locally, so global account-age timers alone cannot stop coordinated raids. Passband layers low-friction defenses communities can dial to their needs:

### 7.1 Space Admission & Anti-Raid Controls
1. **Access Modes:** `Open`, `InviteCode` (single-use or bounded-use signed tokens), `KnockToJoin` (submitting a knock creates a native `Proposal` that a human mod or trusted agent approves with one click), or `VouchRequired` (requires a `SignedLabel` vouch from an existing member).
2. **Per-Space Join Cooldown:** Configurable read-only soak period *after joining a specific Space* (e.g., 10 minutes) before posting — blocks impulsive drive-by raids at zero battery cost.
3. **Adaptive Proof-of-Work:** Zero PoW during normal operation so 1 Mbps mobile devices stay snappy; when a Hub detects an anomalous join/post spike (or an admin toggles Raid Lockdown), the Hub requires a short hashcash/Anubis-style PoW challenge on unvouched joins/posts to raise the attacker's CPU cost.
4. **Slowmode & Quarantine:** Per-topic rate limits and new-member post-to-proposal quarantine.

### 7.2 Personal Safety & Multi-Target Reporting
- **Private Blocks & Mutes:** Stored strictly privately in the user's E2EE Saved Vault (§5) — never published to a scrapeable global blocklist. Blocking a `PrincipalId` hides their content locally while keeping DAG geometry intact (replies to a blocked node render cleanly as a collapsed *"Reply to hidden message"* anchor rather than breaking threads).
- **DM Privacy Gates:** User-configurable policy on their home Hub: `Everyone` | `SharedSpaceOnly` | `MutualsAndVouchedOnly` | `Disabled`.
- **Shareable Safety Lists = Composable Labelers:** Community-curated anti-harassment/anti-raid lists use RFC 004 `SignedLabel`s with signed reasons, expiration, retraction, and **per-user single-account overrides** (avoiding all-or-nothing mob blocklists).
- **Multi-Target Reports (`REQ-ECO-07`):** Users can report any node or principal and explicitly select which recipients receive the report (e.g., the Space's Stewards/Moderators AND/OR one or more subscribed Labelers). When reporting from an `E2eePrivate` room, the client MUST warn the user and transmit a decrypted, author-signed copy of ONLY the selected message(s) (with optional N-message context window) so the chosen recipient can verify authorship without gaining access to the rest of the E2EE room.

---

## 8. Ephemeral Presence Lane (Never Persisted)

To keep chat feeling live and multiplayer without bloating Postgres or the signed DAG:
- Hubs support an unpersisted **Ephemeral Frame Lane** carrying `Typing { topic_id }`, `Presence { Online | Idle | Dnd | Offline, custom_status }`, `ActiveViewers { topic_id, count }`, and live LiveKit voice-room rosters.
- Ephemeral frames are NEVER written to `dag_nodes` or `space_events`, NEVER signed into Layer 1, and drop freely under 1 Mbps backpressure (`REQ-ECO-08`).
- Users can disable sending typing/presence globally or per Space ("appear invisible").

---

## 9. Blob Economics, S3/R2 Storage, & Migration Interop

### 9.1 S3-Compatible Blobs & Lifecycle
- `passband-hub` supports both local disk and **S3-compatible object storage** (Cloudflare R2, MinIO, Garage, AWS S3, Wasabi) behind one `BlobStore` trait.
- Content-addressed public blobs (by BLAKE3 hash) are served with `Cache-Control: public, max-age=31536000, immutable` for cheap CDN/R2 caching.
- Operators configure per-Hub max blob size, per-principal upload quotas, and optional LRU media retention eviction (evicting old media bytes while keeping the `Node` envelope + inline ThumbHash intact!) plus automatic garbage collection of blobs with zero rows in `blob_refs`.

### 9.2 Chat Archive Importers & Matrix Bridge (External Sidecars)
- **Archive Importers (`passband-import`):** External CLI/sidecar tools converting Discord, Telegram, and Slack exports into valid Passband DAG `WireNode`s + blobs so existing communities keep their institutional history. Imported nodes preserve original timestamps (RFC 001 §2.5 allows historical `authored_at_ms`) and carry an explicit imported-provenance badge.
- **Matrix Bridge (`passband-bridge-matrix`):** External sidecar connecting over `passband-core` (zero Matrix SDK bloat inside `passband-hub`) to bridge `PublicSigned` and `UnlistedAuthGated` rooms during community migrations. Bridged puppet accounts MUST be transparently badged, and E2EE rooms MUST NOT be silently bridged without explicit room-wide consent (since bridging terminates end-to-end trust).

---

## 10. Conformance Requirements

> r[req-eco-01]
> - **`REQ-ECO-01` Unlisted space isolation:** A Hub MUST NOT emit any event from an `UnlistedAuthGated` or `E2eePrivate` space to a public firehose or Recommender stream, and MUST refuse unauthenticated `Hello::Guest` reads on those spaces.

> r[req-eco-02]
> - **`REQ-ECO-02` Multi-identity connection isolation:** When two local `PrincipalId`s in `passband-core` connect to the same Hub URL, the client MUST establish separate transport connections, separate TLS session caches, and isolated local storage namespaces.

> r[req-eco-03]
> - **`REQ-ECO-03` Private-to-public repost guard:** Forwarding or reposting a node from an `E2eePrivate` or `UnlistedAuthGated` space into a `PublicSigned` space MUST NOT include `source_space_id` or a transferable signed `embedded_snapshot` by default.

> r[req-eco-04]
> - **`REQ-ECO-04` Anonymous guest read-only enforcement:** A `Hello::Guest` session MUST be allowed to sync `PublicSigned` spaces and MUST be refused with `PermissionDenied` on any write, naming op, proposal, vote, or non-public read.

> r[req-eco-05]
> - **`REQ-ECO-05` Encrypted personal state sync:** Personal UX state (read cursors, folders, mutes, blocks, labeler subscriptions, emote packs) synced across devices via the Saved Vault MUST store zero plaintext metadata on the Hub.

> r[req-eco-06]
> - **`REQ-ECO-06` Zero-knowledge push wake-ups:** Wake-up payloads sent by Hubs to `passband-push-relay` MUST contain zero plaintext message bodies, sender handles, or topic slugs.

> r[req-eco-07]
> - **`REQ-ECO-07` Multi-target report scoping:** Submitting a report to chosen recipients (Space Stewards and/or selected Labelers) MUST deliver ONLY the user-selected target node(s) (and explicitly opted-in context) and MUST never leak unrelated room history from E2EE spaces.

> r[req-eco-08]
> - **`REQ-ECO-08` Ephemeral lane non-persistence:** Ephemeral frames (`Typing`, `Presence`, `ActiveViewers`) MUST NEVER be written to `dag_nodes` or `space_events` and MUST drop gracefully without stalling durable delta delivery.

> r[req-eco-09]
> - **`REQ-ECO-09` Member-scoped Hub search:** A Hub search MUST return hits from an `UnlistedAuthGated` Space only to an authenticated current member of that Space. A `Hello::Guest` or non-member search naming that Space MUST be refused exactly as a read of it would be, with the same response whether or not any content matches. A search across several Spaces MUST omit hits from every Space the caller cannot read. Mirror Hubs MUST enforce the same rule.

## 11. Open Questions

- **OQ-ECO-1 Push Relay federation & rate limits.** Define how official iOS builds discover/verify the default `passband-push-relay` endpoint and how Hubs authenticate to it (e.g. proof-of-delivery token issued by the client's device) to prevent relay spam.
- **OQ-ECO-2 Privacy Pass / blind-token anti-abuse.** Evaluate optional Privacy Pass (RFC 9576) issuance for Hubs wanting stronger Sybil resistance than adaptive PoW without phone numbers.
- **OQ-ECO-3 Visibility changes.** `GovernancePayload.visibility` is carried on every governance node, so a later node could move a Space to another tier. Decide whether that is allowed and what happens to existing history. Moving `PublicSigned` to `UnlistedAuthGated` cannot recall copies already sent to guests or the firehose, and moving either non-E2EE tier to `E2eePrivate` leaves earlier plaintext on the Hub. *Recommendation:* fix visibility at genesis and treat a tier change as a fork (`forked_from`). §2 already clears search vectors if a head ever sets `E2eePrivate`.
