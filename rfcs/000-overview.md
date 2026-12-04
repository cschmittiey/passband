# RFC 000: Passband Architecture Overview

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Target:** Milestone 1 & Milestone 2 Blueprint

## 1. Problem Statement

Technical and niche communities are trapped between two broken worlds:

1. **Megacorp chat silos (Discord, Telegram, Slack):** Fast and polished, but rent-seeking, un-forkable, hostile to data portability, increasingly paywalled, and structurally terrible at preserving knowledge. Brilliant debugging threads evaporate into scrollback; users invent bizarre rituals (`fxtwitter`, `8mb.video`, 1-person note servers, five fragile bots) just to work around platform hostility.
2. **Open-source federated clones (Matrix, ActivityPub forums, 300 Discord clones):** Either painfully slow on poor links, burdened by E2EE failure modes in large public groups that make nobody turn it on, visually clunky, or devoid of real content discovery beyond raw chronological lists and follower counts.

**Passband** bridges real-time chat and durable forum/board communities into one fast, resilient, native-first, agent-native system.

## 2. Core Design Principles

1. **Kill the workarounds.** Wherever users have invented workarounds to fight existing chat apps (`fxtwitter`/`vxtwitter` link rewriting, `8mb.video` compression sites, pastebin workarounds for character limits, solo servers for notes, bot sprawl for starboards/modlogs), Passband makes the clean behavior native or cleanly pluggable.
2. **1 Mbps cell link first.** Speed and reliability on degraded mobile links are load-bearing architectural constraints, not post-hoc optimizations. Local SQLite + FTS5 cache, optimistic writes, compact binary CBOR framing over QUIC/WebTransport, progressive thumbhash media, and simulcast voice/screen-share are mandatory.
3. **One DAG, many lenses.** Do not force communities to choose permanently between symmetrical high-speed chat and asymmetrical longform boards. Every message and post is a node in the same content-addressed, author-signed Merkle DAG (inspired by `mux`). A room simply selects a default presentation lens (`Stream`, `Topic-Stream`, or `Board`), and threads can be carved, moved, merged, or crystallized into durable board posts after the fact without mutating history.
4. **Honest cryptography.** Hybrid post-quantum transport (`X25519MLKEM768`) and author-signed content apply everywhere. True E2EE (OpenMLS with X-Wing `ML-KEM-768 + X25519`) protects DMs and private invite-only groups. Large public communities and discoverable boards are explicitly signed non-E2EE so instant history, fast search, cached unfurling, and algorithmic discovery work at Telegram speed.
5. **Multiplayer realtime Usenet resilience.** Communities are cryptographic roots governed by an M-of-N Steward keyset, not hostage to one server. Rooms run on a fast active Hub for single-hop latency while Mirror Hubs asynchronously replicate signed DAG packs in the background for failover and clean forkability.
6. **Panic!-grade native craft.** Official desktop and mobile clients share one Rust core (`UniFFI`) beneath genuine native UI shells (macOS/iOS SwiftUI + AppKit/UIKit, Android Kotlin + Jetpack Compose). Even sandboxed WASM Lenses render through a declarative native UI tree so community extensions feel native.
7. **Agents as equal citizens, not bolted-on bots.** Agents hold first-class cryptographic identities, scoped capabilities, layered prompts, and protocol-native `Proposal` actions shared with humans.
8. **Spec-driven, agent-contributable repository.** Every subsystem is governed by an RFC, a wire/storage contract, and a machine-verifiable conformance/invariant harness so both humans and coding agents can claim issues and ship high-signal PRs without flooding the repo with slop.

## 3. System Topology

```text
+-------------------------------------------------------------------------+
|                            NATIVE CLIENTS                               |
|  macOS/iOS (Swift)  |  Android (Kotlin/Compose)  |  Web Reader (WASM)   |
|  Declarative Native Lens Renderer  |  CallKit / Telecom  |  Keybindings |
+------------------------------------+------------------------------------+
                                     | UniFFI / wasm-bindgen
+------------------------------------v------------------------------------+
|                         passband-core (Rust)                            |
|  SQLite+FTS5 Cache | DAG Engine | OpenMLS (X-Wing) | QUIC/WS Delta Sync |
|  Thumbhash & Media | Local Reranker | LiveKit SDK  | WASM Sandbox Host  |
+-------------------+---------------------------+-------------------------+
                    | QUIC/WebTransport (CBOR)  | WebRTC (SRTP + SFrame)
                    | + Hybrid PQC TLS 1.3      |
       +------------v-------------+    +--------v-------------------------+
       |   Active Community Hub   |    |        LiveKit SFU Node          |
       |   (passband-hub, Rust)   |    |  Voice / Video / Screen Share    |
       |   PostgreSQL (CNPG)      |    |  Simulcast + SFrame E2EE         |
       |   S3/Blob Media Store    |    +----------------------------------+
       +------+------------+------+
              |            |
   Signed DAG |            | Public Signed Event Firehose
   Pack Sync  |            |
       +------v------+  +--v----------------------------------------------+
       | Mirror Hubs |  |  Pluggable Open Ecosystem                       |
       | (Failover & |  |  - Discovery Recommenders (embeddings + CF)      |
       |  Forking)   |  |  - Moderation / Anti-Slop Labelers              |
       +-------------+  |  - Agent Bridges (MCP / OAuth / API-Key)        |
                        +-------------------------------------------------+
```

## 4. Workspace & Repository Layout

```text
passband/
  rfcs/                          # Authoritative protocol & architecture RFCs (Apache-2.0 OR MIT)
  crates/
    passband-proto/              # Wire frames, CBOR codecs, IDs, errors (Apache-2.0 OR MIT)
    passband-dag/                # Pure DAG, single-home partition, Name/Move/Rename/Unname, liveness (Apache-2.0 OR MIT)
    passband-crypto/             # Identities, signatures, X-Wing OpenMLS wrapper, history bundles (Apache-2.0 OR MIT)
    passband-core/               # Client engine: SQLite+FTS5, delta sync, media, UniFFI bindings (Apache-2.0 OR MIT)
    passband-hub/                # Authoritative Hub server + Postgres storage + Mirror sync (AGPL-3.0)
    passband-conformance/        # Invariant sweep fuzzer, wire compat vectors, 1mbps link simulator (Apache-2.0 OR MIT)
    passband-sdk-lens/           # Sandboxed WASM Lens & Labeler SDK + declarative UI schema (Apache-2.0 OR MIT)
    passband-sdk-handler/        # Pluggable Link Handler / Unfurler SDK (Apache-2.0 OR MIT)
  apps/
    macos/                       # Native macOS app (SwiftUI + AppKit) (AGPL-3.0)
    ios/                         # Native iOS/iPadOS app (SwiftUI + UIKit) (AGPL-3.0)
    android/                     # Native Android app (Kotlin + Jetpack Compose) (AGPL-3.0)
    web/                         # Thin WASM web viewer for public links & invites (AGPL-3.0)
  scripts/                       # Portable bash scripts (#!/usr/bin/env bash, set -euo pipefail)
```

## 5. Licensing Model

Passband uses a clean, zero-CLA dual-boundary license strategy:

- **Protocol RFCs, SDKs, `passband-proto`, `passband-dag`, `passband-crypto`, `passband-core`, `passband-conformance`, `passband-sdk-*`:** Dual-licensed under **Apache-2.0 OR MIT**. Anyone may build third-party clients, Lenses, Labelers, Link Handlers, or agent bridges freely.
- **Official Hub Server (`passband-hub`) and Official Apps (`apps/*`):** Licensed under **AGPL-3.0-only**. Any modified network-facing Hub must serve its corresponding source (following `mux`'s embedded `/source.git` pattern). No BSL, no source-available gimmicks, no CLA barrier.

## 6. Milestone Boundary

### Milestone 1 (Dogfoodable Vertical Slice)
- Complete RFC suite (`000`–`007`) and conformance test harness (`passband-conformance`) including exhaustive DAG naming invariant sweep.
- `passband-proto`, `passband-dag`, `passband-crypto` (identities, signatures, X-Wing OpenMLS DMs & private groups, verifiable history catch-up bundles).
- `passband-hub` backed by PostgreSQL (CNPG-ready migrations) supporting `Post`, `Name`, `Move`, `Rename`, `Unname`, `Preview`, `Crystallize`, Stream + Board lenses, binary QUIC/WebTransport + WS delta sync, and self-served `/source.git`.
- `passband-core` with local SQLite + FTS5 cache, optimistic writes, UniFFI bridge, and pluggable Link Handlers (OpenGraph/oEmbed + domain extractors).
- Protocol-native Agent Principals, layered prompts, `Proposal` frames, and a thin MCP/API bridge.
- Native macOS Swift app (`apps/macos`) implementing HIG-clean Stream, Board, DAG rail, after-the-fact carving, Saved Vault, and E2EE DMs; plus a thin WASM web viewer (`apps/web`) for viewing shared public boards/posts.

### Milestone 2 (Full Platform)
- LiveKit SFU voice, video, and screen sharing with simulcast, SFrame E2EE, and pluggable `AudioProcessor` (DeepFilterNet3 + RNNoise fallback).
- Native iOS (`apps/ios`) and Android (`apps/android`) apps sharing `passband-core`.
- Mirror Hub replication, automatic client failover, and M-of-N Steward community key rotation / clean community forking.
- Pluggable Discovery Recommender service + on-device local reranker + opt-in LDP feedback.
- Full sandboxed WASM Lens & Labeler runtime with declarative native UI tree rendering and Zoomable Community Home.

### Explicitly Out of Scope (Pre-M2)
- Native Linux and Windows desktop shells (scheduled post-M2 once protocol and UniFFI surface stabilize).
- Pure serverless P2P mode without Hubs.
- Building a custom WebRTC SFU or a custom LLM agent runtime from scratch.
