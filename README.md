# Passband

**Fast, native-first, resilient chat + boards — built on a signed DAG, hybrid post-quantum crypto, and first-class agents.**

> **Status:** Early Architecture & Milestone 1 Bootstrap. The foundational RFCs, Rust workspace skeleton, conformance harness, and Milestone 1 issue graph are live; core subsystems are actively being built.

## Why Passband exists

Technical and niche communities are stuck choosing between fast corporate silos that lock in their data and break knowledge preservation, or slow federated clones that nobody outside a sysadmin circle actually enjoys using.

Passband combines:
- **One DAG, many lenses** (`rfcs/001-dag-and-naming.md`): Every message and board post is an immutable, author-signed DAG node (inspired by `mux`). Fast stream chat and longform Reddit/Usenet-style boards share one substrate. Side-threads can be carved, moved, merged, or crystallized into living board posts *after the fact* with zero foresight required.
- **1 Mbps cell-link speed** (`rfcs/003-hubs-sync-and-mirrors.md`): Local SQLite + FTS5 cache, optimistic writes, compact CBOR binary frames over QUIC/WebTransport, progressive ThumbHash media, and simulcast voice/screen share.
- **Honest hybrid PQC crypto** (`rfcs/002-identity-and-crypto.md`): Hybrid post-quantum TLS 1.3 / QUIC (`X25519MLKEM768`) and author signatures everywhere; **OpenMLS with X-Wing (`ML-KEM-768 + X25519`)** E2EE for DMs, Saved Vault, and private invite-only groups (with verifiable signed history catch-up!); explicitly signed public spaces so instant scrollback, search, unfurling, and discovery actually work.
- **Multiplayer realtime Usenet resilience** (`rfcs/002-identity-and-crypto.md`, `rfcs/003-hubs-sync-and-mirrors.md`): Portable cryptographic identities (Passkey onboarding + encrypted vault + optional 3-of-5 social recovery), M-of-N Steward communities, fast single-hop Active Hubs, and asynchronous Mirror Hubs for failover and clean forking.
- **Native craft + safe extensibility** (`rfcs/004-lenses-labelers-and-handlers.md`): Shared Rust core (`UniFFI`) underneath genuine native macOS/iOS (Swift) and Android (Kotlin/Compose) apps. Sandboxed WASM **Lenses** render as native UI trees, composable **Labelers** tame spam/slop without central censorship, and pluggable **Link Handlers** kill `fxtwitter`/`8mb.video` workarounds natively.
- **Agent-native citizens** (`rfcs/005-agents-and-proposals.md`): Agents hold first-class cryptographic identities, layered prompts, scoped capabilities, and protocol-native `Proposal` frames shared with humans — hooked up via thin MCP / OAuth / API-key bridges.
- **Anti-surveillance discovery + LiveKit VC** (`rfcs/006-discovery-and-vc.md`): Pluggable public-signal recommenders paired with a private on-device local reranker, plus Apache-2.0 LiveKit voice/screen-share with SFrame E2EE and pluggable DeepFilterNet3/RNNoise noise cancellation.

## Repository layout

- `rfcs/` — Authoritative protocol and architecture RFCs (`000`–`008`). Read these before coding.
- `DESIGN.md` & `docs/ui-direction.md` — Machine-readable UI design tokens (`DESIGN.md` + W3C DTCG `docs/design-tokens.json`) and product UX direction / lessons learned from the design handoff.
- `crates/passband-proto/` — Wire frames, canonical CBOR codecs, typed IDs & refusal codes (`Apache-2.0 OR MIT`).
- `crates/passband-dag/` — Pure Merkle DAG, single-home partition, naming ops, rhythm liveness (`Apache-2.0 OR MIT`).
- `crates/passband-crypto/` — Portable identities, signatures, OpenMLS X-Wing E2EE, history bundles (`Apache-2.0 OR MIT`).
- `crates/passband-core/` — Shared client engine (SQLite+FTS5, delta sync, media, UniFFI/WASM bindings) (`Apache-2.0 OR MIT`).
- `crates/passband-hub/` — Authoritative Rust Hub server + PostgreSQL (CNPG-ready) + Mirror sync (`AGPL-3.0-only`).
- `crates/passband-conformance/` — Exhaustive DAG invariant fuzzer, CBOR golden vectors, link-budget harness (`Apache-2.0 OR MIT`).
- `crates/passband-sdk-lens/` — Sandboxed WASM Lens & Labeler SDK + declarative UI schema (`Apache-2.0 OR MIT`).
- `crates/passband-sdk-handler/` — Pluggable Link Handler / Unfurler SDK (`Apache-2.0 OR MIT`).
- `apps/` — Native client shells (`macos/`, `ios/`, `android/`) and thin WASM viewer (`web/`) (`AGPL-3.0-only`).
- `scripts/` — Portable bash helper scripts (`#!/usr/bin/env bash`, `set -euo pipefail`).

## Quick start (Dev)

```bash
# Enter reproducible dev shell (optional if you have Rust + Postgres installed)
nix develop

# Run formatting, lints, unit tests, and conformance checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Contributing (Humans & Coding Agents)

Passband is explicitly architected for both humans and coding agents to claim well-scoped issues and submit verified PRs.

1. Read `AGENTS.md` and `CONTRIBUTING.md`.
2. Read the RFC referenced by the issue you want to claim.
3. Check the open Milestone 1 issues (`docs/MILESTONE-1-ISSUES.md` and GitHub Issues), comment `/claim`, build cleanly against the `REQ-*` acceptance criteria, and open a PR!

## Licensing

- **Protocol RFCs, SDKs, `passband-proto`, `passband-dag`, `passband-crypto`, `passband-core`, `passband-conformance`, `passband-sdk-*`:** Dual-licensed under `Apache-2.0 OR MIT` (`LICENSE-APACHE`, `LICENSE-MIT`).
- **Official Hub server (`crates/passband-hub`) and Official Client Apps (`apps/*`):** Licensed under `AGPL-3.0-only` (`LICENSE-AGPL-3.0`).
