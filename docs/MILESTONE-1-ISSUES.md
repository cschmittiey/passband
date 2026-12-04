# Milestone 1 Issue Graph (Agent-Claimable Jobs)

This document maps the ordered dependency graph of Milestone 1 jobs. Each job is sized to be claimed and implemented cleanly by a human or coding agent against the RFCs in `rfcs/`.

## Dependency Graph

```text
[M1-01] passband-proto: Core IDs, Node/Frame Types, Deterministic CBOR & Golden Vectors
   |
   +--> [M1-02] passband-dag: Pure Single-Home Partition, Carve Solver, Naming Ops & Liveness
   |       |
   |       +--> [M1-03] passband-conformance: Exhaustive DAG Naming Invariant Sweep Fuzzer
   |
   +--> [M1-04] passband-crypto: Portable Identities, Signatures, Steward Threshold Governance
   |       |
   |       +--> [M1-05] passband-crypto: OpenMLS X-Wing Hybrid PQC Groups & Verifiable History Bundles
   |
   +--> [M1-06] passband-hub: PostgreSQL Schema (CNPG-ready), Migrations & Advisory-Locked DAG Store
   |       |
   |       +--> [M1-07] passband-hub: QUIC/WebTransport (Hybrid PQC) + WS Binary Delta Sync & Self-Served /source.git
   |       |
   |       +--> [M1-08] passband-hub: MLS Untrusted Delivery Service & Encrypted Blob Store (S3/Local)
   |       |
   |       +--> [M1-09] passband-hub: Agent Principals, Layered Prompts, Proposals & Modlog
   |
   +--> [M1-10] passband-core: Local SQLite + FTS5 Cache, Optimistic Outbox, Delta Sync Engine & UniFFI Bridge
   |       |
   |       +--> [M1-11] passband-sdk-handler + Link Unfurler Registry (OG/oEmbed + Domain Extractors w/ SSRF Guard)
   |       |
   |       +--> [M1-12] passband-mcp: Thin MCP Server Adapter & Quick-Prompt Agent Bridge Sidecar
   |       |
   |       +--> [M1-13] apps/macos: Native SwiftUI/AppKit Shell (Stream, Board, DAG Rail, Carving, Vault, E2EE DMs)
   |       |
   |       +--> [M1-14] apps/web: Thin WASM Public Board & Thread Reader
```

## Parallel Starting Tracks (Claimable Immediately — Zero Blockers)
1. **M1-01** (`passband-proto`) — unblocks the entire workspace.
2. **M1-06** (initial SQL migration design can start right after M1-01 lands; M1-02 and M1-04 unlock in parallel right after M1-01!).

## Acceptance Discipline
Every issue mirrors a real GitHub Issue tagged with `milestone-1`, crate area label, and `agent-ready` (once its blockers merge) or `blocked`. Contributors/agents must run the issue's acceptance commands and attach real verification output in the PR body.
