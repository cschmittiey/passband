# RFC 007: Agent-Contributable Forge Workflow & Conformance Harness

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000

## 1. Goal: High-Signal Human + Agent Open Source (Zero Slop)

Passband is designed so regular people can empower their own coding agents to claim issues, implement features, or fork and run custom builds — **without drowning maintainers in unverified AI slop PRs**.

The core mechanism is **Spec-First, Harness-Gated Development**:
1. Every module boundary is defined by an RFC (`rfcs/`) and a typed Rust interface.
2. Every issue in the forge is a bounded, self-contained **Job Ticket** referencing exact RFC requirement IDs (`REQ-DAG-01`, `REQ-CRY-03`, etc.), files in scope, and explicit machine-verifiable acceptance commands.
3. CI enforces strict gates automatically before human review: formatting, clippy (`-D warnings`), full unit + integration tests, **DAG naming invariant sweep**, **wire compatibility golden vectors**, binary/bundle size budgets, and zero-unsafe / license-header checks.
4. Opinionated personal tweaks (themes, dense layouts, custom unfurlers, custom moderation policies) are routed into **Lenses, Labelers, and Link Handlers** rather than bloating core PRs.

## 2. Issue Anatomy (What Makes an Issue "Agent-Claimable")

Every claimable issue uses `.github/ISSUE_TEMPLATE/agent-job.yml` and MUST include:
- **RFC Anchor:** Exact RFC section(s) and `REQ-*` IDs satisfied.
- **Crate / App Scope:** Exact directory boundary (e.g., `crates/passband-dag/` only).
- **Dependencies:** Prerequisite issue numbers (cannot be claimed until blockers merge, or marked `blocked`).
- **Contract / Interface:** Exact public types, traits, or wire frames expected.
- **Acceptance Criteria:** Concrete runnable commands (e.g., `cargo test -p passband-dag`, `PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance`).
- **Out of Scope:** Explicit list of things the contributor/agent must NOT touch in this PR.

## 3. Claiming & Review Protocol

1. **Claiming:** Comment `/claim` (or assign via issue workflow) with a short plan if any edge case is ambiguous; if an RFC ambiguity exists, open a discussion / question BEFORE writing code.
2. **Isolation:** Use a fresh Git branch (or repo-local ignored `.worktrees/`). Keep diffs tightly scoped to the issue's declared crate(s).
3. **Human-Readable Framing:** Every PR (and RFC PR) MUST open with a plain-English **Why this matters to humans** section at the top — 2–4 sentences explaining what user/operator/contributor problem this solves without leading with struct names or `REQ-*` jargon — so humans browsing the repository can immediately understand what a PR does and why it exists.
4. **Verification:** PRs MUST include real test coverage written against the `REQ-*` contract and pass every CI gate cleanly. PR descriptions must state which exact `REQ-*` IDs are verified and what commands ran.
5. **Honesty Rule:** Never stub out a security check, silence a compiler/clippy warning with `#[allow(...)]` without justification, bypass a conformance invariant, or fabricate benchmark/test output.

## 4. `passband-conformance` Suite

`crates/passband-conformance` is the authoritative oracle for the entire project:
- **DAG Invariant Fuzzer (`dag_sweep`):** Exhaustively enumerates operation sequences over `{Post, Name, Move, Rename, Unname}` checking `REQ-DAG-01..07` after every step (depth 5 in PR CI, depth 6 nightly).
- **CBOR Wire Golden Vectors (`wire_vectors`):** Committed canonical CBOR hex vectors ensuring cross-version and cross-client (Swift/Kotlin/WASM/Rust) byte-for-byte determinism.
- **Crypto Roundtrip Harness (`crypto_suite`):** Verifies signatures, OpenMLS X-Wing group lifecycle, history catch-up bundle tamper rejection, and M-of-N Steward governance checks.
- **Link Budget Simulator (`link_budget`):** Integration harness asserting payload sizes and sync completion times under simulated 1 Mbps / 150ms RTT / 2% loss conditions.
