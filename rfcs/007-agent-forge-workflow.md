# RFC 007: Agent-Contributable Forge Workflow & Conformance Harness

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000

## 1. Goal: High-Signal Human + Agent Open Source (Zero Slop)

Passband is designed so regular people can empower their own coding agents to claim issues, implement features, or fork and run custom builds — **without drowning maintainers in unverified AI slop PRs**.

The core mechanism is **Spec-First, Harness-Gated Development**:
1. Every module boundary is defined by an RFC (`rfcs/`) and a typed Rust interface.
2. Every issue in the forge is a bounded, self-contained **Job Ticket** referencing exact RFC requirement IDs (`REQ-DAG-01`, `REQ-CRY-03`, etc.), files in scope, and explicit machine-verifiable acceptance commands.
3. CI enforces strict gates automatically before human review: formatting, clippy (`-D warnings`), full unit + integration tests, **DAG naming invariant sweep**, **wire compatibility golden vectors**, **RFC spec coverage** (`tracey query validate`), binary/bundle size budgets, and zero-unsafe / license-header checks.
   - **In `.github/workflows/ci.yml` today:** `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace` against PostgreSQL, the conformance job that runs the DAG sweep (the sweep itself lands with M1-03), the license boundary (`scripts/check-licenses.sh`), and the `spec-coverage` job that installs the pinned `tracey` release and runs `tracey query validate`. Zero-unsafe is enforced by the compiler through the workspace lint `unsafe_code = "forbid"`.
   - **Planned:** golden vectors (M1-01), size budgets, SPDX license-header checks, and `cargo deny` license and advisory checks. `check-licenses.sh` matches copyleft *names* in manifests and cannot see a dependency's actual license, so once crates take third-party dependencies, `cargo deny check licenses` with an allowlist is what actually enforces the boundary.
4. Opinionated personal tweaks (themes, dense layouts, custom unfurlers, custom moderation policies) are routed into **Lenses, Labelers, and Link Handlers** rather than bloating core PRs.

## 2. Issue Anatomy (What Makes an Issue "Agent-Claimable")

Every claimable issue uses `.github/ISSUE_TEMPLATE/agent-job.yml` and MUST include:
- **RFC Anchor:** Exact RFC section(s) and `REQ-*` IDs satisfied.
- **Crate / App Scope:** Exact directory boundary (e.g., `crates/passband-dag/` only).
- **Dependencies:** Prerequisite issues recorded with GitHub's native **blocked by** dependencies (the sidebar section, not prose in the body). A job with open blockers carries the `blocked` label and cannot be claimed. When the last tracked blocker closes, `.github/workflows/auto-unblock.yml` removes `blocked`, adds `agent-ready`, and comments on the issue. An issue labelled `blocked` by hand with no tracked dependencies is left alone, so a human can hold work back without it being opened automatically.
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
- **DAG Invariant Fuzzer (`dag_sweep`):** Exhaustively enumerates operation sequences over `{Post, Name, Move, Rename, Unname}`, checking `REQ-DAG-01..04` after every step and `REQ-DAG-06..08` wherever they apply (RFC 001 `REQ-DAG-05`), at depth 5 in PR CI and depth 6 nightly. "Exhaustive" means exhaustive over a bounded parameter domain that the harness documents (maximum graph size, candidate `tops` sets, destination topics, a small slug alphabet). Anything larger is sampled with a seeded RNG (`PASSBAND_SWEEP_SEED`), so every failure replays.
- **CBOR Wire Golden Vectors (`wire_vectors`):** Committed canonical CBOR hex vectors ensuring cross-version and cross-client (Swift/Kotlin/WASM/Rust) byte-for-byte determinism (`REQ-WIRE-01`, `REQ-WIRE-02`; RFC 003 §6).
- **Crypto Roundtrip Harness (`crypto_suite`):** Verifies signatures (including the Ed25519 edge-case vectors of `REQ-CRY-07`), OpenMLS X-Wing group lifecycle, history catch-up bundle tamper rejection, and M-of-N Steward governance checks.
- **Link Budget Simulator (`link_budget`):** Integration harness asserting payload sizes and sync completion times under the `REQ-SYN-03` profile (1 Mbps down / 512 kbps up / 150 ms RTT / 2% loss), recording which congestion controller ran.

## 5. RFC Lifecycle

- **Status:** `Draft` → `Accepted` (the contract M1 jobs build against) → `Implemented` (every `REQ-*` has a conformance test). All RFCs are `Draft` today.
- **Stable IDs:** `REQ-*` and `OQ-*` identifiers are never renumbered or reused, because issues, tests, and PRs cite them. A dropped requirement is marked *withdrawn*, not deleted.
- **Changes:** Amendments start as an `rfc-proposal` issue and land as a PR that touches only `rfcs/` (plus doc cross-references). Resolving an `OQ-*` moves the answer into the normative text and leaves a one-line pointer behind.
- **Wire freeze:** Once a golden vector is committed, changing the encoding it pins needs a protocol version bump, not an edit.

### 5.1 Traceability with `tracey`

Every normative requirement in `rfcs/001`–`006` carries a `tracey` marker directly above its human-readable bullet:

```markdown
> r[req-dag-01]
> - **`REQ-DAG-01` Single-home partition:** Every reachable node has exactly one home; no node is owned by zero or >1 topics.
```

The marker id is the `REQ-*` code lowercased (`REQ-DAG-01` → `req-dag-01`). The human-readable id stays in the text, so issues, PRs, and tests keep citing `REQ-DAG-01` while the tool sees a stable lowercase key. The `r` prefix is defined by the markers themselves; tracey infers it from the spec files, and `.config/tracey/config.styx` deliberately has no `prefix` field (v1.4.0 treats that field as a config error).

Code cites the same id from a comment. **Only cite what the code actually does:**

| Verb | Use it when |
| --- | --- |
| `r[impl req-dag-01]` | This function/type implements the requirement. |
| `r[verify req-dag-01]` | This test proves the requirement. |
| `r[related req-dag-01]` | The link is real (shared constants, one half of the rule) but coverage is not claimed. |

For example, `crates/passband-conformance/src/lib.rs` has `r[impl req-dag-01]` above `check_single_home` and `r[verify req-dag-01]` above the tests that exercise it. A requirement whose implementation is still a stub gets `related`, never `impl` — `tracey query status` is only worth reading if it does not overstate coverage.

**Versioning on spec edits.** Requirement bodies carry a version suffix (`r[req-dag-01+2]`) and code references carry the version they were reviewed against. Raising the spec version without touching code makes those references *stale*, and `tracey query validate` fails. The workflow for an RFC text change is:

```shell
git add rfcs/001-dag-and-naming.md
tracey pre-commit          # fails: "rule `req-dag-01` body changed but version was not bumped"
tracey bump                # bumps every changed rule to +N and re-stages the file
tracey query stale         # lists code references still pointing at the old version
# re-read each flagged reference, update code or reference, then:
tracey query validate
```

`tracey bump` only bumps files; it does not decide whether the code still matches. Reviewing the stale list and updating the `r[impl ...]`/`r[verify ...]` references is the actual work.

**Commands every contributor can run:**

| Command | Meaning |
| --- | --- |
| `tracey query validate` | Broken references, stale references, duplicate ids. Non-zero exit fails CI. |
| `tracey query status` | Per-implementation coverage summary. CI writes this into the job summary. |
| `tracey query uncovered` | Requirements with no `impl` reference. |
| `tracey query untested` | Requirements with `impl` but no `verify`. |
| `tracey query stale` | Code references pointing at an older rule version. |
| `tracey query unmapped` | Source tree with the percentage of code units that cite no requirement. |
| `tracey bump` / `tracey pre-commit` | Bump changed rules / refuse to commit spec edits without a bump. |

`scripts/install-tracey.sh` installs the pinned `v1.4.0` release with a SHA-256 check and prints the binary path; `eval "$(scripts/install-tracey.sh --export)"` puts it on `PATH`. `scripts/check-all.sh` runs `tracey query validate` when the binary is present and prints an install hint when it is not, so the local gate never blocks a contributor who has not installed it — CI's `spec-coverage` job is the enforcing gate.

## 6. Issue Dependency Automation

Job tickets declare prerequisites with GitHub's native **blocked by** dependencies. Prose like "Depends on #12" is not queryable, so it is not read by any automation.

- A ticket with open blockers carries `blocked` and is not claimable.
- `.github/workflows/auto-unblock.yml` runs when an issue closes (and on `workflow_dispatch`). It lists open issues labelled `blocked`, reads `issue_dependencies_summary.blocked_by` and `total_blocked_by` from the REST API, and, when `blocked_by == 0` while `total_blocked_by > 0`, removes `blocked`, adds `agent-ready`, and posts a short comment.
- The `total_blocked_by > 0` guard is what keeps a manually-blocked ticket blocked: a human applying `blocked` to an issue with no tracked dependencies would otherwise be silently overridden.

