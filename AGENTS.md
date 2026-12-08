# Agent & Contributor Ground Rules (`AGENTS.md`)

Read `rfcs/000-overview.md` and the specific RFC(s) referenced by your issue before modifying any code. For any UI work under `apps/*`, also read `DESIGN.md` and `docs/ui-direction.md`.

## Non-Negotiable Architecture Rules

1. **RFCs are the contract.** Never invent wire fields, refusal codes, or security behavior that contradict `rfcs/000`–`008`. If an RFC has a gap or contradiction, update the RFC in a dedicated section of your PR (or open an issue) and call it out explicitly.
2. **Single source of truth for DAG ownership.** Topic ownership (`passband_dag::ownership::resolve`) must exist in exactly one pure function called by reads, previews, carves, and startup invariant checks. Never duplicate partition logic in the hub or clients.
3. **Honest cryptography & zero plaintext leaks.**
   - Never weaken TLS (< 1.3), drop hybrid PQC negotiation, or bypass signature verification.
   - Never store plaintext message bodies, search vectors, media bytes, or shared URLs server-side for E2EE spaces.
   - Never run Hub-side Link Handlers on URLs from E2EE rooms.
4. **PostgreSQL only on the Hub.** `passband-hub` targets PostgreSQL 19 (18+ supported, CNPG-ready). Do not add a server-side SQLite backend. SQLite + FTS5 belongs strictly inside client `passband-core`.
5. **Dependencies via parameters/state.** Avoid module-level mutable globals; pass storage pools, clocks, and cryptographic providers through structs/traits so every subsystem is deterministically testable.
6. **Keep `passband-hub` lean.** Do not embed LLM provider SDKs or a custom WebRTC SFU inside `passband-hub`. Agents integrate via the standard protocol / MCP bridge; voice/video integrates via LiveKit SFU.
7. **License boundaries are strict.**
   - `rfcs/`, `crates/passband-proto`, `passband-dag`, `passband-crypto`, `passband-core`, `passband-conformance`, `passband-sdk-*`, `passband-mcp`, `passband-agent-bridge` (every crate except `passband-hub`; RFC 000 §5) are `Apache-2.0 OR MIT`. Do NOT introduce AGPL/GPL dependencies into these crates.
   - `crates/passband-hub` and `apps/*` are `AGPL-3.0-only`.

## Development & Git Conventions

- **Worktrees:** If using Git worktrees, place them inside the repo-local ignored `.worktrees/` directory — never create sibling folders next to the repo.
- **Shared build dir:** Every worktree must build into one machine-local target directory supplied by the environment as `CARGO_TARGET_DIR`. The agent host sets it for every worker; on Ellie's Mac it is `~/.cache/passband/target`. Before you build, run `cargo metadata --no-deps --format-version 1 | jq -r .target_directory`. If the path is inside your worktree, stop: the variable is missing and you would grow a private 8–17 GiB target. Concurrent worktrees doing exactly that is what filled the disk. `.cargo/config.toml`'s `target-dir = ".target"` is only the fallback for a plain checkout and CI. Cargo resolves it per worktree, so it shares nothing (#105). Never override `CARGO_TARGET_DIR` per card, and never `cargo clean` the shared directory. Cargo locks it, so parallel cards serialize on the build instead of colliding.
- **Shell scripts:** Always write portable Bash (`#!/usr/bin/env bash`, `set -euo pipefail`). Never use zsh-only syntax.
- **Human-first PR descriptions:** Every PR (especially agent-filed PRs) MUST start with a plain-English **Why this matters to humans** section at the top before any technical summary, struct names, or `REQ-*` IDs, so someone browsing the repo can immediately tell what the change does and why it exists.
- **Spec traceability:** Every normative `REQ-*` bullet in `rfcs/001`–`008` carries a `> r[req-...]` marker above it (id = the `REQ-*` code lowercased). Code cites `r[impl req-...]` where it implements, `r[verify req-...]` where a test proves it, and `r[related req-...]` where the link is real but the rule is **not** met — never put `impl` on a stub. `./scripts/check-all.sh` runs `tracey query validate` when `tracey` is on `PATH` (`eval "$(scripts/install-tracey.sh --export)"`); CI's `spec-coverage` job enforces it. Changing requirement text requires `tracey bump`, then re-reviewing everything in `tracey query stale`.
- **Issue dependencies:** Record prerequisites with GitHub's native **blocked by** dependencies, never prose-only "Depends on #N". `.github/workflows/auto-unblock.yml` swaps `blocked` -> `agent-ready` when every tracked blocker closes, and deliberately leaves manually-labeled `blocked` issues (zero tracked deps) alone.
- **Verification before PR:** Every PR must pass:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - Relevant `passband-conformance` checks for the touched crate(s).
- **Honesty:** Never fabricate passing test logs, benchmarks, or runtime results. Never silence warnings or skip failing invariant tests to get a green build.
- **Commit trailers:** Preserve attribution cleanly; when Jade contributes, include `Co-Authored-By: jade <jade@ellie.mx>`.
