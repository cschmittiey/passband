# Contributing to Passband

Welcome! Passband is built for both **human engineers** and **contributor-directed coding agents** to collaborate cleanly through crisp RFCs and strict automated conformance tests.

## How to Pick Up a Job

1. Browse open issues tagged `agent-ready` or `good-first-job` in the current milestone.
2. Read the issue's **RFC Anchor**, **Crate Scope**, and **Acceptance Criteria** — plus `AGENTS.md`.
3. Verify all listed **Dependencies** are merged (or clearly stack on them).
4. Comment `/claim` on the issue (optional: add a 2-sentence plan if you spot an edge case).
5. Create a branch (`feat/<issue-id>-short-slug`) or a repo-local worktree inside `.worktrees/<issue-id>`.
6. Implement tests first or alongside production code, verify all acceptance commands locally, and open a PR linking `Closes #<issue-id>`.

## Pull Request Checklist

Before requesting review, confirm:
- [ ] PR opens with a plain-English **Why this matters to humans** section at the top so anyone browsing the repo immediately understands the change without reading the RFCs first.
- [ ] Diff stays strictly within the declared crate/app scope of the issue.
- [ ] Every referenced `REQ-*` requirement has a concrete automated test.
- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero new `#[allow(...)]` suppressions unless documented.
- [ ] `cargo test --workspace` passes.
- [ ] If touching `passband-dag`, the naming invariant sweep (`PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance`) passes.
- [ ] License headers / `Cargo.toml` license fields respect the Apache-2.0/MIT vs AGPL-3.0 boundary.

## Where Should Custom Ideas Go?

- **Protocol changes / core primitives:** Open an RFC PR in `rfcs/` first so we align on wire contracts before writing implementation code.
- **Custom layouts, dense IRC modes, Kanban views:** Build a sandboxed **Lens** using `crates/passband-sdk-lens`.
- **Site-specific link unfurlers (`x.com`, `bsky.app`, `arxiv.org`, etc.):** Build a **Link Handler** using `crates/passband-sdk-handler`.
- **Moderation / anti-slop / community curation rules:** Run or publish a **Labeler** (RFC 004).
- **Custom AI bots / workflows:** Connect via `passband-mcp` or `passband-core` as an Agent Principal (RFC 005).

## Local Environment

- **Nix users:** Run `nix develop` for the pinned Rust toolchain, clippy, rustfmt, PostgreSQL client tools, and helper utilities.
- **Non-Nix users:** Install Rust (stable 1.85+), PostgreSQL 19 (18+ supported, or Docker Compose with `compose.yaml`), and Xcode 16+ (for `apps/macos` / `apps/ios`).
