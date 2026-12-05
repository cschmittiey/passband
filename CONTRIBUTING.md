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
- [ ] Code that implements a requirement carries `r[impl req-...]`, and the test that proves it carries `r[verify req-...]` (see [Spec Traceability](#spec-traceability-tracey)). Unimplemented or partial links use `r[related req-...]` instead — never `impl` on a stub.
- [ ] If an RFC requirement body changed, its version was bumped (`tracey bump`) and every stale code reference was re-reviewed.
- [ ] `cargo fmt --all -- --check` passes.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero new `#[allow(...)]` suppressions unless documented.
- [ ] `cargo test --workspace` passes.
- [ ] If touching `passband-dag`, the naming invariant sweep (`PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance`) passes.
- [ ] `tracey query validate` passes (run `./scripts/check-all.sh`, which includes it when tracey is installed).
- [ ] License headers / `Cargo.toml` license fields respect the Apache-2.0/MIT vs AGPL-3.0 boundary.

## Where Should Custom Ideas Go?

- **Protocol changes / core primitives:** Open an RFC PR in `rfcs/` first so we align on wire contracts before writing implementation code.
- **Custom layouts, dense IRC modes, Kanban views:** Build a sandboxed **Lens** using `crates/passband-sdk-lens`.
- **Site-specific link unfurlers (`x.com`, `bsky.app`, `arxiv.org`, etc.):** Build a **Link Handler** using `crates/passband-sdk-handler`.
- **Moderation / anti-slop / community curation rules:** Run or publish a **Labeler** (RFC 004).
- **Custom AI bots / workflows:** Connect via `passband-mcp` or `passband-core` as an Agent Principal (RFC 005).

## Spec Traceability (`tracey`)

RFCs are the contract; `tracey` keeps code and tests honest about it. Every normative `REQ-*` bullet in `rfcs/001`–`006` is preceded by a marker, and the id is the `REQ-*` code lowercased:

```markdown
> r[req-dag-01]
> - **`REQ-DAG-01` Single-home partition:** Every reachable node has exactly one home.
```

Cite that id from code comments:

- `// r[impl req-dag-01]` — the function/type below implements the requirement.
- `// r[verify req-dag-01]` — the test below proves it.
- `// r[related req-dag-01]` — a real link (shared constant, one half of the rule) that does *not* claim coverage.

Rules that matter in review:

- Never write `impl` for a stub or a partially implemented rule. `tracey query status` is only useful if it understates rather than overstates coverage. Use `related` and say in a comment which milestone finishes it.
- Changing the text of a requirement means bumping its version. Run `tracey pre-commit` (fails on unbumped edits), then `tracey bump`, then `tracey query stale` and re-read every reference it lists. `tracey bump` edits files; it cannot decide whether the code still matches.
- `tracey query validate` must exit 0: broken references, stale references, and duplicate ids are all errors. CI's `spec-coverage` job enforces it and writes `tracey query status` into the job summary.

Install the pinned release (SHA-256 verified, cached) and run the queries:

```shell
eval "$(scripts/install-tracey.sh --export)"
tracey query validate
tracey query status
tracey query uncovered   # no impl reference yet
tracey query untested    # impl but no verify
tracey query stale       # code pointing at an older rule version
```

`./scripts/check-all.sh` runs `tracey query validate` automatically when the binary is on `PATH`, and prints the install line when it is not.

## Issue Dependencies

Jobs declare prerequisites with GitHub's native **blocked by** dependencies, not "Depends on #12" prose (prose is not queryable). While any tracked blocker is open the issue keeps the `blocked` label.

`.github/workflows/auto-unblock.yml` handles the release: when an issue closes, it checks every open `blocked` issue and, if all tracked dependencies are closed, swaps `blocked` for `agent-ready` and leaves a comment. An issue you labelled `blocked` by hand with no tracked dependencies is deliberately left alone — use a real dependency when the block is a ticket, and keep the manual label when it is not.

## Local Environment

- **Nix users:** Run `nix develop` for the pinned Rust toolchain, clippy, rustfmt, PostgreSQL client tools, and helper utilities.
- **Non-Nix users:** Install Rust (stable 1.85+), PostgreSQL 19 (18+ supported, or Docker Compose with `compose.yaml`), and Xcode 16+ (for `apps/macos` / `apps/ios`).
