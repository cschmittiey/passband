## Why this matters to humans

<!-- Required at the top of every PR (especially agent-filed PRs!). Write 2-4 plain-English sentences for a human browsing the repo who hasn't memorized the RFCs: what problem does this solve, and what changes for someone using or running Passband? Avoid leading with struct names or REQ-* codes here. -->

## Technical summary

<!-- Concise engineering summary and link to the job ticket. -->

Closes #

## RFC anchors verified

<!-- Which REQ-* IDs does this PR satisfy, and where is the test that proves each one? -->

| Requirement | Test / location |
| --- | --- |
| REQ-  |  |

<!-- Every row should exist in the spec as `r[req-...]` with an `r[impl ...]` in the implementing code
     and an `r[verify ...]` in the test. If a row is only partly implemented, say so here and use
     `r[related ...]` in the code instead of `r[impl ...]`. -->

## Spec traceability

<!-- Paste the real output. Both must be clean before review. -->

```shell
tracey query validate   # zero errors: no broken, stale, or duplicate references
tracey query status
```

- [ ] New/changed `REQ-*` bullets carry an `r[req-...]` marker above the human-readable line.
- [ ] Changed requirement text came with a version bump (`tracey bump`), and every stale reference was re-read.

## Commands actually run

<!-- Paste the exact commands you ran and their real result. Never fabricate or paste old output. -->

```shell
./scripts/check-all.sh
```

```shell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Conformance (if `passband-dag` / proto / crypto / link budget touched):

```shell
PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
```

## Scope confirmation

- [ ] Diff stays strictly within the issue's declared crate/app scope (list it: <!-- e.g. crates/passband-dag/ -->).
- [ ] No files touched outside that scope — no `Cargo.toml` dependency churn, no unrelated reformatting.
- [ ] No new `#[allow(...)]` without a written justification comment.
- [ ] No stubbed security checks, skipped invariants, or weakened crypto/TLS.
- [ ] License boundary respected: `Apache-2.0 OR MIT` crates gained no AGPL/GPL dependencies; `AGPL-3.0-only` scope unchanged.

## Notes for reviewers

<!-- Trade-offs, follow-up tickets, anything you deliberately left out of scope. -->
