#!/usr/bin/env bash
# check-all.sh — run every local gate a PR must pass (AGENTS.md §Development).
#
# Steps, in order, each failing fast:
#   1. scripts/check-licenses.sh
#      (+ apps/macos/scripts/check-theme.sh, the design-token gate)
#   2. cargo fmt --all -- --check
#   3. cargo clippy --workspace --all-targets -- -D warnings
#      (+ passband-core with --features uniffi)
#   4. cargo test --workspace
#      (+ the UniFFI bindgen / Swift smoke test)
#   5. tracey query validate        (skipped with a hint when tracey is absent)
#
# Optional conformance sweep: PASSBAND_CHECK_ALL_SWEEP=1 runs
#   PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

step() {
  printf '\n==> %s\n' "$1"
}

step "shared Cargo target resolution"
bash "$ROOT/scripts/check-cargo-target.sh"

step "license boundary"
bash "$ROOT/scripts/check-licenses.sh"

step "macOS app design tokens"
bash "$ROOT/apps/macos/scripts/check-theme.sh"

step "cargo fmt --all -- --check"
cargo fmt --all -- --check

step "cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

# The UniFFI surface only compiles with the feature on.
step "cargo clippy -p passband-core --all-targets --features uniffi -- -D warnings"
cargo clippy -p passband-core --all-targets --features uniffi -- -D warnings

step "cargo test --workspace"
cargo test --workspace

step "cargo test -p passband-core --features uniffi --test uniffi_bindings"
cargo test -p passband-core --features uniffi --test uniffi_bindings

# Spec traceability is a merge gate in CI (`spec-coverage` job). Locally it is
# advisory: a contributor without tracey installed still gets a clean run, but
# the hint says how to install it so the gap is visible rather than silent.
step "tracey query validate"
if command -v tracey >/dev/null 2>&1; then
  tracey query validate
  tracey query status
else
  printf 'tracey not on PATH — skipped RFC spec coverage check.\n'
  printf 'Install the pinned release with: eval "$(scripts/install-tracey.sh --export)"\n'
fi

if [ "${PASSBAND_CHECK_ALL_SWEEP:-0}" = "1" ]; then
  step "conformance sweep (depth 5)"
  PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
fi

printf '\nall checks passed.\n'
