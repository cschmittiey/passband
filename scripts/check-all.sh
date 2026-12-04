#!/usr/bin/env bash
# check-all.sh — run every local gate a PR must pass (AGENTS.md §Development).
#
# Steps, in order, each failing fast:
#   1. scripts/check-licenses.sh
#   2. cargo fmt --all -- --check
#   3. cargo clippy --workspace --all-targets -- -D warnings
#   4. cargo test --workspace
#
# Optional conformance sweep: PASSBAND_CHECK_ALL_SWEEP=1 runs
#   PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

step() {
  printf '\n==> %s\n' "$1"
}

step "license boundary"
bash "$ROOT/scripts/check-licenses.sh"

step "cargo fmt --all -- --check"
cargo fmt --all -- --check

step "cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

step "cargo test --workspace"
cargo test --workspace

if [ "${PASSBAND_CHECK_ALL_SWEEP:-0}" = "1" ]; then
  step "conformance sweep (depth 5)"
  PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
fi

printf '\nall checks passed.\n'
