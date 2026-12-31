#!/usr/bin/env bash
# check-all.sh — run every local gate a PR must pass (AGENTS.md §Development).
#
# Steps, in order, each failing fast:
#   0. Hub migration versions (including checker regression tests)
#   1. scripts/check-licenses.sh
#      (+ apps/macos/scripts/check-theme.sh, the design-token gate)
#   2. cargo fmt --all -- --check
#   3. cargo clippy --workspace --all-targets -- -D warnings
#      (+ passband-core with --features uniffi)
#   4. cargo test --workspace
#      (+ the UniFFI bindgen / Swift smoke test and the native Hub session)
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

step "Hub migration versions"
python3 "$ROOT/scripts/check-hub-migrations.py"
python3 "$ROOT/scripts/test-check-hub-migrations.py"

step "license boundary"
bash "$ROOT/scripts/check-licenses.sh"
python3 "$ROOT/scripts/test-check-licenses.py"

step "macOS app design tokens"
bash "$ROOT/apps/macos/scripts/check-theme.sh"

step "cargo fmt --all -- --check"
cargo fmt --all -- --check

# RFC 002 §3.4.11's worked vectors are the only evidence §3.4's frame grammar
# offers, so a vector that disagrees with the grammar is a spec defect, not a
# typo. This decodes every row with an independent strict canonical-CBOR
# decoder, checks it against the declared shape and the section's cross-field
# rules, and checks that the normative prose still agrees with them: acceptance
# criteria 5, 6, 7, 10, 11 and 14, §3.4.10's exemption header, §3.4.7's refusal
# and `after_seq` cursor rules, §3.4.4's two key-package refusal triggers, its
# fetch-answer retention window, §3.4.6's dedup-before-epoch-check ordering,
# OQ-CRY-11's decided state, §3.4.8's two upload resume paths and its
# completion-idempotency and unavailable-object rules, REQ-CRY-18's normative
# text, and §3.4.14's `invited` join role (one role, two frames, REQ-CRY-20).
# Pure stdlib, no build required.
step "RFC 002 §3.4.11 vectors and prose match the §3.4.3 grammar"
python3 "$ROOT/scripts/check-mls-vectors.py"

# The check above is only useful if a defect comes out as a named rule rather
# than a Python traceback, so its own error handling is tested: each known
# defect class is reintroduced in memory and must yield a `FAIL` line.
step "RFC 002 §3.4.11 vector checker reports defects instead of crashing"
python3 "$ROOT/scripts/check-mls-vectors.py" --self-test

step "cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

# The UniFFI surface only compiles with the feature on.
step "cargo clippy -p passband-core --all-targets --features uniffi -- -D warnings"
cargo clippy -p passband-core --all-targets --features uniffi -- -D warnings

step "cargo test --workspace"
cargo test --workspace

step "cargo test -p passband-core --features uniffi --test uniffi_bindings"
cargo test -p passband-core --features uniffi --test uniffi_bindings

step "cargo test -p passband-hub --features passband-core/uniffi --test native_session"
cargo test -p passband-hub --features passband-core/uniffi --test native_session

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
