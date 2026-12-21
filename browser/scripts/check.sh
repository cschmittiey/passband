#!/usr/bin/env bash
# check.sh — every gate for the standalone browser workspace (#89).
#
# Repeatable locally and in `.github/workflows/browser-wasm.yml`:
#
#   1. manifest drift     browser/core compiles the real core source and its
#                         dependencies + dev-dependencies match
#                         crates/passband-core (#89, #167); its regression
#                         suite runs on a temporary fixture in both parser paths
#   2. fmt                cargo fmt --check inside the browser workspace
#   3. clippy             default (read-only) build and --features test-ingest
#   4. release build      both artifacts via scripts/build.sh (locked)
#   5. export surface     default reader exports only the read-only #14 surface
#   6. Chromium harness   node tests/run.mjs against real fixture bytes
#
# Usage:
#   bash browser/scripts/check.sh             # all gates
#   bash browser/scripts/check.sh --skip-browser   # everything but Chromium
#
# Requires: rustup target wasm32-unknown-unknown, llvm-tools (llvm-ar),
# wasm-bindgen-cli 0.2.130, node + playwright + chromium (for the harness).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BROWSER="$ROOT/browser"
SKIP_BROWSER=0
for arg in "$@"; do
  case "$arg" in
    --skip-browser) SKIP_BROWSER=1 ;;
    *) echo "usage: bash browser/scripts/check.sh [--skip-browser]" >&2; exit 2 ;;
  esac
done

step() {
  printf '\n==> %s\n' "$1"
}

step "manifest drift (browser/core vs crates/passband-core)"
python3 "$BROWSER/scripts/check-manifest-drift.py" "$ROOT"

# The drift check is only useful if a #165-shaped break fails with a named
# reason instead of passing (the old check ignored [dev-dependencies] entirely).
# Pure stdlib on a temp fixture, under a second; runs in CI with python3.
# Covers target-specific tables failing closed, unified default-features,
# dev-feature coverage, dotted dependency fields, aliases and both parsers.
step "manifest drift regression suite (tempfile / dev-deps / aliases / both parsers)"
python3 "$BROWSER/scripts/test_check_manifest_drift.py"

# The export gate is only useful if a modifier-prefixed member (`static`,
# `async`, `get`, `set`, `readonly`) fails instead of passing. Pure stdlib on a
# temp fixture, under a second.
step "export surface gate regression suite (static / async / get / set / field)"
python3 "$BROWSER/scripts/test_check_exports.py"

step "cargo fmt --check (browser workspace)"
( cd "$BROWSER" && cargo fmt --all -- --check )

# A fresh CI runner has an empty cargo registry cache, so the locked dependency
# graph must be fetched before any `--offline --locked` command. Set
# BROWSER_OFFLINE=1 on a machine with a warm cache to skip the fetch.
if [ "${BROWSER_OFFLINE:-0}" = "1" ]; then
  echo "skipped cargo fetch (BROWSER_OFFLINE=1)"
else
  step "cargo fetch --locked (browser workspace)"
  ( cd "$BROWSER" && cargo fetch --locked )
fi

step "cargo clippy (read-only default build)"
( cd "$BROWSER" && cargo clippy --offline --locked --target wasm32-unknown-unknown \
    --workspace --all-targets -- -D warnings )

step "cargo clippy (test-ingest hooks)"
( cd "$BROWSER" && cargo clippy --offline --locked --target wasm32-unknown-unknown \
    -p passband-browser --features test-ingest --all-targets -- -D warnings )

step "release build (default + test-ingest) and wasm-bindgen"
bash "$BROWSER/scripts/build.sh"

step "export surface is read-only"
python3 "$BROWSER/scripts/check-exports.py" \
  "$BROWSER/tests/page/pkg" "$BROWSER/tests/page/test-pkg"

step "Chrome fixture preparation (sealed Tier 1 artifact)"
node "$BROWSER/tests/prepare-fixture.mjs" \
  "$ROOT/crates/passband-hub/testdata/tier1" \
  "$BROWSER/tests/page/fixture.json"

if [ "$SKIP_BROWSER" = "0" ]; then
  step "real Chromium: OPFS persist/reload, board, thread, search, outbox, rollback"
  node "$BROWSER/tests/run.mjs"
else
  echo "skipped Chromium harness (--skip-browser)"
fi

printf '\nbrowser gates passed.\n'
