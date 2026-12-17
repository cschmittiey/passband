#!/usr/bin/env bash
# build.sh — build the browser reader wasm artifacts (#89).
#
# Two artifacts are produced, both from the same browser workspace:
#
#   reader     (default features)  the read-only #14 surface: install_opfs,
#                                   open_space, Reader::{list_board_posts,
#                                   get_thread, search}. This is the artifact
#                                   `apps/web` (#14) will consume.
#   test-ingest (`--features test-ingest`) adds seeding/rollback/outbox hooks
#                                   for the Chromium harness. Never shipped.
#
# Usage:
#   bash browser/scripts/build.sh            # both artifacts into browser/tests/page/{pkg,test-pkg}
#   bash browser/scripts/build.sh reader     # reader only, into browser/.build/reader
#   bash browser/scripts/build.sh test       # test-ingest only, into browser/.build/test
#
# The build uses Cargo's resolved target directory (the shared CARGO_TARGET_DIR
# when the agent host sets it), never a private cache, and never `cargo clean`.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BROWSER="$ROOT/browser"
MODE="${1:-all}"

cd "$BROWSER"

# The wasm linker needs `ar` that understands wasm objects. Apple's `/usr/bin/ar`
# writes an empty archive, so prefer the toolchain's llvm-ar when present.
if command -v rustc >/dev/null 2>&1; then
  HOST="$(rustc -vV | awk '/^host:/ {print $2}')"
  LLVM_BIN="$(rustc --print sysroot)/lib/rustlib/${HOST}/bin"
  if [ -x "$LLVM_BIN/llvm-ar" ]; then
    export PATH="$LLVM_BIN:$PATH"
    export AR="${AR:-llvm-ar}"
    if [ -x "$LLVM_BIN/llvm-ranlib" ]; then
      export RANLIB="${RANLIB:-llvm-ranlib}"
    fi
  fi
fi

TARGET_DIR="$(cargo metadata --offline --no-deps --format-version 1 |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
if [ -z "$TARGET_DIR" ]; then
  echo "build.sh: cargo metadata returned no target_directory" >&2
  exit 1
fi
echo "build.sh: target directory is $TARGET_DIR"

BINDGEN="${WASM_BINDGEN:-}"
if [ -z "$BINDGEN" ]; then
  for candidate in "$HOME/.cargo/bin/wasm-bindgen" "$(command -v wasm-bindgen 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      BINDGEN="$candidate"
      break
    fi
  done
fi
if [ -z "$BINDGEN" ]; then
  echo "build.sh: wasm-bindgen CLI not found; install wasm-bindgen-cli 0.2.130" >&2
  exit 1
fi
# The CLI must match the wasm-bindgen crate the lockfile pins.
LOCK_VER="$(awk '/^name = "wasm-bindgen"$/ {found=1} found && /^version = / {gsub(/"/, "", $3); print $3; exit}' Cargo.lock)"
CLI_VER="$("$BINDGEN" --version | awk '{print $2}')"
if [ -n "$LOCK_VER" ] && [ "$LOCK_VER" != "$CLI_VER" ]; then
  echo "build.sh: wasm-bindgen CLI $CLI_VER does not match locked crate $LOCK_VER" >&2
  exit 1
fi

build_one() {
  local crate_name="$1"
  local package="$2"
  local feature_args="$3"
  local out_dir="$4"

  # shellcheck disable=SC2086
  cargo build --offline --locked --release \
    --target wasm32-unknown-unknown \
    -p "$package" $feature_args

  local wasm="$TARGET_DIR/wasm32-unknown-unknown/release/${crate_name}.wasm"
  if [ ! -f "$wasm" ]; then
    echo "build.sh: expected artifact $wasm missing" >&2
    exit 1
  fi
  mkdir -p "$out_dir"
  "$BINDGEN" --target web --out-dir "$out_dir" --out-name passband_browser "$wasm"
  echo "build.sh: $package -> $out_dir (wasm $(wc -c < "$wasm" | tr -d ' ') B)"
}

mkdir -p "$BROWSER/.build/reader" "$BROWSER/.build/test"

case "$MODE" in
  all)
    build_one passband_browser passband-browser "" "$BROWSER/tests/page/pkg"
    build_one passband_browser passband-browser "--features test-ingest" "$BROWSER/tests/page/test-pkg"
    ;;
  reader)
    build_one passband_browser passband-browser "" "$BROWSER/.build/reader"
    ;;
  test)
    build_one passband_browser passband-browser "--features test-ingest" "$BROWSER/.build/test"
    ;;
  *)
    echo "usage: bash browser/scripts/build.sh [all|reader|test]" >&2
    exit 2
    ;;
esac
