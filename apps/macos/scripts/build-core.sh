#!/usr/bin/env bash
# build-core.sh — shared Apple passband-core build and Swift bindgen.
# scripts/build-ios-core.sh selects an iOS platform and output directories.
#
# Output (all generated, all ignored by git) lands in
# apps/macos/Generated/PassbandCore/:
#   libpassband_core.a      static library, one slice per requested arch
#   passband_core.swift     UniFFI Swift bindings (compiled into the app)
#   passband_coreFFI.h      C header for the bindings
#   module.modulemap        exposes the header as the `passband_coreFFI` module
#
# Runs both by hand (`apps/macos/scripts/build-core.sh`) and as the first
# build phase of the Passband target. Files are only replaced when their
# content changed, so an unchanged core does not force a Swift rebuild.
#
# Environment:
#   ARCHS                     Xcode architectures (default: arm64)
#   PLATFORM_NAME             macosx, iphoneos or iphonesimulator
#   MACOSX_DEPLOYMENT_TARGET  passed through to rustc (default: 26.0)
#   IPHONEOS_DEPLOYMENT_TARGET passed through to rustc (default: 26.0)
#   PASSBAND_CORE_OUT         override the output directory
#   PASSBAND_CORE_LIB_OUT     override the static library directory
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$APP/../.." && pwd)"
OUT="${PASSBAND_CORE_OUT:-$APP/Generated/PassbandCore}"
LIB_OUT="${PASSBAND_CORE_LIB_OUT:-$OUT}"
cd "$ROOT"
# Put products beside the common Git directory for linked worktrees. A
# source export without Git uses the same repo-local .target convention.
COMMON="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
BUILD_ROOT="$ROOT"
if [ -n "$COMMON" ] && [ "$(basename "$COMMON")" = .git ]; then
  BUILD_ROOT="$(dirname "$COMMON")"
fi
TARGET_DIR="${CARGO_TARGET_DIR:-$BUILD_ROOT/.target}"

# Xcode runs build phases with a minimal PATH; add the usual toolchain homes.
for dir in /run/current-system/sw/bin "/etc/profiles/per-user/${USER:-}/bin" \
  /opt/homebrew/bin /usr/local/bin; do
  if [ -d "$dir" ]; then
    PATH="$PATH:$dir"
  fi
done
# Prefer the rustup-managed cross toolchain over Nix's host-only Rust.
if [ -x "$HOME/.cargo/bin/rustup" ]; then
  PATH="$HOME/.cargo/bin:$PATH"
fi
export PATH

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found; install a Rust toolchain (see README.md)" >&2
  exit 1
fi

# Rust objects must target the same minimum OS as the app, or the linker
# warns that they were built for a newer macOS.
platform="${PLATFORM_NAME:-macosx}"
case "$platform" in
  macosx)
    export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-26.0}"
    # The native C dependencies need the macOS headers even outside Xcode.
    SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
    export SDKROOT
    ;;
  iphoneos|iphonesimulator)
    export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-26.0}"
    # Let cc-rs choose each target's SDK, including macOS for host build scripts.
    unset SDKROOT
    ;;
  *) echo "error: unsupported platform '$platform'" >&2; exit 1 ;;
esac

triples=()
archs=()
for arch in ${ARCHS:-arm64}; do
  archs+=("$arch")
  case "$platform:$arch" in
    macosx:arm64) triples+=("aarch64-apple-darwin") ;;
    macosx:x86_64) triples+=("x86_64-apple-darwin") ;;
    iphoneos:arm64) triples+=("aarch64-apple-ios") ;;
    iphonesimulator:arm64) triples+=("aarch64-apple-ios-sim") ;;
    iphonesimulator:x86_64) triples+=("x86_64-apple-ios") ;;
    *)
      echo "error: unsupported platform/architecture '$platform:$arch'" >&2
      exit 1
      ;;
  esac
done

# Bash 3.2 (macOS /bin/bash) treats "${empty[@]}" as unset under `set -u`.
if [ "${#triples[@]}" -eq 0 ]; then
  echo "error: no architectures requested (ARCHS='${ARCHS:-}')" >&2
  exit 1
fi

libs=()
for triple in "${triples[@]}"; do
  if command -v rustup >/dev/null 2>&1 && ! rustup target list --installed | grep -qx "$triple"; then
    echo "error: Rust target $triple is not installed: rustup target add $triple" >&2
    exit 1
  fi
  cargo build --locked --manifest-path "$ROOT/Cargo.toml" -p passband-core --lib --features uniffi \
    --release --target "$triple" --target-dir "$TARGET_DIR"
  libs+=("$TARGET_DIR/$triple/release/libpassband_core.a")
done

cargo build --locked --manifest-path "$APP/tools/uniffi-bindgen/Cargo.toml" --release \
  --target-dir "$TARGET_DIR/macos-app-tools"
BINDGEN="$TARGET_DIR/macos-app-tools/release/uniffi-bindgen-swift"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/passband-core.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

if [ "${#libs[@]}" -eq 1 ]; then
  cp "${libs[0]}" "$STAGE/libpassband_core.a"
  bindgen_input="$STAGE/libpassband_core.a"
else
  lipo -create "${libs[@]}" -output "$STAGE/libpassband_core.a"
  # Bindgen reads a thin archive. Use a slice of exactly what Xcode links.
  mkdir "$STAGE/thin"
  bindgen_input="$STAGE/thin/libpassband_core.a"
  lipo -thin "${archs[0]}" "$STAGE/libpassband_core.a" -output "$bindgen_input"
fi

(cd "$ROOT" && "$BINDGEN" --swift-sources --headers --modulemap \
  --module-name passband_coreFFI --modulemap-filename module.modulemap \
  --metadata-no-deps "$bindgen_input" "$STAGE")

mkdir -p "$OUT" "$LIB_OUT"
for file in libpassband_core.a passband_core.swift passband_coreFFI.h module.modulemap; do
  if [ ! -f "$STAGE/$file" ]; then
    echo "error: bindgen did not produce $file" >&2
    exit 1
  fi
  dest="$OUT/$file"
  if [ "$file" = libpassband_core.a ]; then
    dest="$LIB_OUT/$file"
  fi
  if ! cmp -s "$STAGE/$file" "$dest"; then
    # Stage on the destination volume; concurrent SDK builds share headers.
    staged="$(mktemp "$dest.XXXXXX")"
    cp "$STAGE/$file" "$staged"
    mv -f "$staged" "$dest"
  fi
done

# The iOS offline demo also needs a fresh, host-generated Core cache. It is
# a resource, not a second data implementation or a fallback network path.
if [ -n "${PASSBAND_DEMO_SEED_OUT:-}" ]; then
  SDKROOT="$(xcrun --sdk macosx --show-sdk-path)" MACOSX_DEPLOYMENT_TARGET=26.0 \
    cargo run --locked --manifest-path "$ROOT/Cargo.toml" -p passband-core \
      --release --example native_demo --target-dir "$TARGET_DIR" -- "$STAGE/demo.sqlite"
  if ! cmp -s "$STAGE/demo.sqlite" "$PASSBAND_DEMO_SEED_OUT"; then
    staged="$(mktemp "$PASSBAND_DEMO_SEED_OUT.XXXXXX")"
    cp "$STAGE/demo.sqlite" "$staged"
    mv -f "$staged" "$PASSBAND_DEMO_SEED_OUT"
  fi
fi
echo "passband-core ready in $OUT"
