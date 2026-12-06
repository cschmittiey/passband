#!/usr/bin/env bash
# build-core.sh — build passband-core for the macOS app and generate its
# Swift bindings.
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
#   MACOSX_DEPLOYMENT_TARGET  passed through to rustc (default: 26.0)
#   PASSBAND_CORE_OUT         override the output directory
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$APP/../.." && pwd)"
OUT="${PASSBAND_CORE_OUT:-$APP/Generated/PassbandCore}"
# The workspace's own target dir, so the app reuses what `cargo` already built.
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"

# Xcode runs build phases with a minimal PATH; add the usual toolchain homes.
for dir in "$HOME/.cargo/bin" /run/current-system/sw/bin "/etc/profiles/per-user/${USER:-}/bin" \
  /opt/homebrew/bin /usr/local/bin; do
  if [ -d "$dir" ]; then
    PATH="$PATH:$dir"
  fi
done
export PATH

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found; install a Rust toolchain (see README.md)" >&2
  exit 1
fi

# Rust objects must target the same minimum OS as the app, or the linker
# warns that they were built for a newer macOS.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-26.0}"

triples=()
for arch in ${ARCHS:-arm64}; do
  case "$arch" in
    arm64) triples+=("aarch64-apple-darwin") ;;
    x86_64) triples+=("x86_64-apple-darwin") ;;
    *)
      echo "error: unsupported architecture '$arch'" >&2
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
  cargo build --manifest-path "$ROOT/Cargo.toml" -p passband-core --lib --features uniffi \
    --release --target "$triple" --target-dir "$TARGET_DIR"
  libs+=("$TARGET_DIR/$triple/release/libpassband_core.a")
done

cargo build --manifest-path "$APP/tools/uniffi-bindgen/Cargo.toml" --release \
  --target-dir "$TARGET_DIR/macos-app-tools"
BINDGEN="$TARGET_DIR/macos-app-tools/release/uniffi-bindgen-swift"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/passband-core.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

if [ "${#libs[@]}" -eq 1 ]; then
  cp "${libs[0]}" "$STAGE/libpassband_core.a"
else
  lipo -create "${libs[@]}" -output "$STAGE/libpassband_core.a"
fi

(cd "$ROOT" && "$BINDGEN" --swift-sources --headers --modulemap \
  --module-name passband_coreFFI --modulemap-filename module.modulemap \
  --metadata-no-deps "${libs[0]}" "$STAGE")

mkdir -p "$OUT"
for file in libpassband_core.a passband_core.swift passband_coreFFI.h module.modulemap; do
  if [ ! -f "$STAGE/$file" ]; then
    echo "error: bindgen did not produce $file" >&2
    exit 1
  fi
  if ! cmp -s "$STAGE/$file" "$OUT/$file"; then
    cp "$STAGE/$file" "$OUT/$file"
  fi
done
echo "passband-core ready in $OUT"
