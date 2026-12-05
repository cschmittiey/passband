#!/usr/bin/env bash
# install-tracey.sh — fetch the pinned tracey release for this host.
#
# tracey (https://github.com/bearcove/tracey) is the spec-to-code/test
# traceability tool behind `tracey query validate` and CI's `spec-coverage` job.
# The version and every checksum below are pinned: a compromised or re-cut
# release cannot be installed silently, because the archive must match the exact
# SHA-256 recorded here or the script exits non-zero.
#
# Usage:
#   scripts/install-tracey.sh                 # install into the cache, print path
#   scripts/install-tracey.sh --install-dir DIR   # also place `tracey` in DIR
#   eval "$(scripts/install-tracey.sh --export)" # print an `export PATH=...` line
#
# Exit codes: 0 installed (or already cached), 1 unsupported host / checksum
# mismatch / download failure.
set -euo pipefail

# renovate: datasource=github-releases depName=bearcove/tracey
TRACEY_VERSION="v1.4.0"

usage() {
  sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

INSTALL_DIR=""
EXPORT_PATH=0
while [ $# -gt 0 ]; do
  case "$1" in
    --install-dir)
      INSTALL_DIR="${2:?--install-dir needs a directory}"
      shift 2
      ;;
    --export)
      EXPORT_PATH=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'install-tracey: unknown argument %s\n' "$1" >&2
      exit 1
      ;;
  esac
done

os="$(uname -s)"
arch="$(uname -m)"
case "$os/$arch" in
  Darwin/arm64) target="aarch64-apple-darwin" ;;
  Darwin/x86_64)
    printf 'install-tracey: no pinned macOS x86_64 build; build from source: cargo install --locked --git https://github.com/bearcove/tracey --tag %s tracey\n' "$TRACEY_VERSION" >&2
    exit 1
    ;;
  Linux/x86_64) target="x86_64-unknown-linux-gnu" ;;
  Linux/aarch64 | Linux/arm64) target="aarch64-unknown-linux-gnu" ;;
  *)
    printf 'install-tracey: unsupported host %s/%s\n' "$os" "$arch" >&2
    exit 1
    ;;
esac

# Checksums of the pinned release assets, copied from the release digest.
case "$target" in
  aarch64-apple-darwin) expected="a0e69bf48a02ac6923c8e06713fc757f8c74ec45a6884fbd454767fb152e0192" ;;
  x86_64-unknown-linux-gnu) expected="41d1360015f670b5d7b8a74ab6f58ee4e20159a501026a4f91b07efe850a84aa" ;;
  aarch64-unknown-linux-gnu) expected="c0cebdcd76c1255b0251075c6828755bb142e41012d0d7d868b32237a027a8dd" ;;
  *)
    printf 'install-tracey: no checksum pinned for %s\n' "$target" >&2
    exit 1
    ;;
esac

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  else
    printf 'install-tracey: need sha256sum or shasum to verify the download\n' >&2
    return 1
  fi
}

cache_root="${TRACEY_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/passband/tracey}"
bin_dir="$cache_root/$TRACEY_VERSION/$target"
bin="$bin_dir/tracey"
archive="$cache_root/tracey-$target-$TRACEY_VERSION.tar.xz"

if [ ! -x "$bin" ]; then
  mkdir -p "$cache_root"
  url="https://github.com/bearcove/tracey/releases/download/$TRACEY_VERSION/tracey-$target.tar.xz"
  printf 'install-tracey: downloading %s\n' "$url" >&2
  if ! curl --proto '=https' --tlsv1.2 -fsSL -o "$archive.part" "$url"; then
    rm -f "$archive.part"
    printf 'install-tracey: download failed: %s\n' "$url" >&2
    exit 1
  fi
  mv "$archive.part" "$archive"

  actual="$(sha256_file "$archive")"
  if [ "$actual" != "$expected" ]; then
    rm -f "$archive"
    printf 'install-tracey: checksum mismatch for %s\n  expected %s\n  actual   %s\n' \
      "$url" "$expected" "$actual" >&2
    exit 1
  fi

  rm -rf "$bin_dir"
  mkdir -p "$bin_dir"
  tar -xf "$archive" -C "$bin_dir" --strip-components=1
  rm -f "$archive"
  chmod +x "$bin"
fi

if [ -n "$INSTALL_DIR" ]; then
  mkdir -p "$INSTALL_DIR"
  ln -sf "$bin" "$INSTALL_DIR/tracey"
  bin="$INSTALL_DIR/tracey"
fi

if [ "$EXPORT_PATH" = "1" ]; then
  # shellcheck disable=SC2016  # single quotes are deliberate: $PATH expands later
  printf 'export PATH="%s:$PATH"\n' "$(dirname "$bin")"
else
  printf '%s\n' "$bin"
fi
