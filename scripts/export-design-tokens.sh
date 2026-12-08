#!/usr/bin/env bash
# export-design-tokens.sh — regenerate docs/design-tokens.json from DESIGN.md.
#
# DESIGN.md is the source of truth; its DTCG export is a generated file that
# every Apple client compiles against (via apps/macos/scripts/generate-theme.py).
# This script is the only writer of that export, so a PR cannot hand-edit it and
# drift from the design spec.
#
#   scripts/export-design-tokens.sh            # write docs/design-tokens.json
#   scripts/export-design-tokens.sh --check    # fail if the checked-in file drifts
#
# The exporter is pinned: @google/design.md 0.4.0 is the release whose DTCG
# output this repo is generated with. An unpinned `npx @google/design.md` would
# silently change the checked-in file whenever upstream published a release, and
# `lineHeight` in particular has changed shape across versions (a bare YAML float
# is dropped; a quoted string is exported as a number).
#
# Needs node/npx, so it runs on a developer machine rather than in the macOS CI
# token job — the drift it guards still fails there, because check-theme.sh
# compares Theme.swift against whatever docs/design-tokens.json is checked in.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXPORTER="@google/design.md@0.4.0"
SOURCE="$ROOT/DESIGN.md"
TARGET="$ROOT/docs/design-tokens.json"

mode="write"
case "${1:-}" in
  --check) mode="check" ;;
  "") ;;
  *)
    printf 'usage: %s [--check]\n' "$(basename "$0")" >&2
    exit 2
    ;;
esac

if ! command -v npx >/dev/null 2>&1; then
  printf 'error: npx not found; the DTCG export needs Node.js\n' >&2
  exit 1
fi

staged="$(mktemp "${TMPDIR:-/tmp}/design-tokens.XXXXXX")"
trap 'rm -f "$staged"' EXIT

npx -y "$EXPORTER" export --format dtcg "$SOURCE" >"$staged"

# The exporter must also accept the file it is generated from; a lint error here
# means DESIGN.md gained a token the format cannot express.
lint="$(npx -y "$EXPORTER" lint "$SOURCE")"
printf '%s' "$lint" | grep -q '"errors": 0' || {
  printf '%s\n' "$lint" >&2
  printf 'error: DESIGN.md has lint errors; fix them before exporting\n' >&2
  exit 1
}
printf '%s' "$lint" | grep -q '"warnings": 0' || {
  printf '%s\n' "$lint" >&2
  printf 'error: DESIGN.md has lint warnings (an orphaned or misunderstood token)\n' >&2
  exit 1
}

if [ "$mode" = "check" ]; then
  if ! diff -u "$TARGET" "$staged"; then
    printf '\nFAIL  docs/design-tokens.json drifted from DESIGN.md; run %s\n' \
      "scripts/export-design-tokens.sh" >&2
    exit 1
  fi
  echo "ok    docs/design-tokens.json matches DESIGN.md"
  exit 0
fi

if cmp -s "$TARGET" "$staged"; then
  echo "docs/design-tokens.json is already up to date"
else
  cp "$staged" "$TARGET"
  echo "wrote docs/design-tokens.json from DESIGN.md"
fi
