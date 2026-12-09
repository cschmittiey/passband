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

# Orphans are expected, and only for the dark tokens. The exporter warns when a
# colour is declared but no `components.*` entry references it, and the dark
# tokens are deliberately not wired into component semantics: DESIGN.md leaves
# the dark soft chips, the dark selection fill and friends as open decisions
# (#123), so a client pairs each light token with its `-dark` sibling itself.
# Inventing components only to silence the lint would move those decisions into
# DESIGN.md. Every other warning still fails.
orphans_ok="primary-dark primary-fill-dark surface-grouped-dark surface-sidebar-dark
  private-dark private-fill-dark signed-ok-dark warning-dark danger-dark"
printf '%s' "$lint" | python3 -c '
import json, sys
allowed = set(sys.argv[1].split())
lint = json.load(sys.stdin)
def is_expected(finding):
    return finding.get("severity") == "warning" \
        and finding.get("rule") == "orphaned-tokens" \
        and finding.get("path", "").split(".")[-1] in allowed
unexpected = [f for f in lint["findings"] if f.get("severity") == "warning" and not is_expected(f)]
for finding in unexpected:
    print("%s: %s (%s)" % (finding.get("path", "-"), finding.get("message", ""), finding.get("rule", "-")))
sys.exit(1 if unexpected else 0)
' "$orphans_ok" || {
  printf '%s\n' "$lint" >&2
  printf 'error: DESIGN.md has unexpected lint warnings (above); an orphaned or\n' >&2
  printf '       misunderstood token outside the documented dark set must be fixed\n' >&2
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
