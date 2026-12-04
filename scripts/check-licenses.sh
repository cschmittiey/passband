#!/usr/bin/env bash
# check-licenses.sh — enforce the Passband license boundary.
#
# Boundary (AGENTS.md §7, rfcs/000-overview.md §5):
#   AGPL-3.0-only : crates/passband-hub, apps/*
#   Apache-2.0 OR MIT : everything else under crates/ (proto, dag, crypto, core,
#                       conformance, sdk-lens, sdk-handler, ...)
#
# Also rejects public-copyleft (GPL/AGPL/SSPL/BUSL) dependencies from the
# dual-licensed crates, which must remain freely linkable by third-party clients.
#
# Exits 0 when clean, 1 on any violation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DUAL="Apache-2.0 OR MIT"
HUB="AGPL-3.0-only"
EXPECTED_HUB_CRATE="passband-hub"

failures=0
checked=0

fail() {
  printf 'FAIL  %s\n' "$1" >&2
  failures=$((failures + 1))
}

note() {
  printf 'ok    %s\n' "$1"
}

# Extract the [package] license string from a Cargo.toml.
license_of() {
  awk '
    /^[[:space:]]*\[/ {
      # Track the section; only accept license inside [package].
      section = $0
      gsub(/[[:space:]\[\]]/, "", section)
      next
    }
    section == "package" && /^[[:space:]]*license[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=[[:space:]]*"/, "", line)
      sub(/".*$/, "", line)
      print line
      exit
    }
  ' "$1"
}

# Print lines declaring a public-copyleft dependency. Matches whole name
# segments only, so crates like "pngplot" or "bsl-utils" are not false hits.
copyleft_deps() {
  awk '
    BEGIN { copyleft["agpl"] = 1; copyleft["gpl"] = 1; copyleft["sspl"] = 1;
            copyleft["busl"] = 1; copyleft["commons-clause"] = 1;
            copyleft["cc-by-nc"] = 1; copyleft["eupl"] = 1; copyleft["osl"] = 1 }
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*license(-file)?[[:space:]]*=/ { next }
    {
      line = $0
      key = line
      sub(/[[:space:]]*=.*$/, "", key)
      # Only bare (optionally quoted) keys are dependency declarations.
      if (key ~ /[{}\[\]]/) next
      gsub(/["[:space:]]/, "", key)
      if (key == "") next
      n = split(tolower(key), seg, /[-_.]/)
      for (i = 1; i <= n; i++)
        if (seg[i] in copyleft) { print FNR ": " line; next }
    }
  ' "$1"
}

if [ ! -d crates ]; then
  echo "no crates/ directory yet — nothing to check"
  exit 0
fi

shopt -s nullglob
manifests=(crates/*/Cargo.toml)

if [ ${#manifests[@]} -eq 0 ]; then
  echo "no crates/*/Cargo.toml found — nothing to check"
  exit 0
fi

for manifest in "${manifests[@]}"; do
  crate_dir="$(dirname "$manifest")"
  crate_name="$(basename "$crate_dir")"
  checked=$((checked + 1))
  actual="$(license_of "$manifest")"

  if [ -z "$actual" ]; then
    fail "$manifest: missing [package] license field"
    continue
  fi

  if [ "$crate_name" = "$EXPECTED_HUB_CRATE" ]; then
    if [ "$actual" != "$HUB" ]; then
      fail "$manifest: $crate_name must be \"$HUB\" (found \"$actual\")"
    else
      note "$manifest -> $actual"
    fi
  else
    if [ "$actual" != "$DUAL" ]; then
      fail "$manifest: $crate_name must be \"$DUAL\" (found \"$actual\")"
      continue
    fi
    note "$manifest -> $actual"

    if hits="$(copyleft_deps "$manifest")" && [ -n "$hits" ]; then
      fail "$manifest: dual-licensed crate must not depend on copyleft code:"
      printf '%s\n' "$hits" | sed 's/^/         /' >&2
    fi
  fi
done

echo
if [ "$failures" -ne 0 ]; then
  echo "$failures license boundary violation(s) across $checked crate(s)." >&2
  exit 1
fi

echo "license boundary clean: $checked crate(s) checked."
