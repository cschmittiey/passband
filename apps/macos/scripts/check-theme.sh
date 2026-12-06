#!/usr/bin/env bash
# check-theme.sh — design-token gates for the Apple apps.
#
#   1. Theme.swift matches a fresh export of docs/design-tokens.json.
#   2. No literal hex colors, numeric color constructors, or literal font
#      sizes in Swift outside the generated Theme.swift.
#   3. Purple means end-to-end encryption and nothing else: the purple
#      tokens and the `Roles.encrypted*` roles are only read by
#      EncryptionLabel.swift, and no system purple is used anywhere.
#
# Needs only bash, python3 and grep, so it runs on CI's Linux runners.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$APP/../.." && pwd)"
SRC="$APP/Passband"
THEME="$SRC/Theme/Theme.swift"
failures=0

fail() {
  printf 'FAIL  %s\n' "$1" >&2
  failures=$((failures + 1))
}

# 1. Drift.
fresh="$(mktemp "${TMPDIR:-/tmp}/Theme.swift.XXXXXX")"
trap 'rm -f "$fresh"' EXIT
python3 "$HERE/generate-theme.py" --tokens "$ROOT/docs/design-tokens.json" --stdout >"$fresh"
if ! diff -u "$THEME" "$fresh"; then
  fail "Theme.swift drifted from docs/design-tokens.json; run apps/macos/scripts/generate-theme.py"
else
  echo "ok    Theme.swift matches docs/design-tokens.json"
fi

# Swift sources other than the generated theme (tests excluded: they assert
# on values, they do not render them).
swift_files=()
while IFS= read -r file; do
  swift_files+=("$file")
done < <(find "$SRC" "$ROOT/apps/ios/Passband" -name '*.swift' ! -path "$THEME" | sort)

scan() { # description, extended regex
  local hits
  hits="$(grep -nE "$2" "${swift_files[@]}" || true)"
  if [ -n "$hits" ]; then
    fail "$1:"
    printf '%s\n' "$hits" | sed "s|$ROOT/||; s/^/         /" >&2
  else
    echo "ok    no $1"
  fi
}

# 2. Literals.
scan "hex color literals" '#[0-9A-Fa-f]{6}\b|0x[0-9A-Fa-f]{6}\b'
scan "numeric color constructors" \
  'Color\((\.sRGB, |\.displayP3, |\.sRGBLinear, )?(red|white|hue): *[0-9.]|NSColor\((srgbR|r|calibratedR|deviceR|displayP3R)ed: *[0-9.]|NSColor\((white|calibratedWhite|deviceWhite|calibratedHue|hue): *[0-9.]|UIColor\((red|white|hue): *[0-9.]|CGColor\((srgbRed|red|gray): *[0-9.]'
scan "named system colors" \
  '(Color|NSColor|UIColor)?\.(red|orange|yellow|green|mint|teal|cyan|blue|indigo|pink|brown|gray|systemRed|systemOrange|systemYellow|systemGreen|systemMint|systemTeal|systemCyan|systemBlue|systemIndigo|systemPink|systemBrown|systemGray)\b[^(:]'
scan "literal font sizes" '\.system\(size: *[0-9]|size: *[0-9.]+ *, *(weight|design):|Font\.custom\([^)]*size: *[0-9]|NSFont\.[a-zA-Z]*\(ofSize: *[0-9]'

# 3. Purple: every way to reach the purple tokens, including through an
# alias such as `P.\`private\``.
scan "system purple" '\.purple\b|systemPurple|Color\.purple'
purple_hits="$(grep -nE 'Roles\.encrypted|`private`|privateFill|privateSoft' "${swift_files[@]}" \
  | grep -vE '/macos/Passband/(Theme/ThemeRoles|Views/EncryptionLabel)\.swift:|/ios/Passband/EncryptionLabel\.swift:' || true)"
if [ -n "$purple_hits" ]; then
  fail "purple is reserved for EncryptionLabel.swift:"
  printf '%s\n' "$purple_hits" | sed "s|$ROOT/||; s/^/         /" >&2
else
  echo "ok    purple is used by EncryptionLabel.swift only"
fi

echo
if [ "$failures" -ne 0 ]; then
  echo "$failures design-token violation(s)." >&2
  exit 1
fi
echo "design tokens clean."
