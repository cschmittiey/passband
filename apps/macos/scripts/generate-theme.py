#!/usr/bin/env python3
"""Generate apps/macos/Passband/Theme/Theme.swift from docs/design-tokens.json.

The DTCG export of DESIGN.md is the single source of truth for every color,
type scale, radius and spacing value in the macOS app. This script is the
only writer of Theme.swift; `check-theme.sh` regenerates it and fails when
the checked-in file drifts.

Usage:
    generate-theme.py [--tokens PATH] [--out PATH]   (default: write the file)
    generate-theme.py --stdout                        (print instead)

Runs on the stock macOS python3 (3.9) and on CI's Linux python3: stdlib only.
"""

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
DEFAULT_TOKENS = os.path.join(ROOT, "docs", "design-tokens.json")
DEFAULT_OUT = os.path.join(ROOT, "apps", "macos", "Passband", "Theme", "Theme.swift")

# 1rem in CSS px; DESIGN.md sizes are authored in rem against a 16px root.
REM_PX = 16.0

# Which system text style each scale grows with under larger text sizes.
# Unlisted tokens grow with `.body`.
RELATIVE_TO = {
    "h1": ".title",
    "h2": ".title3",
    "title-bar": ".headline",
    "board-headline": ".title2",
    "body-md": ".body",
    "body-sm": ".callout",
    "caption": ".caption",
    "mono": ".body",
}

WEIGHTS = {
    100: ".ultraLight",
    200: ".thin",
    300: ".light",
    400: ".regular",
    500: ".medium",
    600: ".semibold",
    700: ".bold",
    800: ".heavy",
    900: ".black",
}


def ident(name):
    """`surface-dark-elevated` -> `surfaceDarkElevated`."""
    parts = re.split(r"[-_ ]+", name)
    head, tail = parts[0], parts[1:]
    out = head + "".join(p[:1].upper() + p[1:] for p in tail)
    if out in {"private", "default", "extension", "internal", "public"}:
        out = "`" + out + "`"
    return out


def num(value):
    """Format a float the same way every run (stable output for the drift check)."""
    text = "%.4f" % float(value)
    text = text.rstrip("0").rstrip(".")
    if "." not in text:
        text += ".0"
    return text


def dimension(token):
    value = token["$value"]
    if isinstance(value, dict):
        amount, unit = float(value["value"]), value.get("unit", "px")
    else:
        match = re.fullmatch(r"(-?[0-9.]+)(px|rem)?", str(value).strip())
        if not match:
            raise ValueError("unsupported dimension %r" % (value,))
        amount, unit = float(match.group(1)), match.group(2) or "px"
    if unit == "rem":
        amount *= REM_PX
    elif unit != "px":
        raise ValueError("unsupported unit %r" % (unit,))
    return amount


def design_of(family):
    families = family if isinstance(family, list) else [family]
    joined = " ".join(str(f) for f in families).lower()
    if "mono" in joined:
        return ".monospaced"
    if "serif" in joined and "sans-serif" not in joined.replace("ui-serif", ""):
        return ".serif"
    if "new york" in joined or "georgia" in joined:
        return ".serif"
    return ".default"


def tracking_em(value):
    if value is None:
        return 0.0
    if isinstance(value, dict):
        amount, unit = float(value["value"]), value.get("unit", "em")
    else:
        match = re.fullmatch(r"(-?[0-9.]+)(em|px)?", str(value).strip())
        if not match:
            raise ValueError("unsupported letterSpacing %r" % (value,))
        amount, unit = float(match.group(1)), match.group(2) or "em"
    if unit == "px":
        raise ValueError("letterSpacing in px is not supported; use em")
    return amount


def entries(group):
    return [(k, v) for k, v in group.items() if not k.startswith("$")]


def generate(tokens):
    out = []
    emit = out.append
    emit("// GENERATED FILE. DO NOT EDIT.")
    emit("//")
    emit("// Source:    docs/design-tokens.json (DTCG export of DESIGN.md)")
    emit("// Generator: apps/macos/scripts/generate-theme.py")
    emit("// Check:     apps/macos/scripts/check-theme.sh (CI fails on drift)")
    emit("//")
    emit("// Raw design tokens only. Semantic roles (canvas, ink, encrypted, ...)")
    emit("// live in ThemeRoles.swift and are built from these values.")
    emit("")
    emit("import SwiftUI")
    emit("")
    emit("enum Theme {")

    emit("    /// `color.*`: sRGB components exactly as exported.")
    emit("    enum Palette {")
    for name, token in entries(tokens["color"]):
        value = token["$value"]
        if value.get("colorSpace", "srgb") != "srgb":
            raise ValueError("color %s is not sRGB" % name)
        r, g, b = value["components"][:3]
        alpha = value.get("alpha", 1)
        emit(
            "        static let %s = TokenColor(red: %s, green: %s, blue: %s, alpha: %s)"
            % (ident(name), num(r), num(g), num(b), num(alpha))
        )
    emit("    }")
    emit("")

    emit("    /// `spacing.*` in points.")
    emit("    enum Spacing {")
    for name, token in entries(tokens["spacing"]):
        emit("        static let %s: CGFloat = %s" % (ident(name), num(dimension(token))))
    emit("    }")
    emit("")

    emit("    /// `rounded.*` corner radii in points.")
    emit("    enum Radius {")
    for name, token in entries(tokens["rounded"]):
        emit("        static let %s: CGFloat = %s" % (ident(name), num(dimension(token))))
    emit("    }")
    emit("")

    emit("    /// `typography.*` scales.")
    emit("    enum TypeScale {")
    for name, token in entries(tokens["typography"]):
        value = token["$value"]
        size = dimension({"$value": value["fontSize"]})
        weight = int(value.get("fontWeight", 400))
        if weight not in WEIGHTS:
            raise ValueError("typography %s has unsupported weight %s" % (name, weight))
        # A scale with no lineHeight keeps `nil` (which means "the font's own
        # line", not zero). Since #93 the DTCG export carries all eight, so a
        # `nil` here means DESIGN.md dropped one, not that the exporter cannot
        # express it. Never invent a value the spec does not state.
        line_height = value.get("lineHeight")
        line_height = "nil" if line_height is None else num(line_height)
        emit(
            "        static let %s = TypeToken(size: %s, weight: %s, design: %s, "
            "lineHeight: %s, trackingEm: %s, relativeTo: %s)"
            % (
                ident(name),
                num(size),
                WEIGHTS[weight],
                design_of(value.get("fontFamily", "")),
                line_height,
                num(tracking_em(value.get("letterSpacing"))),
                RELATIVE_TO.get(name, ".body"),
            )
        )
    emit("    }")
    emit("}")
    emit("")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description="Generate Theme.swift from design tokens.")
    parser.add_argument("--tokens", default=DEFAULT_TOKENS)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    with open(args.tokens, encoding="utf-8") as handle:
        tokens = json.load(handle)
    source = generate(tokens)
    if args.stdout:
        sys.stdout.write(source)
        return 0
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(source)
    print("wrote %s" % os.path.relpath(args.out, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
