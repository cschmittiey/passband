#!/usr/bin/env python3
"""Checks the standalone browser workspace against the native core crate (#89, #167).

`browser/core/Cargo.toml` compiles `crates/passband-core/src/lib.rs` directly,
with its own dependency list. Three things can drift silently, so all three are
gates:

1. **The source path.** `[lib] path` must point at the real
   `crates/passband-core/src/lib.rs`, never a copy. The script asserts the file
   exists at the relative path and that no `passband-core/src/**/*.rs` copy
   lives under `browser/`.
2. **The dependency shape.** Every ordinary dependency of
   `crates/passband-core/Cargo.toml` must be represented in
   `browser/core/Cargo.toml` (same package name), and the only differences
   allowed are the three documented substitutions for wasm32:

     * `rusqlite`: 0.37 + `bundled`  -> 0.42 + `ffi-sqlite-wasm-rs`
     * `getrandom`: gains `wasm_js`
     * `passband-sdk-handler`: default features off (the native HTTP client is
       target-gated off on wasm32 already; default-features off keeps
       reqwest/rustls out of the browser lockfile)

   Dependency aliases are compared by the effective package (`package = "..."`,
   or the dependency key when absent), so `foo = { package = "bar" }` in one
   manifest and `bar = "..."` in the other is drift, not a match.

   Any other add/remove is reported so a change in native core that the
   browser workspace has not followed is visible before CI's wasm build fails
   in a less legible way.
3. **Dev-dependencies and the shared unit tests (#167).** `browser/core`
   compiles the real core source, *including* its `#[cfg(test)] mod tests`, and
   `cargo clippy --all-targets` builds that lib test target for wasm32. So a
   crate that native core only names in `[dev-dependencies]` but that shared
   `src/**` unit-test code references must be visible to the browser workspace
   too. The rules:

     * `NATIVE_ONLY_DEV` is the reviewed, explicit set of native core
       dev-dependencies that are used only by native integration targets
       (`tests/`, `examples/`, `benches/`) and are never compiled by the
       browser workspace. Each entry must still exist in native core's
       `[dev-dependencies]`, must be referenced from at least one native-only
       target, must NOT be referenced from shared `src/**` code, and must NOT
       be mirrored in `browser/core`'s `[dev-dependencies]`. A stale exception
       fails.
     * Any other native dev-dependency must already be available to the browser
       workspace: either an ordinary `browser/core` `[dependencies]` entry or a
       matching `browser/core` `[dev-dependencies]` entry (same dependency key,
       same effective package, same version when native pins one, same
       features). Shared unit-test references are cited in the failure so the
       next `tempfile`-shaped break is obvious before CI.
     * `browser/core` may not add `[dev-dependencies]` native core does not
       have.

   This does NOT claim every dev-dependency must compile on wasm32: crates used
   only by integration tests or examples stay native-only through the explicit
   exception list plus the actual source-reference check.
   Target-specific dependency tables (`[target.'cfg(...)'.dev-dependencies]`)
   are not classified yet, so the gate **fails closed** on any `[target...]`
   table (header or root-dotted) in either manifest rather than letting a
   native-only entry hide from the checks above. A mirrored dev-dependency
   compares its *effective* `default-features`, unified with every ordinary and
   dev entry for the same *effective package* on each side — including entries
   under different alias keys, because Cargo unifies by package, not by key
   (it enables defaults when any matching entry leaves them on). When an ordinary `browser/core` dependency covers a native
   dev-dependency, that dependency must enable every feature (and default
   features) the dev entry requires, because native feature unification does
   not reach the separate browser manifest; the ordinary+dev unified
   default-features are compared for equality in both directions, and a native
   dev-only crate may be covered by an ordinary browser dependency instead of a
   mirrored dev entry, with exact feature equality outside the substitution
   delta. `ALLOWED_DIFFS` packages (`SUBSTITUTION_DELTAS`) exempt only their
   documented per-package delta (e.g. rusqlite `bundled` ->
   `ffi-sqlite-wasm-rs`, the exact native 0.37 -> browser 0.42/0.42.0 version
   pair, and the defaults change); every other native dev feature/default/
   version requirement on a substituted package is still compared. Any other
   pinned-version difference (e.g. a native dev rusqlite 0.38) fails as version
   drift in both the ordinary-coverage and mirrored-dev paths.
   Grouped `use` trees with renames (`use {tempfile as tf};`,
   `use ::{std::io, tempfile as tf};`) are scanned for shared unit-test crate
   references. Dotted dependency fields (`name.package`, `name.version`,
   `name.default-features`, `name.features`, ...) and root-level
   `dependencies.*` / `dev-dependencies.*` parse to the same shape in both
   parser paths. A second browser alias of a package native core already names
   ordinarily is still an extra dependency unless the alias-key mismatch itself
   is being reported.
4. **The lockfile is committed and pinned.** `browser/Cargo.lock` must exist
   and `cargo metadata --locked` must resolve it.

Uses the Python TOML parser from the stdlib (`tomllib`, 3.11+) when present;
falls back to a small line parser so the script runs on macOS's Python 3.9.
Both parsers produce the same shape:
`{"dependencies": {...}, "dev_dependencies": {...}, "target_tables": [...]}`.
Set `PASSBAND_MANIFEST_FORCE_FALLBACK=1` to force the line parser on 3.11+ (the
regression suite runs both paths).

Regression tests: `python3 browser/scripts/test_check_manifest_drift.py`.

Usage: python3 browser/scripts/check-manifest-drift.py [repo-root]
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 — the repo's /usr/bin/python3 is 3.9
    tomllib = None  # type: ignore[assignment]

# Exact per-package detail of the documented wasm substitutions. The key set
# is the only set of packages whose ordinary entries may differ from native
# core; the per-package deltas below are the ONLY exemptions allowed when a
# native dev-dependency also names one of them (#167). A native dev feature or
# default requirement outside these named deltas still has to be covered by
# the browser entry.
SUBSTITUTION_DELTAS: dict[str, dict[str, object]] = {
    "rusqlite": {
        "native_only_features": {"bundled"},
        "browser_only_features": {"ffi-sqlite-wasm-rs"},
        # Only the documented native 0.37 -> browser 0.42/0.42.0 substitution;
        # any other pinned-version difference (e.g. a native dev 0.38) is drift.
        "allowed_version_pairs": {
            ("0.37", "0.42"),
            ("0.37", "0.42.0"),
            ("0.37.0", "0.42"),
            ("0.37.0", "0.42.0"),
        },
        "default_features_exempt": True,
    },
    "getrandom": {
        "native_only_features": set(),
        "browser_only_features": {"wasm_js"},
        "allowed_version_pairs": set(),
        "default_features_exempt": False,
    },
    "passband-sdk-handler": {
        "native_only_features": set(),
        "browser_only_features": set(),
        "allowed_version_pairs": set(),
        "default_features_exempt": True,
    },
}
# package -> allowed differences from native core's manifest.
ALLOWED_DIFFS = set(SUBSTITUTION_DELTAS)
# Dependencies native core does not name at all, permitted only in the browser
# workspace. `sqlite-wasm-rs` is named directly to switch on its `wasm-bindgen`
# feature, which supplies the host hooks (sleep, randomness, clock) the C code
# links against; without it the wasm link fails on `rust_sqlite_wasm_host_*`.
ALLOWED_EXTRA = {"sqlite-wasm-rs"}
# Optional native-only dependencies: the browser workspace mirrors the feature
# name (`uniffi = []`, `e2ee = []`) so `#[cfg(feature = "...")]` stays a known
# feature, and never enables them. `passband-crypto` (#168) is native-only for
# the same reason `uniffi` is: OpenMLS + `getrandom` 0.2 do not build for
# `wasm32-unknown-unknown`, and the read-only web reader has no E2EE surface.
OPTIONAL_NATIVE = {"uniffi", "passband-crypto"}

# Substitutions that must hold, not merely be tolerated.
REQUIRED = {
    "rusqlite": lambda spec: spec.get("version") in {"0.42", "0.42.0"}
    and "ffi-sqlite-wasm-rs" in spec.get("features", []),
    "getrandom": lambda spec: "wasm_js" in spec.get("features", []),
    "passband-sdk-handler": lambda spec: spec.get("default-features") is False,
}

# Native core `[dev-dependencies]` that are only used by native integration
# targets (`tests/`, `examples/`, `benches/`) and are never compiled into the
# browser workspace. This is the reviewed exception set from #167: every entry
# is checked against the source tree on every run (must exist, must be used by
# a native-only target, must not be referenced from shared `src/**` code, must
# not be silently mirrored in browser/core).
NATIVE_ONLY_DEV = {
    "tempfile": "integration tests (`tests/**`) only; shared unit tests use a std-only TempDir",
    "passband-conformance": "integration tests (`tests/**`) only (link-budget simulation)",
    "ed25519-consensus": "examples (`examples/native_demo.rs`) only (fixture key generation)",
    "ml-dsa": "E2EE integration tests (`tests/e2ee.rs`) only (hybrid key-log fixtures, #168)",
}

# Cargo accepts both spellings for the table name.
_SECTION_KINDS = {
    "dependencies": "dependencies",
    "dev-dependencies": "dev_dependencies",
    "dev_dependencies": "dev_dependencies",
}

# Feature costs of a wasm substitution that are sanctioned by the docs. When a
# native dev-dependency names one of these packages, the exemption is limited to
# the exact documented delta: every other native feature/default requirement
# (e.g. rusqlite `functions`) must still be covered by the browser entry.
# Derived from each package's own published feature table plus the docs:
#   * rusqlite 0.37 has no `default` feature; 0.42's `default = ["cache",
#     "ffi-sqlite-wasm-rs"]` is why browser/core disables defaults and enables
#     `ffi-sqlite-wasm-rs`.
#   * getrandom gains `wasm_js`; defaults are not changed.
#   * passband-sdk-handler turns defaults off for wasm.


def _strip_native_sub_features(name: str, features) -> set[str]:
    """Drop native-only substitution features from a native requirement set."""
    out = set(features)
    delta = SUBSTITUTION_DELTAS.get(name)
    if delta is not None:
        native_only = delta["native_only_features"]
        assert isinstance(native_only, set)
        out = out - native_only
    return out


def _strip_browser_sub_features(name: str, features) -> set[str]:
    """Drop browser-only substitution features from a browser feature set."""
    out = set(features)
    delta = SUBSTITUTION_DELTAS.get(name)
    if delta is not None:
        browser_only = delta["browser_only_features"]
        assert isinstance(browser_only, set)
        out = out - browser_only
    return out


def _default_features_exempt(name: str) -> bool:
    """Whether a substitution deliberately changes default features."""
    delta = SUBSTITUTION_DELTAS.get(name)
    return bool(delta and delta["default_features_exempt"])


def _version_matches(name: str, native_version, browser_version) -> bool:
    """Versions match, except for an explicitly documented substitution pair."""
    if str(native_version) == str(browser_version):
        return True
    delta = SUBSTITUTION_DELTAS.get(name)
    if delta is None:
        return False
    allowed = delta["allowed_version_pairs"]
    assert isinstance(allowed, set)
    return (str(native_version), str(browser_version)) in allowed


# --- TOML parsers -----------------------------------------------------------


def _normalize_dep_table(table: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for name, spec in table.items():
        if isinstance(spec, str):
            out[name] = {"version": spec}
        elif isinstance(spec, dict):
            out[name] = dict(spec)
    return out


def parse_manifest_tomllib(text: str) -> dict:
    """Parse the two dependency tables with the stdlib TOML parser (3.11+)."""
    assert tomllib is not None
    data = tomllib.loads(text)
    dev = data.get("dev-dependencies", data.get("dev_dependencies", {}))
    target_tables: list[str] = []
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, block in target.items():
            if isinstance(block, dict):
                for kind in block:
                    target_tables.append(f"target.{cfg}.{kind}")
            else:
                target_tables.append(f"target.{cfg}")
    return {
        "dependencies": _normalize_dep_table(data.get("dependencies", {})),
        "dev_dependencies": _normalize_dep_table(dev),
        "target_tables": sorted(set(target_tables)),
    }


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on `sep` outside strings and bracket nesting."""
    parts: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    current: list[str] = []
    for ch in text:
        if quote is not None:
            current.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            current.append(ch)
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    return parts


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            continue
        if ch == "#":
            return line[:idx]
    return line


def _parse_scalar(value: str):
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1]
    if value == "true":
        return True
    if value == "false":
        return False
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_top_level(inner) if part.strip()]
    return value


def _parse_inline_table(rest: str) -> dict:
    spec: dict = {}
    inner = rest[1:-1]
    for part in _split_top_level(inner):
        if "=" not in part:
            continue
        key, _, value = part.partition("=")
        key = key.strip().strip('"').strip("'")
        value = value.strip()
        if key:
            spec[key] = _parse_scalar(value)
    return spec


def _bracket_balance(text: str) -> int:
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if quote is not None:
            if escaped:
                escaped = False
            elif ch == "\\" and quote == '"':
                escaped = True
            elif ch == quote:
                quote = None
            continue
        if ch in {'"', "'"}:
            quote = ch
            continue
        if ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
    return depth


def _split_dotted_key(raw: str) -> list[str]:
    """Split a TOML key on dots outside quoted segments (`"a.b".c` -> a.b, c)."""
    parts: list[str] = []
    for part in _split_top_level(raw, "."):
        part = part.strip()
        if len(part) >= 2 and part[0] == part[-1] and part[0] in {'"', "'"}:
            part = part[1:-1]
        parts.append(part)
    return parts


def _parse_dep_value(rest: str):
    """Scalar, array or inline-table value for a dotted dependency field."""
    rest = rest.strip()
    if rest.startswith("{") and rest.endswith("}"):
        return _parse_inline_table(rest)
    if rest in {"true", "false"}:
        return rest == "true"
    return _parse_scalar(rest)


def _assign_nested(table: dict, fields: list[str], value) -> None:
    node = table
    for field in fields[:-1]:
        child = node.get(field)
        if not isinstance(child, dict):
            child = {}
            node[field] = child
        node = child
    node[fields[-1]] = value


def parse_manifest_fallback(text: str) -> dict:
    """Line-oriented parser for Python 3.9: `[dependencies]` + `[dev-dependencies]`.

    Handles shorthand `name = "1.2"`, inline tables (including `package = ...`
    and multi-item `features = [...]`), dotted dependency fields
    (`name.version = "1.0"`, `name.package = "real"`, `name.workspace = true`,
    `name.default-features = false`, `name.features = [...]`) merged into the
    same per-dependency shape `tomllib` produces, subtables
    `[dev-dependencies.name]`, and arrays that span lines. Any `[target...]`
    header is recorded in `target_tables` so the gate can fail closed on it.
    """
    result: dict = {
        "dependencies": {},
        "dev_dependencies": {},
        "target_tables": [],
    }
    target_tables: set[str] = set()
    section_kind: str | None = None
    section_dep: str | None = None
    at_root = True
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        line = _strip_comment(lines[idx]).strip()
        idx += 1
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            at_root = False
            header = line[1:-1].strip()
            parts = _split_dotted_key(header)
            if parts and parts[0] == "target":
                target_tables.add(".".join(parts[:3]) if len(parts) >= 3 else ".".join(parts))
                section_kind = None
                section_dep = None
                continue
            kind = _SECTION_KINDS.get(parts[0]) if parts else None
            if kind is not None:
                section_kind = kind
                section_dep = parts[1] if len(parts) > 1 else None
            else:
                section_kind = None
                section_dep = None
            continue
        if "=" not in line:
            continue
        raw_key, _, rest = line.partition("=")
        rest = rest.strip()
        # Join a multi-line array/inline table until brackets balance.
        while _bracket_balance(rest) > 0 and idx < len(lines):
            rest = rest + " " + _strip_comment(lines[idx]).strip()
            idx += 1
        key_parts = _split_dotted_key(raw_key)
        if not key_parts or not key_parts[0]:
            continue
        if section_kind is None:
            if not at_root:
                continue
            # Valid root-level dotted dependency tables:
            # `dev-dependencies.tempfile = "3.27.0"` or
            # `dependencies.foo.version = "1.0"` before any [table] header.
            root_kind = _SECTION_KINDS.get(key_parts[0])
            if root_kind is not None and len(key_parts) >= 2 and key_parts[1]:
                dep_name = key_parts[1]
                dotted_fields = [part for part in key_parts[2:] if part]
                spec = result[root_kind].setdefault(dep_name, {})
                if not isinstance(spec, dict):
                    spec = {}
                    result[root_kind][dep_name] = spec
                if dotted_fields:
                    _assign_nested(spec, dotted_fields, _parse_dep_value(rest))
                elif rest.startswith("{") and rest.endswith("}"):
                    result[root_kind][dep_name] = _parse_inline_table(rest)
                elif rest in {"true", "false"}:
                    result[root_kind][dep_name] = {"workspace": rest == "true"}
                else:
                    spec["version"] = _parse_scalar(rest)
                continue
            # Root-dotted `target.'cfg(...)'.dev-dependencies.foo = ...` is
            # also a target table; fail closed like the header form.
            if key_parts[0] == "target" and len(key_parts) >= 3:
                target_tables.add(".".join(key_parts[:3]))
            continue
        dep_name = key_parts[0]
        dotted_fields = [part for part in key_parts[1:] if part]

        if section_dep is not None:
            spec = result[section_kind].setdefault(section_dep, {})
            if not isinstance(spec, dict):
                spec = {}
                result[section_kind][section_dep] = spec
            if dotted_fields:
                _assign_nested(spec, [dep_name] + dotted_fields, _parse_dep_value(rest))
            else:
                spec[dep_name] = _parse_dep_value(rest)
            continue

        if dotted_fields:
            spec = result[section_kind].setdefault(dep_name, {})
            if not isinstance(spec, dict):
                spec = {}
                result[section_kind][dep_name] = spec
            _assign_nested(spec, dotted_fields, _parse_dep_value(rest))
            continue
        if rest.startswith("{") and rest.endswith("}"):
            result[section_kind][dep_name] = _parse_inline_table(rest)
            continue
        if rest in {"true", "false"}:
            result[section_kind][dep_name] = {"workspace": rest == "true"}
            continue
        # Shorthand `name = "1.2"`.
        result[section_kind][dep_name] = {"version": _parse_scalar(rest)}
    result["target_tables"] = sorted(target_tables)
    return result


def parse_manifest(text: str) -> dict:
    force_fallback = os.environ.get("PASSBAND_MANIFEST_FORCE_FALLBACK") == "1"
    if tomllib is not None and not force_fallback:
        return parse_manifest_tomllib(text)
    return parse_manifest_fallback(text)


def load_manifest(path: Path) -> dict:
    return parse_manifest(path.read_text())


# --- Rust source reference scan (shared unit-test code vs native-only) -----


def strip_rust_noncode(text: str) -> str:
    """Blank out comments, strings and char literals while keeping newlines.

    Doc comments, nested block comments, raw strings (`r#"..."#`), byte strings
    and lifetimes are all handled so a comment or fixture string mentioning
    `tempfile::tempdir()` is not mistaken for a crate reference.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        # Raw strings: r"...", r#"..."#, br"...", br#"..."#
        if ch == "r" or (ch in {"b", "c"} and nxt == "r"):
            j = i + (1 if ch == "r" else 2)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                opener_end = j + 1
                out.append(" " * (opener_end - i))
                j = opener_end
                closer = '"' + "#" * hashes
                while j < n:
                    if text.startswith(closer, j):
                        out.append(" " * len(closer))
                        j += len(closer)
                        break
                    out.append("\n" if text[j] == "\n" else " ")
                    j += 1
                i = j
                continue
        # Normal/byte/c-string literals.
        if ch == '"' or (ch in {"b", "c"} and nxt == '"'):
            if ch == '"':
                out.append(" ")
                i += 1
            else:
                out.append("  ")
                i += 2
            while i < n:
                if text[i] == "\\":
                    out.append("  ")
                    i += 2
                    continue
                if text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        # Char literals vs lifetimes.
        if ch == "'":
            if i + 1 < n and text[i + 1] == "\\":
                j = min(i + 3, n)
                while j < n and text[j] != "'":
                    j += 1
                j = min(j + 1, n)
                out.append(" " * (j - i))
                i = j
                continue
            if i + 2 < n and text[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_USE_KEYWORDS = {"crate", "self", "super", "Self"}


def _use_tree_crates(tree: str) -> set[str]:
    """Top-level crate names in a Rust `use` tree (`use {a, b as c};` etc.)."""
    crates: set[str] = set()
    for part in _split_top_level(tree):
        part = part.strip()
        if not part:
            continue
        if part.startswith("::"):
            part = part[2:].strip()
        if part.startswith("{"):
            inner = part[1:]
            if inner.endswith("}"):
                inner = inner[:-1]
            crates |= _use_tree_crates(inner)
            continue
        # Leading identifier is the crate (or a keyword/local path).
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", part)
        if m and m.group(1) not in _USE_KEYWORDS:
            crates.add(m.group(1))
    return crates


def _use_statements(code: str) -> list[tuple[int, set[str]]]:
    """(line, crate names) for every `use ...;` statement in stripped code."""
    found: list[tuple[int, set[str]]] = []
    for m in re.finditer(r"\buse\b", code):
        start = m.end()
        depth = 0
        i = start
        while i < len(code):
            ch = code[i]
            if ch in "{(":
                depth += 1
            elif ch in "})":
                depth -= 1
            elif ch == ";" and depth <= 0:
                break
            i += 1
        if i >= len(code):
            continue
        tree = code[start:i]
        line = code.count("\n", 0, m.start()) + 1
        found.append((line, _use_tree_crates(tree)))
    return found


def references_crate_line(line: str, name: str) -> bool:
    """Does a stripped Rust line name the crate `name` as a path/use/extern crate?"""
    for ident in {name, name.replace("-", "_")}:
        pat = re.escape(ident)
        if re.search(rf"(?<![A-Za-z0-9_])(?:::)?{pat}\s*::", line):
            return True
        if re.search(rf"\buse\s+(?:::)?{pat}\b", line):
            return True
        if re.search(rf"\bextern\s+crate\s+{pat}\b", line):
            return True
        # Grouped use trees and renames: `use {name as x};`,
        # `use ::{std::io, name as x};`, `use a::{b, name};`.
        if re.search(rf"[{{,]\s*(?:::)?{pat}\s*(?:::|,|\}}|\bas\b)", line):
            if re.search(rf"\buse\b[^;]*\b{pat}\b", line):
                return True
    return False


def references_in_file(path: Path, name: str) -> list[int]:
    code = strip_rust_noncode(path.read_text(encoding="utf-8"))
    idents = {name, name.replace("-", "_")}
    lines: set[int] = {
        lineno
        for lineno, line in enumerate(code.splitlines(), start=1)
        if references_crate_line(line, name)
    }
    for line, crates in _use_statements(code):
        if crates & idents:
            lines.add(line)
    return sorted(lines)


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def shared_src_references(root: Path, crate_dir: Path, name: str) -> list[str]:
    refs: list[str] = []
    src = crate_dir / "src"
    if not src.is_dir():
        return refs
    for path in sorted(src.rglob("*.rs")):
        for lineno in references_in_file(path, name):
            refs.append(f"{_rel(root, path)}:{lineno}")
    return refs


def native_only_references(root: Path, crate_dir: Path, name: str) -> list[str]:
    refs: list[str] = []
    for sub in ("tests", "examples", "benches"):
        target = crate_dir / sub
        if not target.is_dir():
            continue
        for path in sorted(target.rglob("*.rs")):
            if references_in_file(path, name):
                refs.append(_rel(root, path))
    return refs


# --- Dependency helpers -----------------------------------------------------


def effective_package(name: str, spec: dict) -> str:
    package = spec.get("package")
    return package if isinstance(package, str) else name


def effective_default_features(spec: dict) -> bool:
    """Cargo semantics: absent `default-features` means default features on."""
    value = spec.get("default-features", spec.get("default_features"))
    return True if value is None else bool(value)


def package_default_features(
    dependencies: dict, dev_dependencies: dict, package: str
) -> bool:
    """Effective default features Cargo unifies for `package` in one manifest.

    Cargo unifies features per *effective package* within one build, across
    every ordinary and dev entry in the manifest — including entries under
    different alias keys (`native-alias = { package = "fake-widgets" }` vs
    `dev-alias = { package = "fake-widgets" }`). Defaults are enabled if any
    matching entry leaves them on. A missing side contributes no entry.
    """
    specs = [
        spec
        for table in (dependencies, dev_dependencies)
        for key, spec in table.items()
        if effective_package(key, spec) == package
    ]
    return any(effective_default_features(spec) for spec in specs)


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    core_manifest = root / "crates" / "passband-core" / "Cargo.toml"
    browser_core = root / "browser" / "core" / "Cargo.toml"
    browser_wasm = root / "browser" / "wasm" / "Cargo.toml"
    lock = root / "browser" / "Cargo.lock"

    failures = 0

    def fail(message: str) -> None:
        nonlocal failures
        failures += 1
        print(f"FAIL  {message}", file=sys.stderr)

    for path in (core_manifest, browser_core, browser_wasm, lock):
        if not path.is_file():
            fail(f"missing {path.relative_to(root)}")
    if failures:
        return 1

    # 1. Source path and no copies of core's source tree.
    browser_text = browser_core.read_text()
    expected_line = 'path = "../../crates/passband-core/src/lib.rs"'
    if expected_line not in browser_text:
        fail(f"browser/core/Cargo.toml must set [lib] path to {expected_line}")
    lib_path = (browser_core.parent / "../../crates/passband-core/src/lib.rs").resolve()
    if not lib_path.is_file():
        fail("browser/core's [lib] path does not resolve to the real core source")
    copies = [
        p
        for p in (root / "browser").rglob("*.rs")
        if "core/src" in p.as_posix() and p.parent.name == "src"
    ]
    for copy in copies:
        # Only the adapter (`wasm/src/*`) may hold Rust; a `browser/core/src/`
        # file would be a copy of core's source.
        if copy.parent == root / "browser" / "core" / "src":
            fail(f"browser/core/src holds a Rust source copy: {copy.relative_to(root)}")
    for name in ("lib.rs", "search.rs", "outbox.rs", "engine.rs", "sync.rs", "wire.rs"):
        if (root / "browser" / "core" / "src" / name).exists():
            fail(f"browser/core/src/{name} duplicates crates/passband-core/src/{name}")

    # 2. Dependency shape.
    native_manifest = load_manifest(core_manifest)
    browser_manifest = load_manifest(browser_core)
    native_dev = native_manifest["dev_dependencies"]
    browser_dev = browser_manifest["dev_dependencies"]
    native_dev_names = set(native_dev)
    browser_dev_names = set(browser_dev)

    # Target-specific dependency tables (`[target.'cfg(...)'.dev-dependencies]`,
    # `[...'.dependencies]`) are not classified yet, so fail closed: a
    # `cfg(not(target_arch = "wasm32"))` dev-dependency would otherwise be
    # invisible to the browser gate and preserve the #167 break.
    for rel, manifest in (
        ("crates/passband-core/Cargo.toml", native_manifest),
        ("browser/core/Cargo.toml", browser_manifest),
    ):
        for table in manifest.get("target_tables", []):
            fail(
                f"{rel} has a target-specific dependency table ({table}) that "
                "the drift gate does not classify yet; extend "
                "check-manifest-drift.py before relying on it (fail closed, #167)"
            )

    native_all = native_manifest["dependencies"]
    # Optional native dependencies (`uniffi`) are native-only by design; the
    # browser workspace mirrors the feature name as an empty feature instead.
    native = {
        name: spec
        for name, spec in native_all.items()
        if name not in OPTIONAL_NATIVE
    }
    # workspace-inherited deps have no version in core's manifest; the browser
    # core names paths directly, so compare names only.
    browser = browser_manifest["dependencies"]
    native_names = set(native)
    browser_names = set(browser)
    missing = native_names - browser_names
    extra = browser_names - native_names - ALLOWED_EXTRA
    alias_mismatch_browser_keys: set[str] = set()
    if missing:
        # If a missing native key's package is present under a different key
        # (an alias on one side only), say so: the shared source names the
        # alias, so a same-package rename is still drift. Only that renamed
        # browser key is excused from the `extra` gate, and only because the
        # alias mismatch is already failed here.
        browser_by_package = {
            effective_package(key, spec): key for key, spec in browser.items()
        }
        for name in sorted(missing):
            pkg = effective_package(name, native[name])
            other = browser_by_package.get(pkg)
            if other is not None and other != name:
                fail(
                    f"native core dependency {name} (package {pkg}) is aliased in "
                    f"browser/core as {other}: the alias key must match"
                )
                alias_mismatch_browser_keys.add(other)
        remaining = [
            name
            for name in sorted(missing)
            if browser_by_package.get(effective_package(name, native[name])) is None
        ]
        if remaining:
            fail(f"native core dependencies missing from browser/core: {remaining}")
    if extra:
        def _covered_by_native_dev(name: str) -> bool:
            """A native dev-only crate may be covered by an ordinary browser dep.

            The dev-dependency loop below then checks its package, version,
            features and unified default-features. NATIVE_ONLY_DEV entries are
            excluded (they must not compile in the browser workspace at all) and
            a browser dev entry is excluded (then it is mirrored, not covered).
            The browser key must still be native core's dev key for that
            package: a second arbitrary alias of a package native core already
            has as an ordinary dependency does NOT explain an extra key (that
            would weaken the pre-#167 extra-dependency gate).
            """
            if name in NATIVE_ONLY_DEV or name in browser_dev_names:
                return False
            dev_spec = native_dev.get(name)
            if dev_spec is None:
                return False
            return effective_package(name, dev_spec) == effective_package(
                name, browser[name]
            )

        unexplained = [
            name
            for name in sorted(extra)
            if name not in alias_mismatch_browser_keys
            and not _covered_by_native_dev(name)
        ]
        if unexplained:
            fail(
                f"browser/core adds dependencies native core does not have: {unexplained}"
            )

    for name, check in REQUIRED.items():
        spec = browser.get(name, {})
        if not check(spec):
            fail(f"browser/core's {name} spec is not the documented wasm substitution: {spec}")

    # Version drift on the shared, unsubstituted crates is a review signal: the
    # browser lock may differ only for ALLOWED_DIFFS. Aliases must resolve to
    # the same package: `foo = { package = "bar" }` is drift if the other
    # manifest names `bar` directly (or a different `package`).
    for name in sorted(native_names & browser_names):
        native_spec = native[name]
        browser_spec = browser[name]
        # An alias must name the same package on both sides even when the
        # version/features are an allowed wasm substitution.
        native_pkg = effective_package(name, native_spec)
        browser_pkg = effective_package(name, browser_spec)
        if native_pkg != browser_pkg:
            fail(
                f"dependencies {name} package drifts: native {native_pkg} "
                f"vs browser {browser_pkg}"
            )
        has_native_dev = (
            name in native_dev_names
            and name not in browser_dev_names
            and name not in NATIVE_ONLY_DEV
        )
        if name in ALLOWED_DIFFS and not has_native_dev:
            # The ordinary entry is a documented wasm substitution with no
            # native dev-dependency riding on it; the substitution delta was
            # validated by REQUIRED, but the version transition must still be
            # the documented pair (rusqlite 0.37 -> 0.42/0.42.0).
            if not native_spec.get("workspace") and not _version_matches(
                name, native_spec.get("version"), browser_spec.get("version")
            ):
                fail(
                    f"{name} version drifts: native {native_spec.get('version')} "
                    f"vs browser {browser_spec.get('version')}"
                )
            continue
        if native_spec.get("workspace"):
            continue  # path dep in the native workspace; the browser names a path too
        # A documented substitution may change only the version pair/defaults/
        # features its delta names; everything else, including a native dev
        # entry's requirements on a substituted package, is still compared.
        if not _version_matches(
            name, native_spec.get("version"), browser_spec.get("version")
        ):
            fail(
                f"{name} version drifts: native {native_spec.get('version')} "
                f"vs browser {browser_spec.get('version')}"
            )
        expected_features = _strip_native_sub_features(
            name, native_spec.get("features", [])
        )
        if has_native_dev:
            # The ordinary browser dependency is the only browser entry covering
            # a native dev-dependency, so it carries the unified ordinary+dev
            # feature requirements of native `cargo test`. Substitution-only
            # native features are not requirements; extra features with no
            # native ordinary or dev requirement behind them still fail.
            expected_features = expected_features | _strip_native_sub_features(
                name, native_dev[name].get("features", [])
            )
        browser_features = _strip_browser_sub_features(
            name, browser_spec.get("features", [])
        )
        if sorted(browser_features) != sorted(expected_features):
            fail(
                f"{name} features drift: native {sorted(expected_features)} "
                f"vs browser {browser_spec.get('features', [])}"
            )

    # 2b. Dev-dependencies and shared unit-test code (#167).
    crate_dir = root / "crates" / "passband-core"

    # browser/core must not invent dev-dependencies native core does not have.
    extra_dev = browser_dev_names - native_dev_names - set(NATIVE_ONLY_DEV)
    if extra_dev:
        fail(
            "browser/core adds dev-dependencies native core does not have: "
            f"{sorted(extra_dev)}"
        )

    for name in sorted(native_dev_names | set(NATIVE_ONLY_DEV)):
        native_spec = native_dev.get(name)
        browser_dev_spec = browser_dev.get(name)
        native_spec = native_spec if native_spec is not None else {}

        if name in NATIVE_ONLY_DEV:
            if name not in native_dev_names:
                fail(
                    f"NATIVE_ONLY_DEV lists {name} but crates/passband-core/Cargo.toml "
                    "has no such dev-dependency: stale exception"
                )
                continue
            if name in browser_dev_names:
                fail(
                    f"{name} is a native integration-only exception (NATIVE_ONLY_DEV) "
                    "and must not be mirrored in browser/core [dev-dependencies]"
                )
            shared_refs = shared_src_references(root, crate_dir, name)
            for ref in shared_refs:
                fail(
                    f"{name} is native integration-only (NATIVE_ONLY_DEV) but {ref} "
                    "references it from shared unit-test code compiled into "
                    "browser/core's test target; move the test to tests/ or make "
                    "it wasm-safe"
                )
            native_refs = native_only_references(root, crate_dir, name)
            if not shared_refs and not native_refs:
                fail(
                    f"{name} is listed in NATIVE_ONLY_DEV but no native-only target "
                    "(tests/, examples/, benches/) references it: stale exception"
                )
            continue

        # Mirrored dev-dependency: exact key, effective package, version and
        # features must match native core's dev entry, except for the exact
        # documented substitution delta of an ALLOWED_DIFFS package. Effective
        # default features are compared separately, taking the ordinary entry
        # on each side into account (Cargo unifies them).
        if browser_dev_spec is not None:
            native_pkg = effective_package(name, native_spec)
            browser_pkg = effective_package(name, browser_dev_spec)
            if native_pkg != browser_pkg:
                fail(
                    f"dev-dependencies {name} package drifts: native {native_pkg} "
                    f"vs browser {browser_pkg}"
                )
            if not native_spec.get("workspace") and not _version_matches(
                name, native_spec.get("version"), browser_dev_spec.get("version")
            ):
                fail(
                    f"dev-dependencies {name} version drifts: native "
                    f"{native_spec.get('version')} vs browser "
                    f"{browser_dev_spec.get('version')}"
                )
            expected_dev_features = _strip_native_sub_features(
                name, native_spec.get("features", [])
            )
            actual_dev_features = _strip_browser_sub_features(
                name, browser_dev_spec.get("features", [])
            )
            if sorted(expected_dev_features) != sorted(actual_dev_features):
                fail(
                    f"dev-dependencies {name} features drift: native "
                    f"{native_spec.get('features', [])} vs browser "
                    f"{browser_dev_spec.get('features', [])}"
                )
            # Cargo unifies default features across a package's ordinary and
            # dev entries, so compare the effective result on each side rather
            # than the dev entry alone. A substitution that intentionally
            # changes defaults (rusqlite 0.42, passband-sdk-handler) is the
            # only exemption.
            if not _default_features_exempt(name):
                native_defaults = package_default_features(
                    native_manifest["dependencies"],
                    native_manifest["dev_dependencies"],
                    native_pkg,
                )
                browser_defaults = package_default_features(
                    browser_manifest["dependencies"],
                    browser_manifest["dev_dependencies"],
                    browser_pkg,
                )
                if native_defaults != browser_defaults:
                    fail(
                        f"dev-dependencies {name} default-features drift: native "
                        f"{native_defaults} vs browser {browser_defaults}"
                    )
            continue

        # Not in browser dev-deps: an ordinary browser dependency already
        # covers it (minicbor, passband-dag, or a native dev-only crate the
        # browser uses ordinarily), as long as the alias/package, any native
        # version pin, and the dev entry's feature/default-feature
        # requirements agree. Native's ordinary dependency unified its features
        # with the dev entry in the native resolve, but that unification does
        # not reach the separate browser manifest, so the browser spec must
        # enable every feature (and default features) the dev entry needs, and
        # for a native dev-only crate it must not add features the native
        # requirement does not justify (outside intentional substitutions).
        if name in browser_names:
            browser_spec = browser[name]
            native_ordinary_spec = native_manifest["dependencies"].get(name)
            native_pkg = effective_package(name, native_spec)
            browser_pkg = effective_package(name, browser_spec)
            if native_pkg != browser_pkg:
                fail(
                    f"dev-dependencies {name} package drifts: native {native_pkg} "
                    f"vs browser {browser_pkg}"
                )
            if not native_spec.get("workspace") and not _version_matches(
                name, native_spec.get("version"), browser_spec.get("version")
            ):
                fail(
                    f"dev-dependencies {name} version drifts: native "
                    f"{native_spec.get('version')} vs browser {browser_spec.get('version')}"
                )
            expected_features = set()
            if native_ordinary_spec is not None:
                expected_features |= _strip_native_sub_features(
                    name, native_ordinary_spec.get("features", [])
                )
            expected_features |= _strip_native_sub_features(
                name, native_spec.get("features", [])
            )
            actual_features = _strip_browser_sub_features(
                name, browser_spec.get("features", [])
            )
            if native_ordinary_spec is None:
                # Native dev-only crate covered by an ordinary browser dep:
                # exact equality outside the substitution delta keeps
                # wasm-incompatible extra features from silently riding in.
                if sorted(actual_features) != sorted(expected_features):
                    fail(
                        f"dev-dependencies {name} features drift: native dev-only "
                        f"requirement {sorted(expected_features)} vs browser "
                        f"{browser_spec.get('features', [])} (browser/core's ordinary "
                        "dependency must match the native requirement exactly)"
                    )
            else:
                missing_features = sorted(expected_features - actual_features)
                if missing_features:
                    fail(
                        f"dev-dependencies {name} requires features {missing_features} "
                        "but browser/core's ordinary dependency does not enable "
                        f"them (native {sorted(expected_features)} vs "
                        f"browser {browser_spec.get('features', [])})"
                    )
            if not _default_features_exempt(name):
                native_defaults = package_default_features(
                    native_manifest["dependencies"],
                    native_manifest["dev_dependencies"],
                    native_pkg,
                )
                browser_defaults = package_default_features(
                    browser_manifest["dependencies"],
                    browser_manifest["dev_dependencies"],
                    browser_pkg,
                )
                if native_defaults != browser_defaults:
                    if native_defaults:
                        fail(
                            f"dev-dependencies {name} requires default features "
                            "(native unification enables them) but browser/core's "
                            "ordinary dependency disables default-features "
                            f"(default-features drift: native {native_defaults} vs "
                            f"browser {browser_defaults})"
                        )
                    else:
                        fail(
                            f"dev-dependencies {name} default-features drift: "
                            f"native {native_defaults} vs browser {browser_defaults} "
                            "(native unification disables default features but "
                            "browser/core's ordinary dependency enables them)"
                        )
            continue

        # Neither mirrored nor covered: shared unit-test code that references it
        # breaks wasm clippy. Cite the references so the next #165 is obvious.
        shared_refs = shared_src_references(root, crate_dir, name)
        hint = ""
        if shared_refs:
            hint = f"; shared unit-test code references it at {', '.join(shared_refs)}"
        fail(
            f"native core dev-dependency {name} is not mirrored: browser/core does "
            "not declare it in [dependencies] or browser/core [dev-dependencies]"
            f"{hint}; mirror it in browser/core [dev-dependencies] or review it "
            "into NATIVE_ONLY_DEV with a reason"
        )

    # The wasm adapter may depend on the browser core under its package name and
    # never on the native `passband-core` crate directly.
    wasm_text = browser_wasm.read_text()
    if "passband-core =" in wasm_text or 'passband-core"' in wasm_text.replace(
        'passband-core-browser"', ""
    ):
        fail("browser/wasm must depend on passband-core-browser, not native passband-core")
    if 'passband-core-browser = { path = "../core" }' not in wasm_text:
        fail("browser/wasm must depend on passband-core-browser at ../core")

    # 3. Lockfile sanity: the pinned versions the docs mention must be what the
    # lock holds, so a re-resolve cannot silently move them.
    lock_text = lock.read_text()
    for package, version in [
        ("rusqlite", "0.42.0"),
        ("sqlite-wasm-rs", "0.6.3"),
        ("sqlite-wasm-vfs", "0.3.1"),
        ("wasm-bindgen", "0.2.130"),
    ]:
        block = f'name = "{package}"\nversion = "{version}"'
        if block not in lock_text:
            fail(f"browser/Cargo.lock does not pin {package} {version}")

    if failures:
        return 1
    print(
        f"ok    browser/core compiles the real core source; {len(browser_names)} dependencies "
        f"match native core ({len(ALLOWED_DIFFS)} documented wasm substitutions); "
        f"{len(NATIVE_ONLY_DEV)} native integration-only dev-dependencies verified "
        f"({len(browser_dev)} mirrored dev-dependencies); browser/Cargo.lock pinned"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
