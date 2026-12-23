#!/usr/bin/env python3
"""Enforces the read-only export surface of the browser reader (#89, #14).

The default `passband_browser` artifact is what `apps/web` (#14) ships. Its
generated `.d.ts` must export ONLY the read-only surface:

    class Reader      list_board_posts, get_thread, search, free
    function install_opfs
    function open_space
    function list_board_posts, get_thread, search   (the #14 free-function names)
    (wasm-bindgen's own init/Sync exports)

No authoring, no write, no outbox, no naming-op, no test hook. This script
fails when a name outside the allow-list appears, and when a required name is
missing — so a feature-gated hook leaking into the default build is caught in
CI rather than by review.

Usage: python3 browser/scripts/check-exports.py <reader-dir> [<test-dir>]
  <reader-dir>  directory holding passband_browser.d.ts for the default build
  <test-dir>    optional directory holding passband_browser.d.ts for the
                `test-ingest` build; when given, the test hooks must be
                present there and absent from the reader.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

READER_FUNCTIONS = {
    "install_opfs",
    "open_space",
    "list_board_posts",
    "get_thread",
    "search",
}
READER_METHODS = {"list_board_posts", "get_thread", "search", "free"}
REQUIRED_FUNCTIONS = {"install_opfs", "open_space"}
REQUIRED_METHODS = {"list_board_posts", "get_thread", "search"}
TEST_HOOKS = {
    "test_journal_mode",
    "test_ingest_fixture",
    "test_core_timeline",
    "test_atomically_rollback",
    "test_cursor",
    "test_register_space",
    "test_outbox_enqueue",
    "test_outbox",
}

FUNCTION_RE = re.compile(r"^export function ([A-Za-z0-9_]+)\s*\(")
CLASS_RE = re.compile(r"^export class ([A-Za-z0-9_]+)")
# A class member may carry a modifier before its name: wasm-bindgen emits
# `static name(`, `async name(`, `get name(): T;`, `set name(v: T);` and
# `readonly name: T;` for the corresponding Rust shapes. Matching the bare
# `name(` form only would let each of those through the allow-list.
MEMBER_MODIFIERS = r"(?:static\s+|async\s+|get\s+|set\s+|readonly\s+)*"
METHOD_RE = re.compile(rf"^\s+{MEMBER_MODIFIERS}([A-Za-z0-9_]+)\s*\(")
FIELD_RE = re.compile(rf"^\s+{MEMBER_MODIFIERS}([A-Za-z0-9_]+)\s*[:?]")
# Every other export has to be one of these exact declarations. Matching what is
# allowed, rather than listing the forms that are not, means a spelling nobody
# thought of (`export let`, `export { x }`, `export declare ...`) fails.
INIT_RE = re.compile(
    r"^export (?:type|interface) (InitInput|InitOutput|SyncInitInput)\b"
    r"|^export default function __wbg_init\b"
)


def parse_dts(path: Path) -> tuple[dict[str, set[str]], set[str]]:
    """Returns ({class: methods}, top-level functions).

    Every class member is collected, whether it is a method, a static, an async
    method, a getter, a setter or a field: the caller compares the whole set
    against an allow-list, so a member the parser missed would never be checked.
    """
    classes: dict[str, set[str]] = {}
    functions: set[str] = set()
    current: str | None = None
    for line in path.read_text().splitlines():
        m = FUNCTION_RE.match(line)
        if m:
            functions.add(m.group(1))
            current = None
            continue
        m = CLASS_RE.match(line)
        if m:
            current = m.group(1)
            classes.setdefault(current, set())
            continue
        if current is not None:
            if line.startswith("}"):
                current = None
                continue
            m = METHOD_RE.match(line)
            if m:
                name = m.group(1)
                # `constructor` is allowed only as the private constructor
                # (`private constructor();`); a public one is extra surface.
                if name == "constructor":
                    if not re.match(r"^\s+private\s+constructor\s*\(", line):
                        classes[current].add("constructor")
                    continue
                classes[current].add(qualify(line, name))
                continue
            m = FIELD_RE.match(line)
            if m and m.group(1) != "private":
                classes[current].add(qualify(line, m.group(1)))
    return classes, functions


def qualify(line: str, name: str) -> str:
    """A member's allow-list key: `static foo` and an instance `foo` are
    different members, so a static write alongside an allowed instance method
    is not hidden behind the same name."""
    return f"static {name}" if re.match(r"^\s+static\s+", line) else name


def fail(message: str) -> int:
    print(f"FAIL  {message}", file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    reader_dir = Path(sys.argv[1])
    test_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    failures = 0

    reader = reader_dir / "passband_browser.d.ts"
    if not reader.is_file():
        return fail(f"missing {reader}")

    classes, functions = parse_dts(reader)
    if set(classes) != {"Reader"}:
        failures += fail(f"reader exports classes {sorted(classes)}, expected only Reader")
        return 1

    methods = classes["Reader"]
    unknown_methods = methods - READER_METHODS
    if unknown_methods:
        failures += fail(f"Reader exposes non-reader methods: {sorted(unknown_methods)}")
    missing_methods = REQUIRED_METHODS - methods
    if missing_methods:
        failures += fail(f"Reader is missing read methods: {sorted(missing_methods)}")

    expected_functions = READER_FUNCTIONS | {"initSync", "__wbg_init"}
    unknown_functions = functions - expected_functions
    if unknown_functions:
        failures += fail(f"reader exports unexpected functions: {sorted(unknown_functions)}")
    missing_functions = REQUIRED_FUNCTIONS - functions
    if missing_functions:
        failures += fail(f"reader is missing required functions: {sorted(missing_functions)}")

    leaked_hooks = (functions | methods) & TEST_HOOKS
    if leaked_hooks:
        failures += fail(f"test hooks leaked into the default reader: {sorted(leaked_hooks)}")

    for line in reader.read_text().splitlines():
        if not line.lstrip().startswith("export"):
            continue
        if not any(r.match(line) for r in (FUNCTION_RE, CLASS_RE, INIT_RE)):
            failures += fail(f"unexpected reader export: {line.strip()}")

    # Textual guard on the generated JS too: no `test_*` binding anywhere.
    js = reader_dir / "passband_browser.js"
    if js.is_file():
        leaked = sorted(set(re.findall(r"\btest_[a-z_]+", js.read_text())))
        leaked = [name for name in leaked if name in TEST_HOOKS]
        if leaked:
            failures += fail(f"test hooks present in reader JS: {leaked}")

    if test_dir is not None:
        test_dts = test_dir / "passband_browser.d.ts"
        if not test_dts.is_file():
            failures += fail(f"missing {test_dts}")
        else:
            _, test_functions = parse_dts(test_dts)
            missing = TEST_HOOKS - test_functions
            if missing:
                failures += fail(f"test-ingest build is missing hooks: {sorted(missing)}")

    if failures:
        return 1
    print(
        "ok    reader surface is read-only: functions{"
        + ", ".join(sorted(functions & READER_FUNCTIONS))
        + "} + Reader{"
        + ", ".join(sorted(methods - {"free"}))
        + "}"
    )
    if test_dir is not None:
        print(f"ok    test-ingest separate: {len(TEST_HOOKS)} hooks present only there")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
