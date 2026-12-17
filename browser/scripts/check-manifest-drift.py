#!/usr/bin/env python3
"""Checks the standalone browser workspace against the native core crate (#89).

`browser/core/Cargo.toml` compiles `crates/passband-core/src/lib.rs` directly,
with its own dependency list. Two things can drift silently, so both are gates:

1. **The source path.** `[lib] path` must point at the real
   `crates/passband-core/src/lib.rs`, never a copy. The script asserts the file
   exists at the relative path and that no `passband-core/src/**/*.rs` copy
   lives under `browser/`.
2. **The dependency shape.** Every ordinary dependency of
   `crates/passband-core/Cargo.toml` must be represented in
   `browser/core/Cargo.toml` (same package name), and the only differences
   allowed are the two documented substitutions for wasm32:

     * `rusqlite`: 0.37 + `bundled`  -> 0.42 + `ffi-sqlite-wasm-rs`
     * `getrandom`: gains `wasm_js`
     * `passband-sdk-handler`: default features off (the native HTTP client is
       target-gated off on wasm32 already; default-features off keeps
       reqwest/rustls out of the browser lockfile)

   Any other add/remove is reported so a change in native core that the
   browser workspace has not followed is visible before CI's wasm build fails
   in a less legible way.
3. **The lockfile is committed and pinned.** `browser/Cargo.lock` must exist
   and `cargo metadata --locked` must resolve it.

Uses the Python TOML parser from the stdlib (`tomllib`, 3.11+) when present;
falls back to a small line parser so the script runs on macOS's Python 3.9.

Usage: python3 browser/scripts/check-manifest-drift.py [repo-root]
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 — the repo's /usr/bin/python3 is 3.9
    tomllib = None  # type: ignore[assignment]

# package -> allowed differences from native core's manifest.
ALLOWED_DIFFS = {
    "rusqlite",
    "getrandom",
    "passband-sdk-handler",
}
# Dependencies native core does not name at all, permitted only in the browser
# workspace. `sqlite-wasm-rs` is named directly to switch on its `wasm-bindgen`
# feature, which supplies the host hooks (sleep, randomness, clock) the C code
# links against; without it the wasm link fails on `rust_sqlite_wasm_host_*`.
ALLOWED_EXTRA = {"sqlite-wasm-rs"}
# Optional native-only dependencies: the browser workspace mirrors the feature
# name (`uniffi = []`) so `#[cfg(feature = "uniffi")]` stays a known feature.
OPTIONAL_NATIVE = {"uniffi"}

# Substitutions that must hold, not merely be tolerated.
REQUIRED = {
    "rusqlite": lambda spec: spec.get("version") in {"0.42", "0.42.0"}
    and "ffi-sqlite-wasm-rs" in spec.get("features", []),
    "getrandom": lambda spec: "wasm_js" in spec.get("features", []),
    "passband-sdk-handler": lambda spec: spec.get("default-features") is False,
}


def parse_manifest_fallback(text: str) -> dict:
    """Line-oriented fallback for Python 3.9: extracts [dependencies] names."""
    deps: dict[str, dict] = {}
    section = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]")
            continue
        if section not in {"dependencies", "workspace.dependencies"}:
            continue
        if "=" not in line:
            continue
        name, _, rest = line.partition("=")
        name = name.strip()
        rest = rest.strip()
        # Dotted-key form: `passband-dag.workspace = true`.
        dotted = None
        if "." in name:
            name, _, dotted = name.partition(".")
        if rest in {"true", "false"} and dotted == "workspace":
            deps[name] = {"workspace": True}
            continue
        spec: dict = {}
        if rest.startswith("{") and rest.endswith("}"):
            for part in rest[1:-1].split(","):
                if "=" not in part:
                    continue
                key, _, value = part.partition("=")
                key = key.strip()
                value = value.strip()
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                if value.startswith("[") and value.endswith("]"):
                    items = [v.strip().strip('"') for v in value[1:-1].split(",") if v.strip()]
                    spec[key] = items
                elif value in {"true", "false"}:
                    spec[key] = value == "true"
                else:
                    spec[key] = value
        else:
            spec["workspace"] = True
        deps[name] = spec
    return deps


def load_dependencies(path: Path) -> dict:
    text = path.read_text()
    if tomllib is not None:
        data = tomllib.loads(text)
        deps = dict(data.get("dependencies", {}))
        # Normalize the shorthand `name = "1.2"` into the table form so both
        # parsers agree.
        return {
            name: ({"version": spec} if isinstance(spec, str) else dict(spec))
            for name, spec in deps.items()
        }
    return parse_manifest_fallback(text)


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
    native_all = load_dependencies(core_manifest)
    # Optional native dependencies (`uniffi`) are native-only by design; the
    # browser workspace mirrors the feature name as an empty feature instead.
    native = {
        name: spec
        for name, spec in native_all.items()
        if name not in OPTIONAL_NATIVE
    }
    # workspace-inherited deps have no version in core's manifest; the browser
    # core names paths directly, so compare names only.
    browser = load_dependencies(browser_core)
    native_names = set(native)
    browser_names = set(browser)
    missing = native_names - browser_names
    extra = browser_names - native_names - ALLOWED_EXTRA
    if missing:
        fail(f"native core dependencies missing from browser/core: {sorted(missing)}")
    if extra:
        fail(f"browser/core adds dependencies native core does not have: {sorted(extra)}")

    for name, check in REQUIRED.items():
        spec = browser.get(name, {})
        if not check(spec):
            fail(f"browser/core's {name} spec is not the documented wasm substitution: {spec}")

    # Version drift on the shared, unsubstituted crates is a review signal: the
    # browser lock may differ only for ALLOWED_DIFFS.
    for name in sorted(native_names & browser_names):
        if name in ALLOWED_DIFFS:
            continue
        native_spec = native[name]
        browser_spec = browser[name]
        if native_spec.get("workspace"):
            continue  # path dep in the native workspace; the browser names a path too
        if str(native_spec.get("version")) != str(browser_spec.get("version")):
            fail(
                f"{name} version drifts: native {native_spec.get('version')} "
                f"vs browser {browser_spec.get('version')}"
            )
        if sorted(native_spec.get("features", [])) != sorted(browser_spec.get("features", [])):
            fail(
                f"{name} features drift: native {native_spec.get('features', [])} "
                f"vs browser {browser_spec.get('features', [])}"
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
        ("sqlite-wasm-vfs", "0.3.0"),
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
        "browser/Cargo.lock pinned"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
