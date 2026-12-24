#!/usr/bin/env python3
"""Regression tests for `check-manifest-drift.py` (#167).

Each test builds a throwaway repository fixture with the same three manifests
the real gate reads (`crates/passband-core/Cargo.toml`, `browser/core/Cargo.toml`,
`browser/wasm/Cargo.toml`, plus `browser/Cargo.lock`) and runs the checker as a
subprocess. Both Python parser paths are exercised: the stdlib `tomllib` path
when the interpreter has it (3.11+) and the line-oriented fallback path forced
through `PASSBAND_MANIFEST_FORCE_FALLBACK=1`, which is the path macOS's system
Python 3.9 takes by default.

The first regression case is #165's exact shape: a `tempfile` reference inside
`crates/passband-core/src/engine.rs`'s `#[cfg(test)] mod tests` while
`browser/core` does not depend on it. The old checker compared only
`[dependencies]` and stayed green; this suite requires it to fail on the
reference and pass once the test uses the std-only `TempDir` again.

Usage: python3 browser/scripts/test_check_manifest_drift.py
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Importing the checker for its parser helpers must not leave a __pycache__ in
# the checkout (the test runs in CI from a clean tree).
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-manifest-drift.py"
REAL_ROOT = HERE.parents[1]

_spec = importlib.util.spec_from_file_location("check_manifest_drift", SCRIPT)
assert _spec is not None and _spec.loader is not None
checker_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker_module)

HAS_TOMLIB = checker_module.tomllib is not None
# (label, force_fallback). On 3.9 only fallback exists; on 3.11+ both run.
PARSER_VARIANTS = [("fallback", True)]
if HAS_TOMLIB:
    PARSER_VARIANTS.append(("tomllib", False))

NATIVE_MANIFEST = """\
[package]
name = "passband-core"
version = "0.1.0"

[lib]
path = "src/lib.rs"

[features]
default = ["e2ee"]
e2ee = ["dep:passband-crypto"]
uniffi = ["dep:uniffi", "uniffi/bindgen", "e2ee"]

[dependencies]
getrandom = "0.3"
passband-crypto = { workspace = true, optional = true }
passband-dag.workspace = true
passband-sdk-handler.workspace = true
rusqlite = { version = "0.37", features = ["bundled"] }
uniffi = { version = "0.33", optional = true }

[dev-dependencies]
ed25519-consensus = "2.1"
ml-dsa = { version = "0.1", default-features = false, features = ["zeroize"] }
passband-conformance.workspace = true
passband-dag.workspace = true
tempfile = "3.27.0"
"""

BROWSER_CORE_MANIFEST = """\
[package]
name = "passband-core-browser"
version = "0.1.0"
edition = "2024"

[lib]
name = "passband_core"
path = "../../crates/passband-core/src/lib.rs"
crate-type = ["rlib"]

[features]
uniffi = []
e2ee = []

[dependencies]
getrandom = { version = "0.3", features = ["wasm_js"] }
passband-dag = { path = "../../crates/passband-dag" }
passband-sdk-handler = { path = "../../crates/passband-sdk-handler", default-features = false }
rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs"] }
sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }
"""

WASM_MANIFEST = """\
[package]
name = "passband-browser"
version = "0.1.0"

[dependencies]
passband-core-browser = { path = "../core" }
"""

LOCKFILE = """\
[[package]]
name = "rusqlite"
version = "0.42.0"

[[package]]
name = "sqlite-wasm-rs"
version = "0.6.3"

[[package]]
name = "sqlite-wasm-vfs"
version = "0.3.1"

[[package]]
name = "wasm-bindgen"
version = "0.2.130"
"""

LIB_RS = """\
pub fn ok() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn plain_test() {
        assert_eq!(super::ok(), 1);
    }
}
"""

ENGINE_RS = """\
//! Shared core source compiled for native and wasm.
//!
//! Comments mention `tempfile`, `passband_conformance` and `ed25519_consensus`
//! on purpose: a comment or a string is not a crate reference.

/* Outer block comment /* nested mentions tempfile::tempdir() */ still comment:
   passband_conformance::link_budget */
pub fn engine() -> u32 {
    let note = "tempfile::tempdir()";
    let raw = r#"tempfile "passband_conformance::x" ed25519_consensus"#;
    let byte = b"tempfile";
    let life: &'static str = "ok";
    let c = 'x';
    let _ = (note, raw, byte, life, c);
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn plain() {
        assert_eq!(super::engine(), 1);
    }
}
"""

TESTS_ENGINE_RS = """\
#[test]
fn uses_native_only_crates() {
    let _dir = tempfile::tempdir().expect("tempdir");
    let _ = std::any::type_name::<passband_conformance::link_budget::LinkModel>();
    drop(_dir);
}
"""

EXAMPLE_RS = """\
fn main() {
    let _ = ed25519_consensus::SigningKey::from([0u8; 32]);
}
"""

E2EE_TESTS_RS = """\
#[test]
fn hybrid_key_log_fixture() {
    let _ = std::any::type_name::<ml_dsa::MlDsa65>();
}
"""

BASE_FILES = {
    "crates/passband-core/Cargo.toml": NATIVE_MANIFEST,
    "crates/passband-core/src/lib.rs": LIB_RS,
    "crates/passband-core/src/engine.rs": ENGINE_RS,
    "crates/passband-core/tests/engine.rs": TESTS_ENGINE_RS,
    "crates/passband-core/examples/native_demo.rs": EXAMPLE_RS,
    "crates/passband-core/tests/e2ee.rs": E2EE_TESTS_RS,
    "browser/core/Cargo.toml": BROWSER_CORE_MANIFEST,
    "browser/wasm/Cargo.toml": WASM_MANIFEST,
    "browser/Cargo.lock": LOCKFILE,
}


def write_fixture(root: Path, overrides: dict[str, str] | None = None) -> None:
    files = dict(BASE_FILES)
    if overrides:
        files.update(overrides)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def run_checker(root: Path, force_fallback: bool) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PASSBAND_MANIFEST_FORCE_FALLBACK", None)
    if force_fallback:
        env["PASSBAND_MANIFEST_FORCE_FALLBACK"] = "1"
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(root)],
        capture_output=True,
        text=True,
        env=env,
    )


def browser_with_dev(entries: str) -> str:
    return BROWSER_CORE_MANIFEST + "\n[dev-dependencies]\n" + entries


def edit_fixture(root: Path, rel: str, old: str, new: str) -> None:
    path = root / rel
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"fixture edit anchor missing in {rel}: {old!r}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


class ManifestDriftRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="pb167-manifest-drift-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        write_fixture(self.root)

    def assert_passes(self, root: Path, stdout_needle: str | None = None) -> None:
        for label, force_fallback in PARSER_VARIANTS:
            with self.subTest(parser=label):
                result = run_checker(root, force_fallback)
                self.assertEqual(
                    result.returncode,
                    0,
                    msg=f"[{label}] expected pass\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}",
                )
                if stdout_needle is not None:
                    self.assertIn(stdout_needle, result.stdout)

    def assert_fails(self, root: Path, *stderr_needles: str) -> None:
        for label, force_fallback in PARSER_VARIANTS:
            with self.subTest(parser=label):
                result = run_checker(root, force_fallback)
                self.assertNotEqual(
                    result.returncode,
                    0,
                    msg=f"[{label}] expected failure but checker passed\nstdout:\n{result.stdout}",
                )
                for needle in stderr_needles:
                    self.assertIn(
                        needle,
                        result.stderr,
                        msg=f"[{label}] missing {needle!r} in stderr:\n{result.stderr}",
                    )

    def test_baseline_fixture_passes(self) -> None:
        """Comments, raw strings, byte strings and lifetimes are not references."""
        self.assert_passes(self.root, stdout_needle="ok    browser/core compiles the real core source")

    def test_165_tempfile_in_shared_unit_tests_fails_then_passes_std_only(self) -> None:
        """#165 regression: a native-only dev-dep used by shared unit tests fails."""
        drifted = ENGINE_RS.replace(
            "    #[test]\n    fn plain() {\n        assert_eq!(super::engine(), 1);\n    }",
            "    #[test]\n    fn plain() {\n        assert_eq!(super::engine(), 1);\n    }\n\n"
            "    #[test]\n    fn uses_tempfile() {\n"
            "        let dir = tempfile::tempdir().expect(\"tempdir\");\n"
            "        drop(dir);\n"
            "    }",
        )
        self.assertNotEqual(drifted, ENGINE_RS)
        edit_fixture(self.root, "crates/passband-core/src/engine.rs", ENGINE_RS, drifted)
        # Failing before: old checker ignored [dev-dependencies] entirely.
        self.assert_fails(
            self.root,
            "tempfile",
            "native integration-only",
            "src/engine.rs:",
        )
        # Passing after: the std-only TempDir fix removes the reference.
        edit_fixture(self.root, "crates/passband-core/src/engine.rs", drifted, ENGINE_RS)
        self.assert_passes(self.root)

    def test_new_unmirrored_dev_dependency_used_by_shared_tests_fails(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nfake-widgets = "1.0"',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
            },
        )
        self.assert_fails(
            self.root,
            "fake-widgets",
            "src/engine.rs:",
            "does not declare it",
            "browser/core [dev-dependencies]",
        )

    def test_new_dev_dependency_mirrored_in_browser_dev_dependencies_passes(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nfake-widgets = "1.0"',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_with_dev('fake-widgets = "1.0"\n'),
            },
        )
        self.assert_passes(self.root)

    def test_unclassified_integration_only_dev_dependency_fails(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nintegration-helper = "1"',
        )
        tests = TESTS_ENGINE_RS.replace(
            "    let _dir = tempfile::tempdir().expect(\"tempdir\");",
            "    let _dir = tempfile::tempdir().expect(\"tempdir\");\n"
            "    let _ = integration_helper::run;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/tests/engine.rs": tests,
            },
        )
        self.assert_fails(self.root, "integration-helper", "NATIVE_ONLY_DEV")

    def test_mirrored_dev_dependency_alias_passes_and_alias_must_match(self) -> None:
        alias_line = 'widgetkit = { package = "real-widgets", version = "1.0" }'
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\n' + alias_line,
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = widgetkit::demo();",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_with_dev(alias_line + "\n"),
            },
        )
        self.assert_passes(self.root)

        # Same package under its real name does not provide the `widgetkit`
        # alias the shared source refers to.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            alias_line,
            'real-widgets = "1.0"',
        )
        self.assert_fails(self.root, "widgetkit")

        # Same alias key pointing at a different package is alias drift.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'real-widgets = "1.0"',
            'widgetkit = { package = "other-widgets", version = "1.0" }',
        )
        self.assert_fails(self.root, "widgetkit", "package drifts", "real-widgets", "other-widgets")

    def test_dev_dependency_subtable_form_passes(self) -> None:
        native = NATIVE_MANIFEST + (
            '\n[dev-dependencies.widgetkit]\npackage = "real-widgets"\nversion = "1.0"\n'
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = widgetkit::demo();",
        )
        browser = BROWSER_CORE_MANIFEST + (
            '\n[dev-dependencies.widgetkit]\npackage = "real-widgets"\nversion = "1.0"\n'
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser,
            },
        )
        self.assert_passes(self.root)

    def test_regular_dependency_alias_drift_fails(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'rusqlite = { version = "0.37", features = ["bundled"] }',
            'rusqlite = { version = "0.37", features = ["bundled"] }\n'
            'toolkit = { package = "real-toolkit", version = "1.0" }',
        )
        browser = BROWSER_CORE_MANIFEST.replace(
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }',
            'toolkit = { package = "real-toolkit", version = "1.0" }\n'
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "browser/core/Cargo.toml": browser,
            },
        )
        self.assert_passes(self.root)
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'package = "real-toolkit"',
            'package = "other-toolkit"',
        )
        self.assert_fails(self.root, "toolkit", "package drifts", "real-toolkit", "other-toolkit")
        # Same package under its real name instead of the native alias key is
        # still drift: the shared source refers to `toolkit`.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'toolkit = { package = "other-toolkit", version = "1.0" }',
            'real-toolkit = "1.0"',
        )
        self.assert_fails(self.root, "toolkit", "aliased in browser/core as real-toolkit")

    def test_stale_native_only_exception_fails(self) -> None:
        native = NATIVE_MANIFEST.replace('tempfile = "3.27.0"\n', "")
        tests = """\
#[test]
fn uses_native_only_crates() {
    let _ = std::any::type_name::<passband_conformance::link_budget::LinkModel>();
}
"""
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/tests/engine.rs": tests,
            },
        )
        self.assert_fails(self.root, "tempfile", "NATIVE_ONLY_DEV", "stale exception")

    def test_exception_without_native_only_reference_fails(self) -> None:
        tests = """\
#[test]
fn uses_native_only_crates() {
    let _ = std::any::type_name::<passband_conformance::link_budget::LinkModel>();
}
"""
        write_fixture(self.root, {"crates/passband-core/tests/engine.rs": tests})
        self.assert_fails(self.root, "tempfile", "no native-only target")

    def test_exception_also_mirrored_in_browser_fails(self) -> None:
        write_fixture(
            self.root,
            {"browser/core/Cargo.toml": browser_with_dev('tempfile = "3.27.0"\n')},
        )
        self.assert_fails(self.root, "tempfile", "native integration-only exception")

    def test_extra_browser_dev_dependency_fails(self) -> None:
        write_fixture(
            self.root,
            {"browser/core/Cargo.toml": browser_with_dev('surprise-tool = "1"\n')},
        )
        self.assert_fails(self.root, "surprise-tool", "dev-dependencies")

    def test_target_specific_native_dev_dependency_fails_closed(self) -> None:
        """[target.'cfg(not(wasm32))'.dev-dependencies] must not hide from the gate."""
        target_block = (
            '\n[target.\'cfg(not(target_arch = "wasm32"))\'.dev-dependencies]\n'
            'native-test-only = "1.0"\n'
        )
        native = NATIVE_MANIFEST + target_block
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = native_test_only::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
            },
        )
        self.assert_fails(
            self.root,
            "target-specific dependency table",
            "target.cfg(not(target_arch = \"wasm32\")).dev-dependencies",
            "fail closed",
        )
        # A target table in browser/core is also unclassified and fails closed.
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            target_block,
            "",
        )
        edit_fixture(
            self.root,
            "crates/passband-core/src/engine.rs",
            "        assert_eq!(super::engine(), 1);\n        let _ = native_test_only::Widget;",
            "        assert_eq!(super::engine(), 1);",
        )
        write_fixture(
            self.root,
            {
                "browser/core/Cargo.toml": BROWSER_CORE_MANIFEST
                + '\n[target.\'cfg(target_arch = "wasm32")\'.dependencies]\n'
                'wasm-extra = "1.0"\n',
            },
        )
        self.assert_fails(self.root, "target-specific dependency table", "browser/core/Cargo.toml")

    def test_mirrored_dev_dependency_default_features_must_match(self) -> None:
        """A mirrored dev-dep with default-features off must say so in browser/core."""
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\n'
            'fake-widgets = { version = "1.0", default-features = false }',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_with_dev('fake-widgets = "1.0"\n'),
            },
        )
        # Native disabled default features; browser leaving them on is drift.
        self.assert_fails(
            self.root,
            "fake-widgets",
            "default-features drift",
        )
        # Matching default-features = false passes.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = "1.0"',
            'fake-widgets = { version = "1.0", default-features = false }',
        )
        self.assert_passes(self.root)
        # Reverse mismatch: native leaves defaults on, browser disables them.
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'fake-widgets = { version = "1.0", default-features = false }',
            'fake-widgets = "1.0"',
        )
        self.assert_fails(self.root, "fake-widgets", "default-features drift")

    def test_ordinary_browser_dependency_must_cover_native_dev_features(self) -> None:
        """Native dev-only feature requirements are not unified into browser/core."""
        native = NATIVE_MANIFEST.replace(
            'getrandom = "0.3"',
            'fake-widgets = { version = "1.0", features = ["std"] }\ngetrandom = "0.3"',
        ).replace(
            'tempfile = "3.27.0"',
            'fake-widgets = { version = "1.0", features = ["derive"] }\ntempfile = "3.27.0"',
        )
        browser = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = { version = "1.0", features = ["std"] }\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser,
            },
        )
        # Ordinary browser dep covers the crate but not the dev-only `derive`.
        self.assert_fails(
            self.root,
            "fake-widgets",
            "requires features ['derive']",
            "ordinary dependency does not enable",
        )
        # Passing after: mirror the dev entry in browser/core [dev-dependencies].
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }',
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }\n'
            '\n[dev-dependencies]\n'
            'fake-widgets = { version = "1.0", features = ["derive"] }',
        )
        self.assert_passes(self.root)

    def test_ordinary_browser_dependency_disabling_default_features_fails_for_dev(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'getrandom = "0.3"',
            'fake-widgets = { version = "1.0", default-features = false }\ngetrandom = "0.3"',
        ).replace(
            'tempfile = "3.27.0"',
            'fake-widgets = "1.0"\ntempfile = "3.27.0"',
        )
        browser = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = { version = "1.0", default-features = false }\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "browser/core/Cargo.toml": browser,
            },
        )
        # Native dev entry uses default features; browser disables them.
        self.assert_fails(
            self.root,
            "fake-widgets",
            "requires default features",
        )

    def test_mirrored_dev_dependency_default_features_include_ordinary_unification(self) -> None:
        """Cargo unifies ordinary+dev defaults; mirrored dev entries alone are not enough."""
        shared_engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )

        def manifests(native_ordinary: str, native_dev: str, browser_ordinary: str, browser_dev: str) -> dict[str, str]:
            native = NATIVE_MANIFEST.replace(
                'getrandom = "0.3"',
                native_ordinary + '\ngetrandom = "0.3"',
            ).replace(
                'tempfile = "3.27.0"',
                native_dev + '\ntempfile = "3.27.0"',
            )
            browser = BROWSER_CORE_MANIFEST.replace(
                'getrandom = { version = "0.3", features = ["wasm_js"] }',
                browser_ordinary
                + '\ngetrandom = { version = "0.3", features = ["wasm_js"] }',
            ) + "\n[dev-dependencies]\n" + browser_dev + "\n"
            return {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": shared_engine,
                "browser/core/Cargo.toml": browser,
            }

        # Native ordinary entry leaves defaults on while its dev entry disables
        # them; browser disables them on both. Native enables `default`.
        write_fixture(
            self.root,
            manifests(
                'fake-widgets = { version = "1.0" }',
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
            ),
        )
        self.assert_fails(self.root, "fake-widgets", "default-features drift")

        # Reverse mismatch: native disables defaults on both; browser's ordinary
        # entry leaves them on even though its dev entry disables them.
        write_fixture(
            self.root,
            manifests(
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0" }',
                'fake-widgets = { version = "1.0", default-features = false }',
            ),
        )
        self.assert_fails(self.root, "fake-widgets", "default-features drift")

        # Passing after: both sides unify to defaults off.
        write_fixture(
            self.root,
            manifests(
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
                'fake-widgets = { version = "1.0", default-features = false }',
            ),
        )
        self.assert_passes(self.root)

    def test_dotted_dev_dependency_alias_package_drift_fails_in_both_parsers(self) -> None:
        """`widgetkit.package = ...` dotted syntax must be parsed like tomllib."""
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nwidgetkit.package = "real-widgets"\nwidgetkit.version = "1.0"',
        )
        browser = browser_with_dev(
            'widgetkit.package = "real-widgets"\nwidgetkit.version = "1.0"\n'
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = widgetkit::demo();",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser,
            },
        )
        self.assert_passes(self.root)

        # Same alias key pointing at a different package is alias drift.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'widgetkit.package = "real-widgets"',
            'widgetkit.package = "other-widgets"',
        )
        self.assert_fails(
            self.root,
            "widgetkit",
            "package drifts",
            "real-widgets",
            "other-widgets",
        )

    def test_ordinary_browser_dependency_covers_native_dev_only_defaults_both_directions(self) -> None:
        """Round-3: ordinary coverage must compare effective defaults for equality."""
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        native = NATIVE_MANIFEST.replace(
            'getrandom = "0.3"',
            'fake-widgets = { version = "1.0", default-features = false }\ngetrandom = "0.3"',
        ).replace(
            'tempfile = "3.27.0"',
            'fake-widgets = { version = "1.0", default-features = false }\ntempfile = "3.27.0"',
        )
        browser_on = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = "1.0"\ngetrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_on,
            },
        )
        # Native ordinary+dev unify defaults off; browser ordinary leaves them on.
        self.assert_fails(
            self.root,
            "fake-widgets",
            "default-features drift",
            "native False vs browser True",
        )
        # Passing after: browser ordinary also disables default features.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = "1.0"',
            'fake-widgets = { version = "1.0", default-features = false }',
        )
        self.assert_passes(self.root)
        # Reverse direction: native enables defaults, browser disables them.
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'fake-widgets = { version = "1.0", default-features = false }\ngetrandom = "0.3"',
            'fake-widgets = "1.0"\ngetrandom = "0.3"',
        )
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'fake-widgets = { version = "1.0", default-features = false }\ntempfile = "3.27.0"',
            'fake-widgets = "1.0"\ntempfile = "3.27.0"',
        )
        self.assert_fails(
            self.root,
            "fake-widgets",
            "requires default features",
            "native True vs browser False",
        )

    def test_ordinary_browser_dependency_covers_native_dev_only_crate(self) -> None:
        """Round-3: a native dev-only crate covered by an ordinary browser dep passes."""
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'fake-widgets = "1.0"\ntempfile = "3.27.0"',
        )
        browser = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = "1.0"\ngetrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser,
            },
        )
        self.assert_passes(self.root)
        # The ordinary coverage must still name the same effective package.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = "1.0"',
            'fake-widgets = { package = "other-widgets", version = "1.0" }',
        )
        self.assert_fails(self.root, "fake-widgets", "package drifts")
        # A NATIVE_ONLY_DEV exception still may not appear as an ordinary dep.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = { package = "other-widgets", version = "1.0" }\n',
            'tempfile = "3.27.0"\n',
        )
        self.assert_fails(
            self.root,
            "browser/core adds dependencies native core does not have",
            "tempfile",
        )

    def test_ordinary_browser_dependency_may_enable_features_required_by_native_dev(self) -> None:
        """Round-3: the documented remedy for dev-only features must pass."""
        native = NATIVE_MANIFEST.replace(
            'getrandom = "0.3"',
            'fake-widgets = { version = "1.0", features = ["std"] }\ngetrandom = "0.3"',
        ).replace(
            'tempfile = "3.27.0"',
            'fake-widgets = { version = "1.0", features = ["derive"] }\ntempfile = "3.27.0"',
        )
        browser = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = { version = "1.0", features = ["std", "derive"] }\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser,
            },
        )
        self.assert_passes(self.root)
        # A feature with no native ordinary or dev requirement is still drift.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = { version = "1.0", features = ["std", "derive"] }',
            'fake-widgets = { version = "1.0", features = ["std", "derive", "extra"] }',
        )
        self.assert_fails(
            self.root,
            "fake-widgets features drift",
            "native ['derive', 'std']",
            "vs browser ['std', 'derive', 'extra']",
        )
        # Without a native dev entry there is no justification for the extra
        # feature either.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = { version = "1.0", features = ["std", "derive", "extra"] }',
            'fake-widgets = { version = "1.0", features = ["std", "extra"] }',
        )
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'fake-widgets = { version = "1.0", features = ["derive"] }\ntempfile = "3.27.0"',
            'tempfile = "3.27.0"',
        )
        self.assert_fails(
            self.root,
            "fake-widgets features drift",
            "native ['std']",
            "vs browser ['std', 'extra']",
        )

    def test_second_ordinary_alias_for_existing_package_fails(self) -> None:
        """Round-4: a same-package native ordinary entry must not excuse a new alias key."""
        browser = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'getrandom = { version = "0.3", features = ["wasm_js"] }\n'
            'gr02 = { package = "getrandom", version = "0.2", features = ["custom"] }',
        )
        write_fixture(self.root, {"browser/core/Cargo.toml": browser})
        self.assert_fails(
            self.root,
            "browser/core adds dependencies native core does not have",
            "gr02",
        )
        # Passing control: only the documented alias-less key remains.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            '\ngr02 = { package = "getrandom", version = "0.2", features = ["custom"] }',
            "",
        )
        self.assert_passes(self.root)

    def test_allowed_diffs_do_not_exempt_native_dev_feature_requirements(self) -> None:
        """Round-4: rusqlite dev `functions` must be covered, not swallowed by ALLOWED_DIFFS."""
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'rusqlite = { version = "0.37", features = ["functions"] }\ntempfile = "3.27.0"',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n"
            "        let _ = rusqlite::functions::FunctionFlags::SQLITE_UTF8;",
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
            },
        )
        # Browser's ordinary rusqlite substitution lacks the native dev `functions`.
        self.assert_fails(
            self.root,
            "rusqlite",
            "functions",
        )
        # Passing after: the browser ordinary substitution carries the dev feature.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs"] }',
            'rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs", "functions"] }',
        )
        self.assert_passes(self.root)
        # Mirrored dev entry is also compared: native dev features minus the
        # documented substitution delta must match the browser dev entry.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs", "functions"] }',
            'rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs"] }',
        )
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }',
            'sqlite-wasm-rs = { version = "0.6.3", features = ["wasm-bindgen"] }\n'
            '\n[dev-dependencies]\n'
            'rusqlite = { version = "0.42", default-features = false, features = ["ffi-sqlite-wasm-rs"] }',
        )
        self.assert_fails(self.root, "dev-dependencies rusqlite features drift", "functions")

    def test_grouped_use_rename_reference_to_native_only_dev_fails(self) -> None:
        """Round-4: `use {tempfile as tf};` and `use ::{std::io, tempfile as tf};`."""
        forms = {
            "braced": "    use {tempfile as tf};\n    let _d = tf::tempdir();",
            "absolute-braced": "    use ::{std::io, tempfile as tf};\n    let _d = tf::tempdir();",
            "multiline-braced": "    use {\n        std::io,\n        tempfile as tf,\n    };\n    let _d = tf::tempdir();",
        }
        for label, body in forms.items():
            with self.subTest(form=label):
                engine = ENGINE_RS.replace(
                    "        assert_eq!(super::engine(), 1);",
                    "        assert_eq!(super::engine(), 1);\n        let _ = std::any::type_name::<std::io::Error>();\n" + body,
                )
                write_fixture(self.root, {"crates/passband-core/src/engine.rs": engine})
                self.assert_fails(
                    self.root,
                    "tempfile",
                    "native integration-only",
                    "src/engine.rs:",
                )
        # Control: a grouped use that does not name the crate passes.
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n"
            "        use ::{std::io, std::fmt as fm};\n"
            "        let _ = (std::any::type_name::<std::io::Error>(), fm::Error);",
        )
        write_fixture(self.root, {"crates/passband-core/src/engine.rs": engine})
        self.assert_passes(self.root)

    def test_dev_only_ordinary_coverage_rejects_unjustified_extra_features(self) -> None:
        """Round-4: native dev-only crate covered by an ordinary dep needs feature equality."""
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'fake-widgets = "1.0"\ntempfile = "3.27.0"',
        )
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = fake_widgets::Widget;",
        )
        browser_extra = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = { version = "1.0", features = ["native-tls"] }\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_extra,
            },
        )
        self.assert_fails(
            self.root,
            "fake-widgets",
            "features drift",
            "native-tls",
        )
        # Passing control: exact-match ordinary coverage still passes.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'fake-widgets = { version = "1.0", features = ["native-tls"] }',
            'fake-widgets = "1.0"',
        )
        self.assert_passes(self.root)

    def test_root_dotted_browser_dev_table_parse_and_mirror_fail(self) -> None:
        """Round-4: valid root-dotted `dev-dependencies.tempfile = ...` must fail on both parsers."""
        prefixed = 'dev-dependencies.tempfile = "3.27.0"\n' + BROWSER_CORE_MANIFEST
        write_fixture(self.root, {"browser/core/Cargo.toml": prefixed})
        self.assert_fails(
            self.root,
            "tempfile",
            "native integration-only exception",
        )
        for label, text in (("browser-root-dotted", prefixed),):
            with self.subTest(manifest=label):
                parsed = checker_module.parse_manifest_fallback(text)
                self.assertEqual(parsed["dev_dependencies"], {"tempfile": {"version": "3.27.0"}})
                if HAS_TOMLIB:
                    self.assertEqual(
                        parsed,
                        checker_module.parse_manifest_tomllib(text),
                    )
        # Root-dotted `dependencies.<name>.<field>` also parses the same shape
        # as tomllib.
        root_dotted = (
            'dependencies.widgetkit.package = "real-widgets"\n'
            'dependencies.widgetkit.version = "1.0"\n'
            'dependencies.widgetkit.default-features = false\n'
            'dependencies.widgetkit.features = ["a", "b"]\n'
            '[package]\nname = "root-dotted"\nversion = "0.1.0"\n'
        )
        parsed = checker_module.parse_manifest_fallback(root_dotted)
        self.assertEqual(
            parsed["dependencies"]["widgetkit"],
            {
                "package": "real-widgets",
                "version": "1.0",
                "default-features": False,
                "features": ["a", "b"],
            },
        )
        if HAS_TOMLIB:
            self.assertEqual(parsed, checker_module.parse_manifest_tomllib(root_dotted))

    def test_rusqlite_version_substitution_limited_to_documented_pair(self) -> None:
        """Round-6: only native 0.37 -> browser 0.42/0.42.0 is exempt on both paths."""
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = rusqlite::Connection;",
        )

        # Ordinary-coverage path: native dev 0.38 against browser ordinary 0.42
        # must fail; native dev 0.37 is the documented substitution control.
        native_038 = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'rusqlite = { version = "0.38" }\ntempfile = "3.27.0"',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native_038,
                "crates/passband-core/src/engine.rs": engine,
            },
        )
        self.assert_fails(
            self.root,
            "dev-dependencies rusqlite version drifts",
            "native 0.38",
            "vs browser 0.42",
        )
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'rusqlite = { version = "0.38" }',
            'rusqlite = { version = "0.37" }',
        )
        self.assert_passes(self.root)

        # Mirrored-dev path: native dev 0.38 against browser dev 0.42 must fail;
        # a mirrored native dev 0.37 is the documented substitution control.
        mirrored_browser = browser_with_dev(
            'rusqlite = { version = "0.42", default-features = false, '
            'features = ["ffi-sqlite-wasm-rs"] }\n'
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native_038,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": mirrored_browser,
            },
        )
        self.assert_fails(
            self.root,
            "dev-dependencies rusqlite version drifts",
            "native 0.38",
            "vs browser 0.42",
        )
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'rusqlite = { version = "0.38" }',
            'rusqlite = { version = "0.37" }',
        )
        self.assert_passes(self.root)

        # Non-substitution version drift still fails.
        write_fixture(self.root)
        native_widgets = NATIVE_MANIFEST.replace(
            'getrandom = "0.3"',
            'fake-widgets = "0.38"\ngetrandom = "0.3"',
        )
        browser_widgets = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'fake-widgets = "0.42"\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native_widgets,
                "browser/core/Cargo.toml": browser_widgets,
            },
        )
        self.assert_fails(
            self.root,
            "fake-widgets version drifts",
            "native 0.38",
            "vs browser 0.42",
        )

    def test_default_features_unify_by_effective_package_across_aliases(self) -> None:
        """Round-7: ordinary+dev defaults unify by effective package, not alias key."""
        engine = ENGINE_RS.replace(
            "        assert_eq!(super::engine(), 1);",
            "        assert_eq!(super::engine(), 1);\n        let _ = dev_alias::Widget;",
        )
        native_base = NATIVE_MANIFEST.replace(
            'getrandom = \"0.3\"',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\" }\ngetrandom = \"0.3\"',
        ).replace(
            'tempfile = \"3.27.0\"',
            'dev-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\ntempfile = \"3.27.0\"',
        )

        # Mirrored-dev path: native ordinary alias leaves defaults ON while
        # native dev alias disables them (Cargo unifies by package -> ON).
        # Browser disables defaults on both aliases (-> OFF). Must fail.
        browser_mirrored_off = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = \"0.3\", features = [\"wasm_js\"] }',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\n'
            'getrandom = { version = \"0.3\", features = [\"wasm_js\"] }',
        ) + (
            "\n[dev-dependencies]\n"
            'dev-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\n'
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native_base,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_mirrored_off,
            },
        )
        self.assert_fails(
            self.root,
            "dev-dependencies dev-alias default-features drift",
            "native True vs browser False",
        )
        # Matching control: browser ordinary alias leaves defaults ON too, so
        # both sides unify to ON and pass.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'native-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\n',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\" }\n',
        )
        self.assert_passes(self.root)
        # Matching all-defaults-off control: native ordinary alias also turns
        # defaults off, so both sides unify to OFF and pass.
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'native-alias = { package = \"fake-widgets\", version = \"1.0\" }',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }',
        )
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'native-alias = { package = \"fake-widgets\", version = \"1.0\" }\n',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\n',
        )
        self.assert_passes(self.root)

        # Ordinary-coverage path: browser has only an ordinary dep (no dev
        # entry); the native dev alias is covered by browser's ordinary alias.
        native_on = NATIVE_MANIFEST.replace(
            'getrandom = \"0.3\"',
            'native-alias = { package = \"fake-widgets\", version = \"1.0\" }\ngetrandom = \"0.3\"',
        ).replace(
            'tempfile = \"3.27.0\"',
            'dev-alias = { package = \"fake-widgets\", version = \"1.0\", '
            'default-features = false }\ntempfile = \"3.27.0\"',
        )
        browser_ordinary_off = BROWSER_CORE_MANIFEST.replace(
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
            'native-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n'
            'dev-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n'
            'getrandom = { version = "0.3", features = ["wasm_js"] }',
        )
        write_fixture(
            self.root,
            {
                "crates/passband-core/Cargo.toml": native_on,
                "crates/passband-core/src/engine.rs": engine,
                "browser/core/Cargo.toml": browser_ordinary_off,
            },
        )
        self.assert_fails(
            self.root,
            "dev-dependencies dev-alias requires default features",
            "native True vs browser False",
        )
        # Matching all-defaults-on control: browser ordinary aliases also leave
        # defaults on -> both sides unify to ON and pass.
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'native-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n',
            'native-alias = { package = "fake-widgets", version = "1.0" }\n',
        )
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'dev-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n',
            'dev-alias = { package = "fake-widgets", version = "1.0" }\n',
        )
        self.assert_passes(self.root)
        # Matching all-defaults-off control: native ordinary alias also turns
        # defaults off -> both sides unify to OFF and pass.
        edit_fixture(
            self.root,
            "crates/passband-core/Cargo.toml",
            'native-alias = { package = "fake-widgets", version = "1.0" }',
            'native-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }',
        )
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'native-alias = { package = "fake-widgets", version = "1.0" }\n',
            'native-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n',
        )
        edit_fixture(
            self.root,
            "browser/core/Cargo.toml",
            'dev-alias = { package = "fake-widgets", version = "1.0" }\n',
            'dev-alias = { package = "fake-widgets", version = "1.0", '
            'default-features = false }\n',
        )
        self.assert_passes(self.root)

    def test_real_repo_manifests_pass(self) -> None:
        self.assert_passes(REAL_ROOT, stdout_needle="ok    browser/core compiles the real core source")

    @unittest.skipIf(not HAS_TOMLIB, "tomllib requires Python 3.11+")
    def test_fixture_manifests_parse_identically_in_both_parsers(self) -> None:
        for rel in ("crates/passband-core/Cargo.toml", "browser/core/Cargo.toml"):
            with self.subTest(manifest=rel):
                text = (self.root / rel).read_text(encoding="utf-8")
                self.assertEqual(
                    checker_module.parse_manifest_fallback(text),
                    checker_module.parse_manifest_tomllib(text),
                )

    @unittest.skipIf(not HAS_TOMLIB, "tomllib requires Python 3.11+")
    def test_real_manifests_parse_identically_in_both_parsers(self) -> None:
        for rel in ("crates/passband-core/Cargo.toml", "browser/core/Cargo.toml"):
            with self.subTest(manifest=rel):
                text = (REAL_ROOT / rel).read_text(encoding="utf-8")
                self.assertEqual(
                    checker_module.parse_manifest_fallback(text),
                    checker_module.parse_manifest_tomllib(text),
                )

    @unittest.skipIf(not HAS_TOMLIB, "tomllib requires Python 3.11+")
    def test_alias_fixture_parses_identically_in_both_parsers(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nwidgetkit = { package = "real-widgets", version = "1.0" }\n'
            '\n[dev-dependencies.otherkit]\npackage = "other-widgets"\nversion = "2.0"\n',
        )
        browser = browser_with_dev('widgetkit = { package = "real-widgets", version = "1.0" }\n')
        for label, text in (("native", native), ("browser", browser)):
            with self.subTest(manifest=label):
                self.assertEqual(
                    checker_module.parse_manifest_fallback(text),
                    checker_module.parse_manifest_tomllib(text),
                )

    @unittest.skipIf(not HAS_TOMLIB, "tomllib requires Python 3.11+")
    def test_dotted_fields_parse_identically_in_both_parsers(self) -> None:
        native = NATIVE_MANIFEST.replace(
            'passband-dag.workspace = true\npassband-sdk-handler.workspace = true',
            'passband-dag.workspace = true\npassband-sdk-handler.workspace = true\n'
            'topkit.package = "real-topkit"\ntopkit.version = "1.0"\n'
            'topkit.default-features = false\ntopkit.features = ["a", "b"]',
        ).replace(
            'tempfile = "3.27.0"',
            'tempfile = "3.27.0"\nwidgetkit.package = "real-widgets"\n'
            'widgetkit.version = "1.0"\nwidgetkit.features = [\n  "x",\n  "y",\n]',
        )
        browser = browser_with_dev(
            'widgetkit.package = "real-widgets"\nwidgetkit.version = "1.0"\n'
        )
        for label, text in (("native", native), ("browser", browser)):
            with self.subTest(manifest=label):
                self.assertEqual(
                    checker_module.parse_manifest_fallback(text),
                    checker_module.parse_manifest_tomllib(text),
                )

    @unittest.skipIf(not HAS_TOMLIB, "tomllib requires Python 3.11+")
    def test_target_table_fixture_parses_identically_in_both_parsers(self) -> None:
        native = NATIVE_MANIFEST + (
            '\n[target.\'cfg(not(target_arch = "wasm32"))\'.dev-dependencies]\n'
            'native-test-only = "1.0"\n'
        )
        browser = BROWSER_CORE_MANIFEST + (
            '\n[target.\'cfg(target_arch = "wasm32")\'.dependencies]\n'
            'wasm-extra = { version = "1.0", default-features = false, features = ["a", "b"] }\n'
        )
        for label, text in (("native", native), ("browser", browser)):
            with self.subTest(manifest=label):
                self.assertEqual(
                    checker_module.parse_manifest_fallback(text),
                    checker_module.parse_manifest_tomllib(text),
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
