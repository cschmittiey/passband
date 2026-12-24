#!/usr/bin/env python3
"""Regression tests for `check-licenses.py`.

Each case builds a tiny cargo workspace in a temp dir and runs the checker as a
subprocess. The bypasses the old manifest-grep script allowed must now fail,
each reaching a `GPL-3.0-only` crate whose name carries no copyleft keyword:

  * a direct path dependency
  * a renamed dependency (`innocent = { package = "quietlib", ... }`)
  * a table-form dependency (`[dependencies.quietlib]`)
  * a target-specific dependency (`[target.'cfg(unix)'.dependencies]`)
  * a transitive dependency through a permissive middle crate

plus a dual-licensed crate linking the AGPL hub by path, a member outside
`crates/` with the wrong license, and a wrong member license. A clean workspace
and a dependency with a permissive alternative (`MIT OR ... OR LGPL-...`) pass.

Usage: python3 scripts/test-check-licenses.py
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-licenses.py"


def write_manifest(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def run_checker(root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(root)],
        capture_output=True,
        text=True,
        check=False,
    )


def workspace(root: Path, member_manifests: dict[str, str]) -> None:
    names = list(member_manifests)
    write_manifest(
        root / "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [" + ", ".join(f'"{n}"' for n in names) + "]\n",
    )
    for rel, text in member_manifests.items():
        write_manifest(root / rel / "Cargo.toml", text)
        write_manifest(root / rel / "src" / "lib.rs", "")
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=root,
        capture_output=True,
        check=False,
    )


def pkg(name: str, license_expr: str, extra: str = "") -> str:
    return (
        f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2024"\n'
        f'license = "{license_expr}"\n{extra}'
    )


class LicenseBoundary(unittest.TestCase):
    def test_clean_dual_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(
                root,
                {"crates/good": pkg("good", "Apache-2.0 OR MIT")},
            )
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_member_license_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(root, {"crates/bad": pkg("bad", "GPL-3.0-only")})
            result = run_checker(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("expected license", result.stderr)

    def test_member_outside_crates_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(root, {"extra/thing": pkg("thing", "GPL-3.0-only")})
            result = run_checker(root)
            self.assertEqual(result.returncode, 1)

    def test_dual_crate_linking_the_hub_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(
                root,
                {
                    "crates/passband-hub": pkg(
                        "passband-hub", "AGPL-3.0-only", "\n[lib]\npath = \"src/lib.rs\"\n"
                    ),
                    "crates/client": pkg(
                        "client",
                        "Apache-2.0 OR MIT",
                        '\n[dependencies]\npassband-hub = { path = "../passband-hub" }\n',
                    ),
                },
            )
            result = run_checker(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("AGPL", result.stderr)

    def test_copyleft_dependency_with_permissive_alternative_passes(self) -> None:
        # `MIT OR Apache-2.0 OR LGPL-2.1-or-later` has a permissive choice (r-efi).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(
                root,
                {"crates/good": pkg("good", "MIT OR Apache-2.0 OR LGPL-2.1-or-later")},
            )
            result = run_checker(root)
            # The member itself must be exactly the dual expression, so this fails
            # on the member line and not on license parsing.
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("unrecognized", result.stderr)

    def test_legacy_slash_license_is_parseable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(
                root,
                {"crates/good": pkg("good", "Apache-2.0 / MIT")},
            )
            result = run_checker(root)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("unrecognized", result.stderr)


def vendored(base: Path, name: str, license_expr: str, extra: str = "") -> None:
    """A path crate *outside* the workspace root, so it is a dependency in the
    resolve graph rather than an automatic workspace member."""
    write_manifest(base / "vendor" / name / "Cargo.toml", pkg(name, license_expr, extra))
    write_manifest(base / "vendor" / name / "src" / "lib.rs", "")


class CopyleftDependencies(unittest.TestCase):
    """The bypasses the old manifest-grep script let through, by declaration form.

    Each dual-licensed member reaches a `GPL-3.0-only` crate whose name carries
    no copyleft keyword. Only reading the resolved package's declared license
    catches all of these.
    """

    def run_case(self, dependency_block: str, with_mid: bool = False) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vendored(base, "quietlib", "GPL-3.0-only")
            if with_mid:
                vendored(
                    base,
                    "midlib",
                    "MIT",
                    '\n[dependencies]\nquietlib = { path = "../quietlib" }\n',
                )
            root = base / "ws"
            workspace(
                root,
                {"crates/client": pkg("client", "Apache-2.0 OR MIT", dependency_block)},
            )
            return run_checker(root)

    def assert_flags_quietlib(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("quietlib", result.stderr)
        self.assertIn("GPL-3.0-only", result.stderr)

    def test_direct_gpl_dependency_fails(self) -> None:
        self.assert_flags_quietlib(
            self.run_case('\n[dependencies]\nquietlib = { path = "../../../vendor/quietlib" }\n')
        )

    def test_renamed_gpl_dependency_fails(self) -> None:
        self.assert_flags_quietlib(
            self.run_case(
                '\n[dependencies]\ninnocent = { package = "quietlib", path = "../../../vendor/quietlib" }\n'
            )
        )

    def test_table_form_gpl_dependency_fails(self) -> None:
        self.assert_flags_quietlib(
            self.run_case('\n[dependencies.quietlib]\npath = "../../../vendor/quietlib"\n')
        )

    def test_target_specific_gpl_dependency_fails(self) -> None:
        self.assert_flags_quietlib(
            self.run_case(
                "\n[target.'cfg(unix)'.dependencies]\n"
                'quietlib = { path = "../../../vendor/quietlib" }\n'
            )
        )

    def test_transitive_gpl_dependency_fails(self) -> None:
        self.assert_flags_quietlib(
            self.run_case(
                '\n[dependencies]\nmidlib = { path = "../../../vendor/midlib" }\n',
                with_mid=True,
            )
        )

    def test_gpl_second_version_of_a_permissive_dependency_fails(self) -> None:
        # Two versions of one name, one MIT and one GPL. Deduplicating by name
        # checked whichever came first, so the result depended on hash order: run
        # it under several seeds.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for directory, version, license_expr in [
                ("old", "0.1.0", "MIT"),
                ("new", "0.2.0", "GPL-3.0-only"),
            ]:
                manifest = pkg("quietlib", license_expr).replace("0.1.0", version)
                write_manifest(base / "vendor" / directory / "Cargo.toml", manifest)
                write_manifest(base / "vendor" / directory / "src" / "lib.rs", "")
            root = base / "ws"
            deps = (
                "\n[dependencies]\n"
                'first = { package = "quietlib", path = "../../../vendor/old" }\n'
                'second = { package = "quietlib", path = "../../../vendor/new" }\n'
            )
            workspace(root, {"crates/client": pkg("client", "Apache-2.0 OR MIT", deps)})
            for seed in range(8):
                with self.subTest(seed=seed):
                    result = subprocess.run(
                        [sys.executable, str(SCRIPT), str(root)],
                        capture_output=True,
                        text=True,
                        check=False,
                        env={**os.environ, "PYTHONHASHSEED": str(seed)},
                    )
                    self.assert_flags_quietlib(result)

    def test_workspace_declared_only_by_a_sub_table_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(root, {"crates/good": pkg("good", "Apache-2.0 OR MIT")})
            write_manifest(
                root / "nested" / "Cargo.toml",
                pkg("nested", "GPL-3.0-only", "\n[workspace.package]\nedition = \"2024\"\n"),
            )
            write_manifest(root / "nested" / "src" / "lib.rs", "")
            subprocess.run(
                ["cargo", "generate-lockfile", "--offline"],
                cwd=root / "nested",
                capture_output=True,
                check=False,
            )
            result = run_checker(root)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("nested", result.stderr)

    def test_gpl_dependency_behind_an_optional_feature_fails(self) -> None:
        # An optional dependency is absent from a default-feature resolve. The
        # gate reads the all-features graph, so a GPL crate behind `dep:` is
        # still seen.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vendored(base, "quietlib", "GPL-3.0-only")
            root = base / "ws"
            deps = (
                "\n[features]\ndefault = []\nextra = [\"dep:quietlib\"]\n\n"
                "[dependencies]\n"
                'quietlib = { path = "../../../vendor/quietlib", optional = true }\n'
            )
            workspace(root, {"crates/client": pkg("client", "Apache-2.0 OR MIT", deps)})
            self.assert_flags_quietlib(run_checker(root))

    def test_excluded_member_with_a_gpl_license_fails(self) -> None:
        # A package left out of `members` is still under the license boundary.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workspace(root, {"crates/good": pkg("good", "Apache-2.0 OR MIT")})
            write_manifest(root / "crates" / "bad" / "Cargo.toml", pkg("bad", "GPL-3.0-only"))
            write_manifest(root / "crates" / "bad" / "src" / "lib.rs", "")
            result = run_checker(root)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("bad", result.stderr)

    def test_excluded_dual_licensed_crate_with_a_gpl_dependency_fails(self) -> None:
        # `exclude`d from the workspace, dual-licensed itself, but its own
        # dependency graph pulls a GPL crate that lives outside the checked
        # tree: only the dependency-closure check can catch it.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            write_manifest(
                root / "Cargo.toml",
                '[workspace]\nresolver = "3"\nmembers = ["crates/good"]\n'
                'exclude = ["crates/bad"]\n',
            )
            write_manifest(root / "crates" / "good" / "Cargo.toml", pkg("good", "Apache-2.0 OR MIT"))
            write_manifest(root / "crates" / "good" / "src" / "lib.rs", "")
            subprocess.run(
                ["cargo", "generate-lockfile", "--offline"], cwd=root,
                capture_output=True, check=False,
            )
            write_manifest(base / "vendor" / "quietlib" / "Cargo.toml", pkg("quietlib", "GPL-3.0-only"))
            write_manifest(base / "vendor" / "quietlib" / "src" / "lib.rs", "")
            bad = (
                pkg("bad", "Apache-2.0 OR MIT")
                + '\n[dependencies]\nquietlib = { path = "../../../vendor/quietlib" }\n'
            )
            write_manifest(root / "crates" / "bad" / "Cargo.toml", bad)
            write_manifest(root / "crates" / "bad" / "src" / "lib.rs", "")
            result = run_checker(root)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("quietlib", result.stderr)

    def test_quoted_workspace_header_and_dotted_workspace_are_discovered(self) -> None:
        for header in ('["workspace"]', "[workspace.package]"):
            with self.subTest(header=header):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    workspace(root, {"crates/good": pkg("good", "Apache-2.0 OR MIT")})
                    nested = root / "nested"
                    # Dual-licensed itself: only workspace discovery fails if the
                    # quoted header is missed, because the package-license check
                    # would not flag it.
                    write_manifest(
                        nested / "Cargo.toml",
                        pkg("nested", "Apache-2.0 OR MIT") + f"\n{header}\n",
                    )
                    write_manifest(nested / "src" / "lib.rs", "")
                    subprocess.run(
                        ["cargo", "generate-lockfile", "--offline"],
                        cwd=nested,
                        capture_output=True,
                        check=False,
                    )
                    result = run_checker(root)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("2 workspace(s)", result.stdout)

    def test_permissive_dependency_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            vendored(base, "okaylib", "MIT OR Apache-2.0 OR LGPL-2.1-or-later")
            root = base / "ws"
            workspace(
                root,
                {
                    "crates/client": pkg(
                        "client",
                        "Apache-2.0 OR MIT",
                        '\n[dependencies]\nokaylib = { path = "../../../vendor/okaylib" }\n',
                    )
                },
            )
            result = run_checker(root)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



class SpdxPrecedence(unittest.TestCase):
    """`license_ok` honours SPDX precedence and fails closed on bad input."""

    @classmethod
    def setUpClass(cls) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("check_licenses", SCRIPT)
        assert spec is not None and spec.loader is not None
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)

    def verdict(self, expr: str) -> bool:
        return self.module.license_ok(expr)[0]

    def test_and_binds_tighter_than_or(self) -> None:
        # Flattening parentheses used to read this as `(GPL AND MIT) OR Apache`.
        self.assertFalse(self.verdict("GPL-2.0-only AND (MIT OR Apache-2.0)"))
        self.assertTrue(self.verdict("(MIT OR Apache-2.0) AND Unicode-3.0"))
        self.assertTrue(self.verdict("MIT OR GPL-3.0-only AND Apache-2.0"))

    def test_legacy_slash_is_or(self) -> None:
        self.assertTrue(self.verdict("MIT/Apache-2.0"))
        self.assertFalse(self.verdict("GPL-2.0-only/LGPL-3.0-only"))

    def test_with_exception_is_judged_by_its_base(self) -> None:
        self.assertTrue(self.verdict("Apache-2.0 WITH LLVM-exception"))
        self.assertFalse(self.verdict("GPL-2.0-only WITH Classpath-exception-2.0"))

    def test_malformed_with_exception_fails_closed(self) -> None:
        for expr in ["MIT WITH )", "MIT WITH unknown-exception", "GPL-2.0-only WITH nope"]:
            with self.subTest(expr=expr):
                self.assertFalse(self.verdict(expr))

    def test_malformed_or_unknown_fails_closed(self) -> None:
        for expr in ["", "(MIT OR Apache-2.0", "MIT OR", "Some-New-License", "MIT ) OR (Apache-2.0"]:
            with self.subTest(expr=expr):
                self.assertFalse(self.verdict(expr))

if __name__ == "__main__":
    unittest.main()
