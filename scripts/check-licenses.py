#!/usr/bin/env python3
"""Enforce the Passband license boundary from real dependency metadata.

Boundary (AGENTS.md rule 7, `rfcs/000-overview.md` §5):
  * `crates/passband-hub` and `apps/*` are AGPL-3.0-only.
  * Everything else (`crates/*`, `browser/*`) is Apache-2.0 OR MIT.

The old shell script matched copyleft *names* in `crates/*/Cargo.toml` text. It
never read a dependency's declared license, never followed the resolve graph, and
could be bypassed by a table-form dependency, a renamed package (`package =`), a
path dependency on `passband-hub`, or any manifest outside `crates/`. This checks
the resolved graph from `cargo metadata` instead:

  1. Every workspace member's `license` field matches the boundary.
  2. No Apache/MIT member's dependency closure (normal + build + dev) contains a
     package whose license expression has no permissive alternative, or whose
     license is not declared at all.
  3. No Apache/MIT member depends on the AGPL hub crate.

Usage: python3 scripts/check-licenses.py [repo-root]
Exit codes: 0 clean, 1 violation (a `FAIL` line per violation).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

DUAL = "Apache-2.0 OR MIT"
AGPL = "AGPL-3.0-only"

# Licenses that are fine for a dual-licensed member to link against. Anything not
# here and not a prohibited token fails closed, so a new license is a deliberate
# decision rather than a silent pass.
PERMISSIVE = {
    "mit",
    "mit-0",
    "apache-2.0",
    "bsd-1-clause",
    "bsd-2-clause",
    "bsd-3-clause",
    "bsd-3-clause-clear",
    "isc",
    "zlib",
    "unicode-3.0",
    "unicode-dfs-2016",
    "cc0-1.0",
    "unlicense",
    "blueoak-1.0.0",
    "cdla-permissive-2.0",
    "mpl-2.0",
    "bsl-1.0",
    "0bsd",
    "wtfpl",
    "cc-by-4.0",
    "apache-2.0-with-llvm-exception",
}
# SPDX license exceptions (the identifiers after `WITH`). A `WITH` clause naming
# anything else is malformed input, not a pass.
SPDX_EXCEPTIONS = {
    "llvm-exception",
    "classpath-exception-2.0",
    "bison-exception-2.2",
    "gcc-exception-3.1",
    "gcc-exception-2.0",
    "linking-exception-2.1",
    "qt-lgpl-exception-1.1",
    "openssl-exception",
    "linux-syscall-note",
    "u-boot-exception-2.0",
    "font-exception-2.0",
    "autoconf-exception-2.0",
    "autoconf-exception-3.0",
    "freertos-exception-2.0",
    "gnu-javamail-exception",
    "mif-exception",
    "swift-exception",
    "universal-foss-exception-1.0",
}
PROHIBITED_HINTS = (
    "gpl",
    "agpl",
    "sspl",
    "busl",
    "commons-clause",
    "eupl",
    "osl",
    "cc-by-nc",
    "cc-by-sa",
    "odbl",
    "copyleft",
)


def is_prohibited(token: str) -> bool:
    low = token.strip().lower()
    # LGPL* and GPL* both contain "gpl"; the permissive list has none.
    return any(hint in low for hint in PROHIBITED_HINTS)


class _SpdxError(ValueError):
    pass


def _tokens(text: str) -> list[str]:
    # Parentheses and the deprecated `/` (meaning OR) are their own tokens.
    spaced = text.replace("(", " ( ").replace(")", " ) ").replace("/", " / ")
    return spaced.split()


def _verdict(expr: str) -> bool:
    """Evaluates an SPDX expression: is there a fully permissive way to comply?

    Recursive descent with SPDX precedence (`WITH` > `AND` > `OR`), so
    `GPL-2.0-only AND (MIT OR Apache-2.0)` is correctly *not* permissive.
    Anything malformed raises, and the caller fails closed.
    """
    tokens = _tokens(expr)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        if pos >= len(tokens):
            raise _SpdxError("unexpected end of expression")
        token = tokens[pos]
        pos += 1
        return token

    def or_expr() -> bool:
        value = and_expr()
        while peek() in {"OR", "/"}:
            take()
            right = and_expr()
            value = value or right
        return value

    def and_expr() -> bool:
        value = atom()
        while peek() == "AND":
            take()
            right = atom()
            value = value and right
        return value

    def atom() -> bool:
        token = take()
        if token == "(":
            value = or_expr()
            if take() != ")":
                raise _SpdxError("unbalanced parenthesis")
            return value
        if token in {")", "AND", "OR", "/", "WITH"}:
            raise _SpdxError(f"unexpected `{token}`")
        # `Apache-2.0 WITH LLVM-exception`: the exception only ever relaxes the
        # base license, so the base decides. The exception itself must still be a
        # real SPDX exception; anything else is malformed and fails closed.
        if peek() == "WITH":
            take()
            exception = take()
            if exception.lower() not in SPDX_EXCEPTIONS:
                raise _SpdxError(f"unrecognized license exception `{exception}`")
        low = token.lower()
        if low in PERMISSIVE:
            return True
        if is_prohibited(low):
            return False
        raise _SpdxError(f"unrecognized license `{token}`")

    value = or_expr()
    if pos != len(tokens):
        raise _SpdxError(f"trailing `{tokens[pos]}`")
    return value


def license_ok(expr: str) -> tuple[bool, str]:
    """True when an SPDX expression has at least one fully permissive option.

    `A OR B` passes if either side passes; `A AND B` passes only if both pass,
    with SPDX precedence and parentheses honoured. Cargo also has legacy
    manifests written as `MIT/Apache-2.0` (deprecated slash syntax meaning OR).
    An unrecognized license or a malformed expression fails closed.
    """
    text = expr.strip()
    if not text:
        return False, "no license declared"
    try:
        ok = _verdict(text)
    except _SpdxError as error:
        return False, str(error)
    return (True, "ok") if ok else (False, "no permissive alternative")


def discover_workspaces(root: Path) -> list[Path]:
    """Every directory whose Cargo.toml declares a workspace, in any spelling:
    `[workspace]`, or only a sub-table such as `[workspace.package]`."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in {".git", "target", ".worktrees", "node_modules", ".target"}
        ]
        if "Cargo.toml" not in filenames:
            continue
        text = (Path(dirpath) / "Cargo.toml").read_text(errors="replace")
        if re.search(r'^\s*\[\s*(?:workspace|"workspace")\s*[\].]', text, re.M):
            found.append(Path(dirpath))
    return sorted(found)


def _run_metadata(args: list[str], cwd: Path, what: str) -> dict:
    env = dict(os.environ)
    env.setdefault("CARGO_TERM_COLOR", "never")
    result = subprocess.run(
        args,
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"cargo metadata failed in {what}:\n{result.stderr.strip()[-2000:]}"
        )
    return json.loads(result.stdout)


def metadata(workspace: Path) -> dict:
    # `--all-features`, so an optional or feature-gated dependency (a GPL crate
    # behind an opt-in feature) is in the graph the gate checks, not invisible to
    # a default-feature resolve.
    return _run_metadata(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--all-features"],
        workspace,
        str(workspace),
    )


def expected_member_license(workspace: Path, rel: Path, root: Path) -> str:
    parts = rel.parts
    if parts[:1] == ("crates",) and len(parts) == 2 and parts[1] == "passband-hub":
        return AGPL
    if parts[:1] == ("apps",):
        return AGPL
    return DUAL


def metadata_manifest(manifest: Path) -> dict:
    """`cargo metadata` for one standalone/excluded package manifest.

    No `--locked`: an excluded crate may have no committed lock file. The
    check is about declared licenses, not reproducibility of that resolve.
    """
    return _run_metadata(
        ["cargo", "metadata", "--format-version", "1", "--all-features",
         "--manifest-path", str(manifest)],
        manifest.parent,
        str(manifest),
    )


def package_manifests(root: Path) -> list[Path]:
    """Every Cargo.toml under `root` that declares a `[package]`, whether or not
    it is a member of a discovered workspace. An excluded or standalone crate
    under `crates/` is still under the license boundary."""
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in {".git", "target", ".worktrees", "node_modules", ".target"}
        ]
        if "Cargo.toml" not in filenames:
            continue
        text = (Path(dirpath) / "Cargo.toml").read_text(errors="replace")
        if re.search(r'^\s*\[\s*(?:package|"package")\s*[\].]', text, re.M):
            found.append(Path(dirpath) / "Cargo.toml")
    return sorted(found)


def manifest_license(manifest: Path) -> str | None:
    """The `license` field of a `[package]` table, or `None` when absent.

    A small table-scanner rather than `tomllib`: the gate runs on whatever
    `python3` the machine has (macOS system Python is 3.9 and has neither
    `tomllib` nor `tomli`). `license.workspace = true` inherits the value from
    the workspace root's `[workspace.package]`."""
    text = manifest.read_text(errors="replace")
    table = None
    license_value = None
    inherits = False
    for line in text.splitlines():
        header = re.match(r'^\s*\[\s*([^\]]+?)\s*]\s*(?:#.*)?$', line)
        if header:
            table = header.group(1).strip().strip('"').strip("'")
            continue
        if table != "package":
            continue
        m = re.match(r'^\s*license\s*=\s*"([^"]*)"', line)
        if m:
            license_value = m.group(1)
            continue
        if re.match(r"^\s*license\.workspace\s*=\s*true", line) or re.match(
            r'^\s*license\s*=\s*\{\s*workspace\s*=\s*true', line
        ):
            inherits = True
    if license_value is not None or not inherits:
        return license_value
    # Walk up to the workspace root that owns this manifest.
    for parent in manifest.parents:
        root_manifest = parent / "Cargo.toml"
        if not root_manifest.is_file():
            continue
        text = root_manifest.read_text(errors="replace")
        if not re.search(r'^\s*\[\s*(?:workspace|"workspace")\s*]', text, re.M):
            continue
        table = None
        for line in text.splitlines():
            header = re.match(r'^\s*\[\s*([^\]]+?)\s*]\s*(?:#.*)?$', line)
            if header:
                table = header.group(1).strip().strip('"').strip("'")
                continue
            if table == "workspace.package":
                m = re.match(r'^\s*license\s*=\s*"([^"]*)"', line)
                if m:
                    return m.group(1)
        break
    return None


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent)
    root = root.resolve()
    failures: list[str] = []
    checked_members = 0

    def fail(message: str) -> None:
        failures.append(message)
        print(f"FAIL  {message}", file=sys.stderr)

    workspaces = discover_workspaces(root)
    if not workspaces:
        print("no Cargo workspace found — nothing to check")
        return 1

    seen_member_manifests: set[Path] = set()

    for workspace in workspaces:
        try:
            meta = metadata(workspace)
        except (RuntimeError, ValueError) as error:
            fail(str(error))
            continue
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        members = list(meta["workspace_members"])

        def closure(pkg_id: str) -> set[str]:
            seen: set[str] = set()
            stack = [pkg_id]
            while stack:
                current = stack.pop()
                if current in seen:
                    continue
                seen.add(current)
                for dep in nodes[current].get("deps", []):
                    stack.append(dep["pkg"])
            return seen

        for member_id in members:
            member = packages[member_id]
            seen_member_manifests.add(Path(member["manifest_path"]).resolve())
            rel = Path(member["manifest_path"]).resolve().parent.relative_to(root)
            expected = expected_member_license(workspace, rel, root)
            actual = member.get("license") or ""
            checked_members += 1
            if actual != expected:
                fail(
                    f"{rel}/Cargo.toml: expected license \"{expected}\", found \"{actual}\""
                )
                continue
            if expected != DUAL:
                continue

            # Every package in a dual-licensed member's closure must carry a
            # permissive option and must not be an AGPL workspace crate.
            # By package id, never by name: two versions of one crate can carry
            # different licenses.
            for pkg_id in sorted(closure(member_id)):
                pkg = packages[pkg_id]
                name = pkg["name"]
                if name == "passband-hub" or (
                    pkg_id in members
                    and (pkg.get("license") or "") == AGPL
                ):
                    fail(
                        f"{rel}: dual-licensed crate depends on AGPL crate `{name}`"
                    )
                    continue
                lic = pkg.get("license")
                if not lic:
                    fail(
                        f"{rel}: dependency `{name}` {pkg['version']} declares no license"
                    )
                    continue
                ok, why = license_ok(lic)
                if not ok:
                    fail(
                        f"{rel}: dependency `{name}` {pkg['version']} has license `{lic}` ({why})"
                    )

    # Every package manifest under the tree, member or not: an excluded or
    # standalone crate under `crates/` is still under the license boundary.
    for manifest in package_manifests(root):
        resolved = manifest.resolve()
        rel = resolved.parent.relative_to(root)
        expected = expected_member_license(root, rel, root)
        actual = manifest_license(manifest)
        if actual != expected:
            fail(
                f"{rel}/Cargo.toml: expected license \"{expected}\", found \"{actual or ''}\""
            )
            continue
        if resolved in seen_member_manifests or expected != DUAL:
            continue
        # Not a member of any discovered workspace (an excluded or standalone
        # crate): resolve its own dependency graph and apply the same closure
        # rule, or a GPL dependency of an excluded dual-licensed crate would
        # pass unseen.
        try:
            meta = metadata_manifest(resolved)
        except (RuntimeError, ValueError) as error:
            fail(str(error))
            continue
        packages = {p["id"]: p for p in meta["packages"]}
        nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
        own = [p["id"] for p in meta["packages"]
               if Path(p["manifest_path"]).resolve() == resolved]
        if not own:
            fail(f"{rel}: cargo metadata did not resolve this package")
            continue
        seen: set[str] = set()
        stack = [own[0]]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            for dep in nodes[current].get("deps", []):
                stack.append(dep["pkg"])
        for pkg_id in sorted(seen):
            if pkg_id == own[0]:
                continue
            pkg = packages[pkg_id]
            name = pkg["name"]
            if name == "passband-hub":
                fail(f"{rel}: dual-licensed crate depends on AGPL crate `{name}`")
                continue
            lic = pkg.get("license")
            if not lic:
                fail(f"{rel}: dependency `{name}` {pkg['version']} declares no license")
                continue
            ok, why = license_ok(lic)
            if not ok:
                fail(
                    f"{rel}: dependency `{name}` {pkg['version']} has license `{lic}` ({why})"
                )

    if failures:
        print(
            f"{len(failures)} license boundary violation(s) across {checked_members} member(s), {len(workspaces)} workspace(s).",
            file=sys.stderr,
        )
        return 1
    print(
        f"license boundary clean: {checked_members} member(s) across {len(workspaces)} workspace(s) checked."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
