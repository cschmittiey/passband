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
        # base license, so the base decides.
        if peek() == "WITH":
            take()
            take()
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
        if re.search(r"^\s*\[\s*workspace\s*[\].]", text, re.M):
            found.append(Path(dirpath))
    return sorted(found)


def metadata(workspace: Path) -> dict:
    env = dict(os.environ)
    env.setdefault("CARGO_TERM_COLOR", "never")
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=workspace,
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"cargo metadata failed in {workspace}:\n{result.stderr.strip()[-2000:]}"
        )
    return json.loads(result.stdout)


def expected_member_license(workspace: Path, rel: Path, root: Path) -> str:
    parts = rel.parts
    if parts[:1] == ("crates",) and len(parts) == 2 and parts[1] == "passband-hub":
        return AGPL
    if parts[:1] == ("apps",):
        return AGPL
    return DUAL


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
