#!/usr/bin/env bash
# check-licenses.sh — enforce the Passband license boundary.
#
# Boundary (AGENTS.md rule 7, rfcs/000-overview.md §5):
#   AGPL-3.0-only : crates/passband-hub, apps/*, browser/wasm
#   Apache-2.0 OR MIT : everything else under crates/ (proto, dag, crypto, core,
#                       conformance, sdk-lens, sdk-handler, mcp, ...) and browser/core
#
# The check reads the resolved dependency graph from `cargo metadata` (see
# check-licenses.py), not manifest text: it verifies every member's declared
# license, checks every dependency's actual SPDX expression for a permissive
# alternative, and refuses a dual-licensed crate linking against the AGPL hub.
#
# Exits 0 when clean, 1 on any violation.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

exec python3 "$ROOT/scripts/check-licenses.py" "$ROOT"
