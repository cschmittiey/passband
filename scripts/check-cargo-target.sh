#!/usr/bin/env bash
# Prove that the primary checkout and a direct .worktrees/<card> checkout share
# one Cargo target directory. This uses metadata only: it creates no build tree.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMMON="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir)"
COMMON="$(cd "$COMMON" && pwd)"
PRIMARY="$(dirname "$COMMON")"
EXPECTED="$PRIMARY/.target"

# An explicit environment override is a deliberate escape hatch, not something
# this repository-layout check should silently replace.
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
  printf 'CARGO_TARGET_DIR overrides the shared repository target; unset it for this check.\n' >&2
  exit 1
fi

target_at() {
  cargo metadata --manifest-path "$1/Cargo.toml" --format-version 1 --no-deps \
    | python3 -c 'import json, os, sys; print(os.path.realpath(json.load(sys.stdin)["target_directory"]))'
}

actual="$(target_at "$ROOT")"
if [ "$actual" != "$EXPECTED" ]; then
  printf 'unexpected Cargo target: %s\nexpected primary target: %s\n' "$actual" "$EXPECTED" >&2
  exit 1
fi

if [ "$ROOT" = "$PRIMARY" ]; then
  # Prefer an existing registered worktree. A direct .worktrees/<card> layout
  # is part of this check's contract; a sibling checkout cannot prove it.
  probe=''
  while IFS= read -r path; do
    case "$path" in
      "$PRIMARY"/.worktrees/*) probe="$path"; break ;;
    esac
  done < <(git worktree list --porcelain | while IFS= read -r line; do
    case "$line" in worktree\ *) printf '%s\n' "${line#worktree }" ;; esac
  done)

  if [ -n "$probe" ] && [ -f "$probe/Cargo.toml" ]; then
    nested="$(target_at "$probe")"
    if [ "$nested" != "$EXPECTED" ]; then
      printf 'worktree %s uses private target %s\nexpected shared target: %s\n' \
        "$probe" "$nested" "$EXPECTED" >&2
      exit 1
    fi
    printf 'primary and worktree share Cargo target: %s\n' "$EXPECTED"
  else
    # A clean primary/CI checkout has no worktree yet. Create a temporary one
    # so this test always proves the nested layout instead of skipping it.
    probe="$PRIMARY/.worktrees/cargo-target-probe"
    if [ -e "$probe" ]; then
      printf 'temporary probe path already exists: %s\n' "$probe" >&2
      exit 1
    fi
    cleanup() {
      git worktree remove --force "$probe" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    git worktree add --detach "$probe" HEAD >/dev/null
    nested="$(target_at "$probe")"
    if [ "$nested" != "$EXPECTED" ]; then
      printf 'temporary worktree uses private target %s\nexpected shared target: %s\n' \
        "$nested" "$EXPECTED" >&2
      exit 1
    fi
    printf 'primary and temporary worktree share Cargo target: %s\n' "$EXPECTED"
  fi
else
  printf 'worktree shares primary Cargo target: %s\n' "$EXPECTED"
fi
