#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Sabotage runs for #169 (Tier 1 HTTP evidence discovery for labelers and
# permalinks). Each mutation removes one piece of the evidence union the RFC
# 008 §4.1.1 clarification requires, and the named guest test MUST fail.
#
# A "MISSED" line means the test does not bite; a "BROKEN" line means the
# mutation did not compile; "NOT-APPLIED" means the edit did not change the
# file (so the run proved nothing). Every mutation is restored before the next.
#
# Requires PostgreSQL (DATABASE_URL) because the guest tests are `#[sqlx::test]`.
#
# Usage: scripts/sabotage-169-evidence.sh   (from anywhere; it cds to the repo root)
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1

if [ -z "${DATABASE_URL:-}" ]; then
  printf 'DATABASE_URL is unset; set it to the disposable PostgreSQL test database\n' >&2
  exit 2
fi

FILE="crates/passband-hub/src/reader.rs"
SNAP="$(mktemp -d)"
cp "$FILE" "$SNAP/reader.rs"
restore() { cp "$SNAP/reader.rs" "$FILE"; }
trap 'restore; rm -rf "$SNAP"' EXIT

digest() { shasum -a 256 "$FILE" | cut -d' ' -f1; }
BEFORE=""

# Snapshot the pre-mutation digest, then apply a python mutation from stdin.
mutate() {
  BEFORE="$(digest)"
  python3 - "$@"
}

check() {
  local label="$1" test="$2"
  local after out
  after="$(digest)"
  if [ "$BEFORE" = "$after" ]; then
    printf 'NOT-APPLIED  %s  <-- the edit did not change %s\n' "$label" "$FILE"
    restore
    return
  fi
  out="$(cargo test -p passband-hub --test tier1_reader "$test" -- --exact 2>&1)"
  if printf '%s' "$out" | grep -q '^test result: FAILED'; then
    printf 'CAUGHT       %s\n' "$label"
  elif printf '%s' "$out" | grep -q '^test result: ok\. 0 passed'; then
    printf 'BROKEN       %s  <-- the test name did not match anything\n' "$label"
  elif printf '%s' "$out" | grep -qE '^error(\[E[0-9]+\])?:'; then
    printf 'BROKEN       %s  <-- the mutation did not compile\n' "$label"
  else
    printf 'MISSED       %s  <-- the test does not bite\n' "$label"
    printf '%s\n' "$out" | tail -8
  fi
  restore
}

# 1. The board snapshot stops naming embedded label signers (only entry authors).
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        // Labelers of labels actually embedded in the served entries: the
        // independent-labeler term that `REQ-RDR-02` requires to be
        // discoverable without a board scan.
        for entry in &entries {
            principals.extend(entry.labels.iter().map(|label| label.labeler));
        }
"""
assert old in s, "snapshot labeler block not found"
s = s.replace(old, "")
open(p, "w").write(s)
PY
check "#169: snapshot omits embedded labeler evidence" \
  independent_labelers_are_discoverable_over_http_alone

# 2. The label feed stops naming its labelers.
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        let labelers: Vec<PrincipalId> = entries
            .iter()
            .map(|entry| entry.label.labeler)
            .collect();
        let evidence = self.evidence_for_principals(&labelers).await?;
"""
assert old in s, "labels evidence block not found"
s = s.replace(old, "        let evidence = Vec::new();\n")
open(p, "w").write(s)
PY
check "#169: label feed omits labeler evidence" \
  independent_labelers_are_discoverable_over_http_alone

# 3. The thread stops naming the permalink target's own author.
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        if let Some(author) = target_author {
            principals.push(author);
        }
"""
assert old in s, "thread target-author block not found"
s = s.replace(old, "")
open(p, "w").write(s)
PY
check "#169: thread omits the target author's evidence" \
  sole_author_and_purged_permalinks_name_the_target_over_http

# 4. The thread stops naming embedded labelers on its ancestors (the purged
#    target's own moderation path).
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        let mut principals = ancestor_authors;
        for entry in &ancestors {
            principals.extend(entry.labels.iter().map(|label| label.labeler));
        }
"""
assert old in s, "thread ancestor-labeler block not found"
s = s.replace(old, "        let mut principals = ancestor_authors;\n")
open(p, "w").write(s)
PY
check "#169: thread omits ancestor labeler evidence" \
  sole_author_and_purged_permalinks_name_the_target_over_http

# 5. Evidence references are named from a stale head (one below the current
#    key-log head): the reader gets a URL that cannot resolve the device.
mutate <<'PY2'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        Ok(distinct_authors(&pairs)
            .into_iter()
            .map(|(principal, head_log_seq)| EvidenceRef {
                principal,
                head_log_seq,
            })
            .collect())
"""
new = """        Ok(distinct_authors(&pairs)
            .into_iter()
            .map(|(principal, head_log_seq)| EvidenceRef {
                principal,
                head_log_seq: head_log_seq.saturating_sub(1),
            })
            .collect())
"""
assert old in s, "evidence head block not found"
s = s.replace(old, new, 1)
open(p, "w").write(s)
PY2
check "#169: evidence names a stale head instead of the current one" \
  independent_labelers_are_discoverable_over_http_alone

restore
printf 'sabotage sweep complete; %s restored\n' "$FILE"
