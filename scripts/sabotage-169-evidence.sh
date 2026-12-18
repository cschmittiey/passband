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
#
# `-e` stays on (AGENTS.md requires `set -euo pipefail`); the one command whose
# non-zero exit is *expected* — the test run that should fail — is captured with
# an explicit `if ! out="$(...)"; then` so a genuine setup failure still aborts.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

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
  # A non-zero exit is expected here (the sabotaged test must fail); capture it
  # rather than letting `-e` abort the sweep, and still treat a compile error or
  # a 0-tested filter as BROKEN below.
  if ! out="$(cargo test -p passband-hub --test tier1_reader "$test" -- --exact 2>&1)"; then
    :
  fi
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
old = """        let labelers: Vec<PrincipalId> = entries.iter().map(|entry| entry.label.labeler).collect();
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

# 5. The thread stops naming the labelers of labels targeting the root itself
#    (the purged target's own moderation signer).
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        let target_labels = labels_for(&self.store, space, &[node]).await?;
        if let Some(labels) = target_labels.get(&node) {
            principals.extend(labels.iter().map(|label| label.labeler));
        }
"""
assert old in s, "thread target-labeler block not found"
s = s.replace(old, "")
open(p, "w").write(s)
PY
check "#169: thread omits the target's own moderation labeler evidence" \
  sole_author_and_purged_permalinks_name_the_target_over_http

# 6. Evidence references are named from a stale head (one below the current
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

# 7. A required signer's missing key-log head is silently skipped again (the
#    round-1 defect): the response stays a 200 with an incomplete evidence set.
mutate <<'PY'
p = "crates/passband-hub/src/reader.rs"
s = open(p).read()
old = """        let heads = self.store.key_log_heads(principals).await?;
        for principal in principals {
            if !heads.contains_key(principal) {
                return Err(ReaderError::Unavailable);
            }
        }
        Ok(heads)
"""
new = """        let heads = self.store.key_log_heads(principals).await?;
        Ok(heads)
"""
assert old in s, "required_heads block not found"
s = s.replace(old, new)
old2 = """            let head = heads
                .get(principal)
                .copied()
                .ok_or(ReaderError::Unavailable)?;
            pairs.push((*principal, head));
"""
new2 = """            if let Some(head) = heads.get(principal).copied() {
                pairs.push((*principal, head));
            }
"""
assert old2 in s, "evidence_for_principals fail-closed block not found"
s = s.replace(old2, new2)
open(p, "w").write(s)
PY
check "#169: missing required key-log head is silently skipped" \
  missing_required_key_log_fails_closed_on_every_evidence_path

restore
printf 'sabotage sweep complete; %s restored\n' "$FILE"
