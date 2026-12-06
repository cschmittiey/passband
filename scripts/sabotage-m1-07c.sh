#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Sabotage harness for M1-07c (RFC 003 §1.4 `REQ-SYN-10`).
#
# Each case reverts exactly ONE check, runs the test that is supposed to catch it,
# and requires a FAIL. A MISSED verdict means either the test does not bite, or the
# test name is stale — `cargo test -- --exact <stale name>` runs zero tests and
# exits 0, which looks identical to an uncaught mutation unless the count is
# checked. Every case therefore reports the pass/fail count it saw.
#
# Usage: scripts/sabotage-m1-07c.sh
set -uo pipefail

cd "$(dirname "$0")/.." || exit 1
export PATH="$PATH:$HOME/.cargo/bin"
export DATABASE_URL="${DATABASE_URL:-postgres://passband:passband@localhost:5432/passband_dev}"

MISSED=0
CAUGHT=0

# case <label> <test binary> <test name> <file> <old text> <new text>
case_sabotage() {
  local label="$1" binary="$2" test="$3" file="$4" old="$5" new="$6"
  cp "$file" "$file.orig"

  python3 - "$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
if text.count(old) != 1:
    sys.exit(3)
open(path, "w").write(text.replace(old, new, 1))
PY
  if [ $? -ne 0 ]; then
    mv "$file.orig" "$file"
    echo "MISSED  $label  (sabotage text did not match exactly once)"
    MISSED=$((MISSED + 1))
    return
  fi

  local out status
  out=$(cargo test -p passband-hub --test "$binary" "$test" -- --exact 2>&1)
  status=$?
  mv "$file.orig" "$file"

  local ran failed
  ran=$(echo "$out" | grep -oE '[0-9]+ passed; [0-9]+ failed' | tail -1)
  if [ -z "$ran" ]; then
    echo "MISSED  $label  (could not read a test result for '$test')"
    echo "$out" | grep -E '^error(\[|:)' | head -3
    MISSED=$((MISSED + 1))
    return
  fi
  failed=$(echo "$ran" | sed -E 's/.*; ([0-9]+) failed/\1/')
  if [ "$failed" = "0" ]; then
    # The mutation compiled and the test still passed: the check does not bite.
    # (Zero *tests run* would also land here, so a stale test name cannot be
    # mistaken for a caught mutation either way.)
    echo "MISSED  $label  ($ran)"
    MISSED=$((MISSED + 1))
  else
    echo "CAUGHT  $label  ($ran)"
    CAUGHT=$((CAUGHT + 1))
  fi
}

echo "== sabotage runs: each must FAIL =="

# The live naming path (`apply_naming`) and the seeding path (`seed_naming`) each
# build their own allowance; both checks are sabotaged, each against the test that
# covers it.
case_sabotage "live-plan-cannot-write-unjustified-rows" postgres \
  a_naming_plan_can_only_write_what_its_own_op_justifies \
  crates/passband-hub/src/store/naming.rs \
  '        let existing = write.topic_ids().await?;
        allowance.assert_justified(&plan.refs, &existing)?;' \
  '        let _existing = write.topic_ids().await?;'

case_sabotage "seeded-diff-must-be-justified-by-signed-ops" sync \
  heal_push_applies_layer_2_and_a_forged_op_cannot_change_the_partition \
  crates/passband-hub/src/store/naming.rs \
  '                if !self.removed.contains(id) {' \
  '                if false {'

case_sabotage "header-only-row-is-backfilled" sync \
  a_header_only_copy_is_backfilled_by_a_later_full_copy \
  crates/passband-hub/src/store/public.rs \
  '            if stored_payload.is_none()' \
  '            if false && stored_payload.is_none()'

case_sabotage "live-hub-refuses-import-seed" seed_live \
  import_seed_is_refused_outside_seed_mode \
  crates/passband-hub/src/seed.rs \
  '    pub const fn accepts_import(self) -> bool {
        matches!(self, Self::ImportSeed)
    }' \
  '    pub const fn accepts_import(self) -> bool {
        let _ = self;
        true
    }'

case_sabotage "seed-mode-refuses-live-authorship" seed_live \
  import_seed_mode_refuses_a_live_post \
  crates/passband-hub/src/seed.rs \
  '    pub const fn accepts_writes(self) -> bool {
        matches!(self, Self::Live)
    }' \
  '    pub const fn accepts_writes(self) -> bool {
        let _ = self;
        true
    }'

case_sabotage "governance-payload-must-match-its-commitment" sync \
  governance_chain_is_anchored_and_the_head_only_advances \
  crates/passband-hub/src/seed.rs \
  '    node.verify_payload().ok()?;' \
  '    let _ = node.verify_payload();'

case_sabotage "key-log-refused-whole-not-by-prefix" sync \
  import_seed_refuses_a_forged_key_log_whole \
  crates/passband-hub/src/seed.rs \
  'fn verify_key_log(log: &PrincipalKeyLog) -> Result<IdentityState, ImportRejection> {
    replay_key_log(log).map_err(|error| match error {' \
  'fn verify_key_log(log: &PrincipalKeyLog) -> Result<IdentityState, ImportRejection> {
    // Sabotage: trust the genesis prefix and ignore the rest.
    if let Ok(state) = passband_crypto::replay_key_log_entries(&log.entries()[..1]) {
        return Ok(state);
    }
    replay_key_log(log).map_err(|error| match error {'

case_sabotage "governance-node-needs-its-quorum" sync \
  import_seed_refuses_a_governance_node_without_its_quorum \
  crates/passband-hub/src/seed.rs \
  '    if let Err(error) = verify_governance(
        &genesis.envelope,
        approvals.get(&genesis_id).map_or(&empty, Vec::as_slice),
        PriorKeyset::of(&prior),
        &identities,
        &NoAdmissionEvidence,
    ) {
        rejected.push((genesis_id, ImportRejection::Governance(error.to_string())));
        return (Vec::new(), None, rejected);
    }' \
  '    // Sabotage: accept a genesis whose quorum was never reached.
    let _ = verify_governance(
        &genesis.envelope,
        approvals.get(&genesis_id).map_or(&empty, Vec::as_slice),
        PriorKeyset::of(&prior),
        &identities,
        &NoAdmissionEvidence,
    );'

case_sabotage "governance-node-needs-its-chain" sync \
  a_heal_push_cannot_merge_a_governance_node_on_its_own \
  crates/passband-hub/src/sync.rs \
  '                    Ok(verified) if verified.wire().envelope.kind == NodeKind::Governance => {
                        Err(HealRejection::GovernanceNode)
                    }' \
  '                    Ok(verified)
                        if verified.wire().envelope.kind == NodeKind::Governance
                            && false =>
                    {
                        Err(HealRejection::GovernanceNode)
                    }'

case_sabotage "forged-naming-op-is-refused" sync \
  heal_push_applies_layer_2_and_a_forged_op_cannot_change_the_partition \
  crates/passband-hub/src/sync.rs \
  '                Err(StoreError::UnverifiedSignature) => Err(HealRejection::Forged),
                Err(StoreError::Decode(_)) => Err(HealRejection::Tampered),
                Err(other) => return Err(other),
            }
        };
        let verdict = verdict.and_then(|()| {' \
  '                Err(StoreError::UnverifiedSignature) => Ok(()),
                Err(StoreError::Decode(_)) => Err(HealRejection::Tampered),
                Err(other) => return Err(other),
            }
        };
        let verdict = verdict.and_then(|()| {'

case_sabotage "reseed-appends-nothing-the-second-time" sync \
  heal_push_applies_layer_2_and_a_forged_op_cannot_change_the_partition \
  crates/passband-hub/src/store/naming.rs \
  '            if stored_ids.contains(&id) || !seen.insert(id) {
                continue;
            }' \
  '            let _ = (stored_ids.contains(&id), seen.insert(id));'

case_sabotage "hub-without-grants-fails-closed" sync \
  a_hub_with_no_grants_fails_closed_on_a_heal_push \
  crates/passband-hub/src/seed.rs \
  'impl NodeAdmission for RefuseAll {
    fn admit(
        &self,
        _space: SpaceId,
        node: &WireNode,
        _target_author: Option<PrincipalId>,
    ) -> Result<(), RefusalCode> {
        Err(RefusalCode::PermissionDenied {
            capability: capability_for_node(node.envelope.kind),
        })
    }' \
  'impl NodeAdmission for RefuseAll {
    fn admit(
        &self,
        _space: SpaceId,
        node: &WireNode,
        _target_author: Option<PrincipalId>,
    ) -> Result<(), RefusalCode> {
        let _ = node;
        Ok(())
    }'

case_sabotage "edit-needs-the-targets-author" sync \
  edit_and_redact_follow_the_authorship_rule \
  crates/passband-hub/src/seed.rs \
  '                let owner = target_author.or_else(|| self.authors.author_of(space, target));
                match owner {
                    Some(owner) if owner == author => Ok(()),
                    // An unknown target is not this rule' \
  '                let owner: Option<PrincipalId> = None;
                match owner {
                    Some(owner) if owner == author => Ok(()),
                    // An unknown target is not this rule'

case_sabotage "healed-nodes-are-placed-in-the-partition" seed_live \
  a_nodes_only_heal_push_places_the_healed_nodes \
  crates/passband-hub/src/store/naming.rs \
  '        passband_dag::ownership::rebalance(&mut after);' \
  '        // Sabotage: place nothing; replay alone decides the frontier.'

case_sabotage "authority-is-judged-at-the-hub-clock" sync \
  a_lapsed_grant_cannot_be_revived_by_a_backdated_push \
  crates/passband-hub/src/seed.rs \
  '        self.grants.require(
            subject,
            &CapabilityScope::Space { id: space },
            capability,
            self.now_ms,
        )' \
  '        let _ = (subject, capability);
        let _ = space;
        Ok(())'

echo
echo "caught: $CAUGHT  missed: $MISSED"
[ "$MISSED" -eq 0 ] || exit 1
