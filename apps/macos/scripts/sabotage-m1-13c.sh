#!/usr/bin/env bash
# Sabotage sweep for M1-13c + #134 fixes: each mutation must provably change
# the file, build cleanly, execute tests, and make at least one test fail.
# Run from anywhere; paths resolve from this file's own location.
# Pass mutation numbers as args to run only selected steps.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT"

APP=apps/macos
MODEL=$APP/Passband/Model/AppModel.swift
CARVE=$APP/Passband/Model/Carve.swift
FILES=("$MODEL" "$CARVE")

work=$(mktemp -d "${TMPDIR:-/tmp}/pb-sabotage-13c.XXXXXX")
for file in "${FILES[@]}"; do
  mkdir -p "$work/backup/$(dirname "$file")"
  cp "$file" "$work/backup/$file"
done

restore() {
  for file in "${FILES[@]}"; do
    cp "$work/backup/$file" "$file"
  done
}
trap 'restore; rm -rf "$work"' EXIT

DERIVED="$work/DerivedData"
caught=0
missed=0
broken=0
notapplied=0
selected=" $* "

# run <step> <name> <path>  (reads python mutation from stdin)
run_mutation() {
  local step="$1" name="$2" path="$3"
  cat >"$work/$step.py"
  [[ "$selected" == "  " || "$selected" == *" $step "* ]] || return 0
  local before after out rc=0
  before=$(shasum "$path" | cut -d' ' -f1)
  if ! python3 "$work/$step.py" "$path"; then
    echo "BROKEN       [$step] $name  <-- mutation script failed"
    broken=$((broken + 1))
    restore
    return
  fi
  after=$(shasum "$path" | cut -d' ' -f1)
  if [ "$before" = "$after" ]; then
    echo "NOT-APPLIED  [$step] $name  <-- mutation matched nothing"
    notapplied=$((notapplied + 1))
    restore
    return
  fi
  out="$(xcodebuild -project "$APP/Passband.xcodeproj" -scheme Passband \
    -destination 'platform=macOS' -derivedDataPath "$DERIVED" \
    CODE_SIGNING_ALLOWED=NO \
    -only-testing:PassbandTests/StructureTests \
    -only-testing:PassbandTests/AppModelTests/testQueuedDraftSurvivesRelaunch \
    test 2>&1)" || rc=$?
  if grep -qE '\.swift:[0-9]+:[0-9]+: (fatal )?error: |TEST BUILD FAILED|TEST EXECUTE FAILED' <<<"$out"; then
    echo "BROKEN       [$step] $name  <-- mutation did not build"
    broken=$((broken + 1))
  elif ! grep -qE 'Executed [0-9]+ tests' <<<"$out"; then
    echo "BROKEN       [$step] $name  <-- no test ran"
    broken=$((broken + 1))
  elif grep -qE 'Failing tests:|TEST FAILED' <<<"$out"; then
    echo "CAUGHT       [$step] $name"
    caught=$((caught + 1))
  else
    echo "MISSED       [$step] $name  <-- no test bites"
    missed=$((missed + 1))
  fi
  restore
}

# 1. Preview-before-Approve gate removed.
run_mutation 1 "Preview-before-Approve gate" "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        guard let plan, !isStale(for: tops, room: room, basis: basis) else { return false }
        guard plan.permits(verb) else { return false }
        switch verb {
        case .name:
            guard !slug.isEmpty else { return false }
            if let slugCheck { return slugCheck.isUsable }
            return true
        case .move:
            guard let dest = destination, dest != plan.home else { return false }
            if let availableDestinations { return availableDestinations.contains(dest) }
            return true
        case .rename, .unname:
            return false
        }"""
new = """        _ = (tops, room, basis, slugCheck, availableDestinations)
        return true"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 2. Name permitted on a whole topic.
run_mutation 2 "whole topic refused for Name, allowed for Move" "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        case .name:
            // RFC 001 §3.3: `Name` never consumes an entire topic.
            return !wholeTopic"""
new = """        case .name:
            return true"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 3. Finding 1: Carve refusal no longer attaches to offendingNode.
run_mutation 3 "#134-1 carve refusal attaches to offendingNode" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        if let offending = explanation.offendingNode {
            return offending == row.id ? explanation : nil
        }"""
new = """        if explanation.offendingNode != nil {
            return nil
        }"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 4. Finding 2: Dissolve preview ignores TopLevelTopic refusal.
run_mutation 4 "#134-2 Dissolve preview refuses top-level topics" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """            case let .refused(refusal):
                carveFlow.recordDissolveRefusal(refusal, topic: topic, room: space, basis: basis)
                return .refused(refusal)"""
new = """            case .refused:
                let dissolve = DissolvePreview(topic: topic, slug: "fake", members: [Data(repeating: 1, count: 32)])
                carveFlow.record(dissolve, room: space, basis: basis)
                return .plan(CarvePlan(home: topic, nodes: dissolve.members, runRoot: nil, wholeTopic: true))"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 5. Finding 3: Move inherits Name's previewCarve instead of previewMove.
run_mutation 5 "#134-3 Move uses previewMove (permits ParentlessRoot)" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        case .move:
            guard !selection.tops.isEmpty, let destination = carveFlow.destination else { return nil }
            do {
                let preview = try await client.previewMove(
                    space: room, tops: selection.tops, destination: destination
                )
                let answer = try await plan(fromMove: preview, space: room)"""
new = """        case .move:
            guard !selection.tops.isEmpty, let _ = carveFlow.destination else { return nil }
            do {
                let preview = try await client.previewCarve(space: room, tops: selection.tops)
                let answer = try await plan(from: preview, space: room)"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 6. Finding 4: Stale check ignores room / graph basis.
run_mutation 6 "#134-4 Preview bound to room and graph basis" "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        if let previewedRoom, previewedRoom != room { return true }
        if let previewedBasis, previewedBasis != basis { return true }"""
new = """        _ = (room, basis)"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 7. Finding 5: Approve enabled even when slug is empty or duplicate.
run_mutation 7 "#134-5 Approve checks usable slug before enabling" "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        case .name:
            guard !slug.isEmpty else { return false }
            if let slugCheck { return slugCheck.isUsable }
            return true"""
new = """        case .name:
            _ = slugCheck
            return true"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 8. Finding 6: Move Undo origin reads carveFlow.topic instead of plan.home.
run_mutation 8 "#134-6 Move Undo origin comes from plan.home" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """            // Origin always comes from `plan.home`, never `carveFlow.topic` (#134 #6).
            let home = plan.home"""
new = """            let home = carveFlow.topic ?? plan.home"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 9. Finding 7: Consumed carved source Move Undo falls back to plain .move.
run_mutation 9 "#134-7 Undo recreates consumed carved topic" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """                if sourceConsumed, let originSlug {
                    // Moving a whole carved topic deleted `origin`; Undo
                    // recreates that exact TopicId and slug after verifying the
                    // run has not changed (#134 finding 7).
                    let expected = Array(moved.keys).sorted { $0.hex < $1.hex }
                    undo = .recreateMovedTopic(
                        topic: origin, tops: tips, slug: originSlug, expectedNodes: expected
                    )
                } else {
                    undo = .move(tops: tips, destination: origin)
                }"""
new = """                _ = (sourceConsumed, originSlug)
                undo = .move(tops: tips, destination: origin)"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 10. Finding 8: removeFromSelection adds descendant to tops instead of StrandedReply.
run_mutation 10 "#134-8 removeFromSelection refuses descendant removal as StrandedReply" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        if selection.contains(row.id) {
            let home = selection.home ?? row.home ?? Data()
            selection.excludeMember(row.id, home: home)
            carveFlow.invalidate()
            return false
        }"""
new = """        if selection.contains(row.id) {
            selection.toggle(row.id)
            return await resolveSelection()
        }"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 11. Finding 9: pendingTopics not persisted across relaunch.
run_mutation 11 "#134-9 pendingTopics persisted across relaunch" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """    private func persistPendingTopics() {
        let records = pendingTopics.values
            .sorted { $0.topic.hex < $1.topic.hex }
            .map { PendingTopicRecord(space: $0.space, topic: $0.topic, root: $0.root, slug: $0.slug) }
        if let failure = pendingTopicStore.save(records) {
            lastError = failure
        }
    }"""
new = """    private func persistPendingTopics() {}"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 12. Finding 10: Dissolve Undo skips intervening-edit membership check.
run_mutation 12 "#134-10 Dissolve Undo refuses intervening edits" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """                    guard closure.home == run.destination,
                          Set(closure.nodes) == Set(run.expectedNodes)
                    else {
                        undoRefusal[stubKey(stub)] = driftNote
                        return false
                    }"""
new = """                    guard closure.home == run.destination else {
                        undoRefusal[stubKey(stub)] = driftNote
                        return false
                    }"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

# 13. M2: Departure stubs prepended at top instead of appended at bottom.
run_mutation 13 "#134-M2 Departure stub appears at bottom of streamItems" "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = """        out.append(contentsOf: departureStubs(for: room).reversed().map(StreamItem.departure))
        return out"""
new = """        return departureStubs(for: room).map(StreamItem.departure) + out"""
assert old in s
p.write_text(s.replace(old, new, 1))
PY

echo
echo "CAUGHT $caught / $((caught + missed + broken + notapplied))  (broken: $broken, missed: $missed, not-applied: $notapplied)"
if [ "$broken" -ne 0 ] || [ "$missed" -ne 0 ] || [ "$notapplied" -ne 0 ]; then
  echo "$((broken + missed + notapplied)) mutation(s) did not prove coverage" >&2
  exit 1
fi
