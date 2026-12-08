#!/usr/bin/env bash
# Sabotage sweep for M1-13c: each mutation must make at least one test fail.
# Run from anywhere; paths are resolved from this file's own location.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT"
APP=apps/macos
MODEL=$APP/Passband/Model/AppModel.swift
CARVE=$APP/Passband/Model/Carve.swift

work=$(mktemp -d "${TMPDIR:-/tmp}/pb-sabotage.XXXXXX")
cp "$MODEL" "$work/AppModel.swift"
cp "$CARVE" "$work/Carve.swift"

restore() {
  cp "$work/AppModel.swift" "$MODEL"
  cp "$work/Carve.swift" "$CARVE"
}
trap 'restore; rm -rf "$work"' EXIT

run_tests() {
  xcodebuild -project "$APP/Passband.xcodeproj" -scheme Passband \
    -destination 'platform=macOS' test 2>&1
}

caught=0
missed=0
broken=0

check() { # name, then expect the file already mutated
  local name="$1"
  local out
  out="$(run_tests)"
  # CAUGHT means a test failed. A build that does not compile is BROKEN, not a
  # caught mutation: the sweep would otherwise report a typo as coverage. A run
  # with no failures at all is MISSED.
  if grep -qE 'Failing tests:|TEST FAILED' <<<"$out"; then
    echo "CAUGHT  $name"
    caught=$((caught + 1))
  elif grep -qE '^[^ ]*error: |TEST BUILD FAILED|TEST EXECUTE FAILED' <<<"$out"; then
    echo "BROKEN  $name  <-- the mutation did not build"
    broken=$((broken + 1))
  else
    echo "MISSED  $name  <-- no test bites"
    missed=$((missed + 1))
  fi
  restore
}

# 1. Preview gate removed: any plan may be committed.
python3 - "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""    func canCommit(for tops: [Data]) -> Bool {
        guard let plan, !isStale(for: tops) else { return false }
        return plan.permits(verb)
    }""", """    func canCommit(for tops: [Data]) -> Bool {
        true
    }""")
p.write_text(s)
PY
check "the Preview-before-Approve gate is the only way to reach a commit"

# 2. `Name` permitted on a whole topic.
python3 - "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""        case .name:
            // RFC 001 §3.3: `Name` never consumes an entire topic.
            return !wholeTopic""", """        case .name:
            return true""")
p.write_text(s)
PY
check "a whole topic may not be named, but may be moved"

# 3. The plan is not bound to the tops it described.
python3 - "$CARVE" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""        return previewedTops != tops || previewedSlug != slug
            || previewedDestination != destination || previewedVerb != verb""",
"""        return false""")
p.write_text(s)
PY
check "a plan goes stale when its inputs change"

# 4. Selection's members are the tops, not core's closure.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""                selection.replace(tops: selection.tops, members: closure.nodes, home: closure.home)""",
"""                selection.replace(tops: selection.tops, members: selection.tops, home: closure.home)""")
p.write_text(s)
PY
check "clicking one row outlines core's in-topic descendants, not just that row"

# 5. Departure count repeated from the preview instead of measured.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""            let moved = moved(from: before, to: after ?? [:])
            let kind: DepartureStub.Kind = verb == .name ? .named : .moved""",
"""            let moved = moved(from: before, to: after ?? [:])
            _ = moved
            let kind: DepartureStub.Kind = verb == .name ? .named : .moved""")
s = s.replace("""                    room: room, id: topic, kind: kind, count: moved.count,""",
"""                    room: room, id: topic, kind: kind, count: 3,""")
p.write_text(s)
PY
check "a departure stub counts what core actually moved"

# 6. A dissolve offered as undoable.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""                    destinations: destinations, undo: nil""",
"""                    destinations: destinations, undo: .unname(topic: topic)""")
p.write_text(s)
PY
check "a dissolve admits it has no inverse"

# 7. Include it is inert.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""        case let .includeNode(node):
            // The offending reply joins the selection as a top; core re-solves the
            // closure over the whole set, and either the run now holds or it refuses
            // again with the next reason — which replaces this one.
            if !selection.tops.contains(node) {
                selection.toggle(node)
            }
            return await resolveSelection()""",
"""        case .includeNode:
            return false""")
p.write_text(s)
PY
check "Include it adds the stranded reply and re-solves"

# 8. Slug check does not exclude the topic being renamed.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""            return SlugCheck.check(carveFlow.slug, existing: topics.map(\\.slug), ignoring: own)""",
"""            _ = own
            return SlugCheck.check(carveFlow.slug, existing: topics.map(\\.slug))""")
p.write_text(s)
PY
check "renaming a topic to its own slug is not a collision"

# 9. Dissolve preview unlocks Dissolve without a preview.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""        case .unname: carveFlow.topic.map(carveFlow.canDissolve) ?? false""",
"""        case .unname: true""")
p.write_text(s)
PY
check "Dissolve needs its own preview before it is reachable"

# 10. A plain send names the newest row instead of the topic's frontier.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""        if !frontier.isEmpty {
            return frontier
        }""", """        _ = frontier""")
p.write_text(s)
PY
check "a plain send continues the topic's derived frontier, not the newest row"

# 11. A refused Undo lands in the page-wide strip instead of on its stub.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""                undoRefusal[stubKey(stub)] = refusal.explanation
                return false""",
"""                lastError = refusal.explanation.detail
                return false""")
p.write_text(s)
PY
check "a refused Undo explains itself on the stub, not in the error strip"

# 12. Dismissing a stub leaves its undo reason behind.
python3 - "$MODEL" <<'PY'
import sys, pathlib
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("""    func dismissDeparture(_ stub: DepartureStub) {
        undoRefusal.removeValue(forKey: stubKey(stub))
        departures.removeAll { $0 == stub }""",
"""    func dismissDeparture(_ stub: DepartureStub) {
        departures.removeAll { $0 == stub }""")
p.write_text(s)
PY
check "dismissing a stub takes its undo reason with it"

echo
echo "CAUGHT $caught / $((caught + missed + broken))   (broken: $broken, missed: $missed)"
if [ "$broken" -ne 0 ] || [ "$missed" -ne 0 ]; then
  echo "$((broken + missed)) mutation(s) did not prove coverage" >&2
  exit 1
fi
