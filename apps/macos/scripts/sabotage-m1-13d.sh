#!/usr/bin/env bash
# Sabotage sweep for M1-13d: every mutation must make at least one test fail.
#
# Run from anywhere; paths resolve from this file's own location, and it reuses a
# single build directory. Pass mutation numbers to run only those steps.
#
# Three rules, each learned the hard way on this repo:
#
#   1. **A mutation must provably change the file.** Each one is its own Python
#      file under $work, and the applied-check compares a checksum before and
#      after. On 13c two mutations silently applied nothing through a heredoc
#      escaping slip, and "no failures" then read as a coverage gap.
#   2. **A build failure is BROKEN, not CAUGHT.** Counting a non-compiling tree
#      as caught reports a typo as coverage.
#   3. **A run that executed no tests is BROKEN.** A renamed test filter can run
#      zero tests and exit 0, which looks like a MISSED mutation.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
cd "$ROOT"

APP=apps/macos
B=Passband
GOV=$APP/$B/Model/Governance.swift
PRES=$APP/$B/Model/GovernancePresentation.swift
DECK=$APP/$B/Model/CommandDeck.swift
MODEL=$APP/$B/Model/AppModel.swift
ROLES=$APP/$B/Theme/ThemeRoles.swift
CARD=$APP/$B/Model/ProposalCard.swift
VIEW=$APP/$B/Views/ProposalCardView.swift
EXTRA=("$APP/$B/Model/ProposalCard.swift" "$APP/$B/Model/ProposalRefusal.swift"
       "$APP/$B/Views/ProposalCardView.swift" "$APP/$B/Views/StreamRowView.swift")
FILES=("$GOV" "$PRES" "$DECK" "$MODEL" "$ROLES" "$CARD" "$VIEW" "${EXTRA[@]}")

work=$(mktemp -d "${TMPDIR:-/tmp}/pb-sabotage-13d.XXXXXX")
for file in "${FILES[@]}"; do
  mkdir -p "$work/backup/$(dirname "$file")"
  cp "$file" "$work/backup/$file"
done

restore() { for file in "${FILES[@]}"; do cp "$work/backup/$file" "$file"; done; }
trap 'restore; rm -rf "$work"' EXIT

caught=0; missed=0; broken=0; notapplied=0
selected=" $* "

# run <number> <name> <path-var>   (mutation is $work/<number>.py)
run() {
  local step="$1" name="$2" path="$3"
  [[ "$selected" == "  " || "$selected" == *" $step "* ]] || return 0
  local before after out
  before=$(shasum "$path" | cut -d' ' -f1)
  if ! python3 "$work/$step.py" "$path"; then
    echo "BROKEN  $name  <-- the mutation script failed"
    broken=$((broken + 1)); restore; return
  fi
  after=$(shasum "$path" | cut -d' ' -f1)
  if [ "$before" = "$after" ]; then
    echo "NOT-APPLIED  $name  <-- the mutation matched nothing"
    notapplied=$((notapplied + 1)); restore; return
  fi
  # `xcodebuild` exits non-zero when a test fails, which is the normal case for a
  # caught mutation. Capture its status instead of letting `set -e` end the run:
  # the outcome is decided from its output below, so a non-zero rc here is data,
  # not an error.
  local rc=0
  out="$(xcodebuild -project "$APP/Passband.xcodeproj" -scheme Passband \
    -destination 'platform=macOS' test 2>&1)" || rc=$?
  # A compiler diagnostic is `<path>:<line>:<col>: error: …`. The earlier pattern
  # anchored the path at column 0, which a *silenced* warning quoted under a
  # diagnostic (indented by eight spaces) does not satisfy — it also matched
  # nothing at all on a real build failure, so the run read as "no failing test".
  # It cannot be loosened to `: error: ` either: the runtime prints
  # "Unable to get remoteObjectProxy, error: Error Domain=…" on every launch.
  if grep -qE '\.swift:[0-9]+:[0-9]+: (fatal )?error: |TEST BUILD FAILED|TEST EXECUTE FAILED' <<<"$out"; then
    echo "BROKEN  $name  <-- the mutation did not build"; broken=$((broken + 1))
  elif ! grep -qE 'Executed [0-9]+ tests' <<<"$out"; then
    echo "BROKEN  $name  <-- no test ran at all"; broken=$((broken + 1))
  elif grep -qE 'Failing tests:|TEST FAILED' <<<"$out"; then
    echo "CAUGHT  $name"; caught=$((caught + 1))
  elif [ "$rc" -ne 0 ]; then
    # Non-zero without a failing test line: the run died somewhere I do not
    # understand, so it proves nothing about the mutation either way.
    echo "BROKEN  $name  <-- xcodebuild exited $rc with no failing test"; broken=$((broken + 1))
  else
    echo "MISSED  $name  <-- no test bites"; missed=$((missed + 1))
  fi
  restore
}

# 1. Approve needs a Preview first
cat > "$work/1.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert 'blocks.append(.previewRequired)' in s
s = s.replace("""            } else {
                blocks.append(.previewRequired)
            }""", """            } else {
                _ = reviewForCard
            }""", 1)
p.write_text(s)
PYEOF
run 1 "Approve needs a Preview first" "$GOV"

# 2. a preview goes stale when the room changes
cat > "$work/2.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """                if let block = reviewForCard.stalenessBlock(for: card.id) {
                    blocks.append(block)
                }"""
assert old in s
s = s.replace(old, """                _ = reviewForCard""", 1)
p.write_text(s)
PYEOF
run 2 "a preview goes stale when the room changes" "$GOV"

# 3. the author cannot approve their own proposal
cat > "$work/3.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "card.author.selfApprovalPrincipals().contains(viewer)" in s
s = s.replace("""let selfApproval = card.author.selfApprovalPrincipals().contains(viewer)""",
              """let selfApproval = card.author.selfApprovalPrincipals().count > 1""", 1)
p.write_text(s)
PYEOF
run 3 "the author cannot approve their own proposal" "$GOV"

# 4. the represented delegator cannot approve either
cat > "$work/4.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
assert "principals.insert(onBehalfOf.principal)" in s
s = s.replace("""        if let onBehalfOf { principals.insert(onBehalfOf.principal) }""",
              """        if onBehalfOf != nil { principals.insert(signer) }""", 1)
p.write_text(s)
PYEOF
run 4 "the represented delegator cannot approve either" "$GOV"

# 5. approval needs the action capability too (REQ-AGT-08)
cat > "$work/5.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""            } else if !card.authority.holdsAction, let capability = card.actionCapability {
                blocks.append(.missingActionCapability(capability))
            }""", """            }""")
p.write_text(s)
PYEOF
run 5 "approval needs the action capability too (REQ-AGT-08)" "$GOV"

# 6. an advisory has nothing to approve
cat > "$work/6.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        if card.isAdvisory, decision == .approve {
            blocks.append(.advisoryHasNothingToApprove)
        }""", """        _ = isStewardOrAssignee""")
p.write_text(s)
PYEOF
run 6 "an advisory has nothing to approve" "$GOV"

# 7. an expired proposal is closed by the clock
cat > "$work/7.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
# The round-5 gate derives the phase from the clock instead of reading the
# stored one, so this mutates the derivation that replaced the old guard.
s = s.replace("""            if let expiresAt, now >= expiresAt { return .expired }""",
              """            if let expiresAt, now < expiresAt { return .expired }""", 1)
p.write_text(s)
PYEOF
run 7 "an expired proposal is closed by the clock" "$GOV"

# 8. a later ballot replaces the earlier one when the poll allows
cat > "$work/8.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""                if poll.allowChangeUntilClose { kept[ballot.principal] = ballot }""", """                if false { kept[ballot.principal] = ballot }""")
p.write_text(s)
PYEOF
run 8 "a later ballot replaces the earlier one when the poll allows" "$GOV"

# 9. a ballot cast after close does not count
cat > "$work/9.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
# The defect: the shared gate ignores the close bound, and the reporting branch
# is dropped with it, so a ballot authored after close walks into the tally.
old = """            guard Self.counts(ballot, for: poll) else {
                if ballot.authored > poll.closesAt { afterClose += 1 } else { malformed += 1 }
                continue
            }"""
assert old in s
s = s.replace(old, "            guard Self.wellFormed(ballot, poll: poll) else { malformed += 1; afterClose += 0; continue }", 1)
p.write_text(s)
PYEOF
run 9 "a ballot cast after close does not count" "$GOV"

# 10. tallies are masked until you vote
cat > "$work/10.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""            let voted = ballots.contains { $0.principal == viewer && PollTally.counts($0, for: poll) }
            return voted ? .shown(tally) : .masked(count: tally.ballotsCounted)""", """            return .shown(tally)""")
p.write_text(s)
PYEOF
run 10 "tallies are masked until you vote" "$GOV"

# 11. an unverified attestation names no operator (REQ-AGT-06)
cat > "$work/11.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""verified ? OperatorDisclosure(principal: principal, name: name) : .withheld""", """OperatorDisclosure(principal: principal, name: name)""")
p.write_text(s)
PYEOF
run 11 "an unverified attestation names no operator (REQ-AGT-06)" "$GOV"

# 12. the split does not open without a run
cat > "$work/12.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        guard !sources.isEmpty else { return false }""", """        _ = sources""")
p.write_text(s)
PYEOF
run 12 "the split does not open without a run" "$MODEL"

# 13. opening the split must not touch the stream rows
cat > "$work/13.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "        StreamLayout(items: streamItems, duplex: duplexSession)"
assert old in s
# The bug class: the stream gains an item *because* the split is open.
s = s.replace(old, "        StreamLayout(items: duplexSession == nil ? streamItems : streamItems + [.newDivider(count: 99, boundaryLost: false)], duplex: duplexSession)")
p.write_text(s)
PYEOF
run 13 "opening the split must not touch the stream rows" "$MODEL"

# 14. Esc closes the split first
cat > "$work/14.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        } else if duplex.isOpen {
            closeDuplex()""", """        } else if false {
            closeDuplex()""")
p.write_text(s)
PYEOF
run 14 "Esc closes the split first" "$MODEL"

# 15. inline agent badges are off by default
cat > "$work/15.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""    var isEnabled: Bool { self == .on }""", """    var isEnabled: Bool { true }""")
p.write_text(s)
PYEOF
run 15 "inline agent badges are off by default" "$PRES"

# 16. a proposal refusal lands on its card, not the error strip
cat > "$work/16.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """    func noteProposalRefusal(_ refusal: FfiRefusal, onProposal id: Data) {
        proposalRefusal = (id, refusal)
    }"""
assert old in s
s = s.replace(old, """    func noteProposalRefusal(_ refusal: FfiRefusal, onProposal id: Data) {
        _ = (id, refusal)
        lastError = "refused"
    }""", 1)
p.write_text(s)
PYEOF
run 16 "a proposal refusal lands on its card, not the error strip" "$MODEL"

# 17. a closed proposal cannot be decided
cat > "$work/17.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
# A decided proposal is shut for every decision, including the dismissal a
# clock closure leaves open. Removing that arm is the bug this pins.
s = s.replace("""        case .approved, .dismissed, .enacted, .decisionUnreadable:
            blocks.append(.notOpen(phase))
            return ApprovalGate(blocks: blocks)""",
              """        case .approved, .dismissed, .enacted, .decisionUnreadable:
            break""", 1)
p.write_text(s)
PYEOF
run 17 "a closed proposal cannot be decided" "$GOV"

# 18. the dismissal explanation is about dismissing
cat > "$work/18.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
# Index slicing: the Swift sentence contains quotes and an interpolation, which
# is exactly what broke a mutation through a heredoc on 13c.
start = s.index("            guard decision != .approve else { return reason }")
end = s.index("        case let .missingActionCapability", start)
# The defect: the dismissal branch falls through to the approval's words, so a
# disabled Dismiss explains a decision the person was not making.
s = s[:start] + "            _ = decision\n            return reason\n" + s[end:]
p.write_text(s)
PYEOF
run 18 "the dismissal explanation is about dismissing" "$GOV"

# 19. the card header does not repeat the action line
cat > "$work/19.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        case let .action(action): action.kindLabel""", """        case let .action(action): action.summary""")
p.write_text(s)
PYEOF
run 19 "the card header does not repeat the action line" "$GOV"

# 20. a missing action capability names the right, not an ordinal in a list
#
# The mutation replaces BOTH copy sites for this block — `detail` (which leads
# the card) and its decision-aware `detail(for:)` — with an "impossibility"
# sentence: "this device cannot grant" reads as though nobody may approve the
# proposal, which is the bug the review caught. `decision` stays read because
# this target builds with warnings-as-errors and an unused parameter would
# report BROKEN rather than exercise the copy.
#
# Sliced by function, not by string: the copy contains curly quotes and a
# \( interpolation, and an ordinary Python literal mangles both (it warned, and
# a future Python would write different bytes, turning CAUGHT into NOT-APPLIED).
cat > "$work/20.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()

def replace_region(source, begin, stop, body):
    start = source.index(begin)
    end = source.index(stop, start)
    return source[:start] + body + source[end:]

# The card's leading sentence (`var detail`), then the decision-aware one.
s = replace_region(
    s,
    "        case let .missingActionCapability(capability):\n            \"Approving carries",
    "        case .advisoryHasNothingToApprove:",
    "        case let .missingActionCapability(capability):\n"
    "            \"This proposal needs something this device cannot grant: \"\n"
    "                + capability.title + \".\"\n",
)
s = replace_region(
    s,
    "        case let .missingActionCapability(capability):\n            // ",
    "        case let .advisoryNeedsStewardOrAssignee(assignees):",
    "        case let .missingActionCapability(capability):\n"
    "            _ = decision\n"
    "            return \"This proposal needs something this device cannot grant: \"\n"
    "                + capability.title + \".\"\n",
)
p.write_text(s)
PYEOF
run 20 "a missing action capability names the right it needs" "$GOV"

# 21. copy on a warning panel keeps AA in both appearances
cat > "$work/21.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""    static let inkOnWarning = P.ink.color""", """    static let inkOnWarning = Color.appearance(light: P.ink, dark: P.inkInverse)""")
p.write_text(s)
PYEOF
run 21 "copy on a warning panel keeps AA in both appearances" "$ROLES"

# 22. the unpinned digest does not block a dismissal
cat > "$work/22.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        if decision == .approve, let reason = trust.reason {""", """        if let reason = trust.reason {""")
p.write_text(s)
PYEOF
run 22 "the unpinned digest does not block a dismissal" "$GOV"

# 23. propose names the gap that really exists
cat > "$work/23.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case .carve, .move, .crystallize:
            nil
        case .propose:
            GovernanceGap.authoringUnavailable.message"""
assert old in s
s = s.replace(old, """        case .carve, .move, .crystallize, .propose:
            nil""")
p.write_text(s)
PYEOF
run 23 "propose names the gap that really exists" "$DECK"

# 24. crystallize opens the split
cat > "$work/24.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "        case .carve, .move, .crystallize:\n            nil"
assert old in s
s = s.replace(old, "        case .carve, .move:\n            nil\n        case .crystallize:\n            \"not built yet\"", 1)
p.write_text(s)
PYEOF
run 24 "crystallize opens the split" "$DECK"

# 25. a tie has no winner
cat > "$work/25.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
s = s.replace("""        guard best > 0, counts.filter({ $0 == best }).count == 1 else { return nil }
        return counts.firstIndex(of: best)""", """        guard best > 0 else { return nil }
        return counts.firstIndex(of: best)""")
p.write_text(s)
PYEOF
run 25 "a tie has no winner" "$GOV"

# 26. the card's Preview records the plan it showed (the acceptance item)
cat > "$work/26.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """            recordProposalPreview(
                card, basis: basis, summary: basis.summary, tops: tops,
                verb: verb, slug: carveFlow.slug, room: room
            )"""
assert old in s
# The bug class is exactly the one that shipped: Preview runs, a plan renders in
# `carveFlow`, and nothing is ever recorded against the proposal.
s = s.replace(old, "            _ = basis", 1)
p.write_text(s)
PYEOF
run 26 "a card Preview records the plan it showed" "$MODEL"

# 27. a recorded plan is bound to the run it was computed for
cat > "$work/27.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        guard let previewed = review.previewedTops,
              case let .action(action) = card.content,
              let tops = action.previewableTops, tops == previewed
        else { return nil }"""
assert old in s
s = s.replace(old, """        guard review.previewedTops != nil, case .action = card.content else { return nil }""", 1)
p.write_text(s)
PYEOF
run 27 "a recorded plan is bound to the run it was computed for" "$MODEL"

# 28. staleness is observed, not assumed (the re-check runs the same question)
cat > "$work/28.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case let .plan(plan):
            noteCurrency(.solved(PlanBasis(nodes: plan.nodes)), forProposal: id)"""
assert old in s
s = s.replace(old, """        case let .plan(plan):
            _ = plan""", 1)
p.write_text(s)
PYEOF
run 28 "staleness is observed by re-solving the same question" "$MODEL"

# 29. a refused Preview drops the plan it can no longer stand behind
cat > "$work/29.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case let .refused(refusal):
            invalidateProposalPreview(card)
            noteProposalRefusal(refusal, on: card)
            return false"""
assert old in s
s = s.replace(old, """        case let .refused(refusal):
            noteProposalRefusal(refusal, on: card)
            return false""", 1)
p.write_text(s)
PYEOF
run 29 "a refused Preview keeps no plan" "$MODEL"

# 30. the Duplex sources read in the stream's order, not the closure's
cat > "$work/30.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """    func sources(in rows: [StreamRow]) -> [StreamRow] {
        let held = Set(sources)
        return rows.filter { held.contains($0.id) }
    }"""
assert old in s
s = s.replace(old, """    func sources(in rows: [StreamRow]) -> [StreamRow] {
        let held = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return sources.compactMap { held[$0] }
    }""", 1)
p.write_text(s)
PYEOF
run 30 "the Duplex sources read in the stream's order" "$GOV"

# 31. a re-check that now refuses closes the plan (the fail-open edge)
cat > "$work/31.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case let .refused(refusal):
            noteCurrency(.refused(refusal), forProposal: id)"""
assert old in s
s = s.replace(old, """        case let .refused(refusal):
            _ = refusal""", 1)
p.write_text(s)
PYEOF
run 31 "a re-check that now refuses closes the plan" "$MODEL"

# 32. an unanswered re-check fails closed
cat > "$work/32.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case .unknown:
            return .planUnchecked(reason: ApprovalBlock.uncheckedReason)"""
assert old in s
s = s.replace(old, """        case .unknown:
            return nil""", 1)
p.write_text(s)
PYEOF
run 32 "an unanswered re-check fails closed" "$GOV"

# 33. a re-check asks the verb the preview asked
cat > "$work/33.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        selection.setTops(tops)
        carveFlow = CarveFlow()
        carveFlow.verb = verb"""
assert old in s
s = s.replace(old, """        _ = verb
        selection.setTops(tops)
        carveFlow = CarveFlow()
        carveFlow.verb = .move""", 1)
p.write_text(s)
PYEOF
run 33 "a re-check asks the question the preview asked" "$MODEL"

# 34. an advisory never claims its visible contents are unreadable
cat > "$work/34.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case .advisory:
            return Self.advisoryNoPlanReason"""
assert old in s
s = s.replace(old, """        case .advisory:
            return GovernanceAvailability.contentsReason""", 1)
p.write_text(s)
PYEOF
run 34 "an advisory never claims its visible contents are unreadable" "$CARD"

# 35. UI copy never cites an RFC (ui-review-checklist rule 6)
cat > "$work/35.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = '"A proposal is decided once. Approving an approved proposal changes "'
assert old in s
s = s.replace(old, '"A proposal is decided once (RFC 005 \u00a76). Approving an approved proposal changes "', 1)
p.write_text(s)
PYEOF
run 35 "UI copy never cites an RFC" "$GOV"

# 36. the line beside Preview says why the plan stopped counting
cat > "$work/36.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
# Index slicing, so no Swift quoting has to survive a heredoc (the 13c lesson).
start = s.index("        for block in blocks {", s.index("var previewStateLine"))
end = s.index("\n    }\n}", start)
# The bug: the line beside Preview only knew the count comparison, so a refused
# or unchecked re-check left the control silent while Approve was shut.
s = s[:start] + "        _ = blocks\n        return nil" + s[end:]
p.write_text(s)
PYEOF
run 36 "the line beside Preview says why the plan stopped counting" "$GOV"

# 37. a decide right does not stand in for a steward or an assignee
cat > "$work/37.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """            if !isStewardOrAssignee && !assignee {
                blocks.append(.advisoryNeedsStewardOrAssignee(assignees: assignees))
            }"""
assert old in s
s = s.replace(old, """            if !isStewardOrAssignee && !assignee && !card.authority.canDecide {
                blocks.append(.advisoryNeedsStewardOrAssignee(assignees: assignees))
            }""", 1)
p.write_text(s)
PYEOF
run 37 "a decide right does not stand in for a steward or an assignee" "$GOV"

# 38. dismissing needs the same paired authority an approval does
cat > "$work/38.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        } else {
            if !card.authority.canDecide {
                blocks.append(.missingDecideProposals)
            } else if !card.authority.holdsAction, let capability = card.actionCapability {
                blocks.append(.missingActionCapability(capability))
            }
        }"""
assert old in s
s = s.replace(old, """        } else if decision == .approve {
            if !card.authority.canDecide {
                blocks.append(.missingDecideProposals)
            } else if !card.authority.holdsAction, let capability = card.actionCapability {
                blocks.append(.missingActionCapability(capability))
            }
        }""", 1)
p.write_text(s)
PYEOF
run 38 'dismissing needs the same paired authority an approval does' "$GOV"

# 39. only an advisory may be marked enacted
cat > "$work/39.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        if !card.isAdvisory, decision != .approve, case .enacted = decision {
            blocks.append(.enactmentNeedsAnAdvisory)
        }"""
assert old in s
s = s.replace(old, "        // (mutation: enacted allowed on any proposal)", 1)
p.write_text(s)
PYEOF
run 39 "only an advisory may be marked enacted" "$GOV"

# 40. a poll's tally orders ballots by (authored_at, NodeId), not array position
cat > "$work/40.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "        let ordered = ballots.sorted(by: Self.precedes)"
assert old in s
s = s.replace(old, "        let ordered = ballots", 1)
p.write_text(s)
PYEOF
run 40 "a poll's tally orders ballots by their own time and id" "$GOV"

# 41. a malformed ballot counts for nothing
cat > "$work/41.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("            guard Self.counts(ballot, for: poll) else {")
end = s.index("            if kept[ballot.principal] != nil {", start)
# The defect: a malformed ballot walks straight into the tally. The counter is
# still touched, so the mutation compiles under warnings-as-errors.
s = s[:start] + "            if !Self.counts(ballot, for: poll) { malformed += 0; afterClose += 0 }\n" + s[end:]
p.write_text(s)
PYEOF
run 41 "a malformed ballot counts for nothing" "$GOV"

# 42. the poll closes on `now > closes_at`, not `now >=`
cat > "$work/42.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "        let closed = now > poll.closesAt"
assert old in s
s = s.replace(old, "        let closed = now >= poll.closesAt", 1)
p.write_text(s)
PYEOF
run 42 "the poll closes one instant later, as the Hub does" "$GOV"

# 43. the model never substitutes an empty ballot list for a read it cannot do
cat > "$work/43.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "        .unavailable(reason: GovernanceAvailability.tallyReason)"
assert old in s
# The shipped bug: the card asked `TallyDisplay.display` with no ballots, which
# answers `.masked(count: 0)` and prints "0 people have voted".
s = s.replace(old, "        .masked(count: 0)", 1)
p.write_text(s)
PYEOF
run 43 "a poll never draws a count it cannot see" "$MODEL"

# 44. a purged governance row is not a compatibility gap
cat > "$work/44.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("        case .purged:\n            return \"A ")
end = s.index("        case .unreadable:", start)
# The defect: a purged row falls through to the unreadable sentence, so a
# takedown reads as a decoder this build lacks. The unused kind noun goes too,
# because an unused `let` is a warning and this build treats those as errors.
s = s[:start] + s[end:]
s = s.replace("        case .unreadable:\n            switch kind {",
              "        case .purged, .unreadable:\n            switch kind {", 1)
s = s.replace("        let what = kind.noun\n", "", 1)
p.write_text(s)
PYEOF
run 44 "a purged row keeps the kind and says purged" "$CARD"

# 45. a plan's re-check is scoped to the room it was previewed in
cat > "$work/45.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        guard let review = proposalReviews[id], review.plan != nil,
              let tops = review.previewedTops, !tops.isEmpty,
              let verb = review.previewedVerb,
              let room = review.room
        else { return }"""
assert old in s
s = s.replace(old, """        guard let review = proposalReviews[id], review.plan != nil,
              let tops = review.previewedTops, !tops.isEmpty,
              let verb = review.previewedVerb,
              let room = selectedRoomID
        else { return }""", 1)
p.write_text(s)
PYEOF
run 45 "a plan is re-checked in the room it was previewed in" "$MODEL"

# 46 is deliberately absent: filtering `refreshProposalBases` by room is an
# optimisation, not the invariant. What protects a plan is `ProposalReview.room`
# (mutation 45): removing that makes a reload in another room re-ask the question
# against the wrong graph. Mutating the filter alone changes nothing observable,
# and a "mutation" that cannot fail is not coverage.


# 47. an advisory's panel explains the controls the card offers
cat > "$work/47.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
start = s.index("    static func reasonPanels(")
end = s.index("\n/// The single place a proposal becomes", start)
# A raw string: the replacement is Swift source, and Swift's interpolation
# marker is \( — in an ordinary Python literal that is an invalid escape. It
# emits a SyntaxWarning today and stops being a backslash in a future Python,
# which would quietly write broken Swift. `(.*?)` would also have collapsed
# the two controls' panels back into one, so the mutation has to keep them.
replacement = r"""    static func reasonPanels(_ offered: [OfferedDecision]) -> [ReasonPanel] {
        offered
            .filter { !$0.gate.isOpen }
            .map {
                ReasonPanel(
                    heading: "\($0.decision.title) is not available",
                    decision: $0.decision as ProposalReview.Decision?, gate: $0.gate
                )
            }
    }
}
"""
s = s[:start] + replacement + s[end:]
p.write_text(s)
PYEOF
run 47 "an advisory's panel explains the controls on screen" "$GOV"

# 48. the lifecycle is read from the clock, so a header cannot call an expired
#     card open while its gate says Expired
cat > "$work/48.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case .proposed:
            // An ordinary proposal's expiry is `closes` in the Hub's terms, and
            // its check is `now_ms >= expires_at_ms` — so exactly-at-expiry is
            // already closed, one ms earlier than a poll's boundary. The two
            // really are different comparisons and both are copied, not guessed.
            if let expiresAt, now >= expiresAt { return .expired }"""
assert old in s
# Inverted, not deleted: `if false, ...` leaves unreachable code, which this
# build's warnings-as-errors treats as a BROKEN mutation rather than a caught one.
s = s.replace(old, """        case .proposed:
            if let expiresAt, now < expiresAt { return .expired }""", 1)
p.write_text(s)
PYEOF
run 48 "an expired card is not displayed as open" "$GOV"

# 49. a poll's close is derived from its own clock, at the Hub's boundary
cat > "$work/49.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """            if case let .poll(poll) = content, now > poll.closesAt { return .pollClosed }"""
assert old in s
s = s.replace(old, """            if case let .poll(poll) = content, now >= poll.closesAt { return .pollClosed }""", 1)
p.write_text(s)
PYEOF
run 49 "a poll closes on the Hub's boundary, not one ms early" "$GOV"

# 50. the projection does not invent an open lifecycle when decisions are unreadable
cat > "$work/50.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """            phase: .decisionUnreadable,"""
assert old in s
s = s.replace(old, """            phase: .proposed,""", 1)
p.write_text(s)
PYEOF
run 50 "a proposal with an unreadable decision is not projected as open" "$CARD"

# 51. Dismiss is the one decision an expiry leaves open, for BOTH representations
cat > "$work/51.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case .expired:
            if decision != .dismiss {
                blocks.append(.notOpen(phase))
                return ApprovalGate(blocks: blocks)
            }"""
assert old in s
s = s.replace(old, """        case .expired:
            blocks.append(.notOpen(phase))
            return ApprovalGate(blocks: blocks)""", 1)
p.write_text(s)
PYEOF
run 51 "a dismissal survives an expiry, both ways it is represented" "$GOV"

# 52. a Move offers no Preview, because its destination cannot be checked
cat > "$work/52.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """        case let .nameTopic(_, tops): tops
        default: nil"""
assert old in s
s = s.replace(old, """        case let .nameTopic(_, tops), let .moveRun(tops, _): tops
        default: nil""", 1)
p.write_text(s)
PYEOF
run 52 "a Move does not offer a carve-only Preview" "$GOV"

# 53. no plan means an honest reason, never "Preview first" at a control that
#     is not drawn
cat > "$work/53.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = """            } else if case let .action(action) = card.content,
                      let omission = action.planOmissionReason
            {
                // "Preview first" would point at a control that cannot answer.
                // The action says why it has no plan, and Approve stays shut
                // because an approval refers to a plan.
                blocks.append(.actionPlanUnavailable(reason: omission))
            } else {"""
assert old in s
# The condition has to stay reachable-and-wrong rather than become dead code:
# `action` is a `ProposalCard.Content`, and an empty-string test never matches.
s = s.replace(old, """            } else if case let .action(action) = card.content,
                      let omission = action.planOmissionReason,
                      omission.isEmpty
            {
                blocks.append(.actionPlanUnavailable(reason: omission))
            } else {""", 1)
p.write_text(s)
PYEOF
run 53 "an unpreviewable action says why instead of Preview first" "$GOV"

# 54. A projected proposal's unread payload is not proof of no delegation.
cat > "$work/54.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = "delegation: .unreadable"
assert old in s
p.write_text(s.replace(old, "delegation: .none", 1))
PYEOF
run 54 "an unavailable payload projects unknown delegation" "$CARD"

# 55. The copy itself must not turn unknown into known absence.
cat > "$work/55.py" <<'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
s = p.read_text()
old = 'case .unreadable: return "delegation not readable on this device"'
assert old in s
p.write_text(s.replace(old, 'case .unreadable: return "no delegation"', 1))
PYEOF
run 55 "unreadable delegation never says no delegation" "$GOV"

if [ "$((caught + missed + broken + notapplied))" -eq 0 ]; then
  echo "No mutations selected" >&2
  exit 1
fi
echo
echo "CAUGHT $caught / $((caught + missed + broken + notapplied))   (broken: $broken, missed: $missed, not applied: $notapplied)"
if [ "$broken" -ne 0 ] || [ "$missed" -ne 0 ] || [ "$notapplied" -ne 0 ]; then
  echo "$((broken + missed + notapplied)) mutation(s) did not prove coverage" >&2
  exit 1
fi
