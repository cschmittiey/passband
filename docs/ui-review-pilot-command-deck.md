# Pilot: a short UI review guide on the Command Deck (#103)

This is the evidence for [#103](https://github.com/cschmittiey/passband/issues/103):
whether a short, repo-local review checklist catches real problems in
agent-authored Passband UI without inviting churn or taste-scoring. It was run
on the shipped `⌘K` Command Deck at `origin/main` @ `379c045`.

What it is **not**: runtime verification. Nothing here was launched, built, or
driven. The evidence is committed screenshots, the source they were rendered
from, and the tests around that source. Everything a screenshot cannot show is
listed as unverified rather than asserted.

---

## 1. What guidance already exists, and where the gaps are

| Document | Covers | Length |
| --- | --- | --- |
| `AGENTS.md` | Architecture rules, verification commands, commit trailers | 34 lines |
| `DESIGN.md` | Tokens (colour, type, radius, spacing), layout, components, do's/don'ts | 265 lines |
| `docs/ui-direction.md` | Settled UX decisions, chosen concepts, pitfalls, interaction checklist | 96 lines |
| `apps/README.md` | Shell rules: no protocol logic, licence headers, sandboxed lenses | — |
| `apps/macos/README.md` | What this build contains, what it does not and why, token enforcement | 238 lines |
| `CONTRIBUTING.md` | PR checklist, spec traceability, where custom ideas go | — |

The **decisions** are well covered. `DESIGN.md` says purple is encryption and
nothing else; `ui-direction.md` §3.7 lists the state matrix; both say "no
AI-default aesthetics" and "preview before approve". An agent that reads them
knows what Passband wants to look like.

What no document covers is the step in between: **given a specific frame or a
specific string, how do I argue that this is right or wrong, and what evidence
do I owe the reviewer?** That gap produced the reusable part of this pilot.

Three concrete gaps, each demonstrated below:

- **No review protocol.** There's no rule about what counts as evidence for a
  visual claim, or about what a screenshot cannot prove.
- **No precedence order.** `DESIGN.md` and `ui-direction.md` both say the RFC
  wins over the design docs, but neither says what wins between "accessibility",
  "the user's task" and "this looks nicer".
- **No currency rule.** A committed screenshot is treated as a statement about
  the current tree. The pilot found one that is not.

The checklist that closes them is [`docs/ui-review-checklist.md`](./ui-review-checklist.md).

---

## 2. External sources, and what authority each one has

The issue asks for citations that distinguish platform guidance from opinion.
Three sources, three different weights:

**Apple Human Interface Guidelines** — primary platform guidance.
- [Writing](https://developer.apple.com/design/human-interface-guidelines/writing):
  "Be action oriented… when labeling buttons and links, it's almost always best
  to use a verb"; "Write clear error messages… display it as close to the
  problem as possible, avoid blame, and be clear about what someone can do to
  fix it"; "Avoid using *we* altogether because it may be unclear who the 'we'
  in question refers to… Something like 'Unable to load content' is much
  clearer"; "Use possessive pronouns sparingly."
- [Accessibility](https://developer.apple.com/design/human-interface-guidelines/accessibility):
  WCAG AA guidance of 4.5:1 up to 17 pt, 3:1 at 18 pt or bold; "Convey
  information with more than color alone"; "Support larger text sizes… ideally
  enlarge text by at least 200 percent"; macOS minimum control size 20×20 pt;
  "Be cautious with fast-moving and blinking animations… When Reduce Motion is
  active, ensure your app responds by reducing automatic and repetitive
  animations"; "Let people use the keyboard alone to navigate and interact."

These are normative enough to cite as findings, not preferences.

**WCAG 2.2** — a standard, not a vendor house style.
- [SC 1.4.11 Non-text Contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html):
  "any visual information necessary to indicate state, such as whether a
  component is selected or focused must also ensure that the information used to
  identify the control in that state has a minimum 3:1 contrast ratio."

**"LLM UI Smells"** ([gist](https://gist.github.com/birep/bb865b2799d3f86d55fde62d7911afbb))
— a diagnostic essay, explicitly opinion. Its useful half is structural:
"every flourish should communicate hierarchy, orientation, or state"; "audit
every string through the user's eyes… does the person using this tool care
about your build tool or architectural constraints?"; "If a state is normal and
perpetual, do not display a badge."

Its prescriptions do **not** transfer whole, and the pilot treats them as
hypotheses. Specifically: the gist's "badges are for exceptional state changes"
rule would delete the encryption label, the delivery chip, and the offline
banner. `DESIGN.md` and `ui-direction.md` §1.3 want exactly those. The
reconciliation used here is the issue's own wording — *purposeful, redundant,
accessible communication, not hiding important state* — which is why the
checklist's rule 4 separates meaningful state from decoration by name rather
than by frequency.

---

## 3. The surface: the `⌘K` Command Deck

Picked because it is shipped, small, has two committed screenshots, has unit
tests over its model, and its copy is among the most implementation-flavoured
strings in the app — a good stress test for a guide about user-facing language.

What it is (`apps/macos/README.md` §"What this build is", `Model/CommandDeck.swift`):

- A sheet opened by `⌘K`, a toolbar button, or `Go ▸ Command Deck`.
- One list: rooms matching a prefix, then the four typed verbs `carve`, `move`,
  `crystallize`, `propose` (fixing `ui-direction.md` §2's vocabulary so a person
  and an agent share words).
- A verb with no engine path is listed, unselectable, with a reason. Choosing it
  does nothing (`AppModel.runHighlightedDeckItem` returns false and the deck
  stays open — `UnreadTests.testDeckOffersRoomsAndTheAgentVerbs`).
- Highlight is clamped so Return can never be swallowed
  (`testDeckHighlightClampsAfterTheQueryNarrows`); ↑/↓ move it, Esc closes the
  sheet itself, because a sheet is its own window and the root view's Esc
  handler cannot fire (`CommandDeckView`, `AppModel.popTransientLayer`).

Frames: `apps/macos/docs/screenshots/m1-13b/8-command-deck.png` and
`9-command-deck-verb-unavailable.png`, rendered offscreen by
`PassbandTests/SnapshotTests.swift` at a fixed 560×600.

---

## 4. Baseline review (no rubric): "does this look right?"

This is the review I would have written before the pilot — reading the frame,
reading the source, applying judgement. Written first, on purpose.

**B1. The unavailable verbs read as a wall of engineering prose.**
`crystallize`'s row in `9-command-deck-verb-unavailable.png` says
"passband-core cannot enqueue a Crystallize node with citations yet (#92, other
kinds). The FFI only queues text messages and annotations, so the deck will not
pretend to crystallize." That is honest, which is the house rule, but it is
addressed to a reader who knows what an FFI is. `writing` says errors belong
close to the problem, without blame, and with a next step; this has no next
step a person can act on.

**B2. The highlighted row is barely visible.**
In `8-command-deck.png` the first row's selection is a very pale blue on a
very pale grey. It reads as a tint rather than a selection.

**B3. Six rooms share one glyph.**
The deck shows `#` for `general`, `design-review`, `release-notes`, `Ada`, the
`Saved Vault` and `Reader`. But `DemoWorld` gives those rooms
`number`/`number`/`newspaper`/`person`/`archivebox`/`book`, and the rail draws
the real one. `DeckRow.symbol` returns `"number"` for every room. The deck is
therefore less informative than the rail it replaces, and a DM and the Saved
Vault look like channels.

**B4. The footer says "Return open".**
"Open" for a command is vague, and `writing` prefers a verb. `Esc close` and
`↑↓ choose` are fine.

**B5. The deck's placeholder is a list of internal verbs.**
"Go to a room, or type carve, move, crystallize, propose" — a first-time reader
has no idea what those mean, and the empty state never explains.

That felt like a reasonable review: one real copy problem, one contrast
concern, one icon inconsistency, two nits. Now the same surface with the
checklist.

---

## 5. Rubric review: same surface, same evidence

Rules are numbered as in [`docs/ui-review-checklist.md`](./ui-review-checklist.md).

### R1. Copy is for the person, not the repo (rule 6)

Both screenshots fail, and the failures are worse than B1 suggested.

`9-command-deck-verb-unavailable.png`, `crystallize` row: "#92, other kinds",
"The FFI", "enqueue a Crystallize node" — issue number, layer name, and a wire
noun, in a person's launcher.

`8-command-deck.png`, `carve` row: "passband-core can preview and apply a carve
now, but this deck has no selection or Preview surface yet, so choosing it would
do nothing. That flow is M1-13c."

**That sentence is two commits out of date.** `924dbeb` rendered these frames,
and at that commit the text was exactly right — M1-13c had not landed. Then
`5bb88ea` shipped the Structure pane and selection mode and rewrote the reason
("The Structure pane can select and preview now, but core cannot open or name a
topic: the FFI has no CreateTopic…"), and `fec8ac4` shipped `CreateTopic` and
rewrote it again ("Core can now open and name a topic (CreateTopic, carveClosure,
nodeHomes). This build has not wired that flow yet…"). `git log` on the two PNGs
shows their only commits are `3da3a94` and `924dbeb`: the frames have not been
re-rendered since, and `8-command-deck.png` still shows the pre-M1-13c claim.

That is a finding the baseline did not produce, and it is the one with teeth: a
reviewer reading `8-command-deck.png` today would conclude the app has no
Preview surface — the single largest thing M1-13c added — and would be wrong.
The frame also still shows the *older* of two rewritten reason strings, so a
copy review of it is a review of a string that no longer exists.
`apps/macos/README.md` documents the *mechanics* (`SnapshotTests` renders the
whole set; copy only the frames you changed) but no document makes a frame's
currency part of review, and nothing fails when a later commit edits a string
that a screenshot quotes.

The current tree's replacement strings have the same problem, so this is not
only a stale-frame issue. `carve` now says "The Structure pane can select and
preview, and core can now open and name a topic (CreateTopic, carveClosure,
nodeHomes)… (this app's carve follow-up card)", and `move` says "A move needs a
topic to move into. Core can open one, but this build does not call CreateTopic
yet, so the store has none (same card as carve)." Both are addressed to whoever
owns the follow-up card, not to the person who pressed ⌘K. The honesty is
admirable and the audience is wrong — and `testEveryVerbNamesItsGap` *requires*
`carve`/`move` to contain "CreateTopic", so the test and a person-friendly
string are currently in tension. That tension is a real design question, not a
typo: the sentence has to say "not yet" to a person, and the call name belongs
in the README row that already tracks it.

### R2. Honest is not the same as loud (rule 7)

The deck is structurally excellent here and the checklist passes it. An
unavailable verb is *listed*, not hidden; it says "Unavailable"; it is inert
rather than approximating; and the model test asserts both halves
(`testEveryVerbNamesItsGap` forbids `carve`/`move` from mentioning `#92` or
`M1-13c` again). Nothing here would be deleted by the gist's badge rule,
because the state is meaningful and non-perpetual in principle (it will go away
when wired).

So the finding is not "too much state" — it is entirely R1. Rule 7 kept me from
filing the wrong thing, which is the point of having both.

### R3. State is perceivable in both appearances (rule 10)

Measured, not eyeballed. `DeckRow` fills the highlight with `Roles.accentSoft`,
which resolves to `primary-soft #E8F2FC` in light and `surfaceDarkElevated
#2C2C2F` in dark, on a card that is `surfaceGrouped #F5F5F7` /
`surfaceDarkElevated #2C2C2F`.

| Fill | Against | Ratio | Threshold |
| --- | --- | --- | --- |
| `#E8F2FC` (light) | `#F5F5F7` card | **1.04:1** | 3:1 (SC 1.4.11) |
| `#E8F2FC` (light) | `#FFFFFF` canvas | 1.13:1 | 3:1 |
| `#2C2C2F` (dark) | `#2C2C2F` card | **1.00:1** | 3:1 |

The light row was checked against the actual pixels rather than assumed: the
highlight band in `8-command-deck.png` samples as `#EAF2FB` on `#F5F5F7`, which
is ≈1.04:1 — the same verdict, one 8-bit step off the token (`#E8F2FC`). Nothing
in the light frame passes either way; the dark row is computed from the tokens
because no dark frame exists.

To be precise about what is lost. Row *content* is unaffected: an unavailable
verb's title is drawn in `Roles.inkSecondary` and carries the "Unavailable" tag,
so the reason is still readable. What the tint alone carries is **which row
Return would run** — the keyboard highlight, and the only pointer affordance
there is (no hover state, no chevron, no separate focus ring). Between two
available room rows in dark appearance, nothing at all distinguishes the
highlighted one. That is exactly "visual information necessary to indicate
state, such as whether a component is selected or focused" in SC 1.4.11.

**In dark appearance that state has no visual presence at all**: the fill and
the card are the same token, 1.00:1. `HardeningTests.testRolePairsMeetAAInBothAppearances`
already asserts "ink on reply tint" ≥ 4.5:1 in both appearances and passes,
because the *text* on the tint is legible — it is the *tint itself* that
disappears, and nothing asserts that. `Roles.accentSoft`'s own comment records
the reasoning ("Dark appearance uses the elevated dark surface: the light tint
under inverse ink would be about 1:1") and stops at the text.

Baseline B2 said "barely visible" from one light frame and stopped. The rule
turned it into a two-appearance measurement with a standard behind it, and
found a total failure in a frame nobody committed (no dark deck screenshot
exists — a gap the checklist makes visible as a gap, not as a pass).

### R4. Every flourish answers a question (rule 5)

Passes. The magnifier, the per-kind glyphs (`scissors`, `arrow.turn.down.right`,
`sparkles`, `hand.raised`), the "Unavailable" tag and the ↑/↓/Return/Esc footer
all encode orientation or capability. The `xmark.circle.fill` close button is a
redundant pointer affordance for Esc, which is fine.

One thing rule 5 does not catch, and R1 does: the glyphs are *right* for verbs
and *wrong* for rooms (B3). `DeckRow.symbol` returns `"number"` for
`.room` unconditionally while `Room.symbol` already holds the correct SF Symbol
per room. This is a fidelity bug against the rail, not decoration — so it lands
under rule 2 ("find the existing component") rather than rule 5. The baseline
found it too; the checklist just files it in a place that implies the fix
(use `room.symbol`).

### R5. Text survives (rule 9)

One real defect, now measurable, and one thing that looks like a defect and is
not.

The type itself is fine: `.themeFont(...)` goes through `ScaledMetric`, so it
grows with Dynamic Type (`ThemeSupport.swift`). `DeckRow` then caps the detail
line at `.lineLimit(isVerb ? 3 : 1)`.

Three lines is not enough **today, at the default text size.** In
`8-command-deck.png` the deck's *old* reason (157 characters) fills three lines
at 560 pt wide in `caption` (11.5 pt), at roughly 70 characters per line — so
the column holds about 210 characters in three lines. The current `carve`
reason is **288 characters** (`DeckVerb.carve.missing`, counted from the
source); `move` is 143. `carve` therefore overflows the cap in the shipped app,
before anyone touches Dynamic Type, and it gets worse from there: a larger text
size means fewer characters per line and a bigger overrun. (The ~70/line figure
is read off the wrap in the frame and the 288 is counted from the source; the
comparison is arithmetic on those two measurements, not a re-render. Exact
kerning moves the line by a few characters and does not change a 288-vs-~215
verdict.)

The text that gets cut is the explanation of why the command cannot run — the
truncation lands on exactly the content that justifies the "Unavailable" tag,
and it lands worst for the people who enlarged their type. Nothing asserts this
and no frame exists at a larger text size. Note the truncation leaves a tail
ellipsis at default size, so it is at least visible; at large sizes the
surviving lines are also fewer than the reason needs.

That makes the *current* reason text a doubly bad fit: it is written for
engineers (R1) **and** too long for the control that displays it. Shortening
the copy and raising or removing the cap are the same fix.

What is probably **not** a defect: in `8-command-deck.png` the `move` row's
description runs under the footer divider. Reading the structure, that is the
`ScrollView`'s `.frame(maxHeight: Layout.deckMaxListHeight)` (420 pt) doing its
job — the list is taller than the viewport and scrolls. This is an inference
from the layout, not something observed at runtime, and it is stated as an
inference on purpose: rule 12 is what prompted checking instead of filing
"clipped text" off a still frame.

### R6. What the screenshot cannot tell us (rule 12)

The most useful output of the guide. These are recorded as **unverified**, with
what would settle each — not as clean:

- **VoiceOver.** `DeckRow` combines children and builds a label as
  "title, unavailable, detail". That string is in the source, so the *label
  text* is verified by reading; what is not verified is whether the deck is
  reachable as a group, whether the highlighted row exposes a selected trait to
  VoiceOver (`.accessibilityElement(children: .combine)` on a
  `LazyVStack` row is not a list selection), and whether the "Unavailable" tag
  is announced before or after the reason. Undetermined.
- **Key events inside a focused field.** `CommandDeckView` uses
  `.onKeyPress(.downArrow)` / `.upArrow` / `.escape`. `.onKeyPress` fires only
  when the view has focus; here focus starts in the `TextField`
  (`queryFocused = true` on appear), which is a text-editing responder. The
  unit tests drive `AppModel.moveDeckHighlight` directly, so they prove the
  model clamps and moves, and prove nothing about whether ↓ reaches the
  modifier while a text field holds focus. This is exactly the class of thing
  the pilot must not claim. #101 settles it.
- **Reduce Motion.** The deck has no explicit animation, so there is nothing to
  reduce — but the `ScrollViewReader`'s `proxy.scrollTo` on highlight change is
  an implicit animated move under some conditions. Unverified.
- **Whether the pill actually reads as a pill.** `Roles.accentSoft` is reused as
  a background by `StreamRowView` (reply target), `ComposerView` (two chips) and
  `CommandDeckView` (the highlight). It resolves to the card colour in dark
  everywhere it is used, so R3 is not a deck bug — it is a role bug with four
  call sites, and the deck is merely where a fixed-size frame makes it
  measurable. Fixing it belongs with the token gap (#93), not in the deck.
- **Dark appearance as a whole.** There is no dark deck frame in the tree.
- **Hover, live resize, focus ring, and the sheet's material.** Offscreen
  capture cannot see window-server materials (`apps/macos/README.md` says this
  about the sidebar); the deck's `Roles.card` background reads as flat opaque
  grey here, and whether it is a glass sheet in the real window is unknown.

### R7. Is the frame current (rule 13)

Covered in R1: `8-command-deck.png` shows superseded copy. Also worth naming
because it is a process finding rather than a UI one: `924dbeb`'s message says
it "refresh[ed] the M1-13b review frames", and it did — but a *later* commit
(`fec8ac4`) changed the string without re-rendering, and nothing failed. The
checklist's rule is the cheapest possible fix (compare the string in the frame
to the string in the tree) and needs no CI.

### R8. Does it duplicate what the repo already enforces?

Checked deliberately, because a guide that repeats the token checker is noise:

- Hex literals and literal font sizes in views → `apps/macos/scripts/check-theme.sh`
  (CI job `macos-tokens`). The checklist points at it and does not restate it.
- Purple outside `EncryptionLabel` → same script. Referenced, not repeated.
- Contrast of text roles → `HardeningTests.testRolePairsMeetAAInBothAppearances`.
  The checklist adds the *fill/state* case the test does not cover (R3).
- Unavailable/inert actions → `testEveryVerbNamesItsGap`. The checklist's rule 7
  is about tone, not existence; no overlap.
- Spec traceability, fmt/clippy/test → `CONTRIBUTING.md` + CI. Not repeated.

So the checklist's non-duplicating content is: the person-vs-repo copy rule,
the evidence-and-currency protocol, the two-appearance state rule, and the
"say what you cannot see" rule.

---

## 6. What the rubric caught that the baseline did not

| Finding | Baseline | Rubric | Why the rule mattered |
| --- | --- | --- | --- |
| Stale frame: `carve` reason superseded at `fec8ac4` | not caught | **caught** | B1 read the copy as "too technical" and never asked whether it was still true. Rule 13 makes currency a question. |
| Selected row is invisible in dark (1.00:1) | "barely visible" (light only) | **caught, quantified** | Rule 10 demanded both appearances and a threshold; the baseline judged one light frame by eye. |
| `carve`'s 288-char reason overflows the 3-line cap at default size | not caught | **caught, measured** | Rule 9 asks about layout, not only whether type scales — the type does scale and the reason is still cut. |
| Key events may not reach `.onKeyPress` from a focused field | not caught | **caught as unverified** | Rule 12 turns "I can't tell" into a recorded gap instead of a silent pass. |
| Room glyphs all `#` vs the rail's real symbols | caught | caught | Both found it; the checklist files it under reuse (rule 2), which names the fix. |
| Copy is engineer-facing ("#92", "the FFI") | caught vaguely | caught precisely | Rule 6 names the categories (implementation names, issue numbers, stack) so the finding is arguable and the fix is mechanical. |
| Deck placeholder lists four internal verbs | caught (nit) | **kept, folded into R1** | Same defect as the reasons — implementation vocabulary in a person's surface — so it stops being a separate nit and becomes one finding with one fix. |
| Footer "Return open" | caught (nit) | **dropped** | `writing` prefers a verb, but "Return open" is the conventional palette hint and changing it would be churn nobody asked for. Recorded here so the omission is deliberate, not an oversight. |

Three findings are new, one was upgraded from "looks off" to a measurement, and
one baseline nit was deliberately dropped. That is the shape a useful rubric
should have — it should *change the decision*, not produce a longer list.

### Real in this codebase vs hypothetical

The issue asks which mistakes actually happened, as opposed to which the essay
worries about. From the commit history of `apps/macos` plus this pilot:

- **Happened.** A divider drawn in an elevated-surface grey that vanished in
  dark (`240916e`, fixed by adding `Roles.hairline`). A reason string that
  blamed core for a gap core no longer had (`28131d2`). A reason string that
  blamed the app for a gap the app had just fixed, then again after core fixed
  its half (`5bb88ea`, `fec8ac4`) — with the frames left behind. A selected row
  with no state in dark (R3). A truncated explanation under a 3-line cap (R5).
  A row glyph less informative than the rail's (R4). Three of the six are
  failures of *honesty* in the literal sense (saying something untrue about the
  system), which is the failure mode this repo cares about most.
- **Not seen here.** Decorative eyebrows, faux telemetry, gradient washes,
  purple-on-everything, emoji in chrome, card-in-card nesting, marketing copy.
  `check-theme.sh` already prevents the token-level drift that usually causes
  those, and `DESIGN.md`'s do's/don'ts already name them. Treating them as the
  main risk would have produced a guide about a problem this repo does not have.
- **Untestable from the tree.** Whether the deck's keyboard handling actually
  reaches `.onKeyPress` from a focused text field; whether VO announces the
  highlighted row as selected; whether the sheet's material survives live
  resize. These are exactly what #101 exists to answer.

---

## 7. Churn check

The rule that matters: did the guide propose changes nobody asked for?

- Nothing here suggests new visual treatment, no token additions, no re-layout,
  no animation. Every recommendation subtracts or reuses: shorten the reason,
  use `room.symbol`, re-render two frames, pick a fill that differs from the
  card in dark.
- Three of the seven are hygiene (stale frame, glyph, placeholder copy), not
  design.
- The most debatable one (R5, the three-line cap) is filed as an observation
  about a pattern with no proposed replacement number.
- Nothing recommends deleting encryption, signature, delivery, offline, stale or
  refusal state — R2 explicitly protects it.

---

## 8. Recommendation: **adopt with revision**

**Adopt** [`docs/ui-review-checklist.md`](./ui-review-checklist.md) as the
review gate for `apps/*`. Two of its rules exist *because* this pilot found
their absence, and they should keep the phrasing they have:

1. **Rule 13 (frame currency)** says a frame is evidence only for the commit it
   was rendered at, and that a stale frame is a finding. The `carve` reason is
   the proof: a reviewer would read the frame and believe something false about
   `main`, and nothing in the tree says otherwise.
2. **Rule 10 (state perceivable in both appearances)** says to measure the
   *fill*, not only the text on it, to 3:1. `HardeningTests` passes today while
   the dark selection is invisible; phrased as "text contrast" the rule would
   have re-derived R3 and stopped in the same place the existing test does.

Everything else in the checklist is a restatement of what `DESIGN.md`,
`ui-direction.md` and `CONTRIBUTING.md` already ask for, compressed into the
order a review actually happens in. That is the revision: it is a gate, not new
policy, and it is 14 rules on one page rather than another long document.

**Do not** turn the checklist into CI. Splitting its rules by what can
actually be decided by a machine:

| Rule | Decidable by | Where |
| --- | --- | --- |
| 1 task sentence | human | review |
| 2 reuse the component | human, with grep | review |
| 3 state matrix | human | review |
| 4 meaningful vs decoration | human | review |
| 5 flourish answers a question | human | review |
| 6 copy is for the person | human (grep can flag `#\d+`, `M1-13x`, `passband-core` in a `Text(` literal) | review; a lint is possible later |
| 7 honest but quiet | human | review |
| 8 platform components, no literals | **machine** | `check-theme.sh`, already CI |
| 9 text survives | machine for the pattern (`lineLimit` on unbounded copy), human for the result | none yet |
| 10 state perceivable in both appearances | **machine** for role pairs | `HardeningTests`; the fill pair is the missing case |
| 11 record the evidence | human | review |
| 12 say what is unverified | human | review |
| 13 frame currency | **machine-ish** | a script that greps strings quoted in frames, if ever worth it |
| 14 no taste scores | policy | — |

So: two rules are already enforced, one is one test case away from being
enforced, and the rest are judgement that should stay with a human. Automating
rule 6 or rule 13 would need a brittle string-matching heuristic and would
either miss real cases or nag; the pilot's own example shows a *human* noticing
that the frame said something the tree did not.

**Reject** the parts of the source essay that the pilot tested and that
Passband's own docs contradict: the blanket "no badges" and "no perpetual state"
rules. `DESIGN.md` and `ui-direction.md` §1.3 require redundant, accessible
encryption, delivery and offline communication. Rule 4's definition of
*meaningful state* is the reconciliation, and R2 showed it holds up on a real
row.

**Reject**, per the issue's acceptance criteria, any screenshot-similarity
score or model-judged taste gate. Every finding above is either a measurement,
a source comparison, or an explicit "unverified".

---

## 9. Follow-ups this pilot implies (not done here)

- Re-render `m1-13b/8-command-deck.png` and `9-…png` at current `main`, and
  add a dark deck frame. UI-adjacent, needs an Xcode run, so it does not belong
  in a docs-only PR.
- Decide the dark selection fill (a token question: `accentSoft` in dark is the
  card). Needs a `docs/design-tokens.json` dark accent value, which is the same
  gap `#93` records.
- Shorten the verb reasons and use `room.symbol`. Small app change with the
  existing tests; separate PR with its own screenshots.
- File the reduced reason text so the deck says what a person can do ("Choosing
  this does nothing yet" + one plain sentence), and move `CreateTopic`, `#92`
  and "follow-up card" to the README table that already lists them.

None of these are in this PR on purpose: #103 asked for evidence and a guide,
not UI edits.
