# UI review checklist (for agents and humans)

A short gate for any change under `apps/*`. It is a checklist, not a second
specification: `rfcs/000`–`008` define behaviour, `DESIGN.md` defines tokens and
voice, `docs/ui-direction.md` defines layout and interaction. Read those first.

**Precedence when two rules pull apart:** RFC correctness and honest state >
platform accessibility and native behaviour > the user's task > local visual
taste. Nothing below may be used to hide a meaningful state.

## Before you write a view

1. **Name the user's task in one sentence.** If the sentence needs "and", the
   surface is probably two surfaces.
2. **Find the existing component.** `Passband/Views/` already has rows,
   delivery chips, encryption labels, refusal notes and the deck. Reusing them
   is cheaper than a new look and keeps behaviour (Dynamic Type, VoiceOver
   labels, token colours) in one place.
3. **Check the state matrix, not the happy path** (`docs/ui-direction.md` §3.7):
   offline / 1 Mbps, unauthorized, stale plan, revoked delegation, purged
   payload, partial history, Dynamic Type XL, keyboard-only, VoiceOver, Reduce
   Motion, and both light and dark appearance.
4. **Decide what is meaningful state and what is decoration.** Encryption and
   custody, signature verification, delivery/outbox, offline/mirror, stale
   proposals, refusals and unavailability are all meaningful: show them, with
   more than colour. Everything else has to earn its pixels.

## Before you open the PR

5. **Every flourish answers a question.** For each badge, divider, icon,
   animation, tint or gradient: does it tell the person where they are, what
   the thing is, or what just changed? If not, cut it.
6. **Copy is for the person, not the repo.** User-facing strings say what
   happened and what to do next. Implementation names (`preview_carve`,
   `UnknownNode`, `CreateTopic`), issue numbers, RFC numbers, milestone letters
   and stack choices belong in the README, the PR and the code comment.
7. **Honest is not the same as loud.** An unavailable or refused action says so
   plainly and does not pretend to work; it does not turn into a paragraph of
   engineering prose either.
8. **Platform components first.** System controls, system type styles, system
   colours. No hex literals in views (`apps/macos/scripts/check-theme.sh`
   enforces this for macOS), no custom-drawn standard control, no purple outside
   `EncryptionLabel`.
9. **Text survives.** Anything that grows with Dynamic Type is laid out to
   grow: no fixed heights around text, no `lineLimit(1)` on a string whose
   length is not fixed.
10. **State is perceivable in both appearances — measure the fill, not only
    the text on it.** A selection, focus or status carried by colour needs at
    least 3:1 against what it sits on (WCAG 2.2 SC 1.4.11), and a second cue
    where the state matters. Check the fill itself in light *and* dark: a tint
    that equals the surface it sits on is invisible even when the text on it
    passes AA.

## When you review someone else's frame or code

11. **Record how you know.** Every finding names its evidence: a committed
    screenshot and the commit it came from, the source line, a test, or a
    runtime observation. "Looks off" is not a finding.
12. **Say what you cannot see.** A screenshot cannot show VoiceOver labels and
    traits, focus order, key events that a focused field may swallow, Reduce
    Motion behaviour, or hover and live resize. Mark those unverified, and
    leave them to the runtime QA pilot (#101) rather than guessing.
13. **Check the frame is current, and treat a stale one as a finding.** A frame
    is evidence only for the commit it was rendered at; a later copy change
    turns a screenshot into a claim about the past. Compare the strings in the
    frame against the tree, and re-render (or annotate the commit it came from)
    rather than reviewing a string that no longer exists.
14. **Do not file taste.** No screenshot-similarity threshold, no "looks
    generic" score, no model-judged aesthetics. Visual judgement belongs to a
    human; this checklist only makes the argument legible.

## Reference components (read these before inventing a pattern)

- `apps/macos/Passband/Views/StreamRowView.swift` — `DeliveryChip` and `DeliveryState`:
  honest pending/sent/failed states, never a false success.
- `apps/macos/Passband/Views/EncryptionLabel.swift` — one label, one glyph, one reserved
  colour, with the long custody sentence kept for the inspector.
- `apps/macos/Passband/Views/InspectorView.swift` + `RefusalNote` — recovery inline on the
  affected row, not a toast.
- `apps/macos/Passband/Model/Unread.swift` (`RhythmAvailability`) — offering a mode and
  explaining why it cannot draw yet, instead of faking the data.
- `apps/macos/Passband/Theme/ThemeSupport.swift` — `themeFont` grows with Dynamic Type via
  `ScaledMetric`; this is the only way a view sets type.
- `apps/macos/Passband/Views/CommandDeckView.swift` with
  `apps/macos/Passband/Model/CommandDeck.swift` — a pure, testable model under a
  thin view, and keyboard parity for a pointer-only surface.

## Anti-patterns this repo has already seen

- A rule drawn in an elevated-surface grey that vanishes on the dark canvas
  (`Roles.hairline` exists because of this).
- A reason string that blames a system for a gap another system owns.
- A screenshot committed with copy that later changed under it.
- A palette row that has no state at all in dark appearance, because the
  selected fill resolved to the same token as the card.

## What this checklist is not

It adds no visual style and asks for no new tokens, components or motion. It is
a review gate over the guidance that already exists. It is also not a machine
gate: only rules 8 and 10 have a mechanical half today, and
`apps/macos/scripts/check-theme.sh` plus
`apps/macos/PassbandTests/HardeningTests.swift` own those. Rules 6 and 13 could
be linted later; everything else is judgement and should stay with a human.

The evidence behind these rules — including two that exist because the ship
contradicted them — is in
[`ui-review-pilot-command-deck.md`](./ui-review-pilot-command-deck.md).
