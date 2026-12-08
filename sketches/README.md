# Passband design exploration

These are disposable, uncommitted interaction and brand sketches. They are not production UI, protocol changes, or a decision to use web technology in the native apps.

Start with **[DESIGN-REVIEW.md](DESIGN-REVIEW.md)** for the evaluation of all supplied concepts against the repository RFCs and original Hermes design brief, the recommended product synthesis, missing states, and M1/M2 recommendations. Then read **[REVIEW-ADDENDUM.md](REVIEW-ADDENDUM.md)** for the independently identified read-state blocker, E2EE/Layer 2 trust caveats, unified Structure inspector, additional protocol states, and two further brand directions (Attest and Notice).

## Fresh interaction takes

- `001-palimpsest/` — chat becomes a topic or living post beside its sources.
- `002-constellation/` — user-authored paths through existing rooms, voice, and artifacts.
- `003-resonance/` — attention-first receiver with ambient rhythm rather than unread debt.

## Design-system takes

- `004-open-edition/` — editorial transformation, warm paper, proofmark, two voices for talk and memory.
- `005-signal-commons/` — public-utility instruments, asymmetric carriers, club-flyer energy.

Each directory contains a standalone `index.html` and a README explaining its stance and trade-offs. Open the HTML directly, or run `python3 -m http.server` from this directory. The sketches contain author-written fixture content and interactive demonstration states, not real network or protocol operations.

## Product recommendation

Use Quiet Instrument as the ordinary shell, Resonance/Tide as For You, Palimpsest/Duplex for crystallization, Loom as an on-demand graph inspector, Spectrum as an optional discovery/monitoring mode, and Command Deck as a shared action layer.

Use Open Edition for content/transformation and Signal Commons for instruments/discovery, rather than mixing every visual motif on every screen.

## Verification

All five sketches were exercised in a real browser at desktop and 390 px widths. All reported zero horizontal overflow. Key proposal, collection, history-scope, clear/restore, and system controls were clicked; screenshots were visually inspected and revised. Contrast calculations for the revised key text tokens exceed 4.5:1. See DESIGN-REVIEW.md for exact results and limitations.

No RFCs, app sources, commits, or external state were changed by this exploration.
