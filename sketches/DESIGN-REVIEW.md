# Passband: from chat surface to shared memory

An evaluation of the supplied desktop concepts against `README.md`, RFCs 000–003 and 004–006, the native client READMEs, and the original Passband/design Hermes session. The source design brief is `@session:default/local-75f0c221a2d2b19372160898ce7da8522e4f74e1a0f361cdafa2ae8a66a71bf5`.

**Follow-up:** `REVIEW-ADDENDUM.md` adds the independent review's Structure inspector, read-state and E2EE naming caveats, protocol-facing requirements, and two unmocked alternative brand directions (Attest and Notice).

These sketches are disposable product exploration, not production UI or proposed wire objects. HTML is only the sketch medium. The implementation recommendation remains native SwiftUI with AppKit/UIKit integration and native Lens rendering.

## Short version

Do not choose one of the original ten as the app. They are mostly complementary layers with different amounts of chrome.

The recommended product is:

**Quiet Instrument as the shell, Tide/Resonance as the return-home surface, Duplex/Palimpsest as the crystallization workflow, Loom as an on-demand graph inspector, Spectrum as an optional discovery/monitoring mode, and Command Deck as the keyboard/action layer shared by every surface.**

The unique product is not “Discord but calmer” and not “Reddit attached to chat.” It is the ability to let a useful conversation change shape without losing authorship, context, or proof.

The original set is good at enumerating Passband's primitives, but too many screens present all of them simultaneously. In daily use, the room should be fast and quiet; the unusual machinery should appear at the moment of transformation.

## Evaluation criteria

1. Fast reading and writing in two enormous chat rooms, not merely a good static screenshot.
2. A calm model for 150 small groups that does not replace sidebar hell with visualization hell.
3. Chat and boards as projections of the same DAG, with correct after-the-fact carving and provenance.
4. Native platform behavior without mistaking Apple-flavored styling for nativeness.
5. Honest public-signed versus E2EE boundaries, especially at transformation and discovery boundaries.
6. Agents as attributable citizens with bounded authority, not a magical Curator floating above the room.
7. Accessibility, small-window/mobile adaptation, failure states, and a plausible M1 path.

## All supplied concepts, judged by their proper job

| Concept | Keep / change | Best idea | Main problem | Recommended role |
|---|---|---|---|---|
| **01 Quiet Instrument** | **Keep as baseline, reduce simultaneous inspector content** | Small tuned working set, native three-pane grammar, Stream/Topic/Board switch | Familiar rather than distinctive; proposal and history actions visually overpower the room; right rail duplicates attention items | The ordinary macOS shell. Inspector is contextual and hidden by default |
| **02 Spectrum Tuner** | **Keep the meaningful instrument, demote the giant waterfall** | Relative rhythm, squelch with important exceptions, explainable adjacency, memorable identity | Hover-dependent 166-carrier navigation, undefined chart dimensions, jargon, consumes conversation space | Optional Community Home/monitoring mode and a compact rhythm strip. Always provide a searchable list |
| **03 Split-Horizon Newsreader** | **Keep its reading grammar and keyboard model** | Index → artifact → source context; posts remain connected to chat | Fast chat cramped in an article pane; permanent three-pane reading layout is too heavy for M1 | Board/longform lens, not universal shell. “Pop to Stream” is required |
| **04 Community Atlas** | **Keep as discovery, not directory** | Serendipity, previews before joining, private spaces excluded, stable spatial memory potential | Proximity is underspecified, quiet groups become a coast-shaped graveyard, small labels, weak precise lookup | Zoomable Community Home later. Stable positions and equivalent list are non-negotiable |
| **05 Broadsheet** | **Keep editorial payoff, not default home** | Best expression of durable knowledge, provenance, finite reading, living write-ups | Chat is subordinated too much; needs curation to avoid looking empty; cards are mostly teasers | A community edition/digest lens. Let people subscribe or generate it on demand |
| **06 Command Deck** | **Keep as cross-cutting interaction layer** | Typed verbs, dry-run feedback, “do it” versus “send as proposal,” same mental model as agents | Command search is not a community directory; preview asserts rather than proves; command ambiguity | Opt-in dense lens plus global command palette. Structured action UI, not a chatbot command line |
| **07 Thread Loom** | **Keep for carving and graph debugging** | Time/lane selection, cross-topic parents, descendant-closure warnings, reversible preview | Time lasso is not sufficient graph selection; dots/arcs are hard to audit; expensive at huge volume | On-demand inspector after selecting messages, not a default chat lens. Include exact boundary-edge list |
| **08 Workbench Tiles** | **Keep for intentional multi-context work** | Saved task-specific working sets; stream, board, tasks, voice, private coordination together | Layout management becomes a second job; tiny panes, unclear focus/privacy/notification behavior | Later “Workspaces” feature, with strong defaults and native tear-off windows. Not M1 shell |
| **09 Salience Tide** | **Keep as return-home** | “Nothing urgent,” actionable personal triage, ambient rhythm, finite digest, explainable discovery | Weak ambient hanging-out model; approval and history decisions look equivalent; incomplete disposition controls | For You on desktop and the strongest iOS home candidate. Separate reply, approval, and security decisions |
| **10 Duplex** | **Keep the workflow, make the second pane transient** | Best physical explanation of chat → citations → living post; source and draft together | Permanent split is poor on small screens; premature summary becomes canonical; maintenance and audience questions | Crystallization mode beside Stream, with reversible destination, source, and update preview |
| **11 Native Voice** | **Keep evidence capture; specify consent** | Screen-first stage, attributed annotation, pinned moments, local transcript, post-call notes | Local processing is not the same as retention consent; generated notes overstate hypotheses; avatar tiles waste space | M2 voice topic view. Default to shared content when present, participants grid otherwise |
| **12 Voice Everywhere** | **Keep nearly all of it** | Prejoin preview, listen-muted, menu bar controls, PiP, CallKit/Live Activity, device transfer | Native surfaces need truthful processing and state labels; handoff is not a free checkbox | M2 platform integration checklist |
| **13 Feature Wins** | **Good product backlog, not UI validation** | Workaround killers are concrete and aligned with the RFCs | Mostly happy-path cards; recovery, privacy, accessibility, offline, and permissions are missing | Turn each into a state matrix before implementation |

## Important critique of the source mockups

### They confuse showing primitives with designing a product

The original screens frequently put a selected tangent, Curator proposal, link unfurl, voice room, private-history request, labels, discovery reasons, hub status, and lens switcher on the same screen. That is useful for feature inventory, but it makes every concept feel like the same demo dataset with a new shell.

The real product needs a hierarchy of intent:

- **Talk now:** composer, messages, partial quotes, inline media, optimistic delivery, fast navigation.
- **Return:** direct replies, consequential decisions, watched revivals, and a finite catch-up.
- **Explore:** Community Home, recommendations, stable paths, and rhythm.
- **Transform:** exact source selection, carve preview, destination/audience check, post draft, and independent approval.
- **Verify:** source citations, signer/delegator/approver, graph boundaries, hub/mirror state, and failure recovery.

### Some copy promises semantics the RFCs do not

“Updates when the chat does” is not a defined living-document policy. The RFC defines posts, source commits, crystallization nodes, edit annotations, and proposals, not automatic incorporation of later chat into a published post. The UI must not silently imply automatic canonical updates.

A better model is: **“3 relevant messages since revision 2 · Review new evidence.”** Later revisions use explicit authorship and the room's proposal policy.

Likewise, “nothing you sent gets lost” needs honest delivery semantics: locally signed, queued, hub-accepted, mirrored, or failed. A mirror having the same signed DAG does not prove an unsent local outbox survived a device failure.

### Proposal action hierarchy is backwards in several concepts

Approve is the most saturated control while Preview is secondary. For graph restructuring and encrypted-history disclosure, review should be the natural primary action. Approval belongs after the exact plan and consequences are visible.

The UI must show the actual signer, any `on_behalf_of` delegation, operator attestation when present, expiration, exact plan digest/state, independent approver requirement, and stale/race outcomes. “Curator found the same 24 messages” is not evidence of correctness.

The M1 RFC requires both `DecideProposals` and the underlying action capability. A generic bright Approve button should not imply authority the user lacks. Self-approval and delegated self-approval must be visibly blocked, not merely rejected after the tap.

### Privacy needs to be a boundary, not a color

Purple is a useful redundant cue, not a privacy model. Every transformation should show source audience, destination audience, local/hub/agent processing, and whether any preview leaves the device. Private E2EE content must not be offered as a public discovery or crystallization destination by default.

“Verified device” means key/device verification, not entitlement to history. The source concepts often emphasize the requested 30-day share. Prefer the smallest useful window and an explicit device review, with decline always present.

Local transcription, local translation, local unfurling, agent access, retention, and publication are separate consent decisions. “Transcribed on this Mac; nothing is posted” does not answer retention or whether other participants process the same media.

### Native is behavior, not traffic lights and frosted panels

The strongest native material in the original is Voice Everywhere: menu bar controls, optional floating call panel, actionable notifications, Spotlight, Shortcuts, Share Sheet, Focus, CallKit, Live Activity, and truthful media/link state.

The weakest pattern is using system-blue pills and rounded gray cards as proof of native quality. Native quality also means excellent text rendering at Dynamic Type sizes, stable list performance, focus restoration, context menus, standard editing, keyboard navigation, VoiceOver labels, reduced motion, drag/drop, undo, window restoration, and offline behavior.

Custom Passband visuals belong in rhythm, graph boundaries, collection paths, and chat-to-post transformation. Message rows and common controls should not be custom-drawn merely to look different.

## Three fresh interaction takes

### 001 Palimpsest — the living-document workspace

**Bet:** the product's visual signature should be the transformation, not a spectrum graph. A conversation stays in a fast native Stream until a useful run is selected; then a topic or editorial artifact unfolds alongside it.

This is Open Edition applied to Duplex. It makes the state change legible: informal DM Sans conversation, source spine, then an Instrument Serif living post with citations. The originals remain immutable; a post is a new projection with provenance, not a cosmetic reformatting.

**Key choices:** quiet working set; transient evidence inspector; two explicit paths (carve or crystallize); draft beside source; finite audience and citation review; agent proposal rather than automatic write.

**Strong at:** explaining Passband's unique value, technical write-ups, post editing with context, native split-view adaptation.

**Weak at:** needs disciplined restraint so every conversation does not look like a publishing workflow. Permanent editorial styling would become precious quickly.

**Best for:** the default crystallization experience and the brand's signature interaction.

**Open product question:** what exactly triggers a revision proposal when new related messages arrive? This is a client/RFC design decision, not something the UI should invent.

### 002 Constellation — user-authored paths through a community

**Bet:** people do not think only in channel taxonomies. They think “the question started here, we tested it there, the call settled this part, and the useful record lives over there.” A Path is a saved, ordered route through existing topics, voice sessions, posts, and private stops.

Unlike Atlas, adjacency is intentional and stable. Unlike Workbench, only the current stop needs full attention. Unlike Loom, a Path is a view over references, not a claim that messages moved.

**Key choices:** numbered stops; current location; evidence collection attached to a path; private-by-default; private stops omitted when shared; source rooms keep membership and privacy.

**Strong at:** investigations, recurring projects, newcomer-guided tours, incident response, cross-board reading, and meaningful discovery.

**Weak at:** adds a new object type and vocabulary; needs rules for deleted/inaccessible stops, ordering, synchronization, and whether shared Paths are public signed objects or private local views.

**Best for:** a later Community Home/discovery layer and power-user collections.

**Open product question:** is a Path only a local derived view, or a shareable signed record? Start local. Sharing needs its own RFC and visibility model.

### 003 Resonance — a receiver, not an inbox

**Bet:** Passband should open to “what touched me” rather than “everything that happened.” This is the calmest direction and the best phone-first information architecture.

It differs from Tide by separating direct replies, proposals, and security decisions; using explicit disposition controls; explaining promotion rules; and making ambient rhythm a parallel receiver rather than hidden unread debt.

**Key choices:** a small actionable set; finite informational items; ambient room rhythm; one explained discovery item; listen-muted voice; no red badge economy.

**Strong at:** return-to-app experience, mobile, low-attention use, multiple large communities, Focus integration.

**Weak at:** cannot be the only way to hang out in #general; needs a dependable rule model and an easy escape into raw chronological reading.

**Best for:** For You home on macOS and default iOS home.

**Open product question:** which salience rules are deterministic local preferences versus recommendations, and how are false positives corrected without creating a surveillance feedback loop?

## Two design-system directions

### A: Open Edition — editorial transformation

**Vibe:** a community printing press crossed with a well-loved field notebook. Warm, literate, direct, and useful. Not corporate SaaS; not fake vintage paper.

**Brand idea:** *Good talk. Kept well.* The distinctive moment is a conversation becoming an edition. The brand is not a serif; it is the respectful second life of community knowledge.

**Type:** DM Sans for the working UI; Instrument Serif only for living posts, editions, and meaningful transformations; SF Mono/Berkeley Mono for code, measurements, and exact provenance. Use native text styles and Dynamic Type.

**Color:** warm field paper and carbon ink. Proofmark orange means transformation; reply blue means people; moss means presence; violet means E2EE. The sketch now uses `#B54121` for small orange text/actions; brighter `#E85D36` is reserved for large graphic accents. Computed contrast for `#B54121` is 4.93:1 on field paper and 5.36:1 on off-white, exceeding 4.5:1.

**Mark:** three linked loops, simultaneously a passband and a small conversation graph. It must work in one color at menu-bar size.

**Motion:** selected messages gather into a topic tab or editorial spread beside their sources, 180–280 ms with spatial continuity. Reduced Motion gets an immediate state change plus announcement. No confetti, no glowing magic.

**Best fit:** Palimpsest, Duplex, Newsreader, Broadsheet.

**Risk:** warm cream plus serif plus orange is already a fashionable editorial formula. The interaction and proofmark system must carry the identity, or this becomes a reading app skin.

### B: Signal Commons — public utility, weird on purpose

**Vibe:** community-owned instruments crossed with photocopied club flyers. Bold, modular, generous, and slightly odd. Open infrastructure can have a subculture.

**Brand idea:** *Find your people. Keep your signal.* Many small rooms, one shared memory. The personality is in rhythm, paths, provenance, and direct copy—not pretending to be a hacker terminal.

**Type:** Space Grotesk for brand/navigation/body, with native text styles; IBM Plex Mono or SF Mono for exact information. Monospace is not the whole personality.

**Color:** night field, soft white, acid-lime action, cyan replies, amber rhythm change, violet confidentiality. Colors are loud but attention is calm. The revised muted text `#A6B1B3` has computed contrast of 8.41:1 on the night field.

**Mark:** three asymmetric carriers forming an open channel. Reuse the geometry for selection windows, provenance connectors, and path stops. Do not use it as meaningless telemetry everywhere.

**Motion:** tuning and selection move along spatial paths; no continuous waterfall animation behind reading. Reduced Motion gets static rhythm bars and text.

**Best fit:** Constellation, Spectrum, Resonance, Command Deck.

**Risk:** Space Grotesk + acid green + dark mode is very close to contemporary dev-tool/AI branding. It needs the club-flyer geometry and product-specific path language to avoid becoming generic.

## Recommendation: a hybrid, not a compromise

Use **Open Edition for content and transformation** with **Signal Commons for instruments and discovery**. They are not two skins applied everywhere:

- Conversation chrome stays neutral and native.
- Editorial type appears only when a post has actually become editorial.
- Instrument geometry appears only when monitoring rhythm, exploring a path, or inspecting the graph.
- Proofmark orange marks transformation; lime is reserved for action/presence in instrument surfaces.
- Privacy uses plain language and violet consistently across both.

The resulting product can be calm like Quiet Instrument without visually disappearing, and distinctive like Spectrum without making users learn radio to answer a DM.

## What to build when

### M1: prove the essential loop

Ship a small tuned working set, excellent Stream and Board lenses, local catch-up, saved Vault/DMs, native optimistic composer, exact partial quotes, and one excellent carving/crystallization flow.

The transformation flow should be: select messages in Stream → see exact included nodes → inspect incoming/outgoing boundary edges → Preview with the same core solver → choose Name/Move or Crystallize → show source and destination audience → inspect citations/draft → execute directly if authorized or submit Proposal → handle stale/already-decided/permission outcomes → show departure marker and source links.

Include a basic For You list with direct replies and capability-filtered pending decisions from existing DAG/proposal data. Do not make salience a prerequisite for reading a room. **A reliable “since you left” catch-up count is gated on a read-state decision:** no RFC currently defines unread/read cursors or their multi-device merge behavior. Start with a local-only cursor for dogfood, or explicitly scope the digest to events whose data already exists; do not present inferred unread counts as authoritative.

The inspector should have three contextual jobs—**Structure** (carve/move/crystallize/proposal), **Context** (people/citations/custody/lens/hub), and **Attention** (per-topic notification rules)—rather than permanently mixing every kind of request into one right rail.

The minimal brand is the proofmark transformation, native typography, two accent families, accessible contrast, and a simple mark. This is enough to avoid shipping visually anonymous without forcing a whole design language into M1.

### M1.5 / early dogfood: instrument the real problems

Add compact rhythm bars, searchable Community Home, keyboard command palette, compact graph inspector, finite digest, native notification actions, Spotlight/Share Sheet, and honest outbox/failover states.

Instrument actual usage: can people find a quiet revived topic, understand a carve before executing, return to the exact source, and recover after offline send? Do not measure dwell time.

### M2: earn the ambitious surfaces

Add LiveKit voice and evidence capture, Atlas/Community Map if discovery data supports it, shareable/local Paths after their object semantics are decided, Workbenches, native iOS patterns, and richer custom Lenses.

Do not start with giant spectrum waterfalls, tile managers, or a universal DAG graph. They are high-cost answers before the daily workflow has proven where they help.

## Missing states to design before implementation

Every proposal needs pending, previewing, unauthorized, expired, graph-stale, self-approval blocked, already approved/dismissed elsewhere, executing, partially synced, completed, failed, dismissed/snoozed, and revoked-delegation states.

Every message needs local draft, signed/outbox, sending, hub-accepted, mirrored, edit pending/confirmed, redacted, payload purged but envelope preserved, failed, retrying, and offline states.

Every board post needs draft, proposed, published, source-updated, revision pending, revision conflict, stale citation, source redacted/purged, unanswered, revived, and destination-inaccessible states.

Every private-history request needs unknown device, verified device, unauthorized requester, scope selection, exact-device confirmation, bundle preparing/encrypted/sent/failed, declined, expired, revoked, and partial-history states.

Every voice/evidence feature needs nobody sharing, active share, audio-only, low-bandwidth text-optimized share, transcription unavailable/model downloading/local-only retention, recording/consent differences, pinned moment, draft notes, destination review, and post-call cleanup states.

Every discovery item needs reason unavailable, local-only ranking, dismissed, not interested, inaccessible source, stale recommendation, and no-recommendation/quiet-empty states.

All of these need keyboard-only equivalents, VoiceOver labels, Dynamic Type stress, reduced motion, high contrast, narrow window, long localization, and 1 Mbps/offline behavior.

## Deliverables

- `sketches/001-palimpsest/index.html` — interactive living-document workspace.
- `sketches/002-constellation/index.html` — interactive path/collection workspace.
- `sketches/003-resonance/index.html` — interactive attention receiver.
- `sketches/004-open-edition/index.html` — editorial design-system study.
- `sketches/005-signal-commons/index.html` — instrument/community design-system study.

Each variant has its own README with trade-offs. All are standalone HTML with no build step. They contain author-written fixtures, not real community data, and demonstrate UI state only—not protocol operations.

## Verification

All five sketches were loaded in a real browser at 1440 px and 390 px. The mobile pass reported scroll width = client width = 390 px for all five. Proposal preview/draft, collection review, history-scope selection, clear/restore digest, and design-system controls were exercised. Desktop and mobile screenshots were visually inspected and the identified header, metadata, contrast, and bottom-clearance issues were revised.

Computed contrast checks: Proofmark 4.93:1 on field paper and 5.36:1 on off-white; revised dark-system muted text 8.41:1; Resonance muted text 8.09:1; Open Edition secondary text 5.21:1. These are palette checks, not a full accessibility certification.

No Swift code was built because the repository's native app is still scaffold-only and this task is design exploration. No RFC, protocol, app source, or Git history was changed.
