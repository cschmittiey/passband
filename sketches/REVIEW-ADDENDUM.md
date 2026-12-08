# Review addendum: protocol gaps and two more brand directions

This addendum incorporates the independent design reviews after checking their claims against the complete RFC suite. It supplements rather than replaces `DESIGN-REVIEW.md`.

## Corrections and clarifications

**Read state is a protocol/product prerequisite, not merely a missing screen.** No RFC currently defines an unread flag, read cursor, last-seen position, catch-up boundary, or multi-device read-state merge. Yet Quiet Instrument's activity treatment, Tide's “since you left,” Broadsheet's “since you last read,” and Newsreader's `new` state all depend on one. The M1 recommendation in the main review therefore needs a boundary: ship direct replies and capability-filtered pending proposals from existing DAG/proposal data, but do not claim a reliable “6 things since you left” digest until read-state semantics are decided. A local-only cursor is the simplest dogfood starting point; synchronized or signed per-device read state is a separate RFC decision.

**E2EE naming is unresolved, not settled local-only behavior.** RFC 002 §3.1 confirms that the Hub sees only encrypted application envelopes and cannot run public Hub-side Layer 2 operations. The decrypted plaintext retains the full DAG, including parents, so E2EE carving remains a product possibility. However, `OQ-CRY-5` is still open. Its current recommendation is encrypted naming operations ordered by Hub sequence and replayed client-side through `passband_dag`, not merely unsynchronized local carves. Do not sketch public and private carve receipts as though their trust and sync behavior are already identical.

**Layer 2 is not currently author-signed.** RFC 001 `OQ-DAG-7` and RFC 003 §1.2 explicitly say naming operations and snapshots are currently Hub-authenticated/trusted rather than signed records. “Signed DAG” proves authored nodes, not current topic placement. A carve receipt should distinguish content verification from Hub-asserted naming state until that question is resolved.

**Fixture scale and viewport coverage are weaker than the annotations suggest.** The supplied artboards variously describe 148, 150, 166, and 170 groups, so they are not all rendering the same stress-test fixture. All are 1440 px desktop boards; phone/tablet adaptation is described rather than shown. The five fresh sketches intentionally test 390 px, but that is still only one compact viewport, not an iOS adaptation proof.

## Highest-value structural addition: one Structure inspector

Replace the ordinary shell's mixed right rail with a single contextual inspector whose job changes with the current task:

- **Structure:** included nodes, boundary edges, Name/Move/Rename/Unname/Crystallize choices, destination, exact refusals, proposal state and approval authority.
- **Context:** people, labeler sources, citations, public/E2EE custody, Hub/Mirror status, Lens provenance.
- **Attention:** per-topic notification/salience settings and locally understood rhythm.

This is stronger than making the Curator proposal, private-history request, labeler status, and ambient activity permanently compete in one rail. Carving, crystallizing, and approving are all versions of “what will this change, and what remains linked?” They should share one predictable preview surface.

The default inspector can stay closed. For You remains a separate return surface; per-topic attention configuration is not a global feed of unrelated requests.

## Additional protocol-facing design requirements

The full transformation model is not just carve-to-new-topic. It includes `Name`, `Move` into an existing topic, `Rename`, `Unname`, and `Crystallize`, with distinct receipts. `WholeTopic` should offer Rename. `TopLevelTopic` should explain why Unname is unavailable. `DisconnectedRun`, `TopsSpanTopics`, `EmptyTops`, `UnknownNode`, and `UnknownTopic` need useful recovery rather than a generic error toast.

Lack of `NameTopic` or another direct capability should naturally turn “do this now” into “send as proposal.” Approval requires both `DecideProposals` and the underlying action capability. Delegated proposals need signer, delegator, verified certificate state, and revocation/expiry treatment; operator attestation is a separate relationship and must not be substituted for delegation.

Optimistic delivery deserves a persistent outbox affordance and per-node local-signed, retrying, Hub-accepted, deduplicated, `NonceReuse`, and `ResyncRequired` states. These are likely to be seen more often on a 1 Mbps link than the beautiful graph inspector.

History catch-up needs the receiver's flow as well as the approver's: room policy (`StewardsOnly`, `AnyMember`, `Disabled`), recipient-key provenance, membership evidence, signature verification, detected DAG gaps, incomplete bundles, and rejected nodes. A progress bar alone is not a verification story.

Purged payloads and redactions need distinct in-stream representations. RFC 001 preserves the signed envelope after payload purging, so “this entry existed but its content was purged” is not the same as a missing message or an author/moderator redaction.

## Two additional design directions worth a future visual pass

These are concept directions from the independent review, not additional browser-verified mockups. They are included because they push beyond the two completed style tiles without pretending they have already been validated.

### Attest — a community is a record

A bound, signed register rather than a newspaper: numbered entries, rigid time/author columns, marginal citations, typographic reference marks, matte paper, and a vermilion seal reserved for consequential acts. Public entries use an outlined seal; sealed/E2EE entries use a filled seal plus words; a cosigned entry indicates mirror verification.

The strongest idea is **cite-peel**: drag a sentence's citation edge and the post peels back in place to the exact source run, then returns when released. The second is **preview parity as a shadow folio**: show the destination with the incoming entries ghosted in before commit, driven by the same solver output.

Attest would be cheap to render with native text, rules, and one custom seal shape. It is strongest for Boards, provenance, governance, and private custody. Its risk is making fast intimate chat feel like filing legal documents; the Stream needs a deliberately relaxed density and tone.

### Notice — a community is a place with signs

Environmental wayfinding rather than a geographic map: enamel plates, route colors, departure-board rows, square initials, Overpass-style signage typography, and shape-plus-word severity. Community Home becomes a departures wall: “every 4 min · running normally,” “quiet since Tuesday,” or “back after 41 days,” with a searchable list always available.

The strongest idea is turning moderation and typed refusals into a consistent visual grammar: neutral information, amber warning, obscured content, collapsed entry, and prohibition/recovery for refused actions. Proposals become work orders with explicit `PENDING`, `STALE`, and `APPROVED` states and a “what this touches” list.

Notice is strongest for Community Home, Labelers, voice occupancy, accessibility, and discovery. Its risk is making a private DM feel like an airport ticket counter; sealed personal spaces need a softened single-plate variant without route colors or institutional language.

## New interaction candidates for the next prototype round

- **Cite-peel:** temporarily reveal the exact source run behind a post sentence without opening a modal.
- **Naming-layer history:** replay Name/Move/Rename/Unname provenance to explain why a topic has its current shape, with the current Layer 2 trust caveat visible.
- **Stale-plan diff:** compare the plan the approver saw with what Preview returns now, then explicitly re-preview.
- **Typed-refusal recovery:** place the refusal and its recovery action on the offending message/run, not in a toast.
- **Share/custody manifest:** before copying, forwarding, or crystallizing, show exactly what the new audience receives and what remains behind.
- **Read-boundary marker:** once read-state semantics exist, show “24 entries · about 20 minutes at this room's pace” in-stream instead of forcing a separate catch-up screen.

## Recommendation after the independent pass

Keep the main product recommendation, with three adjustments:

1. Make the **Structure inspector** the shared home for transformation and approval instead of permanently mixing that work into For You.
2. Gate the full return-home digest on an explicit **read-state decision**; basic direct-reply and proposal queues can still ship earlier.
3. Treat **Attest** as a serious alternative to Open Edition for custody/provenance, and **Notice** as a serious alternative to Signal Commons for wayfinding/moderation. Explore them visually before choosing; the current two completed systems are not declared final.

The core brand principle remains: native behavior everywhere, custom visual language where Passband's actual data model becomes visible.
