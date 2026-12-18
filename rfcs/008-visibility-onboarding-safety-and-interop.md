# RFC 008: Space Visibility, Onboarding & Reader Mode, Safety, Push, Presence, and Interop

- **Status:** Draft (Foundational — primarily Milestone 2 unless noted)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002, RFC 003, RFC 004, RFC 005, RFC 006

## 1. Purpose

RFCs 001–007 define Passband's core DAG, cryptography, Hub sync, extensibility, agents, and voice/discovery engines. This RFC specifies the surrounding product and operational primitives required for real communities and non-technical users to adopt Passband safely at scale without bolt-on workarounds:

1. Three-tier Space visibility (adding **Unlisted / Auth-Gated** communities between E2EE and Public).
2. **Multi-Identity Isolation** and **Cross-Space / Cross-Hub Reposting (`CrossPostRef`)**.
3. **Zero-Account Passive Reader Mode**, **Passkey-First Onboarding**, **Starter Packs**, and **Aggregator Spaces**.
4. **Multi-Device Personal State Sync** inside the E2EE Saved Vault.
5. **Zero-Knowledge Mobile Push Notifications** (APNs Push Relay + Android UnifiedPush).
6. **Anti-Raid Admission, Knock-to-Join, Personal Safety, and Multi-Target Reporting**.
7. **Ephemeral Presence Lane** (typing, status, live viewers — never persisted).
8. **Blob Economics & S3/R2 Lifecycle**, plus **Chat Archive Importers & Matrix Bridging**.

---

## 2. Three-Tier Space Visibility

A binary split between E2EE small groups and globally public boards leaves mid-to-large private communities (e.g., a 500-member marginalized community or hackerspace) with nowhere to live. Every `Space` declares one of three visibility tiers in its signed Genesis Governance node:

| Tier | Confidentiality | Search & Hub Unfurling | Public Firehose / Discovery | Anonymous Guest Read |
| --- | --- | --- | --- | --- |
| `E2eePrivate` | **OpenMLS X-Wing + per-sender SFrame** (soft cap ~256 members / 1024 devices) | Client-only | **NEVER** | **NEVER** |
| `UnlistedAuthGated` | Transport PQC + signed DAG (Non-E2EE); Hub enforces strict membership ACL | Hub Postgres FTS (members only, `REQ-ECO-09`) + Hub Link Handlers | **NEVER** (excluded from Recommenders & public firehose) | **NEVER** |
| `PublicSigned` | Transport PQC + signed DAG (Non-E2EE) | Hub Postgres FTS + Hub Link Handlers | **Yes** (emits signed public firehose) | **Yes** |

- **Isolation rule (`REQ-ECO-01`):** A Hub MUST NOT emit events from `UnlistedAuthGated` or `E2eePrivate` spaces onto any public firehose or Recommender ingest stream, and MUST refuse unauthenticated (`Guest`) reads on those spaces.
- Mirror Hubs replicating an `UnlistedAuthGated` Space MUST enforce the same membership ACL and MUST NOT expose its DAG Packs or search index publicly.
- **Member-scoped Hub search (`REQ-ECO-09`):** An `UnlistedAuthGated` Space keeps its `search_tsv` vectors on the same `dag_nodes` rows as a `PublicSigned` Space (RFC 003 §3.1). The boundary is who may query them, not where they are stored: the Hub already holds the plaintext payload, so a separate index would protect nothing. Every Hub search is limited, before ranking, to the Spaces the caller may read: `PublicSigned` Spaces, plus `UnlistedAuthGated` Spaces of which the authenticated caller is a current member. A `Guest` or non-member search that names an `UnlistedAuthGated` Space is refused exactly as a read of that Space would be, whether or not anything matches. A search across several Spaces silently leaves out the ones the caller cannot read. Mirror Hubs apply the same rule, and unlisted search results never feed the public firehose or Recommenders (`REQ-ECO-01`).
- **Search after a visibility change:** Every governance node carries `visibility`, but whether a later node may change it is still open (OQ-ECO-3). Until that is settled, a Hub decides whether a Space is searchable from its newest verified governance head. If that head sets `E2eePrivate`, the Hub MUST set `search_tsv = NULL` on every `dag_nodes` row of the Space in the same transaction that applies the head, so `REQ-CRY-06` still holds.

---

## 3. Multi-Identity Isolation & Cross-Space Reposting

### 3.1 Multiple Hubs & Multiple Identities Simultaneously
- **Multi-Hub:** `passband-core` maintains one multiplexed QUIC/WebTransport (or TCP WS fallback) connection per distinct Active Hub URL, tracking per-Space cursors simultaneously. Users never "switch servers."
- **Multi-Identity (`REQ-ECO-02`):** `passband-core` supports multiple independent `PrincipalId`s in one client (e.g., main, work, pseudonymous alt), with an explicit per-Space default identity binding and a visible composer identity badge so users never post under the wrong identity by accident.
- **Connection & storage isolation:** If two local identities connect to the **same** Hub, `passband-core` MUST use separate transport connections, separate TLS resumption tickets, separate `Hello` handshakes, and isolated local SQLite/MLS namespaces so the Hub cannot correlate them over a shared socket. Optional per-identity proxy/VPN routing MAY be configured for IP-level separation.

### 3.2 Cross-Space / Cross-Hub Reposting (`CrossPostRef`)
Because DAG `parents` MUST stay within one `SpaceId` (RFC 001 §2.5), quoting or reposting a message across Spaces, Hubs, or Identities uses an optional `cross_posts: Vec<CrossPostRef>` field inside `NodePayload` (`Message` and `Post` — additive inside the detached payload, leaving `Node` envelope keys `0..11` unchanged):

```rust
pub struct CrossPostRef {
    pub source_space_id: SpaceId,
    pub source_node_id: NodeId,
    pub source_hub_hint: Option<String>,
    pub embedded_snapshot: Option<WireNode>, // Optional self-verifying signed snapshot
}
```

- **Public -> Public:** Carrying `embedded_snapshot` lets readers on another Hub verify the original author's ZIP-215 signature directly (defeating doctored screenshots) and still render the quote if the source Hub later goes offline. When the source Hub is reachable, clients offer jump-to-source and honor subsequent redactions/purges.
- **E2EE / Unlisted -> Public boundary (`REQ-ECO-03`):** Clients MUST NOT populate `CrossPostRef` with `source_space_id` or a transferable signed `embedded_snapshot` when copying/forwarding out of an `E2eePrivate` or `UnlistedAuthGated` space into a `PublicSigned` space by default. Instead, the client displays a clear *"Leaving private space"* warning and creates an unlinked copy unless the user explicitly opts in and the source space policy allows transferable quotes. Cross-Hub media copies re-upload blobs by BLAKE3 hash to the destination Hub seamlessly.

---

## 4. Zero-Account Reader Mode, Passkey Onboarding, & Starter Packs

Adoption follows the 90-9-1 curve: readers become posters. Passband MUST be genuinely useful on day one before a user joins a private server or creates an account.

### 4.1 Anonymous Read-Only Guest Sync & Granular Subscriptions
At the Hub layer, Guest Reader Mode creates **no pseudo-account or server-side tracking cookie** — it simply allows unauthenticated reads of `PublicSigned` Spaces while `passband-core` delivers full local-first Reader UX (offline SQLite + FTS5 cache, read watermarks, local bookmarks, folders, subscribed Labelers/Lenses, and private on-device Stage 2 reranking) before a user ever creates a `PrincipalId`.

To protect small self-hosted Hubs from viral traffic spikes (e.g., a board post hitting the front page of Hacker News with 50,000 casual visitors), unauthenticated public reads split cleanly into **two tiers** (`REQ-ECO-04`):
1. **Tier 1 — Stateless CDN-Cacheable HTTP `GET` Reads:** Hubs expose read-only HTTP endpoints for `PublicSigned` board indexes, thread snapshots, content-addressed `WireNode`s, DAG Packs, and blobs with proper HTTP cache headers (`ETag`, short `Cache-Control` on live board indexes, `immutable` on content-addressed nodes/blobs). Casual `apps/web` link clicks, crawlers, and traffic spikes absorb cleanly at the CDN/reverse-proxy edge at near-zero Hub cost.
2. **Tier 2 — Live `Hello::Guest` Delta Stream:** Native clients and active web readers may open an unauthenticated read-only `Hello::Guest` QUIC/WebTransport/WS stream (subject to per-IP rate limits and optional adaptive PoW) for live real-time updates. Hubs MAY cap concurrent guest streams and shed excess guests cleanly (`GuestStreamShed { retry_after_s }`), instructing clients to fall back automatically to polling Tier 1 CDN-cached snapshots without dropping read access.

- **Zero-Loss Passkey-First Lazy Signup:** Prompt for 10-second Passkey identity creation ("Passkey Passband", RFC 002 §2.2) only when the user first takes a stateful action (reply, react, vote, DM, join an `UnlistedAuthGated`/`E2eePrivate` space, or enable cross-device Vault sync). Creating a `PrincipalId` seamlessly promotes all local guest subscriptions, read watermarks, bookmarks, and Labeler/Lens settings into the user's new E2EE Saved Vault (§5) with zero starting over.
- **Granular Subscriptions:** Users MAY subscribe to individual **Boards**, **Topics**, or **Principals** across arbitrary Hubs in a top-level **Reader / Discover** surface without joining the enclosing Space's full chat sidebar.
- **Aggregator Spaces & Cross-Board URL Discussion:** External feeds (RSS/Atom, Hacker News, Lobsters, arXiv, release feeds) run cleanly as **Agent Principals** posting native `NodeKind::Post` items into public Board Spaces. Optional Recommender/Indexer endpoints MAY index `canonical_url` across public boards so any shared link surfaces active discussions elsewhere in the network.

#### 4.1.1 Tier 1 public reader contract (pins #69 item 5)

Tier 1 says Hubs expose cacheable reads. It does not say what a reader receives, so a shared link cannot yet show posts whose authorship it can check, a thread whose causality it can reconstruct, or moderation it can honor. This section pins the public-only read contract (#106, prerequisite for #14). It adds no new ownership logic: every home topic comes from `passband_dag::ownership::resolve` (RFC 001 §3.2) and every signature check is the one in RFC 002 §2.5.

**Reader states.** Two words are used exactly: *verified* means the bytes a reader holds were signature-checked by the reader itself, against evidence it fetched; *advisory* means a Hub computed it and no reader can recompute it from what the response contains. A reader MUST NOT display an advisory value as verified, and MUST NOT render a verification mark (badge, checkmark, "signed by") from an advisory field. This single rule is what stops a Hub from laundering its own aggregates into author trust.

**Endpoints.** All are `GET`, credential-free, `application/cbor`, and reachable only for `PublicSigned` Spaces.

| Path | Returns | Cache |
| --- | --- | --- |
| `/v1/spaces/{space}/board` | index + first page of posts per topic | short live |
| `/v1/spaces/{space}/board?topic={topic}&after={cursor}&limit={n}` | one page of post entries | short live |
| `/v1/spaces/{space}/threads/{node}` | ancestor chain + first page of replies | short live |
| `/v1/nodes/{node}` | canonical `WireNode` (envelope + payload, or purged) | revalidating |
| `/v1/nodes/{node}/envelope` | header-only `WireNode` (`payload: null`) | immutable |
| `/v1/keylogs/{principal}/{head_log_seq}` | `AuthorEvidence` for one principal at one head | immutable |
| `/v1/spaces/{space}/labels?after={seq}` | signed label feed for the Space | label TTL |
| `/v1/spaces/{space}/policy` | served moderation policy document | label TTL |

`{space}`, `{node}` and `{principal}` are lowercase hex `bstr(32)`; `{topic}` is the 16-byte hex `TopicId` (RFC 001 §3.1); `{head_log_seq}` is a decimal `u64` naming the key-log head the evidence is served at, and it is part of the path precisely so that it is part of the cache key (`REQ-RDR-02`). An unparsable identifier is the same `404` as an unknown one — a decode failure must never be distinguishable from absence.

A thread read returns `[root: NodeId, ancestors: [* BoardEntry], replies: BoardPage, evidence: [* EvidenceRef]]`: `ancestors` is the permalink's causal chain in causal order (parents before children, RFC 001 §4.2), capped at `MAX_THREAD_DEPTH` (proposed: 64) so one deep reply cannot unbound the response, and `replies` is an ordinary bounded page so a long thread pages exactly like a board. A permalink that resolves to a purged node still returns its ancestors and its position (`REQ-RDR-05`). `evidence` is the union of every signer the whole permalink result requires — the target's own author, every ancestor's author, every served reply author, the labelers of labels embedded in `ancestors` and `replies`, and the labelers of labels targeting the target itself — deduplicated by principal. The target's author MUST be named even when that author signed no ancestor or returned reply, so a cold `/n/:node_id` is verifiable from its own bounded reads without a board scan (`REQ-RDR-02`). The target's moderation labels are not embedded on the thread shape (the root is a `NodeId`, not a `BoardEntry`), so a reader still reads the records from `/labels`; their labelers are named in the thread's `evidence` anyway, so the root's moderation — including a purged target's surviving `Hide` — is verifiable from the thread response itself, with no board scan and no reliance on an ancestor's or reply's labeler. A purged target keeps its position, its causal ancestor order, its envelope authorship evidence, and its moderation, because the envelope, parents, and labels all survive the purge (`REQ-RDR-05`).

**Board page.** A page is CBOR

```text
BoardPage = [space: SpaceId, epoch: u64, seq: u64, topic: TopicId / null,
             next: Cursor / null, topics: [* TopicIndex], entries: [* BoardEntry],
             evidence: [* EvidenceRef], policy_seq: u64, labels_seq: u64]
Cursor    = [seq: u64, node: NodeId]         ; opaque resume point, strictly descending
TopicIndex= [topic: TopicId, slug: tstr, default_lens: LensKind, leaves: [* NodeId], rhythm: TopicRhythm]
BoardEntry= [node: NodeId, wire_node: bstr, home_topic: TopicId,
             payload_state: PayloadState, labels: [* SignedLabel],
             advisory_reply_count: u32 / null]
PayloadState = [0] / [1]                     ; Present / Purged
EvidenceRef  = [principal: PrincipalId, head_log_seq: u64]
```

- **Entries are exact signed bytes.** `wire_node` is the canonical CBOR of the stored `WireNode` (envelope plus payload, or `payload: null` when purged), never re-encoded — the same rule `HistoryBundle` entries follow (RFC 002 §3.2.1). This is not a convenience: a signature covers the exact bytes, so a hub that picked fields apart and re-serialized them would hand out something no reader could verify, and `REQ-WIRE-02` forbids normalizing a node in transit. `title`, `tags`, `summary` and `body` are therefore **not** separate response fields; a reader decodes them out of the verified payload after checking `payload_digest` and the signature. That is what makes `REQ-RDR-03` enforceable rather than aspirational, and it keeps the response to one representation of a node instead of two that could disagree.
- **Bounded, not sequential.** `limit` defaults to `MAX_PAGE_POSTS` (proposed: 50) and is refused above it with a typed decode error (`REQ-WIRE-02`), never silently clamped down to something the caller did not ask for. `next` is present exactly when more entries exist. One page MUST be servable by one query — no per-post fan-out — so hydrating `n` posts costs `ceil(n / limit)` page requests, not `n`. Evidence is the second term and it is **per signer, not per post and not per label**: a board of `n` posts by `d` distinct authors and labelled by `l` distinct labelers is `ceil(n / limit) + 2 + s` requests cold, where `s` is the cardinality of the **union** of distinct signers the responses name — post authors, embedded label signers, policy signers, and (for a permalink) the target's author and the labelers of labels targeting the permalink's root — because one index request, one policy request, and one key-log request per distinct signer (shared across every page and every reader behind a cache) cover it (`REQ-RDR-01`). On the fixture where every labeler is already an author, `s = d` and the budget is the RFC's `d` term; an independent labeler adds at most one, no matter how many labels that labeler signed, and the per-label/per-post fan-out `REQ-RDR-01` forbids is absent. With posts concentrated among few authors, `s` is far below `n`; the cost that `REQ-RDR-01` forbids is the one that scales with posts, labels, or edges, not the one that scales with distinct signers. A response MUST NOT include an evidence reference for a signer whose contribution it does not serve (a labeler only on an unserved page row, or a reply author past `limit`, is not served; the labelers of labels targeting the permalink root itself are served, because the root's moderation is part of the thread result), so the bound is exact rather than an over-count.
- **Cursor stability.** `Cursor = (seq, node)` orders by the Space's `seq` (RFC 003 §3.2) and breaks ties by `NodeId`, so a page is reproducible and a resumed page never repeats or skips an entry, even while new posts arrive (`REQ-RDR-01`). `epoch`/`seq` let a reader tell that its outer index is stale.
- **Causal links.** `parents` is read from the decoded envelope, so a reader can place an entry against `topic.leaves` and detect a merge (`>= 2` parents, RFC 001 §2.4) without extra requests, and the bytes it read them from are the bytes it verified. `home_topic` is the resolved home (below), and a reader MUST NOT re-derive ownership from `parents` alone (`REQ-RDR-04`). Cross-topic merge *placement* — which parent a merge continues — is still #88's decision; the anchor is not in the envelope today, so a reader renders the served `home_topic` and MUST NOT guess a placement. The envelope carries both parents either way, so a client that later learns the anchor needs no refetch.
- **Purged payload.** `payload_state = Purged` with `payload: null` inside `wire_node` and the envelope untouched: `NodeId`, signature, `parents`, and topic ownership all still validate (RFC 001 §2.2, `REQ-DAG-12`). A reader MUST keep the entry's position and causal role and label it removed (with the redaction `reason` if one is attached); it MUST NOT substitute placeholder prose, drop the entry, or renumber the thread (`REQ-RDR-05`).
- **Author evidence is referenced, not inlined.** Inlining key logs would make every page pay for every author (below). A page names `(principal, head_log_seq)` pairs; the reader fetches `/v1/keylogs/{principal}/{head_log_seq}` only for signers it does not already hold and only for entries it will actually verify. `head_log_seq` MUST be **in the path** so that it is part of the cache key, not a remark about the body: a key log is only immutable *per head*, so a URL keyed by principal alone would let an edge keep serving a pre-rotation log for the whole `max-age`, and a reader replaying that stale log could not resolve the device that signed a newer entry. Putting the head in the URL makes "immutable per head" literally true — a new `DeviceCertIssue` or `RootRotate` produces a new head, hence a new URL and a fresh fetch — and one fetch per `(principal, head)` is shared by every reader behind the same cache (`REQ-RDR-02`, `REQ-RDR-09`). The reference set is **every signer the result needs**, not only post authors:
  - a `BoardPage.evidence` names the distinct authors of the returned `entries` **and** the distinct labelers of `labels` embedded in those entries. An independent labeler who signed neither an entry nor any policy is therefore discoverable from the page alone, with one reference per distinct signer (never one per label and never per post — see the `d` term below).
  - A `ThreadView.evidence` names the same union over the target, `ancestors`, and `replies`, including the target's own author and the labelers of labels targeting the target itself.
  - A `LabelFeed.evidence` names the distinct labelers of `entries` — for a delta (`after > 0`), only those with a record newer than `after`. It is a delta's bounded discovery path; a reader that resumes from `labels_seq` and sees a new label still learns the labeler's head from the same response, with no board scan.
  - Every response reads each named principal's **current** head at request time. `head_log_seq` is never inferred from `device_seq` or from a label's `labeler_device_seq`; the two are independent. A refresh (`DeviceCertIssue`, `RootRotate`) moves the head, so the next response names the new head and the reader fetches a URL no cache holds yet. A reader MUST NOT assume a principal's head is stable across responses and MUST key its cache by `(principal, head_log_seq)`.
  - A response MUST NOT silently narrow its evidence set. If a required signer has no stored key-log head on this Hub (a partial seed, or a log it never received), the read MUST fail closed as unavailable — `503`, `no-store`, empty body — rather than return `200` with that signer omitted, because an incomplete evidence set is what lets a guest that cannot resolve a labeler render a verified `Hide` as `Visible` (`REQ-RDR-02`, `REQ-RDR-07`).
  - Evidence references are public-only by construction: a response for a non-public Space is the identical `404` before any reference is produced (`REQ-RDR-07`), and no reference leaks a non-public association.
- **Nothing unsigned is presented as fact.** A reader MUST render a decoded field only after the payload digest and signature check that produced it pass; `advisory_reply_count` and `rhythm` are advisory by construction and MUST NOT carry a verification mark (`REQ-RDR-03`, `REQ-RDR-08`).

**Single-home attribution without a second resolver.** `home_topic` is the one field on a `BoardEntry` a reader cannot recompute (it needs the whole Space's origins, `merge_homes`, and move ledger). A Hub MUST therefore serve it from `passband_dag::ownership::resolve` — the same pure function reads, previews, carves and startup checks call (RFC 001 §3.2, AGENTS.md rule 2) — never from a bespoke query, and the fixture test in `REQ-RDR-10` compares every served value against that function's output. A reader treats it as the Hub's claim about placement, which is why `parents` rides beside it: a client that holds the same partition can disagree loudly instead of silently rendering a thread in the wrong topic, and `REQ-RDR-04` makes that disagreement a defect rather than a preference.

**Author evidence.** `AuthorEvidence` is the replayed key log a reader needs to accept one author's signature:

```text
AuthorEvidence = [principal: PrincipalId, head_log_seq: u64, entries: [* KeyLogEntry]]
```

It is exactly `PrincipalKeyLog` (RFC 002 §2.5.3) with its head named, nothing more: no handle, no memberships, no Spaces. A reader replays the log from `Genesis`, refuses a log that does not replay (per §2.5.3), resolves `device_seq` from the entry, and only then verifies `passband:v1:node` (RFC 002 §2.5.2). Because the key log is public by construction, serving it leaks nothing about which Spaces the principal is in — and a reader MUST NOT be given more than the log, because anything else would be an out-of-band membership claim (`REQ-RDR-02`).

**Signed moderation, served honestly.** A Space's community default labelers come from its governance head (RFC 004 §3.2), and `GovernancePayload` has no element for them today (OQ-RDR-1). So `/policy` serves:

```text
BoardPolicy = [space: SpaceId, policy_seq: u64, governance_head: NodeId,
               labelers: [* PrincipalId], defaults: [* [tstr, LabelSeverity]],
               authority: PolicyAuthority, governance_chain: [* PolicyChainEntry]]
PolicyAuthority  = [0]                        ; Unverified: Hub-local defaults only
                 / [1, approvals: [* GovernanceApproval]]   ; steward-signed over governance_head
PolicyChainEntry = [wire_node: bstr, approvals: [* GovernanceApproval], evidence: [* EvidenceRef]]
```

A reader MUST apply `defaults` only when `authority` is `[1]` and the approvals reach the prior threshold under RFC 002 §4 (`REQ-RDR-06`). `[0]` means the Hub has no verifiable policy: the reader applies **no** community defaults, honors only labels whose own `labeler` signature verifies (RFC 004 §3.3, `REQ-EXT-02`), and still enforces a `Hide` it can verify. Failing closed here means a missing policy never silently un-hides content and never silently hides it either.

##### 4.1.1.1 Amendment: chain-carried policy authority (#159)

The first version of `BoardPolicy` carried only the head's approvals, which was not independently checkable: RFC 002 §4 authenticates a governance node against the **prior** keyset — the genesis payload's own keyset for the anchor, and the payload of the node superseded for every successor — so a guest that holds only the head's approvals and the head's bytes cannot establish the keyset those approvals must satisfy. Walking head to genesis needs each ancestor's exact `WireNode` bytes and its detached approvals, and no other Tier 1 path serves approvals (`/v1/nodes/{node}` is `WireNode` only, and approvals are not in the `NodeId` preimage). `governance_chain` closes that gap in one document: genesis first, ending at `governance_head`, each entry the exact signed `WireNode`, its `GovernanceApproval` records, and `evidence` — the `(principal, head_log_seq)` pairs for the node's author and every approving steward, referenced rather than inlined exactly like a board page's `evidence` (`REQ-RDR-02`). A guest fetches `/v1/keylogs/{principal}/{head_log_seq}` for those references, verifies each entry's author signature and approval count against the derived prior keyset, rejects a chain that does not start at a sentinel-space genesis whose `NodeId` is the `SpaceId` (`REQ-CRY-12`), does not link parent to child, or does not end at `governance_head`, and treats a chain that fails as `[0]`. The Hub's `authority` is then a claim the reader recomputes, not one it trusts: a chain that does not verify never upgrades `[0]` to `[1]`. This is why `authority` stays in the document alongside the chain — a fail-closed Hub can answer `[0]` while still serving the bytes it holds. The chain is served under the same `label TTL` as the rest of `/policy`; it is the policy's own evidence, not a separate content-addressed resource.

Labels are served as whole `SignedLabel` records, not pre-resolved severities, so the reader resolves layering itself (RFC 004 §3.2): newest `issued_at_ms` per `(labeler, target, code)`, `neg` withdraws, expiry drops. A Hub MUST NOT serve a resolved severity in place of the signed record (`REQ-RDR-06`). The feed is

```text
LabelFeed = [space: SpaceId, seq: u64, entries: [* SequencedLabel], evidence: [* EvidenceRef]]
SequencedLabel = [seq: u64, label: SignedLabel]
```

with `evidence` naming one `(labeler, head_log_seq)` per distinct labeler in `entries` — for a delta (`after > 0`), only the signers of records newer than `after`. A reader MUST NOT derive a labeler's head from `labeler_device_seq`: the head is whatever the response names, and a reader that already holds an older `(labeler, head)` still fetches the new one a delta names (`REQ-RDR-02`, `REQ-RDR-09`). The labeler's key log is public by construction, so naming it leaks nothing beyond the feed itself; a non-public Space never reaches this shape (`REQ-RDR-07`).

**Raw rhythm.** `TopicIndex.rhythm` is `TopicRhythm` (RFC 001 §4.1) with `window` and `basis`. A Tier 1 reader cannot see per-node receipt times, so it cannot recompute the block: treat it as advisory, and never as evidence about a node the reader also verifies (`REQ-RDR-08`). A reader that has verified its own nodes SHOULD recompute locally and prefer that.

**Fail-closed non-public behavior.** For an `UnlistedAuthGated` Space, an `E2eePrivate` Space, or an unknown `SpaceId`, every path above MUST answer `404` with the identical empty body, the same headers, and no `Vary`/`Allow`/`WWW-Authenticate` hint — including the node permalink for a node that lives in that Space, and including `/policy` and `/labels` (`REQ-RDR-07`). A `TopicId` in a public Space that does not exist is the same `404`. The contract deliberately does **not** promise timing equalization: constant-time refusal is not achievable through a CDN and would be a false claim, so existence must not be observable through *content*, and operators who care about traffic analysis should front the Hub with a cache that answers `404`s itself. Serving a label feed for a non-public Space is a leak even if the labels are about public nodes, because the label set reveals membership.

**Purge and moderation freshness.** Cache headers are part of the contract, because a stale cache would otherwise break both promises above:

| Response | `Cache-Control` | Why |
| --- | --- | --- |
| board index / page / thread | `public, max-age=5, stale-while-revalidate=30` | live, cheap at the edge |
| `/v1/nodes/{node}` with payload | `public, max-age=300, must-revalidate` | payload can be purged under the same `NodeId` |
| `/v1/nodes/{node}/envelope` | `public, max-age=31536000, immutable` | header-only can never change |
| `/v1/keylogs/{principal}/{head_log_seq}` | `public, max-age=31536000, immutable` | `head_log_seq` is in the path, so the cache key is the head |
| `/labels`, `/policy` | `public, max-age=60, must-revalidate` | moderation changes must land promptly |

- Purge is invisible to a cache that already holds an `immutable` copy, so a payload-bearing node MUST NOT be served `immutable` (`REQ-RDR-09`). Splitting `/envelope` off is what lets the header-only bytes be immutable while the purged state stays correct: after a purge, `/v1/nodes/{node}` returns `payload: null` with a **new** strong `ETag`, so a revalidating client learns about it within one `max-age`. Worst-case staleness is therefore 300 s for a purged body and 60 s for a label or policy change, and the contract pins those two numbers rather than "eventually" (`REQ-RDR-09`). A Hub SHOULD also purge its CDN on a takedown; it MUST NOT rely on the CDN having done so, which is exactly why the payload URL revalidates.
- A moderation change (a new `Hide`, a retracted label, a new policy) MUST take effect within the label TTL. A page served under `max-age=5` embeds labels it saw at build time; a reader MUST re-read `/labels?after=` rather than trusting an embedded label set older than its own page load, and a reader that renders a `Hide` from an embedded label MUST accept the retraction path (`REQ-RDR-06`, `REQ-RDR-09`).
- `304` on `If-None-Match` is required on every path, so the short TTLs cost a conditional request rather than a full transfer.
- `/labels?after={seq}` filters on the **Space's own global `seq`** (the value `BoardPage.seq` and `Cursor.seq` are drawn from, RFC 003 §3.2), not on a per-topic or per-label counter: one counter means a reader can resume a label feed with the `seq` it last saw from either a page or a previous label poll, and a label issued between two page reads is not skipped because its `seq` was never compared against a different sequence space.
- **Key-log freshness is the same hazard as purge, one rotation over.** `immutable` is only honest when the URL identifies the exact bytes, so the key-log path carries `head_log_seq` (`REQ-RDR-09`). A key rotation or a new `DeviceCertIssue` yields a new head; the page that references it names the new head in `EvidenceRef`, so the reader requests a URL no cache holds yet and sees the rotation on its first read rather than after a year. Serving a key log at a principal-only URL is therefore non-conformant even with a short TTL, because there would be no URL by which a reader could ask for the newer head.

**The 500-post board, concretely.** Take the fixture #106 requires: 500 top-level `Post`s across 3 topics, bodies averaging 200 bytes, 150 labels, 38 distinct authors, one purge, one cross-topic merge. With `limit = 50`, one post's canonical `WireNode` is ~525 bytes (envelope 245 with one parent + payload ~271), one `BoardEntry` ~528 bytes (its bytes plus a length prefix), one author's evidence ~9.0 KiB — dominated by the hybrid key log, because `Genesis` carries a 1,952-byte ML-DSA-65 key and a 3,373-byte hybrid signature (64-byte Ed25519 + 3,309-byte ML-DSA-65) and each `DeviceCertIssue` signs hybrid too (§2.5.3). That single fact drives the whole design. The one figure that is **not** driven by a pinned width is the label, so it is stated with its assumption: **one `SignedLabel` is ~156 bytes only when its device signature is `Signature::Ed25519`** (64-byte signature over ten short fields). RFC 004 §3.3 and RFC 002 §2.5.2 permit `Signature::Hybrid` for a label whenever the labeler's device carries an ML-DSA-65 key, and a hybrid label is **3,465 bytes — 22× larger** (3,309-byte ML-DSA-65 signature plus the 64-byte Ed25519 one, `REQ-RDR-06`). Both readings are given below because they select different conclusions, and a spec that quoted only the smaller one would be quoting an assumption rather than a fact:

| Cost | Bytes (labels Ed25519) | Bytes (labels hybrid) | Requests |
| --- | --- | --- | --- |
| 1 board index + topic indexes | ~1.2 KiB | ~1.2 KiB | 1 |
| 10 post pages × 50 entries | ~25.8 KiB each, ~258 KiB total | ~258 KiB | 10 |
| 150 labels | ~23 KiB | **~508 KiB** | 0 (embedded; `/labels` only for deltas) |
| evidence, 38 distinct authors | **~335 KiB** | **~335 KiB** | up to 38, cached immutably |
| policy | ~0.2 KiB | ~0.2 KiB | 1 |
| **cold total** | **~617 KiB** | **~1.10 MiB** | **≤ 50 cold, 12 warm** |

The request budget is **not** a constant and must not be quoted as one: `ceil(500/50) = 10` pages, plus 1 index, plus 1 policy, plus at most one key-log fetch per distinct signer among the 500 entries and their embedded labels (38 here, because the labels are signed by principals who also authored posts) is **50 cold**; re-reading the same board once evidence is cached is **12**, because evidence is the only term that depends on *who* wrote or labelled the posts. If a labeler signs posts or labels but is not a post author, that signer adds one key-log fetch to the cold figure and zero to the warm one — a `SignedLabel` on a served entry costs a key-log request for its labeler at most once per head, never one per label. A cold permalink (`/v1/spaces/{space}/threads/{node}`) is one thread request plus one key-log request per distinct signer in its `evidence` union (target author, ancestor authors, served reply authors, embedded label signers, and the labelers of labels targeting the target itself) — never one request per ancestor or per reply. That per-signer term is deliberate — one request per signer per head buys authorship and moderation that a reader verifies itself (`REQ-RDR-02`, `REQ-RDR-06`), and a page cannot inline it without making every page pay for every signer — while the term `REQ-RDR-01` forbids is the one that scaled with posts, labels, or parent edges. The previous path was one request per parent edge, i.e. ~500 sequential round trips for the same board. Evidence is 54% of the bytes in the Ed25519 reading and 30% in the hybrid one, so a reader is expected to fetch it lazily for the entries it verifies rather than eagerly for all 38, and that choice is what decides whether a first paint is possible:

| Scope | Bytes (labels Ed25519) | Bytes (labels hybrid) | Line rate 1 Mbps (Ed / hybrid) | Loss-based 69 KB/s (Ed / hybrid) |
| --- | --- | --- | --- | --- |
| first page + 8 authors' evidence (above the fold) | ~96 KiB | ~145 KiB | 0.79 s / 1.16 s | 1.43 s / 2.10 s |
| all pages + labels, no evidence (advisory render) | ~282 KiB | ~767 KiB | 2.3 s / 6.1 s | 4.1 s / 11.1 s |
| full cold board, all 38 authors verified | ~617 KiB | ~1.10 MiB | 4.9 s / 8.8 s | 9.0 s / 16.0 s |

The hybrid column is 1.5× the above-the-fold row, 2.7× the advisory render, and 1.8× the full board, which is precisely why the assumption must be stated rather than absorbed: a reader that renders a page of labels pays for the scheme the labelers chose, not for the one the example picked.

What the protocol pins and what it does not: it pins the **byte floor and the request shape**. It does *not* pin a wall-clock number. The full-cold row is why #14's "under 1.5 s on a 1 Mbps profile" cannot be met by transferring and verifying the whole board — in the hybrid reading it is further out, not closer — and the above-the-fold row is the only reading of that gate the bytes support, hence `REQ-RDR-03` forcing a visible distinction between verified and advisory rather than letting a reader claim the whole board verified at 1.5 s. That gate must be re-baselined explicitly (first meaningful paint above the fold, or advisory render with lazily verified provenance) instead of quietly relaxed. Every figure here is arithmetic over pinned field widths, **not a measurement**; only a throttled harness run measures a real Hub, and `REQ-RDR-10` exists so the harness and the spec share one fixture — and the harness MUST record which label signature scheme its fixture actually contains, since that one input moves the board by 485 KiB.

**Acceptance fixture and the later Hub PR's tests.** #106 is spec-only; the implementation lands separately and must ship:

```text
crates/passband-hub/testdata/tier1/     sealed fixture, imported by the test harness
  space_public/                         500 posts, 3 topics, 1 merge (2 parents), 1 purged payload
  space_unlisted/                       same slugs and one identical node body, different SpaceId
  space_e2ee/                           ciphertext rows only
  authors/                              38 principals; one with 2 devices; one revoked device; one that issues a new DeviceCertIssue mid-fixture (head advances)
  labels/                               Inform, Warn, Blur, Collapse, Hide, one retracted, one expired; at least one hybrid-signed label and record which scheme each uses
  policy_signed/                        governance head + threshold approvals
  policy_unsigned/                      same labels, authority [0]
```

| Test | Proves | Requirement |
| --- | --- | --- |
| `board_page_is_bounded_and_cursor_stable` | `limit > MAX_PAGE_POSTS` refused; paging a 500-post board in 10 requests yields 500 distinct nodes, no duplicates, byte-identical on replay; the whole read costs `ceil(n/50) + 2 + s` requests for exactly `s` distinct signers — entry authors and embedded label signers; `s = d = 38` on the fixture where every labeler also authors posts (50 cold / 12 warm), with one key-log fetch per signer regardless of how many of its posts or labels the reader verified | `REQ-RDR-01` |
| `every_entry_authorship_verifies_from_evidence` | signature of all 500 entries verifies via `/v1/keylogs/{principal}/{head_log_seq}` replay; a tampered `device_seq`, a revoked device, and a truncated log are each rejected; after a new `DeviceCertIssue` the board names the new head and the reader accepts the newly issued device on its first read | `REQ-RDR-02` |
| `advisory_fields_are_not_verified` | a Hub that lies about `advisory_reply_count`/`rhythm` cannot make a reader show a verification mark | `REQ-RDR-03` |
| `merge_and_causal_order` | the merge entry carries both parents and its served `home_topic`; thread renders parents before children; a reader that recomputes ownership gets the Hub's `home_topic` | `REQ-RDR-04` |
| `purged_payload_keeps_its_place` | purged entry serves `payload: null`, verifies, keeps thread position, and a purge after a cached read is visible within `max-age` | `REQ-RDR-05` |
| `labels_honor_and_fail_closed` | `Hide` never reaches the reader's render tree; `Blur`/`Collapse` surface as severities; a policy with `authority: [0]` applies no defaults; an unsigned/forged label is dropped; `/policy`'s `governance_chain` is walked head to genesis from served bytes and evidence, every prior-threshold quorum verified, and a missing or forged ancestor approval or a broken parent link rejected | `REQ-RDR-06` |
| `non_public_reads_are_indistinguishable` | unlisted, E2EE, and unknown SpaceIds return identical status/body/headers on board, thread, node, labels and policy paths | `REQ-RDR-07` |
| `rhythm_is_advisory_and_typed` | `TopicRhythm` carries `window`/`basis`; a wrong-arity array is a decode error; an unknown `RhythmWindow`/`RhythmBasis` tag is a decode error rather than a silent default; a reader never treats it as evidence | `REQ-RDR-08` |
| `cache_headers_match_purge_and_moderation` | payload-bearing node is never `immutable`; envelope is; new ETag after purge; label TTL 60 s; `304` on every path; a key-log response is served at `/v1/keylogs/{principal}/{head_log_seq}` and is `immutable` only there, and after a `DeviceCertIssue` the new head's URL returns the longer log while the old head's URL still returns the old bytes | `REQ-RDR-09` |
| `tier1_fixture_imports_cleanly` | the sealed fixture loads, and every derived home topic equals `passband_dag::ownership::resolve` output (no second resolver) | `REQ-RDR-10` |
| `independent_labelers_are_discoverable_over_http_alone` | an independent labeler (neither post author nor policy signer) is named by a topic-limited snapshot's, the label feed's, and a label delta's `evidence`, once per distinct labeler; a reference-only guest resolves its Blur and the target-only labeler's Hide, a guest missing that reference does not, a forged severity or unissued `device_seq` is dropped, and a key-log refresh moves the named head | `REQ-RDR-02`, `REQ-RDR-06` |
| `sole_author_and_purged_permalinks_name_the_target_over_http` | a permalink target whose author signed no ancestor or returned reply is named by `ThreadView.evidence` and verifies over HTTP alone; a purged target keeps its causal ancestor order, envelope authorship evidence, and its own moderation, whose signer is distinct from every ancestor/reply labeler and whose removal renders the target Visible; non-public Spaces stay the identical 404 on the thread and labels paths | `REQ-RDR-02`, `REQ-RDR-05`, `REQ-RDR-07` |
| `missing_required_key_log_fails_closed_on_every_evidence_path` | removing a required labeler's stored key log makes the board snapshot, label feed, and target thread answer `503` + `no-store` + empty body (never a narrowed `200`, a `304`, or a `404`), while a read that does not require that signer stays healthy; removing the purged target's own moderation signer fails the purged permalink closed too | `REQ-RDR-02` |
| `missing_policy_signer_head_fails_closed_at_policy_and_board` | removing a governance signer's stored key log makes `/policy` and the board fail closed as `503` `no-store` instead of serving an incomplete evidence set on the sealed fixture | `REQ-RDR-02`, `REQ-RDR-06` |

---

### 4.2 Onboarding Links ("Passband Starter Packs")
Any user or community can mint a shareable, signed **Starter Pack** (`passband://pack/...` or HTTPS link handled by `apps/web`):
- Bundles a curated set of recommended public **Spaces / Boards**, optional scoped **Invite Tokens** for `UnlistedAuthGated` spaces, suggested **Principals** (mutuals who already joined), and optional recommended **Labelers / Lenses / Recommenders**.
- Opens immediately in Guest Reader mode with one-tap *"Follow All / Select & Join"*.
- Official clients ship a small, user-editable **Default Bootstrap List** of public Hubs, Recommenders, and Labelers (like DNS root hints — zero permanent monopoly; replaceable in one click).

---

## 5. Multi-Device Personal State Sync (Saved Vault CRDT)

To deliver Telegram-class continuity across macOS, iOS, and Android without leaking a user's social graph or reading habits to any Hub:
- Personal UX state — **read cursors / unread watermarks**, **Chat Folders**, **pinned Spaces/Boards/Topics**, **mute schedules**, **unsent drafts**, **private blocklist & mute list**, **subscribed Labelers & Recommender sliders**, and **installed Reacji/Sticker Packs** — syncs as an encrypted state op-log inside the user's single-user multi-device **Saved Vault** (`E2eePrivate` MLS group, RFC 002 §1).
- Hubs observe only opaque MLS ciphertexts for personal state sync (`REQ-ECO-05`).

---

## 6. Mobile Push Notifications (Decentralized Multi-Hub)

Because Apple APNs binds push certificates to an app's bundle ID, self-hosted Hubs cannot push directly to the App Store iOS app.

- **Android:** Native **UnifiedPush** support (plus optional FCM fallback via the Push Relay for users without a UnifiedPush distributor).
- **iOS / macOS:** A thin, stateless, open-source **Zero-Knowledge Push Relay** (`passband-push-relay`, AGPL-3.0-only, self-hostable for custom builds):
  1. Client registers an opaque `push_endpoint` + encrypted wake-up token with each Hub it cares about.
  2. When a salient event arrives (mention, DM, reply, incoming call), the Hub sends a tiny **opaque encrypted wake-up payload** (containing zero plaintext message text, sender handle, or topic slug) to the Push Relay.
  3. The Push Relay forwards the wake-up via APNs (`mutable-content: 1`); the iOS **Notification Service Extension** wakes `passband-core`, fetches the delta directly from the Hub, decrypts (if E2EE), and renders the rich local notification.
  4. VoIP PushKit pushes are reserved strictly for real incoming LiveKit calls (RFC 006 §2.2).
- **Privacy guarantee (`REQ-ECO-06`):** The Push Relay MUST NEVER receive plaintext message bodies, topic slugs, or decrypted sender identities.

---

## 7. Anti-Raid Admission, Personal Safety, & Multi-Target Reporting

Cryptographic identities are free to mint locally, so global account-age timers alone cannot stop coordinated raids. Passband layers low-friction defenses communities can dial to their needs:

### 7.1 Space Admission & Anti-Raid Controls
1. **Access Modes:** `Open`, `InviteCode` (single-use or bounded-use signed tokens), `KnockToJoin` (submitting a knock creates a native `Proposal` that a human mod or trusted agent approves with one click), or `VouchRequired` (requires a `SignedLabel` vouch from an existing member).
2. **Per-Space Join Cooldown:** Configurable read-only soak period *after joining a specific Space* (e.g., 10 minutes) before posting — blocks impulsive drive-by raids at zero battery cost.
3. **Adaptive Proof-of-Work:** Zero PoW during normal operation so 1 Mbps mobile devices stay snappy; when a Hub detects an anomalous join/post spike (or an admin toggles Raid Lockdown), the Hub requires a short hashcash/Anubis-style PoW challenge on unvouched joins/posts to raise the attacker's CPU cost.
4. **Slowmode & Quarantine:** Per-topic rate limits and new-member post-to-proposal quarantine.

### 7.2 Personal Safety & Multi-Target Reporting
- **Private Blocks & Mutes:** Stored strictly privately in the user's E2EE Saved Vault (§5) — never published to a scrapeable global blocklist. Blocking a `PrincipalId` hides their content locally while keeping DAG geometry intact (replies to a blocked node render cleanly as a collapsed *"Reply to hidden message"* anchor rather than breaking threads).
- **DM Privacy Gates:** User-configurable policy on their home Hub: `Everyone` | `SharedSpaceOnly` | `MutualsAndVouchedOnly` | `Disabled`.
- **Shareable Safety Lists = Composable Labelers:** Community-curated anti-harassment/anti-raid lists use RFC 004 `SignedLabel`s with signed reasons, expiration, retraction, and **per-user single-account overrides** (avoiding all-or-nothing mob blocklists).
- **Multi-Target Reports (`REQ-ECO-07`):** Users can report any node or principal and explicitly select which recipients receive the report (e.g., the Space's Stewards/Moderators AND/OR one or more subscribed Labelers). When reporting from an `E2eePrivate` room, the client MUST warn the user and transmit a decrypted, author-signed copy of ONLY the selected message(s) (with optional N-message context window) so the chosen recipient can verify authorship without gaining access to the rest of the E2EE room.

---

## 8. Ephemeral Presence Lane (Never Persisted)

To keep chat feeling live and multiplayer without bloating Postgres or the signed DAG:
- Hubs support an unpersisted **Ephemeral Frame Lane** carrying `Typing { topic_id }`, `Presence { Online | Idle | Dnd | Offline, custom_status }`, `ActiveViewers { topic_id, count }`, and live LiveKit voice-room rosters.
- Ephemeral frames are NEVER written to `dag_nodes` or `space_events`, NEVER signed into Layer 1, and drop freely under 1 Mbps backpressure (`REQ-ECO-08`).
- Users can disable sending typing/presence globally or per Space ("appear invisible").

---

## 9. Blob Economics, S3/R2 Storage, & Migration Interop

### 9.1 S3-Compatible Blobs & Lifecycle
- `passband-hub` supports both local disk and **S3-compatible object storage** (Cloudflare R2, MinIO, Garage, AWS S3, Wasabi) behind one `BlobStore` trait.
- Content-addressed public blobs (by BLAKE3 hash) are served with `Cache-Control: public, max-age=31536000, immutable` for cheap CDN/R2 caching.
- Operators configure per-Hub max blob size, per-principal upload quotas, and optional LRU media retention eviction (evicting old media bytes while keeping the `Node` envelope + inline ThumbHash intact!) plus automatic garbage collection of blobs with zero rows in `blob_refs`.

### 9.2 Chat Archive Importers & Matrix Bridge (External Sidecars)
- **Archive Importers (`passband-import`):** External CLI/sidecar tools converting Discord, Telegram, and Slack exports into valid Passband DAG `WireNode`s + blobs so existing communities keep their institutional history. Imported nodes preserve original timestamps (RFC 001 §2.5 allows historical `authored_at_ms`) and carry an explicit imported-provenance badge.
- **Matrix Bridge (`passband-bridge-matrix`):** External sidecar connecting over `passband-core` (zero Matrix SDK bloat inside `passband-hub`) to bridge `PublicSigned` and `UnlistedAuthGated` rooms during community migrations. Bridged puppet accounts MUST be transparently badged, and E2EE rooms MUST NOT be silently bridged without explicit room-wide consent (since bridging terminates end-to-end trust).

---

## 10. Conformance Requirements

> r[req-eco-01]
> - **`REQ-ECO-01` Unlisted space isolation:** A Hub MUST NOT emit any event from an `UnlistedAuthGated` or `E2eePrivate` space to a public firehose or Recommender stream, and MUST refuse unauthenticated `Hello::Guest` reads on those spaces.

> r[req-eco-02]
> - **`REQ-ECO-02` Multi-identity connection isolation:** When two local `PrincipalId`s in `passband-core` connect to the same Hub URL, the client MUST establish separate transport connections, separate TLS session caches, and isolated local storage namespaces.

> r[req-eco-03]
> - **`REQ-ECO-03` Private-to-public repost guard:** Forwarding or reposting a node from an `E2eePrivate` or `UnlistedAuthGated` space into a `PublicSigned` space MUST NOT include `source_space_id` or a transferable signed `embedded_snapshot` by default.

> r[req-eco-04]
> - **`REQ-ECO-04` Anonymous guest read-only enforcement:** A `Hello::Guest` session MUST be allowed to sync `PublicSigned` spaces and MUST be refused with `PermissionDenied` on any write, naming op, proposal, vote, or non-public read.

> r[req-eco-05]
> - **`REQ-ECO-05` Encrypted personal state sync:** Personal UX state (read cursors, folders, mutes, blocks, labeler subscriptions, emote packs) synced across devices via the Saved Vault MUST store zero plaintext metadata on the Hub.

> r[req-eco-06]
> - **`REQ-ECO-06` Zero-knowledge push wake-ups:** Wake-up payloads sent by Hubs to `passband-push-relay` MUST contain zero plaintext message bodies, sender handles, or topic slugs.

> r[req-eco-07]
> - **`REQ-ECO-07` Multi-target report scoping:** Submitting a report to chosen recipients (Space Stewards and/or selected Labelers) MUST deliver ONLY the user-selected target node(s) (and explicitly opted-in context) and MUST never leak unrelated room history from E2EE spaces.

> r[req-eco-08]
> - **`REQ-ECO-08` Ephemeral lane non-persistence:** Ephemeral frames (`Typing`, `Presence`, `ActiveViewers`) MUST NEVER be written to `dag_nodes` or `space_events` and MUST drop gracefully without stalling durable delta delivery.

> r[req-eco-09]
> - **`REQ-ECO-09` Member-scoped Hub search:** A Hub search MUST return hits from an `UnlistedAuthGated` Space only to an authenticated current member of that Space. A `Hello::Guest` or non-member search naming that Space MUST be refused exactly as a read of it would be, with the same response whether or not any content matches. A search across several Spaces MUST omit hits from every Space the caller cannot read. Mirror Hubs MUST enforce the same rule.

> r[req-rdr-01+3]
> - **`REQ-RDR-01` Bounded public board reads:** A Tier 1 board or thread read MUST return at most `MAX_PAGE_POSTS` entries per response and MUST expose an opaque resume cursor. Hydrating `n` posts MUST cost at most `ceil(n / MAX_PAGE_POSTS)` page requests, plus one board-index request, plus one policy request, plus **at most one evidence request per distinct signer named by the returned responses** — `ceil(n / MAX_PAGE_POSTS) + 2 + s` requests in total for `s` distinct signers, where `s` is the union of distinct entry authors, distinct labelers of labels embedded in returned entries, distinct policy signers, the labelers of labels targeting a permalink's root, and (for a permalink) the target's author, each signer's evidence fetched once per `(principal, head_log_seq)` and reused across every page, and never one request per post, per label, or per parent edge. A response MUST NOT name a signer whose contribution it does not serve. A `limit` above the maximum MUST be refused, not silently lowered. Resuming from a cursor MUST NOT repeat or skip an entry, and replaying the same cursor against unchanged state MUST return byte-identical bytes.

> r[req-rdr-02+3]
> - **`REQ-RDR-02` Reader-verified authorship:** A Tier 1 response MUST let a reader verify each entry's `passband:v1:node` signature, and each served `SignedLabel`'s `passband:v1:label` signature, from public evidence alone, without a board scan. The served evidence for a principal MUST be exactly its replayed key log (`PrincipalKeyLog`, head named by `head_log_seq`) at a URL that carries that head, with no handle, membership, or Space claim added. Every response MUST name the key-log head of every signer required to render its result: a `BoardPage` names its returned entries' authors and the distinct labelers of labels embedded in those entries; a `ThreadView` names the target's own author even when that author signed no ancestor or returned reply, plus its ancestors' and served replies' authors, embedded label signers, and the labelers of labels targeting the target itself; a `LabelFeed` names the distinct labelers of its returned records (for a delta, only signers of records newer than `after`); `/policy` names the signers of its governance chain. A response MUST NOT silently omit a required signer: when this Hub holds no key-log head for one, the read MUST fail closed as unavailable (`503`, `no-store`) rather than return `200` with that signer absent. Heads are read at request time and MUST NOT be inferred from `device_seq` or `labeler_device_seq`; a reader MUST cache evidence by `(principal, head_log_seq)` and MUST reject an entry whose `device_seq` is not issued, is expired, or is revoked at the record's timestamp (RFC 002 §2.5.2, §2.5.4), and MUST reject a key log that does not replay.

> r[req-rdr-03]
> - **`REQ-RDR-03` No advisory-as-verified:** A Tier 1 reader MUST NOT render a verification mark, badge, or "signed by" attribution from any field the reader did not verify itself. Display fields (title, tags, summary, body, reply counts, rhythm) MUST be presented only after verification, or presented as advisory without a verification claim. A Hub MUST NOT mark Hub-computed aggregates as verified.

> r[req-rdr-04]
> - **`REQ-RDR-04` Causal links and single-home attribution:** Every board and thread entry MUST carry the envelope's own `parents` and the resolved home topic, so a reader reconstructs merges (`>= 2` parents) and causal order without extra requests. The served home topic MUST equal `passband_dag::ownership::resolve` output; a Hub MUST NOT serve a home topic that a second, parallel ownership rule produced. A reader MUST NOT re-derive ownership from `parents` alone, and MUST NOT guess a cross-topic merge placement that the contract does not carry.

> r[req-rdr-05+2]
> - **`REQ-RDR-05` Purged payloads keep their place:** A purged entry MUST be served with its envelope intact, `payload: null`, and an explicit purged marker, and its `NodeId`, signature, parents, and topic ownership MUST still verify (`REQ-DAG-12`). A reader MUST keep the entry's position and causal role, MUST label it removed rather than dropping or renumbering it, and MUST NOT substitute placeholder prose for the purged body. A purged permalink target MUST still return its causal ancestor order, name its own author's evidence and the labelers of its moderation labels, and resolve moderation from the served labels and evidence.

> r[req-rdr-06+3]
> - **`REQ-RDR-06` Signed moderation only:** A Tier 1 reader MUST resolve moderation from `SignedLabel` records whose `labeler` signature verifies (RFC 004 §3.3), applying newest `issued_at_ms` per `(labeler, target, code)`, `neg` withdrawal, and expiry. A Hub MUST NOT serve a pre-resolved severity in place of the signed record. A `LabelFeed` MUST carry an `evidence` array naming one `(labeler, head_log_seq)` per distinct labeler of the records it returns, including on a delta (`after > 0`), and a reader MUST use those references rather than deriving a head from `labeler_device_seq`. Community default labelers MUST apply only when the served policy carries steward approvals reaching the prior threshold (RFC 002 §4); a policy without verifiable authority MUST apply no defaults, and a reader MUST still honor every label it can verify itself. `/policy` MUST carry the governance chain from its genesis anchor through `governance_head` (`governance_chain`: each entry's exact `WireNode` bytes, its detached `GovernanceApproval` records, and `evidence` naming the key-log head of the node's author and every approving steward) so a guest verifies every prior-threshold quorum itself; `authority` MUST be `[1]` only when that chain verifies from the genesis and the head's approvals reach the prior threshold, and `[0]` otherwise.

> r[req-rdr-07]
> - **`REQ-RDR-07` Fail-closed non-public reads:** For an `UnlistedAuthGated` Space, an `E2eePrivate` Space, or an unknown identifier, every Tier 1 read path — board, page, thread, node, envelope, key log, labels, and policy — MUST answer with an identical status, body, and header set, with no hint distinguishing "exists but forbidden" from "does not exist". An unparsable identifier MUST be answered identically to an absent one. A label or policy feed for a non-public Space MUST NOT be served, even when its labels target public nodes.

> r[req-rdr-08]
> - **`REQ-RDR-08` Raw rhythm is advisory:** A Tier 1 board index MUST carry the raw `TopicRhythm` inputs with an explicit measurement window and basis, and MUST NOT carry a pre-computed liveness score. A reader that cannot observe per-node receipt times MUST treat the block as advisory and MUST NOT use it as evidence about a node it verifies; a reader that has verified its own nodes SHOULD compute liveness locally and prefer that. A `TopicRhythm` array of the wrong arity is a decode error, and so is an unknown `RhythmWindow` or `RhythmBasis` tag — never a silent fall back to a default.

> r[req-rdr-09]
> - **`REQ-RDR-09` Purge, rotation, and moderation cache freshness:** A Tier 1 response carrying a still-present payload MUST NOT be served `immutable`; only the header-only envelope MAY be. After a payload purge the payload URL MUST return the purged form with a new strong `ETag`, so a revalidating reader observes the purge within the payload `max-age` (300 s). A label or policy change MUST be observable within the label `max-age` (60 s). A key log MUST be served at a URL whose path carries the head it represents (`head_log_seq`), so that an `immutable` key-log response is keyed by the revision it attests and a newer head is observable on the first read after a rotation or a new device certificate; a key log served at a principal-only URL MUST NOT be marked `immutable`. Every Tier 1 path MUST answer `304` to a matching `If-None-Match`. A Hub MUST NOT depend on its CDN having purged, and SHOULD also purge the CDN on a takedown.

> r[req-rdr-10]
> - **`REQ-RDR-10` Reader fixture and single source of truth:** The implementation MUST ship one sealed fixture readable by a credential-free guest that contains a merge, a purged payload, blur/collapse/hide policies, and matching non-public Spaces, and MUST prove every served home topic equals `passband_dag::ownership::resolve` output for it. The fixture MUST be the data a reader-timing gate exercises, so a browser timing claim is measured against the same bytes the contract describes.

## 11. Open Questions

- **OQ-RDR-1 Governance-carried default labelers.** §4.1.1's `/policy` can only prove authority through `GovernanceApproval` records over the governance head, because `GovernancePayload` (RFC 002 §4) has no element for a community's default Labeler list or severity defaults. Two ways out: add a governance payload field (moves every governance `NodeId`, so it needs a version and a migration), or keep the list off-chain and accept that the approvals alone bind it. Until this is decided, a Hub serving `authority: [0]` is conformant, and a reader applies no community defaults (`REQ-RDR-06`).
- **OQ-ECO-1 Push Relay federation & rate limits.** Define how official iOS builds discover/verify the default `passband-push-relay` endpoint and how Hubs authenticate to it (e.g. proof-of-delivery token issued by the client's device) to prevent relay spam.
- **OQ-ECO-2 Privacy Pass / blind-token anti-abuse.** Evaluate optional Privacy Pass (RFC 9576) issuance for Hubs wanting stronger Sybil resistance than adaptive PoW without phone numbers.
- **OQ-ECO-3 Visibility changes.** `GovernancePayload.visibility` is carried on every governance node, so a later node could move a Space to another tier. Decide whether that is allowed and what happens to existing history. Moving `PublicSigned` to `UnlistedAuthGated` cannot recall copies already sent to guests or the firehose, and moving either non-E2EE tier to `E2eePrivate` leaves earlier plaintext on the Hub. *Recommendation:* fix visibility at genesis and treat a tier change as a fork (`forked_from`). §2 already clears search vectors if a head ever sets `E2eePrivate`.
