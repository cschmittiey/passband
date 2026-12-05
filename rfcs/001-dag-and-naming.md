# RFC 001: Conversation DAG, Naming Layer, and Views

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 002 (Author Signatures)

## 1. Mental Model: Three Layers

Passband adopts and extends the three-layer conversation architecture proven by `mux`, replacing bare-Git storage with PostgreSQL (hub-side) and SQLite (client-side) while preserving exact content-addressed Merkle DAG semantics.

1. **Layer 1 — Authored Graph (Immutable Ground Truth):** Content-addressed, author-signed `Node` objects linked by `parents: Vec<NodeId>`. A node is never mutated in place. Edits and retractions are explicit append-only superseding nodes referencing the target `NodeId`.
2. **Layer 2 — Mutable Names & Moves (Topics / Rooms / Threads):** Named partitions (`Topic`) over the immutable DAG, maintained via origin sets, leaf frontiers, merge-home records, and a single space-wide move ledger. Naming, carving, moving, renaming, and dissolving are zero-mutation ref operations over Layer 1 and are fully reversible.
3. **Layer 3 — Derived Views & Lenses (Disposable Interpretations):** Stream view, Zulip-style Topic-Stream, Reddit/Usenet Board view, rhythm-based liveness, catch-up digests, and thread-to-board crystallizations. **Invariant:** Views propose; authoring records. Nothing inferred in Layer 3 may alter Layer 1.

## 2. Layer 1: Immutable DAG Nodes

### 2.1 Node Identity (`NodeId`)
Every node is canonically encoded in deterministic CBOR (RFC 8949 §4.2) and addressed by its 32-byte BLAKE3 digest:

```rust
pub struct NodeId(pub [u8; 32]);
```

Changing any byte of a node (parents, body, author, timestamp, attachments, metadata) yields a different `NodeId`.

**Exact preimage.** `NodeId = BLAKE3(canonical_cbor(node_without_signature))`, where `node_without_signature` is the `Node` map with the `signature` entry *absent* (not zeroed, not empty). The author signature covers this same digest under the `passband:v1:node` context (§2.2, RFC 002 §2.4). A `NodeId` therefore commits to content, not to signature bytes: any valid author signature over it is equivalent, and implementations keep the first bytes they saw. Verifiers MUST use the single validation rule pinned in RFC 002 §2.4, so every implementation agrees on whether a given signature is valid.

**Strict decoding.** Implementations MUST reject non-canonical encodings (unsorted or duplicate map keys, non-shortest integers or lengths, indefinite-length items) with a typed decode error rather than normalizing them. They MUST store and relay the exact bytes they received and MUST NOT re-encode a decoded node: re-encoding would silently drop fields a newer protocol version added and change the `NodeId`. `REQ-WIRE-01` and `REQ-WIRE-02` (RFC 003 §6) pin this with golden vectors.

### 2.2 Node Structure

```rust
pub struct Node {
    pub version: u16,               // Protocol version = 1
    pub space_id: SpaceId,          // Community or DM/Private-Group cryptographic root
    pub parents: Vec<NodeId>,       // 0 = root; 1 = reply; >=2 = merge
    pub author: PrincipalId,        // Human or Agent cryptographic identity
    pub authored_at_ms: i64,        // Client-asserted UTC unix millis
    pub kind: NodeKind,             // Message | Post | Edit | Redact | Reaction | Proposal | Governance | Crystallize
    pub payload: NodePayload,       // Plaintext (signed public) OR E2EE CiphertextEnvelope (RFC 002)
    pub client_nonce: [u8; 16],     // Idempotency & submit correlation key
    pub signature: Signature,       // Author signature over BLAKE3(canonical_cbor_without_sig)
}
```

The node does not yet say which of the author's device keys produced `signature`; see OQ-DAG-4.

### 2.3 Message vs. Board Post Unification
Both fast chat messages and rich board posts are Layer 1 `Node`s:
- `NodeKind::Message`: body (CommonMark + GFM + Reddit markdown subset), optional `quotes: Vec<PartialQuote>` (referencing `NodeId` + UTF-8 byte span for Telegram-style partial quotes), optional `attachments: Vec<BlobRef>`, optional `emote_refs`.
- `NodeKind::Post`: everything in `Message`, plus `title: String`, `tags: Vec<String>`, optional `summary: Option<String>`, and optional `source_commits: Vec<NodeId>` (when crystallized from a chat tangent).
- `NodeKind::Crystallize`: links a carved topic or set of `NodeId`s to a newly published `Post` node (or updated living doc) with verifiable provenance citations back into the DAG.
- `NodeKind::Proposal` is defined in RFC 005 §4 and `NodeKind::Governance` in RFC 002 §4. The payloads and DAG placement of `Edit`, `Redact`, and `Reaction` are not yet specified (OQ-DAG-2, OQ-DAG-3).

### 2.4 Strict Parenting Rules
- **`parents` non-empty:** Attaches to exactly those parents. Multiple parents constitute a **merge** (no separate merge verb). Parents may span multiple topics.
- **`parents` empty AND topic has no active frontier:** Valid **root** commit (creating a new top-level room/board, or starting a fresh root in a top-level topic whose runs were all moved away; see `Move` in §3.3).
- **`parents` empty AND topic already has a frontier:** **Rejected** (`RefusalCode::EmptyParentsOnNonEmptyTopic`). Clients must explicitly name the frontier tip(s) they attach to so concurrent writes never lose causal shape.

**Target topic.** The node itself carries no topic, so every `Post` request names a `target_topic` next to the signed node (a Layer 2 request field, not part of the node or its `NodeId`). It is required for roots and is how the rules above find "the topic". For a root that opens a new top-level topic, the target is `NewTopic { slug, default_lens }` instead of an existing `TopicId` (the only way to create a top-level topic; `Name` creates carved ones). For a reply whose parents share one home, `target_topic` MUST equal that home; otherwise the Hub refuses with `UnattachedReply { suggested_topic }`. For a reply whose parents span topics, the Hub records `merge_homes[node]` = the first parent, in `parents` order, that `target_topic` owns, and refuses with `UnattachedReply` if it owns none.

### 2.5 Admission Rules
Hubs MUST enforce these at submit time on every node they can read (in E2EE spaces the Hub sees only ciphertext; see RFC 002 OQ-CRY-5). Clients and Mirrors MUST enforce rules 1–4 on everything they store.
1. `parents` entries are distinct, with at most `MAX_PARENTS` entries (proposed: 16).
2. Every parent belongs to the node's `space_id`, or to one of its fork ancestors (RFC 002 §4).
3. Every parent is already known. Hubs refuse unknown parents (`UnknownNode`). Mirrors and clients syncing out of order MAY buffer a node until its parents arrive, but MUST NOT insert it first.
4. The encoded node is at most `MAX_NODE_BYTES` (proposed: 64 KiB). Longer content goes to blobs (RFC 003 §4).
5. `authored_at_ms` lies in `[0, hub_now_ms + MAX_FUTURE_SKEW_MS]` (proposed skew: 5 minutes); otherwise the Hub refuses with `ClockSkew`. Old timestamps stay valid (imports, Mirror replication). An unbounded value would also overflow the Hub's `TIMESTAMPTZ` column (RFC 003 §3.1).

The constants are pinned in `passband-proto` so every implementation agrees on them.

## 3. Layer 2: Single-Home Partition & Naming Operations

Every node in a space belongs to **exactly one** `Topic` (its *home*). Topics partition nodes and never partially overlap.

### 3.1 Topic State
Each `Topic` within a `Space` stores:
- `topic_id: TopicId` (stable UUIDv7 — survives renames so URLs, subscriptions, and colors never break)
- `slug: String` (human-readable name, e.g. `general`, `nix-flake-debug`)
- `default_lens: LensKind` (`Stream` | `TopicStream` | `Board` | `Custom(LensId)`)
- `origins: BTreeSet<NodeId>` (roots where this topic begins in the shared DAG)
- `leaves: BTreeSet<NodeId>` (current frontier nodes with no in-topic children)
- `original_origin: NodeId` (immutable color/identity anchor even after later moves; a topic is *top-level* iff its `original_origin` is a parentless root, which stays true after its runs move away)

Two space-level auxiliary tables complete Layer 2:
- `merge_homes: BTreeMap<NodeId, NodeId>` — sparse map recording, for any multi-parent node answering parents in >1 topic, **which parent** (not which topic!) the node continues. Because parent edges are immutable, renames/dissolutions never require rewriting merge homes.
- `move_ledger: Vec<MoveEntry>` — at most one active entry per moved run `{ run_root, from_topic, to_topic, from_seat, to_seat, node_ids, actor, moved_at_ms }`, recording provenance so clients can render departures as a stub, inline, or hidden per user preference.

Sets and maps are ordered (`BTree*`) so iteration, hashing, and canonical CBOR encoding are deterministic across implementations, matching `passband-dag`.

### 3.2 Ownership Derivation (Single Source of Truth)
Ownership MUST be derived by a single pure topological pass (`passband_dag::ownership::resolve`) invoked identically by reads, previews, carves, and startup invariant checks:
1. Any node listed in topic `T`'s `origins` has home `T`.
2. Any non-origin node whose parents all have home `T` has home `T`.
3. Any non-origin node whose parents span multiple topics takes the home of `merge_homes[node_id]`.

**Connectivity Invariant:** Every non-origin node owned by `T` has at least one parent owned by `T`.

### 3.3 The Six Naming & Authoring Operations

| Op | Mutates Layer 1? | Semantics |
| --- | --- | --- |
| `Post` | Yes (1 node) | Appends signed `Node` into `target_topic` (§2.4), enforces §2.5, verifies connectivity, updates topic frontier (`leaves`), records `merge_homes` if parents span >1 topic. |
| `Preview` | No (read-only) | Runs the exact carve solver for `tops: Vec<NodeId>` and returns either the exact `CarvePlan` (`home`, `run_root`, `nodes`) or a typed `RefusalCode`. |
| `Name` | No (refs only) | Carves the run defined by `tops` into a brand-new `Topic`, transfers the carved leaf frontier, writes a move-ledger entry. **Never consumes an entire topic** (returns `RefusalCode::WholeTopic` so the client can offer `Rename` instead). |
| `Move` | No (refs only) | Relocates the carved run into an existing destination `Topic` (adding `run_root` as an origin if needed, or rejoining by inheritance if moving back where it hung off — keeping `Move` + reverse-`Move` strictly lossless). If the run is everything a *carved* source topic holds, consumes and deletes it. An emptied *top-level* topic is never deleted: it keeps its `TopicId`, slug, and subscriptions with empty `origins`/`leaves`, and accepts a fresh root (§2.4). |
| `Rename` | No (refs only) | Updates `slug` on `TopicId`. Takes no `tops`, structurally unable to alter topic extent. |
| `Unname` | No (refs only) | Dissolves a non-root topic back into the home(s) its origins' parents belong to (one destination per run, reseating each destination's frontier). Refuses topics with a parentless root (`RefusalCode::TopLevelTopic`). |

### 3.4 Carve Selection Rules
Given `tops`, the carve solver computes the carved set from the single-home partition under two mandatory properties:
1. **Containment:** Only nodes owned by the tips' shared home topic `H` are eligible. Walks stop at any node owned by another topic.
2. **Descendant-Closure:** A node belongs to the carve iff **every** reply owned by `H` that descends from it also belongs to the carve. If any requested `top` drops out during closure, the op is refused with `RefusalCode::StrandedReply`.

### 3.5 Typed Refusal Codes
Wire errors for actionable refusals carry stable enum codes (never parsed from prose). A refused operation MUST leave Layer 1 and Layer 2 state byte-identical (`REQ-DAG-08`).
- `WholeTopic { topic_id }`: the carve would take every node `topic_id` owns; the client should offer `Rename`.
- `StrandedReply { topic_id, node_id }`: a requested top dropped out during descendant-closure because `node_id`, an in-topic reply below it, is outside the carve.
- `DisconnectedRun`: the closure of `tops` does not form one run with a single `run_root` (for example, tops on sibling branches).
- `UnattachedReply { suggested_topic: Option<TopicId> }`: a `Post` named a `target_topic` that owns none of the node's parents (§2.4). `suggested_topic` is the parents' home when they share exactly one.
- `EmptyParentsOnNonEmptyTopic { topic_id }`: see §2.4.
- `TopLevelTopic { topic_id }`: `Unname` on a top-level topic (§3.1).
- `DuplicateSlug { slug }`: another topic in the Space holds an equal slug under the comparison rule (OQ-DAG-6).
- `UnknownNode { node_id }` *(added)*: a `tops` entry or parent is not in the Space's DAG.
- `UnknownTopic { topic_id }` *(added)*: a `target_topic`, `Move` destination, or `Rename`/`Unname` subject does not exist.
- `TopsSpanTopics` *(added)*: the `tops` are owned by more than one topic, so there is no shared home `H` (§3.4).
- `EmptyTops` *(added)*: `Preview`, `Name`, or `Move` was called with no `tops`.
- `ClockSkew { hub_now_ms: i64 }` *(added)*: `authored_at_ms` is outside the window in §2.5.

Refusals outside the naming layer are defined with their RFCs: `NonceReuse` (RFC 003 §2.3), and `PermissionDenied` plus the Proposal status codes (RFC 005 §6).

## 4. Layer 3: Rhythm-Based Liveness & Derived Views

### 4.1 Scale-Free Liveness Inputs
Servers MUST transmit **raw rhythm inputs**, never pre-baked decay scores (which go stale in transit):
```rust
pub struct TopicRhythm {
    pub last_authored_ms: i64,
    pub median_gap_ms: i64,
    pub gap_count: u32,
    pub log_gap_histogram: Option<Vec<(u8, u32)>>, // 60 sparse log buckets (~25% res), optional upgrade
}
```
Clients compute liveness relative to the topic's own historical pace:
- Below `MIN_EVIDENCE_GAPS` (default `5`), a young topic reads as fully alive.
- Mildly quiet topics fade in place without shifting layout order.
- Deeply quiet topics fold into an expandable section (or Community Map graveyard).
- **Invariant:** The system NEVER auto-dissolves a named topic.

The `log_gap_histogram` buckets MUST be pinned in `passband-proto` (base unit, ratio, and an overflow bucket) before clients depend on them. At ~25% resolution, 60 buckets span only a ×652,530 range: about 11 minutes from a 1 ms base, or about 7.6 days from a 1 s base. So the base has to suit chat-to-board gap lengths, and the last bucket must absorb every longer gap. `median_gap_ms` MUST state its window (all gaps, or the last N). Hubs SHOULD compute rhythm from hub-sequenced receipt time, or `min(authored_at_ms, receipt)`: `authored_at_ms` is client-asserted, and a skewed or malicious clock could otherwise keep a topic looking alive.

### 4.2 Raw Linear Read Completeness
A client that ignores all naming, graph geometry, and custom lenses and reads a topic as a flat topological stream MUST still display every message in causal order (parents before children) without missing content.

## 5. Conformance Requirements

Implementations MUST pass all checks in `crates/passband-conformance`:

> r[req-dag-01]
> - **`REQ-DAG-01` Single-home partition:** Every reachable node has exactly one home; no node is owned by zero or >1 topics.

> r[req-dag-02]
> - **`REQ-DAG-02` Connectivity:** Every non-origin node owned by `T` has at least one parent owned by `T`.

> r[req-dag-03]
> - **`REQ-DAG-03` Frontier exactness:** `T.leaves` equals the exact set of nodes owned by `T` with zero children owned by `T`.

> r[req-dag-04]
> - **`REQ-DAG-04` Merge-home stability:** Every multi-parent node whose parents lie in >1 topic has a valid `merge_homes` entry pointing to one of its actual parents.

> r[req-dag-05]
> - **`REQ-DAG-05` Exhaustive op-sequence sweep:** Bounded BFS/DFS op-sequence fuzzer over `{Post, Name, Move, Rename, Unname}` verifies `REQ-DAG-01..04` after every single step, and `REQ-DAG-06..08` at every step where they apply, to depth 5 on every PR and depth 6 nightly (RFC 007 §4; matches `.github/workflows/ci.yml`).

> r[req-dag-06]
> - **`REQ-DAG-06` Reversibility:** `Name` followed immediately by `Unname`, and `Move` followed by reverse `Move`, restore identical ownership partitions and leave zero stale ledger entries.

> r[req-dag-07]
> - **`REQ-DAG-07` Preview parity:** `Preview(tops)` MUST agree 100% with the carved node set and refusal code produced by `Name(tops)` on the same graph state.

> r[req-dag-08]
> - **`REQ-DAG-08` Refusal atomicity:** Every refused operation leaves Layer 1 and Layer 2 state byte-identical (already an acceptance criterion of M1-03).

> r[req-dag-09]
> - **`REQ-DAG-09` Admission rules:** Each violation of §2.5 is refused with its typed code, and a node is never stored before its parents.

## 6. Open Questions

- **OQ-DAG-1 Carves that split a node's parents.** With `R←P`, `R←Q`, `P←Z`, and `N` with `parents = [P, Q]` (all in topic `T`), `Name(tops=[N])` carves `{Q, N}`: `P` stays because its reply `Z` stays. Afterwards `N`'s parents live in two topics, but `N` has no `merge_homes` entry (it was a same-topic merge when posted), so rule 3 of §3.2 cannot resolve it and `REQ-DAG-04` fails. *Recommendation:* `Name`/`Move` record `merge_homes[N]` = its in-run parent for every carved non-origin node whose parents end up split. The entry names a parent, so it stays valid under later renames and dissolutions. The alternative is to refuse such carves. The nightly depth-6 sweep reaches this shape from an empty graph (five `Post`s, then `Name`), so M1-02 needs the answer.
  - **Second case, outside the run** (as `mux`'s `carve.go` handles it): an origin of *another* carved topic is split too when a carve takes one of its parents. With `R←B`, `R←X`, `B←Y`, and `O` with `parents = [R, B]` (all in `H`), `Name(tops=[O])` makes `O` the origin of a new topic `V` (`B` stays because `Y` stays). A later `Name(tops=[Y])` carves `{B, Y}` into `U`, so `O`'s parents now sit in `H` and `U`. `O` keeps home `V` by rule 1, but `REQ-DAG-04` as written still requires an entry, and `Unname(V)` needs one destination for `O`'s run. `mux` records `merge_homes[O] = parents[0]` at carve time for such origins; *recommendation:* do the same, so `Unname(V)` dissolves into `home(merge_homes[O])`. This shape takes seven operations from an empty graph (five `Post`s and two carves), one more than the nightly sweep's depth, so the sweep will not find it on its own.
- **OQ-DAG-2 Where annotations attach.** If `Edit`, `Redact`, and `Reaction` attach through `parents`, every reaction becomes a frontier leaf, gets swept into carves by descendant-closure, and forces replies to name reaction tips. *Recommendation:* annotation kinds carry `target: NodeId`, ride with their target's home, never appear in `leaves`, and move with their target. Also open: who may edit, and how views pick the current revision.
- **OQ-DAG-3 Removal versus content addressing.** A `Redact` node cannot remove bytes that Mirrors already hold, and the `NodeId` needs those bytes to verify. Legal takedowns (DMCA, CSAM, GDPR erasure) need a way to purge payload bytes without breaking `NodeId`s or signatures. *Recommendation:* the node commits to `payload_digest = BLAKE3(payload)` and the payload travels beside it, so payloads can be purged while the DAG, ownership, and signatures stay verifiable (similar in spirit to Matrix's redaction algorithm). This also allows header-first sync on 1 Mbps links. It changes the wire format, so decide before M1-01 commits golden vectors.
- **OQ-DAG-4 Which device signed.** `Node` does not identify the signing device key, so verifiers must try every certified key of the author, and device revocation (RFC 002 OQ-CRY-1) cannot target the nodes a lost device signed. Options: a 32-byte `DeviceCert` digest (+32 incompressible bytes per node), or a per-principal `device_seq: u32` assigned in the `DeviceCert` (1–5 bytes). *Recommendation:* `device_seq`, given the 1 Mbps budget (RFC 003 §6). Wire-affecting.
- **OQ-DAG-5 CBOR map keys.** Text field names cost bytes on every node: the nine `Node` keys take 83 bytes as text versus 9 as small integers, and the 74-byte difference is about 43% of the ~172-byte per-node estimate in RFC 003 §6. zstd hides this inside batches, but not in single live frames. *Recommendation:* small unsigned-integer map keys (COSE/CWT style), with the field table pinned in this RFC. Wire-affecting.
- **OQ-DAG-6 Slug comparison.** RFC 003's `UNIQUE (space_id, slug)` is byte-exact, so `General`, `general`, and `gеneral` (with a Cyrillic `е`) are three different topics. Options: ASCII-only `[a-z0-9-]{1,64}`, or Unicode slugs enforced and compared with the PRECIS UsernameCaseMapped profile (RFC 8265) plus a UTS #39 confusable-skeleton check. Either way, the Hub indexes a normalized `slug_key`, not the display slug.
- **OQ-DAG-7 Verifiable Layer 2.** `Name`, `Move`, `Rename`, and `Unname` are authenticated requests, not signed records. So Mirrors (RFC 003 §1.2) must trust the Active Hub's Layer 2 snapshots, and a rogue Hub could fabricate moves under any `actor`. *Recommendation:* actor-signed `NamingOp` records appended to the space event log, which Mirrors and clients replay through `passband_dag`. `resolve` being pure already makes replay possible, and E2EE spaces need client-side Layer 2 anyway (RFC 002 OQ-CRY-5).
