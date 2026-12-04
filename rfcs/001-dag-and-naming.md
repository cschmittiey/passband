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

### 2.3 Message vs. Board Post Unification
Both fast chat messages and rich board posts are Layer 1 `Node`s:
- `NodeKind::Message`: body (CommonMark + GFM + Reddit markdown subset), optional `quotes: Vec<PartialQuote>` (referencing `NodeId` + UTF-8 byte span for Telegram-style partial quotes), optional `attachments: Vec<BlobRef>`, optional `emote_refs`.
- `NodeKind::Post`: everything in `Message`, plus `title: String`, `tags: Vec<String>`, optional `summary: Option<String>`, and optional `source_commits: Vec<NodeId>` (when crystallized from a chat tangent).
- `NodeKind::Crystallize`: links a carved topic or set of `NodeId`s to a newly published `Post` node (or updated living doc) with verifiable provenance citations back into the DAG.

### 2.4 Strict Parenting Rules
- **`parents` non-empty:** Attaches to exactly those parents. Multiple parents constitute a **merge** (no separate merge verb). Parents may span multiple topics.
- **`parents` empty AND topic has no active frontier:** Valid **root** commit (creating a new top-level room/board or starting a fresh root after a topic's run was moved away).
- **`parents` empty AND topic already has a frontier:** **Rejected** (`RefusalCode::EmptyParentsOnNonEmptyTopic`). Clients must explicitly name the frontier tip(s) they attach to so concurrent writes never lose causal shape.

## 3. Layer 2: Single-Home Partition & Naming Operations

Every node in a space belongs to **exactly one** `Topic` (its *home*). Topics partition nodes and never partially overlap.

### 3.1 Topic State
Each `Topic` within a `Space` stores:
- `topic_id: TopicId` (stable UUIDv7 — survives renames so URLs, subscriptions, and colors never break)
- `slug: String` (human-readable name, e.g. `general`, `nix-flake-debug`)
- `default_lens: LensKind` (`Stream` | `TopicStream` | `Board` | `Custom(LensId)`)
- `origins: HashSet<NodeId>` (roots where this topic begins in the shared DAG)
- `leaves: HashSet<NodeId>` (current frontier nodes with no in-topic children)
- `original_origin: NodeId` (immutable color/identity anchor even after later moves)

Two space-level auxiliary tables complete Layer 2:
- `merge_homes: HashMap<NodeId, NodeId>` — sparse map recording, for any multi-parent node answering parents in >1 topic, **which parent** (not which topic!) the node continues. Because parent edges are immutable, renames/dissolutions never require rewriting merge homes.
- `move_ledger: Vec<MoveEntry>` — at most one active entry per moved run `{ run_root, from_topic, to_topic, from_seat, to_seat, node_ids, actor, moved_at_ms }`, recording provenance so clients can render departures as a stub, inline, or hidden per user preference.

### 3.2 Ownership Derivation (Single Source of Truth)
Ownership MUST be derived by a single pure topological pass (`passband_dag::ownership::resolve`) invoked identically by reads, previews, carves, and startup invariant checks:
1. Any node listed in topic `T`'s `origins` has home `T`.
2. Any non-origin node whose parents all have home `T` has home `T`.
3. Any non-origin node whose parents span multiple topics takes the home of `merge_homes[node_id]`.

**Connectivity Invariant:** Every non-origin node owned by `T` has at least one parent owned by `T`.

### 3.3 The Six Naming & Authoring Operations

| Op | Mutates Layer 1? | Semantics |
| --- | --- | --- |
| `Post` | Yes (1 node) | Appends signed `Node`, verifies connectivity, updates topic frontier (`leaves`), records `merge_homes` if parents span >1 topic. |
| `Preview` | No (read-only) | Runs the exact carve solver for `tops: Vec<NodeId>` and returns either the exact `CarvePlan` (`home`, `run_root`, `nodes`) or a typed `RefusalCode`. |
| `Name` | No (refs only) | Carves the run defined by `tops` into a brand-new `Topic`, transfers the carved leaf frontier, writes a move-ledger entry. **Never consumes an entire topic** (returns `RefusalCode::WholeTopic` so the client can offer `Rename` instead). |
| `Move` | No (refs only) | Relocates the carved run into an existing destination `Topic` (adding `run_root` as an origin if needed, or rejoining by inheritance if moving back where it hung off — keeping `Move` + reverse-`Move` strictly lossless). If the run is everything the source holds, consumes and deletes the empty source topic. |
| `Rename` | No (refs only) | Updates `slug` on `TopicId`. Takes no `tops`, structurally unable to alter topic extent. |
| `Unname` | No (refs only) | Dissolves a non-root topic back into the home(s) its origins' parents belong to (one destination per run, reseating each destination's frontier). Refuses topics with a parentless root (`RefusalCode::TopLevelTopic`). |

### 3.4 Carve Selection Rules
Given `tops`, the carve solver computes the carved set from the single-home partition under two mandatory properties:
1. **Containment:** Only nodes owned by the tips' shared home topic `H` are eligible. Walks stop at any node owned by another topic.
2. **Descendant-Closure:** A node belongs to the carve iff **every** reply owned by `H` that descends from it also belongs to the carve. If any requested `top` drops out during closure, the op is refused with `RefusalCode::StrandedReply`.

### 3.5 Typed Refusal Codes
Wire errors for actionable refusals carry stable enum codes (never parsed from prose):
- `WholeTopic { topic_id }`
- `StrandedReply { topic_id, node_id }`
- `DisconnectedRun`
- `UnattachedReply { suggested_topic: Option<TopicId> }`
- `EmptyParentsOnNonEmptyTopic { topic_id }`
- `TopLevelTopic { topic_id }`
- `DuplicateSlug { slug }`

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

### 4.2 Raw Linear Read Completeness
A client that ignores all naming, graph geometry, and custom lenses and reads a topic as a flat topological stream MUST still display every message in causal order (parents before children) without missing content.

## 5. Conformance Requirements

Implementations MUST pass all checks in `crates/passband-conformance`:
- **`REQ-DAG-01` Single-home partition:** Every reachable node has exactly one home; no node is owned by zero or >1 topics.
- **`REQ-DAG-02` Connectivity:** Every non-origin node owned by `T` has at least one parent owned by `T`.
- **`REQ-DAG-03` Frontier exactness:** `T.leaves` equals the exact set of nodes owned by `T` with zero children owned by `T`.
- **`REQ-DAG-04` Merge-home stability:** Every multi-parent node whose parents lie in >1 topic has a valid `merge_homes` entry pointing to one of its actual parents.
- **`REQ-DAG-05` Exhaustive op-sequence sweep:** Bounded BFS/DFS op-sequence fuzzer over `{Post, Name, Move, Rename, Unname}` verifies `REQ-DAG-01..04` after every single step up to depth 6 in CI (depth 5 on every PR).
- **`REQ-DAG-06` Reversibility:** `Name` followed immediately by `Unname`, and `Move` followed by reverse `Move`, restore identical ownership partitions and leave zero stale ledger entries.
- **`REQ-DAG-07` Preview parity:** `Preview(tops)` MUST agree 100% with the carved node set and refusal code produced by `Name(tops)` on the same graph state.
