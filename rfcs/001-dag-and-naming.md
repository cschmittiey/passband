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

**Sets.** A set-typed field (written `BTreeSet<T>` in these RFCs, such as `Topic.origins` and `Topic.leaves` in §3.1, or `CapabilityGrant.capabilities` in RFC 002 §2.5) encodes as a definite-length array whose elements are strictly ascending in `T`'s order, with no duplicates. Deterministic CBOR alone does not constrain array order, so this is a schema rule: an out-of-order or repeated element is a typed decode error (unsorted set, duplicate set element), never a set to re-sort or de-duplicate. Map-typed fields (`BTreeMap<K, V>`) need no extra rule, because the unsorted- and duplicate-key checks above already cover their keys.

### 2.2 Node Structure & Integer CBOR Map Keys (Resolves OQ-DAG-3, OQ-DAG-4, OQ-DAG-5)

To fit within the 1 Mbps link budget (RFC 003 §6) and allow legal payload purging (DMCA, CSAM, GDPR erasure) without invalidating `NodeId`s or downstream Merkle proofs, every Layer 1 `Node` is split into a signed **envelope** (`Node`) and a detached **payload** (`WireNode { envelope, payload: Option<Bytes> }`).

All canonical CBOR maps in the wire format use **small unsigned integer keys** (COSE/CWT style, saving ~74 bytes per node over text field names). The pinned key table for `Node`:

| CBOR Key | Rust Field | Type | Notes |
| --- | --- | --- | --- |
| `0` | `version` | `u16` | Protocol version = `1` |
| `1` | `space_id` | `SpaceId` (`bstr(32)`) | Cryptographic root (`[0u8; 32]` sentinel ONLY for Space genesis; RFC 002 §4) |
| `2` | `parents` | `Vec<NodeId>` | `0` = root or detached annotation; `1` = reply; `>=2` = merge |
| `3` | `author` | `PrincipalId` (`bstr(32)`) | Human or Agent cryptographic identity |
| `4` | `device_seq` | `u32` | Per-principal monotonic device index from the author's `DeviceCert` (RFC 002 §2.1) |
| `5` | `authored_at_ms` | `i64` | Client-asserted UTC unix millis |
| `6` | `kind` | `u16` (`NodeKind`) | `0=Message`, `1=Post`, `2=Edit`, `3=Redact`, `4=Reaction`, `5=Proposal`, `6=Governance`, `7=Crystallize`, `8=ProposalDecision`, `9=Vote`, `10=SystemEvent` |
| `7` | `target` | `Option<NodeId>` | Required and non-empty ONLY for annotation kinds (`Edit`, `Redact`, `Reaction`, `Vote`); absent otherwise |
| `8` | `payload_digest` | `[u8; 32]` | `BLAKE3("passband:v1:payload" \|\| canonical_cbor(payload))` |
| `9` | `payload_len` | `u32` | Exact byte length of `canonical_cbor(payload)` |
| `10` | `client_nonce` | `[u8; 16]` | Idempotency & submit correlation key |
| `11` | `signature` | `Signature` | Absent when computing `NodeId` and signature preimage (§2.1) |

```rust
pub struct Node {
    pub version: u16,
    pub space_id: SpaceId,
    pub parents: Vec<NodeId>,
    pub author: PrincipalId,
    pub device_seq: u32,
    pub authored_at_ms: i64,
    pub kind: NodeKind,
    pub target: Option<NodeId>,
    pub payload_digest: [u8; 32],
    pub payload_len: u32,
    pub client_nonce: [u8; 16],
    pub signature: Signature,
}

pub struct WireNode {
    pub envelope: Node,
    pub payload: Option<Vec<u8>>, // Canonical CBOR of NodePayload; None when purged or header-only sync
}
```

- **Payload separation & purging:** When `payload` is present, verifiers MUST check `payload.len() == envelope.payload_len` and `BLAKE3("passband:v1:payload" || payload) == envelope.payload_digest`. When a Hub or Mirror purges a payload (for legal takedown or retention policy), it deletes the payload bytes and serves `payload: None` while keeping `envelope` intact so `NodeId`, `signature`, parent edges, and Layer 2 topic ownership remain 100% verifiable (`REQ-DAG-12`).
- **Device attribution:** `device_seq` identifies the exact `DeviceCert` under `author`'s key log (RFC 002 §2.1) in 1–5 bytes on the wire, enabling O(1) signature lookup and targeted device revocation.
- **Debugging helper:** `passband-proto` MUST expose a human-readable diagnostic formatter mapping integer CBOR keys to field names for logs and CLI tools.

### 2.3 Message, Board Post, and Annotation Unification (Resolves OQ-DAG-2)
Both fast chat messages and rich board posts are Layer 1 `Node`s:
- `NodeKind::Message`: body (CommonMark + GFM + Reddit markdown subset), optional `quotes: Vec<PartialQuote>` (referencing `NodeId` + UTF-8 byte span for Telegram-style partial quotes), optional `cross_posts: Vec<CrossPostRef>` (RFC 008 §3.2), optional `attachments: Vec<BlobRef>`, optional `emote_refs`.
- `NodeKind::Post`: everything in `Message`, plus `title: String`, `tags: Vec<String>`, optional `summary: Option<String>`, and optional `source_commits: Vec<NodeId>` (when crystallized from a chat tangent).
- `NodeKind::Crystallize`: links a carved topic or set of `NodeId`s to a newly published `Post` node (or updated living doc) with verifiable provenance citations back into the DAG.
- `NodeKind::Proposal` and `NodeKind::ProposalDecision` are defined in RFC 005 §4, and `NodeKind::Governance` in RFC 002 §4.
- `NodeKind::SystemEvent` (`10`): First-class replyable room lifecycle events — member `Joined` / `Left`, `Kicked` / `Banned` / `Muted`, `CapabilityChanged`, `ModRemoved` (message removed by a mod or labeler with reason), `HistoryRequested` (in E2EE spaces), `VoiceStarted` / `VoiceEnded`, and `TopicEvent` (carved/moved/renamed/crystallized notices). Because every `SystemEvent` is a normal Layer 1 `Node` with a `NodeId` and `parents` (never an out-of-band inert banner!), users can reply to it, quote it, react to it, and include it in carves just like any chat message (`REQ-DAG-14`). Authored by the initiating principal (e.g. joining member, moderator, host starting voice, or Hub identity where applicable).
- **Detached annotations (`Edit`, `Redact`, `Reaction`, `Vote`):** Annotation kinds MUST have `parents = []` and MUST set `target = Some(target_node_id)` referencing an existing non-annotation node in the same Space (or fork ancestor). Annotations MUST NOT appear in `topic.origins`, `topic.leaves`, or `merge_homes`, and MUST NOT block or be stranded by carves. Instead, every annotation automatically rides with its `target`'s home topic and moves whenever `target` moves (`REQ-DAG-11`):
  - `Edit`: carries superseding `Message`/`Post` payload fields. Only the original `target.author` may submit a valid `Edit`; views render the latest valid `Edit` ordered by Hub `seq` (tie-break: `authored_at_ms`, then `NodeId`).
  - `Redact`: marks `target` as retracted with an optional `reason`. Valid when signed by `target.author` OR a principal holding `Capability::Moderate` in `target`'s topic/space; Hubs SHOULD purge `target`'s detached payload bytes on valid redaction in public spaces.
  - `Reaction`: carries `{ emote_ref, placement: Option<StickerPlacement>, remove: bool }` toggling a tapback reaction (any Unicode emoji or custom reacji, RFC 004 §4.4) or optional peel-and-stick bubble sticker placement (`x_bp`, `y_bp`, `scale_bp`, `rot_deg` in integer basis points — no floats in signed CBOR) on `target`. Latest state per `(author, target, emote_ref)` wins.
  - `Vote`: targets a `NodeKind::Proposal` node (`Poll` or temperature-check on any Proposal, RFC 005 §4.3) and carries `{ choices: Vec<u16>, abstain: bool }`. One ballot per `PrincipalId` per Proposal (latest valid `Vote` before `closes_at_ms` wins if mutable).

### 2.4 Strict Parenting Rules
- **`parents` non-empty:** Attaches to exactly those parents. Multiple parents constitute a **merge** (no separate merge verb). Parents may span multiple topics.
- **`parents` empty AND topic has no active frontier:** Valid **root** commit (creating a new top-level room/board, or starting a fresh root in a top-level topic whose runs were all moved away; see `Move` in §3.3).
- **`parents` empty AND topic already has a frontier:** **Rejected** (`RefusalCode::EmptyParentsOnNonEmptyTopic`). Clients must explicitly name the frontier tip(s) they attach to so concurrent writes never lose causal shape.

**Target topic.** The node itself carries no topic, so every `Post` request names a `target_topic` next to the signed node (a Layer 2 request field, not part of the node or its `NodeId`). It is required for roots and is how the rules above find "the topic". For a root that opens a new top-level topic, the target is `NewTopic { slug, default_lens }` instead of an existing `TopicId` (the only way to create a top-level topic; `Name` creates carved ones and is refused if the carve's run root is parentless). For a reply whose parents share one home, `target_topic` MUST equal that home; otherwise the Hub refuses with `UnattachedReply { suggested_topic }`. For a reply whose parents span topics, the Hub records `merge_homes[node]` = the first parent, in `parents` order, that `target_topic` owns, and refuses with `UnattachedReply` if it owns none.

**Opening a topic on a live session.** No `Frame` carries `target_topic` yet (#69), so v1 clients open a top-level topic with two existing frames on one session: the signed `CreateTopic` as a `NamingOp`, then the root as a `Node`.
- The Hub MUST hold the `CreateTopic` without a reply and judge both when the root arrives. It holds at most one per session, and a later one replaces it. One whose root never arrives is dropped with the session and never applied.
- The `CreateTopic` MUST name that root and carry its author's signature. The author needs `Post`, which covers both objects; a `CreateTopic` that belongs to a root does not need `NameTopic`.
- Whoever replays the log applies the same rule: clients, Mirrors, and a Hub taking history back from client copies (RFC 003 §1.4). `Post` covers a `CreateTopic` only when its actor wrote the root, the root is parentless and has no home in another topic yet, and the op has no `proposal_ref`. Any other `CreateTopic` needs `NameTopic`, so `Post` alone can never take a root back out of the topic it was moved to.
- The Hub commits the root and then the `CreateTopic` in one transaction, or neither. The next root with a valid signature consumes the held `CreateTopic`, even if the Hub refuses that root.
- A client that did not learn the outcome sends both again. The root's `client_nonce` makes that idempotent.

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
- `original_origin: NodeId` (immutable color/identity anchor even after later moves; a topic is *top-level* iff its `original_origin` is a parentless root, which stays true after its runs move away). Because that predicate alone decides top-levelness, the one operation that could otherwise forge a top-level topic — `Name`, by seating a parentless run root as `original_origin` — is refused (`RefusalCode::ParentlessRoot`, §3.3), so a topic is top-level exactly when a root post opened it in `NewTopic` (§2.4).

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
| `Preview` | No (read-only) | Runs the exact carve solver for `tops: Vec<NodeId>` and returns either the exact `CarvePlan` (`home`, `run_root`, `nodes`) or a typed `RefusalCode`. Refuses a carve whose `run_root` is a parentless root (`RefusalCode::ParentlessRoot`, §3.1). |
| `Name` | No (refs only) | Carves the run defined by `tops` into a brand-new `Topic`, transfers the carved leaf frontier, writes a move-ledger entry. **Never consumes an entire topic** (returns `RefusalCode::WholeTopic` so the client can offer `Rename` instead), and **never seats a parentless root as the new topic's `original_origin`** (`RefusalCode::ParentlessRoot`: a topic created that way would be top-level by §3.1 and so permanently undissolvable by `Unname`; §2.4 reserves top-level creation to a root post into `NewTopic`). |
| `Move` | No (refs only) | Relocates the carved run into an existing destination `Topic` (adding `run_root` as an origin if needed, or rejoining by inheritance if moving back where it hung off — keeping `Move` + reverse-`Move` strictly lossless). If the run is everything a *carved* source topic holds, consumes and deletes it. An emptied *top-level* topic is never deleted: it keeps its `TopicId`, slug, and subscriptions with empty `origins`/`leaves`, and accepts a fresh root (§2.4). |
| `Rename` | No (refs only) | Updates `slug` on `TopicId`. Takes no `tops`, structurally unable to alter topic extent. |
| `Unname` | No (refs only) | Dissolves a non-root topic back into the topic(s) its runs arrived from (one destination per run, reseating each destination's frontier). A run's destination is the topic it was carved out of: for a run root that is a multi-parent merge that is its `merge_homes` anchor (§3.4), and for any other run root — including a reply `Move`d in so that it has no parent in the topic at all — it is the `from_topic` of the `move_ledger` row that seated the run in the topic being dissolved. Only when neither record exists does `Unname` fall back to the home of `parents[0]`. A run root restored to a topic that owns none of its parents is listed in that topic's `origins` again, because that is how it was seated there in the first place (§3.2 rule 1); `parents[0]` names where the node hangs off, which for a moved reply is a different topic entirely. Refuses topics with a parentless root (`RefusalCode::TopLevelTopic`). |

### 3.4 Carve Selection Rules & Split-Parent Recording (Resolves OQ-DAG-1)
Given `tops`, the carve solver computes the carved set from the single-home partition under two mandatory properties:
1. **Containment:** Only nodes owned by the tips' shared home topic `H` are eligible. Walks stop at any node owned by another topic.
2. **Descendant-Closure:** A node belongs to the carve iff **every** reply owned by `H` that descends from it also belongs to the carve. If any requested `top` drops out during closure, the op is refused with `RefusalCode::StrandedReply`.
3. **Split-Parent Recording (matching `mux` `recordSplitParents`):** When `Name` or `Move` lands a carve, any multi-parent node whose parents previously shared one home and now span two topics MUST have its `merge_homes[node]` recorded atomically with the carve (`REQ-DAG-10`):
   - **Inside the carved run (excluding `run_root`):** record `merge_homes[n]` = the first parent in `n.parents` order that sits in `n`'s post-carve home (the destination/new topic).
   - **Outside the carved run (an origin of another carved topic whose parents were both in `H` and are now split across `H` and the destination topic):** record `merge_homes[o] = o.parents[0]`. That origin keeps its own topic by rule 1 while it stays named, and dissolves deterministically into `home(merge_homes[o])` if its topic is later unnamed.
   - **Already split before the carve:** a multi-parent node whose parents *already* spanned topics keeps the `merge_homes` anchor it has; the carve MUST NOT rewrite it. That anchor is the record `Unname` reads to choose its destination, so re-deriving it from `parents` order would silently move the node to a different topic on reversal (the common case is a `merge_homes` set at `Post` time, e.g. a merge posted into topic A with `parents = [b, a]` continuing through `a`; naming that merge and then un-naming it must return it to A, not `b`). The anchor is kept only while it still names one of the node's actual parents and — for a node that is not an origin — still sits in the node's home; when a carve moves an already-split node into the other parent's topic, the anchor is re-pointed so `REQ-DAG-04` continues to hold.

### 3.5 Typed Refusal Codes
Wire errors for actionable refusals carry stable enum codes (never parsed from prose). A refused operation MUST leave Layer 1 and Layer 2 state byte-identical (`REQ-DAG-08`).
- `WholeTopic { topic_id }`: the carve would take every node `topic_id` owns; the client should offer `Rename`.
- `StrandedReply { topic_id, node_id }`: a requested top dropped out during descendant-closure because `node_id`, an in-topic reply below it, is outside the carve.
- `DisconnectedRun`: the closure of `tops` does not form one run with a single `run_root` (for example, tops on sibling branches).
- `UnattachedReply { suggested_topic: Option<TopicId> }`: a `Post` named a `target_topic` that owns none of the node's parents (§2.4). `suggested_topic` is the parents' home when they share exactly one.
- `EmptyParentsOnNonEmptyTopic { topic_id }`: see §2.4.
- `TopLevelTopic { topic_id }`: `Unname` on a top-level topic (§3.1).
- `ParentlessRoot { node_id }`: the carve's `run_root` is a topology root with no parents, so `Name` would seat it as the new topic's `original_origin` and create a topic that §3.1 calls top-level — one `Unname` can never dissolve (§3.3). Applies to `Preview` and `Name` identically (`REQ-DAG-07`); `Move` is unaffected, because relocating a parentless run is legal (§3.3). Checked after `WholeTopic`, so a carve that takes a whole topic keeps that more actionable refusal. The reason this is refused rather than made dissolvable is that §2.4 reserves top-level topic creation to a root post into `NewTopic`; a second, forgeable way to create one would have to be distinguishable from the first by something `Name` cannot fabricate, and no such marker exists in Layer 2.
- `DuplicateSlug { slug }`: another topic in the Space holds an equal slug under the comparison rule (OQ-DAG-6).
- `UnknownNode { node_id }` *(added)*: a `tops` entry or parent is not in the Space's DAG.
- `UnknownTopic { topic_id }` *(added)*: a `target_topic`, `Move` destination, or `Rename`/`Unname` subject does not exist.
- `TopsSpanTopics` *(added)*: the `tops` are owned by more than one topic, so there is no shared home `H` (§3.4).
- `EmptyTops` *(added)*: `Preview`, `Name`, or `Move` was called with no `tops`.
- `ClockSkew { hub_now_ms: i64 }` *(added)*: `authored_at_ms` is outside the window in §2.5.

Refusals outside the naming layer are defined with their RFCs: `NonceReuse` (RFC 003 §2.3), `Mls` and its sub-codes (RFC 002 §3.4.9), and `PermissionDenied` plus the Proposal status codes (RFC 005 §6).

### 3.6 Verifiable Layer 2 (`SignedNamingOp` Log — Resolves OQ-DAG-7)
To ensure Mirror Hubs never have to trust an Active Hub's Layer 2 state blindly, to let E2EE clients replay topic carving locally (RFC 002 OQ-CRY-5), and to enable cryptographic post-hoc Hub resurrection from client caches (RFC 003 §1.4), every mutating Layer 2 naming operation (`CreateTopic`, `Name`, `Move`, `Rename`, `Unname`) is an **actor-signed `SignedNamingOp` record** appended to the Space's ordered event log:

```rust
pub struct SignedNamingOp {
    pub op_id: [u8; 32],             // BLAKE3 of canonical CBOR without op_id AND signature (RFC 002 §2.5.2)
    pub space_id: SpaceId,
    pub actor: PrincipalId,          // Principal invoking the op (or approver of an executed Proposal)
    pub device_seq: u32,
    pub prev_op_id: Option<[u8; 32]>,// Optional causal hint; total order is fixed by space seq or recovery replay
    pub authored_at_ms: i64,
    pub op: NamingOpKind,            // CreateTopic | Name | Move | Rename | Unname
    pub proposal_ref: Option<NodeId>,// Set when executed via an approved Proposal (RFC 005 §4)
    pub signature: Signature,        // Signed by actor's certified device key under `passband:v1:naming-op`
}

pub enum NamingOpKind {
    CreateTopic { topic_id: TopicId, root: NodeId, slug: String, default_lens: LensKind },
    Name { topic_id: TopicId, tops: Vec<NodeId>, slug: String, default_lens: LensKind },
    Move { tops: Vec<NodeId>, dest_topic: TopicId },
    Rename { topic_id: TopicId, slug: String },
    Unname { topic_id: TopicId },
}
```

- **Pure replay & zero Hub forgery (`REQ-DAG-13`):** Because `passband_dag::ownership::resolve` and the six operations in §3.3 are 100% pure, Mirrors and clients derive Layer 2 tables (`topics`, `origins`, `leaves`, `merge_homes`, `move_ledger`) by verifying every `SignedNamingOp` signature and capability grant and replaying them in order. A rogue Active Hub cannot fabricate a `Move`, `Rename`, or `Unname` under any principal's identity.
- **Deterministic `TopicId`:** For `CreateTopic` and `Name`, the submitting actor supplies a fresh UUIDv7 `topic_id` inside the signed op so Mirrors, clients, and recovered Hubs derive byte-identical `TopicId`s on replay.
- **Post-hoc replay determinism:** If a Space is rebuilt post-hoc from a union of client caches without an unbroken `seq` stream (RFC 003 §1.4), `SignedNamingOp`s whose referenced nodes are present are replayed in deterministic topological/timestamp order `(prev_op_id causal edges, authored_at_ms, op_id)`, skipping any op that no longer satisfies §3.4 invariants rather than corrupting the partition.

## 4. Layer 3: Rhythm-Based Liveness & Derived Views

### 4.1 Scale-Free Liveness Inputs
Servers MUST transmit **raw rhythm inputs**, never pre-baked decay scores (which go stale in transit):
```rust
pub struct TopicRhythm {
    pub last_authored_ms: i64,
    pub median_gap_ms: i64,
    pub gap_count: u32,
    pub log_gap_histogram: Option<Vec<(u8, u32)>>, // 60 sparse log buckets (~25% res), optional upgrade
    // Appended before any client depends on this type: it has no committed
    // golden vector and does not ride in a frame yet, so there is no older
    // wire form to stay compatible with. Decoding is exact-arity, so these two
    // fields land together with the reader contract that needs them.
    pub window: RhythmWindow,                      // AllGaps | LastN(n)
    pub basis: RhythmBasis,                        // HubReceipt | AuthorClamped
}
```
Clients compute liveness relative to the topic's own historical pace:
- Below `MIN_EVIDENCE_GAPS` (default `5`), a young topic reads as fully alive.
- Mildly quiet topics fade in place without shifting layout order.
- Deeply quiet topics fold into an expandable section (or Community Map graveyard).
- **Invariant:** The system NEVER auto-dissolves a named topic.

The `log_gap_histogram` buckets MUST be pinned in `passband-proto` (base unit, ratio, and an overflow bucket) before clients depend on them. At ~25% resolution, 60 buckets span only a ×652,530 range: about 11 minutes from a 1 ms base, or about 7.6 days from a 1 s base. So the base has to suit chat-to-board gap lengths, and the last bucket must absorb every longer gap.

`window` and `basis` are on the wire so a reader can interpret the numbers instead of guessing. `RhythmWindow` is `[0]` for every gap the topic has, or `[1, n: u32]` for the last `n` gaps; `RhythmBasis` is `[0]` for hub-sequenced receipt time or `[1]` for `min(authored_at_ms, receipt)`. All four numbers are computed on one basis: `last_authored_ms`, `median_gap_ms`, `gap_count`, and the histogram. A verifier that cannot see the receipt time of a node (a Tier 1 reader, RFC 008 §4.1.1) cannot recompute the rhythm block and MUST treat it as advisory (RFC 008 `REQ-RDR-08`), never as evidence about a node it also verifies. Hubs SHOULD prefer `[1]` (`AuthorClamped`): `authored_at_ms` is client-asserted, and a skewed or malicious clock could otherwise keep a topic looking alive, while pure receipt time makes an imported history read as a burst of activity at import.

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

> r[req-dag-10+2]
> - **`REQ-DAG-10` Split-parent merge-home recording:** When `Name` or `Move` splits a multi-parent node's parents across topics — whether a non-origin node inside the carved run or an outside-run origin of another carved topic — the op MUST atomically record `merge_homes` per §3.4 so `REQ-DAG-04` and subsequent `Unname` remain valid. A multi-parent node that was **already** split keeps its existing `merge_homes` anchor through a carve; only the split a carve itself creates is recorded, so a `Name` followed by `Unname` restores the identical partition (`REQ-DAG-06`).

> r[req-dag-11+2]
> - **`REQ-DAG-11` Detached annotations:** `Edit`, `Redact`, `Reaction`, and `Vote` nodes MUST carry `parents = []` and a valid `target: Some(NodeId)`, MUST NOT appear in `origins`, `leaves`, or `merge_homes`, and MUST follow `target`'s home across `Name`, `Move`, and `Unname`.

> r[req-dag-12]
> - **`REQ-DAG-12` Purgeable detached payloads:** `Node` envelopes commit to `payload_digest` and `payload_len` over canonical CBOR payload bytes; purging payload bytes (`WireNode.payload = None`) MUST leave `NodeId`, author signature verification, parent connectivity, and Layer 2 topic ownership valid.

> r[req-dag-13]
> - **`REQ-DAG-13` Verifiable Layer 2 replay:** Every mutating Layer 2 naming operation (`CreateTopic`, `Name`, `Move`, `Rename`, `Unname`) MUST be carried as an actor-signed `SignedNamingOp` (`passband:v1:naming-op`); Mirrors and clients MUST reject unsigned or unauthorized naming ops and MUST derive an identical single-home partition and `leaves` set by replaying the verified op log through `passband-dag`.

> r[req-dag-14]
> - **`REQ-DAG-14` Replyable system events:** `NodeKind::SystemEvent` (`10`) nodes MUST participate in the DAG identically to `Message` nodes (valid `parents`, valid `NodeId`, single-home topic ownership, eligible as reply parents, reaction/annotation targets, and carve members).

## 6. Open Questions

- **OQ-DAG-1** *(Resolved → §3.4, `REQ-DAG-10`)*: `Name`/`Move` record `merge_homes` for both in-run split merges and outside-run split origins (matching `mux` `recordSplitParents`).
- **OQ-DAG-2** *(Resolved → §2.3, `REQ-DAG-11`)*: `Edit`, `Redact`, and `Reaction` are detached annotations carrying `target: NodeId`, never entering `parents` or `leaves`.
- **OQ-DAG-3** *(Resolved → §2.2, `REQ-DAG-12`)*: `Node` commits to `payload_digest` + `payload_len` and `WireNode` carries `payload: Option<Vec<u8>>` beside the envelope so payloads can be purged cleanly.
- **OQ-DAG-4** *(Resolved → §2.2)*: `Node` carries per-principal `device_seq: u32` (CBOR key `4`).
- **OQ-DAG-5** *(Resolved → §2.2)*: Canonical CBOR maps use pinned small unsigned integer keys (COSE/CWT style).
- **OQ-DAG-6 Slug comparison.** RFC 003's `UNIQUE (space_id, slug)` is byte-exact, so `General`, `general`, and `gеneral` (with a Cyrillic `е`) are three different topics. Options: ASCII-only `[a-z0-9-]{1,64}`, or Unicode slugs enforced and compared with the PRECIS UsernameCaseMapped profile (RFC 8265) plus a UTS #39 confusable-skeleton check. Either way, the Hub indexes a normalized `slug_key`, not the display slug.
- **OQ-DAG-7** *(Resolved → §3.6, `REQ-DAG-13`)*: Mutating Layer 2 operations are actor-signed `SignedNamingOp` records replayed deterministically by Mirrors, clients, and recovered Hubs.
