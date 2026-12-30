# RFC 003: Hubs, PostgreSQL Storage, Binary Delta Sync, and Mirrors

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002

## 1. Network Architecture: Active Hub + Mirror Hubs

To deliver **Telegram-grade single-hop speed on 1 Mbps mobile links** without sacrificing community survival when a server dies:

1. **Active Hub (Write Authority per Space/Room):** Each Space (or sharded subset of rooms inside a huge community) designates one **Active Hub** in its signed governance document. Clients connect directly to the Active Hub over a single hop for sub-100ms message delivery, strict ordering of MLS commits, and atomic Layer 2 naming ops. Sharding a Space across several Active Hubs (per-shard cursors, cross-shard `Move`) is not specified yet; until it is, a Space has exactly one Active Hub (OQ-SYN-1).
2. **Mirror Hubs (Asynchronous Usenet-Style Replicators):** Any number of Mirror Hubs subscribe to the Active Hub's signed event stream and pull content-addressed **DAG Packs** (compressed batches of signed `WireNode`s, `SignedNamingOp`s, key logs, capability grants, and governance records). Mirrors do NOT form a write quorum — losing a majority or even all Mirrors never stalls Active Hub writes. Key-log entries, handle claims, operator attestations, delegation certificates and revocations, capability grants, and steward approvals travel as `SignedRecord`s (RFC 002 §2.5.8). Mirrors independently verify every author, actor, and steward signature (ZIP 215) and replay `SignedNamingOp`s through `passband-dag` (`REQ-DAG-13`) so they never trust the Active Hub's Layer 2 state blindly.
3. **Failover & Read Offloading:** If an Active Hub becomes unreachable, clients can read cached history immediately from local SQLite, read fresh public board snapshots from any Mirror Hub, and seamlessly switch writes to the newly promoted Hub once M-of-N Stewards sign a `HubFailover` governance record.
   - **Fencing:** A deposed Active Hub can come back and keep accepting writes from clients that have not yet seen the failover, producing two divergent sequences. So every write acknowledgement carries the governance head the Hub believes is current. Clients MUST NOT accept a write ack from a Hub that is not the Active Hub named by the newest verified governance head they know. A Hub MUST stop accepting writes for a Space as soon as it sees a newer governance head that does not name it (`REQ-SYN-09`). Signed nodes and `SignedNamingOp`s written to the deposed Hub before failover can still be healed into the new Hub's DAG; its old `seq` numbers cannot.
4. **Post-Hoc Recovery & Client-Seeded Hub Resurrection:** Because every Layer 1 `WireNode`, Layer 2 `SignedNamingOp` (RFC 001 §3.6), Principal Key Log entry, `CapabilityGrant`, Governance node, and content-addressed blob is cryptographically signed or hash-addressed:
   - **Tail-loss healing after failover:** During frontier diff across an `epoch` change (§2.3), clients that hold verified signed nodes or `SignedNamingOp`s unknown to the newly promoted Active Hub MAY push them back to the Hub (`HealPush`). The Hub validates every signature, parent chain, and capability grant, merges valid objects idempotently into PostgreSQL, and broadcasts them under the new `epoch`.
   - **Total Hub + Mirror wipeout resurrection:** If an Active Hub is destroyed with zero surviving Mirrors and zero backups, M-of-N Stewards sign a `HubFailover` naming a fresh empty Hub and place it in `Import/Seed` mode. Any set of surviving members can upload their local SQLite caches (nodes, `SignedNamingOp`s, key logs, governance chain, blobs) in parallel; merging partial caches from N devices is idempotent and trustless (`REQ-SYN-10`). E2EE rooms recover their message history client-side via existing MLS state and `HistoryBundle` catch-up (RFC 002 §3.2).

## 2. Transport & Framing (Built for 1 Mbps Cell Links)

### 2.1 Transport Stack
- **Primary:** **QUIC / WebTransport** (UDP, TLS 1.3 w/ `X25519MLKEM768`, 0-RTT session resumption for idempotent reads, zero head-of-line blocking across concurrent room streams and media transfers, seamless IP migration when walking from Wi-Fi to cellular!).
  - 0-RTT data can be replayed (RFC 8446 §8, RFC 9001 §9.2). Hubs MUST reject every non-idempotent frame sent as early data (`Post`, naming operations, Proposal approvals, MLS `Commit`s) and require the full handshake for it (`REQ-SYN-06`).
- **Fallback:** **WebSocket over HTTP/1.1 (RFC 6455) or HTTP/2 (RFC 8441)** on TCP/443 with TLS 1.3, for restrictive corporate/hotel networks that block UDP/443. HTTP/3 runs over QUIC on UDP, so WebSocket over HTTP/3 (RFC 9220) does not help on those networks. WebTransport over HTTP/2 (`draft-ietf-webtrans-http2`) is the matching TCP fallback for WebTransport clients.

### 2.2 Compact Binary Wire Framing
All real-time frames use length-prefixed **deterministic CBOR** with optional zstd compression for batches > 512 bytes (typically 3x–5x smaller than JSON over slow links).
- Frames carry a `u32` length prefix and MUST NOT exceed `MAX_FRAME_BYTES` (pinned in `passband-proto`); a peer that announces a larger frame is disconnected before the body is read.
- Compression and secrets do not mix: a frame or batch that holds attacker-influenced content (other people's messages) MUST NOT also hold secrets such as session tokens, LiveKit grants, or capability grants, because the compressed length then leaks the secret (CRIME/BREACH-style).

```rust
pub struct StreamCursor {
    pub epoch: u64,   // Random 64-bit ID minted on Hub stream reset/failover
    pub seq: u64,     // Strictly monotonic per-space event sequence number
}
```

### 2.3 Delta Sync & Gap Recovery
Inspired by Telegram's `pts` and `mux`'s `epoch`/`seq`:
1. On connect, client sends `Hello { space_cursors: Vec<(SpaceId, StreamCursor)>, device_cert }`.
   - A `DeviceCert` is public, so on its own it proves nothing. `Hello` MUST also prove possession of the device key: a signature over a Hub-issued nonce, bound to the connection through the TLS exporter (RFC 9266 `tls-exporter`) where the platform exposes it (`REQ-SYN-08`).
   - `Frame` has no way to deliver the nonce (#69), so v1 sends it over HTTP. `GET /v1/hello-nonce`, on the same connection that will carry the `Hello`, returns 32 bytes as lowercase hex. The nonce is single-use and not cacheable. The signature is under `passband:v1:hello-possession` and covers `BLAKE3(canonical_cbor(["passband:v1:hello-possession", nonce, exporter]))`. `exporter` is 32 bytes exported with label `EXPORTER-Channel-Binding` and context `passband:v1:hello-possession`.
2. Hub replies with `HelloAck { server_time_ms, deltas_available: Vec<SpaceSyncStatus> }`:
   - If `client.epoch == hub.epoch` and `hub.seq - client.seq <= DELTA_WINDOW` (e.g., 5,000 events), Hub streams ONLY the exact missed delta frames immediately.
   - If `epoch` changed (e.g., after failover) or gap exceeds `DELTA_WINDOW`, Hub streams a compact **frontier diff** (comparing client's known leaf `NodeId`s against Hub's current `leaves` — fetching only missing DAG subgraphs!).
   - `Hello` does not carry the client's known leaves, so the frontier-diff exchange MUST let the client send them (per topic, or as a set-reconciliation sketch) and MAY run bidirectionally on an `epoch` change so clients can push verified tail nodes/`SignedNamingOp`s missing from a newly promoted Hub (§1.4 `HealPush`). It MUST also deliver Layer 2 state as the verified `SignedNamingOp` suffix (or snapshot plus suffix). E2EE spaces have no Hub-visible DAG, so their recovery never uses this path: it runs on the ciphertext sequence instead, through the frames and cursor rules pinned in RFC 002 §3.4. A Hub MUST NOT answer an E2EE Space's `Hello` cursor with a frontier diff.
   - Both paths are also available at any later moment on the same session, through the requests in §2.3.1.
3. **Slow-subscriber safety:** If a live subscriber falls behind its outbound buffer, Hub drops live frames and sends a `ResyncRequired { current_cursor }` rather than stalling other clients; client silently catches up via delta fetch.
4. **Optimistic client writes:** Client commits outbound messages immediately into local SQLite (`pending_outbox`) with a 16-byte `client_nonce`, renders them immediately in the UI, and retries idempotently on reconnect. Hub deduplicates by `(space_id, author, client_nonce)`.
   - A retry with the same key but a different `NodeId` is refused with `NonceReuse { existing: NodeId }`. It is never acknowledged with the old `NodeId`, which would silently drop the new message (`REQ-SYN-07`).
   - In E2EE spaces the Hub cannot see `author` or `client_nonce`, so the envelope carries its own idempotency nonce, scoped to the submitting device.
   - **Every accepted write is answered with a `WriteVerdict`** (§2.3.2). The Hub judges frames in arrival order and, for each write frame it accepts, writes one `WriteVerdict` naming the governance head it believed current when it wrote. A refused write is answered by `Refusal` instead. The verdict is the acknowledgement: a client MUST NOT treat a write as durable, mirror it, or clear its outbox row until it has read the verdict and checked it against the newest governance head it has verified (`REQ-SYN-09`). Since v1 answers with an explicit frame, a client needs no WebSocket Ping and no ordering inference; an upload (`HealPush`, `ImportSeed`) receives no verdict. `WriteVerdict` carries the stream position the write holds where one exists (§2.3.2).

#### 2.3.1 Catching Up on a Live Session

`Hello` offers a cursor once, and cannot carry leaves. A client that has just started, fell behind, or watches a new Space needs to ask again. These frames work at any time after `HelloAck` on a member session, for a Space that session was admitted to. A guest session is read-only and is refused; guests catch up over HTTP (RFC 008 §4.1.1):

| Tag | Frame | Fields |
| --- | --- | --- |
| 28 | `SyncRequest` | `space_id`, `cursor: Option<StreamCursor>` |
| 29 | `SyncReply` | `space_id`, `plan`, `current: StreamCursor` |
| 30 | `FrontierRequest` | `space_id`, `leaves: Vec<(TopicId, NodeId)>` |
| 31 | `FrontierReply` | `space_id`, `current`, `seqs: Vec<u64>`, `missing_from_hub: Vec<NodeId>`, `governance: Vec<GovernanceLink>`, `merge_anchors: Vec<(NodeId, NodeId)>` |
| 32 | `KeyLogRequest` | `principal` |
| 33 | `KeyLogReply` | `principal`, `log: Option<PrincipalKeyLog>` |
| 34 | `WriteVerdict` | `tag`, `target_id`, `spaces: Vec<WrittenSpace>` |

Tags 11–27 stay reserved for RFC 002 §3.4.3. `plan` is `UpToDate = 0`, `Deltas = 1` or `FrontierDiff = 2`. A `GovernanceLink` is one governance node and the detached approvals for it; the chain runs from the genesis to the head.

- **Order matches answers to requests.** The Hub answers in the order it was asked, and writes each answer whole before it reads the next message. There are no request ids. Live frames may arrive before an answer starts, never inside one.
- **`SyncReply`** with `Deltas` is followed by exactly `current.seq - cursor.seq` stream frames, for positions `cursor.seq + 1` to `current.seq`. A label holds a position but has no frame (RFC 004 §3), so a range with a label in it gets `FrontierDiff` instead, whose `seqs` skip it. With `UpToDate` or `FrontierDiff` nothing follows. A request with no cursor always gets `FrontierDiff`, because only that path carries the governance chain a new client verifies everything against.
- **`FrontierReply`** is followed by exactly one stream frame for each entry of `seqs`, in that order. Positions matter: which topic owns a node depends on the naming ops before it. `merge_anchors` names the continued parent of a merge, as `(merge, parent)`.
- **Live delivery.** After a `FrontierDiff` plan the Hub withholds live frames for that Space until it has answered a `FrontierRequest`. After any other answer, live frames continue from `current`.
- **Live frames carry no position.** A client MUST NOT apply a live frame at a position it guessed. It can treat one as a signal and send a `SyncRequest`.
- **Refusals.** A request for a Space the session was not admitted to is refused with `PermissionDenied { Invite }`, whether or not the Space exists. An E2EE Space never uses these frames (RFC 002 §3.4).
- **Trust.** Nothing here is trusted because the Hub sent it. A client replays each key log to its `PrincipalId`, verifies the governance chain from the genesis, and checks every frame as it would a live one.

#### 2.3.2 Write Verdicts and Fencing

A Hub answers each accepted write frame with one `WriteVerdict`, written whole before it reads the next message. `tag` is `Node = 0`, `NamingOp = 1` or `Record = 2`. `target_id` is the `NodeId` the Hub stored, the `op_id` of the naming op it applied, or the `record_id` of the record it stored (BLAKE3 over its canonical CBOR). Each `WrittenSpace` names the Space the write landed in, the stream position it holds there (absent when the Hub took a naming op into hold for a decision), and the governance head the Hub believed current when it wrote. A `Record` is one write across every Space it touches, so it has one `WrittenSpace` per Space, in ascending `SpaceId` order. `governance_head` is `None` before any head is recorded.

- **Fencing (`REQ-SYN-09`).** A client that has verified a governance head MUST refuse a verdict that is answered by a Hub the newest verified head does not name as an Active Hub, or whose `governance_head` is not that head, and MUST leave the draft queued rather than mirror it or clear the outbox row. Both halves are required: a deposed Hub can report the newest head without being named by it (§1.3). After a failover the client's session dials an origin the successor head names as an Active Hub, and the promoted Hub reports the successor head. A retry to the Hub the verified head names then lands the same bytes, which that Hub dedupes by `(space, author, client_nonce)`.
- **A verdict always names the write it acknowledges.** A client that submitted a node and receives a verdict for a different `tag`/`target_id`, or with no `WrittenSpace` for the Space it wrote to, treats the answer as a protocol error, never as an acknowledgement.

## 3. PostgreSQL Storage Schema (CNPG-Ready)

`passband-hub` targets **PostgreSQL 19** (18+ supported, CNPG-ready) exclusively (designed for CloudNativePG in Kubernetes and simple Docker Compose for self-hosters; zero server-side SQLite duality).

### 3.1 Core Tables
- `spaces`: `(space_id BYTEA PK, kind SMALLINT, steward_threshold SMALLINT, active_hub_url TEXT, governance_head BYTEA, current_epoch BIGINT, current_seq BIGINT, created_at TIMESTAMPTZ)`
- `principals`: `(principal_id BYTEA PK, kind SMALLINT, root_pubkeys BYTEA, handle TEXT UNIQUE, profile_cbor BYTEA, updated_at TIMESTAMPTZ)`
- `dag_nodes`: `(node_id BYTEA PK, space_id BYTEA NOT NULL, author_id BYTEA NOT NULL, device_seq INTEGER NOT NULL, kind SMALLINT NOT NULL, target_id BYTEA, authored_at TIMESTAMPTZ NOT NULL, seq BIGINT NOT NULL, client_nonce BYTEA NOT NULL, envelope_cbor BYTEA NOT NULL, payload_cbor BYTEA, payload_purged BOOLEAN NOT NULL DEFAULT FALSE, search_tsv TSVECTOR)`
  - Unique index on `(space_id, author_id, client_nonce)` for exact idempotency.
  - GIN index on `search_tsv`. It is populated only for Spaces the Hub may search, `PublicSigned` and `UnlistedAuthGated` (RFC 008 §2), and queried only within the Spaces the caller may read (`REQ-ECO-09`). It is `NULL` when `payload_purged`, and E2EE rooms never get one (their messages live in `mls_messages`).
  - B-tree index on `(space_id, seq)` for fast delta sync scans, plus partial index on `(space_id, target_id) WHERE target_id IS NOT NULL` for detached annotations (`Edit`, `Redact`, `Reaction`).
  - `dag_nodes` holds only signed public nodes. Purging a payload sets `payload_cbor = NULL, payload_purged = TRUE, search_tsv = NULL` while preserving `envelope_cbor` (`REQ-DAG-12`). The Hub cannot fill `author_id`, `kind`, `authored_at`, or `client_nonce` for E2EE application messages without the plaintext RFC 002 §3.1 says it never sees, so those go in `mls_messages` (below).
- `dag_edges`: `(child_id BYTEA NOT NULL, parent_id BYTEA NOT NULL, ord SMALLINT NOT NULL, PRIMARY KEY (child_id, ord))` + reverse index on `(parent_id, child_id)`.
- `topics`: `(topic_id UUID PK, space_id BYTEA NOT NULL, slug TEXT NOT NULL, default_lens TEXT NOT NULL, original_origin BYTEA NOT NULL, created_at TIMESTAMPTZ, UNIQUE (space_id, slug))`
  - A byte-exact `UNIQUE (space_id, slug)` lets `General` and `general` coexist; the index belongs on a normalized `slug_key` once RFC 001 OQ-DAG-6 picks the comparison rule.
- `topic_origins`: `(topic_id UUID NOT NULL, node_id BYTEA NOT NULL, PRIMARY KEY (topic_id, node_id))`
- `topic_leaves`: `(topic_id UUID NOT NULL, node_id BYTEA NOT NULL, PRIMARY KEY (topic_id, node_id))`
- `merge_homes`: `(space_id BYTEA NOT NULL, node_id BYTEA NOT NULL, continued_parent BYTEA NOT NULL, PRIMARY KEY (space_id, node_id))`
- `move_ledger`: `(space_id BYTEA NOT NULL, run_root BYTEA NOT NULL, from_topic UUID NOT NULL, to_topic UUID NOT NULL, from_seat BYTEA, to_seat BYTEA, node_ids BYTEA[] NOT NULL, actor_id BYTEA NOT NULL, moved_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (space_id, run_root))`
- `space_events`: `(space_id BYTEA NOT NULL, seq BIGINT NOT NULL, event_kind SMALLINT NOT NULL, payload_cbor BYTEA NOT NULL, created_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (space_id, seq))`
- `mls_key_packages` & `mls_commits`: Untrusted Delivery Service tables for E2EE rooms. Their wire contract, per-device consumption rules, Welcome routing hints, and acknowledgement semantics are pinned in RFC 002 §3.4; this schema only has to make those rules enforceable. `mls_key_packages` is keyed `(package_ref BYTEA PK)` because RFC 002 §3.4.4 rule 2 makes consumption per package and cross-Space, and it stores the publishing device's `submitter_device` plus `expires_at`, the computed `min(MLS lifetime not_after, DeviceCert expires_at_ms)`. A **fetch-answer record** is the one other Hub-retained row this contract needs: it holds a `MlsKeyPackageFetch`'s answer (its `package_ref` set plus the recorded `target`/`limit`) keyed on `(space_id, submitter_device, envelope_nonce)`, so RFC 002 §3.4.4 rule 7's replay can be served without consuming again. Its retention is a finite operator setting with a per-device cap (RFC 002 §3.4.4 rule 7) — **not** the lifetime of a consumption tombstone, which this schema does not timestamp: a consumed row has `key_package = NULL` and remains keyed on `package_ref` to keep the package unservable, and no column here bounds how long a Hub keeps it. The two **submit** tables, `mls_commits` and `mls_messages`, each carry `submitter_device BYTEA NOT NULL` — the authenticated transport's 36-byte `principal || device_seq`, never an inner author — and `envelope_nonce BYTEA NOT NULL`, with a unique index on `(space_id, submitter_device, envelope_nonce)` (plus `kind`, if commits and messages share one table) so the commit and message nonce namespaces are separate. That key is a security property, not a query convenience: a narrower index silently widens idempotency to cover another device's nonce, and a wider one makes a legitimate retry collide. Matching RFC 002 §3.4.6 rule 3.
- `mls_messages`: `(space_id BYTEA NOT NULL, seq BIGINT NOT NULL, epoch BIGINT NOT NULL, topic_id UUID, submitter_device BYTEA NOT NULL, envelope_nonce BYTEA NOT NULL, ciphertext BYTEA NOT NULL, received_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (space_id, seq))` + unique index on `(space_id, submitter_device, envelope_nonce)` for idempotent retries (§2.3, RFC 002 §3.4.6 rule 3: the key is the authenticated device, never the `author` the Hub cannot see, and equality is `group_epoch` plus `ciphertext`). Whether `topic_id` stays visible is RFC 002 OQ-CRY-5.
- `blobs`: `(blob_hash BYTEA PK, size_bytes BIGINT, mime_type TEXT, encrypted BOOLEAN, thumbhash BYTEA, storage_key TEXT, created_at TIMESTAMPTZ)`
  - Encrypted blobs MUST NOT carry server-side `thumbhash` or `mime_type`: `CHECK (NOT encrypted OR (thumbhash IS NULL AND mime_type IS NULL))` (`REQ-CRY-06`).
  - `blob_refs (space_id, blob_hash, node_id)` is needed so the Hub can serve a blob only to members of a Space that references it, and garbage-collect blobs after redaction (RFC 001 OQ-DAG-3).
- Tables owned by other RFCs and still to be specified with their M1 jobs: memberships and capability grants (RFC 005; every write and every LiveKit token is authorized against them), device certificates and revocations (RFC 002), the governance chain head (RFC 002 §4), proposals (RFC 005 §4), cached labels and unfurl cards (RFC 004), and prompt layers (RFC 005 §3).

### 3.2 Concurrency & Serialization
Mutations within a single `Space` serialize through a per-space PostgreSQL advisory transaction lock (`pg_advisory_xact_lock`) or dedicated per-space single-writer task backed by serializable transactions, ensuring monotonic `seq` assignment, exact MLS epoch ordering, and atomic multi-table Layer 2 ref updates (eliminating loose-ref crash windows!).
- `seq` MUST be gapless, because delta sync (§2.3) cannot tell a missing event from one that never existed. Derive it under the per-space lock (`UPDATE spaces SET current_seq = current_seq + 1 ... RETURNING current_seq`), not from a PostgreSQL `SEQUENCE`, which leaves gaps when transactions roll back.
- `pg_advisory_xact_lock` takes a 64-bit key, so derive it from the 32-byte `SpaceId` (e.g. its first 8 bytes); a collision only adds contention. Transaction-level advisory locks stay correct behind a transaction-pooling PgBouncer (CNPG `Pooler`); session-level ones would not.

## 4. Media Pipeline (1 Mbps Optimization)

1. **Content-addressed blobs:** Identified by BLAKE3 hash; stored on S3-compatible object storage or local disk volume.
2. **Instant progressive rendering:** Every image/video attachment carries a tiny (~25-byte) **ThumbHash** inline in the message `Node` so the client paints an instant color-accurate placeholder before fetching a single media byte.
3. **Adaptive compression + uncompressed toggle:** Clients transcode standard photo/video uploads to WebP/AVIF + H.265/AV1 at operator/user quality targets by default, with a one-tap **"Send Uncompressed File"** toggle.
   - HEVC (H.265) carries patent-pool licensing and is not reliably decodable in every browser (which matters for `apps/web`). The default video target SHOULD be AV1 where a hardware encoder exists, with H.264 as the universal fallback, using platform encoders rather than bundled software codecs.
4. **Metadata stripping:** Clients MUST strip EXIF/XMP location and device metadata from photos and videos by default. "Send Uncompressed File" sends the original bytes, so the UI must say that metadata is kept.
5. **No artificial paywalls:** Hub operators configure their own max blob size and retention policies. For oversized files exceeding a Hub's cap, clients can negotiate an optional direct encrypted transfer over QUIC/WebRTC DataChannel. A direct transfer shows each peer's IP address to the other, so it is opt-in per transfer, with a relayed (TURN) path as the private option.

## 5. Self-Served Corresponding Source (AGPLv3 Compliance)

Following `mux`, `passband-hub` supports embedding a bare Git mirror of its exact build commit (or serving a verified source archive) at `GET /source.git` alongside `GET /version`, satisfying AGPLv3 §13 directly from the running binary.

## 6. Conformance Requirements

> r[req-syn-01]
> - **`REQ-SYN-01` Idempotent retry:** Submitting the same `(space_id, author, client_nonce)` 10 times across simulated disconnects MUST produce exactly one `Node` and one `seq` entry, returning the same `NodeId` on every ack.

> r[req-syn-02]
> - **`REQ-SYN-02` Delta exactness:** A client disconnecting at `seq = N` and reconnecting at `seq = N + 500` MUST reconstruct byte-identical local DAG and topic state to a client that stayed online continuously. The same MUST hold when the gap exceeds `DELTA_WINDOW` or crosses an epoch change (the frontier-diff path).

> r[req-syn-03]
> - **`REQ-SYN-03` 1 Mbps link budget:** In `passband-conformance`'s throttled link harness (1 Mbps down / 512 kbps up / 150ms RTT / 2% packet loss), cold sync of 1,000 text messages MUST complete in under 2.5 seconds and optimistic send-to-local-render MUST complete in under 50ms. The harness MUST record which congestion controller it ran (see the budget note below).

> r[req-syn-04]
> - **`REQ-SYN-04` Mirror replication parity:** A Mirror Hub replicating a Space via DAG Packs MUST verify all signatures and reach an identical single-home partition and `leaves` set to the Active Hub.

> r[req-syn-05]
> - **`REQ-SYN-05` Clean failover:** Promoting a Mirror Hub via an M-of-N signed `HubFailover` governance node MUST allow an existing client to resume posting with zero history loss.

> r[req-syn-06]
> - **`REQ-SYN-06` No writes in 0-RTT:** A `Post`, naming operation, Proposal approval, or MLS `Commit` sent as 0-RTT early data is rejected and has no effect.

> r[req-syn-07]
> - **`REQ-SYN-07` Nonce reuse:** Submitting a different node under an already-used `(space_id, author, client_nonce)` returns `NonceReuse { existing }` and stores nothing.

> r[req-syn-08]
> - **`REQ-SYN-08` Possession proof:** A `Hello` that presents a valid `DeviceCert` without a fresh proof of possession of its key is refused.

> r[req-syn-09]
> - **`REQ-SYN-09` Fencing:** After a `HubFailover`, a client never accepts a write acknowledgement from the deposed Hub, and the deposed Hub refuses writes once it has seen the newer governance head.

> r[req-syn-10]
> - **`REQ-SYN-10` Post-hoc client-seeded recovery:** Seeding an empty replacement Hub from the union of partial verified client caches (signed `WireNode`s, `SignedNamingOp`s, key logs, governance chain, and blobs) MUST reject any forged or tampered record and MUST reconstruct an identical DAG and single-home topic partition for all recovered nodes.

> r[req-syn-11]
> - **`REQ-SYN-11` Catch-up on a live session:** A client with an empty cache and nothing but one session (§2.3.1) MUST be able to reach the Hub's exact Layer 2 state for a Space it was admitted to, with every frame verified, and stay there as others write. A request for any other Space MUST be refused without revealing whether that Space exists.

> r[req-wire-01]
> - **`REQ-WIRE-01` Golden vectors:** Encoding each committed fixture reproduces its canonical CBOR hex byte-for-byte, and decoding the hex reproduces the fixture, in every implementation (Rust, Swift, Kotlin, WASM). Fixtures cover every `NodeKind`, every frame, and every `RefusalCode`.

> r[req-wire-02]
> - **`REQ-WIRE-02` Non-canonical rejection:** Non-canonical encodings (unsorted or duplicate map keys, non-shortest integers or lengths, indefinite-length items) are rejected with a typed error and never normalized (RFC 001 §2.1).

**Budget note for `REQ-SYN-03` (back-of-envelope, not normative).** A short text reply carries about 112 incompressible bytes (one 32-byte parent, the 16-byte nonce, a 64-byte Ed25519 signature) plus roughly 60 bytes of compressed body and framing: ~172 bytes per node, or ~172 KB for 1,000 nodes. At the full 1 Mbps (125 KB/s), including two round trips of setup, that takes ~1.7 s. With 2% random loss on a 150 ms path, a loss-based controller (Reno/CUBIC) sustains only about 69 KB/s (Mathis et al.), which stretches the same sync to ~2.8 s, over budget. The 2.5 s target therefore implies at most ~150 bytes per node under loss-based congestion control, or ~275 at line rate. Text map keys (RFC 001 OQ-DAG-5) and per-node ML-DSA signatures (RFC 002 OQ-CRY-2) do not fit inside it.

## 7. Open Questions

- **OQ-SYN-1 Sharded Spaces.** Per-shard `StreamCursor`s, atomicity of a `Move` between shards, and how governance names per-shard Active Hubs. *Recommendation:* out of scope until after M2; one Active Hub per Space until then.
- **OQ-SYN-2 Hub identity.** Governance names Hubs by URL, so `RevokeHub` and Hub-to-Hub authentication rest only on WebPKI certificates, and Mirrors have no key with which to sign DAG Packs or fencing acknowledgements. *Recommendation:* each Hub has its own signing key (`HubId`) listed in governance. Hub-to-Hub sessions, DAG Packs, and write acks are signed with it. Also decide which Mirrors may pull from an Active Hub (only those in the governance Mirror list, or anyone for public Spaces).
