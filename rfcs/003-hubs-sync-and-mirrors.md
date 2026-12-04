# RFC 003: Hubs, PostgreSQL Storage, Binary Delta Sync, and Mirrors

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002

## 1. Network Architecture: Active Hub + Mirror Hubs

To deliver **Telegram-grade single-hop speed on 1 Mbps mobile links** without sacrificing community survival when a server dies:

1. **Active Hub (Write Authority per Space/Room):** Each Space (or sharded subset of rooms inside a huge community) designates one **Active Hub** in its signed governance document. Clients connect directly to the Active Hub over a single hop for sub-100ms message delivery, strict ordering of MLS commits, and atomic Layer 2 naming ops.
2. **Mirror Hubs (Asynchronous Usenet-Style Replicators):** Any number of Mirror Hubs subscribe to the Active Hub's signed event stream and pull content-addressed **DAG Packs** (compressed batches of signed `Node`s + governance/naming ledger snapshots). Mirrors verify every author and steward signature independently.
3. **Failover & Read Offloading:** If an Active Hub becomes unreachable, clients can read cached history immediately from local SQLite, read fresh public board snapshots from any Mirror Hub, and seamlessly switch writes to the newly promoted Hub once M-of-N Stewards sign a `HubFailover` governance record.

## 2. Transport & Framing (Built for 1 Mbps Cell Links)

### 2.1 Transport Stack
- **Primary:** **QUIC / WebTransport** (UDP, TLS 1.3 w/ `X25519MLKEM768`, 0-RTT session resumption for idempotent reads, zero head-of-line blocking across concurrent room streams and media transfers, seamless IP migration when walking from Wi-Fi to cellular!).
- **Fallback:** **WebSocket over HTTP/2 or HTTP/3** for restrictive corporate/hotel networks that block UDP/443.

### 2.2 Compact Binary Wire Framing
All real-time frames use length-prefixed **deterministic CBOR** with optional zstd compression for batches > 512 bytes (typically 3x–5x smaller than JSON over slow links).

```rust
pub struct StreamCursor {
    pub epoch: u64,   // Random 64-bit ID minted on Hub stream reset/failover
    pub seq: u64,     // Strictly monotonic per-space event sequence number
}
```

### 2.3 Delta Sync & Gap Recovery
Inspired by Telegram's `pts` and `mux`'s `epoch`/`seq`:
1. On connect, client sends `Hello { space_cursors: Vec<(SpaceId, StreamCursor)>, device_cert }`.
2. Hub replies with `HelloAck { server_time_ms, deltas_available: Vec<SpaceSyncStatus> }`:
   - If `client.epoch == hub.epoch` and `hub.seq - client.seq <= DELTA_WINDOW` (e.g., 5,000 events), Hub streams ONLY the exact missed delta frames immediately.
   - If `epoch` changed (e.g., after failover) or gap exceeds `DELTA_WINDOW`, Hub streams a compact **frontier diff** (comparing client's known leaf `NodeId`s against Hub's current `leaves` — fetching only missing DAG subgraphs!).
3. **Slow-subscriber safety:** If a live subscriber falls behind its outbound buffer, Hub drops live frames and sends a `ResyncRequired { current_cursor }` rather than stalling other clients; client silently catches up via delta fetch.
4. **Optimistic client writes:** Client commits outbound messages immediately into local SQLite (`pending_outbox`) with a 16-byte `client_nonce`, renders them immediately in the UI, and retries idempotently on reconnect. Hub deduplicates by `(space_id, author, client_nonce)`.

## 3. PostgreSQL Storage Schema (CNPG-Ready)

`passband-hub` targets **PostgreSQL 19** (18+ supported, CNPG-ready) exclusively (designed for CloudNativePG in Kubernetes and simple Docker Compose for self-hosters; zero server-side SQLite duality).

### 3.1 Core Tables
- `spaces`: `(space_id BYTEA PK, kind SMALLINT, steward_threshold SMALLINT, active_hub_url TEXT, governance_head BYTEA, current_epoch BIGINT, current_seq BIGINT, created_at TIMESTAMPTZ)`
- `principals`: `(principal_id BYTEA PK, kind SMALLINT, root_pubkeys BYTEA, handle TEXT UNIQUE, profile_cbor BYTEA, updated_at TIMESTAMPTZ)`
- `dag_nodes`: `(node_id BYTEA PK, space_id BYTEA NOT NULL, author_id BYTEA NOT NULL, kind SMALLINT NOT NULL, authored_at TIMESTAMPTZ NOT NULL, seq BIGINT NOT NULL, client_nonce BYTEA NOT NULL, raw_cbor BYTEA NOT NULL, search_tsv TSVECTOR)`
  - Unique index on `(space_id, author_id, client_nonce)` for exact idempotency.
  - GIN index on `search_tsv` (populated ONLY for public non-E2EE spaces; `NULL` for E2EE rooms).
  - B-tree index on `(space_id, seq)` for fast delta sync scans.
- `dag_edges`: `(child_id BYTEA NOT NULL, parent_id BYTEA NOT NULL, ord SMALLINT NOT NULL, PRIMARY KEY (child_id, ord))` + reverse index on `(parent_id, child_id)`.
- `topics`: `(topic_id UUID PK, space_id BYTEA NOT NULL, slug TEXT NOT NULL, default_lens TEXT NOT NULL, original_origin BYTEA NOT NULL, created_at TIMESTAMPTZ, UNIQUE (space_id, slug))`
- `topic_origins`: `(topic_id UUID NOT NULL, node_id BYTEA NOT NULL, PRIMARY KEY (topic_id, node_id))`
- `topic_leaves`: `(topic_id UUID NOT NULL, node_id BYTEA NOT NULL, PRIMARY KEY (topic_id, node_id))`
- `merge_homes`: `(space_id BYTEA NOT NULL, node_id BYTEA NOT NULL, continued_parent BYTEA NOT NULL, PRIMARY KEY (space_id, node_id))`
- `move_ledger`: `(space_id BYTEA NOT NULL, run_root BYTEA NOT NULL, from_topic UUID NOT NULL, to_topic UUID NOT NULL, from_seat BYTEA, to_seat BYTEA, node_ids BYTEA[] NOT NULL, actor_id BYTEA NOT NULL, moved_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (space_id, run_root))`
- `space_events`: `(space_id BYTEA NOT NULL, seq BIGINT NOT NULL, event_kind SMALLINT NOT NULL, payload_cbor BYTEA NOT NULL, created_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (space_id, seq))`
- `mls_key_packages` & `mls_commits`: Untrusted Delivery Service tables for E2EE rooms.
- `blobs`: `(blob_hash BYTEA PK, size_bytes BIGINT, mime_type TEXT, encrypted BOOLEAN, thumbhash BYTEA, storage_key TEXT, created_at TIMESTAMPTZ)`

### 3.2 Concurrency & Serialization
Mutations within a single `Space` serialize through a per-space PostgreSQL advisory transaction lock (`pg_advisory_xact_lock`) or dedicated per-space single-writer task backed by serializable transactions, ensuring monotonic `seq` assignment, exact MLS epoch ordering, and atomic multi-table Layer 2 ref updates (eliminating loose-ref crash windows!).

## 4. Media Pipeline (1 Mbps Optimization)

1. **Content-addressed blobs:** Identified by BLAKE3 hash; stored on S3-compatible object storage or local disk volume.
2. **Instant progressive rendering:** Every image/video attachment carries a tiny (~25-byte) **ThumbHash** inline in the message `Node` so the client paints an instant color-accurate placeholder before fetching a single media byte.
3. **Adaptive compression + uncompressed toggle:** Clients transcode standard photo/video uploads to WebP/AVIF + H.265/AV1 at operator/user quality targets by default, with a one-tap **"Send Uncompressed File"** toggle.
4. **No artificial paywalls:** Hub operators configure their own max blob size and retention policies. For oversized files exceeding a Hub's cap, clients can negotiate an optional direct encrypted transfer over QUIC/WebRTC DataChannel.

## 5. Self-Served Corresponding Source (AGPLv3 Compliance)

Following `mux`, `passband-hub` supports embedding a bare Git mirror of its exact build commit (or serving a verified source archive) at `GET /source.git` alongside `GET /version`, satisfying AGPLv3 §13 directly from the running binary.

## 6. Conformance Requirements

- **`REQ-SYN-01` Idempotent retry:** Submitting the same `(space_id, author, client_nonce)` 10 times across simulated disconnects MUST produce exactly one `Node` and one `seq` entry, returning the same `NodeId` on every ack.
- **`REQ-SYN-02` Delta exactness:** A client disconnecting at `seq = N` and reconnecting at `seq = N + 500` MUST reconstruct byte-identical local DAG and topic state to a client that stayed online continuously.
- **`REQ-SYN-03` 1 Mbps link budget:** In `passband-conformance`'s throttled link harness (1 Mbps down / 512 kbps up / 150ms RTT / 2% packet loss), cold sync of 1,000 text messages MUST complete in under 2.5 seconds and optimistic send-to-local-render MUST complete in under 50ms.
- **`REQ-SYN-04` Mirror replication parity:** A Mirror Hub replicating a Space via DAG Packs MUST verify all signatures and reach an identical single-home partition and `leaves` set to the Active Hub.
- **`REQ-SYN-05` Clean failover:** Promoting a Mirror Hub via an M-of-N signed `HubFailover` governance node MUST allow an existing client to resume posting with zero history loss.
