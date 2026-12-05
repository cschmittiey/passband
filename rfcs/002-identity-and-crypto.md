# RFC 002: Portable Identity, Hybrid PQC Cryptography, and E2EE

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001

## 1. Security Goals & Honest Boundaries

Passband rejects both "trust the central server with everything" and "bolt fragile E2EE onto 5,000-person public chatrooms until search and sync break."

| Surface | Transport Crypto | Content Integrity | End-to-End Confidentiality |
| --- | --- | --- | --- |
| All Client <-> Hub & Hub <-> Hub links | TLS 1.3 / QUIC with `X25519MLKEM768` hybrid PQC | Required | Transport-encrypted |
| Public Communities & Discoverable Boards | Hybrid PQC TLS 1.3 / QUIC | Author-signed DAG nodes | **No (Explicitly Public/Signed)** — enables instant join, server FTS, cached unfurling, discovery |
| Direct Messages (1:1) | Hybrid PQC TLS 1.3 / QUIC | Author-signed inside ciphertext | **Yes — OpenMLS (`X-Wing` hybrid PQC)** |
| Private Invite-Only Groups | Hybrid PQC TLS 1.3 / QUIC | Author-signed inside ciphertext | **Yes — OpenMLS (`X-Wing` hybrid PQC)**, soft cap 256 active members / 1024 devices |
| Personal Saved Vault | Hybrid PQC TLS 1.3 / QUIC | Author-signed inside ciphertext | **Yes — Single-user multi-device MLS group** |

## 2. Portable Cryptographic Identity

An identity belongs to the user, never to a Hub.

### 2.1 Key Hierarchy & Minimal Principal Key Log (Resolves OQ-CRY-1)
1. **Genesis Identity Document & Root Key Log (`RootKey`):** `PrincipalId` is NOT a bare hash of an unrotatable public key. Instead, every principal starts with a signed **Genesis Identity Document** (`KeyLogEntry` with `log_seq = 0`), and:
   ```text
   PrincipalId = BLAKE3("passband:v1:principal" || canonical_cbor(genesis_entry_without_sig))
   ```
   - **Hybrid root keys from day one:** The genesis document commits unambiguously (canonical CBOR `RootPubKeys { ed25519: [u8; 32], ml_dsa_65: Vec<u8> }`) to BOTH an `Ed25519` root public key and an `ML-DSA-65` root public key, so upgrading signatures never changes `PrincipalId`.
   - **KERI-style pre-rotation (minimal 3-op linear log, no witness network):** Each `Genesis` and `RootRotate` entry commits to `next_rotation_digest = BLAKE3("passband:v1:next-root" || canonical_cbor(next_root_pubkeys))` — the hash of a standby rotation keypair held offline / in the recovery vault. A principal's **Key Log** is a hash-linked linear sequence (`prev_entry_hash`, monotonic `log_seq`) supporting exactly three operations:
     - `Genesis { root_pubkeys, next_rotation_digest, kind: PrincipalKind, created_at_ms }` (signed by `root_pubkeys` under `passband:v1:key-log`)
     - `DeviceCertIssue { device_seq: u32, device_ed25519: [u8; 32], device_ml_dsa_65: Option<Vec<u8>>, expires_at_ms: i64 }` / `DeviceCertRevoke { device_seq: u32, revoked_at_ms: i64 }` (signed by current active `root_pubkeys`)
     - `RootRotate { new_root_pubkeys, next_rotation_digest, rotated_at_ms: i64 }` — MUST reveal `new_root_pubkeys` matching the previous `next_rotation_digest` and MUST be signed by `new_root_pubkeys` (allowing recovery from a *stolen* active `RootKey`, not merely a lost one; `REQ-CRY-11`).
2. **Device Signing & MLS Keys (`DeviceKey`):** Generated per device (macOS, iOS, Android, Agent runtime) and certified via `DeviceCertIssue` with a unique monotonic `device_seq: u32` (referenced by every `Node.device_seq` in RFC 001 §2.2).
   - **Hardware backing, accurately:** Apple's Secure Enclave holds P-256, ML-KEM, and ML-DSA keys (CryptoKit, iOS/macOS 26) but not Ed25519 or X25519, which the device signing key and the MLS cipher suite (§2.4) use. So those are software keys. They are stored as this-device-only keychain/keystore items (e.g. `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and, where possible, encrypted under a hardware-bound wrapping key (a Secure Enclave P-256 key, an Android Keystore AES key). The `ML-DSA-65` half of a hybrid device key can live in the Secure Enclave on Apple platforms.
   - **Revocation:** Publishing `DeviceCertRevoke { device_seq, revoked_at_ms }` causes Hubs and clients to reject any new node signed by that `device_seq` with `authored_at_ms >= revoked_at_ms` (or received after revocation) while preserving historical nodes signed before revocation.
3. **Human Handles:** Decoupled from `PrincipalId`. Resolved via DNS TXT (`_passband.<domain>`) or Hub well-known endpoint (`/.well-known/passband/handle/<name>`), e.g., `@ellie.cat` or `@ellie@hub.example`. Changing Hubs updates the handle pointer without breaking `PrincipalId`, DMs, or message authorship.
   - Clients MUST display a handle only when both directions agree: the DNS / well-known record resolves to the `PrincipalId`, *and* the principal's signed identity document lists that handle. Otherwise they show the `PrincipalId` fingerprint. Clients SHOULD re-verify after the record's TTL and SHOULD flag mixed-script (IDN homograph) domains (`REQ-CRY-09`).

### 2.2 Zero-Seed-Phrase Onboarding & Recovery
Non-technical users MUST be able to sign up in under 15 seconds without writing down 24 seed words:
1. **Default Flow (Passkey + Encrypted Vault):** Client generates `RootKey` locally and encrypts it with an AEAD key derived via the WebAuthn/Passkey PRF extension (or a platform key). The passkey syncs through the platform credential manager (iCloud Keychain, Google Password Manager, or a third-party passkey provider). Google Password Manager does not store arbitrary app data, so the encrypted vault blob lives elsewhere: a synchronizable iCloud Keychain item on Apple platforms, or Android Block Store (end-to-end encrypted when the device has a screen lock, and handed over during the device-restore flow). The blob is already encrypted, so the copy on the user's chosen home Hub is the fallback when no platform restore happened.
2. **Social Recovery (Optional 3-of-5 Shamir):** User designates N trusted contacts (e.g., 5 friends); `RootKey` recovery secret is split via Shamir Secret Sharing over GF(256) and each shard is encrypted to a friend's public key and stored in their client. Any K friends approving a recovery request restores `RootKey` without any server seeing the key.
   - A recovery request comes from a device with no identity yet, so trustees SHOULD confirm it out of band before releasing a shard. Shards are re-encrypted to a fresh key generated by the recovering device, and the client MUST check the reconstructed `RootKey` against the `PrincipalId` before use: a bad shard is then detected, though not attributed.
3. **Full Self-Custody (Power Users):** Export/import raw `RootKey` via an encrypted recovery kit, a FIDO2 security key (`hmac-secret` / PRF), or an `age`-encrypted recovery file (optionally through a YubiKey `age` plugin).

### 2.3 Agent Principal Identity
Agents use the exact same `PrincipalId` and `DeviceCert` machinery with `PrincipalKind::Agent(AgentMetadata)` stamped in their signed identity document so clients can transparently badge agent accounts while granting identical protocol capabilities. RFC 005 §2 defines the canonical `AgentMetadata`; the model hint lives in its `display_badge`.

Anyone can name any `operator`. Clients MUST NOT display or trust an operator claim unless the operator countersigned it: an `OperatorAttestation { agent: PrincipalId, metadata_digest, issued_at_ms }` signed by the operator's key. Without it, an attacker could pin their bot on someone else's name or borrow their reputation (`REQ-AGT-06`).

### 2.3.1 Scoped Delegation Certificates (`DelegationCert`)
A principal (human or agent) may authorize another principal (agent or human) to act on their behalf for specific scoped operations — most notably submitting `Proposal`s (RFC 005 §4.2) — without sharing private keys or spoofing `Node.author`.

```rust
pub struct DelegationCert {
    pub cert_id: DelegationId,                 // 32-byte BLAKE3 of canonical CBOR without delegator_signature
    pub delegator: PrincipalId,                // Principal being represented
    pub delegate: PrincipalId,                 // Principal actually signing delegated nodes
    pub space_scope: Option<SpaceId>,          // None = any space; Some(id) = pinned to one space
    pub allowed_actions: Vec<DelegatedAction>, // Explicit allow-list (e.g. Propose(NameTopic), Propose(CrystallizeToBoard))
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,                    // Mandatory expiry (no eternal delegations)
    pub delegator_signature: Signature,        // Signed under `passband:v1:delegation-cert` context (§2.4)
}
```

Rules:
- **No impersonation:** A delegated action is still signed by `delegate` (`Node.author == delegate`), preserving exact cryptographic attribution and non-repudiation.
- **No silent escalation:** Effective authority for a delegated action is the intersection of `delegator`'s current capabilities in the space and `cert.allowed_actions` (minus any revocations). A delegate can never exceed what the delegator holds or what the certificate explicitly permits.
- **No transitive re-delegation:** A `delegate` MUST NOT mint a sub-`DelegationCert` on behalf of `delegator` (depth = 1).
- **Revocation:** `delegator` can revoke any `DelegationCert` at any time by publishing a signed `DelegationRevoke { cert_id, revoked_at_ms }` (signed under `passband:v1:delegation-revoke`) without rotating `RootKey`. Hubs and clients MUST reject any delegated node whose `cert_id` is revoked or whose `authored_at_ms > cert.expires_at_ms` (`REQ-CRY-10`).

### 2.4 Hybrid Post-Quantum Readiness
- **Transport:** Hubs MUST support and prefer the `X25519MLKEM768` hybrid group (RFC 10024) on all QUIC/TLS 1.3 listeners (`rustls` + `aws-lc-rs` / `libcrux`), and official clients MUST offer it. Accepting classical-only peers (third-party clients, older browsers for `apps/web`) is operator policy; a Hub MAY require the hybrid group. QUIC is TLS 1.3-only by construction (RFC 9001), so rejecting TLS < 1.3 matters for the TCP fallback (RFC 003 §2.1).
- **E2EE KEM:** OpenMLS ciphersuite using **X-Wing** (`ML-KEM-768` + `X25519`, `draft-connolly-cfrg-xwing-kem`) + `ChaCha20Poly1305` + `SHA-256`: `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, code point `0x004D`. That code point is not IANA-registered, so in practice only OpenMLS-based stacks (and ts-mls) implement it. If either ML-KEM-768 or X25519 remains unbroken, harvest-now-decrypt-later attacks fail.
  - **IETF track:** `draft-ietf-mls-pq-ciphersuites` defines hybrid suites such as `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, but no X-Wing suite. An MLS group cannot change cipher suite in place (RFC 9420 `ReInit` creates a new group), so the migration path needs a plan before groups accumulate history.
  - MLS authentication stays classical (Ed25519 leaf signatures). That is fine against harvest-now-decrypt-later, but a cryptographically relevant quantum computer could impersonate members of live groups until a suite with PQ signatures is adopted.
- **Signatures:** `Ed25519` signed immediately in v0.1 with `Signature` enum supporting hybrid `Ed25519 + ML-DSA-65` upgrade without changing `Node` framing. See OQ-CRY-2 for what per-node ML-DSA signatures cost on a 1 Mbps link.
  - **Validation rule:** Hubs, Mirrors, and clients MUST verify Ed25519 with one pinned rule, the ZIP 215 rules (as implemented by `ed25519-consensus`), not whatever the platform library does. Libraries disagree on edge cases (non-canonical encodings, small-order points, cofactored versus cofactorless equations). In a replicated signed DAG, a signature that is valid on one Mirror and invalid on another splits the partition (`REQ-SYN-04`). `REQ-CRY-07` adds the edge-case vectors.
  - **Domain separation:** Every signed object type has its own context string: `passband:v1:node`, `passband:v1:naming-op`, `passband:v1:key-log`, `passband:v1:device-cert`, `passband:v1:label`, `passband:v1:history-request`, `passband:v1:governance`, `passband:v1:operator-attestation`, `passband:v1:delegation-cert`, `passband:v1:delegation-revoke`, `passband:v1:capability-grant`. It is passed as the ML-DSA context (FIPS 204) and prefixed to the signed digest for Ed25519, so a signature over one type can never verify as another (`REQ-CRY-08`).

## 3. E2EE Rooms (DMs, Private Groups, Saved Vault)

### 3.1 MLS Delivery Service Mapping
The active Hub acts solely as an untrusted **Delivery Service (DS)** and **KeyPackage Store** for E2EE rooms:
- Clients publish signed MLS `KeyPackage`s to their home Hub. The Hub MUST hand out each `KeyPackage` at most once, except a client-designated "last resort" `KeyPackage` (RFC 9750 §5.1). Clients SHOULD keep enough fresh ones published that the last resort is rarely used. Cross-Hub fetches for DMs: OQ-CRY-6.
- Adding/removing a device or member submits an MLS `Commit` + `Welcome` via the Hub's single-writer sequence so all members observe a total order of epochs (eliminating Matrix-style split-brain key races).
- Application messages (`NodePayload::Encrypted`) carry MLS ciphertext; the Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`. These envelopes are stored apart from `dag_nodes` (RFC 003 §3.1), and the Hub cannot run Layer 2 operations on them (OQ-CRY-5).
- Inside the decrypted MLS plaintext sits the full Passband DAG `Node` payload (including `parents`, `kind`, `body`, `quotes`, and attachment decryption keys), preserving full branching/carving DAG UX inside E2EE rooms!

### 3.2 Verifiable History Catch-Up on Join
When a new member joins a private E2EE group, MLS forward secrecy intentionally prevents decrypting past epochs. Passband supports **native, opt-in history catch-up**:
1. New joiner submits a signed `HistoryRequest { space_id, since_ms_or_limit, recipient_pub_key }` (or requests via room UI). `recipient_pub_key` MUST be signed by the joiner's certified device key, so an approver cannot be tricked into encrypting to someone else.
2. Any authorized existing member (controlled by room policy: `StewardsOnly` | `AnyMember` | `Disabled`) approves the request.
3. Approver's client packages the requested slice of decrypted DAG nodes — **each still carrying its original author's signature** — into a compressed `HistoryBundle`, encrypts that single bundle to the new joiner's ephemeral X-Wing key (or current MLS epoch), uploads it as an ephemeral blob, and notifies the joiner.
4. Joiner's client decrypts the bundle, **cryptographically verifies every original author's signature** against historical room membership state, and merges the verified nodes into its local SQLite DAG cache.
   - The joiner cannot decrypt past epochs, so the bundle MUST carry the membership evidence it is checked against (the signed membership changes for the covered range).
   - Signatures prove authorship, not completeness: a forwarder can leave nodes out. The joiner detects omissions through the DAG itself, since every node's `parents` must be in the bundle or before its declared cut, and marks the gaps.

**Security Tradeoff Note:** Because inner messages carry per-author signatures to guarantee that a history forwarder cannot forge quotes, private rooms default to *verifiable authorship* rather than *cryptographic deniability*. Rooms that want less transferable evidence can toggle `RoomSecurityMode::EphemeralDeniable`, which disables history forwarding and omits the inner `Node` signatures. That is **not** cryptographic deniability: MLS signs every message with the sender's leaf signature key (RFC 9420), and RFC 9750 §8.2.3 makes no deniability claim. RFC 9750 §8.2.1 notes that content can be deniable only if signature keys are exchanged over a deniable channel first. Until Passband does that, the mode should be named for what it delivers (e.g. `NoTransferableSignatures`), and the UI must not promise off-the-record deniability.

### 3.3 E2EE Media & Link Previews
- Attachments in E2EE rooms are encrypted client-side with a fresh random 256-bit key (`ChaCha20Poly1305`) before upload; the Hub stores only opaque ciphertext blobs. The decryption key + BLAKE3 hash + blurred thumbhash travel inside the MLS ciphertext.
  - Large attachments MUST use a chunked streaming AEAD (for example 64 KiB segments with a per-segment counter nonce and a final-segment flag, like `age`'s STREAM construction). Clients can then decrypt and render progressively instead of buffering whole files before the tag verifies.
  - The Hub MUST NOT receive any plaintext digest of E2EE media, since that would let it confirm that a known file was shared. `blob_hash` is computed over the ciphertext. Clients SHOULD pad E2EE blobs (e.g. Padmé) to hide exact sizes.
- Link previews in E2EE rooms MUST be fetched client-side (or via an opt-in oblivious/user-chosen proxy) — the Hub never sees plaintext URLs shared in E2EE rooms. Recipients MUST NOT fetch previews for E2EE links on their own; they render only the sender-attached `UnfurlCard` (RFC 004 §4.2), so opening a conversation never reveals a recipient's IP address to the linked site.

## 4. Community Governance & Anti-Rogue-Admin Resilience

A public or hybrid **Community** is a cryptographic root (`SpaceId`), NOT a server hostname:
- **Genesis Governance Node & `SpaceId` Derivation (Resolves OQ-CRY-3):** The genesis `Governance` node sets `space_id = SpaceId([0u8; 32])` (the all-zero sentinel) and establishes the initial **Steward Keyset** (`threshold: u8`, `stewards: Vec<PrincipalId>`, e.g., 2-of-3 or 3-of-5) plus an optional `forked_from: Option<(SpaceId, NodeId)>` referencing the parent Space and last agreed governance commit for a clean community fork. The space's permanent identifier is **`SpaceId := SpaceId(NodeId(genesis).0)`** (`REQ-CRY-12`). Every subsequent node in the space carries this non-zero `SpaceId`. For E2EE spaces (DMs, private groups, Saved Vault), the MLS `group_id` MUST equal the 32-byte `SpaceId` so there is one unified space identifier across MLS, DAG storage, and sync.
- **Root Operations Requiring M-of-N Steward Signatures** (governance actions: `Genesis`, `StewardRotation`, `HubUpdate`, `HubFailover`, `RevokeHub`, `RevokeSteward`):
  - Rotating the Steward keyset (add/remove stewards, change threshold).
  - Updating the authoritative Active Hub endpoint(s) and Mirror Hub list.
  - Revoking a compromised Hub or Steward.
- **Surviving Hub Loss:** If the Active Hub goes offline, stewards sign a `HubFailover` governance node promoting a Mirror Hub; clients automatically switch while retaining identical `SpaceId`, `TopicId`s, and DAG history. A deposed Hub that comes back must not keep accepting writes (fencing, RFC 003 §1.3). Ordering of governance nodes and the choice between competing threshold-signed ones: OQ-CRY-4.
- **Surviving a Rogue Steward Majority (Clean Fork):** Because every DAG node is content-addressed and author-signed, any dissident group can anchor a new `SpaceId` referencing the last agreed governance commit as its fork point and point clients to a new Hub — preserving full conversation history cleanly like Usenet `alt.*` without erasure.

## 5. Conformance Requirements

> r[req-cry-01]
> - **`REQ-CRY-01` Signature verification:** Every `Node` with an invalid or mismatched signature MUST be rejected by Hubs and clients.

> r[req-cry-02]
> - **`REQ-CRY-02` Transport PQC:** Hubs MUST select `X25519MLKEM768` whenever the client offers it, MUST reject TLS < 1.3 on every listener (including the TCP fallback), and, when configured to require PQC, MUST refuse classical-only key shares.

> r[req-cry-03]
> - **`REQ-CRY-03` OpenMLS X-Wing roundtrip:** Two-party DM and 10-member multi-device group MUST complete key agreement, message exchange, member addition, member removal (post-compromise security), and epoch recovery across simulated packet drops.

> r[req-cry-04]
> - **`REQ-CRY-04` History bundle integrity:** Tampering with a single byte of any message inside a forwarded `HistoryBundle` MUST cause the receiving client to reject that node, with a decode or signature-verification error depending on which byte changed, and never merge it.

> r[req-cry-05]
> - **`REQ-CRY-05` Steward threshold enforcement:** A `HubFailover` or `StewardRotation` governance node with fewer than `threshold` valid distinct steward signatures MUST be rejected.

> r[req-cry-06]
> - **`REQ-CRY-06` Zero plaintext leakage:** Integration test inspecting Hub Postgres tables and blob store for an E2EE room MUST verify that zero plaintext message bodies, URLs, media bytes, thumbhashes, MIME types, topic slugs, prompt layers, or search vectors are stored server-side (matching AGENTS.md rule 3).

> r[req-cry-07]
> - **`REQ-CRY-07` Ed25519 validation agreement:** Every implementation (Rust, and any Swift/Kotlin/WASM verifier) accepts and rejects exactly what the reference ZIP 215 verifier does on the "Taming the many EdDSAs" edge-case vectors.

> r[req-cry-08]
> - **`REQ-CRY-08` Signature context separation:** A valid signature for one object type (e.g. a `SignedLabel`) MUST fail verification when presented as another type (e.g. a `Node`) over the same digest.

> r[req-cry-09]
> - **`REQ-CRY-09` Handle verification:** A handle whose DNS / well-known record and signed identity document disagree is never displayed as verified.

> r[req-cry-10]
> - **`REQ-CRY-10` Delegation certificate enforcement:** A `DelegationCert` with an invalid `delegator_signature`, expired `expires_at_ms`, mismatched `space_scope`, action outside `allowed_actions`, transitive re-delegation attempt, or revoked `cert_id` MUST be rejected by Hubs and clients.

> r[req-cry-11]
> - **`REQ-CRY-11` Key log rotation & device revocation:** A `RootRotate` entry whose `new_root_pubkeys` does not match the previous entry's `next_rotation_digest` MUST be rejected; after `DeviceCertRevoke { device_seq }`, any new node signed by that `device_seq` MUST be rejected while pre-revocation nodes remain verifiable.

> r[req-cry-12]
> - **`REQ-CRY-12` Deterministic `SpaceId` derivation:** A genesis Governance node MUST carry the all-zero `space_id` sentinel, `SpaceId` MUST equal `NodeId(genesis)`, and for E2EE spaces the MLS `group_id` MUST equal `SpaceId`.

## 6. Open Questions

- **OQ-CRY-1** *(Resolved → §2.1, `REQ-CRY-11`)*: `PrincipalId` derives from a signed genesis key-log entry committing to both `Ed25519` and `ML-DSA-65` root pubkeys plus a pre-rotated `next_rotation_digest`, with a minimal 3-op linear key log (`Genesis`, `DeviceCertIssue`/`DeviceCertRevoke`, `RootRotate`).
- **OQ-CRY-2 Per-node PQ signatures versus 1 Mbps.** An ML-DSA-65 signature is 3,309 bytes. Signing every node with it turns 1,000 messages into ~3.5 MB, about 28 s on a 1 Mbps link against `REQ-SYN-03`'s 2.5 s budget. *Recommendation:* keep per-node signatures Ed25519, and get PQ authenticity from hybrid-signed `DeviceCert`s and identity documents plus periodic hybrid-signed checkpoints: one ML-DSA signature over a Merkle root of an author's (or a Space's) recent nodes.
- **OQ-CRY-3** *(Resolved → §4, `REQ-CRY-12`)*: Genesis Governance node uses `[0u8; 32]` sentinel, `SpaceId := NodeId(genesis)` (with optional `forked_from` lineage), and MLS `group_id == SpaceId`.
- **OQ-CRY-4 Governance ordering, fork choice, and keys.** Governance nodes need a hash-linked chain with a monotonic `governance_seq`, so an old `HubFailover` cannot be replayed. Still undecided: (a) the rule when two threshold-signed nodes compete at the same position (a partition with overlapping quorums, or stolen steward keys); (b) which key signs governance (the `RootKey` for higher assurance, or a device key); (c) where governance nodes live, given that naming operations must never carve or move them.
- **OQ-CRY-5 Layer 2 and metadata in E2EE spaces.** The Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`, so it cannot run `Post` admission, carving, or ownership for E2EE rooms. Yet RFC 001 and RFC 003 assume Hub-side Layer 2, and `topics.slug` would store E2EE topic names in plaintext. *Recommendation:* in E2EE spaces, `SignedNamingOp` records (RFC 001 §3.6) travel as encrypted MLS application messages, ordered by the Hub's sequence and replayed client-side through `passband_dag`. The Hub stores no slugs, origins, or leaves for these spaces. Still open: whether `topic_id` stays visible as routing metadata.
- **OQ-CRY-6 Cross-Hub DMs.** Which Hub is Active for a DM between users with different home Hubs, how an inviter fetches the invitee's `KeyPackage`s from a foreign Hub, and how the invitee's client authenticates to that Hub.
