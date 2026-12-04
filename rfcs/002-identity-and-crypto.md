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

### 2.1 Key Hierarchy
1. **Root Identity Key (`RootKey`):** Dual-algorithm identity anchor (`Ed25519` + `ML-DSA-65` hybrid signature scheme, or `Ed25519` in v0.1 with reserved `ML-DSA-65` slot — see §2.4). `PrincipalId` is `BLAKE3("passband:principal:v1" || root_pubkeys)`.
2. **Device Signing & MLS Keys (`DeviceKey`):** Generated per device (macOS, iOS, Android, Agent runtime) inside hardware-backed storage (Apple Secure Enclave / Android Keystore / OS Keychain) and certified by a signed `DeviceCert` from `RootKey`.
3. **Human Handles:** Decoupled from `PrincipalId`. Resolved via DNS TXT (`_passband.<domain>`) or Hub well-known endpoint (`/.well-known/passband/handle/<name>`), e.g., `@ellie.cat` or `@ellie@hub.example`. Changing Hubs updates the handle pointer without breaking `PrincipalId`, DMs, or message authorship.

### 2.2 Zero-Seed-Phrase Onboarding & Recovery
Non-technical users MUST be able to sign up in under 15 seconds without writing down 24 seed words:
1. **Default Flow (Passkey + Encrypted Vault):** Client generates `RootKey` locally, encrypts it with an AEAD key derived via WebAuthn/Passkey PRF extension (or platform key), and stores the encrypted vault blob in iCloud Keychain / Google Password Manager (and optionally as an opaque encrypted backup blob on the user's chosen home Hub).
2. **Social Recovery (Optional 3-of-5 Shamir):** User designates N trusted contacts (e.g., 5 friends); `RootKey` recovery secret is split via Shamir Secret Sharing over GF(256) and each shard is encrypted to a friend's public key and stored in their client. Any K friends approving a recovery request restores `RootKey` without any server seeing the key.
3. **Full Self-Custody (Power Users):** Export/import raw `RootKey` via encrypted recovery kit or hardware security key (FIDO2/YubiKey/age).

### 2.3 Agent Principal Identity
Agents use the exact same `PrincipalId` and `DeviceCert` machinery with `PrincipalKind::Agent { operator: PrincipalId, model_hint: Option<String> }` stamped in their signed identity document so clients can transparently badge agent accounts while granting identical protocol capabilities.

### 2.4 Hybrid Post-Quantum Readiness
- **Transport:** Mandatory `X25519MLKEM768` hybrid key exchange on all QUIC/TLS 1.3 listeners (`rustls` + `aws-lc-rs` / `libcrux`), with graceful negotiation policy disallowing downgrade below TLS 1.3.
- **E2EE KEM:** OpenMLS ciphersuite using **X-Wing** (`ML-KEM-768` + `X25519`, `draft-connolly-cfrg-xwing-kem`) + `ChaCha20Poly1305` + `SHA-256` (`mls256XwingChacha20Poly1305Sha256Ed25519` or standardized IANA equivalent as OpenMLS tracks the RFC). If either ML-KEM-768 or X25519 remains unbroken, harvest-now-decrypt-later attacks fail.
- **Signatures:** `Ed25519` signed immediately in v0.1 with `Signature` enum supporting hybrid `Ed25519 + ML-DSA-65` upgrade without changing `Node` framing.

## 3. E2EE Rooms (DMs, Private Groups, Saved Vault)

### 3.1 MLS Delivery Service Mapping
The active Hub acts solely as an untrusted **Delivery Service (DS)** and **KeyPackage Store** for E2EE rooms:
- Clients publish signed MLS `KeyPackage`s to their home Hub.
- Adding/removing a device or member submits an MLS `Commit` + `Welcome` via the Hub's single-writer sequence so all members observe a total order of epochs (eliminating Matrix-style split-brain key races).
- Application messages (`NodePayload::Encrypted`) carry MLS ciphertext; the Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`.
- Inside the decrypted MLS plaintext sits the full Passband DAG `Node` payload (including `parents`, `kind`, `body`, `quotes`, and attachment decryption keys), preserving full branching/carving DAG UX inside E2EE rooms!

### 3.2 Verifiable History Catch-Up on Join
When a new member joins a private E2EE group, MLS forward secrecy intentionally prevents decrypting past epochs. Passband supports **native, opt-in history catch-up**:
1. New joiner submits a signed `HistoryRequest { space_id, since_ms_or_limit, recipient_pub_key }` (or requests via room UI).
2. Any authorized existing member (controlled by room policy: `StewardsOnly` | `AnyMember` | `Disabled`) approves the request.
3. Approver's client packages the requested slice of decrypted DAG nodes — **each still carrying its original author's signature** — into a compressed `HistoryBundle`, encrypts that single bundle to the new joiner's ephemeral X-Wing key (or current MLS epoch), uploads it as an ephemeral blob, and notifies the joiner.
4. Joiner's client decrypts the bundle, **cryptographically verifies every original author's signature** against historical room membership state, and merges the verified nodes into its local SQLite DAG cache.

**Security Tradeoff Note:** Because inner messages carry per-author signatures to guarantee that a history forwarder cannot forge quotes, private rooms default to *verifiable authorship* rather than *cryptographic deniability*. Rooms requiring strict off-the-record deniability can toggle `RoomSecurityMode::EphemeralDeniable`, which disables history forwarding and relies solely on MLS symmetric authentication.

### 3.3 E2EE Media & Link Previews
- Attachments in E2EE rooms are encrypted client-side with a fresh random 256-bit key (`ChaCha20Poly1305`) before upload; the Hub stores only opaque ciphertext blobs. The decryption key + BLAKE3 hash + blurred thumbhash travel inside the MLS ciphertext.
- Link previews in E2EE rooms MUST be fetched client-side (or via an opt-in oblivious/user-chosen proxy) — the Hub never sees plaintext URLs shared in E2EE rooms.

## 4. Community Governance & Anti-Rogue-Admin Resilience

A public or hybrid **Community** is a cryptographic root (`SpaceId`), NOT a server hostname:
- **Genesis Governance Node:** Establishes the initial **Steward Keyset** (`threshold: u8`, `stewards: Vec<PrincipalId>`, e.g., 2-of-3 or 3-of-5).
- **Root Operations Requiring M-of-N Steward Signatures:**
  - Rotating the Steward keyset (add/remove stewards, change threshold).
  - Updating the authoritative Active Hub endpoint(s) and Mirror Hub list.
  - Revoking a compromised Hub or Steward.
- **Surviving Hub Loss:** If the Active Hub goes offline, stewards sign a `HubFailover` governance node promoting a Mirror Hub; clients automatically switch while retaining identical `SpaceId`, `TopicId`s, and DAG history.
- **Surviving a Rogue Steward Majority (Clean Fork):** Because every DAG node is content-addressed and author-signed, any dissident group can anchor a new `SpaceId` referencing the last agreed governance commit as its fork point and point clients to a new Hub — preserving full conversation history cleanly like Usenet `alt.*` without erasure.

## 5. Conformance Requirements

- **`REQ-CRY-01` Signature verification:** Every `Node` with an invalid or mismatched signature MUST be rejected by Hubs and clients.
- **`REQ-CRY-02` Transport PQC:** Hub TLS 1.3 / QUIC handshake MUST negotiate `X25519MLKEM768` when supported by both peers and MUST reject TLS < 1.3.
- **`REQ-CRY-03` OpenMLS X-Wing roundtrip:** Two-party DM and 10-member multi-device group MUST complete key agreement, message exchange, member addition, member removal (post-compromise security), and epoch recovery across simulated packet drops.
- **`REQ-CRY-04` History bundle integrity:** Tampering with a single byte of any message inside a forwarded `HistoryBundle` MUST cause the receiving client to reject that node with a signature verification error.
- **`REQ-CRY-05` Steward threshold enforcement:** A `HubFailover` or `StewardRotation` governance node with fewer than `threshold` valid distinct steward signatures MUST be rejected.
- **`REQ-CRY-06` Zero plaintext leakage:** Integration test inspecting Hub Postgres tables and blob store for an E2EE room MUST verify zero plaintext message bodies, URLs, or media bytes are stored server-side.
