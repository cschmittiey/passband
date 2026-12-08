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
   - The exact bytes, the hash link, the accepted signature schemes, the replay rules, and the fork rule are pinned in §2.5.3. "Without sig" in the `PrincipalId` formula means the signature-absent entry defined there.
2. **Device Signing & MLS Keys (`DeviceKey`):** Generated per device (macOS, iOS, Android, Agent runtime) and certified via `DeviceCertIssue` with a unique monotonic `device_seq: u32` (referenced by every `Node.device_seq` in RFC 001 §2.2).
   - **Hardware backing, accurately:** Apple's Secure Enclave holds P-256, ML-KEM, and ML-DSA keys (CryptoKit, iOS/macOS 26) but not Ed25519 or X25519, which the device signing key and the MLS cipher suite (§2.4) use. So those are software keys. They are stored as this-device-only keychain/keystore items (e.g. `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and, where possible, encrypted under a hardware-bound wrapping key (a Secure Enclave P-256 key, an Android Keystore AES key). The `ML-DSA-65` half of a hybrid device key can live in the Secure Enclave on Apple platforms.
   - **Revocation:** Publishing `DeviceCertRevoke { device_seq, revoked_at_ms }` causes Hubs and clients to reject any new node signed by that `device_seq` with `authored_at_ms >= revoked_at_ms` (or received after revocation) while preserving historical nodes signed before revocation. "Received after revocation" is decided by admission evidence, never by the node's own timestamp (§2.5.4).
3. **Human Handles:** Decoupled from `PrincipalId`. Resolved via DNS TXT (`_passband.<domain>`) or Hub well-known endpoint (`/.well-known/passband/handle/<name>`), e.g., `@ellie.cat` or `@ellie@hub.example`. Changing Hubs updates the handle pointer without breaking `PrincipalId`, DMs, or message authorship.
   - Clients MUST display a handle only when both directions agree: the DNS / well-known record resolves to the `PrincipalId`, *and* the principal's signed identity document lists that handle. Otherwise they show the `PrincipalId` fingerprint. Clients SHOULD re-verify after the record's TTL and SHOULD flag mixed-script (IDN homograph) domains (`REQ-CRY-09`).
   - The "signed identity document" for handles is the root-signed `HandleClaim` (§2.5.6), not the genesis entry, so a handle can change without touching `PrincipalId`. §2.5.6 also pins the record syntax, the equality rule, and the homograph rule.

### 2.2 Zero-Seed-Phrase Onboarding & Recovery
Non-technical users MUST be able to sign up in under 15 seconds without writing down 24 seed words:
1. **Default Flow (Passkey + Encrypted Vault):** Client generates `RootKey` locally and encrypts it with an AEAD key derived via the WebAuthn/Passkey PRF extension (or a platform key). The passkey syncs through the platform credential manager (iCloud Keychain, Google Password Manager, or a third-party passkey provider). Google Password Manager does not store arbitrary app data, so the encrypted vault blob lives elsewhere: a synchronizable iCloud Keychain item on Apple platforms, or Android Block Store (end-to-end encrypted when the device has a screen lock, and handed over during the device-restore flow). The blob is already encrypted, so the copy on the user's chosen home Hub is the fallback when no platform restore happened.
2. **Social Recovery (Optional 3-of-5 Shamir):** User designates N trusted contacts (e.g., 5 friends); `RootKey` recovery secret is split via Shamir Secret Sharing over GF(256) and each shard is encrypted to a friend's public key and stored in their client. Any K friends approving a recovery request restores `RootKey` without any server seeing the key.
   - A recovery request comes from a device with no identity yet, so trustees SHOULD confirm it out of band before releasing a shard. Shards are re-encrypted to a fresh key generated by the recovering device, and the client MUST check the reconstructed `RootKey` against the `PrincipalId` before use: a bad shard is then detected, though not attributed.
3. **Full Self-Custody (Power Users):** Export/import raw `RootKey` via an encrypted recovery kit, a FIDO2 security key (`hmac-secret` / PRF), or an `age`-encrypted recovery file (optionally through a YubiKey `age` plugin).

### 2.3 Agent Principal Identity
Agents use the exact same `PrincipalId` and `DeviceCert` machinery with `PrincipalKind::Agent(AgentMetadata)` stamped in their signed identity document so clients can transparently badge agent accounts while granting identical protocol capabilities. RFC 005 §2 defines the canonical `AgentMetadata`; the model hint lives in its `display_badge`.

Anyone can name any `operator`. Clients MUST NOT display or trust an operator claim unless the operator countersigned it: an `OperatorAttestation { agent: PrincipalId, metadata_digest, issued_at_ms }` signed by the operator's key. Without it, an attacker could pin their bot on someone else's name or borrow their reputation (`REQ-AGT-06`). The digest, the signer, and the wire layout are pinned in §2.5.7.

### 2.3.1 Scoped Delegation Certificates (`DelegationCert`)
A principal (human or agent) may authorize another principal (agent or human) to act on their behalf for specific scoped operations — most notably submitting `Proposal`s (RFC 005 §4.2) — without sharing private keys or spoofing `Node.author`.

```rust
pub struct DelegationCert {
    pub cert_id: DelegationId,                 // BLAKE3 of canonical CBOR without cert_id AND delegator_signature (§2.5.2)
    pub delegator: PrincipalId,                // Principal being represented
    pub delegator_device_seq: u32,             // Delegator's certified device that signs this cert (§2.5.5)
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
- **Revocation:** `delegator` can revoke any `DelegationCert` at any time by publishing a signed `DelegationRevoke { cert_id, revoked_at_ms }` (signed under `passband:v1:delegation-revoke`) without rotating `RootKey`. Hubs and clients MUST reject any delegated node whose `cert_id` is revoked or whose `authored_at_ms > cert.expires_at_ms` (`REQ-CRY-10`). "Revoked" is forward-only, with the same admission-evidence rule as device revocation (§2.5.4), so already-committed provenance stays valid (RFC 005 §4.2).
- The derived-ID preimage, the signature preimage, the signer, `DelegatedAction`, and the `DelegationRevoke` layout are pinned in §2.5.5.

### 2.4 Hybrid Post-Quantum Readiness
- **Transport:** Hubs MUST support and prefer the `X25519MLKEM768` hybrid group (RFC 10024) on all QUIC/TLS 1.3 listeners (`rustls` + `aws-lc-rs` / `libcrux`), and official clients MUST offer it. Accepting classical-only peers (third-party clients, older browsers for `apps/web`) is operator policy; a Hub MAY require the hybrid group. QUIC is TLS 1.3-only by construction (RFC 9001), so rejecting TLS < 1.3 matters for the TCP fallback (RFC 003 §2.1).
- **E2EE KEM:** OpenMLS ciphersuite using **X-Wing** (`ML-KEM-768` + `X25519`, `draft-connolly-cfrg-xwing-kem`) + `ChaCha20Poly1305` + `SHA-256`: `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, code point `0x004D`. That code point is not IANA-registered, so in practice only OpenMLS-based stacks (and ts-mls) implement it. If either ML-KEM-768 or X25519 remains unbroken, harvest-now-decrypt-later attacks fail.
  - **IETF track:** `draft-ietf-mls-pq-ciphersuites` defines hybrid suites such as `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`, but no X-Wing suite. An MLS group cannot change cipher suite in place (RFC 9420 `ReInit` creates a new group), so the migration path needs a plan before groups accumulate history.
  - MLS authentication stays classical (Ed25519 leaf signatures). That is fine against harvest-now-decrypt-later, but a cryptographically relevant quantum computer could impersonate members of live groups until a suite with PQ signatures is adopted.
- **Signatures:** `Ed25519` signed immediately in v0.1 with `Signature` enum supporting hybrid `Ed25519 + ML-DSA-65` upgrade without changing `Node` framing. See OQ-CRY-2 for what per-node ML-DSA signatures cost on a 1 Mbps link.
  - **Validation rule:** Hubs, Mirrors, and clients MUST verify Ed25519 with one pinned rule, the ZIP 215 rules (as implemented by `ed25519-consensus`), not whatever the platform library does. Libraries disagree on edge cases (non-canonical encodings, small-order points, cofactored versus cofactorless equations). In a replicated signed DAG, a signature that is valid on one Mirror and invalid on another splits the partition (`REQ-SYN-04`). `REQ-CRY-07` adds the edge-case vectors.
  - **Domain separation:** Every signed object type has its own context string: `passband:v1:node`, `passband:v1:naming-op`, `passband:v1:key-log`, `passband:v1:device-cert`, `passband:v1:label`, `passband:v1:history-request`, `passband:v1:governance`, `passband:v1:operator-attestation`, `passband:v1:delegation-cert`, `passband:v1:delegation-revoke`, `passband:v1:capability-grant`, `passband:v1:handle-claim`. It is passed as the ML-DSA context (FIPS 204) and prefixed to the signed digest for Ed25519, so a signature over one type can never verify as another (`REQ-CRY-08`). §2.5.1 pins the exact message bytes.

### 2.5 Signed Record Wire Contract

This section pins the bytes for every identity, delegation, capability, and governance record, so that two implementations derive the same IDs, sign the same messages, and accept the same histories. `passband-proto` owns these codecs and the derived-value helpers; `passband-crypto` verifies signatures over the messages they produce and does not re-derive them (`REQ-CRY-13`).

All records are canonical CBOR (RFC 001 §2.1: deterministic, strictly decoded, never re-encoded). Records other than `Node` are CBOR **arrays** in the field order shown. Enums are arrays whose first element is a `u8` tag. `Option::None` is CBOR `null`. Fixed-width byte fields are byte strings of exactly that width. Public-key and signature widths: Ed25519 public key 32 bytes, Ed25519 signature 64 bytes, ML-DSA-65 public key 1,952 bytes, ML-DSA-65 signature 3,309 bytes (FIPS 204). A wrong width is a decode error.

#### 2.5.1 Signature contexts and the signed message
Every signature covers a 32-byte **signing digest** `d` (§2.5.2) under exactly one context string `ctx` from §2.4, encoded as its ASCII bytes with no terminator and no length prefix.
- **Ed25519:** the message is `ctx || d`. Verification follows the ZIP 215 rule (§2.4, `REQ-CRY-07`). No context string is a prefix of another and `d` has a fixed width, so the message is unambiguous.
- **ML-DSA-65:** pure ML-DSA (FIPS 204 §5.2, not HashML-DSA) with message `M = d` and context string `ctx`. Hedged and deterministic signing both verify.
- **`Signature::Hybrid`:** both components sign the same `d` under the same `ctx`, and the signature is valid only if both verify. A verifier MUST NOT accept a hybrid signature on the strength of one component, and MUST reject a hybrid signature from a signer that has no ML-DSA-65 public key.
- `passband:v1:device-cert` is reserved. No v1 record is signed under it: the `DeviceCert` in `Hello` (RFC 003 §2.3) is an unsigned projection of a `DeviceCertIssue` key-log entry, checked against the replayed key log. A verifier MUST reject any signature presented under a context its record type does not name in the table below.

#### 2.5.2 Derived IDs, signing digests, and signers
For a record `R`, **`unsigned(R)`** is `R` with its signature element(s) removed and, if `R` carries its own derived ID, that ID element removed too. The remaining elements keep their order, and the array header shrinks to match. (For the `Node` map, the signature key is absent, RFC 001 §2.1.) Then `d = BLAKE3(canonical_cbor(unsigned(R)))`. Where `R` has a derived ID, the ID **is** `d`: an ID never covers itself or any signature, and the signature covers the ID. Decoders MUST recompute every embedded derived ID and reject a record whose ID does not match.

| Record | Derived ID (= `d`) | Context | Signer and key |
| --- | --- | --- | --- |
| `Node` | `NodeId` | `passband:v1:node` | `author`, device `device_seq` |
| `SignedNamingOp` (RFC 001 §3.6) | `op_id` | `passband:v1:naming-op` | `actor`, device `device_seq` |
| `KeyLogEntry` | entry digest (no embedded ID) | `passband:v1:key-log` | Root keys, hybrid only (§2.5.3) |
| `HandleClaim` | claim digest (no embedded ID) | `passband:v1:handle-claim` | `principal`'s root keys at the log head, hybrid only |
| `DelegationCert` | `cert_id` | `passband:v1:delegation-cert` | `delegator`, device `delegator_device_seq` |
| `DelegationRevoke` | revoke digest (no embedded ID) | `passband:v1:delegation-revoke` | `delegator`, device `delegator_device_seq` |
| `CapabilityGrant` (RFC 005 §2.1) | `grant_id` | `passband:v1:capability-grant` | `issued_by`, device `issuer_device_seq` |
| `OperatorAttestation` | attestation digest (no embedded ID) | `passband:v1:operator-attestation` | `operator`, device `operator_device_seq` |
| `GovernanceApproval` (§4) | none: `d` is the governance node's `NodeId` | `passband:v1:governance` | `steward`, device `device_seq` |

- **Device-signed records** accept `Signature::Ed25519`, or `Signature::Hybrid` when the named device certificate carries an ML-DSA-65 key. The signing device MUST be issued in the signer's key log and, at the record's own timestamp (`authored_at_ms`, `issued_at_ms`, or `revoked_at_ms`), MUST be unexpired (`timestamp <= expires_at_ms`) and not revoked under §2.5.4. A `GovernanceApproval` is checked at the governance node's `authored_at_ms`.
- **Historical authorization view.** Device-signed records are checked against the signer's whole replayed key log (all entries the verifier holds), not against "the root that was active then". `RootRotate` does not revoke devices issued under the previous root. An owner recovering from a stolen root rotates *and then* revokes any device the thief issued.

#### 2.5.3 Key-log bytes and replay
```text
KeyLogEntry      = [log_seq: u64, prev_entry_hash: bstr(32) / null, op: KeyLogOp, signature: Signature]
KeyLogOp         = [0, root_pubkeys: RootPubKeys, next_rotation_digest: bstr(32), kind: PrincipalKind, created_at_ms: i64]   ; Genesis
                 / [1, device_seq: u32, device_ed25519: bstr(32), device_ml_dsa_65: bstr(1952) / null, expires_at_ms: i64]   ; DeviceCertIssue
                 / [2, device_seq: u32, revoked_at_ms: i64]                                                              ; DeviceCertRevoke
                 / [3, new_root_pubkeys: RootPubKeys, next_rotation_digest: bstr(32), rotated_at_ms: i64]               ; RootRotate
RootPubKeys      = [ed25519: bstr(32), ml_dsa_65: bstr(1952)]
PrincipalKind    = [0] / [1, AgentMetadata]                    ; Human / Agent (RFC 005 §2)
AgentMetadata    = [operator: PrincipalId, display_badge: AgentBadge, runtime_kind: u8, capabilities_requested: [* u16]]
AgentBadge       = [label: tstr, model_hint: tstr / null]      ; label 1..=32 bytes, model_hint 1..=64 bytes
PrincipalKeyLog  = [* KeyLogEntry]                             ; entries in log_seq order, genesis first
```
- **Entry digest:** `entry_digest(e) = BLAKE3(canonical_cbor([log_seq, prev_entry_hash, op]))`, the §2.5.2 `d` of the entry. It is what the entry's signature covers and what the next entry's `prev_entry_hash` holds. The hash link therefore covers the signature-absent form, so signature malleability can never fork the chain, exactly as `NodeId` ignores signature bytes.
- **`PrincipalId`** `= BLAKE3("passband:v1:principal" || canonical_cbor([0, null, genesis_op]))`, i.e. the domain-separated hash of the genesis entry's signature-absent form. It differs from the genesis `entry_digest` by the domain prefix, so the two values never collide.
- **`next_rotation_digest`** `= BLAKE3("passband:v1:next-root" || canonical_cbor(next_root_pubkeys))`, over a `RootPubKeys` array.
- **Structure (decode-time):** entry `0` is `Genesis` with `prev_entry_hash = null`; every later entry has `log_seq` one greater than its predecessor, `prev_entry_hash = entry_digest(predecessor)`, and a non-`Genesis` op. `capabilities_requested` is strictly ascending with no duplicates. `runtime_kind` is `0 = McpBridge`, `1 = QuickPrompt`, `2 = ExternalClient`; unknown values are decode errors.
- **Signature schemes by operation:** every key-log entry MUST carry `Signature::Hybrid`; an Ed25519-only key-log signature is a decode error. `Genesis` is signed by its own `root_pubkeys`; `DeviceCertIssue` and `DeviceCertRevoke` by the active root keys (those of the latest `Genesis` or `RootRotate` before the entry); `RootRotate` by its own `new_root_pubkeys`, which MUST hash to the active `next_rotation_digest` (`REQ-CRY-11`).
- **Key eligibility (resolves #43):** an Ed25519 key a log entry *enrolls* (`Genesis.root_pubkeys.ed25519`, `RootRotate.new_root_pubkeys.ed25519`, `DeviceCertIssue.device_ed25519`) MUST decode to a curve point under the same decoder the ZIP 215 verifier uses, and that point MUST NOT have small order (`[8]A` is the identity, which includes the identity point itself). Verifiers refuse an entry that enrolls an ineligible key, so the log does not replay. The reason: under the cofactored ZIP 215 equation `[8][s]B = [8]R + [8][k]A`, a small-order `A` drops out, and `(R = [s]B, s)` verifies over every message, so anyone could sign as that key. This is an enrollment rule only. The raw ZIP 215 verifier, its accepted encodings (non-canonical `y`, mixed-order points), and the `REQ-CRY-07` vector verdicts do not change, and the wire encoding does not change.
- **Replay rules:** `device_seq` values in `DeviceCertIssue` are strictly increasing across the log (gaps allowed). A `DeviceCertRevoke` names an issued, not-yet-revoked `device_seq`. Timestamps in entries are informational except `expires_at_ms` and `revoked_at_ms`.
- **Forks:** two distinct validly signed entries with the same `PrincipalId` and `log_seq` are a fork, which needs the active root key, so it is evidence of root compromise. Verifiers MUST NOT pick a branch by arrival order. If exactly one branch contains a valid `RootRotate` at or after the fork point, that branch wins: the thief cannot produce one without the pre-committed standby key. Otherwise the log is **frozen** at the last entry before the fork: entries from the fork point on are ignored on every branch, and clients surface the conflict. Both branches carrying a valid `RootRotate` means the standby key was compromised too; the log stays frozen. Fork choice depends only on the set of entries held, so every verifier holding the same entries reaches the same state.

#### 2.5.4 Forward-only revocation and admission evidence
`DeviceCertRevoke` (cutoff `t = revoked_at_ms`) and `DelegationRevoke` (cutoff `t = revoked_at_ms`) both apply this rule to the records they cover: nodes, naming ops, and records signed by the revoked device, or nodes delegated under the revoked `cert_id`. Let `x` be the covered record's own timestamp.
1. `x >= t`: rejected, always.
2. `x < t`: accepted only with **prior-admission evidence**, never on `x` alone, because the holder of a stolen device key chooses `x`.
   - **Admission (live).** A Hub or client that already holds a revocation MUST refuse every covered record it has not yet admitted, whatever `x` says.
   - **Stream evidence.** When an Active Hub admits a `DeviceCertRevoke` or `DelegationRevoke`, it MUST append it as a `Frame::Record` (§2.5.8) to the ordered stream of every Space it hosts in which the affected principal (or `delegator`) holds membership, before it admits any further record from that principal in that Space. In E2EE Spaces it is appended to the ciphertext sequence the same way. A covered record is previously admitted in a Space if and only if it sits earlier than that revocation in the same `(space_id, epoch)` stream. Mirrors replicate the same order, so every verifier of that stream agrees.
   - **No stream evidence.** Records that reach a verifier outside an ordered stream (post-hoc `ImportSeed` recovery, a `HealPush` across an `epoch` change, a `HistoryBundle`, RFC 003 §1.4, §3.2) have no admission evidence. For these, verifiers fall back to rule 1 alone. This residual risk is explicit: a thief can backdate into these paths. Owners SHOULD therefore set `revoked_at_ms` to the earliest suspected compromise time, not to the moment of revocation.

#### 2.5.5 Delegation certificates, revocations, and capability grants
```text
DelegationCert   = [cert_id: bstr(32), delegator: PrincipalId, delegator_device_seq: u32, delegate: PrincipalId,
                    space_scope: SpaceId / null, allowed_actions: [+ DelegatedAction], issued_at_ms: i64,
                    expires_at_ms: i64, delegator_signature: Signature]
DelegatedAction  = [0, action_kind: u8]                        ; Propose: action_kind = the ProposedAction tag (RFC 005 §4)
DelegationRevoke = [cert_id: bstr(32), delegator: PrincipalId, delegator_device_seq: u32, revoked_at_ms: i64, signature: Signature]
CapabilityGrant  = [grant_id: bstr(32), subject: PrincipalId, scope: CapabilityScope, capabilities: [* u16],
                    issued_by: PrincipalId, issuer_device_seq: u32, issued_at_ms: i64, expires_at_ms: i64 / null,
                    signature: Signature]
CapabilityScope  = [0, space_id: SpaceId] / [1, space_id: SpaceId, topic_id: TopicId]
```
- `cert_id = BLAKE3(canonical_cbor(unsigned(cert)))`, a 7-element array; `grant_id` likewise over 7 elements. Each is then the signing digest (§2.5.2). Vectors for both preimages are in `passband-proto/testdata/identity/`.
- **Delegation shape (decode-time):** `delegator != delegate`; `allowed_actions` is non-empty and strictly ascending by `action_kind` (so duplicate-free); `issued_at_ms < expires_at_ms`. `DelegatedAction` authorizes a *kind* of proposal (`Propose(NameTopic)`, matching RFC 005 §4.2's "covers the `ProposedAction` variant"), not one specific instance. The only v1 variant is `Propose`; other tags are reserved and are decode errors.
- **No transitive re-delegation** follows from the signer rule. A cert is valid only under a device key of its own `delegator`, and a `DelegationRef` resolves exactly one cert whose `delegate == Node.author`. Verifiers MUST NOT follow chains.
- **`DelegationRevoke`** names `delegator` and its device, so a verifier can check it before it holds the cert. It applies only if `delegator == cert.delegator`. A revoke for an unknown cert is kept and applied when the cert arrives. Revocation is permanent.
- **Grant shape (decode-time):** `capabilities` is strictly ascending and duplicate-free; an empty set is valid (it revokes, RFC 005 §2.1); if `expires_at_ms` is set, `issued_at_ms < expires_at_ms`. Whether `issued_by` may issue the grant is capability policy (RFC 005, M1-09); this section pins only its bytes and its signature.

#### 2.5.6 Handle claims and handle resolution
```text
HandleClaim = [principal: PrincipalId, claim_seq: u64, handles: [* tstr], issued_at_ms: i64, signature: Signature]
```
- **Signer and freshness.** Signed under `passband:v1:handle-claim` by the root keys active at the head of `principal`'s key log, with `Signature::Hybrid` only. A claim signed by a superseded root is ignored, so a rotating client republishes its claim with the new root. The valid claim with the highest `claim_seq` is current, and its `handles` list *replaces* earlier ones. Two different valid claims with the same `claim_seq` are equivocation: no handle of that principal verifies until a higher `claim_seq` appears. `PrincipalId` never changes with handles.
- **Canonical handle form** (the only form on the wire and the unit of equality, compared byte for byte):
  - a domain handle `@example.com` is stored as `example.com`;
  - a Hub handle `@name@hub.example` is stored as `name@hub.example`;
  - `domain` is 2 or more dot-separated LDH labels, each `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, at most 253 bytes in total, with no trailing dot. Internationalized labels appear only as A-labels (`xn--…`);
  - `name` is `[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?`.
  - `handles` is strictly ascending bytewise, duplicate-free, and holds at most 8 entries. A non-canonical handle is a decode error.
- **Input normalization (UI, not wire):** strip a leading `@`, then apply UTS #46 `ToASCII` (nontransitional, `CheckHyphens`, `CheckBidi`, `CheckJoiners`, `UseSTD3ASCIIRules`) to the domain and ASCII-lowercase the `name`. A result that does not match the canonical grammar is not a handle.
- **Forward record.** A domain handle resolves through the DNS TXT RRset at `_passband.<domain>`. Within each TXT record, character-strings are concatenated with no separator. Records of the form `passband-principal=<64 lowercase hex>` are collected and all other records are ignored. The handle resolves only if exactly one distinct `PrincipalId` results. A Hub handle resolves through `GET https://<host>/.well-known/passband/handle/<name>`, which MUST return `200` with a body that is exactly one `passband-principal=<64 lowercase hex>` line (an optional single trailing `\n`). Clients do not follow redirects, and any other response leaves the handle unresolved. Clients re-verify after the DNS TTL or the HTTP `max-age` (default and maximum 24 h).
- **Verified** (`REQ-CRY-09`) means the forward record resolves to `P`, *and* `P`'s current `HandleClaim` lists that exact canonical handle, *and* the display form passes the homograph rule. Under the homograph rule, any label whose U-label form fails the UTS #39 §5.2 *Highly Restrictive* level is never shown as verified (stricter than §2.1's "SHOULD flag"). Otherwise clients show the `PrincipalId` fingerprint.

#### 2.5.7 Operator attestations
```text
OperatorAttestation = [agent: PrincipalId, operator: PrincipalId, operator_device_seq: u32,
                       metadata_digest: bstr(32), issued_at_ms: i64, signature: Signature]
metadata_digest     = BLAKE3("passband:v1:agent-metadata" || canonical_cbor(AgentMetadata))
```
- The attestation digest is `BLAKE3(canonical_cbor([agent, operator, operator_device_seq, metadata_digest, issued_at_ms]))`, signed under `passband:v1:operator-attestation` by `operator`'s device `operator_device_seq` (§2.5.2).
- It is valid only if `agent`'s genesis `kind` is `Agent(m)`, `m.operator == operator`, and `metadata_digest` matches `m`. `AgentMetadata` lives in the genesis entry, so it is immutable and the attestation binds to it for the agent's lifetime. Withdrawing an attestation is not specified yet (OQ-CRY-7).

#### 2.5.8 Transport
Signed records other than nodes and naming ops travel as one tagged union, used by the stream frame `Frame::Record` (frame tag `10`) and by `ImportSeed`:
```text
SignedRecord = [0, principal: PrincipalId, entry: KeyLogEntry]
             / [1, claim: HandleClaim] / [2, attestation: OperatorAttestation]
             / [3, cert: DelegationCert] / [4, revoke: DelegationRevoke]
             / [5, grant: CapabilityGrant] / [6, approval: GovernanceApproval]
ImportSeed   = [nodes: [* WireNode], naming_ops: [* SignedNamingOp], key_logs: [* PrincipalKeyLog],
                records: [* SignedRecord], governance_nodes: [* WireNode], blobs: [* [bstr(32), bstr]]]
```
A `SignedRecord::KeyLogEntry` names its `principal`. A receiver appends the entry only if it extends (or forks, §2.5.3) the log it holds for that principal, and fetches missing entries otherwise.

#### 2.5.9 Vectors
`crates/passband-proto/testdata/identity/` holds, for every record type above, the signed bytes, `unsigned(R)`, `d`, the context, and the Ed25519 message `ctx || d`, plus negative vectors that MUST be rejected at decode: a mismatched embedded ID, a non-genesis entry at `log_seq` 0, a broken `prev_entry_hash`, an Ed25519-only key-log signature, a wrong ML-DSA-65 key width, an unsorted capability set, a non-canonical or unsorted handle, a self-delegation, and an unknown `DelegatedAction` tag. Signature-validity vectors (ZIP 215 edge cases and real key pairs) ship with `passband-crypto` (M1-04).

## 3. E2EE Rooms (DMs, Private Groups, Saved Vault)

### 3.1 MLS Delivery Service Mapping
The active Hub acts solely as an untrusted **Delivery Service (DS)** and **KeyPackage Store** for E2EE rooms:
- Clients publish signed MLS `KeyPackage`s to their home Hub. The Hub MUST hand out each `KeyPackage` at most once, except a client-designated "last resort" `KeyPackage` (RFC 9750 §5.1). Clients SHOULD keep enough fresh ones published that the last resort is rarely used. Cross-Hub fetches for DMs: OQ-CRY-6.
- Adding/removing a device or member submits an MLS `Commit` + `Welcome` via the Hub's single-writer sequence so all members observe a total order of epochs (eliminating Matrix-style split-brain key races). §3.4 pins the authenticated wire contract that carries these, its acknowledgement semantics, and the cursor rules a client must follow.
- Application messages (`NodePayload::Encrypted`) carry MLS ciphertext; the Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`. These envelopes are stored apart from `dag_nodes` (RFC 003 §3.1), and the Hub cannot run Layer 2 operations on them (OQ-CRY-5).
- Inside the decrypted MLS plaintext sits the full Passband DAG `Node` payload (including `parents`, `kind`, `body`, `quotes`, and attachment decryption keys), preserving full branching/carving DAG UX inside E2EE rooms!

#### 3.1.1 MLS profile (pinned by M1-05)
These choices are not in RFC 9420 and two implementations must make them the same way:
- **Group id.** The MLS `group_id` is the 32 `SpaceId` bytes (§4, `REQ-CRY-12`). A `Welcome` or message for any other group id is refused.
- **Leaf credential.** A `BasicCredential` whose identity is `principal_id (32 bytes) || device_seq (u32, big-endian)`, 36 bytes. The leaf's MLS signature key MUST equal that device's certified `device_ed25519` (§2.1 item 2, §2.5.3). Every receiver checks each leaf it learns about (in a `KeyPackage`, a `Welcome`'s tree, an `Add`, an `Update`, or a commit's update path) against the replayed key log at its own current time: the device must be issued, unexpired, and not revoked. MLS signs `SignContent` (a TLS length prefix, then `"MLS 1.0 " || label`), and every Passband record signature starts with an ASCII `passband:v1:` context (§2.5.1), so sharing the device key across the two cannot make one protocol's signature valid in the other.
- **Wire format.** Pure ciphertext (RFC 9420 §6.2: handshake messages are `PrivateMessage`s too), so the Hub can order commits by epoch without learning who was added or removed. A receiver refuses any `PublicMessage`, which also refuses external commits (OpenMLS exempts those from its own wire-format policy), and checks the content type before any ratchet moves, so a commit misrouted into the application path is not consumed. The ratchet tree travels in the `Welcome` (`ratchet_tree` extension).
- **Invite authority (gap).** A `Welcome` proves the tree is signed by a certified device in a group whose id is the `SpaceId`, not that the inviter may invite into that space: any certified device can start its own group under a public `SpaceId`. The joiner learns the inviter's leaf and MUST check it against the space's membership or governance before trusting the group. Binding a `Welcome` to an authenticated invite is not specified yet (#71).
- **Application plaintext.** Exactly the canonical CBOR of one signed `WireNode` (RFC 001 §2.1: node plus optional payload). A receiver accepts it only if it decodes canonically, belongs to the group's space, and its `author`/`device_seq` are the MLS sender's leaf, and only then checks the inner author signature. In `VerifiableAuthorship` rooms this is what makes §3.2 forwarding possible. **Gap:** v1 sends signed inner nodes in `EphemeralDeniable` rooms too. That mode refuses history forwarding (§3.2.1), but omitting the inner signatures (the Security Tradeoff Note below) needs an unsigned inner-node shape that RFC 001 does not define yet (#74).
- **Commit ordering.** A device stages a commit and merges it only after the Hub sequences it. If the Hub sequences a different commit for the same epoch first, the staged one is discarded and the device processes the winner. A commit whose `epoch` label differs from its MLS epoch, or that is for any epoch but the current one, is refused without changing state, so a device that missed commits recovers by replaying the Hub's log in sequence order. Processing a commit is transactional: if a Passband check refuses it (for example, the receiver has not fetched a new member's key log yet), the stored group state, including the handshake ratchet, is unchanged and the same commit applies on retry. A device keeps its own staged commit until a competing one is proven and merged. **Gap:** leaves are checked at the receiver's current time, so a device replaying an old log can be stuck at an `Add` whose device has since expired or been revoked. Checking leaves at an authenticated historical time, or requiring a fresh rejoin, is not specified yet (#72).
- **Tolerances.** Receivers keep secrets for 4 past epochs, tolerate 32 out-of-order generations per sender, and ratchet forward at most 1,000 generations.

### 3.2 Verifiable History Catch-Up on Join
When a new member joins a private E2EE group, MLS forward secrecy intentionally prevents decrypting past epochs. Passband supports **native, opt-in history catch-up**:
1. New joiner submits a signed `HistoryRequest { space_id, since_ms_or_limit, recipient_pub_key }` (or requests via room UI). `recipient_pub_key` MUST be signed by the joiner's certified device key, so an approver cannot be tricked into encrypting to someone else.
2. Any authorized existing member (controlled by room policy: `StewardsOnly` | `AnyMember` | `Disabled`) approves the request.
3. Approver's client packages the requested slice of decrypted DAG nodes — **each still carrying its original author's signature** — into a compressed `HistoryBundle`, encrypts that single bundle to the new joiner's ephemeral X-Wing key (or current MLS epoch), uploads it as an ephemeral blob, and notifies the joiner.
4. Joiner's client decrypts the bundle, **cryptographically verifies every original author's signature** against historical room membership state, and merges the verified nodes into its local SQLite DAG cache.
   - The joiner cannot decrypt past epochs, so the bundle MUST carry the membership evidence it is checked against (the signed membership changes for the covered range).
   - Signatures prove authorship, not completeness: a forwarder can leave nodes out. The joiner detects omissions through the DAG itself, since every node's `parents` must be in the bundle or before its declared cut, and marks the gaps.

#### 3.2.1 History request and bundle bytes (pinned by M1-05)
```text
SignedHistoryRequest = [space_id: bstr(32), since: SinceSpec, recipient_pub_key: bstr(1216),
                        requester: PrincipalId, device_seq: u32, requested_at_ms: i64, signature: Signature]
SinceSpec            = [0, since_ms: i64] / [1, last_n: u32]
HistoryBundle        = [space_id: bstr(32), entries: [* [node_id: bstr(32), wire_node: bstr]]]   ; plaintext
SealedHistoryBundle  = [kem_output: bstr, ciphertext: bstr]
```
- **Request.** `d = BLAKE3(canonical_cbor(unsigned(request)))`, the first six elements (§2.5.2), signed under `passband:v1:history-request` by `requester`'s device `device_seq` at `requested_at_ms` with the device-signed-record rules of §2.5.2. `recipient_pub_key` is an X-Wing (draft-06) public key, which is how the joiner's signature binds the key the bundle is sealed to.
- **Approval.** The approving device must still be in the group. It refuses before reading the request when the room is `EphemeralDeniable` (forwarding is off; it is never downgraded to unsigned history), then applies the room policy (`Disabled`, `StewardsOnly`, `AnyMember`), then requires the exact requesting device (`requester`, `device_seq`) to hold a leaf in the group and the request signature to verify. Before sealing, the approver refuses any node whose `space_id` is not the request's: once sealed, the plaintext belongs to the joiner.
- **Seal.** Single-shot HPKE (RFC 9180, base mode) with KEM X-Wing draft-06, KDF HKDF-SHA256, AEAD ChaCha20-Poly1305, to `recipient_pub_key`, with `info = "passband:v1:history-bundle" || space_id` and `aad = d` of the request. The bundle therefore opens only as the answer to that exact signed request. Compression is not applied in v1.
- **Entries** carry the exact signed `WireNode` bytes the approver holds (never re-encoded, RFC 001 §2.1) and the `NodeId` the approver declares for them.
- **Verify.** The joiner rejects the whole bundle at the first entry that does not decode canonically (this includes a payload that does not match its digest), does not hash to its declared `NodeId`, repeats a `NodeId`, names another space, was authored while its author was not a member, or whose author signature does not verify under the device rules. A bundle has no stream evidence, so revocation falls back to rule 1 alone (§2.5.4): a node authored before its device's cutoff verifies, one at or after it does not. The error names the entry's declared `NodeId` (`REQ-CRY-04`).
- Still open: carrying the signed membership evidence inside the bundle (step 4 above) and reporting DAG gaps; v1 takes the membership view as a verifier input. Membership is checked at the node's own `authored_at_ms`, which the author chose, so v1 proves "a member at the claimed time", not admission during that span (#73).

**Security Tradeoff Note:** Because inner messages carry per-author signatures to guarantee that a history forwarder cannot forge quotes, private rooms default to *verifiable authorship* rather than *cryptographic deniability*. Rooms that want less transferable evidence can toggle `RoomSecurityMode::EphemeralDeniable`, which disables history forwarding and omits the inner `Node` signatures. That is **not** cryptographic deniability: MLS signs every message with the sender's leaf signature key (RFC 9420), and RFC 9750 §8.2.3 makes no deniability claim. RFC 9750 §8.2.1 notes that content can be deniable only if signature keys are exchanged over a deniable channel first. Until Passband does that, the mode should be named for what it delivers (e.g. `NoTransferableSignatures`), and the UI must not promise off-the-record deniability.

### 3.3 E2EE Media & Link Previews
- Attachments in E2EE rooms are encrypted client-side with a fresh random 256-bit key (`ChaCha20Poly1305`) before upload; the Hub stores only opaque ciphertext blobs. The decryption key + BLAKE3 hash + blurred thumbhash travel inside the MLS ciphertext.
  - Large attachments MUST use a chunked streaming AEAD (for example 64 KiB segments with a per-segment counter nonce and a final-segment flag, like `age`'s STREAM construction). Clients can then decrypt and render progressively instead of buffering whole files before the tag verifies.
  - The Hub MUST NOT receive any plaintext digest of E2EE media, since that would let it confirm that a known file was shared. `blob_hash` is computed over the ciphertext. Clients SHOULD pad E2EE blobs (e.g. Padmé) to hide exact sizes.
- Link previews in E2EE rooms MUST be fetched client-side (or via an opt-in oblivious/user-chosen proxy) — the Hub never sees plaintext URLs shared in E2EE rooms. Recipients MUST NOT fetch previews for E2EE links on their own; they render only the sender-attached `UnfurlCard` (RFC 004 §4.2), so opening a conversation never reveals a recipient's IP address to the linked site.

### 3.4 Authenticated MLS Delivery Wire Contract

§3.1 names the Hub as an untrusted Delivery Service and §3.1.1 pins the MLS profile, but neither says what an *authenticated client* actually sends to reach that service. Without that, the Hub's internal MLS surface (`MlsService`, `EncryptedBlobs`, `HistoryBlobs`) is a library with no interoperable caller, and no two clients can agree on what an acknowledgement means.

This section is the wire contract. It is **RFC-only**: it adds no store method, no frame, and no crypto helper, and it changes no MLS behavior pinned in §3.1.1. The frames below are the shape `passband-proto` must carry and `passband-hub` must serve; each vector in §3.4.11 is a golden fixture for `REQ-WIRE-01` once the codecs exist.

**Everything here is ciphertext plus routing metadata.** No frame in this section carries a body, a URL, a slug, an inner `NodeId`, a plaintext digest, a MIME type, or a thumbhash (`REQ-CRY-06`). The 32-byte fields are all opaque addresses over **ciphertext**: `package_ref` (an MLS `KeyPackageRef`), `ciphertext_hash` (BLAKE3 over whole ciphertext), and `bundle_hash` (BLAKE3 over a sealed bundle). None of them is an inner node hash, and the Hub MUST NOT resolve any of them against a DAG object.

#### 3.4.1 Two different epochs, never interchangeable

Two unrelated numbers are both called "epoch", and every frame below says which one it means:

- **Stream epoch** (`StreamCursor.epoch`, RFC 003 §2.2): a random 64-bit id the Hub mints on a stream reset or failover. Shared with signed Spaces. It appears only in the `Hello` cursor and in `MlsSyncRequest` / `MlsSyncBatch`.
- **Group epoch** (RFC 9420): the MLS epoch of the group, advanced by exactly one per accepted commit.

A failover resets the stream epoch and leaves the group epoch untouched; a commit advances the group epoch and leaves the stream epoch untouched. A receiver that compares one against the other concludes it is permanently out of sync and never recovers.

#### 3.4.2 One ciphertext sequence, two projections

A Space has exactly **one** `seq` counter, and MLS commits and MLS application messages both consume it (RFC 003 §3.1 `space_events`, kinds 2 and 3). There is no second counter and no per-kind numbering. Three rules follow, and they bind clients as much as the Hub:

1. **A gap in one projection is an event in the other.** A client at `seq = 40` that asks for messages and next sees `seq = 42` has not lost a message: `41` is a commit. Clients advance through the **unfiltered** sequence and apply strictly in order.
2. **Ordering is causal.** An application message at group epoch *e* cannot be applied before the commit that produced *e*. Because both live in one sequence, in-order application is sufficient and out-of-order application is never safe.
3. **`DELTA_WINDOW` and the frontier diff do not apply.** RFC 003 §2.3 sends a client to a frontier exchange when it is too far behind or the epoch changed. An E2EE Space has no Hub-visible DAG, so there is nothing to diff; its only recovery path is the ciphertext sequence via `MlsSyncRequest`, page by page. A Hub MUST NOT answer an E2EE cursor with `FrontierDiff`, and a client that receives one has found a Hub defect, not a resync.
   > **Where the code stands, stated plainly.** `passband_hub::sync::plan_sync` returns `FrontierDiff` on an epoch change or an over-window gap, and `HubStore::frames_between` refuses an E2EE Space outright, so **an E2EE Space cannot delta-sync at all through the signed-Space path today**. This contract is what replaces that path. Until the frames land the limitation is real, and it is not a client bug.
   >
   > How to check it, so this claim does not have to be taken on trust: `frames_between` opens with `if self.space_visibility(space).await? == SpaceVisibility::E2eePrivate { return Err(StoreError::WrongVisibility) }` (`crates/passband-hub/src/store/sync.rs`); `plan_sync` has no visibility check at all, it only matches `choose_plan` (`crates/passband-hub/src/sync.rs`); and `Session::hello` maps `SyncDirective::FrontierDiff` to `(cursor, Vec::new(), true)`, i.e. no frames plus a pending frontier obligation that no frame can ever discharge for an E2EE Space (`crates/passband-hub/src/session.rs`). To replace this, an E2EE plan must not call `frames_between` and `plan` must learn the Space's visibility before it picks a branch.

#### 3.4.3 Frames

Every frame below is a `Frame` variant of the ordinary length-prefixed canonical-CBOR union (RFC 003 §2.2), so it inherits `MAX_FRAME_BYTES`, the compression rule, and the batch envelope unchanged. Tags 11–27 are the MLS range.

**A frame is a two-element array, `[tag, payload]`**, where `payload` is the array of grammar fields. That envelope is not decoration: it is what `frame!` in `passband-proto/src/frames.rs` already does for tags 0–10 (`e.array(2); e.u8(tag); e.encode(value)`), and the MLS tags join that same union. So `MlsKeyPackagePublish` is `[11, [space_id, packages]]` — the tag, then the payload array — never a flat `[11, space_id, packages]`. Each grammar line below writes the payload of its frame; prepend the tag as the first element of the outer array. Nested `[* …]` entries and `MlsEvent` are inside the payload and their own leading integers are their sub-tags. `Option::None` is CBOR `null`.

```text
; each line is the PAYLOAD of frame [tag, payload]; the tag is the outer array's first element
MlsKeyPackagePublish = [space_id: bstr(32), packages: [* [package: bstr, last_resort: bool]]]
MlsKeyPackageFetch   = [space_id: bstr(32), target: [principal: bstr(32), device_seq: u32],
                            limit: u32, caller_nonce: bstr(16)]
MlsKeyPackageBatch   = [space_id: bstr(32), packages: [* KeyPackageEntry]]
KeyPackageEntry      = [package_ref: bstr(32), package: bstr, last_resort: bool, expires_at_ms: i64]

MlsCommitSubmit      = [space_id: bstr(32), source_epoch: u64, caller_nonce: bstr(16),
                            commit: bstr, welcome: bstr / null,
                            addressed: [* [principal: bstr(32), device_seq: u32]]]
MlsMessageSubmit     = [space_id: bstr(32), group_epoch: u64, caller_nonce: bstr(16),
                            ciphertext: bstr]
MlsAck               = [space_id: bstr(32), caller_nonce: bstr(16), seq: u64, kind: u8,
                            epoch: u64, deduplicated: bool, governance_head: bstr(32) / null]
MlsWelcomeFetch      = [space_id: bstr(32), after_seq: u64]
MlsWelcomeBatch      = [space_id: bstr(32),
                            welcomes: [* [seq: u64, source_epoch: u64, welcome: bstr]]]

MlsSyncRequest       = [space_id: bstr(32), stream: StreamCursor, max_events: u32]
MlsSyncBatch         = [space_id: bstr(32), stream: StreamCursor, events: [* MlsEvent]]
MlsEvent             = [0, seq: u64, source_epoch: u64, commit: bstr]           ; commit event
                     / [1, seq: u64, group_epoch: u64, ciphertext: bstr]        ; application event

MlsHistoryBundlePut  = [space_id: bstr(32), bundle_hash: bstr(32), len: u64, sealed: bstr]
MlsHistoryBundleFetch= [space_id: bstr(32), bundle_hash: bstr(32)]
MlsHistoryBundle     = [space_id: bstr(32), bundle_hash: bstr(32), sealed: bstr]

CiphertextBlobPut    = [space_id: bstr(32), ciphertext_hash: bstr(32), offset: u64,
                            total_len: u64, chunk: bstr, last: bool]
CiphertextBlobGet    = [space_id: bstr(32), ciphertext_hash: bstr(32), offset: u64,
                            want: u32]
CiphertextBlobAck    = [space_id: bstr(32), ciphertext_hash: bstr(32), received: u64,
                            total_len: u64 / null]
CiphertextBlobData   = [space_id: bstr(32), ciphertext_hash: bstr(32), offset: u64,
                            chunk: bstr, last: bool]
```

`MlsAck.kind` is `0 = Commit` and `1 = Message`. For a commit, `epoch` is the **source** group epoch the commit was labeled with; the destination epoch is `epoch + 1`, so one field suffices and no arithmetic can fault on the wire. For a message, `epoch` echoes the sender's `group_epoch`. `addressed` is the routing hint of §3.4.5, never an authorization claim. `welcome` is the HPKE-sealed Welcome that goes with `commit` and is sequenced atomically with it (§3.4.6 rule 7); it is `null` for a commit that adds nobody, and when it is non-`null` `addressed` MUST name the devices it is meant for. Every `u64`/`u32`/`i64` here is a CBOR unsigned/negative integer, shortest form.

Two frames name their object implicitly, because the request cannot name it without leaking the thing the frame exists to hide:

- `MlsWelcomeFetch` carries **no** target device. "The Welcome for me" is the caller's own `(principal, device_seq)` taken from the authenticated `Hello`, so the Hub resolves the hint against the session's device rather than against a name the caller supplied. This is the only delivery read in §3.4 whose served object is not named by the request, and it is deliberate: putting a target in the frame would let a device ask whether some other device had been added to a Space.
- `MlsSyncRequest.stream` is a `StreamCursor` (`[epoch, seq]`, RFC 003 §2.2) matched against the Space's stream, not a group epoch; §3.4.1 is the whole reason the two are typed differently.

#### 3.4.4 Per-device KeyPackage consumption

A KeyPackage is a one-use credential (`REQ-CRY-14`):

1. **Targeted, never broadcast.** A fetch names exactly one device, `(principal, device_seq)`. A Hub MUST return only packages published by that device, and MUST NOT return one device's inventory to a caller targeting another — even under the same principal.
2. **Consumption is per package, globally.** A package handed out once is dead. The tombstone is keyed on `package_ref`, not `(space, device)`, so a package consumed in one Space cannot be re-armed by publishing it into another. Re-fetching a consumed package MUST NOT return it.
3. **Last resort is a fallback, not an inventory.** Only when a device holds **no** fresh, unexpired package may the Hub return its last-resort package, at most one, and that package is never consumed.
4. **Expiry is the earlier of two clocks.** A package is unusable at `min(MLS lifetime not_after, publishing device's DeviceCert expires_at_ms)`. The Hub computes that minimum at publish time, refuses to hand out anything past it, and MUST NOT extend it because the same `package_ref` was re-published.
5. **Enumeration is a leak, and the comparison is between devices, not Spaces.** Two different questions must not be conflated. A fetch for a device whose fresh stock is exhausted, a fetch for a `device_seq` that is unknown to this Space, and a fetch for a `(principal, device_seq)` that never published here MUST all return the same well-formed `MlsKeyPackageBatch` with an empty `packages` array — an inventory answer, never a refusal — so a caller cannot tell an enrolled device from an unenrolled one, nor a device that has not published yet from one that never will. Separately, a caller with **no role in the Space** never reaches the lookup at all: the visibility fence refuses the Space with the uniform `Mls(NotEncryptedSpace)` of §3.4.9, byte-identical to the refusal for an unknown `SpaceId` and for a Space that is not `E2eePrivate`, so a non-member cannot use this frame to test whether a Space exists or whether it is encrypted. A Hub MUST NOT answer a no-role caller with an empty batch: an empty batch is itself the answer to "does this device hold packages here", and handing it to a caller that is not in the Space makes the frame a membership oracle.
6. **Hub admission is not recipient verification.** The Hub checks the package's MLS signature, suite, and leaf credential against the replayed key log on publish. The recipient MUST independently re-verify a returned package against its own key-log view at its own clock before using it in a commit (§3.1.1). A stale or forged package from a Hub must be unable to join anyone to a group. **The publish-side refusal is `Mls(DeviceNotEligible { principal, device_seq })`**: a `MlsKeyPackagePublish` whose leaf credential is not an active, unexpired, certified device in the replayed key log — unknown device, revoked device, or expired `DeviceCert` — MUST be refused naming that device, and nothing is stored. It names the submitter's own device, so it discloses nothing the caller did not already supply, and it is **never** returned by a fetch: a fetch is an inventory question answered by rules 1–5, and returning this code there would tell a caller about a device's standing.

`limit` MUST be at most 32; a Hub MAY return fewer. **A request for more is the one thing `Mls(KeyPackageLimitExceeded { limit })` means** (tag 4, `[4, limit: u32]`; renamed from `KeyPackageUnavailable`, and only the sub-code is on the wire): the field echoes the Hub's own maximum, the same pattern `Mls(CiphertextTooLarge { limit })` uses (§3.4.8 rule 4), so a client learns the cap without a second round trip. It is **never** the answer to an empty inventory: a member fetching a device that holds no fresh package gets a well-formed `MlsKeyPackageBatch` whose `packages` array is empty, and that empty batch is the answer for an exhausted device, an unenrolled `device_seq`, and a device that never published in this Space alike — rule 5. A caller with no role in the Space never reaches the lookup at all: the visibility fence refuses the Space first with `Mls(NotEncryptedSpace)` (§3.4.10), which is a different sentence of the contract, not a third kind of inventory answer. Refusing an empty fetch with a refusal code would be the enumeration oracle rule 5 forbids, and answering a no-role caller with an empty batch would be the membership oracle §3.4.9 forbids.

#### 3.4.5 Welcome routing, and what it deliberately does not prove

MLS produces **one** `Welcome` message per commit, carrying one HPKE-sealed payload per leaf the commit added; there is no way to split it into a separate frame per recipient, and the Hub cannot read who it addresses — that is the point of the ciphertext-only wire format (§3.1.1). Routing therefore uses a hint the *submitter* supplies (`REQ-CRY-15`):

- `MlsCommitSubmit` carries the Welcome itself, in `welcome`, so a commit and the Welcome that goes with it arrive in one frame and are sequenced atomically (`REQ-CRY-16`, §3.4.6 rule 7). `MlsCommitSubmit.addressed` lists the devices the submitter believes that Welcome serves.
- The Hub records the hints beside the commit and returns the Welcome to a device only through `MlsWelcomeFetch` naming a `(principal, device_seq)` present in a hint for that Space. The fetch names no device itself (§3.4.3): the Hub reads the target from the session's own device.
- A joiner knows the `package_ref`s it published, and MUST verify the returned Welcome's group id and tree signatures (§3.1.1) before trusting it. Trial-opening a Welcome not addressed to it simply fails, which is the honest outcome: it learns nothing, and no one else can make it join.
- **A hint proves nothing.** No Hub, Mirror, or client may treat an `addressed` entry as evidence of membership, invitation authority, or consent. The inviter must still be authorized somewhere, and that is the §3.1.1 "Invite authority" gap (#71). This section does not close it.
- The Hub learns "this Space added a device", which it already largely learns by serving that device's KeyPackage. Both are **metadata**, not content, and both MUST stay out of any public firehose, Recommender ingest, or log line (`REQ-ECO-01`).
- **A hint has a bounded lifetime, and it is not the commit's.** A hint is retained until the earlier of two events: the first `MlsWelcomeFetch` by the addressed device that returns that Welcome, or the Welcome TTL — the same operator-configured interval the Hub already applies to history bundles (`HistoryBlobs`'s `ttl_secs`), so one operator setting bounds both ephemeral namespaces. After that the hint is gone and the Welcome is not served again, whatever the replay window says about the commit. Tying retention to the commit instead would define nothing: commits stay replayable, so a commit-tied rule is either forever or an unbounded window in which the Hub keeps a per-device membership graph — which is exactly what OQ-CRY-8 asks about. Single-delivery is deliberate and narrows that window, so a joiner MUST persist a fetched Welcome before it attempts to join; a device that loses the bytes needs a fresh Add, not a re-fetch. Hints are not history, are never served to any device but the one they name, and MUST NOT outlive the TTL.
- **`MlsWelcomeFetch` is the one pre-membership read, and its answers are one matrix.** A joiner is not yet a member, so this frame is gated on **authenticated device possession** (`REQ-SYN-08`) plus a hint naming the session's own device, never on current membership; it is the one frame exempt from the announce rule of §3.4.10, because a joiner cannot announce a Space it has not joined (§3.4.10 bullet 4, `REQ-CRY-20`). Its answers depend only on facts the caller may learn:
  - **A hint names the session's own device** → `MlsWelcomeBatch` carrying that Welcome (and any other unexpired one addressed to it after `after_seq`). This is the hinted joiner's success path and it applies whether or not the caller holds a role yet.
  - **No hint names the session's own device, and the caller has a role in the Space** → `Mls(WelcomeNotAddressed)`. A member already knows the Space exists, so this refusal tells it nothing it did not know.
  - **No hint names the session's own device, and the caller has no role** → the uniform `Mls(NotEncryptedSpace)` of §3.4.9, byte-identical to the answer for an unknown `SpaceId` and for a Space that is not `E2eePrivate`. A non-member that has not been added therefore cannot tell a real E2EE Space from a nonexistent one, so no hint-less non-member can enumerate Spaces through this frame.
  - **A `Guest` session** → `PermissionDenied` (`REQ-ECO-04`), for every case above.

  Stating the exemption is not a loophole — the alternative is a contract whose only pre-membership frame is forbidden by its own fence — but the fourth bullet's exemption is *narrow*: it covers the possession-plus-hint gate only. Every other fence in §3.4.10 still applies, and the "no hint, no role" answer above is what keeps the frame from becoming a Space-existence oracle. `MlsWelcomeFetch` is therefore also excluded from criterion 4's no-role refusal when a hint names the caller's own device; the rest of that criterion is unaffected.

#### 3.4.6 Commit and application cursors, and what an ack means

`REQ-CRY-16` (cursors) and `REQ-CRY-17` (acknowledgements):

1. **A commit is labeled with its source epoch.** `source_epoch` is the epoch the submitter built from. The Hub MUST accept at most one commit per `(space, source_epoch)`, and stores it indexed by destination epoch `source_epoch + 1`. Any commit whose `source_epoch` is not the Space's current group epoch is refused without changing state — that includes a stale submit from several epochs back and a submit from a future epoch it cannot have built from.
2. **An off-epoch commit is a typed refusal, not silence — and `expected` is the epoch to build from.** A refused off-epoch commit gets `Mls(EpochChanged { expected, got })`, defined on two fields with two jobs: **`got` is always the rejected submit's own `source_epoch`** (the epoch that is now stale), and **`expected` is the Space's current group epoch**, which is the epoch the client must re-stage from. In the single-race case — one other device's commit for the same source epoch was sequenced first — those are adjacent numbers and `expected = got + 1`, which is what golden row 24 (`[2, 8, 7]`) and criterion 6's example show. They are **not** adjacent in general: a submit at `source_epoch = 6` against a Space already at group epoch 8 is refused with `expected = 8, got = 6`, not `expected = 7`, because retrying from 7 would be refused again and a client that assumed `got + 1` would loop forever. A submit from a **future** epoch is refused the same way, with `expected` the current epoch and `got` the future number it claimed; a client that sees `got > expected` has a corrupt or hostile local state and MUST NOT retry without re-syncing. The device discards its staged commit and processes whatever commits brought the Space to `expected` (§3.1.1) — re-fetching them through `MlsSyncRequest` if it has not seen them — and it MUST NOT re-send the same bytes.
3. **Idempotency is `caller_nonce`, scoped to the authenticated device and to the submit kind.** The key is **`(space, principal, device_seq, kind, caller_nonce)`**, where `principal` and `device_seq` are the authenticated `Hello`'s device — never anything the frame claims, and never `author`, which the Hub does not see. This is the tuple RFC 003 §2.3 and its `mls_messages` unique index already scope messages by (`(space_id, submitter_device, envelope_nonce)`), extended with `kind` so a commit and an application message can reuse the same 16 random bytes without colliding: they are separate namespaces, and a client that draws one nonce per submit must not have a commit silently shadow a message. `kind` is `0` for a commit and `1` for a message, matching `MlsAck.kind`.

   Equality is **all semantic fields of the submit**, per kind, not "the same ciphertext" — the ciphertext is the whole of a message submit but only one field of a commit:
   - A message submit is equal iff `group_epoch` and `ciphertext` both match. An equal resubmit returns the original `seq` with `deduplicated = true`, **including after the group has moved on**, so a retry across a reconnect recovers its ack instead of a spurious epoch error.
   - A commit submit is equal iff `source_epoch`, `commit`, `welcome` and `addressed` all match. `welcome` is compared as bytes including `null`, and `addressed` is compared as an ordered set of `(principal, device_seq)` — order-insensitive, duplicates ignored — because a retry that re-encodes the same hint list in another order is the same submit, while a retry that changes the Welcome or the hint set is a **different** submit and MUST NOT be deduplicated against the old one. Silently returning the old ack there would drop a Welcome or a routing hint an inviter is relying on, and the group could not reach the newcomer. A commit retry that differs in any of those fields is `Mls(NonceReuse { existing_seq })` and stores nothing: the client must draw a new nonce for a genuinely new commit.

   Anything else reusing a nonce is `Mls(NonceReuse { existing_seq })` and stores nothing. This is the E2EE analogue of `REQ-SYN-07`. RFC 003 must enforce the same key: its `mls_messages` unique index is on `(space_id, submitter_device, envelope_nonce)` and the commit table needs the matching one on `(space_id, submitter_device, kind, envelope_nonce)`; a Hub whose storage key is narrower or wider than this rule is where this guarantee quietly dies.
4. **An ack carries the governance head.** `MlsAck.governance_head` is the head the Hub believed current when it wrote, exactly as `AppendAck` carries it for signed nodes, so a client can refuse an ack from a deposed Hub (`REQ-SYN-09`). It is `null` before any head is recorded.
5. **An ack means durable, nothing more.** It says the Hub committed the ciphertext at `seq`. It is not delivery, not decryption, and not evidence a peer applied it. Clients MUST NOT render "sent" as "delivered" from an ack.
6. **Retry is deterministic.** A client that reconnects MUST resume from its `MlsSyncRequest` cursor and re-send only submits it holds no ack for. Rule 3 makes every one of those safe.
7. **A commit and its Welcome are one event.** `MlsCommitSubmit.welcome` is sequenced in the same `space_events` write as `commit`: either the row carries both and the commit counts as accepted, or neither is stored and the submit is refused. The Hub MUST NOT sequence a commit whose Welcome it separately failed to record, because a member that never receives the Welcome would be at an epoch it cannot decrypt. `welcome` is `null` for a commit that adds no leaf.
8. **Which epoch an ack echoes.** A commit ack carries the **source** epoch — the number in the `MlsCommitSubmit` it answers — never `source_epoch + 1` and never the destination. A message ack carries the sender's `group_epoch`. `Mls(EpochChanged)`, by contrast, carries `expected` (the Space's current group epoch, which is where to re-stage from) and `got` (the rejected submit's own source epoch), so the refusal and the ack are read from different fields on purpose and neither can be confused for the other. `got` has one meaning everywhere in §3.4 — the epoch the refused submit was labeled with, never "the epoch the Space had" — because those differ as soon as one commit has landed, and a single field with two meanings is how an implementer asserts the wrong number.

#### 3.4.7 History delivery

The `HistoryBundle` and its HPKE seal are pinned in §3.2.1; this pins only the transport (`REQ-CRY-19`):

- `MlsHistoryBundlePut` uploads a `SealedHistoryBundle` as opaque bytes and is **fire-and-forget in the success case**: the Hub sends **no success acknowledgement**, exactly as with `MlsKeyPackagePublish`. A failed put is answered normally — with `Mls(CiphertextHashMismatch)`, `Mls(NotEncryptedSpace)`, `PermissionDenied`, a deposed-Hub refusal, or `FrameInvalid` — so "fire-and-forget" never means "no frame can come back". There is nothing for a *success* reply to carry anyway: `bundle_hash` is already a field of the request — the uploader computed it as BLAKE3 over `sealed` (§3.2.1) — so an ack could only echo a number the caller supplied, and `MlsAck.kind` is reserved for sequence assertions (`0 = Commit`, `1 = Message`). A client learns the put succeeded by fetching the hash, which criterion 10 does, and it MUST NOT read silence as success. The Hub MUST NOT decrypt the bundle or infer the recipient, the covered range, or the node count.
- **The hash binds the bytes at put, not at fetch.** Hashing is not decrypting, so the Hub MUST check `bundle_hash == BLAKE3(sealed)` before it stores a bundle, and MUST refuse a mismatch with `Mls(CiphertextHashMismatch { ciphertext_hash: bundle_hash })` — the same code and the same check §3.4.8 rule 3 applies to a ciphertext blob. Without that check a mislabeled bundle produces exactly the observable the last bullet below uses for "wrong recipient" (a fetch whose bytes the caller cannot open), so neither a client nor criterion 10 could tell a corrupt upload from an unauthorized one. A client MUST still re-derive the hash over the fetched `sealed` before opening it, because it trusts no Hub.
- Uploader and fetcher MUST both be authenticated devices of the Space. A guest is refused (`REQ-ECO-04`).
- A bundle lives in its own namespace with a fixed TTL. Re-uploading the same `bundle_hash` MUST NOT extend the deadline, so no member can pin an ephemeral bundle indefinitely.
- A bundle MUST NOT be registered as a durable attachment: no `blobs` row, no `blob_refs` row, and never served to a reader that is not a member of that Space.
- **Refusal shape: membership is hidden, the hash is not.** An unknown, expired, or otherwise unavailable bundle is refused with `Mls(HistoryBundleUnavailable { bundle_hash })`, which echoes the hash the caller already supplied — so it reveals nothing the caller did not know. What MUST NOT be distinguishable is *why* it was unavailable: a hash that never existed, one past its TTL, and one already garbage-collected all return that same code with the same hash, so the code answers "this bundle is not available to you" without saying whether the bundle ever existed. Reaching the frame at all already requires an authenticated device with a role in the Space (the fence below); a caller with no role gets `Mls(NotEncryptedSpace)` from the visibility check before the bundle is ever looked up, and that is the uniform refusal §3.4.9 pins. The hash echo is therefore not a leak of membership, and this bullet does not claim more than it can: a caller who is a member learns whether a hash resolves, which it must in order to fetch it.
- **Who may open a bundle is the seal's decision, not the Hub's.** The Hub cannot tell which device a `SealedHistoryBundle` is for, and the first bullet above forbids it from inferring that. Recipient binding is therefore cryptographic and decided on the client: §3.2.1 seals the bundle to the `recipient_pub_key` that the requester's own signature bound, with `aad = d` of that exact request, so the bundle opens only as the answer to the `SignedHistoryRequest` the joiner signed. A Hub MUST NOT be asked to decide "is this caller the addressee" and MUST NOT return `Mls(HistoryBundleUnavailable)` for a bundle it is merely serving to a member who is not the addressee — the bytes served are identical either way, and refusing on a fact the Hub cannot observe would be an unenforceable rule. The observable is that the non-addressee's HPKE open fails. Nothing in this contract consumes a bundle, so single use is not claimed here for any recipient. Hub-enforced binding and Hub-visible single use were **rejected** by owner decision (Ellie, 2026-12-08, recorded in OQ-CRY-11 as resolved), because both need a fact the Hub cannot see; the only Hub-side check this section adds is the hash at put, in the bullet above, which is about the bytes and not about who may open them.

#### 3.4.8 Bounded ciphertext-only blob transfer

§3.3 requires chunked AEAD and `REQ-CRY-06` forbids any plaintext digest. This makes the *transport* chunked and resumable, so a 1 Mbps client needs neither whole-file buffering nor a restart after one dropped segment (`REQ-CRY-18`):

1. **The client declares the address up front.** `ciphertext_hash` is BLAKE3 over the **whole ciphertext** and `total_len` is its length; the client computes both before the first byte, because it is the one encrypting.
2. **Chunks are monotone and gapless.** A chunk's `offset` MUST equal the number of bytes the Hub has already accepted for that `(space, ciphertext_hash)`. A skipping or overlapping offset is `Mls(ChunkOutOfOrder)`. A short read is an error, never a partial accept.
3. **Nothing is visible until complete and verified.** A Hub MUST NOT write a `blobs` row or a `blob_refs` reference until the `last: true` chunk arrives and the running hash over the assembled ciphertext equals `ciphertext_hash`. A mismatch is `Mls(CiphertextHashMismatch { ciphertext_hash })` and the partial upload is dropped. A client-claimed hash therefore never grants one Space access to another Space's object.
4. **Bounds belong to the operator.** `total_len` MUST be within the Hub's configured maximum and `chunk` MUST fit `MAX_FRAME_BYTES`. An oversized `total_len` is `Mls(CiphertextTooLarge { limit })`, answered from the declared length before any body is stored.
5. **Downloads are ranged.** `CiphertextBlobGet` names `offset` and `want`; `CiphertextBlobData` echoes the offset it answers. A client resumes from `CiphertextBlobAck.received`, which is authoritative because the Hub computed it from ciphertext it holds.
6. **No metadata, ever.** The Hub MUST NOT store or serve a `mime_type`, `thumbhash`, plaintext length, or file name for an encrypted blob; the schema already enforces the first two with a `CHECK` (RFC 003 §3.1).
7. **Blobs are Space-scoped.** A blob is served only to a device authenticated in a Space that references it, and only in an `E2eePrivate` Space. Knowing a `ciphertext_hash` MUST NOT authorize a download.

#### 3.4.9 Refusal codes

The closed `RefusalCode` set (RFC 001 §3.5) has no MLS member, so today these failures surface as a Hub-internal error or, worse, as `DisconnectedRun`, which means "a carve run is disconnected" and tells a client nothing true. This contract adds one tag with a nested sub-tag, `[16, [sub, …]]`. It is additive: no existing vector changes.

```text
Mls = [0]                                          ; NotEncryptedSpace
    / [1, detail: u8]                              ; FrameInvalid
    / [2, expected_source: u64, got_source: u64]   ; EpochChanged
    / [3, existing_seq: u64]                       ; NonceReuse
    / [4, limit: u32]                              ; KeyPackageLimitExceeded
    / [5]                                          ; WelcomeNotAddressed
    / [6, ciphertext_hash: bstr(32)]               ; CiphertextHashMismatch
    / [7, limit: u64]                              ; CiphertextTooLarge
    / [8, bundle_hash: bstr(32)]                   ; HistoryBundleUnavailable
    / [9, expected_offset: u64, got_offset: u64]   ; ChunkOutOfOrder
    / [10, [principal: bstr(32), device_seq: u32]] ; DeviceNotEligible
```

`detail` in `FrameInvalid` is implementation-defined and MUST NOT be relied on by a client. `Mls(NotEncryptedSpace)` is the uniform refusal for "you cannot have this Space": it is returned for a Space that is not `E2eePrivate`, for an unknown `SpaceId`, **and** for a real `E2eePrivate` Space the caller has no role in. All three MUST produce byte-identical refusals, so the code cannot be used to enumerate Spaces or to learn whether a Space exists. Named `NotEncryptedSpace` because that is the most common cause; the indistinguishability is the load-bearing part.

#### 3.4.10 The fences every one of these frames keeps

`REQ-CRY-20`. No frame here is exempt from an existing rule **except as a bullet below states**, and none may become an unauthenticated route to a store method (the failure mode #83 exists to prevent):

- **Possession (`REQ-SYN-08`):** each requires a `Hello::Authenticated` session whose possession proof verified against this connection's TLS exporter. A `DeviceCert` alone buys nothing.
- **Visibility (`REQ-ECO-01`, `REQ-CRY-06`):** every store path checks `E2eePrivate` and refuses a signed Space.
- **Guest refusal (`REQ-ECO-04`):** `authorize_inbound` refuses all of them to a `Guest` session.
- **Session scope:** a device may touch only a Space it announced in its own `Hello` cursor — with the single exception pinned in §3.4.5, `MlsWelcomeFetch`, which exists for a joiner that is not yet a member and is gated on a hint naming its own device.
- **Active-Hub fencing (`REQ-SYN-09`):** once a deposed Hub has seen a newer governance head that does not name it, it MUST refuse MLS publish, consume, commit, message, history put, and blob put, and MUST refuse to serve them. `MlsAck.governance_head` is how the client checks the same property from its side.
  > **Where the code stands, stated plainly.** `HubStore::publish_key_package`, `take_key_packages`, `append_mls_message`, `append_mls_commit`, and `register_encrypted_blob` all take the Space lock but never call `require_active()`, while `append_post` and the naming paths do. So a deposed Hub **can** still accept MLS writes today. That is a code gap against `REQ-SYN-09`, not a spec gap, and closing it belongs with the frames rather than in a docs-only PR.
  >
  > How to check it: `require_active` has exactly three call sites (`append_signed` in `crates/passband-hub/src/store/public.rs`, and two in `store/naming.rs`), and `store/private.rs` contains none. Every private *writer* in that file already opens a `write_space` transaction, which reads `governance_head` under the lock, so the fix is mechanical: call `require_active()` there and map `StoreError::Deposed` the way `append_post` already does. The two read paths (`fetch_mls_commits`, `fetch_mls_messages`) do not take `write_space` and would need their own decision. None of this is in the present PR, which changes no code.

#### 3.4.11 Worked vectors

Each row below was produced by an independent strict canonical-CBOR encoder, then re-decoded by a separate decoder that rejects non-shortest integers and lengths, requires exact consumption of every byte, and re-encodes to identical bytes. Every row was additionally checked against the shape §3.4.3 declares for its tag and against the cross-field rules of §3.4.2, §3.4.6 and §3.4.8, so no row may encode a shape the grammar forbids. Fixed inputs: `space_id = 0x11 × 32`, `principal = 0x33 × 32`, `device_seq = 3`, `caller_nonce = 0x22 / 0x23 / 0x24 × 16`, `ciphertext_hash = 0xa1 × 32`, `package_ref = 0x5b × 32`, `bundle_hash = 0xb2 × 32`, `governance_head = 0x44 × 32`, `KeyPackage = 0x0a0001 || 0x77 × 24` (27 B), ciphertext chunk `0x5a × 16`, `expires_at_ms = 1798761600000`.

| # | Frame | Bytes | Canonical hex |
| --- | --- | --- | --- |
| 1 | `MlsKeyPackagePublish` | 69 | `820b82582011111111111111111111111111111111111111111111111111111111111111118182581b0a0001777777777777777777777777777777777777777777777777f4` |
| 2 | `MlsKeyPackageFetch` | 91 | `820c8458201111111111111111111111111111111111111111111111111111111111111111825820333333333333333333333333333333333333333333333333333333333333333303085022222222222222222222222222222222` |
| 3 | `MlsKeyPackageBatch` | 112 | `820d8258201111111111111111111111111111111111111111111111111111111111111111818458205b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b581b0a0001777777777777777777777777777777777777777777777777f41b000001a2ce8bd400` |
| 4 | `MlsCommitSubmit` | 101 | `820e865820111111111111111111111111111111111111111111111111111111111111111107502323232323232323232323232323232344c0ffee0143d00d0181825820333333333333333333333333333333333333333333333333333333333333333303` |
| 5 | `MlsMessageSubmit` | 60 | `820f845820111111111111111111111111111111111111111111111111111111111111111108502424242424242424242424242424242444deadbeef` |
| 6 | `MlsAck (message)` | 93 | `821087582011111111111111111111111111111111111111111111111111111111111111115024242424242424242424242424242424182a0108f458204444444444444444444444444444444444444444444444444444444444444444` |
| 7 | `MlsAck (commit)` | 93 | `82108758201111111111111111111111111111111111111111111111111111111111111111502323232323232323232323232323232318290007f458204444444444444444444444444444444444444444444444444444444444444444` |
| 8 | `MlsAck (deduplicated)` | 93 | `82108758201111111111111111111111111111111111111111111111111111111111111111502323232323232323232323232323232318290007f558204444444444444444444444444444444444444444444444444444444444444444` |
| 9 | `MlsWelcomeFetch` | 38 | `8211825820111111111111111111111111111111111111111111111111111111111111111100` |
| 10 | `MlsWelcomeBatch` | 46 | `82128258201111111111111111111111111111111111111111111111111111111111111111818318290743d00d01` |
| 11 | `MlsSyncRequest` | 43 | `82138358201111111111111111111111111111111111111111111111111111111111111111820018281840` |
| 12 | `MlsSyncBatch (one commit)` | 52 | `821483582011111111111111111111111111111111111111111111111111111111111111118200182881840018290744c0ffee01` |
| 13 | `MlsSyncBatch (commit + message)` | 62 | `821483582011111111111111111111111111111111111111111111111111111111111111118200182882840018290744c0ffee018401182a0844deadbeef` |
| 14 | `MlsHistoryBundlePut` | 76 | `821584582011111111111111111111111111111111111111111111111111111111111111115820b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b20343beef01` |
| 15 | `MlsHistoryBundleFetch` | 71 | `821682582011111111111111111111111111111111111111111111111111111111111111115820b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2` |
| 16 | `MlsHistoryBundle` | 75 | `821783582011111111111111111111111111111111111111111111111111111111111111115820b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b243beef01` |
| 17 | `CiphertextBlobPut` | 93 | `82181886582011111111111111111111111111111111111111111111111111111111111111115820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1001820505a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5af4` |
| 18 | `CiphertextBlobPut (last)` | 93 | `82181886582011111111111111111111111111111111111111111111111111111111111111115820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1101820505a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5af5` |
| 19 | `CiphertextBlobGet` | 75 | `82181984582011111111111111111111111111111111111111111111111111111111111111115820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1001820` |
| 20 | `CiphertextBlobAck` | 76 | `82181a84582011111111111111111111111111111111111111111111111111111111111111115820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a118201820` |
| 21 | `CiphertextBlobData` | 91 | `82181b85582011111111111111111111111111111111111111111111111111111111111111115820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a100505a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5af4` |
| 22 | `Refusal Mls(NotEncryptedSpace)` | 6 | `820982108100` |
| 23 | `Refusal Mls(FrameInvalid)` | 7 | `82098210820105` |
| 24 | `Refusal Mls(EpochChanged)` | 8 | `8209821083020807` |
| 25 | `Refusal Mls(NonceReuse)` | 8 | `8209821082031829` |
| 26 | `Refusal Mls(KeyPackageLimitExceeded)` | 8 | `8209821082041820` |
| 27 | `Refusal Mls(WelcomeNotAddressed)` | 6 | `820982108105` |
| 28 | `Refusal Mls(CiphertextHashMismatch)` | 40 | `8209821082065820a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1` |
| 29 | `Refusal Mls(CiphertextTooLarge)` | 11 | `8209821082071a01000000` |
| 30 | `Refusal Mls(HistoryBundleUnavailable)` | 40 | `8209821082085820b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2` |
| 31 | `Refusal Mls(ChunkOutOfOrder)` | 8 | `8209821083091000` |
| 32 | `Refusal Mls(DeviceNotEligible)` | 42 | `82098210820a825820333333333333333333333333333333333333333333333333333333333333333303` |

Row byte lengths are the CBOR body only. A frame on the wire is 4 bytes longer: `frame_encode` prepends the `u32` big-endian length. Row 4 decodes to `[14, [space, 7, nonce, 0xc0ffee01, d00d01, [[principal, 3]]]]` — tag 14, then the payload: a commit labeled source epoch 7 carrying a sealed Welcome (`d00d01`) and one addressed device. Rows 17/18 are one valid two-chunk upload of a 32-byte ciphertext: 16 bytes at offset 0, then 16 at offset 16 with `last: true`. Rows 7/8 acknowledge that same source epoch 7, rows 11–13 walk the stream from `seq = 40` through `41` (the commit) to `42` (its message) with no hole, and every `stream` field is the `[epoch, seq]` pair, never a bare integer.

#### 3.4.12 Sizing on a 1 Mbps link

From the vectors above, with a `governance_head` present:

- An accepted application message costs its submit frame (60 B) plus its ack (93 B) of framing before any ciphertext.
- One thousand messages of 128-byte ciphertext therefore cost `1000 × (60 + 93 + 128) = 281,000 B ≈ 274 KiB`, about **2.25 s** at the 1 Mbps line rate: inside `REQ-SYN-03`'s 2.5 s with no margin, and over it under 2% loss.
- **The acknowledgement dominates.** A client SHOULD pack many submits into one batch (the batch envelope already carries a run of frames) and a Hub SHOULD answer that batch's acks as one batch, because the per-frame cost is framing, not cryptography.
- A commit carrying one Welcome is 101 B submitted and 93 B acknowledged; a commit that adds nobody carries `null` in place of that field, so it is smaller by exactly the encoding the Welcome occupies (its bstr header plus its bytes, less the one byte `null` costs). Commits are rare against messages, so they do not move the budget; a Welcome itself is the large item and is bounded only by `MAX_FRAME_BYTES`.
- Chunked ciphertext blob transfer adds 93 B of framing per chunk, under 0.01% of a 1 MiB chunk.

Reaching `REQ-SYN-03` on a lossy link with E2EE is therefore a **payload** question, not a framing one: the floor is the MLS ciphertext, and RFC 003 §6's budget note already shows a loss-based controller cannot stream 1,000 nodes inside 2.5 s whatever the framing. E2EE inherits that limit; it does not escape it.

#### 3.4.13 Acceptance criteria for the later real-session implementation

This section pins a contract; it ships no implementation. The work that implements it is accepted only when **all** of the following hold against a real `passband-hub` over a real transport (not a store-level test), because every one of them is a claim about the wire path rather than about a function:

1. **KeyPackage one-use, and the two key-package refusals.** Two devices of one principal each publish N packages into one Space. Device A fetches all N and then fetches again: the second fetch returns zero — a well-formed `MlsKeyPackageBatch` with an empty `packages` array, never a refusal — while device B's fetch still returns its own N. A last-resort package is returned only after a device's fresh stock is empty, and it is returned again on a third fetch. The enumeration property is asserted device-to-device (§3.4.4 rule 5): a fetch for a `device_seq` that has never published in this Space and a fetch for a device whose fresh stock just ran out both return the same empty batch, byte for byte. The refusals are asserted where they belong: a fetch with `limit = 33` gets `Mls(KeyPackageLimitExceeded { limit: 32 })` and returns no packages, while `limit = 32` against an empty inventory gets the empty batch; and a publish whose leaf credential names a revoked or expired `DeviceCert`, or no device in the key log at all, gets `Mls(DeviceNotEligible { principal, device_seq })` naming the submitter's own device and stores nothing (§3.4.4 rule 6). A device that **stopped** being eligible after publishing is a different case, and this contract does not garbage-collect its packages: the packages a device published while eligible stay fetchable until they are consumed or expire by §3.4.4 rule 4, and recipient-side re-verification against the caller's own key-log view is the backstop that stops a package belonging to a now-revoked device from joining anyone (§3.4.4 rule 6). A fetch never reports a device's standing, in either state.
2. **Consumption does not cross Spaces.** A package consumed in Space 1 is not returned by a fetch in Space 2 for the same device, even though its `package_ref` is global.
3. **Expiry is the earlier clock.** A package whose MLS `not_after` is later than its publishing device's `DeviceCert expires_at_ms` is refused at the earlier of the two, and re-publishing the identical package does not move that deadline.
4. **Non-member refusal, with the one pre-membership read spelled out.** A device with a valid `Hello` that names an E2EE Space it has no role in receives `Mls(NotEncryptedSpace)` — the same code an unknown `SpaceId` produces — for publish, fetch, commit, message, history put, and blob put. `MlsWelcomeFetch` is the exception and only in one case: a hint names the caller's own device, in which case it serves the Welcome even with no role (§3.4.5), because that is how a joiner is added at all. A hint-less no-role `MlsWelcomeFetch` is `Mls(NotEncryptedSpace)`, indistinguishable from an unknown Space, so the frame cannot be used to test whether a Space exists. A `Guest` session receives `PermissionDenied` for all of them (`REQ-ECO-04`). **`MlsKeyPackagePublish` is the one operation this criterion cannot yet assert for a no-role device**, because the join path is unresolved: a joiner must publish packages before the Add, and no page of this contract says how — see §3.4.14, which states the gap and the two candidate shapes rather than choosing one. Until it is decided, criterion 1's publish assertions are made by a device that already holds a role.
5. **Welcome routing.** A commit adding device D is accepted, and D fetches exactly one `Welcome` through the matrix of §3.4.5: the hinted D gets `MlsWelcomeBatch` whatever its role state; a **member** device not in `addressed` gets `Mls(WelcomeNotAddressed)`; a **no-role** device not in `addressed` gets `Mls(NotEncryptedSpace)`, the same code an unknown Space produces, so it learns nothing about the Space's existence; and a `Guest` gets `PermissionDenied` in every case. D verifies the group id and tree signatures before joining, and a tampered Welcome fails that verification rather than joining. The hint is single-delivery, so a second fetch by D after the first returns it yields the same answer as a hint-less member — `Mls(WelcomeNotAddressed)` — rather than the Welcome again (§3.4.5).
6. **Race loss is typed, and a stale multi-epoch submit is too.** Two devices stage a commit from the same `source_epoch`; the first is sequenced, the second gets `Mls(EpochChanged { expected, got })` where **`expected` is the Space's current group epoch — in this single-race case the source epoch plus one — and `got` is the source epoch it submitted**, re-stages from `expected`, and succeeds. Its first bytes are never re-sent. The rule is asserted beyond the adjacent case: a third device staging from two epochs back (say `source_epoch = 6` against a Space now at group epoch 8) is refused with `expected = 8, got = 6`, not `expected = 7`, and its re-stage from 8 succeeds; a submit from a future epoch is refused with `expected` the current epoch and `got` the future number, and the client re-syncs instead of retrying (§3.4.6 rule 2).
7. **Ack idempotency across an epoch advance.** A message submit is accepted, the group then advances two epochs, and the client re-sends the identical `(nonce, ciphertext)`. It receives the original `seq` with `deduplicated = true`. The same nonce with different ciphertext receives `Mls(NonceReuse { existing_seq })` and stores nothing (assert both the ack and the row count).
8. **Ack carries the fence.** With a governance head recorded, every `MlsAck` carries it, and a client that knows a newer head not naming this Hub refuses the ack. On the Hub side, a deposed Hub refuses each of the writes in criterion 4 — this is the `require_active` gap closed, and it is acceptance-blocking rather than optional.
9. **Single sequence.** A client that receives a commit at `seq = 41` between two messages at `seq = 40` and `42` reconstructs the same plaintext DAG and the same group epoch as a continuously connected client. A client that requests messages only and skips `41` MUST fail rather than apply `42` early.
10. **History.** A sealed bundle uploaded by an approver is fetched by the addressed joiner, whose HPKE open succeeds and whose entries verify; a re-put does not extend the TTL; an unknown or expired hash is `Mls(HistoryBundleUnavailable { bundle_hash })`; and no `blobs` or `blob_refs` row exists for the bundle hash. The put itself has no success acknowledgement — no frame answers a *successful* put — so success is observed only through the fetch; a failed put is answered with the applicable `Refusal` (`Mls(CiphertextHashMismatch)`, `Mls(NotEncryptedSpace)`, `PermissionDenied`), so a test that asserts silence as success would pass with nothing stored. A put whose `bundle_hash` does not equal BLAKE3 over `sealed` is refused with `Mls(CiphertextHashMismatch { ciphertext_hash: bundle_hash })` and stores nothing (§3.4.7), which is what keeps the next sentence testable: a corrupt upload must not be confusable with an unauthorized fetch. Recipient binding is proved by the seal, not by the Hub (§3.4.7): a *different* member device of the same Space that fetches that `bundle_hash` receives the same opaque bytes and fails at its own HPKE open, and the Hub must not be observed distinguishing the two, because it cannot.
11. **Blob transfer.** A 3-chunk upload is interrupted after chunk 1, resumed at the offset `CiphertextBlobAck.received` reports, and completes. A chunk at a wrong offset gets `Mls(ChunkOutOfOrder)`. A corrupted final chunk gets `Mls(CiphertextHashMismatch)` and leaves no `blobs` row. A `total_len` above the Hub limit is refused before the body is read. A device authenticated in Space A cannot download a hash referenced only in Space B.
12. **Zero plaintext, re-asserted.** After a full exchange including an attachment and a history bundle, `REQ-CRY-06`'s inspection of Postgres and the object store still finds no plaintext body, URL, slug, thumbhash, MIME type, or plaintext digest. This is the regression guard: every frame added here is a new chance to leak one.
13. **Golden vectors.** All 32 vectors in §3.4.11 are committed as fixtures and reproduced byte-for-byte by `passband-proto`, including the eleven `Mls` refusal vectors. This **extends** `REQ-WIRE-01`'s existing sweep rather than replacing it: "fixtures cover every `NodeKind`, every frame, and every `RefusalCode`" now means every frame *including tags 11–27* — the whole MLS range, `MlsSyncRequest` (tag 19) as much as its neighbours — and every refusal `Mls` sub-code. The vector set is the existing one plus these rows, and the existing rows are not renumbered or withdrawn.
14. **Interop, not self-agreement.** Two independent implementations — at minimum `passband-core` and one non-Rust client — complete a 10-member multi-device E2EE group exchange over the same Hub, with an addition, a removal, an epoch race, a mid-upload disconnect, and a failover during a write, and reach identical group epochs and identical plaintext DAG state.

#### 3.4.14 The join path: what this contract cannot yet say

Everything above assumes a member can already exist. Getting the first member in exposes one gap this section does not close, and it is named here rather than papered over, because §3.4.4 through §3.4.6 read as complete and are not.

The ordering MLS requires is fixed: the inviter commits an `Add`, and that `Add` needs the joiner's `KeyPackage` — so the joiner's packages must be servable **before** the joiner holds any role in the Space. But:

- `MlsKeyPackagePublish` is Space-scoped (`space_id` is its first field, §3.4.3) and criterion 4 refuses every Space operation to a device with no role.
- `§3.4.10`'s session-scope bullet admits exactly one exemption, `MlsWelcomeFetch`, and `REQ-CRY-20` says "exactly one exemption" as well.
- No page of this contract defines a Hub-visible role that a joiner holds between invitation and `Welcome`; `SessionRole` in the hub is only `Guest` or `Member` (`crates/passband-hub/src/fanout.rs`), and neither describes "invited but not yet in the group".

So as written, an invitee cannot publish the packages the `Add` requires, and the inviter's targeted fetch has nothing to fetch. Two shapes would close it, and they differ in what the Hub learns and who decides, which is why this is an **owner decision** rather than a drafting choice:

- **A narrowly scoped publish exemption.** A device with a valid `Hello` and no role in the Space may call `MlsKeyPackagePublish` for **its own** `(principal, device_seq)` only, under the same fences as everything else — possession proof (`REQ-SYN-08`), `E2eePrivate` visibility, guest refusal, active-Hub fencing — with the `DeviceNotEligible` publish-side rule unchanged. Publishing for any other device stays refused. The Hub learns that this device is trying to join this Space, which it already learns the moment it serves that device's packages (§3.4.5, bullet 5); this makes that disclosure explicit and bounded instead of implicit.
- **A signed invite that carries the packages.** The inviter fetches the joiner's packages out-of-band, or the joiner hands them over inside the invite, so the Hub never sees a pre-membership publish at all. Nothing new is exempt, but the wire contract needs a frame for the invite, and the invite needs its own authentication — which is #71's invite-authority problem, not a delivery problem.

Neither is written into the normative text, because choosing one decides whether `REQ-CRY-20` keeps the word "exactly one" and whether `REQ-CRY-14` gains a pre-membership path. The owner decision is recorded on this card and in OQ-CRY-12, and the frame grammar above is unchanged until it lands: no field in §3.4.3 presupposes either shape, which is deliberate so the decision does not invalidate a single golden vector.

## 4. Community Governance & Anti-Rogue-Admin Resilience

A public or hybrid **Community** is a cryptographic root (`SpaceId`), NOT a server hostname:
- **Genesis Governance Node & `SpaceId` Derivation (Resolves OQ-CRY-3):** The genesis `Governance` node sets `space_id = SpaceId([0u8; 32])` (the all-zero sentinel) and establishes the initial **Steward Keyset** (`threshold: u8`, `stewards: Vec<PrincipalId>`, e.g., 2-of-3 or 3-of-5) plus an optional `forked_from: Option<(SpaceId, NodeId)>` referencing the parent Space and last agreed governance commit for a clean community fork. The space's permanent identifier is **`SpaceId := SpaceId(NodeId(genesis).0)`** (`REQ-CRY-12`). Every subsequent node in the space carries this non-zero `SpaceId`. For E2EE spaces (DMs, private groups, Saved Vault), the MLS `group_id` MUST equal the 32-byte `SpaceId` so there is one unified space identifier across MLS, DAG storage, and sync.
- **Root Operations Requiring M-of-N Steward Signatures** (governance actions: `Genesis`, `StewardRotation`, `HubUpdate`, `HubFailover`, `RevokeHub`, `RevokeSteward`):
  - Rotating the Steward keyset (add/remove stewards, change threshold).
  - Updating the authoritative Active Hub endpoint(s) and Mirror Hub list.
  - Revoking a compromised Hub or Steward.
- **Steward approvals (detached; resolves OQ-CRY-4(b)):** A governance node has one author and one author signature like every other `Node`. Its `NodeId` and the author signature are computed exactly as in RFC 001 §2.1, and `GovernancePayload` carries no approvals. Steward consent travels **beside** the node as detached records:
  ```text
  GovernanceApproval = [governance_node: NodeId, steward: PrincipalId, device_seq: u32, signature: Signature]
  ```
  Each approval signs the exact `NodeId` under `passband:v1:governance` with a certified device key of `steward` (§2.5.2). The approvals are not in the `NodeId` preimage, so collecting them never changes the node. The author signature (context `passband:v1:node`) never counts as an approval, and approval bytes never stand in for it.
  - **Applicable steward set:** a governance node is checked against the **authenticated prior keyset**, the `(threshold, stewards)` of the governance node it supersedes. Consumers obtain it by verifying the chain from the genesis governance node forward. For the genesis node, the prior keyset is the genesis payload's own keyset, so the founding stewards consent at their own threshold. Verification takes the prior keyset as an input; how competing successors are ordered and chosen is still OQ-CRY-4(a).
  - **Counting (`REQ-CRY-05`):** an approval counts if its `governance_node` matches, its `steward` is in the prior keyset, and its signature verifies under the device rules of §2.5.2 at the node's `authored_at_ms`. Distinctness is on `steward` (`PrincipalId`), never on signature bytes or devices. The node is accepted when the distinct counted stewards reach the prior `threshold`. An approval that does not count (wrong node, no seat, a second approval from a steward already counted, or a signature that fails) is ignored; it never invalidates the node, because approvals travel beside the node and anyone relaying them could otherwise veto a node the stewards approved. The `author` MUST also be a steward of the prior keyset, and counts toward the threshold only through its own `GovernanceApproval`.
  - Governance payloads MUST NOT be purged (RFC 001 §2.2), because the next keyset is read from them.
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

> r[req-cry-13]
> - **`REQ-CRY-13` Signed record preimages:** For every record type in §2.5.2, every implementation reproduces the committed signed bytes, signature-absent preimage, derived ID or signing digest, and `ctx || d` message vectors byte for byte, and rejects every committed negative vector with a decode error.

> r[req-cry-14]
> - **`REQ-CRY-14` Per-device KeyPackage consumption:** A `MlsKeyPackageFetch` for `(principal, device_seq)` MUST return only packages that device published, MUST NOT return a package already handed out, MUST return a last-resort package only when that device has no fresh unexpired package, and MUST refuse a package past `min(MLS lifetime, DeviceCert expires_at_ms)`. A member's fetch for an unknown `device_seq`, a device that never published in this Space, and a device whose fresh stock is exhausted MUST all return the same empty `MlsKeyPackageBatch`; a caller with no role in the Space MUST be refused with the uniform `Mls(NotEncryptedSpace)` instead, so this frame is neither a device-enumeration nor a Space-existence oracle. How an invitee publishes the packages an `Add` requires before it holds a role is an open owner decision (OQ-CRY-12, §3.4.14).

> r[req-cry-15]
> - **`REQ-CRY-15` Welcome routing is metadata, not authority:** An `MlsWelcomeFetch` MUST serve a `Welcome` only for an `E2eePrivate` Space and only to an authenticated device named in that commit's `addressed` hints, and MUST refuse a guest session. With no matching hint a member MUST receive `Mls(WelcomeNotAddressed)` and a no-role caller MUST receive the uniform `Mls(NotEncryptedSpace)`, so the frame cannot be used to learn whether a Space exists. No implementation may treat an `addressed` entry as evidence of membership, invitation authority, or consent. A hint MUST be retained only until the addressed device's first successful fetch of that `Welcome` or a fixed Welcome TTL, whichever comes first — the same operator interval applied to history bundles — and MUST NOT be served to any other device or retained past it.

> r[req-cry-16]
> - **`REQ-CRY-16` Ciphertext sequence ordering:** A Hub MUST assign MLS commits and MLS application messages the Space's single `seq` counter, MUST accept at most one commit per `(space, source_epoch)`, and MUST refuse any commit whose `source_epoch` is not the Space's current group epoch without changing state. Every such refusal MUST be `Mls(EpochChanged { expected, got })` where `got` is the refused submit's own `source_epoch` and `expected` is the Space's current group epoch — equal to `got + 1` only in the single-race case — so a multi-epoch-stale or future-epoch submit is told the epoch to re-stage from rather than a number that would be refused again. A commit and its `Welcome` MUST be sequenced atomically. An E2EE cursor MUST NEVER be answered with a frontier diff.

> r[req-cry-17]
> - **`REQ-CRY-17` MLS acknowledgement semantics:** Submit idempotency MUST be keyed on the Space, the authenticated `(principal, device_seq)`, the submit kind, and the caller nonce — never on a device the frame claims and never on `author`. Re-submitting that key with an equal submit MUST return the original `seq` with `deduplicated = true` even after the epoch advanced, where equality is `group_epoch` plus `ciphertext` for a message and `source_epoch` plus `commit` plus `welcome` plus the set of `addressed` devices for a commit; the same key with any other submit MUST return `Mls(NonceReuse { existing_seq })` and store nothing, so a changed Welcome or hint set is never silently dropped. Every `MlsAck` MUST carry the governance head the Hub believed current when it wrote. Receiving an ack MUST NOT be treated as delivery or decryption.

> r[req-cry-18]
> - **`REQ-CRY-18` Bounded ciphertext-only blob transfer:** A chunk whose `offset` does not equal the number of bytes already accepted for that `(space, ciphertext_hash)` MUST be refused with `Mls(ChunkOutOfOrder)`. No `blobs` or `blob_refs` row may exist until the final chunk arrives and the running ciphertext hash matches `ciphertext_hash`; a mismatch MUST be refused with `Mls(CiphertextHashMismatch)` and the partial upload dropped. A declared `total_len` above the Hub's limit MUST be refused before any body is stored, and knowing a `ciphertext_hash` MUST NOT authorize a download.

> r[req-cry-19]
> - **`REQ-CRY-19` History bundle transport:** Uploading and fetching a `SealedHistoryBundle` MUST require an authenticated device of the Space and MUST refuse a guest session. Re-uploading the same `bundle_hash` MUST NOT extend its expiry. A bundle MUST NOT create a `blobs` or `blob_refs` row. An unknown, expired, or otherwise unavailable bundle MUST be refused as `Mls(HistoryBundleUnavailable { bundle_hash })`, and that refusal MUST NOT disclose which of those it was, so a member cannot use it to tell a never-uploaded hash from an expired one.

> r[req-cry-20]
> - **`REQ-CRY-20` MLS delivery keeps every fence:** Every frame in §3.4 MUST require an authenticated `Hello` whose possession proof verified against the connection's TLS exporter, MUST be refused to a `Guest` session, MUST be refused for a Space that is not `E2eePrivate`, and MUST be refused by a Hub that has seen a governance head not naming it. Every frame MUST be refused for a Space the session did not announce, with exactly one exemption: `MlsWelcomeFetch`, which a joiner cannot satisfy because it is not yet a member, and which is gated on a hint naming the session's own device instead (§3.4.5). If the join path in §3.4.14 is resolved by exempting `MlsKeyPackagePublish` for a device's own packages, that exemption MUST be added to this list explicitly rather than inferred, because this requirement's value is that the exception set is closed and countable. No §3.4 frame may be served by exposing a store method as an unauthenticated route.

## 6. Open Questions

- **OQ-CRY-1** *(Resolved → §2.1, `REQ-CRY-11`)*: `PrincipalId` derives from a signed genesis key-log entry committing to both `Ed25519` and `ML-DSA-65` root pubkeys plus a pre-rotated `next_rotation_digest`, with a minimal 3-op linear key log (`Genesis`, `DeviceCertIssue`/`DeviceCertRevoke`, `RootRotate`).
- **OQ-CRY-2 Per-node PQ signatures versus 1 Mbps.** An ML-DSA-65 signature is 3,309 bytes. Signing every node with it turns 1,000 messages into ~3.5 MB, about 28 s on a 1 Mbps link against `REQ-SYN-03`'s 2.5 s budget. *Recommendation:* keep per-node signatures Ed25519, and get PQ authenticity from hybrid-signed `DeviceCert`s and identity documents plus periodic hybrid-signed checkpoints: one ML-DSA signature over a Merkle root of an author's (or a Space's) recent nodes.
- **OQ-CRY-3** *(Resolved → §4, `REQ-CRY-12`)*: Genesis Governance node uses `[0u8; 32]` sentinel, `SpaceId := NodeId(genesis)` (with optional `forked_from` lineage), and MLS `group_id == SpaceId`.
- **OQ-CRY-4 Governance ordering, fork choice, and keys.** Governance nodes need a hash-linked chain with a monotonic `governance_seq`, so an old `HubFailover` cannot be replayed. Still undecided: (a) the rule when two threshold-signed nodes compete at the same position (a partition with overlapping quorums, or stolen steward keys); (c) where governance nodes live, given that naming operations must never carve or move them. *(b) resolved → §4:* steward approvals are detached `GovernanceApproval` records signed by steward **device** keys over the exact `NodeId`, checked against an authenticated prior keyset.
- **OQ-CRY-5 Layer 2 and metadata in E2EE spaces.** The Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`, so it cannot run `Post` admission, carving, or ownership for E2EE rooms. Yet RFC 001 and RFC 003 assume Hub-side Layer 2, and `topics.slug` would store E2EE topic names in plaintext. *Recommendation:* in E2EE spaces, `SignedNamingOp` records (RFC 001 §3.6) travel as encrypted MLS application messages, ordered by the Hub's sequence and replayed client-side through `passband_dag`. The Hub stores no slugs, origins, or leaves for these spaces. Still open: whether `topic_id` stays visible as routing metadata.
- **OQ-CRY-6 Cross-Hub DMs.** Which Hub is Active for a DM between users with different home Hubs, how an inviter fetches the invitee's `KeyPackage`s from a foreign Hub, and how the invitee's client authenticates to that Hub.
- **OQ-CRY-7 Withdrawing an operator attestation.** `OperatorAttestation` (§2.5.7) has no revocation record, so an operator can disown an agent only by revoking the device that signed the attestation, which also revokes everything else that device signed. *Recommendation:* add an `OperatorWithdraw { agent, withdrawn_at_ms }` record under its own context before agents ship outside trusted communities.
- **OQ-CRY-8 Device-level routing metadata.** §3.4.5 gives the Hub, per `MlsWelcomeFetch`, the fact that a specific `(principal, device_seq)` was added to a specific E2EE Space. Serving that device's `KeyPackage` already discloses the enrollment, so this is not a new class of leak, but it is still a device-level graph the Hub could aggregate across Spaces: "who talks to whom, on which device, and when membership changed". §3.4.5 now bounds that graph rather than leaving the window undefined: a hint is retained only until the addressed device's first successful fetch of that `Welcome` or the Welcome TTL (the same operator interval as history bundles), whichever comes first, after which it is gone and the fetch answers as if it never existed. The concrete question is whether a Hub may retain or expose it beyond that. Options: (a) keep the current hint-only, fetch-or-TTL rule and accept aggregation over that bounded window; (b) publish Welcomes to a per-device mailbox keyed on an opaque token the device presented at `Hello`, so the Hub never learns the `principal` behind a fetch; (c) require the joiner to fetch by `package_ref` set instead of identity, which removes the identity from the request but not from the served package. *Recommendation:* (b), before E2EE ships to anyone outside trusted communities, because (a) is only tolerable while the Hub operator is already trusted with the Space.
- **OQ-CRY-9 Ciphertext blob concurrency and resume lifetime.** §3.4.8 makes chunk offsets monotone within one upload but does not say how long a partial upload survives a disconnect, whether a second device of the same principal may resume it, or whether two concurrent uploads of the same `ciphertext_hash` must serialize. *Recommendation:* one partial upload per `(space, ciphertext_hash)` with a short idle TTL, resumable by any authenticated device of the same Space, and a second concurrent first-chunk answered with the current `received` offset rather than an error.
- **OQ-CRY-10 Cross-Hub welcome and history reachability.** `MlsWelcomeFetch` and `MlsHistoryBundleFetch` assume the joiner can reach the Space's Active Hub, which is the same assumption OQ-CRY-6 leaves open for DM invites. Resolving OQ-CRY-6 decides whether these two frames need a cross-Hub variant or whether a DM always lives on the inviter's Home Hub.
- **OQ-CRY-11** *(Resolved → §3.4.7, owner decision 2026-12-08)*: Hub-enforced history-bundle recipient binding, and single-use bundles. §3.4.7 makes recipient binding cryptographic and leaves the Hub unable to tell who a bundle is for, which is what "the Hub MUST NOT … infer the recipient" requires. That has three consequences, and the owner **accepted** all three rather than choosing a Hub-side gate: (a) any member of the Space who learns a `bundle_hash` can fetch the opaque bytes and only fails at the HPKE open, so the Hub is not a second gate; (b) nothing consumes a bundle, so a valid sealed bundle can be re-fetched by its addressee until its TTL expires; (c) a per-recipient single-use rule is not expressible at all, because the recipient is inside the seal. A Hub-side gate on (a) or (c) would be security theatre on a fact the Hub cannot see, and would contradict §3.4.7's first bullet. Single use, if a deployment wants it, is a client-side rule on the opener plus a shorter TTL, never a Hub rule. What *is* enforced Hub-side is the bytes, not the recipient: `bundle_hash == BLAKE3(sealed)` is checked at put (§3.4.7), so "the non-addressee's HPKE open fails" can only mean *wrong recipient* and never *corrupt upload*.
- **OQ-CRY-12 The pre-membership join path.** §3.4.14 records a gap this contract does not close: MLS needs the joiner's `KeyPackage` before the `Add`, so the joiner must publish into a Space it holds no role in, and nothing in §3.4.3–§3.4.10 permits that. The two shapes are a narrowly scoped own-device `MlsKeyPackagePublish` exemption under the existing fences, or a signed invite that carries the packages so the Hub never sees a pre-membership publish. They differ in what the Hub learns and in whether `REQ-CRY-20`'s exemption set stays at one. **Owner decision required before any implementation of criterion 5 can be written**; the frame grammar does not presuppose either, so deciding it costs no vector change. This is a delivery-path question and does not close #71's invite-authority gap.
