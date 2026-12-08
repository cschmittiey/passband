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
| `SignedLabel` (RFC 004 §3.3) | none: `d` is the label digest | `passband:v1:label` | `labeler`, device `labeler_device_seq` |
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
- Adding/removing a device or member submits an MLS `Commit` + `Welcome` via the Hub's single-writer sequence so all members observe a total order of epochs (eliminating Matrix-style split-brain key races).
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

## 6. Open Questions

- **OQ-CRY-1** *(Resolved → §2.1, `REQ-CRY-11`)*: `PrincipalId` derives from a signed genesis key-log entry committing to both `Ed25519` and `ML-DSA-65` root pubkeys plus a pre-rotated `next_rotation_digest`, with a minimal 3-op linear key log (`Genesis`, `DeviceCertIssue`/`DeviceCertRevoke`, `RootRotate`).
- **OQ-CRY-2 Per-node PQ signatures versus 1 Mbps.** An ML-DSA-65 signature is 3,309 bytes. Signing every node with it turns 1,000 messages into ~3.5 MB, about 28 s on a 1 Mbps link against `REQ-SYN-03`'s 2.5 s budget. *Recommendation:* keep per-node signatures Ed25519, and get PQ authenticity from hybrid-signed `DeviceCert`s and identity documents plus periodic hybrid-signed checkpoints: one ML-DSA signature over a Merkle root of an author's (or a Space's) recent nodes.
- **OQ-CRY-3** *(Resolved → §4, `REQ-CRY-12`)*: Genesis Governance node uses `[0u8; 32]` sentinel, `SpaceId := NodeId(genesis)` (with optional `forked_from` lineage), and MLS `group_id == SpaceId`.
- **OQ-CRY-4 Governance ordering, fork choice, and keys.** Governance nodes need a hash-linked chain with a monotonic `governance_seq`, so an old `HubFailover` cannot be replayed. Still undecided: (a) the rule when two threshold-signed nodes compete at the same position (a partition with overlapping quorums, or stolen steward keys); (c) where governance nodes live, given that naming operations must never carve or move them. *(b) resolved → §4:* steward approvals are detached `GovernanceApproval` records signed by steward **device** keys over the exact `NodeId`, checked against an authenticated prior keyset.
- **OQ-CRY-5 Layer 2 and metadata in E2EE spaces.** The Hub sees only `{ space_id, topic_id, epoch, ciphertext_bytes, sequence_no }`, so it cannot run `Post` admission, carving, or ownership for E2EE rooms. Yet RFC 001 and RFC 003 assume Hub-side Layer 2, and `topics.slug` would store E2EE topic names in plaintext. *Recommendation:* in E2EE spaces, `SignedNamingOp` records (RFC 001 §3.6) travel as encrypted MLS application messages, ordered by the Hub's sequence and replayed client-side through `passband_dag`. The Hub stores no slugs, origins, or leaves for these spaces. Still open: whether `topic_id` stays visible as routing metadata.
- **OQ-CRY-6 Cross-Hub DMs.** Which Hub is Active for a DM between users with different home Hubs, how an inviter fetches the invitee's `KeyPackage`s from a foreign Hub, and how the invitee's client authenticates to that Hub.
- **OQ-CRY-7 Withdrawing an operator attestation.** `OperatorAttestation` (§2.5.7) has no revocation record, so an operator can disown an agent only by revoking the device that signed the attestation, which also revokes everything else that device signed. *Recommendation:* add an `OperatorWithdraw { agent, withdrawn_at_ms }` record under its own context before agents ship outside trusted communities.
