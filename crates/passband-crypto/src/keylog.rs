//! The minimal linear principal key log (RFC 002 §2.5.3).
//!
//! `passband-proto` owns every byte of this record: `KeyLogEntry`,
//! `KeyLogOp`, `RootPubKeys`, `PrincipalKeyLog`, the entry digest, the
//! `PrincipalId` preimage and the `next_rotation_digest` preimage. This module
//! adds the only thing a codec cannot: **replay**, which decides whether a log
//! describes an authentic, coherent identity and what that identity currently
//! authorizes.
//!
//! Replay runs two passes. The structural pass checks the hash-linked chain and
//! the replay rules; the authentication pass then checks every entry's hybrid
//! signature against the keys RFC 002 §2.5.3 names for its operation, and
//! refuses any enrolled Ed25519 key that is not eligible (small-order or not a
//! point). An [`IdentityState`] therefore only ever comes from a log its own
//! root keys signed, which is what every verifier downstream relies on.
//!
//! Replay is clock-free: it does not consult a wall clock (that would make the
//! result non-deterministic). It returns the whole device table plus its
//! revocation marks, and expiry is evaluated at the caller's chosen timestamp
//! via [`IdentityState::active_devices_at`].

use std::collections::BTreeMap;

use passband_proto::{
    DeviceCert, KeyLogEntry, KeyLogOp, PrincipalId, PrincipalKeyLog, PrincipalKind, RootPubKeys,
    SignedObject, next_rotation_digest,
};

use crate::CryptoError;
use crate::signatures::{check_ed25519_enrollment, verify_signature};

/// The authorization state a replayed key log establishes (RFC 002 §2.5.3).
///
/// Produced by [`replay_key_log`]. It is a snapshot, not a live view: it says
/// what the entries in hand authorize, and every verifier holding the same
/// entries reaches the same state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityState {
    principal_id: PrincipalId,
    active_root: RootPubKeys,
    next_rotation_digest: [u8; 32],
    kind: PrincipalKind,
    head_seq: u64,
    devices: BTreeMap<u32, DeviceState>,
}

/// One certified device plus its forward-only revocation mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceState {
    cert: DeviceCert,
    revoked_at_ms: Option<i64>,
}

impl DeviceState {
    /// The projection a peer sees in `Hello` (RFC 003 §2.3).
    #[must_use]
    pub const fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// When the device was revoked, or `None` while it is still trusted.
    #[must_use]
    pub const fn revoked_at_ms(&self) -> Option<i64> {
        self.revoked_at_ms
    }

    /// Returns `true` when the device may sign a record stamped at `timestamp_ms`:
    /// certified, not yet revoked at that time, and not expired.
    ///
    /// Forward-only: a revocation with cutoff `t` rejects records stamped
    /// `>= t`, while earlier records stay attributable (RFC 002 §2.5.4).
    #[must_use]
    pub fn is_active_at(&self, timestamp_ms: i64) -> bool {
        !self.is_revoked_at(timestamp_ms) && timestamp_ms <= self.cert.expires_at_ms
    }

    /// Returns `true` when the device is revoked at or before `timestamp_ms`.
    #[must_use]
    pub fn is_revoked_at(&self, timestamp_ms: i64) -> bool {
        self.revoked_at_ms
            .is_some_and(|revoked_at_ms| timestamp_ms >= revoked_at_ms)
    }
}

impl IdentityState {
    /// `PrincipalId` derived from the genesis entry (RFC 002 §2.5.3).
    #[must_use]
    pub const fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }

    /// The root keys active at the head of the log: the genesis root, or the
    /// newest valid `RootRotate` root.
    #[must_use]
    pub const fn active_root(&self) -> &RootPubKeys {
        &self.active_root
    }

    /// The standby-root commitment the next `RootRotate` must reveal.
    #[must_use]
    pub const fn next_rotation_digest(&self) -> [u8; 32] {
        self.next_rotation_digest
    }

    /// `Human` or `Agent(..)`, as stamped by the genesis entry.
    #[must_use]
    pub const fn kind(&self) -> &PrincipalKind {
        &self.kind
    }

    /// `log_seq` of the last entry replayed.
    #[must_use]
    pub const fn head_seq(&self) -> u64 {
        self.head_seq
    }

    /// Every certified device, revoked or not, keyed by `device_seq`.
    ///
    /// Revoked devices stay here on purpose: pre-revocation records must remain
    /// attributable (RFC 002 §2.5.4), so the mark is kept rather than the row
    /// deleted.
    #[must_use]
    pub const fn devices(&self) -> &BTreeMap<u32, DeviceState> {
        &self.devices
    }

    /// Looks up the device a `Node.device_seq` names (RFC 001 §2.2).
    #[must_use]
    pub fn device(&self, device_seq: u32) -> Option<&DeviceState> {
        self.devices.get(&device_seq)
    }

    /// Devices that may sign a record stamped `now_ms`: certified, unrevoked,
    /// and unexpired at that instant.
    pub fn active_devices_at(&self, now_ms: i64) -> impl Iterator<Item = &DeviceState> {
        self.devices
            .values()
            .filter(move |device| device.is_active_at(now_ms))
    }

    /// Returns `true` when the state certifies at least one device usable at
    /// `now_ms`, i.e. the principal can still author anything at all.
    #[must_use]
    pub fn has_active_device_at(&self, now_ms: i64) -> bool {
        self.active_devices_at(now_ms).next().is_some()
    }
}

/// Replays a validated log, deriving its [`IdentityState`] (RFC 002 §2.5.3).
///
/// # Scope of `REQ-CRY-11` here
///
/// The requirement has two clauses. This function implements the first and
/// supplies the evidence for the second:
///
/// 1. Rejected here: a `RootRotate` whose `new_root_pubkeys` do not hash to the
///    previous entry's committed `next_rotation_digest`. That pre-rotation proof
///    is what lets an owner rotate away a *stolen* active root key, not merely a
///    lost one.
/// 2. Not decided here: refusing a *node* signed by a revoked `device_seq`.
///    Replay keeps the revocation mark and answers "was this device revoked at
///    instant `t`?" via [`DeviceState::is_revoked_at`]; applying that question to
///    an author signature needs the node verifier that consumes this state.
///
/// # Errors
///
/// Structural refusals first ([`CryptoError::BrokenHashLink`] and friends),
/// then [`CryptoError::IneligibleEd25519Key`] and
/// [`CryptoError::KeyLogSignatureInvalid`] from the authentication pass. The
/// calling decision is "reject the log whole", never "trust the prefix".
/// [`CryptoError::MlDsaUnsupported`] means this build cannot check the log, not
/// that the log is forged.
// r[impl req-cry-11]
pub fn replay_key_log(log: &PrincipalKeyLog) -> Result<IdentityState, CryptoError> {
    replay_key_log_entries(log.entries())
}

/// Replays a bare entry slice, the form a Hub holds before wrapping it.
///
/// Exists because [`PrincipalKeyLog::new`] already refuses a broken sequence, so
/// the replay rules would be untestable — and uncheckable on entries restored
/// from storage without re-wrapping — if this were not public. Semantics are
/// identical to [`replay_key_log`].
///
/// # Errors
///
/// See [`replay_key_log`].
// r[impl req-cry-11]
pub fn replay_key_log_entries(entries: &[KeyLogEntry]) -> Result<IdentityState, CryptoError> {
    let state = replay_structure(entries)?;
    authenticate_entries(entries)?;
    Ok(state)
}

/// Checks every entry's signer and every key it enrolls (RFC 002 §2.5.3).
///
/// Runs after the structural pass, so by the time it walks the log the entries
/// are known to be a single hash-linked chain starting at `Genesis`. For each
/// entry, in order:
///
/// 1. **Key eligibility.** An enrolled Ed25519 key (`Genesis.root_pubkeys`,
///    `RootRotate.new_root_pubkeys`, `DeviceCertIssue.device_ed25519`) must pass
///    [`check_ed25519_enrollment`]: a point, and not small-order.
/// 2. **Signer, by operation.** `Genesis` is signed by its own `root_pubkeys`;
///    `DeviceCertIssue` and `DeviceCertRevoke` by the active root (the latest
///    `Genesis` or `RootRotate` before the entry); `RootRotate` by its own
///    `new_root_pubkeys`. So the old root cannot certify anything once it has been
///    rotated away, and a rotation proves possession of the pre-committed standby
///    key rather than of the root it replaces (`REQ-CRY-11`).
/// 3. **Hybrid signature** under `passband:v1:key-log`, both halves.
///
/// Without this pass a log is only internally consistent: anyone could append a
/// `DeviceCertIssue` naming their own key to a real principal's log and author
/// nodes as that principal.
// r[impl req-cry-11]
fn authenticate_entries(entries: &[KeyLogEntry]) -> Result<(), CryptoError> {
    let mut active_root: Option<&RootPubKeys> = None;
    for entry in entries {
        let log_seq = entry.log_seq;
        let signer = match &entry.op {
            KeyLogOp::Genesis { root_pubkeys, .. } => {
                enroll(log_seq, &root_pubkeys.ed25519)?;
                root_pubkeys
            },
            KeyLogOp::RootRotate {
                new_root_pubkeys, ..
            } => {
                enroll(log_seq, &new_root_pubkeys.ed25519)?;
                new_root_pubkeys
            },
            KeyLogOp::DeviceCertIssue { device_ed25519, .. } => {
                enroll(log_seq, device_ed25519)?;
                active_root.ok_or(CryptoError::GenesisNotFirst { log_seq })?
            },
            KeyLogOp::DeviceCertRevoke { .. } => {
                active_root.ok_or(CryptoError::GenesisNotFirst { log_seq })?
            },
        };

        verify_signature(
            <KeyLogEntry as SignedObject>::CONTEXT,
            &entry.signing_digest(),
            &signer.ed25519,
            Some(signer.ml_dsa_65.as_bytes()),
            &entry.signature,
        )
        .map_err(|error| match error {
            // "Cannot check" stays distinct from "forged".
            CryptoError::MlDsaUnsupported => error,
            _ => CryptoError::KeyLogSignatureInvalid { log_seq },
        })?;

        if matches!(
            entry.op,
            KeyLogOp::Genesis { .. } | KeyLogOp::RootRotate { .. }
        ) {
            active_root = Some(signer);
        }
    }
    Ok(())
}

fn enroll(log_seq: u64, key: &[u8; 32]) -> Result<(), CryptoError> {
    check_ed25519_enrollment(key)
        .map_err(|reason| CryptoError::IneligibleEd25519Key { log_seq, reason })
}

/// The structural replay rules of RFC 002 §2.5.3, with no signature work.
fn replay_structure(entries: &[KeyLogEntry]) -> Result<IdentityState, CryptoError> {
    let (genesis, rest) = entries.split_first().ok_or(CryptoError::EmptyLog)?;

    let KeyLogOp::Genesis {
        root_pubkeys,
        next_rotation_digest: genesis_commitment,
        kind,
        ..
    } = &genesis.op
    else {
        return Err(CryptoError::GenesisNotFirst {
            log_seq: genesis.log_seq,
        });
    };

    if genesis.log_seq != 0 {
        return Err(CryptoError::LogSeqOutOfOrder {
            expected: 0,
            found: genesis.log_seq,
        });
    }
    if genesis.prev_entry_hash.is_some() {
        return Err(CryptoError::PrevHashAtGenesis);
    }
    require_hybrid(genesis.log_seq, genesis)?;

    let mut state = IdentityState {
        principal_id: genesis
            .principal_id()
            .map_err(|_| CryptoError::NotGenesis {
                log_seq: genesis.log_seq,
            })?,
        active_root: root_pubkeys.clone(),
        next_rotation_digest: commitment(genesis.log_seq, (*genesis_commitment).into())?,
        kind: kind.clone(),
        head_seq: 0,
        devices: BTreeMap::new(),
    };

    let mut highest_device_seq: Option<u32> = None;
    let mut previous = genesis;

    for (expected, entry) in (1u64..).zip(rest) {
        if entry.log_seq != expected {
            return Err(CryptoError::LogSeqOutOfOrder {
                expected,
                found: entry.log_seq,
            });
        }

        // The hash link must cover the signature-absent form, so a re-signed
        // duplicate cannot fork the chain (RFC 002 §2.5.3).
        let Some(link) = entry.prev_entry_hash else {
            return Err(CryptoError::MissingPrevHash {
                log_seq: entry.log_seq,
            });
        };
        if <[u8; 32]>::from(link) != previous.entry_digest() {
            return Err(CryptoError::BrokenHashLink {
                log_seq: entry.log_seq,
            });
        }

        require_hybrid(entry.log_seq, entry)?;

        match &entry.op {
            KeyLogOp::Genesis { .. } => {
                return Err(CryptoError::GenesisAfterZero {
                    log_seq: entry.log_seq,
                });
            },
            KeyLogOp::RootRotate {
                new_root_pubkeys,
                next_rotation_digest: new_commitment,
                ..
            } => {
                // Pre-rotation proof: the revealed keys must be the ones the
                // previous entry already committed to (REQ-CRY-11).
                if root_commitment(new_root_pubkeys) != state.next_rotation_digest {
                    return Err(CryptoError::RootRotationDigestMismatch {
                        log_seq: entry.log_seq,
                    });
                }
                state.active_root = new_root_pubkeys.clone();
                state.next_rotation_digest = commitment(entry.log_seq, (*new_commitment).into())?;
            },
            KeyLogOp::DeviceCertIssue {
                device_seq,
                device_ed25519,
                device_ml_dsa_65,
                expires_at_ms,
            } => {
                if let Some(previous) = highest_device_seq.filter(|highest| *device_seq <= *highest)
                {
                    return Err(CryptoError::DeviceSeqNotIncreasing {
                        previous,
                        found: *device_seq,
                    });
                }
                highest_device_seq = Some(*device_seq);
                state.devices.insert(
                    *device_seq,
                    DeviceState {
                        cert: DeviceCert {
                            principal: state.principal_id,
                            device_seq: *device_seq,
                            device_ed25519: *device_ed25519,
                            device_ml_dsa_65: device_ml_dsa_65.clone(),
                            expires_at_ms: *expires_at_ms,
                        },
                        revoked_at_ms: None,
                    },
                );
            },
            KeyLogOp::DeviceCertRevoke {
                device_seq,
                revoked_at_ms,
            } => {
                let Some(device) = state.devices.get_mut(device_seq) else {
                    return Err(CryptoError::DeviceNotIssued {
                        device_seq: *device_seq,
                    });
                };
                if device.revoked_at_ms.is_some() {
                    return Err(CryptoError::DeviceAlreadyRevoked {
                        device_seq: *device_seq,
                    });
                }
                device.revoked_at_ms = Some(*revoked_at_ms);
            },
        }

        state.head_seq = entry.log_seq;
        previous = entry;
    }

    Ok(state)
}

/// The `PrincipalId` of a genesis entry (RFC 002 §2.5.3, `REQ-CRY-11`).
///
/// `BLAKE3("passband:v1:principal" || canonical_cbor([0, null, genesis_op]))`.
/// The preimage is built by `passband-proto`, so every implementation hashes the
/// same bytes; this wrapper only converts a non-genesis refusal into
/// [`CryptoError::NotGenesis`].
///
/// The digest covers the signature-absent entry, so it never changes when a
/// `RootRotate` supersedes the signing root and never depends on signature
/// bytes.
///
/// # Errors
///
/// Returns [`CryptoError::NotGenesis`] when `genesis.op` is not `Genesis`.
// r[impl req-cry-11]
pub fn principal_id(genesis: &KeyLogEntry) -> Result<PrincipalId, CryptoError> {
    genesis.principal_id().map_err(|_| CryptoError::NotGenesis {
        log_seq: genesis.log_seq,
    })
}

/// `BLAKE3("passband:v1:next-root" || canonical_cbor(root_pubkeys))`.
///
/// The standby commitment a `RootRotate` must reveal (`REQ-CRY-11`). Delegates
/// to `passband-proto` so the preimage cannot drift.
#[must_use]
pub fn root_commitment(root_pubkeys: &RootPubKeys) -> [u8; 32] {
    next_rotation_digest(root_pubkeys)
}

fn require_hybrid(log_seq: u64, entry: &KeyLogEntry) -> Result<(), CryptoError> {
    if entry.signature.is_hybrid() {
        Ok(())
    } else {
        Err(CryptoError::NonHybridEntrySignature { log_seq })
    }
}

/// Refuses a commitment that commits to nothing.
///
/// A 32-byte digest has exactly one structurally detectable defect: the
/// all-zero placeholder, which is not a commitment to any standby key. That
/// real keys are well-formed (1952-byte ML-DSA-65, 32-byte Ed25519) is already
/// enforced by `RootPubKeys`' decoder, so it needs no second check here.
fn commitment(log_seq: u64, digest: [u8; 32]) -> Result<[u8; 32], CryptoError> {
    if digest == [0u8; 32] {
        Err(CryptoError::MalformedNextRotationDigest { log_seq })
    } else {
        Ok(digest)
    }
}
