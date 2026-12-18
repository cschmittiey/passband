//! Native E2EE rooms (RFC 002 §3): the MLS group lifecycle and verifiable
//! history catch-up from `passband-crypto`, behind core's API and the UniFFI
//! surface (#168).
//!
//! Nothing protocol-shaped is re-implemented here. Every operation delegates to
//! the existing `passband-crypto` implementation and this module only:
//!
//! * holds the **trust state** — principals' replayed key logs (RFC 002 §2.5.3)
//!   — that every leaf and signature check resolves against;
//! * validates the device certificate a shell hands in against that replayed
//!   log before it may act as an MLS leaf or sign a history request;
//! * treats **group state as caller-held opaque bytes** (`Group::to_bytes` /
//!   `Group::from_bytes`), returned again from every call that can advance a
//!   ratchet or an epoch. A refusal therefore leaves the caller's persisted
//!   bytes untouched, and a restart is just restoring them. The bytes hold epoch
//!   secrets and must be stored as a secret; the device signing seed never
//!   enters them and stays in the shell's keystore.
//!
//! Plaintext never reaches the public outbox, the FTS index, or a server
//! through this module: inner nodes are signed by the shell's device signer
//! ([`crate::Core::e2ee_draft`]) and only MLS ciphertext leaves the device.

use std::collections::BTreeMap;

use passband_crypto::{
    Commit, CommitOutcome, CryptoError, DeviceCert, DeviceIdentity, Group, HistoryBundle,
    HistoryRecipientKey, HistoryRequest, IdentityState, KeyLogResolver, KeyPackage,
    KeyPackageBytes, LeafIdentity, MembershipAt, MlsGroupConfig, NodeVerifier, PendingJoin,
    RuleOneOnly, SealedHistoryBundle, SignedHistoryRequest, SinceSpec, SpaceId, Welcome,
    XWingPubKey, add_member, approve_history_request, create_group, decrypt, encrypt, join_group,
    new_key_package, open_history_bundle, remove_member, replay_key_log, seal_history_bundle,
    verify_history_bundle,
};
use passband_proto::{
    AuthorEvidence, NodeId, PrincipalId, PrincipalKeyLog, SignedObject as _, WireNode,
};

use crate::SpaceCache;
use crate::error::CoreError;

/// Why an E2EE operation or trust check was refused.
#[derive(Debug, thiserror::Error)]
pub enum E2eeError {
    /// A typed refusal from `passband-crypto` (RFC 002 §2.5, §3).
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// The shell-supplied device certificate is not the one the replayed key
    /// log certified for `(principal, device_seq)`.
    #[error(
        "device certificate does not match the replayed key log for {principal} device {device_seq}"
    )]
    DeviceCertMismatch {
        /// The principal the certificate names.
        principal: PrincipalId,
        /// The device sequence the certificate names.
        device_seq: u32,
    },
    /// An older key-log head than the one already held was offered; evidence is
    /// never rolled back.
    #[error("key log for {principal} is already at head {held}; refusing older head {offered}")]
    StaleKeyLog {
        /// The principal whose log is held.
        principal: PrincipalId,
        /// The head already installed.
        held: u64,
        /// The older head offered.
        offered: u64,
    },
    /// A group or history call named a Space that is registered and not E2EE.
    #[error("space {0} is not end-to-end encrypted")]
    NotE2eeSpace(SpaceId),
    /// A group or history call named a Space this cache has never seen.
    #[error("space {0} is not registered in this cache")]
    UnknownSpace(SpaceId),
    /// An argument was malformed before it could be checked (bad CBOR, wrong
    /// width, inconsistent evidence).
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl From<E2eeError> for CoreError {
    fn from(error: E2eeError) -> Self {
        CoreError::E2ee(error)
    }
}

/// One device's view of a group, read back from its persisted state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupInfo {
    /// The space the group protects (RFC 002 §4, `REQ-CRY-12`).
    pub space_id: SpaceId,
    /// The current MLS epoch.
    pub epoch: u64,
    /// The devices currently in the group, in leaf order.
    pub members: Vec<LeafIdentity>,
    /// Whether this device has a staged commit waiting for the Hub's sequence.
    pub has_pending_commit: bool,
    /// Whether this device is still a member.
    pub is_active: bool,
    /// Who signed the Welcome this device joined with, when known (RFC 002
    /// §3.1.1 invite-authority gap, #71: the caller must check this).
    pub invited_by: Option<LeafIdentity>,
    /// Who may approve history catch-up in this room.
    pub room_policy: passband_crypto::RoomPolicy,
    /// Whether history forwarding is on at all.
    pub security_mode: passband_crypto::RoomSecurityMode,
}

/// The result of staging an `Add`: the advanced caller-held state plus the
/// commit and Welcome to submit (RFC 002 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedAdd {
    /// New group-state bytes; persist them before using the commit.
    pub state: Vec<u8>,
    /// The staged commit, to be sequenced by the Hub.
    pub commit: Commit,
    /// The Welcome for the added device, to be handed out by the Hub.
    pub welcome: Welcome,
}

/// The result of staging a commit that adds nobody (`Remove`, `SelfUpdate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCommit {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// The staged commit.
    pub commit: Commit,
}

/// The result of merging or processing a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupTransition {
    /// New group-state bytes.
    pub state: Vec<u8>,
    /// What the commit did to this device's group.
    pub outcome: CommitOutcome,
}

/// The result of encrypting an application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encrypted {
    /// New group-state bytes (the sender ratchet advanced).
    pub state: Vec<u8>,
    /// The ciphertext envelope the Hub stores (RFC 002 §3.1).
    pub envelope: passband_crypto::CiphertextEnvelope,
}

/// The result of decrypting an application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decrypted {
    /// New group-state bytes (the receiver ratchet advanced).
    pub state: Vec<u8>,
    /// The verified inner node's id.
    pub node_id: NodeId,
    /// The verified inner node's exact canonical `WireNode` bytes.
    pub bytes: Vec<u8>,
}

/// One verified node out of a `HistoryBundle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNode {
    /// The declared `NodeId` the bundle carried.
    pub node_id: NodeId,
    /// The exact signed `WireNode` bytes from the bundle (never re-encoded).
    pub bytes: Vec<u8>,
}

/// The trust state for E2EE operations: one replayed key log per principal
/// (RFC 002 §2.5.3).
///
/// Every leaf check, signature check, and history verification resolves through
/// this table, so nothing acts on a device no replayed log certified.
#[derive(Debug, Clone, Default)]
pub struct E2ee {
    identities: BTreeMap<PrincipalId, IdentityState>,
}

impl E2ee {
    /// Empty trust state (tests, a fresh cache).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuilds the trust state from the key logs the cache holds.
    ///
    /// A stored log was replayed before it was accepted; a replay failure here
    /// means the cache was modified underneath us, so it is reported as
    /// corruption rather than silently dropping the principal.
    pub(crate) fn load(cache: &SpaceCache) -> Result<Self, CoreError> {
        let mut identities = BTreeMap::new();
        for (principal, body) in cache.stored_key_logs()? {
            let evidence: AuthorEvidence = passband_proto::canonical_decode(&body)
                .map_err(|e| CoreError::Corrupt(format!("stored key log does not decode: {e}")))?;
            let log = PrincipalKeyLog::new(evidence.entries.clone())
                .map_err(|e| CoreError::Corrupt(format!("stored key log is malformed: {e}")))?;
            let state = replay_key_log(&log)
                .map_err(|e| CoreError::Corrupt(format!("stored key log does not replay: {e}")))?;
            if evidence.principal != principal || state.principal_id() != principal {
                return Err(CoreError::Corrupt(
                    "stored key log names another principal".to_owned(),
                ));
            }
            identities.insert(principal, state);
        }
        Ok(Self { identities })
    }

    /// The replayed identity of `principal`, when a key log is held.
    #[must_use]
    pub fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.identities.get(principal)
    }

    /// The key-log head held for `principal`, when any.
    #[must_use]
    pub fn head(&self, principal: &PrincipalId) -> Option<u64> {
        self.identities.get(principal).map(IdentityState::head_seq)
    }

    fn resolver(&self) -> KeyLogResolver<'_> {
        KeyLogResolver(&self.identities)
    }

    /// Replays one `AuthorEvidence` document (the key log the Hub serves at
    /// `/v1/keylogs/{principal}/{head}`, RFC 008 §4.1.1) and installs it.
    ///
    /// The document is refused as a whole when it does not decode canonically,
    /// its `head_log_seq` disagrees with its entries, the hash-linked chain is
    /// broken, any signature fails, or the principal it names is not the one
    /// its genesis derives. An older head than the one already held is refused:
    /// trust evidence never rolls back.
    ///
    /// # Errors
    ///
    /// [`CoreError::E2ee`] naming why the evidence was refused; nothing is
    /// stored. A cache write failure surfaces as [`CoreError::Sqlite`].
    pub fn install_key_log(
        &mut self,
        cache: &SpaceCache,
        evidence: &[u8],
    ) -> Result<AuthorEvidence, CoreError> {
        let evidence: AuthorEvidence = passband_proto::canonical_decode(evidence).map_err(|e| {
            CoreError::from(E2eeError::InvalidInput(format!(
                "key log evidence is not canonical AuthorEvidence CBOR: {e}"
            )))
        })?;
        if evidence.head_log_seq != AuthorEvidence::head_of(&evidence.entries) {
            return Err(E2eeError::InvalidInput(
                "key log evidence head_log_seq disagrees with its entries".to_owned(),
            )
            .into());
        }
        let log = PrincipalKeyLog::new(evidence.entries.clone())
            .map_err(|e| E2eeError::InvalidInput(format!("key log is not hash-linked: {e}")))?;
        let state = replay_key_log(&log).map_err(E2eeError::from)?;
        if state.principal_id() != evidence.principal {
            return Err(CoreError::E2ee(E2eeError::Crypto(
                CryptoError::WrongPrincipal {
                    expected: evidence.principal,
                    found: state.principal_id(),
                },
            )));
        }
        if let Some(held) = self.head(&evidence.principal)
            && held > evidence.head_log_seq
        {
            return Err(CoreError::E2ee(E2eeError::StaleKeyLog {
                principal: evidence.principal,
                held,
                offered: evidence.head_log_seq,
            }));
        }
        cache.put_key_log(&evidence)?;
        self.identities.insert(evidence.principal, state);
        Ok(evidence)
    }

    /// Binds a shell-supplied device certificate and Ed25519 seed to a
    /// `DeviceIdentity`, after checking the certificate against the replayed
    /// key log.
    ///
    /// This is the one gate that stops a caller from acting as an uncertified
    /// device: the certificate must be exactly the one the replayed log issued
    /// for `(principal, device_seq)`, and the seed must produce its
    /// `device_ed25519` key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnknownDevice`] when no log or device is held,
    /// [`E2eeError::DeviceCertMismatch`] when the certificate is not the
    /// certified one, and [`CryptoError::Mls`] with
    /// [`passband_crypto::MlsFault::SecretKeyMismatch`] when the seed does not
    /// match the certified key.
    pub fn device_identity(
        &self,
        cert: &DeviceCert,
        seed: [u8; 32],
    ) -> Result<DeviceIdentity, E2eeError> {
        let unknown = || {
            E2eeError::Crypto(CryptoError::UnknownDevice {
                principal: cert.principal,
                device_seq: cert.device_seq,
            })
        };
        let state = self.identities.get(&cert.principal).ok_or_else(unknown)?;
        let recorded = state.device(cert.device_seq).ok_or_else(unknown)?;
        if recorded.cert() != cert {
            return Err(E2eeError::DeviceCertMismatch {
                principal: cert.principal,
                device_seq: cert.device_seq,
            });
        }
        Ok(DeviceIdentity::new(cert.clone(), seed)?)
    }

    /// Decodes and verifies a published `KeyPackage` at `now_ms`, returning
    /// the device it would add (RFC 002 §3.1).
    ///
    /// # Errors
    ///
    /// The MLS refusals of `KeyPackage::verify` and the device rules of the
    /// replayed key log.
    pub fn verify_key_package(&self, bytes: &[u8], now_ms: i64) -> Result<LeafIdentity, E2eeError> {
        let package =
            KeyPackage::verify(&KeyPackageBytes(bytes.to_vec()), &self.resolver(), now_ms)?;
        Ok(package.leaf())
    }

    /// Creates one key package and its private pending-join state for `device`
    /// to publish and later redeem (RFC 002 §3.1).
    ///
    /// # Errors
    ///
    /// [`passband_crypto::MlsFault::Library`] when OpenMLS cannot build the
    /// package.
    pub fn new_key_package(
        &self,
        device: &DeviceIdentity,
    ) -> Result<(Vec<u8>, Vec<u8>), E2eeError> {
        let (bytes, pending) = new_key_package(device)?;
        Ok((bytes.0, pending.to_bytes()))
    }

    /// Creates a group for `cfg.space_id` with `device` as its only member.
    ///
    /// # Errors
    ///
    /// [`passband_crypto::MlsFault::Library`] when OpenMLS cannot create the
    /// group.
    pub fn create_group(
        &self,
        cfg: MlsGroupConfig,
        device: &DeviceIdentity,
    ) -> Result<Vec<u8>, E2eeError> {
        Ok(create_group(&cfg, device)?.to_bytes())
    }

    /// Joins a group from a `Welcome`, consuming the pending-join state.
    ///
    /// Returns the new group state and the device that signed the Welcome
    /// (`invited_by`), which the caller must check against the space's invite
    /// authority — RFC 002 §3.1.1 leaves that binding to the joiner (#71).
    ///
    /// # Errors
    ///
    /// `GroupIdMismatch`, `InvalidWelcome`, `Malformed`, `UnexpectedContent`,
    /// `StateCorrupt`, and every leaf refusal for a tree member.
    pub fn join_group(
        &self,
        pending: &[u8],
        welcome: &[u8],
        cfg: MlsGroupConfig,
        device: &DeviceIdentity,
        now_ms: i64,
    ) -> Result<(Vec<u8>, Option<LeafIdentity>), E2eeError> {
        let pending = PendingJoin::from_bytes(pending, device.clone())?;
        let welcome = Welcome {
            space_id: cfg.space_id,
            bytes: welcome.to_vec(),
        };
        let group = join_group(pending, &welcome, &cfg, &self.resolver(), now_ms)?;
        let invited_by = group.invited_by();
        Ok((group.to_bytes(), invited_by))
    }

    /// Restores a group from its persisted state and reads it back.
    ///
    /// # Errors
    ///
    /// `StateCorrupt` when the bytes do not decode or belong to another device.
    pub fn group_info(
        &self,
        state: &[u8],
        device: &DeviceIdentity,
    ) -> Result<GroupInfo, E2eeError> {
        let group = self.restore(state, device)?;
        let config = group.config();
        Ok(GroupInfo {
            space_id: group.space_id(),
            epoch: group.epoch(),
            members: group.members(),
            has_pending_commit: group.has_pending_commit(),
            is_active: group.is_active(),
            invited_by: group.invited_by(),
            room_policy: config.room_policy,
            security_mode: config.security_mode,
        })
    }

    fn restore(&self, state: &[u8], device: &DeviceIdentity) -> Result<Group, E2eeError> {
        Ok(Group::from_bytes(state, device.clone())?)
    }

    /// Verifies `package` against the replayed key log and stages a commit
    /// adding its device, returning the commit and Welcome to submit.
    ///
    /// The commit takes effect locally only after [`Self::commit_accepted`].
    ///
    /// # Errors
    ///
    /// `InvalidKeyPackage`, the leaf/device rules of the replayed log,
    /// `CommitPending` when a commit is already staged, `StateCorrupt`, and the
    /// MLS `Library` refusal.
    pub fn add_member(
        &self,
        state: &[u8],
        package: &[u8],
        device: &DeviceIdentity,
        now_ms: i64,
    ) -> Result<StagedAdd, E2eeError> {
        let mut group = self.restore(state, device)?;
        let kp = KeyPackage::verify(&KeyPackageBytes(package.to_vec()), &self.resolver(), now_ms)?;
        let (commit, welcome) = add_member(&mut group, &kp)?;
        Ok(StagedAdd {
            state: group.to_bytes(),
            commit,
            welcome,
        })
    }

    /// Stages a commit removing **every** device of `principal` (RFC 002 §3.1
    /// post-compromise security).
    ///
    /// # Errors
    ///
    /// `NotAMember`, `CommitPending`, `StateCorrupt`, and the MLS `Library`
    /// refusal.
    pub fn remove_member(
        &self,
        state: &[u8],
        member: PrincipalId,
        device: &DeviceIdentity,
    ) -> Result<StagedCommit, E2eeError> {
        let mut group = self.restore(state, device)?;
        let commit = remove_member(&mut group, &member)?;
        Ok(StagedCommit {
            state: group.to_bytes(),
            commit,
        })
    }

    /// Stages a commit that refreshes this device's leaf key material.
    ///
    /// # Errors
    ///
    /// `CommitPending`, `StateCorrupt`, and the MLS `Library` refusal.
    pub fn self_update(
        &self,
        state: &[u8],
        device: &DeviceIdentity,
    ) -> Result<StagedCommit, E2eeError> {
        let mut group = self.restore(state, device)?;
        let commit = group.self_update()?;
        Ok(StagedCommit {
            state: group.to_bytes(),
            commit,
        })
    }

    /// Merges this device's staged commit now that the Hub has sequenced it.
    ///
    /// # Errors
    ///
    /// `NoPendingCommit` when nothing is staged, `StateCorrupt`, and the MLS
    /// `Library` refusal.
    pub fn commit_accepted(
        &self,
        state: &[u8],
        device: &DeviceIdentity,
    ) -> Result<GroupTransition, E2eeError> {
        let mut group = self.restore(state, device)?;
        let epoch = group.commit_accepted()?;
        let outcome = CommitOutcome {
            epoch,
            superseded_own_commit: false,
            removed_self: !group.is_active(),
        };
        Ok(GroupTransition {
            state: group.to_bytes(),
            outcome,
        })
    }

    /// Applies a sequenced commit in the Hub's order (RFC 002 §3.1.1).
    ///
    /// A commit for any epoch but the current one is refused with
    /// `WrongEpoch` and leaves the caller's state untouched; if this device's
    /// own staged commit is the sequenced one it is merged, otherwise the
    /// staged commit is discarded.
    ///
    /// # Errors
    ///
    /// `GroupIdMismatch`, `WrongEpoch`, `DecryptFailed`, `UnexpectedContent`,
    /// `NotPrivateMessage`, `Malformed`, `StateCorrupt`, and every leaf
    /// refusal for a device the commit adds or updates.
    pub fn process_commit(
        &self,
        state: &[u8],
        commit: &Commit,
        device: &DeviceIdentity,
        now_ms: i64,
    ) -> Result<GroupTransition, E2eeError> {
        let mut group = self.restore(state, device)?;
        let outcome = group.process_commit(commit, &self.resolver(), now_ms)?;
        Ok(GroupTransition {
            state: group.to_bytes(),
            outcome,
        })
    }

    /// Encrypts one signed `WireNode` to the group's current epoch.
    ///
    /// `node` must already be signed by this device in this space (see
    /// [`crate::Core::e2ee_draft`]); the receiver checks both against the MLS
    /// sender.
    ///
    /// # Errors
    ///
    /// `InnerNodeInvalid` when `node_bytes` is not a canonical `WireNode`,
    /// `NodeNotFromSender`/`WrongSpace` for a node this device cannot send
    /// here, `CommitPending` while a commit awaits the Hub, `StateCorrupt`, and
    /// the MLS `Library` refusal.
    pub fn encrypt(
        &self,
        state: &[u8],
        node_bytes: &[u8],
        device: &DeviceIdentity,
    ) -> Result<Encrypted, E2eeError> {
        let mut group = self.restore(state, device)?;
        let node = passband_proto::decode_wire_node(node_bytes).map_err(|_| {
            E2eeError::Crypto(CryptoError::Mls(
                passband_crypto::MlsFault::InnerNodeInvalid,
            ))
        })?;
        let envelope = encrypt(&mut group, &node)?;
        Ok(Encrypted {
            state: group.to_bytes(),
            envelope,
        })
    }

    /// Decrypts one application message and returns the verified inner node.
    ///
    /// The inner node must decode canonically, match the MLS sender's leaf, and
    /// verify its author signature against the replayed key log.
    ///
    /// # Errors
    ///
    /// `GroupIdMismatch`, `WrongEpoch` (this device is behind the commit log),
    /// `DecryptFailed`, `UnexpectedContent`, `NotPrivateMessage`, `Malformed`,
    /// `InnerNodeInvalid`, `WrongSpace`, `NodeNotFromSender`, `StateCorrupt`,
    /// and the device/signature refusals of the replayed key log.
    pub fn decrypt(
        &self,
        state: &[u8],
        epoch: u64,
        ciphertext: &[u8],
        device: &DeviceIdentity,
    ) -> Result<Decrypted, E2eeError> {
        let mut group = self.restore(state, device)?;
        let envelope = passband_crypto::CiphertextEnvelope {
            space_id: group.space_id(),
            topic_id: None,
            epoch,
            ciphertext_bytes: ciphertext.to_vec(),
            sequence_no: None,
        };
        let resolver = self.resolver();
        let verifier = NodeVerifier::new(&resolver);
        let node = decrypt(&mut group, &envelope, &verifier)?;
        let bytes = passband_proto::canonical_cbor(&node);
        Ok(Decrypted {
            state: group.to_bytes(),
            node_id: passband_proto::node_id(&node.envelope),
            bytes,
        })
    }

    /// Signs a joiner's `HistoryRequest`, binding the X-Wing key the bundle
    /// must be sealed to (RFC 002 §3.2 step 1, §3.2.1).
    ///
    /// # Errors
    ///
    /// `MalformedXWingKey` when `recipient_pub_key` is not 1,216 bytes.
    pub fn sign_history_request(
        &self,
        device: &DeviceIdentity,
        space_id: SpaceId,
        since: SinceSpec,
        recipient_pub_key: &[u8],
        requested_at_ms: i64,
    ) -> Result<SignedHistoryRequest, E2eeError> {
        let recipient = XWingPubKey::new(recipient_pub_key.to_vec())?;
        Ok(HistoryRequest {
            space_id,
            since_ms_or_limit: since,
            recipient_pub_key: recipient,
        }
        .sign(device, requested_at_ms))
    }

    /// Checks that this device may package history for `request` (RFC 002
    /// §3.2 step 2): room security mode, room policy, space, requesting leaf,
    /// and the request's device signature. Returns the request unchanged.
    ///
    /// # Errors
    ///
    /// [`passband_crypto::HistoryRefusal`] reasons, the device rules of the
    /// replayed key log, and `HistoryBundleUnreadable` when the request bytes
    /// are not exact canonical `SignedHistoryRequest`.
    pub fn approve_history_request(
        &self,
        state: &[u8],
        device: &DeviceIdentity,
        approver_is_steward: bool,
        request_bytes: &[u8],
    ) -> Result<SignedHistoryRequest, E2eeError> {
        let group = self.restore(state, device)?;
        let request = SignedHistoryRequest::from_bytes(request_bytes)?;
        let approved =
            approve_history_request(&group, approver_is_steward, &request, &self.resolver())?;
        Ok(approved.request().clone())
    }

    /// Approves `request` and seals the exact signed node bytes into a
    /// `SealedHistoryBundle` to the request's bound X-Wing key (RFC 002 §3.2
    /// steps 2–3).
    ///
    /// `nodes` are the exact `WireNode` bytes the approver holds; each must
    /// belong to the request's space or the whole call refuses before sealing.
    ///
    /// # Errors
    ///
    /// The refusals of [`Self::approve_history_request`], and
    /// `HistoryNodeRejected` for a node that is not canonical or names another
    /// space.
    pub fn seal_history_bundle(
        &self,
        state: &[u8],
        device: &DeviceIdentity,
        approver_is_steward: bool,
        request_bytes: &[u8],
        nodes: &[Vec<u8>],
    ) -> Result<SealedHistoryBundle, E2eeError> {
        let group = self.restore(state, device)?;
        let request = SignedHistoryRequest::from_bytes(request_bytes)?;
        let approved =
            approve_history_request(&group, approver_is_steward, &request, &self.resolver())?;
        Ok(seal_history_bundle(&approved, nodes)?)
    }

    /// Opens a sealed bundle with the joiner's recipient key, as the answer to
    /// `request` (RFC 002 §3.2 step 4, first half).
    ///
    /// # Errors
    ///
    /// `HistoryBundleUnreadable` when the bytes do not match this key and
    /// request, or `MalformedXWingKey` for a wrong-width key.
    pub fn open_history_bundle(
        &self,
        sealed: &[u8],
        recipient: &HistoryRecipientKey,
        request_bytes: &[u8],
    ) -> Result<HistoryBundle, E2eeError> {
        let request = SignedHistoryRequest::from_bytes(request_bytes)?;
        let sealed = SealedHistoryBundle {
            ciphertext: sealed.to_vec(),
        };
        Ok(open_history_bundle(&sealed, recipient, &request)?)
    }

    /// Opens `sealed` and returns the canonical `HistoryBundle` plaintext
    /// bytes, which is what crosses the FFI boundary.
    ///
    /// # Errors
    ///
    /// As [`Self::open_history_bundle`].
    pub fn open_history_bundle_bytes(
        &self,
        sealed: &[u8],
        recipient: &HistoryRecipientKey,
        request_bytes: &[u8],
    ) -> Result<Vec<u8>, E2eeError> {
        Ok(self
            .open_history_bundle(sealed, recipient, request_bytes)?
            .to_bytes())
    }

    /// Verifies every node in an opened bundle against historical membership
    /// and each author's signature (RFC 002 §3.2 step 4, `REQ-CRY-04`).
    ///
    /// A bundle has no stream evidence, so revocation falls back to rule 1
    /// alone (RFC 002 §2.5.4): a node authored before its device's revocation
    /// cutoff verifies, one at or after it does not.
    ///
    /// # Errors
    ///
    /// `HistoryNodeRejected` naming the first bad entry's declared `NodeId`,
    /// and `HistoryBundleUnreadable` when the bundle bytes are not canonical.
    pub fn verify_history_bundle(
        &self,
        bundle: &HistoryBundle,
        membership: &MembershipAt,
    ) -> Result<Vec<VerifiedNode>, E2eeError> {
        let resolver = self.resolver();
        let verifier = NodeVerifier::with_admission(&resolver, &RuleOneOnly);
        verify_history_bundle(bundle, membership, &verifier)?;
        // `verify_history_bundle` decodes every entry but re-encodes nothing, so
        // pair each verified node's id with the exact bytes the bundle carried.
        Ok(bundle
            .entries
            .iter()
            .map(|entry| VerifiedNode {
                node_id: entry.node_id,
                bytes: entry.bytes.clone(),
            })
            .collect())
    }

    /// Decodes `bundle_bytes` (as returned by [`Self::open_history_bundle_bytes`])
    /// and verifies it.
    ///
    /// # Errors
    ///
    /// As [`Self::verify_history_bundle`], plus `HistoryBundleUnreadable` when
    /// the bytes are not exact canonical `HistoryBundle`.
    pub fn verify_history_bundle_bytes(
        &self,
        bundle_bytes: &[u8],
        membership: &MembershipAt,
    ) -> Result<Vec<VerifiedNode>, E2eeError> {
        let bundle = HistoryBundle::from_bytes(bundle_bytes)?;
        self.verify_history_bundle(&bundle, membership)
    }
}

/// Builds `MembershipAt` from `(principal, joined_ms, left_ms)` spans, the
/// membership view v1 takes as a verifier input (RFC 002 §3.2.1, #73).
#[must_use]
pub fn membership_from_spans(
    spans: impl IntoIterator<Item = (PrincipalId, i64, Option<i64>)>,
) -> MembershipAt {
    let mut membership = MembershipAt::new();
    for (principal, joined_ms, left_ms) in spans {
        membership = membership.with_span(principal, joined_ms, left_ms);
    }
    membership
}

/// The exact canonical `WireNode` bytes for a node (never re-encoded by a
/// forwarder, RFC 001 §2.1).
#[must_use]
pub fn wire_node_bytes(node: &WireNode) -> Vec<u8> {
    passband_proto::canonical_cbor(node)
}

impl crate::engine::Core {
    /// Installs a replayed key log (`AuthorEvidence` CBOR, as served by the Hub
    /// at `/v1/keylogs/{principal}/{head}`, RFC 008 §4.1.1) into this core's
    /// trust state and cache (#168).
    ///
    /// The document is replayed and authenticated here; a log that does not
    /// replay, names another principal, disagrees with its own head, or is
    /// older than the head already held is refused and changes nothing.
    ///
    /// # Errors
    /// [`CoreError::E2ee`] with [`E2eeError::InvalidInput`],
    /// [`E2eeError::Crypto`] or [`E2eeError::StaleKeyLog`]; or a cache error.
    pub fn install_key_log(
        &mut self,
        evidence: &[u8],
    ) -> Result<passband_proto::AuthorEvidence, CoreError> {
        let cache = &self.cache;
        self.e2ee.install_key_log(cache, evidence)
    }

    /// The key-log head held for `principal`, if any (#168).
    #[must_use]
    pub fn key_log_head(&self, principal: &PrincipalId) -> Option<u64> {
        self.e2ee.head(principal)
    }

    /// Checks that `space` is a registered E2EE Space for an MLS operation.
    fn require_e2ee_space(&self, space: SpaceId) -> Result<(), CoreError> {
        match self.cache.visibility(space)? {
            None => Err(E2eeError::UnknownSpace(space).into()),
            Some(passband_proto::SpaceVisibility::E2eePrivate) => Ok(()),
            Some(_) => Err(E2eeError::NotE2eeSpace(space).into()),
        }
    }

    /// Signs an inner `WireNode` for an E2EE Space without touching the public
    /// outbox or the FTS index (#168).
    ///
    /// The same draft validation `Core::enqueue` runs applies (parents,
    /// kind/target, payload/kind agreement, `Node::validate`, and the encoded
    /// node's size); the difference is what happens after signing: an E2EE node
    /// is returned as exact canonical `WireNode` bytes for the caller to encrypt
    /// with [`E2ee::encrypt`], never queued for the public outbox and never
    /// written to the plaintext FTS index. An E2EE Space's text is decrypted by
    /// the shell and indexed on-device only (AGENTS.md rule 3, `REQ-ECO-09`).
    ///
    /// # Errors
    /// [`CoreError::UnknownSpace`], [`CoreError::E2ee`] with
    /// [`E2eeError::NotE2eeSpace`] for a non-E2EE Space,
    /// [`CoreError::InvalidDraft`], and [`CoreError::Signer`].
    pub fn e2ee_draft(&mut self, draft: crate::engine::Draft) -> Result<Vec<u8>, CoreError> {
        let space = draft.space_id;
        self.require_e2ee_space(space)?;
        if draft.kind.is_annotation() != draft.target.is_some() {
            return Err(CoreError::InvalidDraft(format!(
                "{:?} {} a target",
                draft.kind,
                if draft.kind.is_annotation() {
                    "requires"
                } else {
                    "must not carry"
                }
            )));
        }
        let unique: std::collections::BTreeSet<NodeId> = draft.parents.iter().copied().collect();
        if unique.len() != draft.parents.len() {
            return Err(CoreError::InvalidDraft("duplicate parent".to_owned()));
        }
        if let Ok(payload) =
            passband_proto::canonical_decode::<passband_proto::NodePayload>(&draft.payload)
            && payload.kind() != draft.kind
        {
            return Err(CoreError::InvalidDraft(format!(
                "payload is a {:?} but the draft is a {:?}",
                payload.kind(),
                draft.kind
            )));
        }
        let payload_len = u32::try_from(draft.payload.len())
            .map_err(|_| CoreError::InvalidDraft("payload exceeds u32".to_owned()))?;
        let author = self.signer.author();
        let client_nonce = self.env.nonce();
        let authored_at_ms = self.env.now_ms();
        let mut envelope = passband_proto::Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: space,
            parents: draft.parents.clone(),
            author,
            device_seq: self.signer.device_seq(),
            authored_at_ms,
            kind: draft.kind,
            target: draft.target,
            payload_digest: passband_proto::payload_digest(&draft.payload),
            payload_len,
            client_nonce,
            signature: passband_proto::Signature::Ed25519([0; 64]),
        };
        envelope
            .validate()
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        envelope.signature = self
            .signer
            .sign(&envelope.signing_message())
            .map_err(CoreError::Signer)?;
        let wire = WireNode {
            envelope,
            payload: Some(draft.payload),
        };
        let bytes = passband_proto::canonical_cbor(&wire);
        // Same decoder the receiver and the wire use; a node it would refuse
        // must never reach the encryption step.
        passband_proto::decode_wire_node(&bytes)
            .map_err(|error| CoreError::InvalidDraft(error.to_string()))?;
        Ok(bytes)
    }
}
