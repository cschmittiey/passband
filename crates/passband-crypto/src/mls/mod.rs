//! OpenMLS groups for E2EE spaces: DMs, private groups and the Saved Vault
//! (RFC 002 §3.1, §2.4).
//!
//! # What the Hub sees
//!
//! Every output of this module that leaves a device is one of four opaque
//! byte strings, each tagged only with routing metadata the Hub needs to order
//! it (RFC 002 §3.1, RFC 003 §3.1):
//!
//! | Output | Hub-visible fields |
//! | --- | --- |
//! | [`KeyPackageBytes`] | the TLS-encoded MLS `KeyPackage` (public keys and the leaf credential) |
//! | [`Commit`] | `space_id`, the `epoch` it advances from, MLS ciphertext |
//! | [`Welcome`] | `space_id`, MLS ciphertext (HPKE to the new member's init key) |
//! | [`CiphertextEnvelope`] | `{space_id, topic_id, epoch, ciphertext_bytes, sequence_no}` |
//!
//! Groups use the pure-ciphertext wire format, so commits are MLS
//! `PrivateMessage`s too: the Hub can order them by epoch without learning who
//! was added or removed. Inside an application message sits the full signed
//! DAG [`WireNode`] (node plus payload, RFC 002 §3.1), never a bare body.
//!
//! # Identity binding
//!
//! A leaf's MLS credential is a `BasicCredential` whose identity is
//! `principal_id (32 bytes) || device_seq (u32, big-endian)`, and its MLS
//! signature key is the device's certified `device_ed25519` key (RFC 002 §2.1
//! item 2, "Device Signing & MLS Keys"). [`KeyPackage::verify`] and every
//! commit and welcome this module processes check each new leaf against the
//! replayed key log through a [`DeviceResolver`]: a leaf whose key is not the
//! certified key of an unexpired, unrevoked device of the principal it names is
//! refused. Reusing the device key is domain-separated by construction: MLS
//! signs `SignContent { label: "MLS 1.0 " || label, content }`, which begins
//! with a TLS length prefix, while every Passband record signature begins with
//! the ASCII `passband:v1:` context (RFC 002 §2.5.1).
//!
//! # Ordering
//!
//! Membership changes go through the Hub's single-writer sequence (RFC 002
//! §3.1). [`add_member`], [`remove_member`] and [`Group::self_update`] therefore
//! only *stage* a commit. The device merges it with [`Group::commit_accepted`]
//! once the Hub has sequenced it, or learns it lost the race when
//! [`Group::process_commit`] receives a different commit for the same epoch, in
//! which case its own staged commit is discarded. [`Group::epoch`] is the
//! observable epoch the Hub's ordering is asserted against.

mod provider;

use std::collections::BTreeMap;

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, ContentType, Credential, CredentialWithKey, GroupId, KeyPackageIn,
    LeafNodeIndex, LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion, SenderRatchetConfiguration,
    StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::MemoryStorage;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::types::SignatureScheme as MlsSignatureScheme;
use passband_proto::{DeviceCert, PrincipalId, SpaceId, TopicId, WireNode};

pub(crate) use provider::XWING_SUITE;
pub use provider::{PassbandCrypto, PassbandProvider};

use crate::error::{CryptoError, MlsFault};
use crate::verifier::{DeviceResolver, NoAdmissionEvidence, Verifier, authorize_device_at};

/// How far a receiver tolerates gaps and reordering inside one sender's ratchet
/// (simulated packet loss, RFC 002 §5 `REQ-CRY-03`).
const OUT_OF_ORDER_TOLERANCE: u32 = 32;
/// The largest generation jump a receiver will ratchet forward over.
const MAXIMUM_FORWARD_DISTANCE: u32 = 1000;
/// Epochs whose secrets a member keeps, so a message delivered after a commit
/// (but encrypted before it) still opens.
const MAX_PAST_EPOCHS: usize = 4;

/// Length of a leaf credential identity: `principal_id || device_seq`.
const CREDENTIAL_IDENTITY_LEN: usize = 36;

/// Version tag of the serialized group / pending-join state.
const STATE_VERSION: u8 = 1;

/// The E2EE cipher suites Passband speaks (RFC 002 §2.4).
///
/// A closed enum with one variant on purpose: there is no classical fallback
/// to negotiate down to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Ciphersuite {
    /// `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, code point `0x004D`.
    #[default]
    XWingChaCha20Poly1305Sha256Ed25519,
}

impl Ciphersuite {
    /// The MLS cipher suite code point.
    #[must_use]
    pub const fn code_point(self) -> u16 {
        match self {
            Self::XWingChaCha20Poly1305Sha256Ed25519 => 0x004D,
        }
    }
}

/// Who may approve a `HistoryRequest` in a room (RFC 002 §3.2 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RoomPolicy {
    /// Only a steward may package history for a joiner.
    StewardsOnly,
    /// Any current member may.
    AnyMember,
    /// Nobody may: history catch-up is off.
    Disabled,
}

/// Whether inner nodes carry transferable author signatures (RFC 002 §3.2,
/// "Security Tradeoff Note").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum RoomSecurityMode {
    /// The default: every inner node carries its author's signature, which is
    /// what makes forwarded history verifiable.
    #[default]
    VerifiableAuthorship,
    /// History forwarding is refused outright. This is *not* cryptographic
    /// deniability (MLS still signs every message with the sender's leaf key;
    /// RFC 9750 §8.2.3), and nothing here claims it is.
    EphemeralDeniable,
}

/// The settings of one E2EE space's MLS group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MlsGroupConfig {
    /// The space this group protects. The MLS `group_id` is exactly these 32
    /// bytes (RFC 002 §4, `REQ-CRY-12`).
    pub space_id: SpaceId,
    /// The E2EE cipher suite.
    pub ciphersuite: Ciphersuite,
    /// Who may approve history catch-up.
    pub room_policy: RoomPolicy,
    /// Whether history catch-up may exist at all.
    pub security_mode: RoomSecurityMode,
}

impl MlsGroupConfig {
    fn create_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .ciphersuite(XWING_SUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .max_past_epochs(MAX_PAST_EPOCHS)
            .build()
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAXIMUM_FORWARD_DISTANCE,
            ))
            .max_past_epochs(MAX_PAST_EPOCHS)
            .build()
    }
}

/// One device's MLS identity: its certificate plus the Ed25519 secret behind
/// `cert.device_ed25519`.
///
/// The secret never enters serialized group state ([`Group::to_bytes`]); a
/// client keeps it in the platform keystore (RFC 002 §2.1 item 2) and hands it
/// back to [`Group::from_bytes`].
#[derive(Clone)]
pub struct DeviceIdentity {
    cert: DeviceCert,
    seed: [u8; 32],
}

impl std::fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("principal", &self.cert.principal)
            .field("device_seq", &self.cert.device_seq)
            .finish_non_exhaustive()
    }
}

impl DeviceIdentity {
    /// Binds a device certificate to its Ed25519 secret key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Mls`] with [`MlsFault::SecretKeyMismatch`] when the secret
    /// does not produce `cert.device_ed25519`.
    pub fn new(cert: DeviceCert, ed25519_secret: [u8; 32]) -> Result<Self, CryptoError> {
        let public = ed25519_consensus::SigningKey::from(ed25519_secret)
            .verification_key()
            .to_bytes();
        if public != *cert.device_ed25519 {
            return Err(CryptoError::Mls(MlsFault::SecretKeyMismatch));
        }
        Ok(Self {
            cert,
            seed: ed25519_secret,
        })
    }

    /// The certificate this identity signs as.
    #[must_use]
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// The principal this device belongs to.
    #[must_use]
    pub fn principal(&self) -> PrincipalId {
        self.cert.principal
    }

    fn signer(&self) -> SignatureKeyPair {
        SignatureKeyPair::from_raw(
            MlsSignatureScheme::ED25519,
            self.seed.to_vec(),
            self.cert.device_ed25519.to_vec(),
        )
    }

    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(credential_identity(
                self.cert.principal,
                self.cert.device_seq,
            ))
            .into(),
            signature_key: self.cert.device_ed25519.to_vec().into(),
        }
    }

    /// Signs `ctx || digest` with the device key (RFC 002 §2.5.1), for the
    /// device-signed records this module emits (`HistoryRequest`).
    pub(crate) fn sign_ed25519(&self, message: &[u8]) -> [u8; 64] {
        ed25519_consensus::SigningKey::from(self.seed)
            .sign(message)
            .to_bytes()
    }
}

/// Which device a leaf belongs to, read back from its credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LeafIdentity {
    /// The principal the leaf names.
    pub principal: PrincipalId,
    /// The certified device inside that principal's key log.
    pub device_seq: u32,
}

fn credential_identity(principal: PrincipalId, device_seq: u32) -> Vec<u8> {
    let mut identity = Vec::with_capacity(CREDENTIAL_IDENTITY_LEN);
    identity.extend_from_slice(principal.as_bytes());
    identity.extend_from_slice(&device_seq.to_be_bytes());
    identity
}

fn leaf_identity(credential: &Credential) -> Result<LeafIdentity, CryptoError> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|_| CryptoError::Mls(MlsFault::MalformedCredential))?;
    let identity = basic.identity();
    if identity.len() != CREDENTIAL_IDENTITY_LEN {
        return Err(CryptoError::Mls(MlsFault::MalformedCredential));
    }
    let mut principal = [0u8; 32];
    principal.copy_from_slice(&identity[..32]);
    let mut seq = [0u8; 4];
    seq.copy_from_slice(&identity[32..]);
    Ok(LeafIdentity {
        principal: PrincipalId::from_bytes(principal),
        device_seq: u32::from_be_bytes(seq),
    })
}

/// Checks that a leaf is a certified, live device whose MLS signature key is
/// exactly its certified Ed25519 key.
fn check_leaf(
    credential: &Credential,
    signature_key: &[u8],
    devices: &dyn DeviceResolver,
    now_ms: i64,
) -> Result<LeafIdentity, CryptoError> {
    let leaf = leaf_identity(credential)?;
    let device = authorize_device_at(
        devices,
        &NoAdmissionEvidence,
        leaf.principal,
        leaf.device_seq,
        now_ms,
    )?;
    if device.signer.ed25519.as_slice() != signature_key {
        return Err(CryptoError::Mls(MlsFault::LeafKeyNotCertified {
            principal: leaf.principal,
            device_seq: leaf.device_seq,
        }));
    }
    Ok(leaf)
}

/// A TLS-encoded MLS `KeyPackage`, as published to and handed out by the Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPackageBytes(pub Vec<u8>);

/// A `KeyPackage` that verified: its MLS signatures check, its suite is X-Wing,
/// and its leaf is a certified live device of the principal it names.
///
/// The only constructor is [`KeyPackage::verify`], so [`add_member`] cannot be
/// handed an unchecked one.
#[derive(Debug, Clone)]
pub struct KeyPackage {
    inner: openmls::prelude::KeyPackage,
    leaf: LeafIdentity,
}

impl KeyPackage {
    /// Decodes and verifies a published key package at `now_ms`.
    ///
    /// # Errors
    ///
    /// [`MlsFault::Malformed`] for bad TLS bytes, [`MlsFault::UnsupportedCiphersuite`]
    /// for any suite but X-Wing, [`MlsFault::InvalidKeyPackage`] when the MLS
    /// signatures do not verify, and the device refusals of
    /// [`crate::Verifier::verify_node`] or [`MlsFault::LeafKeyNotCertified`] when
    /// the leaf is not a certified live device.
    pub fn verify(
        bytes: &KeyPackageBytes,
        devices: &dyn DeviceResolver,
        now_ms: i64,
    ) -> Result<Self, CryptoError> {
        let input = KeyPackageIn::tls_deserialize_exact(bytes.0.as_slice())
            .map_err(|_| CryptoError::Mls(MlsFault::Malformed))?;
        let crypto = PassbandCrypto::default();
        let inner = input
            .validate(&crypto, ProtocolVersion::Mls10)
            .map_err(|_| CryptoError::Mls(MlsFault::InvalidKeyPackage))?;
        if inner.ciphersuite() != XWING_SUITE {
            return Err(CryptoError::Mls(MlsFault::UnsupportedCiphersuite));
        }
        let leaf_node = inner.leaf_node();
        let leaf = check_leaf(
            leaf_node.credential(),
            leaf_node.signature_key().as_slice(),
            devices,
            now_ms,
        )?;
        Ok(Self { inner, leaf })
    }

    /// The device this key package would add.
    #[must_use]
    pub fn leaf(&self) -> LeafIdentity {
        self.leaf
    }
}

/// The private half of one published key package: a device keeps it until the
/// matching [`Welcome`] arrives, then [`join_group`] turns it into the group.
///
/// Each key package gets its own storage, so a group's persisted state never
/// carries another key package's private init key.
pub struct PendingJoin {
    provider: PassbandProvider,
    identity: DeviceIdentity,
}

impl std::fmt::Debug for PendingJoin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingJoin")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl PendingJoin {
    /// Serializes the private key-package state for the device's local store.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_state(None, self.provider.storage(), None, None)
    }

    /// Restores a pending join written by [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`MlsFault::StateCorrupt`] when the bytes are not a pending-join state.
    pub fn from_bytes(bytes: &[u8], identity: DeviceIdentity) -> Result<Self, CryptoError> {
        let state = decode_state(bytes)?;
        if state.config.is_some() {
            return Err(CryptoError::Mls(MlsFault::StateCorrupt));
        }
        Ok(Self {
            provider: PassbandProvider::with_storage(state.storage),
            identity,
        })
    }
}

/// Creates one key package for `identity` to publish to its home Hub
/// (RFC 002 §3.1).
///
/// # Errors
///
/// [`MlsFault::Library`] if OpenMLS cannot build the package.
pub fn new_key_package(
    identity: &DeviceIdentity,
) -> Result<(KeyPackageBytes, PendingJoin), CryptoError> {
    let provider = PassbandProvider::default();
    let bundle = openmls::prelude::KeyPackage::builder()
        .build(
            XWING_SUITE,
            &provider,
            &identity.signer(),
            identity.credential(),
        )
        .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    let bytes = bundle
        .key_package()
        .tls_serialize_detached()
        .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    Ok((
        KeyPackageBytes(bytes),
        PendingJoin {
            provider,
            identity: identity.clone(),
        },
    ))
}

/// A staged membership change, to be sequenced by the Hub (RFC 002 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// The space (MLS group) it applies to.
    pub space_id: SpaceId,
    /// The epoch the commit advances *from*; the Hub accepts at most one commit
    /// per `(space_id, epoch)`.
    pub epoch: u64,
    /// The MLS `PrivateMessage` carrying the commit.
    pub bytes: Vec<u8>,
}

/// The message that lets a newly added device join (RFC 002 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// The space (MLS group) it joins.
    pub space_id: SpaceId,
    /// The MLS `Welcome`, HPKE-encrypted (X-Wing) to the new leaf's init key.
    pub bytes: Vec<u8>,
}

/// An encrypted application message, as the Hub stores it (RFC 002 §3.1,
/// RFC 003 §3.1 `mls_messages`).
///
/// These are the only fields; there is no body, URL, slug or media digest in
/// the clear (`REQ-CRY-06`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiphertextEnvelope {
    /// The space (MLS group) it belongs to.
    pub space_id: SpaceId,
    /// Routing topic. Always `None` from this crate: whether `topic_id` stays
    /// visible to the Hub in E2EE spaces is RFC 002 OQ-CRY-5, and the Hub
    /// schema stores it as `NULL` until that is decided.
    pub topic_id: Option<TopicId>,
    /// The MLS epoch the message was encrypted in.
    pub epoch: u64,
    /// The MLS `PrivateMessage`.
    pub ciphertext_bytes: Vec<u8>,
    /// The Hub's per-space sequence number; `None` until the Hub assigns it.
    pub sequence_no: Option<u64>,
}

/// What processing a sequenced commit did to this device's group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitOutcome {
    /// The epoch after the commit.
    pub epoch: u64,
    /// This device had its own commit staged for the same epoch, and the Hub
    /// sequenced someone else's first: the staged commit was discarded.
    pub superseded_own_commit: bool,
    /// The commit removed this device; the group is no longer usable.
    pub removed_self: bool,
}

/// One device's view of an E2EE space's MLS group.
pub struct Group {
    provider: PassbandProvider,
    mls: MlsGroup,
    identity: DeviceIdentity,
    config: MlsGroupConfig,
    /// The bytes of this device's own staged commit, if any.
    pending_commit: Option<Vec<u8>>,
    /// Who signed the welcome this device joined with (not persisted).
    invited_by: Option<LeafIdentity>,
}

impl std::fmt::Debug for Group {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Group")
            .field("space_id", &self.config.space_id)
            .field("epoch", &self.epoch())
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

fn group_id(space_id: SpaceId) -> GroupId {
    GroupId::from_slice(space_id.as_bytes())
}

/// Creates a new group for `cfg.space_id` with `identity` as its only member.
///
/// # Errors
///
/// [`MlsFault::Library`] if OpenMLS cannot create the group.
// r[impl req-cry-03]
// r[impl req-cry-12]
pub fn create_group(cfg: &MlsGroupConfig, identity: &DeviceIdentity) -> Result<Group, CryptoError> {
    let provider = PassbandProvider::default();
    let mls = MlsGroup::new_with_group_id(
        &provider,
        &identity.signer(),
        &MlsGroupConfig::create_config(),
        group_id(cfg.space_id),
        identity.credential(),
    )
    .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    Ok(Group {
        provider,
        mls,
        identity: identity.clone(),
        config: *cfg,
        pending_commit: None,
        invited_by: None,
    })
}

/// Joins a group from a [`Welcome`], consuming the matching key package.
///
/// Every leaf in the group's tree is checked against `devices` at `now_ms`, so
/// a device cannot be welcomed into a group containing a leaf that is not a
/// certified live device.
///
/// # Errors
///
/// [`MlsFault::GroupIdMismatch`] when the welcome is not for `cfg.space_id`,
/// [`MlsFault::InvalidWelcome`] when it does not open with this key package, and
/// the leaf refusals of [`KeyPackage::verify`].
// r[impl req-cry-03]
// r[impl req-cry-12]
pub fn join_group(
    pending: PendingJoin,
    welcome: &Welcome,
    cfg: &MlsGroupConfig,
    devices: &dyn DeviceResolver,
    now_ms: i64,
) -> Result<Group, CryptoError> {
    if welcome.space_id != cfg.space_id {
        return Err(CryptoError::Mls(MlsFault::GroupIdMismatch));
    }
    let message = MlsMessageIn::tls_deserialize_exact(welcome.bytes.as_slice())
        .map_err(|_| CryptoError::Mls(MlsFault::Malformed))?;
    let MlsMessageBodyIn::Welcome(inner) = message.extract() else {
        return Err(CryptoError::Mls(MlsFault::UnexpectedContent));
    };
    let staged = StagedWelcome::new_from_welcome(
        &pending.provider,
        &MlsGroupConfig::join_config(),
        inner,
        None,
    )
    .map_err(|_| CryptoError::Mls(MlsFault::InvalidWelcome))?;
    for member in staged.members() {
        check_leaf(&member.credential, &member.signature_key, devices, now_ms)?;
    }
    let invited_by = staged
        .welcome_sender()
        .map_err(|_| CryptoError::Mls(MlsFault::InvalidWelcome))
        .and_then(|leaf| leaf_identity(leaf.credential()))?;
    let mls = staged
        .into_group(&pending.provider)
        .map_err(|_| CryptoError::Mls(MlsFault::InvalidWelcome))?;
    if mls.group_id().as_slice() != cfg.space_id.as_bytes() {
        return Err(CryptoError::Mls(MlsFault::GroupIdMismatch));
    }
    ensure_own_leaf(&mls, &pending.identity)?;
    Ok(Group {
        provider: pending.provider,
        mls,
        identity: pending.identity,
        config: *cfg,
        pending_commit: None,
        invited_by: Some(invited_by),
    })
}

/// The group's own leaf must be exactly `identity`: same principal, same
/// device, same certified signature key. Guards restoring state (or a pending
/// join) under the wrong device.
fn ensure_own_leaf(mls: &MlsGroup, identity: &DeviceIdentity) -> Result<(), CryptoError> {
    let own = mls
        .own_leaf_node()
        .ok_or(CryptoError::Mls(MlsFault::StateCorrupt))?;
    let leaf = leaf_identity(own.credential())?;
    if leaf.principal != identity.cert.principal
        || leaf.device_seq != identity.cert.device_seq
        || own.signature_key().as_slice() != identity.cert.device_ed25519.as_slice()
    {
        return Err(CryptoError::Mls(MlsFault::StateCorrupt));
    }
    Ok(())
}

/// Stages a commit adding `kp`'s device and returns it with the welcome for
/// that device.
///
/// The commit takes effect locally only after [`Group::commit_accepted`].
///
/// # Errors
///
/// [`MlsFault::CommitPending`] when a commit is already staged, and
/// [`MlsFault::Library`] if OpenMLS refuses the add.
// r[impl req-cry-03]
pub fn add_member(g: &mut Group, kp: &KeyPackage) -> Result<(Commit, Welcome), CryptoError> {
    g.ensure_no_pending()?;
    let epoch = g.epoch();
    let (commit, welcome, _info) = g
        .mls
        .add_members(
            &g.provider,
            &g.identity.signer(),
            std::slice::from_ref(&kp.inner),
        )
        .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    let commit = g.stage(epoch, &commit)?;
    let welcome = Welcome {
        space_id: g.config.space_id,
        bytes: serialize(&welcome)?,
    };
    Ok((commit, welcome))
}

/// Stages a commit removing **every** device of `member` (post-compromise
/// security: the next epoch's secrets are unknown to all of them).
///
/// # Errors
///
/// [`MlsFault::NotAMember`] when `member` has no leaf, [`MlsFault::CommitPending`]
/// when a commit is already staged, and [`MlsFault::Library`] if OpenMLS refuses.
// r[impl req-cry-03]
pub fn remove_member(g: &mut Group, member: &PrincipalId) -> Result<Commit, CryptoError> {
    g.ensure_no_pending()?;
    let leaves: Vec<LeafNodeIndex> = g
        .mls
        .members()
        .filter(|m| leaf_identity(&m.credential).is_ok_and(|leaf| leaf.principal == *member))
        .map(|m| m.index)
        .collect();
    if leaves.is_empty() {
        return Err(CryptoError::Mls(MlsFault::NotAMember {
            principal: *member,
        }));
    }
    let epoch = g.epoch();
    let (commit, _welcome, _info) = g
        .mls
        .remove_members(&g.provider, &g.identity.signer(), &leaves)
        .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    g.stage(epoch, &commit)
}

/// Encrypts a signed DAG node (with its payload) to the group's current epoch.
///
/// The node must be authored by this device in this space: the receiver checks
/// both against the MLS sender, so sending anything else would only be refused.
///
/// # Errors
///
/// [`MlsFault::NodeNotFromSender`] / [`MlsFault::WrongSpace`] for a node this
/// device cannot send here, [`MlsFault::CommitPending`] while a staged commit
/// awaits the Hub (a message sent now could land in either epoch), and
/// [`MlsFault::Library`] if OpenMLS refuses.
// r[impl req-cry-03]
pub fn encrypt(g: &mut Group, node: &WireNode) -> Result<CiphertextEnvelope, CryptoError> {
    g.ensure_no_pending()?;
    let envelope = &node.envelope;
    if envelope.space_id != g.config.space_id {
        return Err(CryptoError::Mls(MlsFault::WrongSpace));
    }
    if envelope.author != g.identity.cert.principal
        || envelope.device_seq != g.identity.cert.device_seq
    {
        return Err(CryptoError::Mls(MlsFault::NodeNotFromSender));
    }
    let plaintext = passband_proto::canonical_cbor(node);
    let epoch = g.epoch();
    let message = g
        .mls
        .create_message(&g.provider, &g.identity.signer(), &plaintext)
        .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
    Ok(CiphertextEnvelope {
        space_id: g.config.space_id,
        topic_id: None,
        epoch,
        ciphertext_bytes: serialize(&message)?,
        sequence_no: None,
    })
}

/// Decrypts an application message and returns the signed node inside it.
///
/// The node is accepted only if it decodes canonically, its payload matches its
/// digest, it belongs to this space, it was authored by the exact device the
/// MLS sender's leaf names, and `v` verifies its author signature.
///
/// # Errors
///
/// [`MlsFault::GroupIdMismatch`], [`MlsFault::WrongEpoch`] (the epoch is
/// neither current nor a retained past one), [`MlsFault::DecryptFailed`],
/// [`MlsFault::UnexpectedContent`] for a commit in an application slot,
/// [`MlsFault::InnerNodeInvalid`], [`MlsFault::WrongSpace`],
/// [`MlsFault::NodeNotFromSender`], and the refusals of `v`.
// r[impl req-cry-03]
pub fn decrypt(
    g: &mut Group,
    env: &CiphertextEnvelope,
    v: &dyn Verifier,
) -> Result<WireNode, CryptoError> {
    if env.space_id != g.config.space_id {
        return Err(CryptoError::Mls(MlsFault::GroupIdMismatch));
    }
    let message = g.protocol_message(&env.ciphertext_bytes, ContentType::Application)?;
    let found = message.epoch().as_u64();
    if found != env.epoch {
        return Err(CryptoError::Mls(MlsFault::Malformed));
    }
    let current = g.epoch();
    if found > current {
        // Not a bad message: this device is behind and must catch up on the
        // Hub's commit log first.
        return Err(CryptoError::Mls(MlsFault::WrongEpoch {
            expected: current,
            found,
        }));
    }
    let processed = g
        .mls
        .process_message(&g.provider, message)
        .map_err(|_| CryptoError::Mls(MlsFault::DecryptFailed))?;
    let sender = leaf_identity(processed.credential())?;
    let ProcessedMessageContent::ApplicationMessage(application) = processed.into_content() else {
        return Err(CryptoError::Mls(MlsFault::UnexpectedContent));
    };
    let bytes = application.into_bytes();
    let node = passband_proto::decode_wire_node(&bytes)
        .map_err(|_| CryptoError::Mls(MlsFault::InnerNodeInvalid))?;
    node.verify_payload()
        .map_err(|_| CryptoError::Mls(MlsFault::InnerNodeInvalid))?;
    if node.envelope.space_id != g.config.space_id {
        return Err(CryptoError::Mls(MlsFault::WrongSpace));
    }
    if node.envelope.author != sender.principal || node.envelope.device_seq != sender.device_seq {
        return Err(CryptoError::Mls(MlsFault::NodeNotFromSender));
    }
    v.verify_node(&node.envelope)?;
    Ok(node)
}

fn serialize(message: &MlsMessageOut) -> Result<Vec<u8>, CryptoError> {
    message
        .tls_serialize_detached()
        .map_err(|_| CryptoError::Mls(MlsFault::Library))
}

impl Group {
    /// The group's current MLS epoch.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    /// The space this group protects; equal to the MLS `group_id`.
    #[must_use]
    pub fn space_id(&self) -> SpaceId {
        self.config.space_id
    }

    /// The raw MLS `group_id` bytes (`REQ-CRY-12`: equal to `space_id`).
    #[must_use]
    pub fn mls_group_id(&self) -> Vec<u8> {
        self.mls.group_id().as_slice().to_vec()
    }

    /// The group's configuration.
    #[must_use]
    pub fn config(&self) -> &MlsGroupConfig {
        &self.config
    }

    /// This device's identity.
    #[must_use]
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// The devices currently in the group, in leaf order.
    #[must_use]
    pub fn members(&self) -> Vec<LeafIdentity> {
        self.mls
            .members()
            .filter_map(|m| leaf_identity(&m.credential).ok())
            .collect()
    }

    /// Whether `principal` has at least one device in the group.
    #[must_use]
    pub fn has_member(&self, principal: &PrincipalId) -> bool {
        self.members()
            .iter()
            .any(|leaf| leaf.principal == *principal)
    }

    /// Whether this device is still a member (false after it was removed).
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.mls.is_active()
    }

    /// Whether this device has a commit staged and waiting for the Hub.
    #[must_use]
    pub fn has_pending_commit(&self) -> bool {
        self.pending_commit.is_some()
    }

    /// Stages a commit that refreshes this device's leaf key material
    /// (post-compromise security without a membership change).
    ///
    /// # Errors
    ///
    /// [`MlsFault::CommitPending`] or [`MlsFault::Library`].
    // r[impl req-cry-03]
    pub fn self_update(&mut self) -> Result<Commit, CryptoError> {
        self.ensure_no_pending()?;
        let epoch = self.epoch();
        let bundle = self
            .mls
            .self_update(
                &self.provider,
                &self.identity.signer(),
                LeafNodeParameters::default(),
            )
            .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
        let (commit, _welcome, _info) = bundle.into_contents();
        self.stage(epoch, &commit)
    }

    /// The Hub sequenced this device's staged commit: merge it.
    ///
    /// # Errors
    ///
    /// [`MlsFault::NoPendingCommit`] when nothing is staged, and
    /// [`MlsFault::Library`] if OpenMLS cannot merge.
    // r[impl req-cry-03]
    pub fn commit_accepted(&mut self) -> Result<u64, CryptoError> {
        if self.pending_commit.take().is_none() {
            return Err(CryptoError::Mls(MlsFault::NoPendingCommit));
        }
        self.mls
            .merge_pending_commit(&self.provider)
            .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
        Ok(self.epoch())
    }

    /// Applies a commit in the Hub's sequence order.
    ///
    /// A device that missed commits (packet loss, offline) recovers by feeding
    /// the Hub's ordered commit log through this in order; a commit for any
    /// epoch but the current one is refused with [`MlsFault::WrongEpoch`] and
    /// leaves the group untouched, so a duplicate or out-of-order delivery is
    /// harmless.
    ///
    /// If this device's own staged commit *is* the sequenced one, it is merged.
    /// If a different commit won the epoch, the staged one is discarded.
    ///
    /// Every leaf the commit adds, or whose key it changes, is checked against
    /// `devices` at `now_ms` before anything is merged.
    ///
    /// # Errors
    ///
    /// [`MlsFault::GroupIdMismatch`], [`MlsFault::WrongEpoch`],
    /// [`MlsFault::DecryptFailed`], [`MlsFault::UnexpectedContent`] for an
    /// application message, and the leaf refusals of [`KeyPackage::verify`].
    // r[impl req-cry-03]
    pub fn process_commit(
        &mut self,
        commit: &Commit,
        devices: &dyn DeviceResolver,
        now_ms: i64,
    ) -> Result<CommitOutcome, CryptoError> {
        if commit.space_id != self.config.space_id {
            return Err(CryptoError::Mls(MlsFault::GroupIdMismatch));
        }
        let current = self.epoch();
        if commit.epoch != current {
            return Err(CryptoError::Mls(MlsFault::WrongEpoch {
                expected: current,
                found: commit.epoch,
            }));
        }
        if self.pending_commit.as_deref() == Some(commit.bytes.as_slice()) {
            let epoch = self.commit_accepted()?;
            return Ok(CommitOutcome {
                epoch,
                superseded_own_commit: false,
                removed_self: false,
            });
        }
        let message = self.protocol_message(&commit.bytes, ContentType::Commit)?;
        if message.epoch().as_u64() != current {
            return Err(CryptoError::Mls(MlsFault::WrongEpoch {
                expected: current,
                found: message.epoch().as_u64(),
            }));
        }
        // OpenMLS advances the handshake ratchet as soon as it decrypts the
        // commit. If a Passband check then refuses it (say, a key log this
        // device has not fetched yet), the same commit must still apply on a
        // retry, so the whole step is transactional over the stored state.
        let snapshot = self.snapshot();
        let result = self.apply_commit(message, devices, now_ms);
        if result.is_err() {
            self.restore(snapshot)?;
        }
        result
    }

    fn apply_commit(
        &mut self,
        message: ProtocolMessage,
        devices: &dyn DeviceResolver,
        now_ms: i64,
    ) -> Result<CommitOutcome, CryptoError> {
        // Our own staged commit (if any) stays staged until the incoming one is
        // proven and merged: a bogus candidate must not destroy it.
        let processed = self
            .mls
            .process_message(&self.provider, message)
            .map_err(|_| CryptoError::Mls(MlsFault::DecryptFailed))?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(CryptoError::Mls(MlsFault::UnexpectedContent));
        };
        for add in staged.add_proposals() {
            let leaf = add.add_proposal().key_package().leaf_node();
            check_leaf(
                leaf.credential(),
                leaf.signature_key().as_slice(),
                devices,
                now_ms,
            )?;
        }
        for update in staged.update_proposals() {
            let leaf = update.update_proposal().leaf_node();
            check_leaf(
                leaf.credential(),
                leaf.signature_key().as_slice(),
                devices,
                now_ms,
            )?;
        }
        if let Some(leaf) = staged.update_path_leaf_node() {
            check_leaf(
                leaf.credential(),
                leaf.signature_key().as_slice(),
                devices,
                now_ms,
            )?;
        }
        let removed_self = staged.self_removed();
        self.mls
            .merge_staged_commit(&self.provider, *staged)
            .map_err(|_| CryptoError::Mls(MlsFault::Library))?;
        // Merging a different commit for this epoch discards ours.
        let superseded_own_commit = self.pending_commit.take().is_some();
        Ok(CommitOutcome {
            epoch: self.epoch(),
            superseded_own_commit,
            removed_self,
        })
    }

    fn snapshot(&self) -> std::collections::HashMap<Vec<u8>, Vec<u8>> {
        self.provider
            .storage()
            .values
            .read()
            .map(|values| values.clone())
            .unwrap_or_default()
    }

    fn restore(
        &mut self,
        snapshot: std::collections::HashMap<Vec<u8>, Vec<u8>>,
    ) -> Result<(), CryptoError> {
        let mut values = self
            .provider
            .storage()
            .values
            .write()
            .map_err(|_| CryptoError::Mls(MlsFault::StateCorrupt))?;
        *values = snapshot;
        drop(values);
        self.mls = MlsGroup::load(self.provider.storage(), &group_id(self.config.space_id))
            .map_err(|_| CryptoError::Mls(MlsFault::StateCorrupt))?
            .ok_or(CryptoError::Mls(MlsFault::StateCorrupt))?;
        Ok(())
    }

    /// Serializes the whole group state (epoch secrets, tree, ratchets, any
    /// staged commit) for the client's local store, e.g. a SQLite row.
    ///
    /// The device's signing secret is not included; [`Self::from_bytes`] takes
    /// it back from the keystore. The blob still holds epoch secrets and HPKE
    /// private keys, so store it as a secret (as with [`PendingJoin::to_bytes`]).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_state(
            Some(&self.config),
            self.provider.storage(),
            self.pending_commit.as_deref(),
            Some(self.mls.group_id().as_slice()),
        )
    }

    /// Restores a group written by [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// [`MlsFault::StateCorrupt`] when the bytes are not a group state for this
    /// identity.
    pub fn from_bytes(bytes: &[u8], identity: DeviceIdentity) -> Result<Self, CryptoError> {
        let state = decode_state(bytes)?;
        let config = state
            .config
            .ok_or(CryptoError::Mls(MlsFault::StateCorrupt))?;
        let provider = PassbandProvider::with_storage(state.storage);
        let mls = MlsGroup::load(provider.storage(), &group_id(config.space_id))
            .map_err(|_| CryptoError::Mls(MlsFault::StateCorrupt))?
            .ok_or(CryptoError::Mls(MlsFault::StateCorrupt))?;
        ensure_own_leaf(&mls, &identity)?;
        Ok(Self {
            provider,
            mls,
            identity,
            config,
            pending_commit: state.pending_commit,
            invited_by: None,
        })
    }

    /// The device that signed the welcome this device joined with, for the
    /// caller to check against the space's invite authority (RFC 002 §3.1.1).
    /// `None` for the group's creator and after a restore.
    #[must_use]
    pub fn invited_by(&self) -> Option<LeafIdentity> {
        self.invited_by
    }

    fn ensure_no_pending(&self) -> Result<(), CryptoError> {
        if self.pending_commit.is_some() {
            return Err(CryptoError::Mls(MlsFault::CommitPending));
        }
        Ok(())
    }

    fn stage(&mut self, epoch: u64, commit: &MlsMessageOut) -> Result<Commit, CryptoError> {
        let bytes = serialize(commit)?;
        self.pending_commit = Some(bytes.clone());
        Ok(Commit {
            space_id: self.config.space_id,
            epoch,
            bytes,
        })
    }

    /// Decodes an incoming MLS message and checks everything that can be
    /// checked *before* OpenMLS touches a ratchet: group, wire format, and
    /// content type.
    fn protocol_message(
        &self,
        bytes: &[u8],
        expected: ContentType,
    ) -> Result<ProtocolMessage, CryptoError> {
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|_| CryptoError::Mls(MlsFault::Malformed))?;
        let message = message
            .try_into_protocol_message()
            .map_err(|_| CryptoError::Mls(MlsFault::UnexpectedContent))?;
        if message.group_id().as_slice() != self.config.space_id.as_bytes() {
            return Err(CryptoError::Mls(MlsFault::GroupIdMismatch));
        }
        // Pure ciphertext only (RFC 002 §3.1.1). OpenMLS exempts external
        // commits from its own wire-format policy, so this is where a public
        // (or external) handshake is refused.
        if !matches!(message, ProtocolMessage::PrivateMessage(_)) {
            return Err(CryptoError::Mls(MlsFault::NotPrivateMessage));
        }
        if message.content_type() != expected {
            return Err(CryptoError::Mls(MlsFault::UnexpectedContent));
        }
        Ok(message)
    }
}

// ---------------------------------------------------------------------------
// Persisted state: CBOR [version, config / null, pending_commit / null,
// group_id / null, {key: value}] with the storage map in sorted key order, so
// the same state always serializes to the same bytes.
// ---------------------------------------------------------------------------

struct DecodedState {
    config: Option<MlsGroupConfig>,
    storage: MemoryStorage,
    pending_commit: Option<Vec<u8>>,
}

fn encode_state(
    config: Option<&MlsGroupConfig>,
    storage: &MemoryStorage,
    pending_commit: Option<&[u8]>,
    group: Option<&[u8]>,
) -> Vec<u8> {
    let sorted: BTreeMap<Vec<u8>, Vec<u8>> = storage
        .values
        .read()
        .map(|values| values.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut e = minicbor::Encoder::new(&mut out);
    // Writing into a Vec cannot fail.
    let _ = (|| -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
        e.array(5)?.u8(STATE_VERSION)?;
        match config {
            Some(cfg) => {
                e.array(4)?
                    .bytes(cfg.space_id.as_bytes())?
                    .u16(cfg.ciphersuite.code_point())?
                    .u8(match cfg.room_policy {
                        RoomPolicy::StewardsOnly => 0,
                        RoomPolicy::AnyMember => 1,
                        RoomPolicy::Disabled => 2,
                    })?
                    .u8(match cfg.security_mode {
                        RoomSecurityMode::VerifiableAuthorship => 0,
                        RoomSecurityMode::EphemeralDeniable => 1,
                    })?;
            },
            None => {
                e.null()?;
            },
        }
        match pending_commit {
            Some(bytes) => e.bytes(bytes)?,
            None => e.null()?,
        };
        match group {
            Some(bytes) => e.bytes(bytes)?,
            None => e.null()?,
        };
        e.map(sorted.len() as u64)?;
        for (k, v) in &sorted {
            e.bytes(k)?.bytes(v)?;
        }
        Ok(())
    })();
    out
}

fn decode_state(bytes: &[u8]) -> Result<DecodedState, CryptoError> {
    let corrupt = |_| CryptoError::Mls(MlsFault::StateCorrupt);
    let mut d = minicbor::Decoder::new(bytes);
    if d.array().map_err(corrupt)? != Some(5) || d.u8().map_err(corrupt)? != STATE_VERSION {
        return Err(CryptoError::Mls(MlsFault::StateCorrupt));
    }
    let config = if d.datatype().map_err(corrupt)? == minicbor::data::Type::Null {
        d.skip().map_err(corrupt)?;
        None
    } else {
        if d.array().map_err(corrupt)? != Some(4) {
            return Err(CryptoError::Mls(MlsFault::StateCorrupt));
        }
        let space: [u8; 32] = d
            .bytes()
            .map_err(corrupt)?
            .try_into()
            .map_err(|_| CryptoError::Mls(MlsFault::StateCorrupt))?;
        let ciphersuite = match d.u16().map_err(corrupt)? {
            0x004D => Ciphersuite::XWingChaCha20Poly1305Sha256Ed25519,
            _ => return Err(CryptoError::Mls(MlsFault::StateCorrupt)),
        };
        let room_policy = match d.u8().map_err(corrupt)? {
            0 => RoomPolicy::StewardsOnly,
            1 => RoomPolicy::AnyMember,
            2 => RoomPolicy::Disabled,
            _ => return Err(CryptoError::Mls(MlsFault::StateCorrupt)),
        };
        let security_mode = match d.u8().map_err(corrupt)? {
            0 => RoomSecurityMode::VerifiableAuthorship,
            1 => RoomSecurityMode::EphemeralDeniable,
            _ => return Err(CryptoError::Mls(MlsFault::StateCorrupt)),
        };
        Some(MlsGroupConfig {
            space_id: SpaceId::from_bytes(space),
            ciphersuite,
            room_policy,
            security_mode,
        })
    };
    let pending_commit = optional_bytes(&mut d)?;
    let _group = optional_bytes(&mut d)?;
    let entries = d
        .map()
        .map_err(corrupt)?
        .ok_or(CryptoError::Mls(MlsFault::StateCorrupt))?;
    let mut values = std::collections::HashMap::new();
    for _ in 0..entries {
        let key = d.bytes().map_err(corrupt)?.to_vec();
        let value = d.bytes().map_err(corrupt)?.to_vec();
        values.insert(key, value);
    }
    if d.position() != bytes.len() {
        return Err(CryptoError::Mls(MlsFault::StateCorrupt));
    }
    Ok(DecodedState {
        config,
        storage: MemoryStorage {
            values: std::sync::RwLock::new(values),
        },
        pending_commit,
    })
}

fn optional_bytes(d: &mut minicbor::Decoder<'_>) -> Result<Option<Vec<u8>>, CryptoError> {
    let corrupt = |_| CryptoError::Mls(MlsFault::StateCorrupt);
    if d.datatype().map_err(corrupt)? == minicbor::data::Type::Null {
        d.skip().map_err(corrupt)?;
        Ok(None)
    } else {
        Ok(Some(d.bytes().map_err(corrupt)?.to_vec()))
    }
}
