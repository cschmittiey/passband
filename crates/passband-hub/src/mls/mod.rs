// SPDX-License-Identifier: AGPL-3.0-only

//! The Hub is an untrusted MLS Delivery Service (RFC 002 §3.1), not an MLS
//! member. It validates the visible framing, but cannot authenticate or open
//! any group's commits or application messages. Recipients MUST verify them.
//!
//! This is a service for an authenticated caller, not a wire API. Its caller
//! must authorize publishing, fetching and appending in the requested space,
//! and route `Welcome`s and KeyPackages to the intended devices. It does not
//! define cross-Hub lookup, membership authority, or a new sync frame.

use chrono::{DateTime, Utc};
use openmls::prelude::{
    BasicCredential, ContentType, KeyPackageIn, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion,
};
use passband_crypto::{
    CiphertextEnvelope, Commit, DeviceResolver, KeyPackageBytes, LeafIdentity, NoAdmissionEvidence,
    PassbandCrypto, Welcome, authorize_device_at,
};
use passband_proto::{MAX_FRAME_BYTES, SpaceId};
use tls_codec::{Deserialize, Serialize};

use crate::server::HubError;
use crate::store::{HubStore, MlsAppendAck, MlsCommit, MlsEnvelope, StoreError};

const XWING_SUITE: u16 = 0x004d;
const MAX_KEY_PACKAGE_BATCH: u32 = 32;

/// RFC 9420 KeyPackage reference for the pinned SHA-256 MLS suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPackageRef(pub [u8; 32]);

/// A signed MLS KeyPackage that passed public admission. The Hub never sees
/// or stores the private init key. A recipient still independently verifies
/// this package before including it in a commit.
#[derive(Clone)]
pub struct EncodedKeyPackage {
    pub(crate) bytes: KeyPackageBytes,
    pub(crate) reference: KeyPackageRef,
    pub(crate) device_id: [u8; 36],
    pub(crate) last_resort: bool,
    pub(crate) expires_at: DateTime<Utc>,
}

impl EncodedKeyPackage {
    /// Verify the signed package for the authenticated publishing device.
    /// `now_ms` is the Hub's admission clock, not a sender-provided timestamp.
    pub fn verify(
        bytes: KeyPackageBytes,
        publisher: LeafIdentity,
        devices: &dyn DeviceResolver,
        now_ms: i64,
    ) -> Result<Self, HubError> {
        check_frame_size(bytes.0.len())?;
        let device = authorize_device_at(
            devices,
            &NoAdmissionEvidence,
            publisher.principal,
            publisher.device_seq,
            now_ms,
        )
        .map_err(HubError::KeyPackageDevice)?;
        let crypto = PassbandCrypto::default();
        let kp = KeyPackageIn::tls_deserialize_exact(&bytes.0)
            .map_err(|_| HubError::InvalidMlsFrame("KeyPackage encoding"))?
            .validate(&crypto, ProtocolVersion::Mls10)
            .map_err(|_| HubError::InvalidMlsFrame("KeyPackage verification"))?;
        let device_id = device_id(publisher);
        let leaf = kp.leaf_node();
        let credential = BasicCredential::try_from(leaf.credential().clone())
            .map_err(|_| HubError::InvalidMlsFrame("KeyPackage credential"))?;
        if credential.identity() != device_id
            || leaf.signature_key().as_slice() != device.signer.ed25519
        {
            return Err(HubError::InvalidMlsFrame("KeyPackage publisher"));
        }
        if u16::from(kp.ciphersuite()) != XWING_SUITE
            || kp.tls_serialize_detached().ok().as_deref() != Some(bytes.0.as_slice())
        {
            return Err(HubError::InvalidMlsFrame(
                "KeyPackage suite or noncanonical encoding",
            ));
        }
        let expiry = i64::try_from(kp.life_time().not_after())
            .ok()
            .and_then(|s| s.checked_mul(1000))
            .ok_or(HubError::InvalidMlsFrame("KeyPackage lifetime"))?;
        let expires_at = DateTime::from_timestamp_millis(expiry.min(device.expires_at_ms))
            .ok_or(HubError::InvalidMlsFrame("KeyPackage lifetime"))?;
        let reference = kp
            .hash_ref(&crypto)
            .ok()
            .and_then(|r| r.as_slice().try_into().ok())
            .map(KeyPackageRef)
            .ok_or(HubError::InvalidMlsFrame("KeyPackage reference"))?;
        Ok(Self {
            bytes,
            reference,
            device_id,
            last_resort: kp.last_resort(),
            expires_at,
        })
    }

    pub const fn bytes(&self) -> &KeyPackageBytes {
        &self.bytes
    }

    pub const fn is_last_resort(&self) -> bool {
        self.last_resort
    }
}

/// Client-produced MLS commit (source epoch) and optional Welcome. They are
/// sequenced atomically; the Hub cannot prove they match cryptographically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedCommit {
    pub commit: Commit,
    pub welcome: Option<Welcome>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCommit {
    pub seq: u64,
    pub commit: Commit,
    pub welcome: Option<Welcome>,
}

#[derive(Clone)]
pub struct MlsService {
    store: HubStore,
}

impl MlsService {
    pub const fn new(store: HubStore) -> Self {
        Self { store }
    }

    pub async fn publish_key_package(
        &self,
        space: SpaceId,
        package: EncodedKeyPackage,
    ) -> Result<KeyPackageRef, HubError> {
        self.store.publish_key_package(space, &package).await?;
        Ok(package.reference)
    }

    /// Consume up to `limit` fresh packages (at most 32) for the intended
    /// device, never another device's inventory. Only when that device has
    /// no fresh packages, return its latest signed last-resort package.
    /// The resolver is the caller's current certified-device view.
    pub async fn fetch_key_packages(
        &self,
        space: SpaceId,
        target: LeafIdentity,
        limit: u32,
        devices: &(dyn DeviceResolver + Sync),
        now_ms: i64,
    ) -> Result<Vec<EncodedKeyPackage>, HubError> {
        authorize_device_at(
            devices,
            &NoAdmissionEvidence,
            target.principal,
            target.device_seq,
            now_ms,
        )
        .map_err(HubError::KeyPackageDevice)?;
        Ok(self
            .store
            .take_key_packages(space, &device_id(target), limit.min(MAX_KEY_PACKAGE_BATCH))
            .await?)
    }

    /// Returns `(stream sequence, resulting MLS epoch)`. The client's commit
    /// is labeled with its *source* epoch; the store indexes the destination.
    pub async fn submit_commit(
        &self,
        space: SpaceId,
        entry: EncodedCommit,
    ) -> Result<(u64, u64), HubError> {
        let EncodedCommit { commit, welcome } = &entry;
        if space != commit.space_id || welcome.as_ref().is_some_and(|w| w.space_id != space) {
            return Err(StoreError::WrongSpace.into());
        }
        check_frame_size(
            commit
                .bytes
                .len()
                .saturating_add(welcome.as_ref().map_or(0, |w| w.bytes.len())),
        )?;
        check_private_frame(space, commit.epoch, ContentType::Commit, &commit.bytes)?;
        if let Some(welcome) = welcome {
            let frame = MlsMessageIn::tls_deserialize_exact(&welcome.bytes)
                .map_err(|_| HubError::InvalidMlsFrame("Welcome encoding"))?;
            if !matches!(frame.extract(), MlsMessageBodyIn::Welcome(w)
                if u16::from(w.ciphersuite()) == XWING_SUITE && !w.secrets().is_empty())
            {
                return Err(HubError::InvalidMlsFrame("expected X-Wing Welcome"));
            }
        }
        let epoch = commit
            .epoch
            .checked_add(1)
            .ok_or(StoreError::MlsEpochRange)?;
        let seq = self
            .store
            .append_mls_commit(
                space,
                MlsCommit {
                    epoch,
                    commit: &commit.bytes,
                    welcome: welcome.as_ref().map(|w| w.bytes.as_slice()),
                },
            )
            .await?;
        Ok((seq, epoch))
    }

    pub async fn fetch_commits(
        &self,
        space: SpaceId,
        after_seq: u64,
    ) -> Result<Vec<StoredCommit>, HubError> {
        Ok(self.store.fetch_mls_commits(space, after_seq).await?)
    }

    /// Accepts only an MLS application PrivateMessage with empty clear AAD.
    /// The submitter comes from the authenticated connection, not MLS payload.
    // r[impl req-cry-06]
    // r[impl req-ext-04]
    pub async fn submit_message(
        &self,
        envelope: CiphertextEnvelope,
        submitter: LeafIdentity,
        nonce: [u8; 16],
    ) -> Result<MlsAppendAck, HubError> {
        if envelope.topic_id.is_some() || envelope.sequence_no.is_some() {
            return Err(HubError::InvalidMlsFrame("unexpected delivery metadata"));
        }
        check_frame_size(envelope.ciphertext_bytes.len())?;
        check_private_frame(
            envelope.space_id,
            envelope.epoch,
            ContentType::Application,
            &envelope.ciphertext_bytes,
        )?;
        Ok(self
            .store
            .append_mls_message(
                envelope.space_id,
                MlsEnvelope {
                    epoch: envelope.epoch,
                    submitter_device: &device_id(submitter),
                    envelope_nonce: &nonce,
                    ciphertext: &envelope.ciphertext_bytes,
                },
            )
            .await?)
    }

    /// Application suffix in stream order. Sequence numbers are shared with
    /// commits; a gap in one projection may be an event in the other.
    pub async fn fetch_messages(
        &self,
        space: SpaceId,
        after_seq: u64,
    ) -> Result<Vec<CiphertextEnvelope>, HubError> {
        Ok(self.store.fetch_mls_messages(space, after_seq).await?)
    }
}

fn check_frame_size(size: usize) -> Result<(), HubError> {
    if size > MAX_FRAME_BYTES {
        return Err(HubError::InvalidMlsFrame(
            "delivery frame exceeds size limit",
        ));
    }
    Ok(())
}

fn check_private_frame(
    space: SpaceId,
    epoch: u64,
    kind: ContentType,
    bytes: &[u8],
) -> Result<(), HubError> {
    let frame = MlsMessageIn::tls_deserialize_exact(bytes)
        .map_err(|_| HubError::InvalidMlsFrame("PrivateMessage encoding"))?;
    let MlsMessageBodyIn::PrivateMessage(frame) = frame.extract() else {
        return Err(HubError::InvalidMlsFrame("expected PrivateMessage"));
    };
    if !frame.aad().is_empty()
        || frame.group_id().as_slice() != space.as_bytes()
        || frame.epoch().as_u64() != epoch
        || frame.content_type() != kind
    {
        return Err(HubError::InvalidMlsFrame(
            "PrivateMessage group, epoch, type or clear AAD",
        ));
    }
    Ok(())
}

fn device_id(device: LeafIdentity) -> [u8; 36] {
    let mut id = [0; 36];
    id[..32].copy_from_slice(device.principal.as_bytes());
    id[32..].copy_from_slice(&device.device_seq.to_be_bytes());
    id
}
