// SPDX-License-Identifier: AGPL-3.0-only

//! Hosting a new Space from its signed genesis (RFC 002 §4, RFC 003 §1, RFC 008 §2).
//!
//! The input is an [`ImportSeed`] with only identity and governance in it: the
//! founding stewards' key logs, the genesis node, and its approvals. A Space with
//! history is a recovery, which `ImportSeed` mode handles (RFC 003 §1.4).
//!
//! The operator chooses none of the facts recorded here. The `SpaceId` is
//! `NodeId(genesis)` (`REQ-CRY-12`), the visibility tier is the one the stewards
//! signed, and the stream epoch is random (RFC 003 §2.3).
//!
//! Everything is verified before anything is written, and the Space, key logs and
//! genesis commit in one transaction. Registering twice changes nothing, except to
//! install the genesis as head when the Space has none.
//!
//! # Limits
//!
//! * `E2eePrivate` Spaces are refused: they need MLS invite authority,
//!   authenticated history (#71, #73) and the delivery contract (#83).
//! * The genesis seats stewards and names the Active Hub. It lets nobody post. A
//!   founder grants themselves `Post` over a live session.

use std::collections::BTreeSet;

use passband_proto::{
    ImportSeed, NodeId, PrincipalId, SpaceId, SpaceVisibility, WireNode, node_id,
};

use crate::StreamCursor;
use crate::seed::{
    ImportRejection, governance_anchors, governance_approvals, verified_governance_payload,
    verify_governance_chain, verify_key_log,
};
use crate::store::{HubStore, StoreError};

/// What a successful registration produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    /// `NodeId(genesis)`.
    pub space: SpaceId,
    /// The tier the genesis payload signed.
    pub visibility: SpaceVisibility,
    /// The stream cursor after registration (a fresh Space is at `seq` 0).
    pub cursor: StreamCursor,
    /// The founding stewards the genesis seats.
    pub stewards: Vec<PrincipalId>,
    /// `true` only when this run created the Space. A retry can repair a
    /// missing initial head without minting another epoch.
    pub created: bool,
}

/// Why a registration bundle was refused. Nothing is written for any of these.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    /// The bundle carries history, which a new Space does not have.
    #[error("a registration bundle carries only key logs and the genesis; it has {0}")]
    CarriesHistory(&'static str),
    /// Not exactly one parentless governance node.
    #[error("a registration bundle needs exactly one genesis governance node, found {0}")]
    GenesisCount(usize),
    /// The genesis payload is missing, tampered, or not a governance payload.
    #[error("the genesis governance payload is missing or does not match its digest")]
    GenesisPayload,
    /// An E2EE Space needs the MLS checks this Hub does not have yet.
    #[error(
        "end-to-end encrypted Spaces cannot be registered yet (needs #71, #73 and #83); \
         the genesis must be PublicSigned or UnlistedAuthGated"
    )]
    Encrypted,
    /// A key log did not replay.
    #[error("key log for principal {principal} was refused: {reason:?}")]
    KeyLog {
        principal: PrincipalId,
        reason: ImportRejection,
    },
    /// The genesis did not verify or did not reach its own threshold.
    #[error("the genesis did not verify: {0:?}")]
    Genesis(Vec<(NodeId, ImportRejection)>),
    /// This SpaceId is already registered with a different visibility.
    #[error("space {space} is already registered as {stored:?}, not {signed:?}")]
    VisibilityConflict {
        space: SpaceId,
        stored: SpaceVisibility,
        signed: SpaceVisibility,
    },
    /// The store refused or failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Registers the Space a signed genesis defines.
///
/// `epoch` supplies the stream epoch for a Space this call creates; it is
/// ignored when the Space already exists. Pass [`random_epoch`] in production;
/// a test may pin it.
///
/// # Errors
/// [`RegisterError`] naming the first rule that refused. Verification runs in
/// full before the first write.
pub async fn register_space(
    store: &HubStore,
    bundle: &ImportSeed,
    epoch: impl FnOnce() -> u64,
) -> Result<Registered, RegisterError> {
    if !bundle.nodes.is_empty() {
        return Err(RegisterError::CarriesHistory("nodes"));
    }
    if !bundle.naming_ops.is_empty() {
        return Err(RegisterError::CarriesHistory("naming ops"));
    }
    if !bundle.blobs.is_empty() {
        return Err(RegisterError::CarriesHistory("blobs"));
    }
    // Only the genesis. A successor would make this an import of an existing
    // chain, and the competing-successor rule (OQ-CRY-4(a)) is `ImportSeed`'s.
    let anchors = governance_anchors(&bundle.governance_nodes);
    if anchors.len() != 1 || bundle.governance_nodes.len() != 1 {
        return Err(RegisterError::GenesisCount(bundle.governance_nodes.len()));
    }
    let genesis: &WireNode = anchors[0];
    let space = SpaceId(node_id(&genesis.envelope).0);
    let payload = verified_governance_payload(genesis).ok_or(RegisterError::GenesisPayload)?;
    if payload.visibility == SpaceVisibility::E2eePrivate {
        return Err(RegisterError::Encrypted);
    }

    // Every key log whole, or nothing (RFC 002 §2.5.3: "trust the prefix" is
    // how a forged device certificate gets in).
    let mut identities = Vec::with_capacity(bundle.key_logs.len());
    for log in &bundle.key_logs {
        match verify_key_log(log) {
            Ok(state) => identities.push(state),
            Err(reason) => {
                let principal = log
                    .entries()
                    .first()
                    .and_then(|entry| entry.principal_id().ok())
                    .unwrap_or(PrincipalId([0; 32]));
                return Err(RegisterError::KeyLog { principal, reason });
            },
        }
    }

    // The same chain walk an `ImportSeed` uses, so the genesis rules (sentinel
    // space, `SpaceId == NodeId`, author is a steward, founding quorum at its
    // own threshold) have one definition.
    let approvals = governance_approvals(&bundle.records);
    let (accepted, head, rejected) =
        verify_governance_chain(space, &bundle.governance_nodes, &approvals, &identities);
    if accepted.len() != 1 || head.is_some() {
        return Err(RegisterError::Genesis(rejected));
    }

    let (write, previous) = store
        .begin_registration(space, payload.visibility, epoch)
        .await?;
    if let Some(stored) = previous.filter(|tier| *tier != payload.visibility) {
        return Err(RegisterError::VisibilityConflict {
            space,
            stored,
            signed: payload.visibility,
        });
    }
    let logs = identities.iter().zip(&bundle.key_logs).collect();
    let cursor = write.commit_registration(logs, &accepted[0]).await?;

    let stewards: BTreeSet<PrincipalId> = payload.stewards.iter().copied().collect();
    Ok(Registered {
        space,
        visibility: payload.visibility,
        cursor,
        stewards: stewards.into_iter().collect(),
        created: previous.is_none(),
    })
}

/// A stream epoch from the platform CSPRNG.
///
/// `aws-lc-rs` is already the TLS provider, so this adds no random-number
/// crate to the tree.
///
/// # Panics
/// When the platform CSPRNG fails, which leaves no honest epoch to use.
#[must_use]
pub fn random_epoch() -> u64 {
    let mut bytes = [0u8; 8];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .expect("the platform CSPRNG failed while minting a stream epoch");
    u64::from_be_bytes(bytes)
}
