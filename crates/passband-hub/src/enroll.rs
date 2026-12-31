// SPDX-License-Identifier: AGPL-3.0-only

//! Scoped enrollment: admitting a second person's identity into a hosted Space
//! (RFC 002 §2.5.3, §2.5.8; RFC 005 §2.1; issue #230).
//!
//! A second person joins a running Hub with their own device identity. They make
//! their key log offline, hand its public `identity.cbor` to the founder, and the
//! founder signs a scoped [`CapabilityGrant`] bound to that principal, to one
//! Space (or one topic in it) and to a named capability set. The operator
//! installs the pair with `passband-hub space enroll <identity.cbor> <grant.cbor>`
//! while `serve` is running: the Hub reads key logs and rebuilds authority from
//! PostgreSQL per request, so nothing needs a restart.
//!
//! # What the operator does not decide
//!
//! The operator chooses none of the facts written here either. The principal is
//! the signed genesis's own `PrincipalId`, the capabilities are the ones the
//! founder's device signed into `grant.cbor`, and the grant's authority is
//! checked by the same [`crate::authority::SpaceAuthority::admit_record`] the
//! live `Frame::Record` path uses — a grant whose issuer is not a steward or a
//! `ManageCapabilities` holder is refused, and nothing is written.
//!
//! # What this refuses
//!
//! * Key logs that do not replay whole (RFC 002 §2.5.3: no trusting a prefix).
//! * A grant whose subject is not the identity being enrolled. An invitation is
//!   for one principal, never a bearer token.
//! * An invitation that has already expired.
//! * A Space whose visibility is not `PublicSigned`. Gated and E2EE membership
//!   ACLs are not part of M1a (`docs/first-space.md`), and this Hub refuses to
//!   pretend otherwise.
//! * Every refusal before the first write: the key log and the grant commit
//!   together under the Space lock, or neither does.

use std::collections::BTreeSet;

use passband_proto::{
    Capability, CapabilityScope, GrantId, PrincipalId, PrincipalKeyLog, RefusalCode, SignedRecord,
    SpaceId, SpaceVisibility,
};

use crate::authority::AdmissionError;
use crate::seed::verify_key_log;
use crate::store::{HubStore, StoreError};

/// What one enrollment installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The Space the invitation is scoped to.
    pub space: SpaceId,
    /// The identity's `PrincipalId`, derived from its signed key log.
    pub principal: PrincipalId,
    /// The signed grant's id.
    pub grant_id: GrantId,
    /// The stream position the grant record occupies.
    pub seq: u64,
    /// The capabilities the invitation carries, in ascending order.
    pub capabilities: BTreeSet<Capability>,
}

/// Why an enrollment was refused. Nothing is written for any of these.
#[derive(Debug, thiserror::Error)]
pub enum EnrollError {
    /// The key log did not replay.
    #[error("the identity's key log did not verify: {0}")]
    KeyLog(String),
    /// `grant.cbor` is not a signed `CapabilityGrant`.
    #[error("the invitation is not a signed CapabilityGrant")]
    NotGrant,
    /// The grant is malformed (its `grant_id` or its window).
    #[error("the invitation is malformed: {0}")]
    Malformed(String),
    /// The grant's subject is another principal than the identity's.
    #[error("the invitation names {grant} but this identity is {identity}")]
    SubjectMismatch {
        /// `grant.subject`.
        grant: PrincipalId,
        /// The identity's own principal.
        identity: PrincipalId,
    },
    /// The invitation's window has closed.
    #[error("the invitation expired at {expires} ms (now {now})")]
    Expired {
        /// `grant.expires_at_ms`.
        expires: i64,
        /// The Hub clock the refusal was judged on.
        now: i64,
    },
    /// Only public Spaces can admit members in M1a.
    #[error(
        "Space {space} is {visibility:?}; this Hub admits members only to PublicSigned Spaces \
         (gated and encrypted membership is not implemented)"
    )]
    Gated {
        /// The Space the grant names.
        space: SpaceId,
        /// Its registered visibility tier.
        visibility: SpaceVisibility,
    },
    /// The Space's authority refused the grant.
    #[error("the invitation was refused: {0}")]
    Refused(RefusalCode),
    /// The store refused or failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Installs `record` (a founder-signed, scoped `CapabilityGrant`) and `log`
/// (the invited principal's whole key log) into a hosted Space.
///
/// `now_ms` is the Hub clock the invitation's window and the grant's authority
/// are judged at; production passes [`crate::hub::clock_ms`].
///
/// # Errors
/// [`EnrollError`] naming the first rule that refused. Nothing is written for
/// any refusal.
pub async fn enroll_member(
    store: &HubStore,
    log: &PrincipalKeyLog,
    record: &SignedRecord,
    now_ms: i64,
) -> Result<Enrolled, EnrollError> {
    // The whole key log replays from its genesis, or nothing. The principal is
    // the log's own derived id, never one supplied beside it.
    let state =
        verify_key_log(log).map_err(|rejection| EnrollError::KeyLog(format!("{rejection:?}")))?;
    let principal = state.principal_id();

    let SignedRecord::CapabilityGrant { grant } = record else {
        return Err(EnrollError::NotGrant);
    };
    if grant.subject != principal {
        return Err(EnrollError::SubjectMismatch {
            grant: grant.subject,
            identity: principal,
        });
    }
    grant
        .validate()
        .map_err(|error| EnrollError::Malformed(error.to_string()))?;
    if let Some(expires) = grant.expires_at_ms
        && expires <= now_ms
    {
        return Err(EnrollError::Expired {
            expires,
            now: now_ms,
        });
    }
    let space = match grant.scope {
        CapabilityScope::Space { id } => id,
        CapabilityScope::Topic { space_id, .. } => space_id,
    };
    let visibility = store.space_visibility(space).await?;
    if visibility != SpaceVisibility::PublicSigned {
        return Err(EnrollError::Gated { space, visibility });
    }

    // One lock covers the verdict, the key log and the grant append, so a
    // concurrent writer cannot commit between a verdict and its write, and a
    // refusal leaves the database exactly as it was.
    let devices = store.device_table().await?;
    let mut locked = store.lock_one(space, now_ms).await?;
    let mut authority = locked.authority(store, &devices).await?;
    let evidence = authority.evidence().clone();
    let base = locked.base();
    let seq = base.seq + 1;
    authority
        .admit_record(record, seq, &devices, &evidence, now_ms)
        .map_err(admission_refusal)?;
    locked.store_key_log(&state, log).await?;
    let seq = locked.append_record(record, base).await?;
    locked.commit().await?;
    Ok(Enrolled {
        space,
        principal,
        grant_id: grant.grant_id,
        seq,
        capabilities: grant.capabilities.iter().copied().collect(),
    })
}

/// Maps an authority-record refusal to the wire code, the same way the live
/// `Frame::Record` path does.
fn admission_refusal(error: AdmissionError) -> EnrollError {
    let code = match error {
        AdmissionError::Grant(crate::agents::GrantError::Refused(code)) => code,
        AdmissionError::Grant(_)
        | AdmissionError::Forged(_)
        | AdmissionError::TooManyPendingRevokes => RefusalCode::PermissionDenied {
            capability: Capability::ManageCapabilities,
        },
        AdmissionError::WrongSpace | AdmissionError::NotSpaceAuthority => {
            RefusalCode::DisconnectedRun
        },
    };
    EnrollError::Refused(code)
}
