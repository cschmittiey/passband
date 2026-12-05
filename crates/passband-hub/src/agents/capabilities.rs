// SPDX-License-Identifier: AGPL-3.0-only

//! Signed `CapabilityGrant`s and the single capability check (RFC 005 §2.1).
//!
//! Every write path in this crate asks [`GrantBook::require`]. The check takes
//! a `PrincipalId`, never a principal *kind*: there is no agent branch, so a
//! human and an agent holding the same grants get byte-identical answers
//! (`REQ-AGT-01`).

use std::collections::{BTreeMap, BTreeSet};

use passband_crypto::{AdmissionView, CryptoError, DeviceResolver, authorize_device_at};
use passband_proto::{
    Capability, CapabilityGrant, CapabilityScope, MAX_FUTURE_SKEW_MS, PrincipalId, RefusalCode,
    SpaceId, TopicId,
};
use thiserror::Error;

/// Why a grant was not admitted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GrantError {
    /// `grant_id` does not match the unsigned content, or the window is empty.
    #[error("malformed grant: {0}")]
    Malformed(String),
    /// The grant names a different space than this book governs.
    #[error("grant is for a different space")]
    WrongSpace,
    /// The issuer's device or signature did not verify.
    #[error("grant signature did not verify: {0:?}")]
    Forged(CryptoError),
    /// The issuer does not hold `ManageCapabilities` in the grant's scope.
    #[error("issuer lacks authority: {0:?}")]
    Refused(RefusalCode),
}

/// What admitting a verified grant did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantAdmission {
    /// The grant is now the effective set for its `(subject, scope)`.
    Applied,
    /// A newer grant for the same `(subject, scope)` is already active, so
    /// this one changes nothing.
    Superseded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ScopeKey {
    Space,
    Topic(TopicId),
}

/// The active grants of one space.
///
/// Each `(subject, scope)` has at most one active grant: the newest by
/// `(issued_at_ms, grant_id)`. Revocation is a newer grant with a reduced or
/// empty set (RFC 005 §2.1), so admission order does not matter.
#[derive(Debug, Clone)]
pub struct GrantBook {
    space: SpaceId,
    /// Principals that may issue grants without holding a grant themselves.
    /// The caller derives this from the space's quorate governance (the
    /// "Steward quorum" route of RFC 005 §2.1); this book never invents it.
    governors: BTreeSet<PrincipalId>,
    active: BTreeMap<(PrincipalId, ScopeKey), CapabilityGrant>,
}

impl GrantBook {
    /// An empty book for `space`, rooted in `governors`.
    #[must_use]
    pub fn new(space: SpaceId, governors: impl IntoIterator<Item = PrincipalId>) -> Self {
        Self {
            space,
            governors: governors.into_iter().collect(),
            active: BTreeMap::new(),
        }
    }

    /// The space this book governs.
    #[must_use]
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    /// Verifies and admits one grant.
    ///
    /// Order: shape (`grant_id`, window), space, a timestamp no later than
    /// the allowed skew past `now_ms`, the issuer's certified device at
    /// `issued_at_ms`, the signature under `passband:v1:capability-grant`,
    /// and finally the issuer's authority: a governor, or a holder of
    /// `ManageCapabilities` in the grant's own scope at `now_ms` (the Hub's
    /// admission time, so a lapsed manager cannot backdate a grant).
    ///
    /// # Errors
    /// [`GrantError`] naming the first rule that refused.
    pub fn admit(
        &mut self,
        grant: CapabilityGrant,
        devices: &dyn DeviceResolver,
        admission: &dyn AdmissionView,
        now_ms: i64,
    ) -> Result<GrantAdmission, GrantError> {
        grant
            .validate()
            .map_err(|e| GrantError::Malformed(e.to_string()))?;
        let key = self.key(&grant.scope).ok_or(GrantError::WrongSpace)?;
        if grant.issued_at_ms > now_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            return Err(GrantError::Refused(RefusalCode::ClockSkew {
                hub_now_ms: now_ms,
            }));
        }
        let device = authorize_device_at(
            devices,
            admission,
            grant.issued_by,
            grant.issuer_device_seq,
            grant.issued_at_ms,
        )
        .map_err(GrantError::Forged)?;
        passband_crypto::verify_signed_object(&device.signer, &grant, &grant.signature)
            .map_err(GrantError::Forged)?;
        if !self.governors.contains(&grant.issued_by) {
            self.require(
                grant.issued_by,
                &grant.scope,
                Capability::ManageCapabilities,
                now_ms,
            )
            .map_err(GrantError::Refused)?;
        }
        let slot = (grant.subject, key);
        if let Some(current) = self.active.get(&slot)
            && (current.issued_at_ms, current.grant_id) >= (grant.issued_at_ms, grant.grant_id)
        {
            return Ok(GrantAdmission::Superseded);
        }
        self.active.insert(slot, grant);
        Ok(GrantAdmission::Applied)
    }

    /// Effective capabilities of `subject` in `scope` at `at_ms`: the union of
    /// its live space-level grant and, for a topic scope, its live grant for
    /// that topic (RFC 005 §2.1). A scope in another space holds nothing.
    #[must_use]
    pub fn effective(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        at_ms: i64,
    ) -> BTreeSet<Capability> {
        let Some(key) = self.key(scope) else {
            return BTreeSet::new();
        };
        let mut slots = vec![(subject, ScopeKey::Space)];
        if key != ScopeKey::Space {
            slots.push((subject, key));
        }
        slots
            .iter()
            .filter_map(|slot| self.active.get(slot))
            .filter(|grant| live(grant, at_ms))
            .flat_map(|grant| grant.capabilities.iter().copied())
            .collect()
    }

    /// The one capability check every write path calls, for humans and
    /// agents alike.
    ///
    /// # Errors
    /// `PermissionDenied { capability }` naming the missing capability.
    // r[impl req-agt-01]
    pub fn require(
        &self,
        subject: PrincipalId,
        scope: &CapabilityScope,
        capability: Capability,
        at_ms: i64,
    ) -> Result<(), RefusalCode> {
        if self.effective(subject, scope, at_ms).contains(&capability) {
            Ok(())
        } else {
            Err(RefusalCode::PermissionDenied { capability })
        }
    }

    fn key(&self, scope: &CapabilityScope) -> Option<ScopeKey> {
        match *scope {
            CapabilityScope::Space { id } if id == self.space => Some(ScopeKey::Space),
            CapabilityScope::Topic { space_id, topic_id } if space_id == self.space => {
                Some(ScopeKey::Topic(topic_id))
            },
            _ => None,
        }
    }
}

fn live(grant: &CapabilityGrant, at_ms: i64) -> bool {
    grant.issued_at_ms <= at_ms && grant.expires_at_ms.is_none_or(|expires| at_ms < expires)
}
