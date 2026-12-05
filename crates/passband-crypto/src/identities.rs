//! Looking up replayed key logs by principal.
//!
//! A verifier that decides more than one principal's authority at once — the
//! steward threshold gate is the case that motivated this — holds a set of
//! replayed [`IdentityState`]s rather than one. This module is that set, plus the
//! adapter that makes it usable wherever a single principal's
//! [`DeviceResolver`] is expected.
//!
//! Both nothing here and nothing in [`crate::delegation`] re-derives key-log
//! facts: an `IdentityState` comes from [`crate::replay_key_log`], and every
//! lookup answers from it, so a verifier cannot hold a device table that
//! disagrees with the log it replayed.
//!
//! # Why a trait instead of a `BTreeMap`
//!
//! A Hub reads key logs from Postgres and a client from SQLite; neither wants to
//! build a map of every principal it has ever seen just to check one governance
//! node. The trait is one method, so both can implement it over their own
//! storage, and the two obvious in-memory shapes get impls here.

use std::collections::BTreeMap;

use passband_proto::PrincipalId;

use crate::keylog::IdentityState;
use crate::verifier::{DeviceRecord, DeviceResolver};

/// Resolves a principal to the key log state a verifier replayed for it.
///
/// Returning `None` means "I hold no replayed log for this principal", which is
/// a fail-closed answer everywhere it is used: an authority check cannot be made
/// without the signer's device table.
pub trait IdentityLookup {
    /// The replayed state for `principal`, if held.
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState>;
}

impl IdentityLookup for BTreeMap<PrincipalId, IdentityState> {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.get(principal)
    }
}

/// A flat slice, matched on the state's own `PrincipalId`.
///
/// Linear, and deliberately so: a governance check involves a handful of
/// stewards, and a slice keeps the caller's ownership story simple.
impl IdentityLookup for [IdentityState] {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.iter().find(|state| state.principal_id() == *principal)
    }
}

impl<T: IdentityLookup + ?Sized> IdentityLookup for &T {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        (**self).identity(principal)
    }
}

/// Adapts an [`IdentityLookup`] to the single-principal [`DeviceResolver`]
/// interface the signature paths take.
///
/// A key log belongs to exactly one principal, so this is a lookup followed by a
/// delegation to [`IdentityState`]'s own `DeviceResolver` impl — the same code
/// path a Hub uses when it verifies one node, so the two cannot disagree about
/// what "certified, unexpired, unrevoked" means.
pub struct KeyLogResolver<'a>(pub &'a dyn IdentityLookup);

impl DeviceResolver for KeyLogResolver<'_> {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        let state = self.0.identity(principal)?;
        DeviceResolver::device(state, principal, device_seq)
    }
}
