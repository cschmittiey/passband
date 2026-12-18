// SPDX-License-Identifier: AGPL-3.0-only
//! Browser build of the public verification sources only. Including the native
//! passband-crypto manifest would also resolve OpenMLS's optional SQLite 0.37,
//! which conflicts with the browser core's 0.42 even when not enabled. No MLS
//! implementation, signer, or backend runs in this build.

#[path = "../../../../crates/passband-crypto/src/agent.rs"]
pub mod agent;
#[path = "../../../../crates/passband-crypto/src/error.rs"]
pub mod error;
#[path = "../../../../crates/passband-crypto/src/error_mls.rs"]
pub mod error_mls;
#[path = "../../../../crates/passband-crypto/src/governance.rs"]
pub mod governance;
#[path = "../../../../crates/passband-crypto/src/identities.rs"]
pub mod identities;
#[path = "../../../../crates/passband-crypto/src/keylog.rs"]
pub mod keylog;
#[path = "../../../../crates/passband-crypto/src/signatures.rs"]
pub mod signatures;
#[path = "../../../../crates/passband-crypto/src/spaceid.rs"]
pub mod spaceid;
#[path = "../../../../crates/passband-crypto/src/verifier.rs"]
pub mod verifier;

pub use error::CryptoError;
pub use governance::{PriorKeyset, verify_governance};
pub use identities::IdentityLookup;
pub use keylog::{IdentityState, replay_key_log_entries};
pub use signatures::verify_signed_object;
pub use spaceid::genesis_space_id;
pub use verifier::{NoAdmissionEvidence, NodeVerifier, RuleOneOnly, Signer, authorize_device_at};

/// The error shape expected by the shared `PriorKeyset::validate`. All actual
/// threshold validation and counting lives in the reused governance module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysetError {
    ZeroThreshold,
    ThresholdAboveStewards { threshold: usize, stewards: usize },
    DuplicateSteward,
}

impl std::fmt::Display for KeysetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
