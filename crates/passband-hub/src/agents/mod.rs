// SPDX-License-Identifier: AGPL-3.0-only

//! Agent principals on the same rails as humans (RFC 005 §2, §2.1).
//!
//! Agents are ordinary `PrincipalId`s (RFC 002 §2.3). Nothing in this module
//! or in [`crate::proposals`] branches on whether a principal is an agent:
//! capabilities decide, and only display reads `AgentMetadata`.

mod capabilities;

pub use capabilities::{GrantAdmission, GrantBook, GrantError};

use passband_crypto::{
    AdmissionView, DeviceResolver, IdentityState, OperatorAttestation, VerifiedOperator,
    agent_metadata, verified_operator,
};
use passband_proto::{AgentBadge, PrincipalId, RuntimeKind};

/// How a client may render a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalDisplay {
    pub principal: PrincipalId,
    /// `Some` exactly for agent principals.
    pub agent: Option<AgentDisplay>,
}

/// The agent part of [`PrincipalDisplay`].
///
/// There is deliberately no field for anything borrowed from the operator
/// (reputation, badges, a display name): the agent shows its own badge, and
/// an operator only when one countersigned it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentDisplay {
    pub badge: AgentBadge,
    pub runtime_kind: RuntimeKind,
    /// The operator, present only with a verified `OperatorAttestation`.
    pub operator: Option<VerifiedOperator>,
}

/// Builds the display record for a replayed identity.
///
/// The `operator` declared in `AgentMetadata` is never shown on its own: it
/// appears only when `attestation` verifies against the operator's devices
/// (RFC 002 §2.3, RFC 005 §2). A missing, forged or mismatched attestation
/// yields `operator: None`, not an error, because the agent itself is fine.
// r[impl req-agt-06]
#[must_use]
pub fn display_principal(
    state: &IdentityState,
    attestation: Option<&OperatorAttestation>,
    operator_devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> PrincipalDisplay {
    let agent = agent_metadata(state).map(|metadata| AgentDisplay {
        badge: metadata.display_badge.clone(),
        runtime_kind: metadata.runtime_kind,
        operator: attestation.and_then(|attestation| {
            verified_operator(attestation, state, operator_devices, admission).ok()
        }),
    });
    PrincipalDisplay {
        principal: state.principal_id(),
        agent,
    }
}
