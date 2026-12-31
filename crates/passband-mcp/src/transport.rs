//! The one write [`passband_core::HubTransport`] cannot express.
//!
//! Approving a naming proposal takes two frames: the approver's own
//! `SignedNamingOp` with `proposal_ref` set, then the `ProposalDecision` node
//! (the live Hub holds the op and applies it inside the decision's
//! transaction; `passband-hub/src/live_governance.rs`). `HubTransport::submit`
//! carries nodes only, so this crate extends it by exactly one method instead
//! of changing the trait every native shell implements.

use passband_core::net::HubSession;
use passband_core::{HubTransport, SubmitOutcome, TransportError};
use passband_proto::SignedNamingOp;

/// A Hub connection that can also send a live `Frame::NamingOp`.
pub trait GovernanceTransport: HubTransport {
    /// Submits one signed naming op and waits for the Hub's verdict.
    ///
    /// For an approval execution the Hub only *holds* the op; it is applied
    /// (or the decision refused) when the matching `ProposalDecision` arrives.
    /// `Accepted.node_id` has no meaning for an op; an adapter reports the
    /// proposal the op names, or any id, and callers ignore it.
    ///
    /// # Errors
    /// [`TransportError`] when the verdict never arrived.
    fn submit_naming_op(&self, op: &SignedNamingOp) -> Result<SubmitOutcome, TransportError>;
}

impl GovernanceTransport for HubSession {
    fn submit_naming_op(&self, op: &SignedNamingOp) -> Result<SubmitOutcome, TransportError> {
        Self::submit_naming_op(self, op)
    }
}
