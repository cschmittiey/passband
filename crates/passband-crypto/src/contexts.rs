//! One pinned signature context per signed object type (RFC 002 §2.4, §2.5.1).
//!
//! Every signature in Passband is domain-separated: the context string is
//! prefixed to the signing digest for Ed25519 and passed as the FIPS 204 context
//! for ML-DSA-65, so a signature minted for one object type can never verify as
//! another over the same digest (`REQ-CRY-08`). This module is the human-readable
//! register of those strings; the canonical, wire-validated copy lives in
//! `passband-proto`'s [`SignatureContext`], and `contexts_match_proto` below
//! fails if the two ever drift.
//!
//! Every string is ASCII with no terminator and no length prefix, which is what
//! makes the concatenation `ctx || d` unambiguous: no context is a prefix of
//! another (each ends in a distinct record-type token) and `d` is always exactly
//! 32 bytes.

use passband_proto::SignatureContext;

/// Context for an author-signed DAG node (RFC 001 §2.1, RFC 002 §2.5.2).
pub const NODE: &str = "passband:v1:node";

/// Context for a signed Layer 2 naming operation (RFC 001 §3.6).
pub const NAMING_OP: &str = "passband:v1:naming-op";

/// Context for a principal key-log entry (RFC 002 §2.5.3).
pub const KEY_LOG: &str = "passband:v1:key-log";

/// Reserved context: no v1 record is signed under it (RFC 002 §2.5.1). It exists
/// so a `DeviceCert` can never be passed off as a signed record; a verifier MUST
/// reject any signature presented under it.
pub const DEVICE_CERT: &str = "passband:v1:device-cert";

/// Context for a signed label record (RFC 004).
pub const LABEL: &str = "passband:v1:label";

/// Context for an E2EE history request (RFC 002 §3.2).
pub const HISTORY_REQUEST: &str = "passband:v1:history-request";

/// Context for a detached steward governance approval (RFC 002 §4).
pub const GOVERNANCE: &str = "passband:v1:governance";

/// Context for an operator's countersignature of an agent (RFC 002 §2.3).
pub const OPERATOR_ATTESTATION: &str = "passband:v1:operator-attestation";

/// Context for a scoped delegation certificate (RFC 002 §2.3.1).
pub const DELEGATION_CERT: &str = "passband:v1:delegation-cert";

/// Context for a delegation revocation (RFC 002 §2.3.1).
pub const DELEGATION_REVOKE: &str = "passband:v1:delegation-revoke";

/// Context for a capability grant (RFC 005 §2.1).
pub const CAPABILITY_GRANT: &str = "passband:v1:capability-grant";

/// Context for a signed handle claim (RFC 002 §2.5.6).
pub const HANDLE_CLAIM: &str = "passband:v1:handle-claim";

/// Context for a `Hello` possession proof (RFC 003 §2.3 step 1, `REQ-SYN-08`).
pub const HELLO_POSSESSION: &str = "passband:v1:hello-possession";

/// Every pinned context, in [`SignatureContext::ALL`] order.
///
/// A table rather than a list of individual lookups so a test can prove the
/// register is complete and that no two contexts collide.
pub const ALL: [(SignatureContext, &str); 13] = [
    (SignatureContext::Node, NODE),
    (SignatureContext::NamingOp, NAMING_OP),
    (SignatureContext::KeyLog, KEY_LOG),
    (SignatureContext::DeviceCert, DEVICE_CERT),
    (SignatureContext::Label, LABEL),
    (SignatureContext::HistoryRequest, HISTORY_REQUEST),
    (SignatureContext::Governance, GOVERNANCE),
    (SignatureContext::OperatorAttestation, OPERATOR_ATTESTATION),
    (SignatureContext::DelegationCert, DELEGATION_CERT),
    (SignatureContext::DelegationRevoke, DELEGATION_REVOKE),
    (SignatureContext::CapabilityGrant, CAPABILITY_GRANT),
    (SignatureContext::HandleClaim, HANDLE_CLAIM),
    (SignatureContext::HelloPossession, HELLO_POSSESSION),
];

#[cfg(test)]
mod tests {
    use super::*;

    // r[verify req-cry-08]
    #[test]
    fn contexts_match_proto_and_are_pairwise_unambiguous() {
        assert_eq!(
            ALL.map(|(context, _)| context),
            SignatureContext::ALL,
            "the register must cover every proto context exactly once"
        );

        for (index, (context, raw)) in ALL.iter().enumerate() {
            assert_eq!(
                context.as_str(),
                *raw,
                "context {context} drifted from proto"
            );
            assert_eq!(SignatureContext::from_wire(raw), Some(*context));

            for (other_index, (_other, other_raw)) in ALL.iter().enumerate() {
                if index == other_index {
                    continue;
                }
                assert_ne!(raw, other_raw);
                // `ctx || d` must be unambiguous: neither string may be a prefix
                // of the other, or two different records could produce the same
                // 32+N message bytes.
                assert!(
                    !other_raw.starts_with(raw) && !raw.starts_with(other_raw),
                    "{raw} and {other_raw} are prefix-compatible"
                );
            }
        }
    }

    #[test]
    fn every_context_is_plain_ascii_without_separators() {
        for (_, raw) in ALL {
            assert!(raw.is_ascii(), "{raw} must be ASCII");
            assert!(raw.starts_with("passband:v1:"), "{raw} must be v1");
            assert!(
                raw.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ':' || c == '-'),
                "{raw} must stay a lowercase token"
            );
        }
    }
}
