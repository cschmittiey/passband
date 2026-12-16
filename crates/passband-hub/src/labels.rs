// SPDX-License-Identifier: AGPL-3.0-only

//! Live admission for a signed label (RFC 004 §3.3, RFC 008 §4.1.1).
//!
//! A label is the one moderation record a Tier 1 reader has to check itself, so a
//! Hub that admits one is deciding two separate things:
//!
//! * **Is this label really from its labeler?** That is the device-signed-record
//!   rule of RFC 002 §2.5.2: the signing device must be issued, unexpired and
//!   unrevoked at `issued_at_ms` (§2.5.4), and the signature must verify under
//!   `passband:v1:label` (RFC 004 §3.3).
//! * **Is the labeler allowed to label here?** That is capability policy, not wire
//!   geometry, so it stays the caller's decision. This module answers the first
//!   question and nothing else — the same split
//!   [`crate::store::VerifiedNode::verify`] makes for nodes.

use passband_crypto::{
    AdmissionView, CryptoError, DeviceResolver, NoAdmissionEvidence, authorize_device_at,
    verify_signed_object,
};
use passband_proto::{LabelTarget, SignedLabel};

/// Why a label was not admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelDenial {
    /// The signing device is unknown, expired, or revoked at `issued_at_ms`
    /// (RFC 002 §2.5.2, §2.5.4).
    Device(CryptoError),
    /// The signature does not verify under `passband:v1:label`.
    Signature(CryptoError),
    /// `confidence_bp` is outside `0..=10_000` (RFC 004 §3.3).
    ConfidenceOutOfRange(u16),
    /// A `Domain` target is not canonical ASCII-lowercase LDH, so `X.Com` and
    /// `x.com` would be two different targets for one domain.
    NonCanonicalDomain(String),
}

impl From<LabelDenial> for CryptoError {
    fn from(denial: LabelDenial) -> Self {
        match denial {
            LabelDenial::Device(error) | LabelDenial::Signature(error) => error,
            // The two shape rules have no dedicated `CryptoError` variant, and
            // inventing one would change the crypto crate's error surface for a
            // Hub-side check. `verify_signed_object` is where an inadmissible
            // record is refused on every other path, so the closest honest answer
            // is the same one it gives for a record it will not accept.
            LabelDenial::ConfidenceOutOfRange(_) | LabelDenial::NonCanonicalDomain(_) => {
                CryptoError::InvalidEd25519Signature
            },
        }
    }
}

/// Verifies one label's signer and shape.
///
/// `devices` is the device table the Hub already holds for the Space's
/// principals ([`crate::store::KeyLogDevices`]). Because a label is
/// device-signed, this is the same `authorize_device_at` + `verify_signed_object`
/// pair every other device-signed record goes through — a label cannot be checked
/// by a weaker rule than a node.
///
/// # Errors
/// [`LabelDenial`] naming exactly which rule failed.
// r[impl req-rdr-06+2]
pub fn admit_label(
    label: &SignedLabel,
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
) -> Result<(), LabelDenial> {
    // Shape first: a confidence outside the pinned range is a decode error at the
    // wire boundary (RFC 004 §3.3), and rejecting it before the signature keeps
    // the two answers independent.
    if let Some(bp) = label.confidence_bp
        && bp > passband_proto::MAX_CONFIDENCE_BP
    {
        return Err(LabelDenial::ConfidenceOutOfRange(bp));
    }
    if let LabelTarget::Domain { value } = &label.target
        && !is_canonical_domain(value)
    {
        return Err(LabelDenial::NonCanonicalDomain(value.clone()));
    }
    // RFC 002 §2.5.2: a device-signed record is authorized at its own timestamp.
    // For a label that is `issued_at_ms`, not receipt time — a replayed label must
    // be judged at the instant its labeler chose, or a rotation would
    // retroactively invalidate the labels it was supposed to keep valid.
    let device = authorize_device_at(
        devices,
        admission,
        label.labeler,
        label.labeler_device_seq,
        label.issued_at_ms,
    )
    .map_err(LabelDenial::Device)?;
    verify_signed_object(&device.signer, label, &label.signature).map_err(LabelDenial::Signature)
}

/// Verifies one label against no admission evidence, for a path with no ordered
/// stream (a seed import, a fixture).
///
/// # Errors
/// As [`admit_label`].
pub fn admit_label_without_evidence(
    label: &SignedLabel,
    devices: &dyn DeviceResolver,
) -> Result<(), LabelDenial> {
    admit_label(label, devices, &NoAdmissionEvidence)
}

/// RFC 002 §2.5.6's `domain` grammar: canonical ASCII-lowercase LDH labels,
/// dot-separated.
///
/// Restated here rather than reached for through the handle module because a label
/// target is a different field with the same rule, and the rule is four lines.
/// `X.Com` and `x.com` must not be two targets.
fn is_canonical_domain(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_domains_are_lowercase_ldh() {
        assert!(is_canonical_domain("x.com"));
        assert!(is_canonical_domain("a-b.example"));
        assert!(!is_canonical_domain("X.Com"));
        assert!(!is_canonical_domain("-x.com"));
        assert!(!is_canonical_domain("x..com"));
        assert!(!is_canonical_domain(""));
    }
}
