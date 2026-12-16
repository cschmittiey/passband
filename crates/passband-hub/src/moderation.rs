// SPDX-License-Identifier: AGPL-3.0-only

//! Reading-side moderation: what a credential-free reader may do with the labels
//! a Hub serves (RFC 004 §3.2–§3.3, RFC 008 §4.1.1 `REQ-RDR-06`).
//!
//! The Hub's job is to serve whole `SignedLabel` records and the policy document,
//! never a resolved severity. Resolving is the **reader's** job, because resolving
//! is the only part of moderation a reader can check for itself:
//!
//! 1. **Verify each label from public evidence.** A label is a device-signed
//!    record, so the check is the same one [`crate::labels::admit_label`] makes on
//!    the write path — the labeler's key log replays, the signing device is issued,
//!    unexpired and unrevoked at `issued_at_ms`, and the signature verifies under
//!    `passband:v1:label`. A label whose signature does not verify is dropped: it
//!    is not a severity, it is noise.
//! 2. **Layer the verified ones.** Newest `issued_at_ms` per
//!    `(labeler, target, code)` wins, `neg` withdraws, an expired label drops
//!    (RFC 004 §3.2).
//! 3. **Apply community defaults only under a verifiable policy.** A policy that
//!    carries `authority: [0]` has no approvals reaching the governance head's
//!    threshold, so it contributes nothing and the reader honours only labels it
//!    verified itself. That is the fail-closed answer: a missing policy never
//!    silently un-hides and never silently hides.
//! 4. **Produce a render outcome**, not a score: `Hide` means the entry never
//!    reaches the render tree, `Blur`/`Collapse` mean it renders in a collapsed or
//!    obscured form, and everything else renders normally with its severities
//!    attached.
//!
//! This module is deliberately reader-side and pure with respect to the Hub: it
//! takes the served bytes and the served evidence and returns what a renderer
//! should do, so the rule that decides a `Hide` is testable without a live HTTP
//! round trip — and a Hub-side aggregate can never masquerade as it.

use std::collections::BTreeMap;

use passband_crypto::{CryptoError, DeviceResolver, NoAdmissionEvidence, authorize_device_at};
use passband_proto::{LabelSeverity, LabelTarget, SignedLabel};

use crate::labels::LabelDenial;

/// How strongly a verified label set constrains how an entry is rendered.
///
/// The variants are ordered so a comparison picks the strongest: a `Hide` on the
/// same entry as a `Blur` hides, because hiding is what the strictest verified
/// label asked for. Nothing here is a score or a confidence: it is the render
/// instruction the verified records imply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RenderOutcome {
    /// Nothing constrains it: render normally.
    Visible,
    /// Render, but collapsed behind an expand affordance (RFC 004 `Collapse`).
    Collapsed,
    /// Render, but obscured until the reader chooses to reveal it (`Blur`).
    Blurred,
    /// Never reaches the render tree (`Hide`).
    Hidden,
}

/// The render decision for one entry, with the records that produced it.
///
/// `applied` holds the verified labels that survived layering — one per
/// `(labeler, target, code)` — so a renderer can show *why* it blurred or hid
/// something, and a reader can re-check each of them itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moderation {
    /// What the renderer must do with the entry.
    pub outcome: RenderOutcome,
    /// The verified, layered records behind the outcome, in `issued_at_ms` order.
    pub applied: Vec<SignedLabel>,
}

impl Moderation {
    /// The entry may render normally.
    #[must_use]
    pub fn visible() -> Self {
        Self {
            outcome: RenderOutcome::Visible,
            applied: Vec::new(),
        }
    }

    /// The highest severity among the applied records, when any applies.
    #[must_use]
    pub fn strongest(&self) -> Option<LabelSeverity> {
        self.applied.iter().map(|label| label.severity).max()
    }
}

/// Resolves one entry's served labels into a render outcome.
///
/// `labels` is whatever the page embedded for this entry; `devices` is the device
/// table a reader built from the key logs it fetched (one per author it chose to
/// verify). Labels from a labeler the table does not know are dropped, because
/// the reader cannot verify them — which is exactly what `REQ-RDR-06`'s "honors
/// only labels whose own signature verifies" means.
///
/// `now_ms` is the reader's own clock, used only for expiry.
///
/// # Errors
/// [`CryptoError`] is never returned for a bad label — a forged label is dropped
/// rather than failing the read, or one malicious labeler could break a board.
/// The result is a `Result` only so a caller can inspect *why* a label was
/// dropped while still rendering.
// r[impl req-rdr-06+2]
#[must_use]
pub fn resolve(labels: &[SignedLabel], devices: &dyn DeviceResolver, now_ms: i64) -> Moderation {
    let (moderation, _dropped) = resolve_with_denials(labels, devices, now_ms);
    moderation
}

/// As [`resolve`], also returning each dropped label's denial.
///
/// A production renderer does not need the denials; a test does, because "the
/// forged label was dropped" and "there was no forged label" must be
/// distinguishable assertions.
#[must_use]
pub fn resolve_with_denials(
    labels: &[SignedLabel],
    devices: &dyn DeviceResolver,
    now_ms: i64,
) -> (Moderation, Vec<(SignedLabel, LabelDenial)>) {
    let mut dropped = Vec::new();
    // `(labeler, target, code)` → the winning verified record.
    let mut winners: BTreeMap<(passband_proto::PrincipalId, String, String), &SignedLabel> =
        BTreeMap::new();
    let mut verified: Vec<&SignedLabel> = Vec::new();
    for label in labels {
        if let Err(denial) = verify_from_evidence(label, devices) {
            dropped.push((label.clone(), denial));
            continue;
        }
        verified.push(label);
    }
    for label in &verified {
        // Expiry drops the record rather than downgrading it: a `Blur` that ran
        // out cannot become a `Warn`.
        if label.is_expired_at(now_ms) {
            continue;
        }
        let (labeler, target, code) = label.supersession_key();
        let key = (labeler, target_key(target), code.to_owned());
        match winners.get(&key) {
            // Newest `issued_at_ms` wins; a tie is broken by the digest, so two
            // records signed at the same millisecond resolve deterministically
            // instead of by arrival order.
            Some(existing)
                if (existing.issued_at_ms, existing.label_digest())
                    >= (label.issued_at_ms, label.label_digest()) => {},
            _ => {
                winners.insert(key, label);
            },
        }
    }
    // `neg` withdraws its `(labeler, target, code)`; the withdrawal itself is not
    // a severity, so it only removes the winner.
    let applied: Vec<SignedLabel> = winners
        .values()
        .filter(|label| !label.neg)
        .map(|label| (*label).clone())
        .collect();
    let mut moderation = Moderation {
        outcome: RenderOutcome::Visible,
        applied,
    };
    // The strongest surviving severity decides the render. `Inform`/`Warn` render
    // normally; only `Blur`, `Collapse` and `Hide` change the tree.
    moderation.outcome = match moderation.strongest() {
        Some(LabelSeverity::Hide) => RenderOutcome::Hidden,
        Some(LabelSeverity::Blur) => RenderOutcome::Blurred,
        Some(LabelSeverity::Collapse) => RenderOutcome::Collapsed,
        _ => RenderOutcome::Visible,
    };
    (moderation, dropped)
}

/// Whether a reader can verify `label` from the evidence it holds.
///
/// The same device-authorization + signature pair the Hub's admission path uses
/// (`crate::labels::admit_label`), with no admission evidence: a reader has no
/// ordered stream of its own, and RFC 002 §2.5.4's stream rule is a Hub-side
/// obligation. What a reader can do is exactly this, which is the honest bound on
/// what it may claim.
///
/// # Errors
/// [`LabelDenial`] naming the rule that failed.
pub fn verify_from_evidence(
    label: &SignedLabel,
    devices: &dyn DeviceResolver,
) -> Result<(), LabelDenial> {
    // A reader has no ordered stream, so the "was it admitted before the
    // revocation" escape hatch is not available to it; a revoked-at-issue label
    // is simply refused, which is the fail-closed reading.
    let device = authorize_device_at(
        devices,
        &NoAdmissionEvidence,
        label.labeler,
        label.labeler_device_seq,
        label.issued_at_ms,
    )
    .map_err(LabelDenial::Device)?;
    passband_crypto::verify_signed_object(&device.signer, label, &label.signature)
        .map_err(LabelDenial::Signature)
}

/// A target as a layering key. Two labels supersede each other only when they
/// name the same kind of target *and* the same value.
fn target_key(target: &LabelTarget) -> String {
    match target {
        LabelTarget::Node { id } => format!("node:{}", id.to_hex()),
        LabelTarget::Principal { id } => format!("principal:{}", id.to_hex()),
        LabelTarget::Space { id } => format!("space:{}", id.to_hex()),
        LabelTarget::Domain { value } => format!("domain:{value}"),
    }
}

/// A `CryptoError` rendered for a case that must not fail the read.
#[must_use]
pub fn describe(denial: &LabelDenial) -> &'static str {
    match denial {
        LabelDenial::Device(CryptoError::UnknownDevice { .. }) => "unknown or unissued device",
        LabelDenial::Device(_) => "device not authorized at issue time",
        LabelDenial::Signature(_) => "signature does not verify",
        LabelDenial::ConfidenceOutOfRange(_) => "confidence outside 0..=10000",
        LabelDenial::NonCanonicalDomain(_) => "domain target is not canonical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passband_proto::{LabelTarget, NodeId, PrincipalId, Signature};

    fn label(code: &str, severity: LabelSeverity, issued_at_ms: i64) -> SignedLabel {
        SignedLabel {
            labeler: PrincipalId([1; 32]),
            labeler_device_seq: 1,
            target: LabelTarget::Node {
                id: NodeId([2; 32]),
            },
            code: code.to_owned(),
            severity,
            confidence_bp: None,
            reason: None,
            expires_at_ms: None,
            issued_at_ms,
            neg: false,
            signature: Signature::Ed25519([0; 64]),
        }
    }

    /// Without evidence nothing verifies, so nothing applies — the fail-closed
    /// answer for a policy with no authority and an empty device table.
    #[test]
    fn no_evidence_means_no_severity() {
        struct NoDevices;
        impl DeviceResolver for NoDevices {
            fn device(
                &self,
                _principal: &PrincipalId,
                _device_seq: u32,
            ) -> Option<passband_crypto::DeviceRecord> {
                None
            }
        }
        let (moderation, dropped) =
            resolve_with_denials(&[label("abuse", LabelSeverity::Hide, 10)], &NoDevices, 20);
        assert_eq!(moderation.outcome, RenderOutcome::Visible);
        assert_eq!(dropped.len(), 1, "the unverifiable label was dropped");
    }

    #[test]
    fn targets_of_different_kinds_do_not_supersede_each_other() {
        let a = LabelTarget::Node {
            id: NodeId([2; 32]),
        };
        let b = LabelTarget::Domain {
            value: "x.com".to_owned(),
        };
        assert_ne!(target_key(&a), target_key(&b));
    }
}
