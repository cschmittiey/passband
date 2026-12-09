//! Signed label bytes (RFC 004 §3.3).
//!
//! §3.1 described a label in prose only: no wire encoding, no `device_seq`, and
//! no row in RFC 002 §2.5.2. That made a label unverifiable — a reader could not
//! check it, and two implementations could not agree what the signature covered.
//! §3.3 pins the array, so this module is the one definition of the bytes.
//!
//! A label is **never** a DAG node (RFC 004 §3.3): it is a detached signed record
//! about a target, so labeling a node cannot move its `NodeId`, its ownership, or
//! a topic's `leaves`.

use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::wire_macros::{cbor_array, expect_array};
use crate::{
    LabelSeverity, LabelTarget, PrincipalId, Signature, SignatureContext, SignedObject,
};

/// Upper bound on `confidence_bp` (basis points, RFC 004 §3.3).
pub const MAX_CONFIDENCE_BP: u16 = 10_000;

/// The signed array count: the ten signed elements plus `signature`.
const SIGNED_LEN: u64 = 11;
/// The signature-absent array count, i.e. what the digest covers.
const UNSIGNED_LEN: u64 = 10;

/// One signed moderation label (RFC 004 §3.3).
///
/// The digest is `BLAKE3(canonical_cbor(unsigned(label)))` over the ten elements
/// without `signature`, signed under `passband:v1:label` by `labeler`'s certified
/// device `labeler_device_seq` (RFC 002 §2.5.2). Resolving severities is a
/// reader's job (newest `issued_at_ms` per `(labeler, target, code)`, `neg`
/// withdraws, expiry drops) — the Hub serves the record, never a resolved
/// answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedLabel {
    /// The principal applying the label.
    pub labeler: PrincipalId,
    /// The labeler's certified device, so revocation reaches labels.
    pub labeler_device_seq: u32,
    /// What is being labeled.
    pub target: LabelTarget,
    /// Labeler-defined code, the unit `neg` withdraws.
    pub code: String,
    /// Layered severity (RFC 001 §2.2 small-integer enum).
    pub severity: LabelSeverity,
    /// Optional basis points `0..=10_000`.
    pub confidence_bp: Option<u16>,
    /// Optional signed reason text.
    pub reason: Option<String>,
    /// When the label stops applying; `None` never expires.
    pub expires_at_ms: Option<i64>,
    /// When the label was issued: the ordering key for resolution.
    pub issued_at_ms: i64,
    /// `true` withdraws this `(labeler, target, code)`.
    pub neg: bool,
    /// Signature over the label digest.
    pub signature: Signature,
}

impl SignedLabel {
    /// `canonical_cbor([labeler, labeler_device_seq, target, code, severity,
    /// confidence_bp, reason, expires_at_ms, issued_at_ms, neg])` — the ten
    /// elements the signature covers (RFC 004 §3.3).
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.labeler,
            self.labeler_device_seq,
            &self.target,
            &self.code,
            self.severity,
            self.confidence_bp,
            &self.reason,
            self.expires_at_ms,
            self.issued_at_ms,
            self.neg
        )
    }

    /// `d = BLAKE3(canonical_cbor(unsigned(label)))`.
    #[must_use]
    pub fn label_digest(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }

    /// Whether an expiry has passed at `now_ms`.
    #[must_use]
    pub fn is_expired_at(&self, now_ms: i64) -> bool {
        self.expires_at_ms.is_some_and(|expires| expires <= now_ms)
    }

    /// The `(labeler, target, code)` tuple a newer label supersedes.
    #[must_use]
    pub fn supersession_key(&self) -> (PrincipalId, &LabelTarget, &str) {
        (self.labeler, &self.target, &self.code)
    }
}

impl SignedObject for SignedLabel {
    const CONTEXT: SignatureContext = SignatureContext::Label;

    fn signing_digest(&self) -> [u8; 32] {
        self.label_digest()
    }
}

impl<C> Encode<C> for SignedLabel {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(SIGNED_LEN)?;
        e.encode(self.labeler)?;
        e.u32(self.labeler_device_seq)?;
        e.encode(&self.target)?;
        e.str(&self.code)?;
        e.encode(self.severity)?;
        match self.confidence_bp {
            Some(bp) => {
                e.u16(bp)?;
            }
            None => {
                e.null()?;
            }
        }
        match &self.reason {
            Some(reason) => {
                e.str(reason)?;
            }
            None => {
                e.null()?;
            }
        }
        match self.expires_at_ms {
            Some(ms) => {
                e.i64(ms)?;
            }
            None => {
                e.null()?;
            }
        }
        e.i64(self.issued_at_ms)?;
        e.bool(self.neg)?;
        e.encode(&self.signature)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for SignedLabel {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, SIGNED_LEN)?;
        let labeler = d.decode()?;
        let labeler_device_seq = d.u32()?;
        let target = d.decode()?;
        let code = d.str()?.to_owned();
        let severity = d.decode()?;
        let confidence_bp = d.decode::<Option<u16>>()?;
        let reason = d.decode::<Option<String>>()?;
        let expires_at_ms = d.decode::<Option<i64>>()?;
        let issued_at_ms = d.i64()?;
        let neg = d.bool()?;
        let signature = d.decode()?;
        if confidence_bp.is_some_and(|bp| bp > MAX_CONFIDENCE_BP) {
            return Err(crate::DecodeError::Type {
                offset: 0,
                message: "label confidence_bp above 10_000".to_owned(),
            }
            .into_minicbor());
        }
        Ok(Self {
            labeler,
            labeler_device_seq,
            target,
            code,
            severity,
            confidence_bp,
            reason,
            expires_at_ms,
            issued_at_ms,
            neg,
            signature,
        })
    }
}

/// The number of signed elements a label's digest covers, i.e. the array arity of
/// the unsigned preimage (RFC 004 §3.3).
///
/// Exposed so a test can assert the preimage arity directly rather than trusting
/// the encoder: the unsigned shape is a hash preimage, never a wire object.
#[must_use]
pub const fn unsigned_element_count() -> u64 {
    UNSIGNED_LEN
}
