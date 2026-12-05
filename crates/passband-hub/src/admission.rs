// SPDX-License-Identifier: AGPL-3.0-only

//! Member admission: possession proof and the live-write gate
//! (RFC 003 §2.3 step 1, `REQ-SYN-08`; RFC 003 §2.1, `REQ-SYN-06`).
//!
//! A `DeviceCert` is public, so presenting one proves nothing. `Hello` must
//! also carry a signature over a **Hub-issued nonce** made with the device key,
//! and that preimage must be bound to the connection so a signature captured
//! from one connection cannot be replayed onto another. There is no wire frame
//! for "here is my nonce" yet (issue #69), so the binding is the TLS exporter
//! (RFC 9266 `tls-exporter`), which both ends can compute once the handshake is
//! complete and which differs for every connection:
//!
//! ```text
//! d        = BLAKE3(canonical_cbor([NONCE_DOMAIN, hub_nonce, tls_exporter]))
//! message  = "passband:v1:hello-possession" || d          (Ed25519)
//! ```
//!
//! `passband:v1:hello-possession` is a context this PR adds to
//! `SignatureContext` (RFC 002 §2.4 lists the contexts, and had none for a
//! possession proof). Without a dedicated context the proof would have to be
//! signed as some other object type, and `REQ-CRY-08` exists precisely to stop
//! one type's signature from verifying as another's.
//!
//! Verification order matters. The connection binding is checked first, because
//! it needs no key material: a nonce that belongs to another connection is
//! refused whether or not the signature would have verified, so a replayed
//! `Hello` never reaches the device-key lookup.
//!
//! # What this does *not* decide
//!
//! Whether the device is a **member** of a Space. That is a capability check
//! against the membership store (RFC 005), which this slice does not have; a
//! `Hello::Authenticated` here proves "this peer holds this device key on this
//! connection". Saying more would be the kind of shortcut that becomes an
//! authorization hole later.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use passband_proto::SignatureContext;
use passband_proto::{DeviceCert, Hello, PrincipalId, Signature};

/// How long an issued nonce stays usable. A `Hello` is the first thing on a
/// connection, so this only has to cover a slow client, not a long session.
pub const NONCE_TTL: Duration = Duration::from_secs(60);

/// Most outstanding nonces one Hub will track. Beyond this the oldest entry is
/// dropped; a Hub being flooded is shedding guests anyway (RFC 008 §4.1).
pub const MAX_OUTSTANDING_NONCES: usize = 4096;

/// Redemption history beyond which the oldest entries are forgotten. Kept so a
/// replayed `Hello` is refused as "already used" rather than "never issued".
pub const MAX_REDEEMED: usize = 16_384;

/// Why a `Hello::Authenticated` was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PossessionError {
    /// The nonce was never issued here, or has expired.
    UnknownNonce,
    /// The nonce was already redeemed.
    NonceReused,
    /// The connection's TLS exporter is not the one the nonce was issued for.
    WrongConnection,
    /// The signature over the possession digest did not verify under the
    /// device key the certificate names.
    BadSignature,
    /// The certificate's `principal`/`device_seq` does not resolve to a device
    /// this Hub can verify against.
    UnknownDevice,
    /// The certificate is past its `expires_at_ms`.
    //
    // RFC 002 §2.5.4: a device-signed record is only valid while the device is
    // unexpired, so an expired certificate cannot mint a fresh possession proof.
    ExpiredDevice,
    /// Only `Hello::Authenticated` carries a possession proof.
    NotAuthenticated,
}

/// The digest a `Hello` possession signature covers.
///
/// `exporter` is the raw TLS exporter bytes. Both ends derive them from the
/// same handshake under the same label, so a signature is good on exactly one
/// connection.
#[must_use]
pub fn possession_digest(hub_nonce: &[u8; 32], exporter: &[u8]) -> [u8; 32] {
    // Canonical CBOR `[domain, nonce, exporter]`, written explicitly so the
    // preimage has one definition and does not depend on a struct only this
    // module decodes.
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder
        .array(3)
        .expect("array header fits")
        .str(SignatureContext::HelloPossession.as_str())
        .expect("the domain is a short ASCII string")
        .bytes(hub_nonce)
        .expect("32 bytes fit")
        .bytes(exporter)
        .expect("exporter bytes fit");
    blake3::hash(&encoder.into_writer()).into()
}

/// A nonce this Hub issued, and the connection it was issued to.
#[derive(Debug, Clone)]
struct Issued {
    exporter: Vec<u8>,
    issued_at: Instant,
}

/// Outstanding `Hello` nonces.
///
/// Cheap to clone. The state is per-Hub, never global, so two Hubs in one
/// process (as in the tests) do not share a nonce space.
#[derive(Clone, Default)]
pub struct NonceStore {
    inner: Arc<Mutex<NonceState>>,
}

#[derive(Default)]
struct NonceState {
    issued: HashMap<[u8; 32], Issued>,
    used: HashSet<[u8; 32]>,
    used_order: Vec<[u8; 32]>,
}

impl NonceStore {
    /// Issues a nonce bound to `exporter` and returns it.
    ///
    /// The bytes come from the platform CSPRNG, not a counter: a predictable
    /// nonce would let an attacker precompute a signature for a connection it
    /// does not have.
    #[must_use]
    pub fn issue(&self, exporter: &[u8]) -> [u8; 32] {
        let nonce = secure_nonce();
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        state
            .issued
            .retain(|_, issued| now.duration_since(issued.issued_at) < NONCE_TTL);
        if state.issued.len() >= MAX_OUTSTANDING_NONCES
            && let Some(oldest) = state
                .issued
                .iter()
                .min_by_key(|(_, issued)| issued.issued_at)
                .map(|(nonce, _)| *nonce)
        {
            state.issued.remove(&oldest);
        }
        state.issued.insert(
            nonce,
            Issued {
                exporter: exporter.to_vec(),
                issued_at: now,
            },
        );
        nonce
    }

    /// Redeems `nonce` for `exporter`.
    ///
    /// A nonce is single-use, so the same `Hello` cannot be replayed even on
    /// the connection it was issued for. A nonce presented on the *wrong*
    /// connection is not consumed: it still belongs to the client it was
    /// issued to.
    pub fn redeem(&self, nonce: &[u8; 32], exporter: &[u8]) -> Result<(), PossessionError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.used.contains(nonce) {
            return Err(PossessionError::NonceReused);
        }
        let Some(issued) = state.issued.get(nonce) else {
            return Err(PossessionError::UnknownNonce);
        };
        if issued.issued_at.elapsed() >= NONCE_TTL {
            state.issued.remove(nonce);
            return Err(PossessionError::UnknownNonce);
        }
        if issued.exporter != exporter || issued.exporter.is_empty() {
            return Err(PossessionError::WrongConnection);
        }
        state.issued.remove(nonce);
        state.used.insert(*nonce);
        state.used_order.push(*nonce);
        if state.used_order.len() > MAX_REDEEMED {
            let forgotten = state.used_order.remove(0);
            state.used.remove(&forgotten);
        }
        Ok(())
    }

    /// Outstanding nonce count, for tests and metrics.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .issued
            .len()
    }
}

/// 32 bytes from the platform CSPRNG.
fn secure_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    // `aws-lc-rs` is already a hard dependency (it is the TLS provider), so
    // this adds no random-number crate to the tree.
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut nonce)
        .expect("the platform CSPRNG failed while issuing a Hello nonce");
    nonce
}

/// A device key a `Hello` claims, resolved to the key material that must
/// produce the possession signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedDevice {
    pub principal: PrincipalId,
    pub device_seq: u32,
    pub ed25519: [u8; 32],
    pub ml_dsa_65: Option<Vec<u8>>,
}

impl ClaimedDevice {
    /// The device a certificate claims.
    #[must_use]
    pub fn from_cert(cert: &DeviceCert) -> Self {
        Self {
            principal: cert.principal,
            device_seq: cert.device_seq,
            ed25519: *cert.device_ed25519,
            ml_dsa_65: cert
                .device_ml_dsa_65
                .as_ref()
                .map(|key| key.as_bytes().to_vec()),
        }
    }
}

/// Verifies the possession proof of one `Hello::Authenticated`.
///
/// `resolve` turns the claimed `(principal, device_seq)` into the **certified**
/// keys. It is a closure, not a store handle, so this module stays free of
/// PostgreSQL and a test can supply a key directly.
///
/// `now_ms` is the Hub's clock, passed in rather than read, so the expiry rule
/// is testable without sleeping.
///
/// # Errors
/// Any [`PossessionError`]; the caller maps them to a wire refusal.
// r[impl req-syn-08]
pub fn verify_possession(
    hello: &Hello,
    exporter: Option<&[u8]>,
    nonces: &NonceStore,
    now_ms: i64,
    resolve: impl FnOnce(PrincipalId, u32) -> Option<ClaimedDevice>,
) -> Result<ClaimedDevice, PossessionError> {
    let Hello::Authenticated {
        device_cert,
        hub_nonce,
        possession_signature,
        tls_exporter,
        ..
    } = hello
    else {
        return Err(PossessionError::NotAuthenticated);
    };
    // A transport with no exporter cannot bind a possession proof, and an
    // unbound proof is exactly what a captured `Hello` needs to succeed.
    let Some(exporter) = exporter else {
        return Err(PossessionError::WrongConnection);
    };
    // The `Hello`'s own copy of the exporter is the client's claim about which
    // connection it is on; it must agree with this one.
    if let Some(claimed) = tls_exporter
        && claimed.as_slice() != exporter
    {
        return Err(PossessionError::WrongConnection);
    }
    // Expiry before the nonce is redeemed, for the same reason the connection
    // binding comes first: an already-dead certificate must not be able to burn
    // a live nonce.
    if device_cert.expires_at_ms <= now_ms {
        return Err(PossessionError::ExpiredDevice);
    }
    nonces.redeem(hub_nonce, exporter)?;
    let device = resolve(device_cert.principal, device_cert.device_seq)
        .ok_or(PossessionError::UnknownDevice)?;
    // The certificate and the resolved device must name the same keys: a
    // certificate must not be able to borrow another device's actual key.
    if device.ed25519 != *device_cert.device_ed25519
        || device.ml_dsa_65.as_deref()
            != device_cert
                .device_ml_dsa_65
                .as_ref()
                .map(|key| key.as_bytes())
    {
        return Err(PossessionError::UnknownDevice);
    }
    let digest = possession_digest(hub_nonce, exporter);
    verify_device_signature(
        SignatureContext::HelloPossession,
        &digest,
        &device,
        possession_signature,
    )
    .map_err(|_| PossessionError::BadSignature)?;
    Ok(device)
}

/// Checks a possession signature against a device's certified keys.
///
/// A hybrid signature is only accepted if **both** halves verify
/// (RFC 002 §2.5.1), which is the Ed25519-vs-ML-DSA rule `REQ-CRY-08` exists
/// for rather than something this module re-decides.
fn verify_device_signature(
    context: SignatureContext,
    digest: &[u8; 32],
    device: &ClaimedDevice,
    signature: &Signature,
) -> Result<(), passband_crypto::CryptoError> {
    passband_crypto::verify_signature(
        context,
        digest,
        &device.ed25519,
        device.ml_dsa_65.as_deref(),
        signature,
    )
}

/// Builds the signature a client must put in `Hello::Authenticated`.
///
/// Lives here so the end-to-end test and the future client cannot disagree
/// about the preimage. A client crate will call it (or re-implement it against
/// the RFC); it is not secret key material, just a signer.
///
/// # Errors
/// Any signature error the caller's signer reports.
pub fn sign_possession(
    hub_nonce: &[u8; 32],
    exporter: &[u8],
    sign: impl FnOnce(&[u8]) -> Signature,
) -> Signature {
    let digest = possession_digest(hub_nonce, exporter);
    sign(&passband_proto::signing_message(
        SignatureContext::HelloPossession,
        &digest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_consensus::SigningKey;
    use passband_proto::{DeviceCert, Signature};

    const EXPORTER: &[u8] = b"a connection's exporter";

    fn device_key() -> SigningKey {
        SigningKey::from([0x21; 32])
    }

    fn device(expires_at_ms: i64) -> (ClaimedDevice, DeviceCert) {
        let ed25519 = ed25519_consensus::VerificationKey::from(&device_key()).to_bytes();
        let cert = DeviceCert {
            principal: PrincipalId([0x22; 32]),
            device_seq: 5,
            device_ed25519: minicbor::bytes::ByteArray::from(ed25519),
            device_ml_dsa_65: None,
            expires_at_ms,
        };
        (
            ClaimedDevice {
                principal: cert.principal,
                device_seq: cert.device_seq,
                ed25519,
                ml_dsa_65: None,
            },
            cert,
        )
    }

    fn hello(cert: DeviceCert, nonce: [u8; 32], exporter: &[u8]) -> Hello {
        let signature = sign_possession(&nonce, exporter, |message| {
            Signature::Ed25519(device_key().sign(message).to_bytes())
        });
        Hello::Authenticated {
            space_cursors: Vec::new(),
            device_cert: Box::new(cert),
            hub_nonce: nonce,
            possession_signature: signature,
            tls_exporter: Some(exporter.to_vec()),
        }
    }

    #[test]
    fn an_expired_certificate_is_refused_and_does_not_burn_its_nonce() {
        let nonces = NonceStore::default();
        let (claimed, cert) = device(1_000);
        let nonce = nonces.issue(EXPORTER);
        let refuse = verify_possession(
            &hello(cert.clone(), nonce, EXPORTER),
            Some(EXPORTER),
            &nonces,
            1_001,
            |_, _| Some(claimed.clone()),
        );
        assert_eq!(refuse, Err(PossessionError::ExpiredDevice));
        // The nonce is still usable, so a client with a *renewed* certificate can
        // present it without another round trip.
        assert_eq!(nonces.outstanding(), 1, "expiry must not redeem the nonce");

        let (claimed, renewed) = device(2_000);
        assert_eq!(
            verify_possession(
                &hello(renewed, nonce, EXPORTER),
                Some(EXPORTER),
                &nonces,
                1_001,
                |_, _| Some(claimed.clone())
            ),
            Ok(claimed)
        );
    }

    #[test]
    fn a_certificate_expiring_exactly_now_is_refused() {
        let nonces = NonceStore::default();
        let (claimed, cert) = device(1_000);
        let nonce = nonces.issue(EXPORTER);
        assert_eq!(
            verify_possession(
                &hello(cert, nonce, EXPORTER),
                Some(EXPORTER),
                &nonces,
                1_000,
                |_, _| Some(claimed)
            ),
            Err(PossessionError::ExpiredDevice),
            "expires_at_ms is an exclusive upper bound"
        );
    }

    #[test]
    fn a_live_certificate_still_proves_possession() {
        let nonces = NonceStore::default();
        let (claimed, cert) = device(5_000);
        let nonce = nonces.issue(EXPORTER);
        assert_eq!(
            verify_possession(
                &hello(cert, nonce, EXPORTER),
                Some(EXPORTER),
                &nonces,
                4_999,
                |_, _| Some(claimed.clone())
            ),
            Ok(claimed)
        );
        assert_eq!(nonces.outstanding(), 0, "a successful proof redeems it");
    }
}
