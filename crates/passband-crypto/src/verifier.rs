//! Author-signature verification for DAG nodes (RFC 001 §2.1, RFC 002 §2.5.2).
//!
//! # What a node signature proves
//!
//! A [`Node`]'s signature covers its **`NodeId` preimage**, not the `NodeId`:
//!
//! ```text
//! d      = BLAKE3(canonical_cbor(node_without_signature))   = NodeId
//! msg    = "passband:v1:node" || d                          (Ed25519)
//! sig    = sign(msg)
//! ```
//!
//! `NodeId` *is* that digest, so verifying the signature over `d` is what makes
//! the node content-addressed and author-signed at once. `d` is never hashed
//! again into the message: doing so would verify a signature over
//! `BLAKE3(NodeId)`, which nobody signs. `passband-proto` computes both from the
//! exact bytes the node arrived as ([`NodeId`](crate::NodeId) via
//! [`passband_proto::node_id`]); this crate only decides whether the signature
//! over that digest verifies.
//!
//! # Who is allowed to sign
//!
//! `Node.device_seq` names one entry in the author's signed key log
//! (RFC 001 §2.2). Verification therefore resolves exactly that device through a
//! [`DeviceResolver`] and checks, at the node's own `authored_at_ms`:
//!
//! 1. the device certificate exists and belongs to `node.author`;
//! 2. it has not expired (`authored_at_ms <= expires_at_ms`);
//! 3. it is not revoked under the forward-only rule of RFC 002 §2.5.4;
//! 4. the signature verifies under `passband:v1:node` with that device's keys.
//!
//! Steps 1-3 are authorization; step 4 is validity (see
//! [`crate::verify_ed25519_zip215`]). Keeping them separate is deliberate: a
//! signature can be mathematically valid and still be worthless because the key
//! was never certified, or was revoked.

use passband_proto::{DeviceCert, Node, PrincipalId, Signature, SignatureContext, SignedObject};

use crate::error::CryptoError;
use crate::signatures::verify_signature;

/// The public keys of one signing device: the exact pair a device certificate
/// carries (RFC 002 §2.5.3 `DeviceCertIssue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The device's Ed25519 verification key.
    pub ed25519: [u8; 32],
    /// The device's ML-DSA-65 verification key, when the certificate carries one
    /// (1,952 bytes, RFC 002 §2.5.3).
    pub ml_dsa_65: Option<Vec<u8>>,
}

/// A resolved device certificate plus its forward-only revocation mark.
///
/// This is the authorization projection of a `DeviceCertIssue` (and any later
/// `DeviceCertRevoke`) entry, i.e. the [`DeviceCert`] in `Hello` (RFC 003 §2.3)
/// with the revocation cutoff attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    /// The principal that owns the key log this device is certified in.
    pub principal: PrincipalId,
    /// The device's monotonic index inside that key log.
    pub device_seq: u32,
    /// The certified keys.
    pub signer: Signer,
    /// `expires_at_ms` from the issuing entry.
    pub expires_at_ms: i64,
    /// `revoked_at_ms` from the revoking entry, when the device is revoked.
    pub revoked_at_ms: Option<i64>,
}

impl DeviceRecord {
    /// Projects an unsigned `DeviceCert` (as carried in `Hello`) into a record
    /// with no revocation mark.
    ///
    /// The certificate alone is an unsigned projection, so a caller must only
    /// feed this from a key log it replayed (RFC 002 §2.5.1).
    #[must_use]
    pub fn from_cert(cert: &DeviceCert) -> Self {
        Self {
            principal: cert.principal,
            device_seq: cert.device_seq,
            signer: Signer {
                ed25519: *cert.device_ed25519,
                ml_dsa_65: cert
                    .device_ml_dsa_65
                    .as_ref()
                    .map(|key| key.as_bytes().to_vec()),
            },
            expires_at_ms: cert.expires_at_ms,
            revoked_at_ms: None,
        }
    }

    /// Attaches the forward-only revocation mark from a replayed key log
    /// (RFC 002 §2.5.4).
    #[must_use]
    pub fn with_revocation(mut self, revoked_at_ms: Option<i64>) -> Self {
        self.revoked_at_ms = revoked_at_ms;
        self
    }
}

/// Looks up the certified device a record names.
///
/// A Hub or client implements this over the replayed key log it holds
/// (RFC 002 §2.5.3). Returning `None` is not an error in the resolver: it means
/// "I hold no such certificate", which the verifier reports as
/// [`CryptoError::UnknownDevice`]. Implementations MUST NOT try every certified
/// key in turn — `device_seq` exists precisely so verification is `O(1)` and a
/// node cannot be attributed to a device it did not use.
pub trait DeviceResolver {
    /// Resolves `principal`'s certified device `device_seq`, if held.
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord>;
}

/// Decides whether a record that predates a device revocation was already
/// admitted to the space's ordered stream (RFC 002 §2.5.4 rule 2).
///
/// This is the only way a record with `authored_at_ms < revoked_at_ms` can still
/// verify: the holder of a stolen device key picks its own timestamps, so the
/// timestamp alone proves nothing. Use [`NoAdmissionEvidence`] (the default)
/// wherever no ordered stream is available — `ImportSeed`, `HealPush`, and
/// `HistoryBundle` — which is exactly the residual risk RFC 002 §2.5.4 states
/// out loud.
pub trait AdmissionView {
    /// Returns `true` only when the record is known to sit **earlier than** the
    /// revocation in the same `(space_id, epoch)` stream.
    fn admitted_before_revocation(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
        authored_at_ms: i64,
    ) -> bool;
}

/// The safe default: no stream, no evidence, so nothing predating a revocation
/// is admitted (RFC 002 §2.5.4 "No stream evidence").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoAdmissionEvidence;

impl AdmissionView for NoAdmissionEvidence {
    fn admitted_before_revocation(
        &self,
        _principal: &PrincipalId,
        _device_seq: u32,
        _authored_at_ms: i64,
    ) -> bool {
        false
    }
}

/// The fallback for records that reach a verifier outside any ordered stream
/// (RFC 002 §2.5.4 "No stream evidence": `ImportSeed`, `HealPush` across an
/// epoch change, a `HistoryBundle`).
///
/// For those the RFC says verifiers "fall back to rule 1 alone": a record
/// authored *at or after* the revocation cutoff is still refused (the device
/// rules check that before consulting any admission view), but one authored
/// before it is accepted, because no stream exists to prove otherwise. The
/// residual risk (a thief backdating into these paths) is the one the RFC states
/// out loud. Use [`NoAdmissionEvidence`] for live admission instead.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleOneOnly;

impl AdmissionView for RuleOneOnly {
    fn admitted_before_revocation(
        &self,
        _principal: &PrincipalId,
        _device_seq: u32,
        _authored_at_ms: i64,
    ) -> bool {
        true
    }
}

/// A replayed key log is already exactly the device table verification needs, so
/// the bridge is an impl rather than glue code in every Hub and client.
///
/// This is why the two halves of the crate compose: [`crate::IdentityState`]
/// answers "which devices did this principal certify, and what are their expiry
/// and revocation marks" (RFC 002 §2.5.3), and [`NodeVerifier`] answers "did a
/// certified, unexpired, unrevoked one of them sign this node" (RFC 002 §2.5.2,
/// §2.5.4). A verifier handed an `IdentityState` therefore cannot drift from the
/// log it replayed.
impl DeviceResolver for crate::IdentityState {
    fn device(&self, principal: &PrincipalId, device_seq: u32) -> Option<DeviceRecord> {
        // A key log belongs to exactly one principal, so a foreign principal has
        // no devices here — that is `UnknownDevice`, not a wrong-certificate
        // error, because this resolver never returns someone else's entry.
        if *principal != self.principal_id() {
            return None;
        }
        self.device(device_seq).map(|state| {
            DeviceRecord::from_cert(state.cert()).with_revocation(state.revoked_at_ms())
        })
    }
}

/// Author-signature verification over a node, with the device rules of
/// RFC 002 §2.5.2 applied.
///
/// This is the interface the rest of the system consumes: nothing else in
/// `passband-crypto` decides whether a node is authentic, and every path here
/// goes through the single context-carrying helper
/// [`crate::verify_signature`], so no record type can be verified without its
/// pinned context (`REQ-CRY-08`).
pub trait Verifier {
    /// Verifies `node`'s author signature, resolving `node.device_seq` in
    /// `node.author`'s key log.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnknownDevice`] when the device is not certified,
    /// [`CryptoError::WrongPrincipal`] when the certificate belongs to someone
    /// else, [`CryptoError::DeviceExpired`] / [`CryptoError::DeviceRevoked`] /
    /// [`CryptoError::RevocationNeedsAdmissionEvidence`] for the device rules,
    /// and the signature refusals of [`crate::verify_signature`].
    // r[impl req-cry-01]
    fn verify_node(&self, node: &Node) -> Result<(), CryptoError>;

    /// Verifies an arbitrary signed record's digest under `context`.
    ///
    /// Exists so key-log, delegation, and governance callers share the exact
    /// same Ed25519/ML-DSA-65 path as nodes instead of re-deriving it.
    ///
    /// # Errors
    ///
    /// As [`crate::verify_signature`].
    // r[impl req-cry-08]
    fn verify_digest(
        &self,
        context: SignatureContext,
        digest: &[u8; 32],
        signer: &Signer,
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        verify_signature(
            context,
            digest,
            &signer.ed25519,
            signer.ml_dsa_65.as_deref(),
            signature,
        )
    }
}

/// The [`Verifier`] implementation over any [`DeviceResolver`] and
/// [`AdmissionView`].
///
/// Both dependencies are injected rather than looked up globally, so a test can
/// drive every branch deterministically and a Hub can swap in its replayed key
/// logs without this crate knowing what a database is.
#[derive(Clone, Copy)]
pub struct NodeVerifier<'a> {
    devices: &'a dyn DeviceResolver,
    admission: &'a dyn AdmissionView,
}

impl<'a> NodeVerifier<'a> {
    /// Builds a verifier that will not admit anything predating a revocation.
    #[must_use]
    pub fn new(devices: &'a dyn DeviceResolver) -> Self {
        Self {
            devices,
            admission: &NoAdmissionEvidence,
        }
    }

    /// Builds a verifier backed by an ordered-stream admission view
    /// (RFC 002 §2.5.4).
    #[must_use]
    pub fn with_admission(
        devices: &'a dyn DeviceResolver,
        admission: &'a dyn AdmissionView,
    ) -> Self {
        Self { devices, admission }
    }

    /// Resolves and authorizes `node`'s signing device at `node.authored_at_ms`.
    ///
    /// Separated out so key-log and governance code can check "is this device
    /// allowed to sign for this principal at this time" without re-verifying a
    /// signature it has already computed a digest for.
    ///
    /// # Errors
    ///
    /// The device-rule variants of [`CryptoError`].
    pub fn authorize_device(&self, node: &Node) -> Result<DeviceRecord, CryptoError> {
        authorize_device_at(
            self.devices,
            self.admission,
            node.author,
            node.device_seq,
            node.authored_at_ms,
        )
    }
}

/// The device rules of RFC 002 §2.5.2 and §2.5.4 for one record signature.
///
/// A node, a delegation certificate, an operator attestation, and a steward
/// ballot all ask the same four questions about their signer, so the rules live
/// in exactly one function instead of once per record type:
///
/// 1. the certificate exists in the signer's key log;
/// 2. it belongs to the principal the record names;
/// 3. it had not expired at the record's own timestamp;
/// 4. it is not revoked at that timestamp, or — for a timestamp earlier than the
///    revocation — the caller supplied prior-admission evidence.
///
/// # Errors
///
/// [`CryptoError::UnknownDevice`], [`CryptoError::WrongPrincipal`],
/// [`CryptoError::DeviceExpired`], [`CryptoError::DeviceRevoked`], or
/// [`CryptoError::RevocationNeedsAdmissionEvidence`].
pub(crate) fn authorize_device_at(
    devices: &dyn DeviceResolver,
    admission: &dyn AdmissionView,
    principal: PrincipalId,
    device_seq: u32,
    at_ms: i64,
) -> Result<DeviceRecord, CryptoError> {
    let device = devices
        .device(&principal, device_seq)
        .ok_or(CryptoError::UnknownDevice {
            principal,
            device_seq,
        })?;

    if device.principal != principal {
        return Err(CryptoError::WrongPrincipal {
            expected: principal,
            found: device.principal,
        });
    }
    if at_ms > device.expires_at_ms {
        return Err(CryptoError::DeviceExpired {
            device_seq,
            expires_at_ms: device.expires_at_ms,
            at_ms,
        });
    }
    if let Some(revoked_at_ms) = device.revoked_at_ms {
        if at_ms >= revoked_at_ms {
            return Err(CryptoError::DeviceRevoked {
                device_seq,
                revoked_at_ms,
                at_ms,
            });
        }
        if !admission.admitted_before_revocation(&principal, device_seq, at_ms) {
            return Err(CryptoError::RevocationNeedsAdmissionEvidence {
                device_seq,
                revoked_at_ms,
                at_ms,
            });
        }
    }

    Ok(device)
}

impl Verifier for NodeVerifier<'_> {
    // r[impl req-cry-01]
    fn verify_node(&self, node: &Node) -> Result<(), CryptoError> {
        let device = self.authorize_device(node)?;
        // The digest is the NodeId preimage, never the NodeId re-hashed: the
        // author signature covers `BLAKE3(canonical_cbor(without_sig))`.
        let digest = node.signing_digest();
        verify_signature(
            SignatureContext::Node,
            &digest,
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            &node.signature,
        )
    }
}

impl NodeVerifier<'_> {
    /// Verifies a node from the **exact bytes it arrived as**.
    ///
    /// RFC 001 §2.1 requires verifiers to store and relay the bytes they
    /// received and never re-encode a decoded node, because re-encoding would
    /// silently drop fields a newer protocol version added and change the
    /// `NodeId`. [`Verifier::verify_node`] takes a decoded [`Node`], so its
    /// digest is recomputed from the struct; this entry point instead hashes the
    /// received bytes with key `11` spliced out
    /// ([`passband_proto::node_id_from_signed_bytes`]), which is the preimage the
    /// author actually signed.
    ///
    /// For a node that came through the strict canonical decoder the two paths
    /// must agree — `canonical_decode` rejects anything it would re-encode
    /// differently — and a test pins that. A caller holding wire bytes (a Hub
    /// admitting a `Frame::Node`, a client merging a `HistoryBundle`) should use
    /// this one, so the signature is checked against what was received rather
    /// than against a re-encoding.
    ///
    /// # Errors
    ///
    /// Returns [`NodeBytesError::Decode`] for non-canonical, oversized, or
    /// otherwise undecodable bytes, and [`NodeBytesError::Verify`] for every
    /// refusal of [`Verifier::verify_node`].
    // r[impl req-cry-01]
    pub fn verify_node_bytes(&self, bytes: &[u8]) -> Result<Node, NodeBytesError> {
        let node = passband_proto::decode_node(bytes).map_err(NodeBytesError::Decode)?;
        let device = self
            .authorize_device(&node)
            .map_err(NodeBytesError::Verify)?;
        let digest =
            passband_proto::node_id_from_signed_bytes(bytes).map_err(NodeBytesError::Decode)?;
        verify_signature(
            SignatureContext::Node,
            digest.as_bytes(),
            &device.signer.ed25519,
            device.signer.ml_dsa_65.as_deref(),
            &node.signature,
        )
        .map_err(NodeBytesError::Verify)?;
        Ok(node)
    }
}

/// Why wire bytes did not produce a verified node (RFC 001 §2.1).
///
/// Separate from [`CryptoError`] because [`passband_proto::DecodeError`] carries
/// an owned message and cannot live inside a `Copy` enum. The split is also the
/// honest distinction: one says "this is not a node", the other says "this is a
/// node and it does not verify".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeBytesError {
    /// The bytes are not a canonically encoded `Node`.
    Decode(passband_proto::DecodeError),
    /// The bytes decode, but the node is not authentic or not authorized.
    Verify(CryptoError),
}

impl std::fmt::Display for NodeBytesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decode(error) => write!(f, "malformed node bytes: {error}"),
            Self::Verify(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for NodeBytesError {}
