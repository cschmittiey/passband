//! Verifiable history catch-up on join (RFC 002 §3.2, §3.2.1).
//!
//! MLS forward secrecy means a new member cannot read past epochs. Instead an
//! existing member forwards the history itself:
//!
//! 1. The joiner signs a [`HistoryRequest`] with its certified device key,
//!    binding the X-Wing key the bundle must be sealed to
//!    ([`HistoryRequest::sign`]).
//! 2. An existing member checks the room's rules and the request's signature
//!    ([`approve_history_request`]). An `EphemeralDeniable` room refuses here,
//!    always; it never "downgrades" to unsigned history.
//! 3. The approver seals the requested nodes, each as the exact signed bytes it
//!    holds, to the joiner's X-Wing key ([`seal_history_bundle`]), and uploads
//!    the ciphertext as an ephemeral blob.
//! 4. The joiner opens it ([`open_history_bundle`]) and verifies every node's
//!    original author signature against historical membership
//!    ([`verify_history_bundle`]). One bad byte anywhere in a node rejects the
//!    bundle with an error naming that node (`REQ-CRY-04`); nothing from it is
//!    merged.
//!
//! The approver is trusted for completeness only (it can leave nodes out), never
//! for authorship: it cannot forge or alter a node, because the joiner checks the
//! author's own signature over the bytes it received.

use std::collections::{BTreeMap, BTreeSet};

use minicbor::{Decoder, Encoder};
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType};
use passband_proto::{
    NodeId, PrincipalId, Signature, SignatureContext, SignedObject, SpaceId, WireNode,
};

use crate::error::{CryptoError, HistoryNodeFault, HistoryRefusal};
use crate::mls::{
    DeviceIdentity, Group, LeafIdentity, PassbandCrypto, RoomPolicy, RoomSecurityMode,
};
use crate::signatures::verify_signature;
use crate::verifier::{DeviceResolver, NoAdmissionEvidence, Verifier, authorize_device_at};

/// An X-Wing (draft-06) public key is 1,184 bytes of ML-KEM-768 plus 32 of X25519.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// HPKE `info` prefix for sealing a bundle (RFC 002 §3.2.1).
pub const HISTORY_BUNDLE_INFO: &[u8] = b"passband:v1:history-bundle";

const HPKE: HpkeConfig = HpkeConfig(
    HpkeKemType::XWingKemDraft6,
    HpkeKdfType::HkdfSha256,
    HpkeAeadType::ChaCha20Poly1305,
);

/// How much history a joiner asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SinceSpec {
    /// Everything authored at or after this time (ms since the Unix epoch).
    SinceMs(i64),
    /// The most recent `n` nodes.
    Last(u32),
}

/// A joiner's X-Wing public key, the only key a bundle may be sealed to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XWingPubKey(Vec<u8>);

impl XWingPubKey {
    /// Wraps a 1,216-byte X-Wing public key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::MalformedXWingKey`] for any other width.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_PUBLIC_KEY_LEN {
            return Err(CryptoError::MalformedXWingKey);
        }
        Ok(Self(bytes))
    }

    /// The raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The joiner's ephemeral X-Wing key pair for one catch-up.
pub struct HistoryRecipientKey {
    public: XWingPubKey,
    private: Vec<u8>,
}

impl std::fmt::Debug for HistoryRecipientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryRecipientKey")
            .field("public_len", &self.public.0.len())
            .finish_non_exhaustive()
    }
}

impl HistoryRecipientKey {
    /// Derives a key pair from 32 bytes of fresh randomness the caller supplies
    /// (the crate holds no RNG of its own, so tests stay deterministic).
    ///
    /// # Errors
    ///
    /// [`CryptoError::MalformedXWingKey`] if the KEM produces an unexpected key.
    pub fn derive(ikm: &[u8; 32]) -> Result<Self, CryptoError> {
        let pair = PassbandCrypto::default()
            .derive_hpke_keypair(HPKE, ikm)
            .map_err(|_| CryptoError::MalformedXWingKey)?;
        Ok(Self {
            public: XWingPubKey::new(pair.public)?,
            private: pair.private.as_ref().to_vec(),
        })
    }

    /// The public half, to put in a [`HistoryRequest`].
    #[must_use]
    pub fn public(&self) -> &XWingPubKey {
        &self.public
    }
}

/// What a joiner asks for (RFC 002 §3.2 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRequest {
    /// The space whose history is requested.
    pub space_id: SpaceId,
    /// How far back.
    pub since_ms_or_limit: SinceSpec,
    /// The X-Wing key the bundle must be sealed to.
    pub recipient_pub_key: XWingPubKey,
}

/// A [`HistoryRequest`] signed by the joiner's certified device
/// (`passband:v1:history-request`), so an approver cannot be tricked into
/// sealing history to someone else's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHistoryRequest {
    /// The request.
    pub request: HistoryRequest,
    /// The joiner.
    pub requester: PrincipalId,
    /// The joiner's signing device.
    pub device_seq: u32,
    /// When the request was signed.
    pub requested_at_ms: i64,
    /// Signature over the request digest (RFC 002 §3.2.1).
    pub signature: Signature,
}

impl HistoryRequest {
    /// Signs the request with `identity`'s device key.
    #[must_use]
    pub fn sign(self, identity: &DeviceIdentity, requested_at_ms: i64) -> SignedHistoryRequest {
        let mut signed = SignedHistoryRequest {
            request: self,
            requester: identity.principal(),
            device_seq: identity.cert().device_seq,
            requested_at_ms,
            signature: Signature::Ed25519([0; 64]),
        };
        let message = signed.signing_message();
        signed.signature = Signature::Ed25519(identity.sign_ed25519(&message));
        signed
    }
}

impl SignedHistoryRequest {
    fn encode_into(&self, e: &mut Encoder<&mut Vec<u8>>, with_signature: bool) {
        // Writing into a Vec cannot fail.
        let _ = (|| -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
            e.array(if with_signature { 7 } else { 6 })?
                .bytes(self.request.space_id.as_bytes())?;
            match self.request.since_ms_or_limit {
                SinceSpec::SinceMs(ms) => e.array(2)?.u8(0)?.i64(ms)?,
                SinceSpec::Last(n) => e.array(2)?.u8(1)?.u32(n)?,
            };
            e.bytes(self.request.recipient_pub_key.as_bytes())?
                .bytes(self.requester.as_bytes())?
                .u32(self.device_seq)?
                .i64(self.requested_at_ms)?;
            if with_signature {
                e.encode(&self.signature)?;
            }
            Ok(())
        })();
    }

    /// The canonical CBOR of the signed request (RFC 002 §3.2.1).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut Encoder::new(&mut out), true);
        out
    }

    /// Decodes a signed request; the encoding must be exactly canonical.
    ///
    /// # Errors
    ///
    /// [`CryptoError::HistoryBundleUnreadable`] for anything but the exact bytes
    /// [`Self::to_bytes`] produces, and [`CryptoError::MalformedXWingKey`] for a
    /// wrong-width key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bad = |_| CryptoError::HistoryBundleUnreadable;
        let mut d = Decoder::new(bytes);
        if d.array().map_err(bad)? != Some(7) {
            return Err(CryptoError::HistoryBundleUnreadable);
        }
        let space_id = SpaceId::from_bytes(bytes32(&mut d)?);
        if d.array().map_err(bad)? != Some(2) {
            return Err(CryptoError::HistoryBundleUnreadable);
        }
        let since_ms_or_limit = match d.u8().map_err(bad)? {
            0 => SinceSpec::SinceMs(d.i64().map_err(bad)?),
            1 => SinceSpec::Last(d.u32().map_err(bad)?),
            _ => return Err(CryptoError::HistoryBundleUnreadable),
        };
        let recipient_pub_key = XWingPubKey::new(d.bytes().map_err(bad)?.to_vec())?;
        let requester = PrincipalId::from_bytes(bytes32(&mut d)?);
        let device_seq = d.u32().map_err(bad)?;
        let requested_at_ms = d.i64().map_err(bad)?;
        let signature: Signature = d.decode().map_err(bad)?;
        let request = Self {
            request: HistoryRequest {
                space_id,
                since_ms_or_limit,
                recipient_pub_key,
            },
            requester,
            device_seq,
            requested_at_ms,
            signature,
        };
        if request.to_bytes() != bytes {
            return Err(CryptoError::HistoryBundleUnreadable);
        }
        Ok(request)
    }
}

impl SignedObject for SignedHistoryRequest {
    const CONTEXT: SignatureContext = SignatureContext::HistoryRequest;

    fn signing_digest(&self) -> [u8; 32] {
        let mut out = Vec::new();
        self.encode_into(&mut Encoder::new(&mut out), false);
        *blake3::hash(&out).as_bytes()
    }
}

fn bytes32(d: &mut Decoder<'_>) -> Result<[u8; 32], CryptoError> {
    d.bytes()
        .map_err(|_| CryptoError::HistoryBundleUnreadable)?
        .try_into()
        .map_err(|_| CryptoError::HistoryBundleUnreadable)
}

/// Verifies a history request's signature under the device rules of RFC 002
/// §2.5.2, at its own `requested_at_ms`.
///
/// # Errors
///
/// The device and signature refusals of [`crate::Verifier::verify_node`].
pub fn verify_history_request(
    request: &SignedHistoryRequest,
    devices: &dyn DeviceResolver,
) -> Result<(), CryptoError> {
    let device = authorize_device_at(
        devices,
        &NoAdmissionEvidence,
        request.requester,
        request.device_seq,
        request.requested_at_ms,
    )?;
    verify_signature(
        SignatureContext::HistoryRequest,
        &request.signing_digest(),
        &device.signer.ed25519,
        device.signer.ml_dsa_65.as_deref(),
        &request.signature,
    )
}

/// A request that passed [`approve_history_request`]; the only input
/// [`seal_history_bundle`] accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedHistoryRequest(SignedHistoryRequest);

impl ApprovedHistoryRequest {
    /// The approved request.
    #[must_use]
    pub fn request(&self) -> &SignedHistoryRequest {
        &self.0
    }
}

/// Decides whether this device may package history for `request`
/// (RFC 002 §3.2 step 2).
///
/// Order of checks: the room's security mode, then its policy, then the
/// request itself, so an `EphemeralDeniable` room refuses before anything
/// about the request is even looked at.
///
/// # Errors
///
/// [`CryptoError::HistoryRefused`] with [`HistoryRefusal::EphemeralDeniable`],
/// [`HistoryRefusal::PolicyDisabled`], [`HistoryRefusal::ApproverNotSteward`],
/// [`HistoryRefusal::WrongSpace`] or [`HistoryRefusal::RequesterNotMember`], and
/// the refusals of [`verify_history_request`].
pub fn approve_history_request(
    group: &Group,
    approver_is_steward: bool,
    request: &SignedHistoryRequest,
    devices: &dyn DeviceResolver,
) -> Result<ApprovedHistoryRequest, CryptoError> {
    let config = group.config();
    if !group.is_active() {
        return Err(CryptoError::HistoryRefused(
            HistoryRefusal::ApproverNotMember,
        ));
    }
    if config.security_mode == RoomSecurityMode::EphemeralDeniable {
        return Err(CryptoError::HistoryRefused(
            HistoryRefusal::EphemeralDeniable,
        ));
    }
    match config.room_policy {
        RoomPolicy::Disabled => {
            return Err(CryptoError::HistoryRefused(HistoryRefusal::PolicyDisabled));
        },
        RoomPolicy::StewardsOnly if !approver_is_steward => {
            return Err(CryptoError::HistoryRefused(
                HistoryRefusal::ApproverNotSteward,
            ));
        },
        RoomPolicy::StewardsOnly | RoomPolicy::AnyMember => {},
    }
    if request.request.space_id != config.space_id {
        return Err(CryptoError::HistoryRefused(HistoryRefusal::WrongSpace));
    }
    // The exact device that will receive the bundle must hold a leaf: a sibling
    // device of the same principal does not make an absent one a joiner.
    let requester = LeafIdentity {
        principal: request.requester,
        device_seq: request.device_seq,
    };
    if !group.members().contains(&requester) {
        return Err(CryptoError::HistoryRefused(
            HistoryRefusal::RequesterNotMember,
        ));
    }
    verify_history_request(request, devices)?;
    Ok(ApprovedHistoryRequest(request.clone()))
}

/// The sealed bundle, as uploaded to the Hub as an ephemeral blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedHistoryBundle {
    /// CBOR `[kem_output, ciphertext]` (RFC 002 §3.2.1).
    pub ciphertext: Vec<u8>,
}

/// One forwarded node: the `NodeId` the forwarder declares, and the exact
/// signed `WireNode` bytes it holds (never re-encoded, RFC 001 §2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The declared `NodeId`.
    pub node_id: NodeId,
    /// Canonical `WireNode` bytes, author signature included.
    pub bytes: Vec<u8>,
}

/// An opened, not-yet-verified bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryBundle {
    /// The space the bundle is for.
    pub space_id: SpaceId,
    /// The forwarded nodes, oldest first.
    pub entries: Vec<HistoryEntry>,
}

impl HistoryBundle {
    /// The canonical CBOR plaintext: `[space_id, [* [node_id, wire_node]]]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut e = Encoder::new(&mut out);
        let _ = (|| -> Result<(), minicbor::encode::Error<std::convert::Infallible>> {
            e.array(2)?
                .bytes(self.space_id.as_bytes())?
                .array(self.entries.len() as u64)?;
            for entry in &self.entries {
                e.array(2)?
                    .bytes(entry.node_id.as_bytes())?
                    .bytes(&entry.bytes)?;
            }
            Ok(())
        })();
        out
    }

    /// Decodes a bundle plaintext; the encoding must be exactly canonical.
    ///
    /// # Errors
    ///
    /// [`CryptoError::HistoryBundleUnreadable`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let bad = |_| CryptoError::HistoryBundleUnreadable;
        let mut d = Decoder::new(bytes);
        if d.array().map_err(bad)? != Some(2) {
            return Err(CryptoError::HistoryBundleUnreadable);
        }
        let space_id = SpaceId::from_bytes(bytes32(&mut d)?);
        let count = d
            .array()
            .map_err(bad)?
            .ok_or(CryptoError::HistoryBundleUnreadable)?;
        let mut entries = Vec::new();
        for _ in 0..count {
            if d.array().map_err(bad)? != Some(2) {
                return Err(CryptoError::HistoryBundleUnreadable);
            }
            let node_id = NodeId::from_bytes(bytes32(&mut d)?);
            let entry = d.bytes().map_err(bad)?.to_vec();
            entries.push(HistoryEntry {
                node_id,
                bytes: entry,
            });
        }
        let bundle = Self { space_id, entries };
        if bundle.to_bytes() != bytes {
            return Err(CryptoError::HistoryBundleUnreadable);
        }
        Ok(bundle)
    }
}

/// HPKE `info` and `aad` for one request: the bundle opens only for this space
/// and only as the answer to this exact signed request.
fn seal_context(request: &SignedHistoryRequest) -> (Vec<u8>, [u8; 32]) {
    let mut info = HISTORY_BUNDLE_INFO.to_vec();
    info.extend_from_slice(request.request.space_id.as_bytes());
    (info, request.signing_digest())
}

/// Seals the forwarded nodes to the joiner's X-Wing key (RFC 002 §3.2 step 3).
///
/// `nodes` are the exact signed `WireNode` bytes the approver holds; their
/// `NodeId`s are recomputed here, so an approver's own bookkeeping cannot
/// mislabel them.
///
/// # Errors
///
/// [`CryptoError::HistoryNodeRejected`] with [`HistoryNodeFault::Decode`] for an
/// entry that is not a canonical `WireNode`, and
/// [`CryptoError::HistoryBundleUnreadable`] if HPKE refuses.
pub fn seal_history_bundle(
    approved: &ApprovedHistoryRequest,
    nodes: &[Vec<u8>],
) -> Result<SealedHistoryBundle, CryptoError> {
    let request = &approved.0;
    let mut entries = Vec::with_capacity(nodes.len());
    for (index, bytes) in nodes.iter().enumerate() {
        let node = passband_proto::decode_wire_node(bytes).map_err(|_| {
            CryptoError::HistoryNodeRejected {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                node_id: NodeId::from_bytes([0; 32]),
                fault: HistoryNodeFault::Decode,
            }
        })?;
        let node_id = passband_proto::node_id(&node.envelope);
        // Refuse here, not at the joiner: once sealed, the plaintext is theirs.
        if node.envelope.space_id != request.request.space_id {
            return Err(CryptoError::HistoryNodeRejected {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                node_id,
                fault: HistoryNodeFault::WrongSpace,
            });
        }
        entries.push(HistoryEntry {
            node_id,
            bytes: bytes.clone(),
        });
    }
    let plaintext = HistoryBundle {
        space_id: request.request.space_id,
        entries,
    }
    .to_bytes();
    let (info, aad) = seal_context(request);
    let sealed = PassbandCrypto::default()
        .hpke_seal(
            HPKE,
            request.request.recipient_pub_key.as_bytes(),
            &info,
            &aad,
            &plaintext,
        )
        .map_err(|_| CryptoError::HistoryBundleUnreadable)?;
    let mut out = Vec::new();
    let mut e = Encoder::new(&mut out);
    let _ = e
        .array(2)
        .and_then(|e| e.bytes(sealed.kem_output.as_slice()))
        .and_then(|e| e.bytes(sealed.ciphertext.as_slice()));
    Ok(SealedHistoryBundle { ciphertext: out })
}

/// Opens a sealed bundle with the joiner's key, as the answer to `request`
/// (RFC 002 §3.2 step 4, first half).
///
/// # Errors
///
/// [`CryptoError::HistoryBundleUnreadable`] when the bytes do not open for this
/// key and request, or the plaintext is not a bundle for the requested space.
pub fn open_history_bundle(
    sealed: &SealedHistoryBundle,
    recipient: &HistoryRecipientKey,
    request: &SignedHistoryRequest,
) -> Result<HistoryBundle, CryptoError> {
    let bad = |_| CryptoError::HistoryBundleUnreadable;
    if recipient.public != request.request.recipient_pub_key {
        return Err(CryptoError::HistoryBundleUnreadable);
    }
    let mut d = Decoder::new(&sealed.ciphertext);
    if d.array().map_err(bad)? != Some(2) {
        return Err(CryptoError::HistoryBundleUnreadable);
    }
    let kem_output = d.bytes().map_err(bad)?.to_vec();
    let ciphertext = d.bytes().map_err(bad)?.to_vec();
    if d.position() != sealed.ciphertext.len() {
        return Err(CryptoError::HistoryBundleUnreadable);
    }
    let (info, aad) = seal_context(request);
    let plaintext = PassbandCrypto::default()
        .hpke_open(
            HPKE,
            &HpkeCiphertext {
                kem_output: kem_output.into(),
                ciphertext: ciphertext.into(),
            },
            &recipient.private,
            &info,
            &aad,
        )
        .map_err(|_| CryptoError::HistoryBundleUnreadable)?;
    let bundle = HistoryBundle::from_bytes(&plaintext)?;
    if bundle.space_id != request.request.space_id {
        return Err(CryptoError::HistoryBundleUnreadable);
    }
    Ok(bundle)
}

/// Who was a member of the room, and when (RFC 002 §3.2 step 4).
///
/// Built by the joiner from the signed membership changes for the covered range.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipAt {
    spans: BTreeMap<PrincipalId, Vec<(i64, Option<i64>)>>,
}

impl MembershipAt {
    /// An empty membership history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that `principal` was a member from `joined_ms` (inclusive) until
    /// `left_ms` (exclusive), or still is when `left_ms` is `None`.
    #[must_use]
    pub fn with_span(
        mut self,
        principal: PrincipalId,
        joined_ms: i64,
        left_ms: Option<i64>,
    ) -> Self {
        self.spans
            .entry(principal)
            .or_default()
            .push((joined_ms, left_ms));
        self
    }

    /// Whether `principal` was a member at `at_ms`.
    #[must_use]
    pub fn was_member(&self, principal: &PrincipalId, at_ms: i64) -> bool {
        self.spans.get(principal).is_some_and(|spans| {
            spans
                .iter()
                .any(|(from, until)| at_ms >= *from && until.is_none_or(|until| at_ms < until))
        })
    }
}

/// Verifies every node in an opened bundle (RFC 002 §3.2 step 4,
/// `REQ-CRY-04`).
///
/// Each entry must decode as a canonical `WireNode` (which includes a present
/// payload matching its digest), hash to the `NodeId` declared for it, belong to the
/// bundle's space, be authored by someone who was a member at
/// `authored_at_ms`, appear once, and carry a valid author signature from an
/// authorized device under `v`.
///
/// A bundle reaches the joiner outside any ordered stream, so RFC 002 §2.5.4
/// ("No stream evidence") has the verifier fall back to rule 1 alone: build `v`
/// as `NodeVerifier::with_admission(devices, &RuleOneOnly)` ([`crate::RuleOneOnly`]).
/// A node authored at or after its device's revocation cutoff is then refused,
/// and one authored before it is accepted.
///
/// Membership is checked at the node's own `authored_at_ms`, which its author
/// chose. In v1 this proves "the author was a member at the time the node
/// claims", not that the node was admitted during that span (RFC 002 §3.2.1).
///
/// All-or-nothing: the first bad entry rejects the bundle, naming it.
///
/// # Errors
///
/// [`CryptoError::HistoryNodeRejected`] naming the entry's declared `NodeId`.
// r[impl req-cry-04]
pub fn verify_history_bundle(
    b: &HistoryBundle,
    membership: &MembershipAt,
    v: &dyn Verifier,
) -> Result<Vec<WireNode>, CryptoError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(b.entries.len());
    for (index, entry) in b.entries.iter().enumerate() {
        let reject = |fault| CryptoError::HistoryNodeRejected {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            node_id: entry.node_id,
            fault,
        };
        let node = passband_proto::decode_wire_node(&entry.bytes)
            .map_err(|_| reject(HistoryNodeFault::Decode))?;
        let computed = passband_proto::node_id(&node.envelope);
        if computed != entry.node_id {
            return Err(reject(HistoryNodeFault::IdMismatch { computed }));
        }
        if !seen.insert(computed) {
            return Err(reject(HistoryNodeFault::Duplicate));
        }
        if node.envelope.space_id != b.space_id {
            return Err(reject(HistoryNodeFault::WrongSpace));
        }
        if !membership.was_member(&node.envelope.author, node.envelope.authored_at_ms) {
            return Err(reject(HistoryNodeFault::NotAMember));
        }
        v.verify_node(&node.envelope).map_err(|error| {
            reject(match error {
                CryptoError::InvalidEd25519Signature
                | CryptoError::InvalidEd25519PublicKey
                | CryptoError::InvalidMlDsa65Signature
                | CryptoError::InvalidMlDsa65Key
                | CryptoError::InvalidHybridSignature
                | CryptoError::MissingMlDsa65Key
                | CryptoError::MlDsaUnsupported => HistoryNodeFault::SignatureInvalid,
                _ => HistoryNodeFault::DeviceUnauthorized,
            })
        })?;
        out.push(node);
    }
    Ok(out)
}
