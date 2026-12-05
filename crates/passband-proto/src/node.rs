use minicbor::bytes::ByteArray;
use minicbor::data::Type;
use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::ids::{NodeId, PrincipalId, SpaceId};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_PARENTS: usize = 16;
pub const MAX_NODE_BYTES: usize = 64 * 1024;
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FUTURE_SKEW_MS: i64 = 5 * 60 * 1000;
pub const PAYLOAD_DOMAIN: &[u8] = b"passband:v1:payload";
/// FIPS 204 ML-DSA-65 signature width (RFC 002 §2.4 hybrid slot).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum NodeKind {
    Message = 0,
    Post = 1,
    Edit = 2,
    Redact = 3,
    Reaction = 4,
    Proposal = 5,
    Governance = 6,
    Crystallize = 7,
    ProposalDecision = 8,
    Vote = 9,
    SystemEvent = 10,
}

impl NodeKind {
    pub const ALL: [Self; 11] = [
        Self::Message,
        Self::Post,
        Self::Edit,
        Self::Redact,
        Self::Reaction,
        Self::Proposal,
        Self::Governance,
        Self::Crystallize,
        Self::ProposalDecision,
        Self::Vote,
        Self::SystemEvent,
    ];

    #[must_use]
    pub const fn is_annotation(self) -> bool {
        matches!(
            self,
            Self::Edit | Self::Redact | Self::Reaction | Self::Vote
        )
    }

    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0 => Some(Self::Message),
            1 => Some(Self::Post),
            2 => Some(Self::Edit),
            3 => Some(Self::Redact),
            4 => Some(Self::Reaction),
            5 => Some(Self::Proposal),
            6 => Some(Self::Governance),
            7 => Some(Self::Crystallize),
            8 => Some(Self::ProposalDecision),
            9 => Some(Self::Vote),
            10 => Some(Self::SystemEvent),
            _ => None,
        }
    }
}

impl<C> Encode<C> for NodeKind {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.u16(*self as u16)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for NodeKind {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let value = d.u16()?;
        Self::from_u16(value)
            .ok_or_else(|| minicbor::decode::Error::message("unknown NodeKind").at(p))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    Ed25519([u8; 64]),
    Hybrid {
        ed25519: [u8; 64],
        ml_dsa_65: Vec<u8>,
    },
}

impl Signature {
    #[must_use]
    pub fn signature_len(&self) -> usize {
        match self {
            Self::Ed25519(_) => 64,
            Self::Hybrid { ml_dsa_65, .. } => 64 + ml_dsa_65.len(),
        }
    }

    #[must_use]
    pub const fn scheme(&self) -> SignatureScheme {
        if self.is_hybrid() {
            SignatureScheme::Ed25519MlDsa65
        } else {
            SignatureScheme::Ed25519
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(bytes) => bytes.to_vec(),
            Self::Hybrid { ed25519, ml_dsa_65 } => {
                let mut bytes = ed25519.to_vec();
                bytes.extend_from_slice(ml_dsa_65);
                bytes
            },
        }
    }

    #[must_use]
    pub const fn is_hybrid(&self) -> bool {
        matches!(self, Self::Hybrid { .. })
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        if self.is_hybrid() {
            "ed25519+ml-dsa-65"
        } else {
            "ed25519"
        }
    }
}

impl std::fmt::Display for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureScheme {
    Ed25519,
    Ed25519MlDsa65,
}

impl SignatureScheme {
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::Ed25519MlDsa65 => 64 + ML_DSA_65_SIGNATURE_LEN,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
        }
    }
}

impl std::fmt::Display for SignatureScheme {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    Length {
        scheme: SignatureScheme,
        expected: usize,
        actual: usize,
    },
}

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length {
                scheme,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "{} signatures are {expected} bytes, got {actual}",
                    scheme.as_str()
                )
            },
        }
    }
}

impl std::error::Error for SignatureError {}

impl Signature {
    /// Validates signature width without claiming cryptographic verification.
    pub fn new(scheme: SignatureScheme, bytes: Vec<u8>) -> Result<Self, SignatureError> {
        let expected = scheme.signature_len();
        if bytes.len() != expected {
            return Err(SignatureError::Length {
                scheme,
                expected,
                actual: bytes.len(),
            });
        }
        match scheme {
            SignatureScheme::Ed25519 => Ok(Self::Ed25519(bytes.try_into().expect("checked width"))),
            SignatureScheme::Ed25519MlDsa65 => Ok(Self::Hybrid {
                ed25519: bytes[..64].try_into().expect("checked prefix"),
                ml_dsa_65: bytes[64..].to_vec(),
            }),
        }
    }
}

impl<C> Encode<C> for Signature {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Ed25519(bytes) => {
                e.array(2)?;
                e.u8(0)?;
                e.bytes(bytes)?;
            },
            Self::Hybrid { ed25519, ml_dsa_65 } => {
                e.array(3)?;
                e.u8(1)?;
                e.bytes(ed25519)?;
                e.bytes(ml_dsa_65)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for Signature {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let n = d.array()?;
        match (n, d.u8()?) {
            (Some(2), 0) => Ok(Self::Ed25519(d.decode::<ByteArray<64>>()?.into())),
            (Some(3), 1) => {
                let ed25519 = d.decode::<ByteArray<64>>()?.into();
                let mp = d.position();
                // Encoded as a byte string, mirroring `Encode`; a bare `Vec<u8>`
                // decode would expect a CBOR array of integers instead.
                let ml_dsa_65 = d.bytes()?.to_vec();
                if ml_dsa_65.len() != ML_DSA_65_SIGNATURE_LEN {
                    return Err(minicbor::decode::Error::message(
                        "ML-DSA-65 signature must be 3309 bytes",
                    )
                    .at(mp));
                }
                Ok(Self::Hybrid { ed25519, ml_dsa_65 })
            },
            _ => Err(minicbor::decode::Error::message("invalid Signature shape").at(p)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub version: u16,
    pub space_id: SpaceId,
    pub parents: Vec<NodeId>,
    pub author: PrincipalId,
    pub device_seq: u32,
    pub authored_at_ms: i64,
    pub kind: NodeKind,
    pub target: Option<NodeId>,
    pub payload_digest: [u8; 32],
    pub payload_len: u32,
    pub client_nonce: [u8; 16],
    pub signature: Signature,
}

impl Node {
    pub(crate) fn encode_without_signature<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        self.encode_map(e, false)
    }

    fn encode_map<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        signed: bool,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        let len = 10 + u64::from(self.target.is_some()) + u64::from(signed);
        e.map(len)?;
        e.u8(0)?;
        e.u16(self.version)?;
        e.u8(1)?;
        e.encode(self.space_id)?;
        e.u8(2)?;
        e.encode(&self.parents)?;
        e.u8(3)?;
        e.encode(self.author)?;
        e.u8(4)?;
        e.u32(self.device_seq)?;
        e.u8(5)?;
        e.i64(self.authored_at_ms)?;
        e.u8(6)?;
        e.encode(self.kind)?;
        if let Some(target) = self.target {
            e.u8(7)?;
            e.encode(target)?;
        }
        e.u8(8)?;
        e.encode(ByteArray::from(self.payload_digest))?;
        e.u8(9)?;
        e.u32(self.payload_len)?;
        e.u8(10)?;
        e.encode(ByteArray::from(self.client_nonce))?;
        if signed {
            e.u8(11)?;
            e.encode(&self.signature)?;
        }
        Ok(())
    }

    /// Checks envelope invariants owned by the wire contract.
    ///
    /// # Errors
    /// Returns a typed error when annotation topology or admission bounds fail.
    /// Enforces annotation topology at the envelope boundary.
    // r[impl req-dag-11+2]
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if self.version != PROTOCOL_VERSION {
            return Err(crate::DecodeError::Version(self.version));
        }
        if self.parents.len() > MAX_PARENTS {
            return Err(crate::DecodeError::TooManyParents(self.parents.len()));
        }
        let mut parents = self.parents.clone();
        parents.sort_unstable();
        if parents.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(crate::DecodeError::DuplicateParent);
        }
        if self.authored_at_ms < 0 {
            return Err(crate::DecodeError::NegativeTimestamp);
        }
        match (
            self.kind.is_annotation(),
            self.parents.is_empty(),
            self.target,
        ) {
            (true, true, Some(_)) | (false, _, None) => Ok(()),
            (true, false, _) => Err(crate::DecodeError::AnnotationHasParents),
            (true, _, None) => Err(crate::DecodeError::AnnotationMissingTarget),
            (false, _, Some(_)) => Err(crate::DecodeError::UnexpectedTarget),
        }
    }
}

impl<C> Encode<C> for Node {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        self.encode_map(e, true)
    }
}

impl<'b, C> Decode<'b, C> for Node {
    /// Decodes a signed envelope. A map without key `11` is refused: the
    /// signature-absent form exists only as a hash preimage, never on the wire.
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let len = d
            .map()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite Node map").at(p))?;
        // 10 mandatory keys, optional `7: target`, mandatory `11: signature`.
        if !(11..=12).contains(&len) {
            return Err(minicbor::decode::Error::message("invalid Node map length").at(p));
        }
        let mut version = None;
        let mut space_id = None;
        let mut parents = None;
        let mut author = None;
        let mut device_seq = None;
        let mut authored_at_ms = None;
        let mut kind = None;
        let mut target = None;
        let mut payload_digest = None;
        let mut payload_len = None;
        let mut client_nonce = None;
        let mut signature = None;
        for _ in 0..len {
            let kp = d.position();
            let key = d.u8()?;
            match key {
                0 => version = Some(d.u16()?),
                1 => space_id = Some(d.decode()?),
                2 => parents = Some(d.decode()?),
                3 => author = Some(d.decode()?),
                4 => device_seq = Some(d.u32()?),
                5 => authored_at_ms = Some(d.i64()?),
                6 => kind = Some(d.decode()?),
                7 => target = Some(d.decode()?),
                8 => payload_digest = Some(d.decode::<ByteArray<32>>()?.into()),
                9 => payload_len = Some(d.u32()?),
                10 => client_nonce = Some(d.decode::<ByteArray<16>>()?.into()),
                11 => signature = Some(d.decode()?),
                _ => return Err(minicbor::decode::Error::message("unknown Node key").at(kp)),
            }
        }
        let node = Self {
            version: required(version, 0, p)?,
            space_id: required(space_id, 1, p)?,
            parents: required(parents, 2, p)?,
            author: required(author, 3, p)?,
            device_seq: required(device_seq, 4, p)?,
            authored_at_ms: required(authored_at_ms, 5, p)?,
            kind: required(kind, 6, p)?,
            target,
            payload_digest: required(payload_digest, 8, p)?,
            payload_len: required(payload_len, 9, p)?,
            client_nonce: required(client_nonce, 10, p)?,
            signature: signature
                .ok_or_else(|| crate::DecodeError::MissingSignature.into_minicbor().at(p))?,
        };
        node.validate().map_err(crate::DecodeError::into_minicbor)?;
        Ok(node)
    }
}

fn required<T>(value: Option<T>, key: u8, p: usize) -> Result<T, minicbor::decode::Error> {
    value.ok_or_else(|| minicbor::decode::Error::message(format!("missing Node key {key}")).at(p))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireNode {
    pub envelope: Node,
    pub payload: Option<Vec<u8>>,
}

impl WireNode {
    /// Checks a present payload or accepts a legally purged/header-only node.
    ///
    /// # Errors
    /// Returns a typed digest/length mismatch for a present payload.
    // r[impl req-dag-12]
    pub fn verify_payload(&self) -> Result<(), crate::PayloadError> {
        let Some(payload) = &self.payload else {
            return Ok(());
        };
        let actual_len = u32::try_from(payload.len()).map_err(|_| crate::PayloadError::Length {
            expected: self.envelope.payload_len,
            actual: payload.len(),
        })?;
        if actual_len != self.envelope.payload_len {
            return Err(crate::PayloadError::Length {
                expected: self.envelope.payload_len,
                actual: payload.len(),
            });
        }
        let actual = payload_digest(payload);
        if actual != self.envelope.payload_digest {
            return Err(crate::PayloadError::Digest {
                expected: self.envelope.payload_digest,
                actual,
            });
        }
        Ok(())
    }
}

impl<C> Encode<C> for WireNode {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        e.encode(&self.envelope)?;
        match &self.payload {
            Some(payload) => {
                e.bytes(payload)?;
            },
            None => {
                e.null()?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for WireNode {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        if d.array()? != Some(2) {
            return Err(minicbor::decode::Error::message("WireNode must be a pair").at(p));
        }
        let envelope = d.decode()?;
        let payload = match d.datatype()? {
            Type::Null => {
                d.null()?;
                None
            },
            Type::Bytes => Some(d.bytes()?.to_vec()),
            _ => return Err(minicbor::decode::Error::message("invalid WireNode payload").at(p)),
        };
        let wire = Self { envelope, payload };
        wire.verify_payload()
            .map_err(crate::DecodeError::from)
            .map_err(crate::DecodeError::into_minicbor)?;
        Ok(wire)
    }
}

#[must_use]
pub fn payload_digest(payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAYLOAD_DOMAIN);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Computes the signature-independent content address.
// r[impl req-dag-12]
#[must_use]
pub fn node_id(node: &Node) -> NodeId {
    let mut e = Encoder::new(Vec::new());
    node.encode_without_signature(&mut e)
        .expect("Vec writes cannot fail");
    NodeId(blake3::hash(&e.into_writer()).into())
}

#[must_use]
pub fn debug_node(node: &Node) -> String {
    format!(
        concat!(
            "0: version={}, 1: space_id={}, 2: parents={:?}, 3: author={}, ",
            "4: device_seq={}, 5: authored_at_ms={}, 6: kind={:?}, 7: target={:?}, ",
            "8: payload_digest={}, 9: payload_len={}, 10: client_nonce={}, 11: signature={:?}"
        ),
        node.version,
        node.space_id,
        node.parents,
        node.author,
        node.device_seq,
        node.authored_at_ms,
        node.kind,
        node.target,
        crate::encode_hex(&node.payload_digest),
        node.payload_len,
        crate::encode_hex(&node.client_nonce),
        node.signature,
    )
}
