//! Identity, delegation, capability and governance records (RFC 002 §2.5).
//!
//! This module pins bytes, derived IDs and signing messages. It never checks a
//! signature: `passband-crypto` verifies signatures over the messages built
//! here, so no implementation re-derives a preimage on its own.

use std::collections::BTreeSet;
use std::ops::{Deref, DerefMut};

use minicbor::bytes::ByteArray;
use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::ids::{NodeId, PrincipalId};
use crate::wire_macros::{
    array_struct, cbor_array, expect_array, numeric_enum, tagged_enum, type_error,
};
use crate::{
    Capability, CapabilityGrant, DecodeError, DelegationCert, DelegationRevoke, Signature,
};

/// Domain prefix of the `PrincipalId` digest (RFC 002 §2.1).
pub const PRINCIPAL_DOMAIN: &[u8] = b"passband:v1:principal";
/// Domain prefix of `next_rotation_digest` (RFC 002 §2.1).
pub const NEXT_ROOT_DOMAIN: &[u8] = b"passband:v1:next-root";
/// Domain prefix of an `OperatorAttestation`'s `metadata_digest` (RFC 002 §2.5.7).
pub const AGENT_METADATA_DOMAIN: &[u8] = b"passband:v1:agent-metadata";
/// FIPS 204 ML-DSA-65 public key width.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Maximum handles in one `HandleClaim` (RFC 002 §2.5.6).
pub const MAX_HANDLES: usize = 8;
/// Maximum byte length of a canonical domain (RFC 002 §2.5.6).
pub const MAX_DOMAIN_LEN: usize = 253;

fn invalid(message: &str) -> DecodeError {
    DecodeError::Type {
        offset: 0,
        message: message.to_owned(),
    }
}

/// One pinned context per signed record type (RFC 002 §2.4, §2.5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignatureContext {
    Node,
    NamingOp,
    KeyLog,
    /// Reserved: no v1 record is signed under it (RFC 002 §2.5.1).
    DeviceCert,
    Label,
    HistoryRequest,
    Governance,
    OperatorAttestation,
    DelegationCert,
    DelegationRevoke,
    CapabilityGrant,
    HandleClaim,
    /// The `Hello` possession proof: a device key signing a Hub-issued nonce
    /// bound to the connection (RFC 003 §2.3 step 1, `REQ-SYN-08`). Not a
    /// signed *record*; the context exists so the proof can never verify as a
    /// node, naming op, or any other signed object (`REQ-CRY-08`).
    HelloPossession,
}

impl SignatureContext {
    pub const ALL: [Self; 13] = [
        Self::Node,
        Self::NamingOp,
        Self::KeyLog,
        Self::DeviceCert,
        Self::Label,
        Self::HistoryRequest,
        Self::Governance,
        Self::OperatorAttestation,
        Self::DelegationCert,
        Self::DelegationRevoke,
        Self::CapabilityGrant,
        Self::HandleClaim,
        Self::HelloPossession,
    ];

    /// The ASCII wire string: the ML-DSA context and the Ed25519 prefix.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "passband:v1:node",
            Self::NamingOp => "passband:v1:naming-op",
            Self::KeyLog => "passband:v1:key-log",
            Self::DeviceCert => "passband:v1:device-cert",
            Self::Label => "passband:v1:label",
            Self::HistoryRequest => "passband:v1:history-request",
            Self::Governance => "passband:v1:governance",
            Self::OperatorAttestation => "passband:v1:operator-attestation",
            Self::DelegationCert => "passband:v1:delegation-cert",
            Self::DelegationRevoke => "passband:v1:delegation-revoke",
            Self::CapabilityGrant => "passband:v1:capability-grant",
            Self::HandleClaim => "passband:v1:handle-claim",
            Self::HelloPossession => "passband:v1:hello-possession",
        }
    }

    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|ctx| ctx.as_str() == value)
    }
}

impl std::fmt::Display for SignatureContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The Ed25519 message `ctx || d` (RFC 002 §2.5.1). ML-DSA-65 signs `d` with
/// `ctx` as its FIPS 204 context instead.
// r[related req-cry-08]
#[must_use]
pub fn signing_message(ctx: SignatureContext, digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ctx.as_str().len() + digest.len());
    out.extend_from_slice(ctx.as_str().as_bytes());
    out.extend_from_slice(digest);
    out
}

/// A record whose signature covers a pinned digest under a pinned context.
pub trait SignedObject {
    const CONTEXT: SignatureContext;

    /// The 32-byte digest `d` the signature covers (RFC 002 §2.5.2).
    fn signing_digest(&self) -> [u8; 32];

    /// The Ed25519 message `ctx || d`.
    fn signing_message(&self) -> Vec<u8> {
        signing_message(Self::CONTEXT, &self.signing_digest())
    }
}

impl SignedObject for crate::Node {
    const CONTEXT: SignatureContext = SignatureContext::Node;
    fn signing_digest(&self) -> [u8; 32] {
        crate::node_id(self).0
    }
}

impl SignedObject for crate::SignedNamingOp {
    const CONTEXT: SignatureContext = SignatureContext::NamingOp;
    fn signing_digest(&self) -> [u8; 32] {
        self.compute_op_id()
    }
}

/// A canonical set: decoded only from a strictly ascending, duplicate-free array.
///
/// Every set-typed wire field uses this instead of a bare `BTreeSet`, whose
/// generic decode would accept an out-of-order or repeated array and silently
/// normalize it, so re-encoding would yield different bytes (RFC 001 §2.1,
/// `REQ-WIRE-02`). An out-of-order element is `DecodeError::UnsortedSet`; a
/// repeated one is `DecodeError::DuplicateSetElement`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SortedSet<T: Ord>(pub BTreeSet<T>);

impl<T: Ord> Deref for SortedSet<T> {
    type Target = BTreeSet<T>;
    fn deref(&self) -> &BTreeSet<T> {
        &self.0
    }
}

impl<T: Ord> DerefMut for SortedSet<T> {
    fn deref_mut(&mut self) -> &mut BTreeSet<T> {
        &mut self.0
    }
}

impl<T: Ord> SortedSet<T> {
    /// An empty set.
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }
}

impl<T: Ord> PartialEq<BTreeSet<T>> for SortedSet<T> {
    fn eq(&self, other: &BTreeSet<T>) -> bool {
        self.0 == *other
    }
}

impl<T: Ord> FromIterator<T> for SortedSet<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl<'a, T: Ord> IntoIterator for &'a SortedSet<T> {
    type Item = &'a T;
    type IntoIter = std::collections::btree_set::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Ord> From<BTreeSet<T>> for SortedSet<T> {
    fn from(value: BTreeSet<T>) -> Self {
        Self(value)
    }
}

impl<T: Ord, const N: usize> From<[T; N]> for SortedSet<T> {
    fn from(value: [T; N]) -> Self {
        Self(BTreeSet::from(value))
    }
}

impl<C, T: Ord + Encode<()>> Encode<C> for SortedSet<T> {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(self.0.len() as u64)?;
        for item in &self.0 {
            e.encode(item)?;
        }
        Ok(())
    }
}

// r[impl req-wire-02]
impl<'b, C, T: Ord + Decode<'b, ()>> Decode<'b, C> for SortedSet<T> {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let len = d
            .array()?
            .ok_or_else(|| minicbor::decode::Error::message("indefinite set").at(p))?;
        let mut set: BTreeSet<T> = BTreeSet::new();
        for _ in 0..len {
            let at = d.position();
            let item: T = d.decode()?;
            match set.last().map(|last: &T| last.cmp(&item)) {
                Some(std::cmp::Ordering::Greater) => {
                    return Err(DecodeError::UnsortedSet { offset: at }.into_minicbor());
                },
                Some(std::cmp::Ordering::Equal) => {
                    return Err(DecodeError::DuplicateSetElement { offset: at }.into_minicbor());
                },
                Some(std::cmp::Ordering::Less) | None => {},
            }
            set.insert(item);
        }
        Ok(Self(set))
    }
}

/// An ML-DSA-65 public key: exactly 1,952 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlDsa65PublicKey(Vec<u8>);

impl MlDsa65PublicKey {
    /// # Errors
    /// Returns a typed error unless `bytes` is exactly 1,952 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DecodeError> {
        if bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN {
            Ok(Self(bytes))
        } else {
            Err(invalid("ML-DSA-65 public key must be 1952 bytes"))
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl<C> Encode<C> for MlDsa65PublicKey {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(&self.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for MlDsa65PublicKey {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        Self::new(d.bytes()?.to_vec()).map_err(|_| {
            minicbor::decode::Error::message("ML-DSA-65 public key must be 1952 bytes").at(p)
        })
    }
}

array_struct!(RootPubKeys {
    ed25519: ByteArray<32>,
    ml_dsa_65: MlDsa65PublicKey
});

/// `BLAKE3("passband:v1:next-root" || canonical_cbor(next_root_pubkeys))`.
#[must_use]
pub fn next_rotation_digest(next_root_pubkeys: &RootPubKeys) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NEXT_ROOT_DOMAIN);
    hasher.update(&crate::canonical_cbor(next_root_pubkeys));
    *hasher.finalize().as_bytes()
}

numeric_enum!(RuntimeKind: u8 { McpBridge = 0, QuickPrompt = 1, ExternalClient = 2 });

array_struct!(AgentBadge {
    label: String,
    model_hint: Option<String>
} => validate);

impl AgentBadge {
    /// # Errors
    /// Returns a typed error when `label` is not 1..=32 bytes or `model_hint`
    /// is not 1..=64 bytes.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if !(1..=32).contains(&self.label.len()) {
            return Err(invalid("agent badge label must be 1..=32 bytes"));
        }
        if self
            .model_hint
            .as_ref()
            .is_some_and(|hint| !(1..=64).contains(&hint.len()))
        {
            return Err(invalid("agent model_hint must be 1..=64 bytes"));
        }
        Ok(())
    }
}

array_struct!(AgentMetadata {
    operator: PrincipalId,
    display_badge: AgentBadge,
    runtime_kind: RuntimeKind,
    capabilities_requested: SortedSet<Capability>
});

/// `BLAKE3("passband:v1:agent-metadata" || canonical_cbor(metadata))`.
#[must_use]
pub fn agent_metadata_digest(metadata: &AgentMetadata) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AGENT_METADATA_DOMAIN);
    hasher.update(&crate::canonical_cbor(metadata));
    *hasher.finalize().as_bytes()
}

/// `Human = [0]`, `Agent = [1, AgentMetadata]` (RFC 002 §2.5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalKind {
    Human,
    Agent(Box<AgentMetadata>),
}

impl<C> Encode<C> for PrincipalKind {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Human => {
                e.array(1)?;
                e.u8(0)?;
            },
            Self::Agent(metadata) => {
                e.array(2)?;
                e.u8(1)?;
                e.encode(metadata.as_ref())?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for PrincipalKind {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        match (d.array()?, d.u8()?) {
            (Some(1), 0) => Ok(Self::Human),
            (Some(2), 1) => Ok(Self::Agent(Box::new(d.decode()?))),
            _ => Err(minicbor::decode::Error::message("invalid PrincipalKind").at(p)),
        }
    }
}

tagged_enum!(KeyLogOp {
    Genesis { root_pubkeys: RootPubKeys, next_rotation_digest: ByteArray<32>, kind: PrincipalKind, created_at_ms: i64 } = 0,
    DeviceCertIssue { device_seq: u32, device_ed25519: ByteArray<32>, device_ml_dsa_65: Option<MlDsa65PublicKey>, expires_at_ms: i64 } = 1,
    DeviceCertRevoke { device_seq: u32, revoked_at_ms: i64 } = 2,
    RootRotate { new_root_pubkeys: RootPubKeys, next_rotation_digest: ByteArray<32>, rotated_at_ms: i64 } = 3
});

array_struct!(KeyLogEntry {
    log_seq: u64,
    prev_entry_hash: Option<ByteArray<32>>,
    op: KeyLogOp,
    signature: Signature
} => validate);

impl KeyLogEntry {
    /// `canonical_cbor([log_seq, prev_entry_hash, op])`.
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(self.log_seq, self.prev_entry_hash, &self.op)
    }

    /// The hash link and signing digest (RFC 002 §2.5.3).
    // r[related req-cry-11]
    #[must_use]
    pub fn entry_digest(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }

    /// `PrincipalId = BLAKE3("passband:v1:principal" || unsigned genesis)`.
    ///
    /// # Errors
    /// Returns a typed error unless this is a genesis entry.
    // r[related req-cry-11]
    pub fn principal_id(&self) -> Result<PrincipalId, DecodeError> {
        if !matches!(self.op, KeyLogOp::Genesis { .. }) {
            return Err(invalid("PrincipalId derives only from a Genesis entry"));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(PRINCIPAL_DOMAIN);
        hasher.update(&self.unsigned_cbor());
        Ok(PrincipalId(*hasher.finalize().as_bytes()))
    }

    /// Structural rules that need no other entry (RFC 002 §2.5.3).
    ///
    /// # Errors
    /// Returns a typed error when genesis placement, the hash-link presence,
    /// or the hybrid-only signature rule is violated.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let genesis = matches!(self.op, KeyLogOp::Genesis { .. });
        if genesis != (self.log_seq == 0) {
            return Err(invalid("Genesis must be exactly log_seq 0"));
        }
        if self.prev_entry_hash.is_none() != (self.log_seq == 0) {
            return Err(invalid("prev_entry_hash is null only at log_seq 0"));
        }
        if !self.signature.is_hybrid() {
            return Err(invalid("key-log entries require a hybrid signature"));
        }
        Ok(())
    }
}

impl SignedObject for KeyLogEntry {
    const CONTEXT: SignatureContext = SignatureContext::KeyLog;
    fn signing_digest(&self) -> [u8; 32] {
        self.entry_digest()
    }
}

/// A principal's whole hash-linked key log, genesis first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalKeyLog(Vec<KeyLogEntry>);

impl PrincipalKeyLog {
    /// # Errors
    /// Returns a typed error when the entries are empty, out of sequence, or
    /// not hash-linked to their predecessor.
    pub fn new(entries: Vec<KeyLogEntry>) -> Result<Self, DecodeError> {
        if entries.is_empty() {
            return Err(invalid("a key log starts with its Genesis entry"));
        }
        for (index, pair) in entries.windows(2).enumerate() {
            if pair[1].log_seq != pair[0].log_seq + 1 || pair[0].log_seq != index as u64 {
                return Err(invalid("key-log log_seq must be contiguous from 0"));
            }
            if pair[1].prev_entry_hash.map(<[u8; 32]>::from) != Some(pair[0].entry_digest()) {
                return Err(invalid(
                    "prev_entry_hash does not link to the previous entry",
                ));
            }
        }
        if entries[0].log_seq != 0 {
            return Err(invalid("a key log starts with its Genesis entry"));
        }
        Ok(Self(entries))
    }

    #[must_use]
    pub fn entries(&self) -> &[KeyLogEntry] {
        &self.0
    }

    #[must_use]
    pub fn principal_id(&self) -> PrincipalId {
        self.0[0]
            .principal_id()
            .expect("validated log starts with Genesis")
    }
}

impl<C> Encode<C> for PrincipalKeyLog {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.encode(&self.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for PrincipalKeyLog {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        Self::new(d.decode()?).map_err(DecodeError::into_minicbor)
    }
}

/// Returns `true` for a canonical handle (RFC 002 §2.5.6): `domain` or
/// `name@domain`, lowercase ASCII, internationalized labels as A-labels.
#[must_use]
pub fn is_canonical_handle(handle: &str) -> bool {
    match handle.split_once('@') {
        Some((name, domain)) => is_canonical_name(name) && is_canonical_domain(domain),
        None => is_canonical_domain(handle),
    }
}

fn is_canonical_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let inner = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&bytes.len())
        && bytes.first().is_some_and(inner)
        && bytes.last().is_some_and(inner)
        && bytes
            .iter()
            .all(|b| inner(b) || matches!(b, b'.' | b'_' | b'-'))
}

fn is_canonical_domain(domain: &str) -> bool {
    let ldh = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    domain.len() <= MAX_DOMAIN_LEN
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes.first().is_some_and(ldh)
                && bytes.last().is_some_and(ldh)
                && bytes.iter().all(|b| ldh(b) || *b == b'-')
        })
}

array_struct!(HandleClaim {
    principal: PrincipalId,
    claim_seq: u64,
    handles: Vec<String>,
    issued_at_ms: i64,
    signature: Signature
} => validate);

impl HandleClaim {
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.principal,
            self.claim_seq,
            &self.handles,
            self.issued_at_ms
        )
    }

    /// # Errors
    /// Returns a typed error for a non-canonical, unsorted, duplicate, or
    /// excess handle, or a non-hybrid signature.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.handles.len() > MAX_HANDLES {
            return Err(invalid("a HandleClaim lists at most 8 handles"));
        }
        if let Some(bad) = self.handles.iter().find(|h| !is_canonical_handle(h)) {
            return Err(DecodeError::Type {
                offset: 0,
                message: format!("non-canonical handle {bad:?}"),
            });
        }
        if self
            .handles
            .windows(2)
            .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(invalid("handles must be strictly ascending bytewise"));
        }
        if !self.signature.is_hybrid() {
            return Err(invalid("handle claims require a hybrid root signature"));
        }
        Ok(())
    }
}

impl SignedObject for HandleClaim {
    const CONTEXT: SignatureContext = SignatureContext::HandleClaim;
    // r[related req-cry-09]
    fn signing_digest(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }
}

array_struct!(OperatorAttestation {
    agent: PrincipalId,
    operator: PrincipalId,
    operator_device_seq: u32,
    metadata_digest: ByteArray<32>,
    issued_at_ms: i64,
    signature: Signature
});

impl OperatorAttestation {
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.agent,
            self.operator,
            self.operator_device_seq,
            self.metadata_digest,
            self.issued_at_ms
        )
    }
}

impl SignedObject for OperatorAttestation {
    const CONTEXT: SignatureContext = SignatureContext::OperatorAttestation;
    fn signing_digest(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }
}

array_struct!(GovernanceApproval {
    governance_node: NodeId,
    steward: PrincipalId,
    device_seq: u32,
    signature: Signature
});

impl SignedObject for GovernanceApproval {
    const CONTEXT: SignatureContext = SignatureContext::Governance;
    /// The approval signs the governance node's exact `NodeId` (RFC 002 §4).
    // r[related req-cry-05]
    fn signing_digest(&self) -> [u8; 32] {
        self.governance_node.0
    }
}

impl SignedObject for DelegationCert {
    const CONTEXT: SignatureContext = SignatureContext::DelegationCert;
    fn signing_digest(&self) -> [u8; 32] {
        self.compute_cert_id()
    }
}

impl SignedObject for DelegationRevoke {
    const CONTEXT: SignatureContext = SignatureContext::DelegationRevoke;
    fn signing_digest(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }
}

impl SignedObject for CapabilityGrant {
    const CONTEXT: SignatureContext = SignatureContext::CapabilityGrant;
    fn signing_digest(&self) -> [u8; 32] {
        self.compute_grant_id()
    }
}

tagged_enum!(SignedRecord {
    KeyLogEntry { principal: PrincipalId, entry: KeyLogEntry } = 0,
    HandleClaim { claim: HandleClaim } = 1,
    OperatorAttestation { attestation: OperatorAttestation } = 2,
    DelegationCert { cert: DelegationCert } = 3,
    DelegationRevoke { revoke: DelegationRevoke } = 4,
    CapabilityGrant { grant: CapabilityGrant } = 5,
    GovernanceApproval { approval: GovernanceApproval } = 6
});

impl SignedRecord {
    #[must_use]
    pub const fn context(&self) -> SignatureContext {
        match self {
            Self::KeyLogEntry { .. } => SignatureContext::KeyLog,
            Self::HandleClaim { .. } => SignatureContext::HandleClaim,
            Self::OperatorAttestation { .. } => SignatureContext::OperatorAttestation,
            Self::DelegationCert { .. } => SignatureContext::DelegationCert,
            Self::DelegationRevoke { .. } => SignatureContext::DelegationRevoke,
            Self::CapabilityGrant { .. } => SignatureContext::CapabilityGrant,
            Self::GovernanceApproval { .. } => SignatureContext::Governance,
        }
    }

    #[must_use]
    pub fn signing_message(&self) -> Vec<u8> {
        match self {
            Self::KeyLogEntry { entry, .. } => entry.signing_message(),
            Self::HandleClaim { claim } => claim.signing_message(),
            Self::OperatorAttestation { attestation } => attestation.signing_message(),
            Self::DelegationCert { cert } => cert.signing_message(),
            Self::DelegationRevoke { revoke } => revoke.signing_message(),
            Self::CapabilityGrant { grant } => grant.signing_message(),
            Self::GovernanceApproval { approval } => approval.signing_message(),
        }
    }

    /// The principal whose device signed this record (RFC 002 §2.5.2).
    ///
    /// The signer is per record type and is what a receiver authenticates a
    /// submitted record against: a connection may only append a record it signed.
    /// `KeyLogEntry` and `HandleClaim` are signed by root keys rather than by a
    /// delegated device, and an `OperatorAttestation` names its operator, so each
    /// returns the principal the corresponding context is checked for.
    #[must_use]
    pub const fn signer(&self) -> PrincipalId {
        match self {
            Self::KeyLogEntry { principal, .. } => *principal,
            Self::HandleClaim { claim } => claim.principal,
            Self::OperatorAttestation { attestation } => attestation.operator,
            Self::DelegationCert { cert } => cert.delegator,
            Self::DelegationRevoke { revoke } => revoke.delegator,
            Self::CapabilityGrant { grant } => grant.issued_by,
            Self::GovernanceApproval { approval } => approval.steward,
        }
    }
}
