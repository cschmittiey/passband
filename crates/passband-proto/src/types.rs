use std::collections::BTreeMap;

use minicbor::bytes::ByteArray;
use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::identity::SortedSet;
use crate::ids::{DelegationId, GrantId, NodeId, PrincipalId, SpaceId, TopicId};
use crate::wire_macros::{
    array_struct, cbor_array, expect_array, numeric_enum, tagged_enum, type_error,
};
use crate::{Signature, WireNode};

numeric_enum!(SpaceVisibility: u8 { E2eePrivate = 0, UnlistedAuthGated = 1, PublicSigned = 2 });
numeric_enum!(LabelSeverity: u8 { Inform = 0, Warn = 1, Blur = 2, Collapse = 3, Hide = 4 });
numeric_enum!(ProposalRefusal: u8 {
    AlreadyApproved = 0, AlreadyDismissed = 1, Expired = 2, GraphStale = 3, SelfApproval = 4
});
numeric_enum!(Capability: u16 {
    Post = 0, React = 1, NameTopic = 2, MoveRun = 3, RenameTopic = 4,
    UnnameTopic = 5, Crystallize = 6, ApplyLabel = 7, Moderate = 8,
    UpdatePrompt = 9, Propose = 10, DecideProposals = 11, Speak = 12,
    Video = 13, ScreenShare = 14, Invite = 15, ManageCapabilities = 16
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum LensKind {
    #[default]
    Stream,
    TopicStream,
    Board,
    Custom([u8; 32]),
}

impl LensKind {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::TopicStream => "topic_stream",
            Self::Board => "board",
            Self::Custom(_) => "custom",
        }
    }
}

impl std::fmt::Display for LensKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<C> Encode<C> for LensKind {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Stream => {
                e.array(1)?;
                e.u8(0)?;
            },
            Self::TopicStream => {
                e.array(1)?;
                e.u8(1)?;
            },
            Self::Board => {
                e.array(1)?;
                e.u8(2)?;
            },
            Self::Custom(id) => {
                e.array(2)?;
                e.u8(3)?;
                e.bytes(id)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for LensKind {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d.array()?;
        match (len, d.u8()?) {
            (Some(1), 0) => Ok(Self::Stream),
            (Some(1), 1) => Ok(Self::TopicStream),
            (Some(1), 2) => Ok(Self::Board),
            (Some(2), 3) => Ok(Self::Custom(d.decode::<ByteArray<32>>()?.into())),
            _ => type_error("invalid LensKind", d),
        }
    }
}

pub const MAX_BASIS_POINTS: u16 = 10_000;

array_struct!(StickerPlacement {
    x_bp: u16,
    y_bp: u16,
    scale_bp: u16,
    rot_deg: i16
} => validate);

impl StickerPlacement {
    /// Basis points are `0..=10_000` relative to the target bubble (RFC 004 §4.4).
    ///
    /// # Errors
    /// Returns a typed error when any basis-point field exceeds 10 000.
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if [self.x_bp, self.y_bp, self.scale_bp]
            .into_iter()
            .any(|v| v > MAX_BASIS_POINTS)
        {
            return Err(crate::DecodeError::Type {
                offset: 0,
                message: "sticker basis points exceed 10000".into(),
            });
        }
        Ok(())
    }
}

tagged_enum!(EmoteRef {
    Unicode { value: String } = 0,
    Custom { shortcode: String, blob_hash: ByteArray<32>, thumbhash: ByteArray<25>, alt_text: String } = 1
});

impl EmoteRef {
    #[must_use]
    pub fn custom(
        shortcode: String,
        blob_hash: [u8; 32],
        thumbhash: [u8; 25],
        alt_text: String,
    ) -> Self {
        Self::Custom {
            shortcode,
            blob_hash: ByteArray::from(blob_hash),
            thumbhash: ByteArray::from(thumbhash),
            alt_text,
        }
    }
}

array_struct!(ReactionPayload { emote_ref: EmoteRef, placement: Option<StickerPlacement>, remove: bool });
array_struct!(VotePayload { choices: Vec<u16>, abstain: bool });
array_struct!(RedactPayload { reason: Option<String> });
array_struct!(PartialQuote {
    target: NodeId,
    start_utf8: u32,
    end_utf8: u32
});
array_struct!(BlobRef {
    blob_hash: ByteArray<32>, mime: String, width: u32, height: u32,
    thumbhash: ByteArray<25>, alt_text: String
});
array_struct!(CrossPostRef {
    source_space_id: SpaceId,
    source_node_id: NodeId,
    source_hub_hint: Option<String>,
    embedded_snapshot: Option<WireNode>
});

array_struct!(MessagePayload {
    body: String,
    quotes: Vec<PartialQuote>,
    cross_posts: Vec<CrossPostRef>,
    attachments: Vec<BlobRef>,
    emote_refs: Vec<EmoteRef>
});
array_struct!(PostPayload {
    body: String,
    quotes: Vec<PartialQuote>,
    cross_posts: Vec<CrossPostRef>,
    attachments: Vec<BlobRef>,
    emote_refs: Vec<EmoteRef>,
    title: String,
    tags: Vec<String>,
    summary: Option<String>,
    source_commits: Vec<NodeId>
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditPayload {
    Message(MessagePayload),
    Post(PostPayload),
}

impl<C> Encode<C> for EditPayload {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(2)?;
        match self {
            Self::Message(value) => {
                e.u8(0)?;
                e.encode(value)?;
            },
            Self::Post(value) => {
                e.u8(1)?;
                e.encode(value)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for EditPayload {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        expect_array(d, 2)?;
        match d.u8()? {
            0 => Ok(Self::Message(d.decode()?)),
            1 => Ok(Self::Post(d.decode()?)),
            _ => type_error("unknown EditPayload", d),
        }
    }
}

tagged_enum!(LabelTarget {
    Node { id: NodeId } = 0,
    Principal { id: PrincipalId } = 1,
    Space { id: SpaceId } = 2,
    Domain { value: String } = 3
});

/// Opaque canonical-CBOR moderation operation while RFC 005 OQ-AGT-2 is open.
/// This prevents the wire crate from inventing moderation semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModerationOp(pub Vec<u8>);

impl<C> Encode<C> for ModerationOp {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        minicbor::encode::Write::write_all(e.writer_mut(), &self.0)
            .map_err(minicbor::encode::Error::write)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for ModerationOp {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let start = d.position();
        d.skip()?;
        Ok(Self(d.input()[start..d.position()].to_vec()))
    }
}

tagged_enum!(ProposedAction {
    NameTopic { tops: Vec<NodeId>, slug: String, default_lens: LensKind } = 0,
    MoveRun { tops: Vec<NodeId>, dest_topic: TopicId } = 1,
    RenameTopic { topic_id: TopicId, slug: String } = 2,
    UnnameTopic { topic_id: TopicId } = 3,
    CrystallizeToBoard { source_nodes: Vec<NodeId>, dest_board: TopicId, title: String, tags: Vec<String>, draft_markdown: String } = 4,
    ApplyLabel { target: LabelTarget, code: String, severity: LabelSeverity, reason: String } = 5,
    Moderate { target: NodeId, op: ModerationOp, reason: String } = 6,
    UpdateTopicPrompt { topic_id: TopicId, new_prompt: String } = 7,
    KnockToJoin { invite_note: Option<String> } = 8,
    Advisory { title: String, details_markdown: String, assignees: Vec<PrincipalId> } = 9,
    Poll { question: String, options: Vec<String>, multi_select: bool, allow_change_until_close: bool, closes_at_ms: i64 } = 10
});

numeric_enum!(ProposedActionKind: u8 {
    NameTopic = 0, MoveRun = 1, RenameTopic = 2, UnnameTopic = 3, CrystallizeToBoard = 4,
    ApplyLabel = 5, Moderate = 6, UpdateTopicPrompt = 7, KnockToJoin = 8, Advisory = 9, Poll = 10
});

impl ProposedAction {
    /// The variant tag a `DelegatedAction::Propose` authorizes (RFC 002 §2.5.5).
    #[must_use]
    pub const fn kind(&self) -> ProposedActionKind {
        match self {
            Self::NameTopic { .. } => ProposedActionKind::NameTopic,
            Self::MoveRun { .. } => ProposedActionKind::MoveRun,
            Self::RenameTopic { .. } => ProposedActionKind::RenameTopic,
            Self::UnnameTopic { .. } => ProposedActionKind::UnnameTopic,
            Self::CrystallizeToBoard { .. } => ProposedActionKind::CrystallizeToBoard,
            Self::ApplyLabel { .. } => ProposedActionKind::ApplyLabel,
            Self::Moderate { .. } => ProposedActionKind::Moderate,
            Self::UpdateTopicPrompt { .. } => ProposedActionKind::UpdateTopicPrompt,
            Self::KnockToJoin { .. } => ProposedActionKind::KnockToJoin,
            Self::Advisory { .. } => ProposedActionKind::Advisory,
            Self::Poll { .. } => ProposedActionKind::Poll,
        }
    }
}

/// What a `DelegationCert` permits: a *kind* of proposal, never one instance
/// and never a further delegation (RFC 002 §2.5.5). `[0, action_kind]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DelegatedAction {
    Propose { action_kind: ProposedActionKind },
}

impl DelegatedAction {
    #[must_use]
    pub fn covers(&self, action: &ProposedAction) -> bool {
        match self {
            Self::Propose { action_kind } => *action_kind == action.kind(),
        }
    }
}

impl<C> Encode<C> for DelegatedAction {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Propose { action_kind } => {
                e.array(2)?;
                e.u8(0)?;
                e.encode(action_kind)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for DelegatedAction {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        match (d.array()?, d.u8()?) {
            (Some(2), 0) => Ok(Self::Propose {
                action_kind: d.decode()?,
            }),
            _ => Err(minicbor::decode::Error::message("unknown DelegatedAction").at(p)),
        }
    }
}

array_struct!(DelegationRef {
    cert_id: DelegationId,
    delegator: PrincipalId
});
array_struct!(ProposalPayload {
    target_space: SpaceId,
    summary: String,
    action: ProposedAction,
    on_behalf_of: Option<DelegationRef>,
    expires_at_ms: Option<i64>
});

pub type ProposalId = NodeId;

tagged_enum!(Decision {
    Approve = 0,
    Dismiss = 1,
    Enacted { note: Option<String> } = 2
});
array_struct!(ProposalDecision { proposal: NodeId, decision: Decision, plan_digest: ByteArray<32> });
array_struct!(CrystallizePayload { source_nodes: Vec<NodeId>, post: NodeId });
/// Which gaps a [`TopicRhythm`] block measures (RFC 001 §4.1).
///
/// `[0]` is every gap the topic has; `[1, n]` is the last `n` gaps. On the wire so
/// a reader can interpret the numbers instead of guessing. A wrong arity or an
/// unknown tag is a decode error, never a silent default (`REQ-RDR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RhythmWindow {
    /// Every gap the topic has.
    AllGaps,
    /// The last `n` gaps.
    LastN(u32),
}

impl<C> Encode<C> for RhythmWindow {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::AllGaps => {
                e.array(1)?;
                e.u8(0)?;
            },
            Self::LastN(n) => {
                e.array(2)?;
                e.u8(1)?;
                e.u32(*n)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for RhythmWindow {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        let len = d.array()?;
        match (len, d.u8()?) {
            (Some(1), 0) => Ok(Self::AllGaps),
            (Some(2), 1) => Ok(Self::LastN(d.u32()?)),
            _ => type_error("invalid RhythmWindow shape", d).map_err(|e| e.at(p)),
        }
    }
}

/// What clock a [`TopicRhythm`] block was measured on (RFC 001 §4.1).
///
/// `[0]` is hub-sequenced receipt time; `[1]` is `min(authored_at_ms, receipt)`.
/// Hubs SHOULD prefer `[1]`, because `authored_at_ms` is client-asserted and a
/// skewed or malicious clock could otherwise keep a topic looking alive. A
/// verifier that cannot see receipt times — a Tier 1 reader — cannot recompute the
/// block and MUST treat it as advisory (`REQ-RDR-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RhythmBasis {
    /// Hub-sequenced receipt time.
    HubReceipt,
    /// `min(authored_at_ms, receipt)`.
    AuthorClamped,
}

impl<C> Encode<C> for RhythmBasis {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(1)?;
        e.u8(match self {
            Self::HubReceipt => 0,
            Self::AuthorClamped => 1,
        })?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for RhythmBasis {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let p = d.position();
        expect_array(d, 1)?;
        match d.u8()? {
            0 => Ok(Self::HubReceipt),
            1 => Ok(Self::AuthorClamped),
            _ => type_error("unknown RhythmBasis tag", d).map_err(|e| e.at(p)),
        }
    }
}

array_struct!(TopicRhythm {
    last_authored_ms: i64,
    median_gap_ms: i64,
    gap_count: u32,
    log_gap_histogram: Option<Vec<(u8, u32)>>,
    window: RhythmWindow,
    basis: RhythmBasis
});

pub const MIN_EVIDENCE_GAPS: u32 = 5;
pub const LOG_GAP_BASE_MS: u64 = 1_000;
pub const LOG_GAP_BUCKET_COUNT: u8 = 60;
pub const LOG_GAP_OVERFLOW_BUCKET: u8 = 59;
pub const LOG_GAP_RATIO_NUMERATOR: u16 = 5;
pub const LOG_GAP_RATIO_DENOMINATOR: u16 = 4;

#[must_use]
pub fn log_gap_bucket(gap_ms: u64) -> u8 {
    let mut upper = LOG_GAP_BASE_MS;
    for bucket in 0..LOG_GAP_OVERFLOW_BUCKET {
        if gap_ms < upper {
            return bucket;
        }
        upper = upper.saturating_mul(u64::from(LOG_GAP_RATIO_NUMERATOR))
            / u64::from(LOG_GAP_RATIO_DENOMINATOR);
    }
    LOG_GAP_OVERFLOW_BUCKET
}

array_struct!(Topic {
    topic_id: TopicId,
    slug: String,
    default_lens: LensKind,
    origins: SortedSet<NodeId>,
    leaves: SortedSet<NodeId>,
    original_origin: NodeId
});
array_struct!(MoveEntry {
    run_root: NodeId,
    from_topic: TopicId,
    to_topic: TopicId,
    from_seat: Option<NodeId>,
    to_seat: Option<NodeId>,
    node_ids: Vec<NodeId>,
    actor: PrincipalId,
    moved_at_ms: i64
});
array_struct!(Layer2State {
    topics: BTreeMap<TopicId, Topic>,
    merge_homes: BTreeMap<NodeId, NodeId>,
    move_ledger: Vec<MoveEntry>
});

array_struct!(StreamCursor {
    epoch: u64,
    seq: u64
});
array_struct!(SpaceSyncStatus {
    space_id: SpaceId,
    hub_cursor: StreamCursor,
    deltas_available: bool
});
array_struct!(SyncStatus { spaces: Vec<SpaceSyncStatus> });
array_struct!(GuestStreamShed { retry_after_s: u32 });

array_struct!(SignedNamingOp {
    op_id: ByteArray<32>,
    space_id: SpaceId,
    actor: PrincipalId,
    device_seq: u32,
    prev_op_id: Option<ByteArray<32>>,
    authored_at_ms: i64,
    op: NamingOpKind,
    proposal_ref: Option<NodeId>,
    signature: Signature
} => validate);

tagged_enum!(NamingOpKind {
    CreateTopic { topic_id: TopicId, root: NodeId, slug: String, default_lens: LensKind } = 0,
    Name { topic_id: TopicId, tops: Vec<NodeId>, slug: String, default_lens: LensKind } = 1,
    Move { tops: Vec<NodeId>, dest_topic: TopicId } = 2,
    Rename { topic_id: TopicId, slug: String } = 3,
    Unname { topic_id: TopicId } = 4
});

impl SignedNamingOp {
    #[must_use]
    /// Canonical signed record carried by every mutating Layer 2 operation.
    // r[impl req-dag-13]
    pub fn compute_op_id(&self) -> [u8; 32] {
        let unsigned = UnsignedNamingOp {
            space_id: self.space_id,
            actor: self.actor,
            device_seq: self.device_seq,
            prev_op_id: self.prev_op_id,
            authored_at_ms: self.authored_at_ms,
            op: &self.op,
            proposal_ref: self.proposal_ref,
        };
        crate::blake3_hash(&crate::canonical_cbor(&unsigned))
    }

    /// Checks `op_id` against the signature-absent content and the UUIDv7
    /// rule for actor-chosen topic ids. Runs on every decode.
    ///
    /// # Errors
    /// Returns a typed error on an `op_id` mismatch or a non-v7 `topic_id`.
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if self.op_id.as_slice() != self.compute_op_id() {
            return Err(crate::DecodeError::Type {
                offset: 0,
                message: "SignedNamingOp op_id mismatch".into(),
            });
        }
        match self.op {
            NamingOpKind::CreateTopic { topic_id, .. } | NamingOpKind::Name { topic_id, .. }
                if !topic_id.is_v7() =>
            {
                Err(crate::DecodeError::Type {
                    offset: 0,
                    message: "naming topic_id must be UUIDv7".into(),
                })
            },
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnsignedNamingOp<'a> {
    space_id: SpaceId,
    actor: PrincipalId,
    device_seq: u32,
    prev_op_id: Option<ByteArray<32>>,
    authored_at_ms: i64,
    op: &'a NamingOpKind,
    proposal_ref: Option<NodeId>,
}

impl<C> Encode<C> for UnsignedNamingOp<'_> {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.array(7)?;
        e.encode(self.space_id)?;
        e.encode(self.actor)?;
        e.u32(self.device_seq)?;
        e.encode(self.prev_op_id)?;
        e.i64(self.authored_at_ms)?;
        e.encode(self.op)?;
        e.encode(self.proposal_ref)?;
        Ok(())
    }
}

tagged_enum!(CapabilityScope {
    Space { id: SpaceId } = 0,
    Topic { space_id: SpaceId, topic_id: TopicId } = 1
});
array_struct!(CapabilityGrant {
    grant_id: GrantId,
    subject: PrincipalId,
    scope: CapabilityScope,
    capabilities: SortedSet<Capability>,
    issued_by: PrincipalId,
    issuer_device_seq: u32,
    issued_at_ms: i64,
    expires_at_ms: Option<i64>,
    signature: Signature
} => validate);

impl CapabilityGrant {
    /// `canonical_cbor(unsigned(grant))`: without `grant_id` and `signature`.
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.subject,
            &self.scope,
            &self.capabilities,
            self.issued_by,
            self.issuer_device_seq,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    /// `grant_id = BLAKE3(unsigned)` (RFC 002 §2.5.2, §2.5.5).
    #[must_use]
    pub fn compute_grant_id(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }

    /// Runs on every decode.
    ///
    /// # Errors
    /// Returns a typed error on a `grant_id` mismatch or an expiry that is
    /// not after issuance.
    // r[impl req-cry-13]
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if self.grant_id.0 != self.compute_grant_id() {
            return Err(type_err("CapabilityGrant grant_id mismatch"));
        }
        if self
            .expires_at_ms
            .is_some_and(|expires| expires <= self.issued_at_ms)
        {
            return Err(type_err("CapabilityGrant expires before it is issued"));
        }
        Ok(())
    }
}

array_struct!(DelegationCert {
    cert_id: DelegationId,
    delegator: PrincipalId,
    delegator_device_seq: u32,
    delegate: PrincipalId,
    space_scope: Option<SpaceId>,
    allowed_actions: SortedSet<DelegatedAction>,
    issued_at_ms: i64,
    expires_at_ms: i64,
    delegator_signature: Signature
} => validate);

impl DelegationCert {
    /// `canonical_cbor(unsigned(cert))`: without `cert_id` and the signature.
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.delegator,
            self.delegator_device_seq,
            self.delegate,
            self.space_scope,
            &self.allowed_actions,
            self.issued_at_ms,
            self.expires_at_ms
        )
    }

    /// `cert_id = BLAKE3(unsigned)` (RFC 002 §2.5.2, §2.5.5).
    #[must_use]
    pub fn compute_cert_id(&self) -> [u8; 32] {
        crate::blake3_hash(&self.unsigned_cbor())
    }

    /// Runs on every decode.
    ///
    /// # Errors
    /// Returns a typed error on a `cert_id` mismatch, a self-delegation, an
    /// empty allow-list, or an expiry that is not after issuance.
    // r[impl req-cry-13]
    pub fn validate(&self) -> Result<(), crate::DecodeError> {
        if self.cert_id.0 != self.compute_cert_id() {
            return Err(type_err("DelegationCert cert_id mismatch"));
        }
        if self.delegator == self.delegate {
            return Err(type_err("a principal cannot delegate to itself"));
        }
        if self.allowed_actions.is_empty() {
            return Err(type_err("DelegationCert allows no action"));
        }
        if self.expires_at_ms <= self.issued_at_ms {
            return Err(type_err("DelegationCert expires before it is issued"));
        }
        Ok(())
    }
}

array_struct!(DelegationRevoke {
    cert_id: DelegationId,
    delegator: PrincipalId,
    delegator_device_seq: u32,
    revoked_at_ms: i64,
    signature: Signature
});

impl DelegationRevoke {
    /// `canonical_cbor(unsigned(revoke))`: without the signature.
    #[must_use]
    pub fn unsigned_cbor(&self) -> Vec<u8> {
        cbor_array!(
            self.cert_id,
            self.delegator,
            self.delegator_device_seq,
            self.revoked_at_ms
        )
    }
}

fn type_err(message: &str) -> crate::DecodeError {
    crate::DecodeError::Type {
        offset: 0,
        message: message.to_owned(),
    }
}

tagged_enum!(SystemEventPayload {
    Joined { principal: PrincipalId } = 0,
    Left { principal: PrincipalId } = 1,
    Kicked { principal: PrincipalId, reason: Option<String> } = 2,
    Banned { principal: PrincipalId, reason: Option<String> } = 3,
    Muted { principal: PrincipalId, reason: Option<String> } = 4,
    CapabilityChanged { grant_id: GrantId } = 5,
    ModRemoved { target: NodeId, reason: String } = 6,
    HistoryRequested { recipient: PrincipalId } = 7,
    VoiceStarted { topic_id: TopicId } = 8,
    VoiceEnded { topic_id: TopicId } = 9,
    TopicEvent { topic_id: TopicId, summary: String } = 10
});

array_struct!(GovernancePayload {
    visibility: SpaceVisibility,
    steward_threshold: u8,
    stewards: Vec<PrincipalId>,
    active_hubs: Vec<String>,
    mirror_hubs: Vec<String>,
    forked_from: Option<(SpaceId, NodeId)>
});

/// Whether a governance head's `active_hubs` names `hub_url` as an Active Hub
/// for the Space (RFC 003 §1.3, `REQ-SYN-09`).
///
/// Both the Hub's own fence (`passband_hub::governance::GovernanceHead::names`)
/// and the client's write-acknowledgement fence
/// (`passband_core::GovernanceState::accepts_ack`) decide this the same way, so
/// the rule lives here once. Compared after trimming a single trailing `/`,
/// because operators write both `https://hub.example` and
/// `https://hub.example/` and a failover is not an excuse to match on string
/// luck. The comparison stays exact otherwise: no scheme, case, port, or path
/// normalization.
#[must_use]
pub fn names_active_hub(active_hubs: &[String], hub_url: &str) -> bool {
    let want = hub_url.strip_suffix('/').unwrap_or(hub_url);
    active_hubs
        .iter()
        .any(|candidate| candidate.strip_suffix('/').unwrap_or(candidate) == want)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodePayload {
    Message(MessagePayload),
    Post(PostPayload),
    Edit(EditPayload),
    Redact(RedactPayload),
    Reaction(ReactionPayload),
    Proposal(ProposalPayload),
    Governance(GovernancePayload),
    Crystallize(CrystallizePayload),
    ProposalDecision(ProposalDecision),
    Vote(VotePayload),
    SystemEvent(SystemEventPayload),
}

macro_rules! node_payload {
    ($($variant:ident = $tag:literal),+ $(,)?) => {
        impl NodePayload {
            #[must_use]
            pub const fn kind(&self) -> crate::NodeKind {
                match self { $(Self::$variant(_) => crate::NodeKind::$variant),+ }
            }
        }
        impl<C> Encode<C> for NodePayload {
            fn encode<W: minicbor::encode::Write>(&self, e: &mut Encoder<W>, _ctx: &mut C) -> Result<(), minicbor::encode::Error<W::Error>> {
                e.array(2)?;
                match self { $(Self::$variant(value) => { e.u8($tag)?; e.encode(value)?; }),+ }
                Ok(())
            }
        }
        impl<'b, C> Decode<'b, C> for NodePayload {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                expect_array(d, 2)?;
                match d.u8()? {
                    $($tag => Ok(Self::$variant(d.decode()?)),)+
                    _ => type_error("unknown NodePayload tag", d),
                }
            }
        }
    };
}

node_payload!(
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
    SystemEvent = 10
);

/// Builds a `SystemEvent` node through exactly the same path as a `Message`.
///
/// It is a normal Layer 1 node with real `parents` and a real `NodeId`, never
/// a synthetic UI-only row. Ownership, reply, and carve participation are
/// enforced by `passband-dag` (M1-02), so this is a related reference only.
///
/// # Errors
/// Same as [`wire_node`].
// r[related req-dag-14]
pub fn system_event_node(
    envelope: crate::Node,
    payload: SystemEventPayload,
) -> Result<WireNode, crate::DecodeError> {
    wire_node(envelope, &NodePayload::SystemEvent(payload))
}

/// Encodes a payload and binds it to the envelope's content commitment.
///
/// # Errors
/// Returns [`crate::DecodeError::KindMismatch`] when the envelope and payload
/// kinds differ, or the envelope's own validation error.
pub fn wire_node(
    mut envelope: crate::Node,
    payload: &NodePayload,
) -> Result<WireNode, crate::DecodeError> {
    if envelope.kind != payload.kind() {
        return Err(crate::DecodeError::KindMismatch {
            envelope: envelope.kind,
            payload: payload.kind(),
        });
    }
    let bytes = crate::canonical_cbor(payload);
    envelope.payload_digest = crate::payload_digest(&bytes);
    envelope.payload_len =
        u32::try_from(bytes.len()).map_err(|_| crate::DecodeError::NodeTooLarge(bytes.len()))?;
    envelope.validate()?;
    Ok(WireNode {
        envelope,
        payload: Some(bytes),
    })
}
