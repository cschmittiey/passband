use std::fmt;

use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::wire_macros::{array_struct, expect_array, numeric_enum, type_error};
use crate::{
    Capability, NodeId, ProposalRefusal, SignedNamingOp, SpaceId, StreamCursor, SyncStatus,
    TopicId, WireNode,
};

array_struct!(DeviceCert {
    principal: crate::PrincipalId,
    device_seq: u32,
    device_ed25519: minicbor::bytes::ByteArray<32>,
    device_ml_dsa_65: Option<crate::MlDsa65PublicKey>,
    expires_at_ms: i64
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalCode {
    WholeTopic { topic_id: TopicId },
    StrandedReply { topic_id: TopicId, node_id: NodeId },
    DisconnectedRun,
    UnattachedReply { suggested_topic: Option<TopicId> },
    EmptyParentsOnNonEmptyTopic { topic_id: TopicId },
    TopLevelTopic { topic_id: TopicId },
    DuplicateSlug { slug: String },
    UnknownNode { node_id: NodeId },
    UnknownTopic { topic_id: TopicId },
    TopsSpanTopics,
    EmptyTops,
    ClockSkew { hub_now_ms: i64 },
    NonceReuse { existing: NodeId },
    PermissionDenied { capability: Capability },
    Proposal(ProposalRefusal),
    ParentlessRoot { node_id: NodeId },
}

impl RefusalCode {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::WholeTopic { .. } => "whole_topic",
            Self::StrandedReply { .. } => "stranded_reply",
            Self::DisconnectedRun => "disconnected_run",
            Self::UnattachedReply { .. } => "unattached_reply",
            Self::EmptyParentsOnNonEmptyTopic { .. } => "empty_parents_on_non_empty_topic",
            Self::TopLevelTopic { .. } => "top_level_topic",
            Self::DuplicateSlug { .. } => "duplicate_slug",
            Self::UnknownNode { .. } => "unknown_node",
            Self::UnknownTopic { .. } => "unknown_topic",
            Self::TopsSpanTopics => "tops_span_topics",
            Self::EmptyTops => "empty_tops",
            Self::ClockSkew { .. } => "clock_skew",
            Self::NonceReuse { .. } => "nonce_reuse",
            Self::PermissionDenied { .. } => "permission_denied",
            Self::Proposal(_) => "proposal",
            Self::ParentlessRoot { .. } => "parentless_root",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

macro_rules! refusal {
    ($($variant:ident $({ $($field:ident : $ty:ty),+ })? => $tag:literal),+ $(,)?) => {
        impl<C> Encode<C> for RefusalCode {
            fn encode<W: minicbor::encode::Write>(&self, e: &mut Encoder<W>, _ctx: &mut C) -> Result<(), minicbor::encode::Error<W::Error>> {
                match self {
                    $(Self::$variant $({ $($field),+ })? => {
                        e.array(refusal!(@len $($($field),+)?))?;
                        e.u8($tag)?;
                        $($(e.encode($field)?;)+)?
                    }),+
                    Self::Proposal(reason) => {
                        e.array(2)?;
                        e.u8(14)?;
                        e.encode(reason)?;
                    }
                }
                Ok(())
            }
        }
        impl<'b, C> Decode<'b, C> for RefusalCode {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                let p = d.position();
                let len = d.array()?;
                match d.u8()? {
                    $($tag => {
                        if len != Some(refusal!(@len $($($field),+)?)) {
                            return type_error("invalid RefusalCode length", d);
                        }
                        Ok(Self::$variant $({ $($field: d.decode()?),+ })?)
                    }),+
                    14 => {
                        if len != Some(2) { return type_error("invalid proposal refusal length", d); }
                        Ok(Self::Proposal(d.decode()?))
                    }
                    _ => Err(minicbor::decode::Error::message("unknown RefusalCode").at(p)),
                }
            }
        }
    };
    (@len $($field:ident),+) => { 1 + <[()]>::len(&[$(refusal!(@unit $field)),+]) as u64 };
    (@len) => { 1 };
    (@unit $field:ident) => { () };
}

refusal!(
    WholeTopic { topic_id: TopicId } => 0,
    StrandedReply { topic_id: TopicId, node_id: NodeId } => 1,
    DisconnectedRun => 2,
    UnattachedReply { suggested_topic: Option<TopicId> } => 3,
    EmptyParentsOnNonEmptyTopic { topic_id: TopicId } => 4,
    TopLevelTopic { topic_id: TopicId } => 5,
    DuplicateSlug { slug: String } => 6,
    UnknownNode { node_id: NodeId } => 7,
    UnknownTopic { topic_id: TopicId } => 8,
    TopsSpanTopics => 9,
    EmptyTops => 10,
    ClockSkew { hub_now_ms: i64 } => 11,
    NonceReuse { existing: NodeId } => 12,
    PermissionDenied { capability: Capability } => 13,
    ParentlessRoot { node_id: NodeId } => 15
);

array_struct!(HelloAck {
    server_time_ms: i64,
    deltas_available: Vec<crate::SpaceSyncStatus>
});
array_struct!(ResyncRequired {
    current_cursor: StreamCursor
});
array_struct!(HealPush {
    nodes: Vec<WireNode>,
    naming_ops: Vec<SignedNamingOp>
});
array_struct!(ImportSeed {
    nodes: Vec<WireNode>,
    naming_ops: Vec<SignedNamingOp>,
    key_logs: Vec<crate::PrincipalKeyLog>,
    records: Vec<crate::SignedRecord>,
    governance_nodes: Vec<WireNode>,
    blobs: Vec<(minicbor::bytes::ByteArray<32>, Vec<u8>)>
});

// Catching up on a live member session (RFC 003 §2.3.1). Tags 28-33; RFC 002
// §3.4.3 reserves 11-27 for MLS.

// `cursor` is `None` when the client has never synced the Space.
array_struct!(SyncRequest {
    space_id: SpaceId,
    cursor: Option<StreamCursor>
});
numeric_enum!(SyncPlan: u8 {
    UpToDate = 0,
    Deltas = 1,
    FrontierDiff = 2
});
// `Deltas` is followed by exactly `current.seq - cursor.seq` stream frames.
array_struct!(SyncReply {
    space_id: SpaceId,
    plan: SyncPlan,
    current: StreamCursor
});
array_struct!(FrontierRequest {
    space_id: SpaceId,
    leaves: Vec<(TopicId, NodeId)>
});
// One node of a Space's governance chain and the detached approvals for it.
array_struct!(GovernanceLink {
    node: WireNode,
    approvals: Vec<crate::GovernanceApproval>
});
// Followed by exactly one stream frame per entry of `seqs`, in that order.
array_struct!(FrontierReply {
    space_id: SpaceId,
    current: StreamCursor,
    seqs: Vec<u64>,
    missing_from_hub: Vec<NodeId>,
    governance: Vec<GovernanceLink>,
    merge_anchors: Vec<(NodeId, NodeId)>
});
array_struct!(KeyLogRequest {
    principal: crate::PrincipalId
});
// `log` is `None` when the Hub holds none for that principal.
array_struct!(KeyLogReply {
    principal: crate::PrincipalId,
    log: Option<crate::PrincipalKeyLog>
});

// The Hub's verdict on one accepted write (RFC 003 §2.3.2, REQ-SYN-09).
//
// One answer per write frame: a refused `Node`, `NamingOp` or `Record` is still
// answered by `Refusal`, an accepted one by this frame. `tag` says what was
// written. `target_id` is the `NodeId` of the node the Hub stored, the `op_id`
// (as a `NodeId`) of the naming op it applied, or `record_id` of the record it
// stored. `spaces` names every Space the write landed in, in ascending
// `SpaceId` order: the stream position it holds there (absent when the Hub took
// a naming op into hold for a decision, RFC 005 §8.4), and the governance head
// the Hub believed current when it wrote. `governance_head` is `None` before
// any head is recorded, which is the honest report for a Space whose genesis
// has not been stored.
numeric_enum!(WriteTag: u8 {
    Node = 0,
    NamingOp = 1,
    Record = 2
});
array_struct!(WrittenSpace {
    space_id: SpaceId,
    seq: Option<u64>,
    governance_head: Option<NodeId>
});
array_struct!(WriteVerdict {
    tag: WriteTag,
    target_id: NodeId,
    spaces: Vec<WrittenSpace>
});

impl WriteVerdict {
    /// A verdict on a write that landed in one Space.
    #[must_use]
    pub fn one(
        tag: WriteTag,
        target_id: NodeId,
        space_id: SpaceId,
        seq: Option<u64>,
        governance_head: Option<NodeId>,
    ) -> Self {
        Self {
            tag,
            target_id,
            spaces: vec![WrittenSpace {
                space_id,
                seq,
                governance_head,
            }],
        }
    }

    /// The place this write holds in `space`, when it landed there.
    #[must_use]
    pub fn at(&self, space: SpaceId) -> Option<&WrittenSpace> {
        self.spaces.iter().find(|place| place.space_id == space)
    }
}

/// Content address of a [`crate::SignedRecord`]: BLAKE3 over its canonical CBOR
/// bytes, signature included.
///
/// This is the digest a Hub's record index dedupes on, and the `target_id` a
/// [`WriteVerdict`] carries for `WriteTag::Record`.
#[must_use]
pub fn record_id(record: &crate::SignedRecord) -> NodeId {
    NodeId(crate::blake3_hash(&crate::canonical_cbor(record)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hello {
    Authenticated {
        space_cursors: Vec<(SpaceId, StreamCursor)>,
        device_cert: Box<DeviceCert>,
        hub_nonce: [u8; 32],
        possession_signature: crate::Signature,
        tls_exporter: Option<Vec<u8>>,
    },
    Guest {
        space_cursors: Vec<(SpaceId, StreamCursor)>,
    },
}

impl<C> Encode<C> for Hello {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        match self {
            Self::Authenticated {
                space_cursors,
                device_cert,
                hub_nonce,
                possession_signature,
                tls_exporter,
            } => {
                e.array(6)?;
                e.u8(0)?;
                e.encode(space_cursors)?;
                e.encode(device_cert)?;
                e.bytes(hub_nonce)?;
                e.encode(possession_signature)?;
                e.encode(tls_exporter)?;
            },
            Self::Guest { space_cursors } => {
                e.array(2)?;
                e.u8(1)?;
                e.encode(space_cursors)?;
            },
        }
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for Hello {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        let len = d.array()?;
        match (len, d.u8()?) {
            (Some(6), 0) => Ok(Self::Authenticated {
                space_cursors: d.decode()?,
                device_cert: d.decode()?,
                hub_nonce: d.decode::<minicbor::bytes::ByteArray<32>>()?.into(),
                possession_signature: d.decode()?,
                tls_exporter: d.decode()?,
            }),
            (Some(2), 1) => Ok(Self::Guest {
                space_cursors: d.decode()?,
            }),
            _ => type_error("invalid Hello shape", d),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello(Hello),
    HelloAck(HelloAck),
    Node(WireNode),
    ResyncRequired(ResyncRequired),
    SyncStatus(SyncStatus),
    HealPush(HealPush),
    ImportSeed(ImportSeed),
    GuestStreamShed(crate::GuestStreamShed),
    NamingOp(SignedNamingOp),
    Refusal(RefusalCode),
    /// Identity, delegation, capability, and governance-approval records
    /// sequenced into a Space stream (RFC 002 §2.5.4, §2.5.8).
    Record(crate::SignedRecord),
    SyncRequest(SyncRequest),
    SyncReply(SyncReply),
    FrontierRequest(FrontierRequest),
    FrontierReply(FrontierReply),
    KeyLogRequest(KeyLogRequest),
    KeyLogReply(KeyLogReply),
    /// The Hub's verdict on one write, naming its governance head (RFC 003
    /// §2.3.2, `REQ-SYN-09`).
    WriteVerdict(WriteVerdict),
}

macro_rules! frame {
    ($($variant:ident = $tag:literal),+ $(,)?) => {
        impl<C> Encode<C> for Frame {
            fn encode<W: minicbor::encode::Write>(&self, e: &mut Encoder<W>, _ctx: &mut C) -> Result<(), minicbor::encode::Error<W::Error>> {
                e.array(2)?;
                match self { $(Self::$variant(value) => { e.u8($tag)?; e.encode(value)?; }),+ }
                Ok(())
            }
        }
        impl<'b, C> Decode<'b, C> for Frame {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                expect_array(d, 2)?;
                match d.u8()? {
                    $($tag => Ok(Self::$variant(d.decode()?)),)+
                    _ => type_error("unknown Frame tag", d),
                }
            }
        }
    };
}

frame!(
    Hello = 0,
    HelloAck = 1,
    Node = 2,
    ResyncRequired = 3,
    SyncStatus = 4,
    HealPush = 5,
    ImportSeed = 6,
    GuestStreamShed = 7,
    NamingOp = 8,
    Refusal = 9,
    Record = 10,
    SyncRequest = 28,
    SyncReply = 29,
    FrontierRequest = 30,
    FrontierReply = 31,
    KeyLogRequest = 32,
    KeyLogReply = 33,
    WriteVerdict = 34
);

// r[impl req-wire-01]
#[must_use]
pub fn frame_encode(frame: &Frame) -> Vec<u8> {
    let cbor = crate::canonical_cbor(frame);
    let len = u32::try_from(cbor.len()).expect("frame fits u32");
    let mut out = Vec::with_capacity(4 + cbor.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&cbor);
    out
}

/// Decodes one complete length-prefixed frame and enforces the pre-body cap.
pub fn frame_decode(input: &[u8]) -> Result<Frame, crate::DecodeError> {
    if input.len() < 4 {
        return Err(crate::DecodeError::Type {
            offset: 0,
            message: "truncated frame length".into(),
        });
    }
    let announced = usize::try_from(u32::from_be_bytes(input[..4].try_into().expect("prefix")))
        .unwrap_or(usize::MAX);
    // Checked against the prefix alone, before any body byte is looked at.
    if announced > crate::MAX_FRAME_BYTES {
        return Err(crate::DecodeError::FrameTooLarge(announced));
    }
    let actual = input.len() - 4;
    if actual != announced {
        return Err(crate::DecodeError::FrameLengthMismatch { announced, actual });
    }
    crate::canonical_decode(&input[4..])
}

#[must_use]
pub fn debug_frame(frame: &Frame) -> String {
    match frame {
        Frame::Node(node) => crate::debug_node(&node.envelope),
        other => format!("{other:?}"),
    }
}
