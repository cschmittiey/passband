use std::fmt;

use minicbor::{Decode, Decoder, Encode, Encoder};

use crate::wire_macros::{array_struct, expect_array, type_error};
use crate::{
    Capability, CapabilityGrant, NodeId, ProposalRefusal, SignedNamingOp, SpaceId, StreamCursor,
    SyncStatus, TopicId, WireNode,
};

array_struct!(DeviceCert {
    principal: crate::PrincipalId,
    device_seq: u32,
    device_ed25519: minicbor::bytes::ByteArray<32>,
    device_ml_dsa_65: Option<Vec<u8>>,
    expires_at_ms: i64
});

/// Opaque signed key-log entry bytes; M1-04 owns key-log semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLogEntryBytes(pub Vec<u8>);

impl<C> Encode<C> for KeyLogEntryBytes {
    fn encode<W: minicbor::encode::Write>(
        &self,
        e: &mut Encoder<W>,
        _ctx: &mut C,
    ) -> Result<(), minicbor::encode::Error<W::Error>> {
        e.bytes(&self.0)?;
        Ok(())
    }
}

impl<'b, C> Decode<'b, C> for KeyLogEntryBytes {
    fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
        Ok(Self(d.bytes()?.to_vec()))
    }
}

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
    PermissionDenied { capability: Capability } => 13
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
    key_logs: Vec<KeyLogEntryBytes>,
    capability_grants: Vec<CapabilityGrant>,
    governance_nodes: Vec<WireNode>,
    blobs: Vec<(minicbor::bytes::ByteArray<32>, Vec<u8>)>
});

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
    Refusal = 9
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
