#![cfg(test)]

use minicbor::bytes::ByteArray;
use passband_proto::*;

pub const ROOT_MESSAGE: &str = "node-root-message";
pub const MERGE_MESSAGE: &str = "node-merge-message";
pub const POST_SOURCE_COMMITS: &str = "node-post-source-commits";
pub const POST_CROSS_POSTS: &str = "node-post-cross-posts";
pub const EDIT: &str = "node-edit";
pub const REDACT: &str = "node-redact";
pub const REACTION: &str = "node-reaction";
pub const PROPOSAL: &str = "node-proposal";
pub const GOVERNANCE: &str = "node-governance";
pub const CRYSTALLIZE: &str = "node-crystallize";
pub const PROPOSAL_DECISION: &str = "node-proposal-decision";
pub const VOTE: &str = "node-vote";
pub const SYSTEM_EVENT: &str = "node-system-event";
pub const PURGED: &str = "wire-purged";
pub const HYBRID_SIGNED: &str = "node-root-message-hybrid-sig";

/// Root Message signed with the hybrid Ed25519 + ML-DSA-65 slot.
pub fn hybrid_signed() -> WireNode {
    let mut wire = wire(NodeKind::Message, 15);
    wire.envelope.signature = Signature::Hybrid {
        ed25519: [0x15; 64],
        ml_dsa_65: (0..ML_DSA_65_SIGNATURE_LEN)
            .map(|i| (i % 251) as u8)
            .collect(),
    };
    wire
}

pub fn node_id(byte: u8) -> NodeId {
    NodeId([byte; 32])
}
pub fn principal(byte: u8) -> PrincipalId {
    PrincipalId([byte; 32])
}
pub fn space() -> SpaceId {
    SpaceId([0x11; 32])
}
pub fn topic(byte: u8) -> TopicId {
    let mut bytes = [byte; 16];
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    TopicId::from_bytes(bytes)
}
pub fn signature(byte: u8) -> Signature {
    Signature::Ed25519([byte; 64])
}
pub fn bytes32(byte: u8) -> ByteArray<32> {
    ByteArray::from([byte; 32])
}
pub fn bytes25(byte: u8) -> ByteArray<25> {
    ByteArray::from([byte; 25])
}

pub fn envelope(kind: NodeKind, nonce: u8) -> Node {
    Node {
        version: PROTOCOL_VERSION,
        space_id: space(),
        parents: if kind.is_annotation() {
            vec![]
        } else {
            vec![node_id(1)]
        },
        author: principal(2),
        device_seq: 7,
        authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
        kind,
        target: kind.is_annotation().then_some(node_id(0x20)),
        payload_digest: [0; 32],
        payload_len: 0,
        client_nonce: [nonce; 16],
        signature: signature(nonce),
    }
}

pub fn message(body: &str) -> MessagePayload {
    MessagePayload {
        body: body.to_owned(),
        quotes: vec![PartialQuote {
            target: node_id(4),
            start_utf8: 3,
            end_utf8: 17,
        }],
        cross_posts: vec![],
        attachments: vec![BlobRef {
            blob_hash: bytes32(9),
            mime: "image/webp".into(),
            width: 256,
            height: 256,
            thumbhash: bytes25(10),
            alt_text: "a tiny test image".into(),
        }],
        emote_refs: vec![EmoteRef::Unicode {
            value: "✨".into()
        }],
    }
}

pub fn post(body: &str) -> PostPayload {
    let base = message(body);
    PostPayload {
        body: base.body,
        quotes: base.quotes,
        cross_posts: base.cross_posts,
        attachments: base.attachments,
        emote_refs: base.emote_refs,
        title: "a deterministic board post".into(),
        tags: vec!["test".into(), "wire".into()],
        summary: Some("small canonical fixture".into()),
        source_commits: vec![node_id(5), node_id(6)],
    }
}

pub fn proposal() -> ProposalPayload {
    ProposalPayload {
        target_space: space(),
        summary: "which codec should the fixture use?".into(),
        action: ProposedAction::Poll {
            question: "choose one deterministic representation".into(),
            options: vec!["CBOR".into(), "more CBOR".into()],
            multi_select: false,
            allow_change_until_close: true,
            closes_at_ms: 1_700_000_100_000,
        },
        on_behalf_of: Some(DelegationRef {
            cert_id: DelegationId([0x31; 32]),
            delegator: principal(0x32),
        }),
        expires_at_ms: Some(1_700_000_200_000),
    }
}

pub fn node_payload(kind: NodeKind) -> NodePayload {
    match kind {
        NodeKind::Message => NodePayload::Message(message("hello from a real signed node")),
        NodeKind::Post => NodePayload::Post(post("longform body")),
        NodeKind::Edit => NodePayload::Edit(EditPayload::Message(message("edited body"))),
        NodeKind::Redact => NodePayload::Redact(RedactPayload {
            reason: Some("withdrawn".into()),
        }),
        NodeKind::Reaction => NodePayload::Reaction(ReactionPayload {
            emote_ref: EmoteRef::custom("party".into(), [7; 32], [8; 25], "party blob".into()),
            placement: Some(StickerPlacement {
                x_bp: 100,
                y_bp: 9_900,
                scale_bp: 8_000,
                rot_deg: -45,
            }),
            remove: false,
        }),
        NodeKind::Proposal => NodePayload::Proposal(proposal()),
        NodeKind::Governance => NodePayload::Governance(GovernancePayload {
            visibility: SpaceVisibility::PublicSigned,
            steward_threshold: 2,
            stewards: vec![principal(1), principal(2), principal(3)],
            active_hubs: vec!["https://hub.example".into()],
            mirror_hubs: vec!["https://mirror.example".into()],
            forked_from: None,
        }),
        NodeKind::Crystallize => NodePayload::Crystallize(CrystallizePayload {
            source_nodes: vec![node_id(5), node_id(6)],
            post: node_id(7),
        }),
        NodeKind::ProposalDecision => NodePayload::ProposalDecision(ProposalDecision {
            proposal: node_id(0x30),
            decision: Decision::Enacted {
                note: Some("done by the community".into()),
            },
            plan_digest: bytes32(0x33),
        }),
        NodeKind::Vote => NodePayload::Vote(VotePayload {
            choices: vec![0, 2],
            abstain: false,
        }),
        NodeKind::SystemEvent => NodePayload::SystemEvent(SystemEventPayload::Joined {
            principal: principal(9),
        }),
    }
}

pub fn wire(kind: NodeKind, nonce: u8) -> WireNode {
    let mut envelope = envelope(kind, nonce);
    if kind == NodeKind::Message && nonce == 2 {
        envelope.parents = vec![node_id(1), node_id(2)];
    }
    if kind == NodeKind::SystemEvent {
        envelope.parents = vec![node_id(0x40)];
    }
    wire_node(envelope, &node_payload(kind)).expect("valid fixture")
}

pub fn cross_post() -> WireNode {
    let wire = wire(NodeKind::Post, 4);
    let NodePayload::Post(post) = node_payload(NodeKind::Post) else {
        unreachable!()
    };
    let post = PostPayload {
        cross_posts: vec![CrossPostRef {
            source_space_id: SpaceId([0x51; 32]),
            source_node_id: node_id(0x52),
            source_hub_hint: Some("https://source.example".into()),
            embedded_snapshot: Some(wire.clone()),
        }],
        ..post
    };
    wire_node(wire.envelope, &NodePayload::Post(post)).expect("valid fixture")
}

pub fn naming_op(op: NamingOpKind, nonce: u8) -> SignedNamingOp {
    let mut op = SignedNamingOp {
        op_id: bytes32(0),
        space_id: space(),
        actor: principal(3),
        device_seq: 7,
        prev_op_id: Some(bytes32(0x60)),
        authored_at_ms: 1_700_000_000_000 + i64::from(nonce),
        op,
        proposal_ref: Some(node_id(0x30)),
        signature: signature(nonce),
    };
    op.op_id = ByteArray::from(op.compute_op_id());
    op
}

pub fn naming_ops() -> Vec<(&'static str, SignedNamingOp)> {
    vec![
        (
            "naming-create-topic",
            naming_op(
                NamingOpKind::CreateTopic {
                    topic_id: topic(1),
                    root: node_id(1),
                    slug: "general".into(),
                    default_lens: LensKind::Stream,
                },
                20,
            ),
        ),
        (
            "naming-name",
            naming_op(
                NamingOpKind::Name {
                    topic_id: topic(2),
                    tops: vec![node_id(2)],
                    slug: "tangent".into(),
                    default_lens: LensKind::TopicStream,
                },
                21,
            ),
        ),
        (
            "naming-move",
            naming_op(
                NamingOpKind::Move {
                    tops: vec![node_id(3)],
                    dest_topic: topic(3),
                },
                22,
            ),
        ),
        (
            "naming-rename",
            naming_op(
                NamingOpKind::Rename {
                    topic_id: topic(4),
                    slug: "renamed".into(),
                },
                23,
            ),
        ),
        (
            "naming-unname",
            naming_op(NamingOpKind::Unname { topic_id: topic(5) }, 24),
        ),
    ]
}

pub fn refusals() -> Vec<(&'static str, RefusalCode)> {
    vec![
        (
            "refusal-whole-topic",
            RefusalCode::WholeTopic { topic_id: topic(1) },
        ),
        (
            "refusal-stranded-reply",
            RefusalCode::StrandedReply {
                topic_id: topic(1),
                node_id: node_id(2),
            },
        ),
        ("refusal-disconnected-run", RefusalCode::DisconnectedRun),
        (
            "refusal-unattached-reply",
            RefusalCode::UnattachedReply {
                suggested_topic: Some(topic(2)),
            },
        ),
        (
            "refusal-empty-parents",
            RefusalCode::EmptyParentsOnNonEmptyTopic { topic_id: topic(3) },
        ),
        (
            "refusal-top-level-topic",
            RefusalCode::TopLevelTopic { topic_id: topic(4) },
        ),
        (
            "refusal-parentless-root",
            RefusalCode::ParentlessRoot {
                node_id: node_id(8),
            },
        ),
        (
            "refusal-duplicate-slug",
            RefusalCode::DuplicateSlug {
                slug: "general".into(),
            },
        ),
        (
            "refusal-unknown-node",
            RefusalCode::UnknownNode {
                node_id: node_id(5),
            },
        ),
        (
            "refusal-unknown-topic",
            RefusalCode::UnknownTopic { topic_id: topic(6) },
        ),
        ("refusal-tops-span-topics", RefusalCode::TopsSpanTopics),
        ("refusal-empty-tops", RefusalCode::EmptyTops),
        (
            "refusal-clock-skew",
            RefusalCode::ClockSkew {
                hub_now_ms: 1_700_000_000_000,
            },
        ),
        (
            "refusal-nonce-reuse",
            RefusalCode::NonceReuse {
                existing: node_id(7),
            },
        ),
        (
            "refusal-permission-denied",
            RefusalCode::PermissionDenied {
                capability: Capability::NameTopic,
            },
        ),
        (
            "refusal-proposal-approved",
            RefusalCode::Proposal(ProposalRefusal::AlreadyApproved),
        ),
        (
            "refusal-proposal-dismissed",
            RefusalCode::Proposal(ProposalRefusal::AlreadyDismissed),
        ),
        (
            "refusal-proposal-expired",
            RefusalCode::Proposal(ProposalRefusal::Expired),
        ),
        (
            "refusal-proposal-stale",
            RefusalCode::Proposal(ProposalRefusal::GraphStale),
        ),
        (
            "refusal-proposal-self",
            RefusalCode::Proposal(ProposalRefusal::SelfApproval),
        ),
    ]
}

pub fn cursor() -> StreamCursor {
    StreamCursor {
        epoch: 0x0102_0304_0506_0708,
        seq: 42,
    }
}

pub fn grant() -> CapabilityGrant {
    let mut grant = CapabilityGrant {
        grant_id: GrantId([0; 32]),
        subject: principal(3),
        scope: CapabilityScope::Topic {
            space_id: space(),
            topic_id: topic(1),
        },
        capabilities: SortedSet::from([
            Capability::Post,
            Capability::Propose,
            Capability::DecideProposals,
        ]),
        issued_by: principal(1),
        issuer_device_seq: 4,
        issued_at_ms: 1_700_000_000_000,
        expires_at_ms: Some(1_800_000_000_000),
        signature: signature(12),
    };
    grant.grant_id = GrantId(grant.compute_grant_id());
    grant
}

pub fn frames() -> Vec<(&'static str, Frame)> {
    vec![
        (
            "frame-hello",
            Frame::Hello(Hello::Authenticated {
                space_cursors: vec![(space(), cursor())],
                device_cert: Box::new(DeviceCert {
                    principal: principal(2),
                    device_seq: 7,
                    device_ed25519: bytes32(0x71),
                    device_ml_dsa_65: Some(
                        MlDsa65PublicKey::new(vec![0x72; ML_DSA_65_PUBLIC_KEY_LEN])
                            .expect("fixture width"),
                    ),
                    expires_at_ms: 1_800_000_000_000,
                }),
                hub_nonce: [0x73; 32],
                possession_signature: signature(0x74),
                tls_exporter: Some(vec![0x75; 32]),
            }),
        ),
        (
            "frame-hello-guest",
            Frame::Hello(Hello::Guest {
                space_cursors: vec![(space(), cursor())],
            }),
        ),
        (
            "frame-hello-ack",
            Frame::HelloAck(HelloAck {
                server_time_ms: 1_700_000_000_123,
                deltas_available: vec![SpaceSyncStatus {
                    space_id: space(),
                    hub_cursor: cursor(),
                    deltas_available: true,
                }],
            }),
        ),
        ("frame-node", Frame::Node(wire(NodeKind::Message, 1))),
        (
            "frame-resync-required",
            Frame::ResyncRequired(ResyncRequired {
                current_cursor: cursor(),
            }),
        ),
        (
            "frame-sync-status",
            Frame::SyncStatus(SyncStatus {
                spaces: vec![SpaceSyncStatus {
                    space_id: space(),
                    hub_cursor: cursor(),
                    deltas_available: false,
                }],
            }),
        ),
        (
            "frame-heal-push",
            Frame::HealPush(HealPush {
                nodes: vec![wire(NodeKind::Message, 1)],
                naming_ops: vec![naming_ops()[0].1.clone()],
            }),
        ),
        (
            "frame-import-seed",
            Frame::ImportSeed(ImportSeed {
                nodes: vec![wire(NodeKind::Message, 1)],
                naming_ops: vec![naming_ops()[0].1.clone()],
                key_logs: vec![crate::identity::key_log()],
                records: crate::identity::records(),
                governance_nodes: vec![wire(NodeKind::Governance, 6)],
                blobs: vec![(bytes32(0x76), vec![1, 2, 3])],
            }),
        ),
        (
            "frame-guest-stream-shed",
            Frame::GuestStreamShed(GuestStreamShed { retry_after_s: 30 }),
        ),
        (
            "frame-naming-op",
            Frame::NamingOp(naming_ops()[0].1.clone()),
        ),
        ("frame-refusal", Frame::Refusal(RefusalCode::EmptyTops)),
        (
            "frame-record",
            Frame::Record(SignedRecord::DelegationRevoke {
                revoke: crate::identity::delegation_revoke(),
            }),
        ),
        (
            "frame-sync-request",
            Frame::SyncRequest(SyncRequest {
                space_id: space(),
                cursor: Some(cursor()),
            }),
        ),
        (
            "frame-sync-request-cold",
            Frame::SyncRequest(SyncRequest {
                space_id: space(),
                cursor: None,
            }),
        ),
        (
            "frame-sync-reply",
            Frame::SyncReply(SyncReply {
                space_id: space(),
                plan: SyncPlan::FrontierDiff,
                current: cursor(),
            }),
        ),
        (
            "frame-frontier-request",
            Frame::FrontierRequest(FrontierRequest {
                space_id: space(),
                leaves: vec![(topic(1), node_id(2))],
            }),
        ),
        (
            "frame-frontier-reply",
            Frame::FrontierReply(FrontierReply {
                space_id: space(),
                current: cursor(),
                seqs: vec![1, 3, 300],
                missing_from_hub: vec![node_id(4)],
                governance: vec![GovernanceLink {
                    node: wire(NodeKind::Governance, 6),
                    approvals: vec![crate::identity::approval()],
                }],
                merge_anchors: vec![(node_id(5), node_id(6))],
            }),
        ),
        (
            "frame-key-log-request",
            Frame::KeyLogRequest(KeyLogRequest {
                principal: principal(2),
            }),
        ),
        (
            "frame-key-log-reply",
            Frame::KeyLogReply(KeyLogReply {
                principal: principal(2),
                log: Some(crate::identity::key_log()),
            }),
        ),
        (
            "frame-key-log-reply-unknown",
            Frame::KeyLogReply(KeyLogReply {
                principal: principal(2),
                log: None,
            }),
        ),
        (
            "frame-write-verdict",
            Frame::WriteVerdict(WriteVerdict::one(
                WriteTag::Node,
                node_id(4),
                space(),
                Some(7),
                Some(node_id(5)),
            )),
        ),
        (
            "frame-write-verdict-hold",
            Frame::WriteVerdict(WriteVerdict::one(
                WriteTag::NamingOp,
                node_id(6),
                space(),
                None,
                None,
            )),
        ),
        (
            "frame-write-verdict-record",
            Frame::WriteVerdict(WriteVerdict {
                tag: WriteTag::Record,
                target_id: node_id(7),
                spaces: vec![
                    WrittenSpace {
                        space_id: space(),
                        seq: Some(9),
                        governance_head: Some(node_id(5)),
                    },
                    WrittenSpace {
                        space_id: SpaceId([0x22; 32]),
                        seq: Some(11),
                        governance_head: None,
                    },
                ],
            }),
        ),
    ]
}
