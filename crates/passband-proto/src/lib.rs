//! The single Passband wire contract (RFC 001 §2, RFC 003 §2).

mod codec;
mod frames;
mod identity;
mod ids;
mod labels;
mod node;
mod reader;
mod types;
mod wire_macros;

pub use codec::{
    DecodeError, PayloadError, canonical_cbor, canonical_decode, decode_node, decode_wire_node,
    node_id_from_signed_bytes,
};
pub use frames::{
    DeviceCert, Frame, FrontierReply, FrontierRequest, GovernanceLink, HealPush, Hello, HelloAck,
    ImportSeed, KeyLogReply, KeyLogRequest, RefusalCode, ResyncRequired, SyncPlan, SyncReply,
    SyncRequest, WriteTag, WriteVerdict, WrittenSpace, debug_frame, frame_decode, frame_encode,
    record_id,
};
pub use identity::{
    AGENT_METADATA_DOMAIN, AgentBadge, AgentMetadata, GovernanceApproval, HandleClaim, KeyLogEntry,
    KeyLogOp, MAX_DOMAIN_LEN, MAX_HANDLES, ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey,
    NEXT_ROOT_DOMAIN, OperatorAttestation, PRINCIPAL_DOMAIN, PrincipalKeyLog, PrincipalKind,
    RootPubKeys, RuntimeKind, SignatureContext, SignedObject, SignedRecord, SortedSet,
    agent_metadata_digest, is_canonical_handle, next_rotation_digest, signing_message,
};
pub use ids::{
    DelegationId, GrantId, IdParseError, NodeId, PrincipalId, SpaceId, TopicId, decode_hex_into,
    encode_hex,
};
pub use labels::{MAX_CONFIDENCE_BP, SignedLabel, unsigned_element_count};
pub use node::{
    MAX_FRAME_BYTES, MAX_FUTURE_SKEW_MS, MAX_NODE_BYTES, MAX_PARENTS, ML_DSA_65_SIGNATURE_LEN,
    Node, NodeKind, PAYLOAD_DOMAIN, PROTOCOL_VERSION, Signature, SignatureError, SignatureScheme,
    WireNode, debug_node, node_id, payload_digest,
};
pub use reader::{
    AuthorEvidence, BoardEntry, BoardPage, BoardPolicy, DEFAULT_PAGE_POSTS, EvidenceRef, LabelFeed,
    MAX_PAGE_POSTS, MAX_THREAD_DEPTH, PayloadState, PolicyAuthority, PolicyChainEntry,
    ReaderCursor, SequencedLabel, ThreadView, TopicIndex,
};
pub use types::*;

#[must_use]
pub(crate) fn blake3_hash(bytes: &[u8]) -> [u8; 32] {
    blake3::hash(bytes).into()
}

#[cfg(test)]
mod tests {
    use minicbor::Encoder;

    use super::*;

    fn node(kind: NodeKind) -> Node {
        let payload = canonical_cbor(&"hello");
        Node {
            version: PROTOCOL_VERSION,
            space_id: SpaceId([1; 32]),
            parents: vec![],
            author: PrincipalId([2; 32]),
            device_seq: 7,
            authored_at_ms: 1_700_000_000_000,
            kind,
            target: kind.is_annotation().then_some(NodeId([3; 32])),
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("fixture length"),
            client_nonce: [4; 16],
            signature: Signature::Ed25519([5; 64]),
        }
    }

    #[test]
    fn signature_is_absent_from_node_id_preimage() {
        let original = node(NodeKind::Message);
        let mut hybrid = original.clone();
        hybrid.signature = Signature::Hybrid {
            ed25519: [6; 64],
            ml_dsa_65: vec![7; 3309],
        };
        assert_eq!(node_id(&original), node_id(&hybrid));

        let unsigned = {
            let mut e = Encoder::new(Vec::new());
            original.encode_without_signature(&mut e).expect("encode");
            e.into_writer()
        };
        assert!(!unsigned.is_empty());
        assert_ne!(unsigned, canonical_cbor(&original));
    }

    #[test]
    fn envelope_uses_frozen_integer_keys() {
        let encoded = canonical_cbor(&node(NodeKind::Message));
        assert_eq!(
            encoded[0], 0xab,
            "signed Node without target has 11 entries"
        );
        assert!(encoded.windows(2).any(|window| window == [4, 7]));
        assert!(debug_node(&node(NodeKind::Message)).contains("4: device_seq=7"));
        let decoded: Node = match canonical_decode(&encoded) {
            Ok(node) => node,
            Err(error) => panic!("decode failed {error:?}; encoded={}", encode_hex(&encoded)),
        };
        assert_eq!(decoded, node(NodeKind::Message));
    }

    #[test]
    fn annotations_have_empty_parents_and_targets() {
        for kind in [
            NodeKind::Edit,
            NodeKind::Redact,
            NodeKind::Reaction,
            NodeKind::Vote,
        ] {
            let valid = node(kind);
            valid.validate().expect("valid detached annotation");
            let mut missing_target = valid.clone();
            missing_target.target = None;
            assert!(missing_target.validate().is_err());
            let mut parented = valid;
            parented.parents.push(NodeId([8; 32]));
            assert!(parented.validate().is_err());
        }
        let mut invalid = node(NodeKind::Message);
        invalid.target = Some(NodeId([8; 32]));
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn purged_envelope_still_has_identity() {
        let payload = canonical_cbor(&"hello");
        let node = node(NodeKind::Message);
        let populated = WireNode {
            envelope: node,
            payload: Some(payload),
        };
        populated.verify_payload().expect("committed payload");
        let roundtrip: WireNode =
            canonical_decode(&canonical_cbor(&populated)).expect("signed WireNode roundtrip");
        assert_eq!(roundtrip, populated);
        let id = node_id(&populated.envelope);
        let purged = WireNode {
            envelope: populated.envelope,
            payload: None,
        };
        purged.verify_payload().expect("purged payloads are valid");
        assert_eq!(node_id(&purged.envelope), id);
    }

    // r[verify req-wire-02]
    #[test]
    fn noncanonical_cbor_is_never_normalized() {
        let cases = [
            (vec![0x18, 0x00], "non-shortest integer"),
            (vec![0x58, 0x01, 0x00], "non-shortest bytes length"),
            (vec![0xa2, 1, 0, 0, 0], "unsorted map"),
            (vec![0xa2, 0, 0, 0, 1], "duplicate map key"),
            (vec![0x9f, 0xff], "indefinite array"),
            (vec![0xfa, 0, 0, 0, 0], "float"),
            (vec![0x00, 0x00], "trailing bytes"),
        ];
        for (bytes, description) in cases {
            assert!(canonical_decode::<u8>(&bytes).is_err(), "{description}");
        }
        let mut invalid_annotation = node(NodeKind::Vote);
        invalid_annotation.target = None;
        assert!(canonical_decode::<Node>(&canonical_cbor(&invalid_annotation)).is_err());
    }

    #[test]
    fn topic_ids_must_be_uuid_v7() {
        let id = TopicId::from_hex("01963e4a123478f1a563123456789abc").expect("UUIDv7");
        assert!(id.is_v7(), "fixture version is {}", id.get_version_num());
        let encoded = canonical_cbor(&id);
        assert_eq!(
            TopicId::from_bytes(*id.as_bytes()),
            canonical_decode(&encoded).expect("decode")
        );
        let mut invalid = encoded;
        invalid[7] = (invalid[7] & 0x0f) | 0x40;
        assert_eq!(invalid[7] >> 4, 4);
        assert!(
            canonical_decode::<TopicId>(&invalid).is_err(),
            "original={id:?}, mutated={}",
            encode_hex(&invalid)
        );
    }

    // r[verify req-rdr-06+3]
    #[test]
    fn board_policy_roundtrips_with_its_governance_chain() {
        // The policy document carries its own chain evidence (`PolicyChainEntry`),
        // so the wire shape has to round-trip exactly, including the exact signed
        // `WireNode` bytes and the approver list.
        let approval = GovernanceApproval {
            governance_node: NodeId([7; 32]),
            steward: PrincipalId([8; 32]),
            device_seq: 3,
            signature: Signature::Ed25519([9; 64]),
        };
        let policy = BoardPolicy {
            space: SpaceId([1; 32]),
            policy_seq: 42,
            governance_head: NodeId([7; 32]),
            labelers: vec![PrincipalId([8; 32])],
            defaults: vec![("spoiler".to_owned(), crate::LabelSeverity::Blur)],
            authority: PolicyAuthority::StewardSigned {
                approvals: vec![approval.clone()],
            },
            governance_chain: vec![PolicyChainEntry {
                wire_node: vec![0x82, 0xa0, 0xa0],
                approvals: vec![approval],
                evidence: vec![EvidenceRef {
                    principal: PrincipalId([8; 32]),
                    head_log_seq: 2,
                }],
            }],
        };
        let encoded = canonical_cbor(&policy);
        assert_eq!(
            canonical_decode::<BoardPolicy>(&encoded).expect("decode"),
            policy,
            "the policy and its chain evidence survive a canonical round trip"
        );
        assert_eq!(encoded[0], 0x87, "BoardPolicy is a 7-element array");
        // The pre-#159 six-element shape (no `governance_chain`) is refused, not
        // silently accepted with an empty chain: a reader must never be handed a
        // policy whose authority cannot be checked.
        let mut old_shape = Encoder::new(Vec::new());
        old_shape.array(6).unwrap();
        old_shape.encode(policy.space).unwrap();
        old_shape.u64(policy.policy_seq).unwrap();
        old_shape.encode(policy.governance_head).unwrap();
        old_shape.encode(&policy.labelers).unwrap();
        old_shape.array(0).unwrap();
        old_shape.encode(&PolicyAuthority::Unverified).unwrap();
        let old_shape = old_shape.into_writer();
        assert!(
            canonical_decode::<BoardPolicy>(&old_shape).is_err(),
            "a policy without the chain must not decode"
        );
    }

    // r[verify req-rdr-02+3]
    #[test]
    fn thread_view_and_label_feed_roundtrip_with_evidence() {
        // A thread carries its own `evidence` union (target, ancestors, replies)
        // and a label feed carries its labelers' references; both shapes must
        // round-trip canonically, and the pre-#169 arities must be refused so a
        // reader can never accept a response that could not name its signers.
        let entry = BoardEntry {
            node: NodeId([1; 32]),
            wire_node: vec![0x82, 0xa0, 0xa0],
            home_topic: TopicId::from_bytes([
                0x01, 0x9A, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ]),
            payload_state: PayloadState::Present,
            labels: Vec::new(),
            advisory_reply_count: None,
        };
        let page = BoardPage {
            space: SpaceId([2; 32]),
            epoch: 1,
            seq: 7,
            topic: None,
            next: None,
            topics: Vec::new(),
            entries: vec![entry.clone()],
            evidence: vec![EvidenceRef {
                principal: PrincipalId([3; 32]),
                head_log_seq: 4,
            }],
            policy_seq: 7,
            labels_seq: 7,
        };
        let thread = ThreadView {
            root: NodeId([1; 32]),
            ancestors: vec![entry],
            replies: page,
            evidence: vec![
                EvidenceRef {
                    principal: PrincipalId([3; 32]),
                    head_log_seq: 4,
                },
                EvidenceRef {
                    principal: PrincipalId([4; 32]),
                    head_log_seq: 2,
                },
            ],
        };
        let encoded = canonical_cbor(&thread);
        assert_eq!(encoded[0], 0x84, "ThreadView is a 4-element array");
        assert_eq!(
            canonical_decode::<ThreadView>(&encoded).expect("decode"),
            thread,
            "the thread and its evidence union survive a canonical round trip"
        );
        // The pre-#169 3-element thread shape (no evidence) is refused.
        let old_thread = {
            let mut e = Encoder::new(Vec::new());
            e.array(3).unwrap();
            e.encode(thread.root).unwrap();
            e.encode(&thread.ancestors).unwrap();
            e.encode(&thread.replies).unwrap();
            e.into_writer()
        };
        assert!(
            canonical_decode::<ThreadView>(&old_thread).is_err(),
            "a thread without top-level evidence must not decode"
        );

        let feed = LabelFeed {
            space: SpaceId([2; 32]),
            seq: 9,
            entries: Vec::new(),
            evidence: vec![EvidenceRef {
                principal: PrincipalId([5; 32]),
                head_log_seq: 3,
            }],
        };
        let encoded = canonical_cbor(&feed);
        assert_eq!(encoded[0], 0x84, "LabelFeed is a 4-element array");
        assert_eq!(
            canonical_decode::<LabelFeed>(&encoded).expect("decode"),
            feed,
            "the label feed and its evidence survive a canonical round trip"
        );
        // The pre-#169 3-element feed shape (no evidence) is refused.
        let old_feed = {
            let mut e = Encoder::new(Vec::new());
            e.array(3).unwrap();
            e.encode(feed.space).unwrap();
            e.u64(feed.seq).unwrap();
            e.encode(&feed.entries).unwrap();
            e.into_writer()
        };
        assert!(
            canonical_decode::<LabelFeed>(&old_feed).is_err(),
            "a label feed without evidence must not decode"
        );
    }
}
