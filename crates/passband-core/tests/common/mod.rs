#![allow(dead_code)]

//! Shared fixtures: signed envelopes and naming ops built the same way the wire
//! does it, so the tests exercise real content-addresses and real `op_id`s
//! instead of hand-written bytes.

#[cfg(feature = "e2ee")]
pub mod e2ee_fixture;

use minicbor::bytes::ByteArray;
use passband_dag::state::{NodeHeader, SpaceState};
use passband_proto::{
    LensKind, MessagePayload, NamingOpKind, Node, NodeId, NodeKind, NodePayload, PostPayload,
    PrincipalId, Signature, SignedNamingOp, SpaceId, TopicId, WireNode, canonical_cbor, node_id,
    payload_digest,
};

pub const SPACE: SpaceId = SpaceId([0x11; 32]);
pub const AUTHOR: PrincipalId = PrincipalId([0x22; 32]);

/// Builds a signed-shaped node. Signatures are structurally valid but not
/// checked in this crate — the cache stores what a verifier already accepted.
pub fn node(parents: Vec<NodeId>, kind: NodeKind, nonce: u8, body: &str, at_ms: i64) -> WireNode {
    // RFC 001 §2.2: the payload is canonical CBOR of a `NodePayload`, never a
    // bare string. A Hub decodes it and requires the variant to match the
    // envelope kind, so a fixture with a bare string would model a node that
    // could not exist.
    let payload = match kind {
        NodeKind::Post => canonical_cbor(&NodePayload::Post(PostPayload {
            body: body.to_owned(),
            quotes: Vec::new(),
            cross_posts: Vec::new(),
            attachments: Vec::new(),
            emote_refs: Vec::new(),
            title: "a post".to_owned(),
            tags: Vec::new(),
            summary: None,
            source_commits: Vec::new(),
        })),
        _ => canonical_cbor(&NodePayload::Message(MessagePayload {
            body: body.to_owned(),
            quotes: Vec::new(),
            cross_posts: Vec::new(),
            attachments: Vec::new(),
            emote_refs: Vec::new(),
        })),
    };
    WireNode {
        envelope: Node {
            version: passband_proto::PROTOCOL_VERSION,
            space_id: SPACE,
            parents,
            author: AUTHOR,
            device_seq: u32::from(nonce),
            authored_at_ms: at_ms,
            kind,
            target: None,
            payload_digest: payload_digest(&payload),
            payload_len: u32::try_from(payload.len()).expect("small body"),
            client_nonce: [nonce; 16],
            signature: Signature::Ed25519([nonce; 64]),
        },
        payload: Some(payload),
    }
}

/// Node id of a fixture node.
#[must_use]
pub fn id(wire: &WireNode) -> NodeId {
    node_id(&wire.envelope)
}

/// A header for a plain topology node.
#[must_use]
pub fn header(wire: &WireNode) -> NodeHeader {
    NodeHeader {
        node_id: id(wire),
        parents: wire.envelope.parents.clone(),
        kind: wire.envelope.kind,
        target: wire.envelope.target,
        authored_at_ms: wire.envelope.authored_at_ms,
        // A test header declares no receipt: `rhythm` clamps against the caller's
        // `now_ms` instead, which is still an upper bound on arrival.
        received_at_ms: None,
    }
}

/// Builds a valid, self-consistent naming op (`op_id` computed from content).
pub fn naming_op(prev: Option<[u8; 32]>, at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: ByteArray::from([0_u8; 32]),
        space_id: SPACE,
        actor: AUTHOR,
        device_seq: 1,
        prev_op_id: prev.map(ByteArray::from),
        authored_at_ms: at_ms,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0x33; 64]),
    };
    record.op_id = ByteArray::from(record.compute_op_id());
    record
}

/// A deterministic v7-shaped `TopicId` (the wire requires version 7).
#[must_use]
pub fn topic(byte: u8) -> TopicId {
    let mut bytes = [byte; 16];
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    TopicId::from_bytes(bytes)
}

/// A `CreateTopic` op, which is how a *root* post becomes a topic
/// (RFC 001 §2.4: top-level creation is a root post, and the topic id travels in
/// the signed naming op, not in the node).
#[must_use]
pub fn create_topic_op(topic_id: TopicId, root: NodeId, at_ms: i64) -> SignedNamingOp {
    naming_op(
        None,
        at_ms,
        NamingOpKind::CreateTopic {
            topic_id,
            root,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// Names `tops` under a fresh topic, as a live write would.
#[must_use]
pub fn name_op(topic_id: TopicId, tops: Vec<NodeId>, at_ms: i64) -> SignedNamingOp {
    naming_op(
        None,
        at_ms,
        NamingOpKind::Name {
            topic_id,
            tops,
            slug: "first".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

/// Adds every fixture node's header to a `SpaceState`, for computing the
/// expected partition independently of the cache.
pub fn state_with(state: &mut SpaceState, wires: &[WireNode]) {
    for wire in wires {
        state.nodes.insert(id(wire), header(wire));
    }
}
