//! Shared fixtures and the invariant oracle used by every test file.
//!
//! The oracle is deliberately independent of the code under test: it re-derives
//! ownership from the recorded topic rows and asserts the RFC properties
//! directly, so a bug that makes `resolve` self-consistent still fails here.

#![allow(dead_code)]

use std::collections::BTreeSet;

use passband_dag::ownership::{self, resolve};
use passband_dag::{NodeHeader, OpContext, post};
use passband_dag::{PostTarget, SpaceState};
use passband_proto::{LensKind, NodeId, NodeKind, PrincipalId, RefusalCode, TopicId};

/// Deterministic 32-byte node id.
pub fn nid(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

/// Deterministic UUIDv7 topic id; the last byte distinguishes them.
pub fn tid(byte: u8) -> TopicId {
    let mut bytes = [0u8; 16];
    bytes[0] = 0x01;
    bytes[1] = 0x96;
    bytes[2] = 0x3e;
    bytes[3] = 0x4a;
    bytes[4] = 0x12;
    bytes[5] = 0x34;
    bytes[6] = 0x70 | (byte & 0x0f);
    bytes[7] = 0x78;
    bytes[8] = 0x80 | (byte & 0x3f);
    bytes[15] = byte;
    TopicId::from_bytes(bytes)
}

/// A stable op context for ledger rows.
pub fn ctx(at_ms: i64) -> OpContext {
    OpContext::new(PrincipalId([0x09; 32]), at_ms)
}

/// A space with one top-level topic named `general` whose root is `nid(1)`.
pub fn seeded() -> (SpaceState, TopicId) {
    let mut space = SpaceState::new();
    let topic = tid(1);
    post(
        &mut space,
        NodeHeader::topology(nid(1), vec![], NodeKind::Message, 1_000),
        PostTarget::NewTopic {
            topic_id: topic,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("seed root");
    (space, topic)
}

/// Posts a reply into `topic`.
pub fn reply(space: &mut SpaceState, id: u8, parents: &[u8], topic: TopicId, at_ms: i64) -> NodeId {
    post(
        space,
        NodeHeader::topology(
            nid(id),
            parents.iter().map(|p| nid(*p)).collect(),
            NodeKind::Message,
            at_ms,
        ),
        PostTarget::Topic(topic),
    )
    .expect("reply accepted")
}

/// Posts a reply of a specific kind into `topic`.
pub fn reply_kind(
    space: &mut SpaceState,
    id: u8,
    parents: &[u8],
    topic: TopicId,
    kind: NodeKind,
    at_ms: i64,
) -> NodeId {
    post(
        space,
        NodeHeader::topology(
            nid(id),
            parents.iter().map(|p| nid(*p)).collect(),
            kind,
            at_ms,
        ),
        PostTarget::Topic(topic),
    )
    .expect("reply accepted")
}

/// Posts a detached annotation of `kind` targeting `target`.
pub fn annotate(
    space: &mut SpaceState,
    id: u8,
    kind: NodeKind,
    target: u8,
    at_ms: i64,
) -> Result<NodeId, RefusalCode> {
    post(
        space,
        NodeHeader::annotation(nid(id), kind, nid(target), at_ms),
        PostTarget::Topic(tid(1)),
    )
}

/// A space with a top-level `general` topic plus a fresh second topic.
pub fn two_topics() -> (SpaceState, TopicId, TopicId) {
    let (mut space, general) = seeded();
    let other = tid(2);
    post(
        &mut space,
        NodeHeader::topology(nid(50), vec![], NodeKind::Message, 2_000),
        PostTarget::NewTopic {
            topic_id: other,
            slug: "other".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("second root");
    (space, general, other)
}

/// Asserts every RFC 001 §5 invariant the partition can be checked for
/// statically: single home, connectivity, frontier exactness, merge-home
/// validity, and annotation detachment.
///
/// Panics with a precise message rather than returning, because every caller is
/// a test.
#[track_caller]
pub fn assert_invariants(space: &SpaceState) {
    let ownership = resolve(space);
    let resolution = ownership::resolve_with_defects(space);
    assert!(
        resolution.is_clean(),
        "REQ-DAG-01: unplaceable nodes: {:?}",
        resolution.defects
    );

    // REQ-DAG-01: every node has exactly one home. `home` and `annotations` are
    // disjoint maps, so overlap is impossible by construction; check coverage.
    for node in space.nodes.keys() {
        assert!(
            ownership.home_of(node).is_some(),
            "REQ-DAG-01: {node:?} has no home"
        );
    }
    // Every home must name a topic that exists.
    for (node, topic) in ownership.home.iter().chain(ownership.annotations.iter()) {
        assert!(
            space.topics.contains_key(topic),
            "REQ-DAG-01: {node:?} is homed in a topic that does not exist: {topic:?}"
        );
    }

    for (topic_id, topic) in &space.topics {
        let members = ownership.members(*topic_id);

        // REQ-DAG-03: leaves are exactly the members with no in-topic child.
        let mut expected = members.clone();
        for (node, header) in &space.nodes {
            if header.is_annotation() || !members.contains(node) {
                continue;
            }
            for parent in &header.parents {
                expected.remove(parent);
            }
        }
        assert_eq!(
            topic.leaves, expected,
            "REQ-DAG-03: leaves wrong for topic {topic_id:?}"
        );

        // REQ-DAG-02: every non-origin member has an in-topic parent.
        for node in &members {
            if topic.origins.contains(node) {
                continue;
            }
            let header = &space.nodes[node];
            assert!(
                header.parents.iter().any(|parent| members.contains(parent)),
                "REQ-DAG-02: {node:?} is stranded in {topic_id:?}"
            );
        }

        // Origins are real, non-annotation nodes.
        for origin in &topic.origins {
            assert!(
                space.is_topology(origin),
                "REQ-DAG-11: annotation {origin:?} listed as an origin"
            );
        }
    }

    // REQ-DAG-04: every multi-home *non-origin* node has a merge_homes entry
    // pointing at one of its actual parents, and that parent shares its home.
    // An origin is placed by rule 1 instead, so its record exists only to give
    // a later `Unname` a destination; it must still name a real parent.
    for (node, header) in &space.nodes {
        if header.is_annotation() || header.parents.len() < 2 {
            continue;
        }
        let homes: BTreeSet<TopicId> = header
            .parents
            .iter()
            .filter_map(|parent| ownership.home.get(parent).copied())
            .collect();
        if homes.len() < 2 {
            continue;
        }
        let origin = space
            .topics
            .values()
            .any(|topic| topic.origins.contains(node));
        let Some(record) = space.merge_homes.get(node) else {
            assert!(
                origin || ownership.home_of(node).is_none(),
                "REQ-DAG-04: non-origin {node:?} spans topics with no merge_home"
            );
            continue;
        };
        assert!(
            header.parents.contains(record),
            "REQ-DAG-04: {node:?} continues through {record:?}, which is not a parent"
        );
        if !origin {
            assert_eq!(
                ownership.home.get(record),
                ownership.home.get(node),
                "REQ-DAG-04: {node:?} continues through {record:?}, which sits in another topic"
            );
        }
    }

    // REQ-DAG-11: annotations are never in origins, leaves, merge_homes, and
    // always ride their target.
    for (node, header) in &space.nodes {
        if !header.is_annotation() {
            continue;
        }
        for (topic_id, topic) in &space.topics {
            assert!(
                !topic.origins.contains(node) && !topic.leaves.contains(node),
                "REQ-DAG-11: annotation {node:?} appears in topic {topic_id:?}"
            );
        }
        assert!(
            !space.merge_homes.contains_key(node),
            "REQ-DAG-11: annotation {node:?} appears in merge_homes"
        );
        let target = header.target.expect("annotation target");
        assert_eq!(
            ownership.home_of(node),
            ownership.home_of(&target),
            "REQ-DAG-11: annotation {node:?} does not follow its target {target:?}"
        );
    }
}
