//! Cache behaviour: ingest, causal reads, Layer 2 derivation, idempotency.
//!
//! These tests assert the contract a shell depends on, not implementation
//! detail. Where a value is derived (ownership, leaves, `linear_stream`) it is
//! compared against `passband-dag` computing it independently, so a cache that
//! invented its own partition would fail.

mod common;

use common::{SPACE, create_topic_op, header, id, node, topic};
use passband_core::{CoreError, Ingest, SpaceCache, SpaceConfig};
use passband_dag::ownership;
use passband_dag::state::SpaceState;
use passband_proto::{NodeId, NodeKind, Signature, SpaceVisibility, WireNode};

fn cache() -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("in-memory cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register space");
    cache
}

#[test]
fn ingest_is_idempotent_and_counts_real_writes() {
    let mut cache = cache();
    let first = node(vec![], NodeKind::Message, 1, "hello", 1_000);

    assert_eq!(cache.ingest_node(&first).expect("ingest"), Ingest::Inserted);
    assert_eq!(
        cache.ingest_node(&first).expect("re-ingest"),
        Ingest::AlreadyPresent,
        "a replayed frame must not count as new"
    );
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 1);
}

#[test]
fn a_node_before_its_parent_is_refused_not_guessed() {
    let mut cache = cache();
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let child = node(vec![id(&root)], NodeKind::Message, 2, "child", 1_001);

    // The child arrives first: the cache must say so rather than insert a node
    // whose parent it cannot see (that would break the ownership pass later).
    match cache.ingest_node(&child) {
        Err(CoreError::ParentMissing(parent)) => assert_eq!(parent, id(&root)),
        other => panic!("expected ParentMissing, got {other:?}"),
    }
    assert!(cache.linear_stream(SPACE).expect("stream").is_empty());

    cache.ingest_node(&root).expect("root");
    cache.ingest_node(&child).expect("child after root");
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 2);
}

#[test]
fn an_unknown_space_is_refused() {
    let mut cache = SpaceCache::open_in_memory().expect("cache");
    let orphan = node(vec![], NodeKind::Message, 1, "hi", 1_000);
    assert!(matches!(
        cache.ingest_node(&orphan),
        Err(CoreError::UnknownSpace(space)) if space == SPACE
    ));
}

#[test]
// r[verify req-syn-07] The client refuses it and stores nothing, which is the
// rule applied locally; the Hub's own refusal is verified in passband-hub.
fn a_reused_nonce_with_a_different_node_is_refused() {
    // REQ-SYN-07 on the client side: the same (space, author, nonce) may not
    // hold two different nodes.
    let mut cache = cache();
    let original = node(vec![], NodeKind::Message, 7, "first", 1_000);
    cache.ingest_node(&original).expect("original");

    // Same nonce, different body => different NodeId.
    let mut twin = node(vec![], NodeKind::Message, 7, "second", 1_002);
    twin.envelope.signature = passband_proto::Signature::Ed25519([0x44; 64]);
    let twin_id = id(&twin);
    assert_ne!(twin_id, id(&original), "fixture must differ in identity");

    match cache.ingest_node(&twin) {
        Err(CoreError::NonceReuse { existing }) => assert_eq!(existing, id(&original)),
        other => panic!("expected NonceReuse, got {other:?}"),
    }
}

#[test]
fn linear_stream_puts_every_parent_before_its_child_across_a_merge() {
    // RFC 001 §4.2: a flat reader still sees causal order. A chain plus a merge
    // is the shape that `ORDER BY seq` gets wrong.
    let mut cache = cache();
    let a = node(vec![], NodeKind::Message, 1, "a", 1_000);
    let b = node(vec![id(&a)], NodeKind::Message, 2, "b", 1_001);
    let c = node(vec![id(&a)], NodeKind::Message, 3, "c", 1_002);
    let merge = node(vec![id(&b), id(&c)], NodeKind::Message, 4, "merge", 1_003);

    // Deliberately ingest out of causal order where allowed (all parents first).
    for wire in [&a, &b, &c, &merge] {
        cache.ingest_node(wire).expect("ingest");
    }
    let order = cache.linear_stream(SPACE).expect("stream");
    assert_eq!(order.len(), 4);

    let position = |target: NodeId| {
        order
            .iter()
            .position(|n| *n == target)
            .expect("node is in the stream")
    };
    for parent in [id(&a), id(&b), id(&c)] {
        assert!(
            position(parent) < position(id(&merge)),
            "parent must precede the merge"
        );
    }
    assert!(position(id(&a)) < position(id(&b)));
    assert!(position(id(&a)) < position(id(&c)));
}

#[test]
fn linear_stream_orders_ready_siblings_by_authored_time_not_by_hash() {
    // #92: siblings used to come out in `NodeId` hash order, so a reply to an
    // older message could render above newer ones. RFC 001 §4.2 only requires
    // parents-first, so the tie-break is `(authored_at_ms, NodeId)`.
    let mut cache = cache();
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    // Two siblings under the same root. Pick nonces/ids so that hash order
    // disagrees with authoring order: the newer one must sort first by id.
    let mut candidates: Vec<WireNode> = (2..12)
        .map(|nonce| node(vec![id(&root)], NodeKind::Message, nonce, "sibling", 0))
        .collect();
    for (index, wire) in candidates.iter_mut().enumerate() {
        wire.envelope.authored_at_ms = 1_100 + i64::try_from(index).expect("small");
        // Re-sign over the real time so the fixture is a node a Hub would store.
        wire.envelope.signature = Signature::Ed25519([u8::try_from(index + 1).expect("small"); 64]);
    }
    cache.ingest_node(&root).expect("root");
    let mut siblings: Vec<(NodeId, i64)> = Vec::new();
    for wire in &candidates {
        cache.ingest_node(wire).expect("sibling");
        siblings.push((id(wire), wire.envelope.authored_at_ms));
    }
    siblings.sort_by_key(|(id, at)| (*at, *id));
    let mut by_hash = siblings.clone();
    by_hash.sort_by_key(|(id, _)| *id);
    assert_ne!(
        siblings.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        by_hash.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        "the fixture needs hash order to disagree with authoring order"
    );

    let order = cache.linear_stream(SPACE).expect("stream");
    assert_eq!(order[0], id(&root), "the root still comes first");
    assert_eq!(
        order[1..].to_vec(),
        siblings.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        "ready siblings render in authored order"
    );
}

#[test]
fn linear_stream_places_a_late_authored_reply_after_its_parent_not_before() {
    // Causality beats time: a reply stamped *earlier* than its parent (a
    // skewed clock, an import) must still follow it.
    let mut cache = cache();
    let parent = node(vec![], NodeKind::Message, 1, "parent", 5_000);
    let reply = node(vec![id(&parent)], NodeKind::Message, 2, "reply", 1_000);
    let other = node(vec![], NodeKind::Message, 3, "another room root", 2_000);
    for wire in [&parent, &reply, &other] {
        cache.ingest_node(wire).expect("ingest");
    }
    let order = cache.linear_stream(SPACE).expect("stream");
    let position = |target: NodeId| order.iter().position(|n| *n == target).expect("present");
    assert!(
        position(id(&parent)) < position(id(&reply)),
        "a parent always precedes its child: {order:?}"
    );
    assert!(
        position(id(&other)) < position(id(&reply)),
        "the older root is out before the newer reply to a later parent"
    );
}

#[test]
fn layer2_replays_a_naming_op_and_matches_the_pure_resolver() {
    // A root post becomes a topic through the signed `CreateTopic` op: the node
    // itself never names its topic (RFC 001 §2.4), because the Hub is the
    // authority on which topic a root opens.
    let mut cache = cache();
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    cache.ingest_node(&root).expect("root");

    let topic_id = topic(0xab);
    let op = create_topic_op(topic_id, id(&root), 1_100);
    assert_eq!(
        cache
            .ingest_naming_op(&op, passband_core::NamingOrder::Recovery)
            .expect("naming op"),
        Ingest::Inserted
    );
    // Replaying the same op is a no-op, which is what makes delta replay safe.
    assert_eq!(
        cache
            .ingest_naming_op(&op, passband_core::NamingOrder::Recovery)
            .expect("replay"),
        Ingest::AlreadyPresent
    );

    // The cache's partition must equal what `passband-dag` derives from the same
    // inputs, computed here independently.
    let mut expected = SpaceState::new();
    expected.nodes.insert(id(&root), header(&root));
    let replicated = passband_dag::replay::replay(&mut expected, &[op]).expect("pure replay");
    assert_eq!(replicated.applied.len(), 1);

    let cached = cache.space_state(SPACE).expect("state");
    assert_eq!(cached.topics, expected.topics);
    assert_eq!(cached.merge_homes, expected.merge_homes);
    assert_eq!(cached.move_ledger, expected.move_ledger);

    let cached_ownership = cache.ownership(SPACE).expect("ownership");
    let expected_ownership = ownership::resolve(&expected);
    assert_eq!(
        cached_ownership.home_of(&id(&root)),
        expected_ownership.home_of(&id(&root)),
        "the cached home must match the single pure resolver"
    );
    assert_eq!(
        cached_ownership, expected_ownership,
        "the whole cached partition must match the pure resolver"
    );
    assert_eq!(
        cache.topic_leaves(SPACE, topic_id).expect("leaves"),
        ownership::leaves_for(&expected_ownership, topic_id, &expected)
    );
}

#[test]
fn layer2_survives_reopening_the_file() {
    // A mirror that loses its partition on restart would re-derive it wrong the
    // first time a naming op arrives for a topic it forgot.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cache.sqlite");

    let topic_id = topic(0x5c);
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let op = create_topic_op(topic_id, id(&root), 1_100);
    {
        let mut cache = SpaceCache::open(&path).expect("open");
        cache
            .register_space(SpaceConfig {
                space_id: SPACE,
                visibility: SpaceVisibility::PublicSigned,
            })
            .expect("register");
        cache.ingest_node(&root).expect("root");
        cache
            .ingest_naming_op(&op, passband_core::NamingOrder::Recovery)
            .expect("op");
    }

    let cache = SpaceCache::open(&path).expect("reopen");
    let layer2 = cache.layer2(SPACE).expect("layer2");
    assert!(
        layer2.topics.contains_key(&topic_id),
        "topic must still be there after reopen"
    );
    assert_eq!(cache.linear_stream(SPACE).expect("stream").len(), 1);
}
