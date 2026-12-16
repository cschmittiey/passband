//! A client's `naming_ops` table is not a `seq` stream: it orders by SQLite
//! `rowid`, which is insertion order, and an optimistically-applied local op
//! enters it *before* the Hub sequenced it (RFC 001 §3.6, `REQ-DAG-13`).
//!
//! So the cache cannot tell "this op was sequenced here" from "this op was
//! written here first". Calling [`passband_dag::replay_seq`] over `rowid` order
//! therefore claims an authority the table does not have: an op the client
//! authored while offline gets a lower rowid than remote ops the Hub sequenced
//! earlier, and replaying in that order reorders the Hub's decisions.
//!
//! The contract these tests pin: the client only uses seq order for ops it
//! actually received in stream order, and any op whose position is not stream
//! order keeps the seq-less recovery rule (RFC 003 §1.4) rather than a made-up
//! `rowid` order.

mod common;

use common::{SPACE, create_topic_op, node, topic};
use passband_core::sync::{FrameLog, apply_log};
use passband_core::{SpaceCache, SpaceConfig};
use passband_proto::{
    Frame, LensKind, NamingOpKind, NodeKind, SignedNamingOp, SpaceVisibility, TopicId,
};

fn cache() -> SpaceCache {
    let cache = SpaceCache::open_in_memory().expect("cache");
    cache
        .register_space(SpaceConfig {
            space_id: SPACE,
            visibility: SpaceVisibility::PublicSigned,
        })
        .expect("register");
    cache
}

fn topics(cache: &SpaceCache) -> Vec<(TopicId, String)> {
    let state = cache.space_state(SPACE).expect("state");
    let mut rows: Vec<_> = state
        .topics
        .values()
        .map(|row| (row.topic_id, row.slug.clone()))
        .collect();
    rows.sort();
    rows
}

/// A `Rename` of `topic_id` whose client clock is `at_ms`.
fn rename_op(topic_id: TopicId, slug: &str, at_ms: i64) -> SignedNamingOp {
    common::naming_op(
        None,
        at_ms,
        NamingOpKind::Rename {
            topic_id,
            slug: slug.to_owned(),
        },
    )
}

/// A `Name` carve of `tops` into `topic_id` (RFC 001 §3.3).
fn name_op(topic_id: TopicId, tops: Vec<passband_proto::NodeId>, slug: &str) -> SignedNamingOp {
    common::naming_op(
        None,
        2_000,
        NamingOpKind::Name {
            topic_id,
            tops,
            slug: slug.to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}

// r[verify req-dag-13]
#[test]
fn an_optimistic_local_op_does_not_outrank_an_earlier_sequenced_remote_op() {
    // The reviewer's case, made **order-sensitive**: the local and remote ops
    // must not commute, or the assertion holds under either order and proves
    // nothing.
    //
    // The client carves `tangent` offline, so its `rowid` is 1. Later the Hub's
    // stream arrives with a `Rename` of that same topic, sequenced *before* the
    // local carve was ever uploaded.
    //
    // Under `rowid` order the carve applies first and the rename second, so the
    // final slug is the Hub's `general-renamed`. Under the recovery order the
    // rename (t=500) runs first and *fails* — the topic it names does not exist
    // yet — then the carve opens the topic as `tangent`. Two different answers
    // from the same two ops, which is the whole point: `rowid` is not `seq`.
    //
    // The assertion is the *recovery* answer, because that is the honest rule
    // for an op with no known stream position (RFC 003 §1.4).
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let general = topic(0x51);
    let tangent = topic(0x52);

    // A branch the carve can take: `general` is root + two replies, so carving
    // one reply leaves content behind (`WholeTopic` would refuse a full take).
    let branch = node(vec![root_id], NodeKind::Message, 2, "branch", 1_100);
    let branch_id = common::id(&branch);
    let sibling = node(vec![root_id], NodeKind::Message, 3, "sibling", 1_200);

    let mut client = cache();
    let mut first = FrameLog::new(SPACE);
    for frame in [
        Frame::Node(root.clone()),
        Frame::Node(branch.clone()),
        Frame::Node(sibling),
        Frame::NamingOp(create_topic_op(general, root_id, 1_000)),
    ] {
        first.push(frame);
    }
    apply_log(&mut client, &first).expect("seed the room");

    // The optimistic local carve: stored before the Hub ever saw it, at rowid 1.
    let local = name_op(tangent, vec![branch_id], "tangent");
    client
        .ingest_naming_op(&local, passband_core::NamingOrder::Recovery)
        .expect("the local carve applies");
    assert_eq!(
        topics(&client),
        vec![
            (general, "general".to_owned()),
            (tangent, "tangent".to_owned()),
        ],
        "the local carve is visible immediately"
    );

    // The Hub's stream now arrives: a rename of the topic the local carve
    // created, sequenced before the carve was uploaded.
    let mut from_hub = FrameLog::new(SPACE);
    from_hub.push(Frame::NamingOp(rename_op(tangent, "hub-won", 500)));
    apply_log(&mut client, &from_hub).expect("apply the Hub's stream");

    // One op with a real stream position, one without: not a stream (RFC 001
    // §3.6), so the recovery rule decides and `rowid` must not.
    assert!(
        !client.naming_order_is_stream_order(SPACE).unwrap(),
        "an optimistic local op means the table is not a seq stream"
    );
    assert_eq!(
        topics(&client),
        vec![
            (general, "general".to_owned()),
            (tangent, "tangent".to_owned()),
        ],
        "the rename names a topic that does not exist yet at its own position, \
         so the local carve keeps the slug it signed. A rowid replay would have \
         applied the carve first and landed on `hub-won` instead."
    );
}

// r[verify req-dag-13]
#[test]
fn a_client_whose_ops_all_arrived_in_stream_order_keeps_stream_order() {
    // The complement: when every stored op came from a Hub frame in the order the
    // Hub sent it, the table *is* the stream and replaying by `rowid` is replaying
    // by `seq`. That is the case `replay_seq` is for, and the cache has to be able
    // to say so rather than guess.
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let general = topic(0x61);
    let tangent = topic(0x62);

    let branch = node(vec![root_id], NodeKind::Message, 2, "branch", 1_100);
    let branch_id = common::id(&branch);
    let sibling = node(vec![root_id], NodeKind::Message, 3, "sibling", 1_200);

    let mut client = cache();
    let mut log = FrameLog::new(SPACE);
    for frame in [
        Frame::Node(root),
        Frame::Node(branch),
        Frame::Node(sibling),
        Frame::NamingOp(create_topic_op(general, root_id, 1_000)),
        Frame::NamingOp(name_op(tangent, vec![branch_id], "later-clock")),
        // Authored *earlier* but sequenced after the carve: only stream order
        // gets this right.
        Frame::NamingOp(rename_op(tangent, "earlier-clock", 10)),
    ] {
        log.push(frame);
    }
    apply_log(&mut client, &log).expect("apply the stream");

    assert!(
        client.naming_order_is_stream_order(SPACE).unwrap(),
        "every op arrived from the Hub's stream"
    );
    assert_eq!(
        topics(&client),
        vec![
            (general, "general".to_owned()),
            (tangent, "earlier-clock".to_owned()),
        ],
        "the stream order is preserved, not the client clock"
    );
}
