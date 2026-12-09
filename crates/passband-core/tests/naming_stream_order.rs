//! A client folding a Hub's naming stream applies it in **stream order**.
//!
//! RFC 001 §3.6 fixes the total order of `SignedNamingOp`s by space `seq`, and
//! RFC 003 §2.3 delivers Layer 2 to a client as the verified `SignedNamingOp`
//! suffix in that order. So a client's catch-up path is a `seq` path: it holds
//! the stream and must not re-sort it. `(prev_op_id, authored_at_ms, op_id)` is
//! only for a copy rebuilt without the stream (RFC 003 §1.4).
//!
//! The divergence needs a client clock that lags: a carve authored at t=2000
//! followed by a dependent `Rename` at t=1000 applies in stream order and loses
//! the `Rename` under a timestamp sort. It shows up in the client's *whole-log*
//! replay — the pass that runs when an op arrived ahead of the node it names
//! (`naming_ops.applied = 0`) and the batch finally carries that node. Feeding
//! ops one at a time hides it, because the previous pass left the earlier layer
//! rows in place as anchors; a rebuilt-from-log pass has none.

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

/// Every named topic of the fixture Space, ordered, so a failure names the rows.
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

// r[verify req-dag-13]
#[test]
fn a_client_whole_log_replay_follows_the_stream_order_not_the_client_clock() {
    // A root, a reply to carve, then the #113 counterexample: the carve stamped
    // with the later clock, its dependent `Rename` with the earlier one.
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let reply = node(vec![root_id], NodeKind::Message, 2, "reply", 1_100);
    let reply_id = common::id(&reply);
    let general = topic(0x31);
    let tangent = topic(0x32);

    // The suffix as a Hub serves it: the signed ops in `seq` order, then the
    // nodes they name (an archive/frontier reply may lead with the log, which is
    // exactly why the retry pass exists).
    let mut log = FrameLog::new(SPACE);
    for frame in [
        Frame::NamingOp(create_topic_op(general, root_id, 2_000)),
        Frame::NamingOp(common::naming_op(
            None,
            2_000,
            NamingOpKind::Name {
                topic_id: tangent,
                tops: vec![reply_id],
                slug: "tangent".to_owned(),
                default_lens: LensKind::Stream,
            },
        )),
        Frame::NamingOp(rename_op(tangent, "tangent-renamed", 1_000)),
        Frame::Node(root),
        Frame::Node(reply),
    ] {
        log.push(frame);
    }

    let mut client = cache();
    let outcome = apply_log(&mut client, &log).expect("apply the stream");
    assert_eq!(
        outcome.skipped_ops, 0,
        "a client replaying its Hub's log in stream order never skips an op"
    );
    assert_eq!(
        topics(&client),
        vec![
            (general, "general".to_owned()),
            (tangent, "tangent-renamed".to_owned()),
        ],
        "the rename applied to the topic the carve opened"
    );
}

// r[verify req-dag-13]
#[test]
fn a_client_conflict_keeps_the_last_streamed_write() {
    // Two `Rename`s of the same topic whose clocks are the reverse of the stream
    // order. The stream is the order, so the second one is the client's final
    // answer — the same one the Hub and every other reader holds.
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let general = topic(0x41);

    let mut log = FrameLog::new(SPACE);
    for frame in [
        Frame::NamingOp(create_topic_op(general, root_id, 2_000)),
        Frame::NamingOp(rename_op(general, "first-streamed", 9_000)),
        Frame::NamingOp(rename_op(general, "second-streamed", 1_000)),
        Frame::Node(root),
    ] {
        log.push(frame);
    }

    let mut client = cache();
    apply_log(&mut client, &log).expect("apply the stream");
    assert_eq!(
        topics(&client),
        vec![(general, "second-streamed".to_owned())],
        "the client lands on the same winner the Hub sequenced"
    );
}
