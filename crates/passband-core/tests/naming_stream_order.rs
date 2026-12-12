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
use passband_proto::NodeId;

/// The topic `general` in this fixture.
fn general_of() -> passband_proto::TopicId {
    topic(0xA1)
}

/// The carve of `m` into `c`, at its own stream position.
fn carve_of(m: NodeId) -> passband_proto::SignedNamingOp {
    common::naming_op(
        None,
        1_150,
        NamingOpKind::Name {
            topic_id: topic(0xA2),
            tops: vec![m],
            slug: "c".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
}
use passband_core::sync::{FrameLog, apply_log};
use passband_core::{Core, Environment, NodeSigner, SpaceCache, SpaceConfig};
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

// r[verify req-dag-13]
#[test]
fn an_archive_reordered_by_replay_is_not_recorded_as_a_stream() {
    // The reviewer's fourth finding on #131 round 2. `Core::replay` re-sorted an
    // archive with `causal_order` and then kept `FrameLog::stream_ordered`, which
    // `FrameLog::new` defaults to `true` — so an archive whose frame order is
    // whatever the exporter wrote was causally re-sorted and then replayed as
    // though the Hub had minted that order (`NamingOrder::Stream`).
    //
    // The property is about the *cache's own claim*, and it is observable without
    // an engine: `apply_log` on an unordered log records `stream_ordered = 0`, so
    // a later replay takes the recovery rule. That is what a re-sorted archive has
    // to look like on disk.
    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let reply = node(vec![root_id], NodeKind::Message, 2, "reply", 1_100);
    let reply_id = common::id(&reply);
    let general = topic(0x81);
    let tangent = topic(0x82);

    let create = create_topic_op(general, root_id, 2_000);
    let carve = common::naming_op(
        None,
        2_000,
        NamingOpKind::Name {
            topic_id: tangent,
            tops: vec![reply_id],
            slug: "tangent".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    // Authored *earlier* than the carve, so a timestamp sort moves it before it.
    let renaming = rename_op(tangent, "archived-rename", 500);

    // An exporter wrote the log first, in reverse dependency order, then the
    // nodes. That is not a stream, and the caller says so.
    let mut log = FrameLog::new(SPACE);
    for frame in [
        Frame::NamingOp(renaming),
        Frame::NamingOp(carve),
        Frame::NamingOp(create),
        Frame::Node(root),
        Frame::Node(reply),
    ] {
        log.push(frame);
    }
    let log = log.unordered();

    let mut client = cache();
    apply_log(&mut client, &log).expect("the archive applies");
    assert!(
        !client.naming_order_is_stream_order(SPACE).expect("order"),
        "an archive the caller declared unordered must not be recorded as a stream"
    );
    // The timestamp order is what recovery uses, and it puts the rename (t=500)
    // before the carve that opens its topic — so it cannot apply. That is the
    // real difference the flag guards: had the archive been recorded as a
    // stream, the exporter's own order would never have been consulted and the
    // same log would have landed on a different partition.
    assert_eq!(
        topics(&client),
        vec![
            (general, "general".to_owned()),
            (tangent, "tangent".to_owned()),
        ],
        "recovery order runs the rename before its subject exists and skips it"
    );
}

/// A signer for archives: `Core` needs one, and replay never verifies.
struct ArchiveSigner;

impl NodeSigner for ArchiveSigner {
    fn author(&self) -> passband_proto::PrincipalId {
        passband_proto::PrincipalId([0x22; 32])
    }
    fn device_seq(&self) -> u32 {
        1
    }
    fn sign(&self, _message: &[u8]) -> Result<passband_proto::Signature, String> {
        Ok(passband_proto::Signature::Ed25519([0x33; 64]))
    }
}

struct ArchiveClock;

impl Environment for ArchiveClock {
    fn now_ms(&self) -> i64 {
        1_700_000_000_000
    }
    fn nonce(&self) -> [u8; 16] {
        [0x44; 16]
    }
}

/// The finding-4 regression, through the **engine**.
///
/// `Core::replay` used to call `causal_order` unconditionally and then keep
/// `log.stream_ordered`. `causal_order` emits every node before every naming op,
/// so a log that really *is* the Space's `seq` order was re-sorted into the
/// recovery shape before being applied — the silent miseplacement #131 is about,
/// reached through the replay entry point instead of a frontier exchange.
///
/// The fixture is the owner's `q` counterexample as one stream: `Name(tops=[m])`
/// is sequenced before `q` is posted with parents `[m, x]`. Applied as given, `q`
/// merges back into `general` through `x`. Nodes-first, the carve's descendant
/// closure drags it into `c` and the anchor becomes `m`. Sabotaging `Core::replay`
/// back to an unconditional `causal_order` fails this on `home(q)`.
#[test]
fn replay_applies_a_stream_as_given_and_keeps_the_interleaving() {
    use passband_proto::StreamCursor;

    let root = node(vec![], NodeKind::Message, 1, "root", 1_000);
    let root_id = common::id(&root);
    let x = node(vec![root_id], NodeKind::Message, 2, "x", 1_100);
    let x_id = common::id(&x);
    let m = node(vec![root_id], NodeKind::Message, 3, "m", 1_200);
    let m_id = common::id(&m);
    // `q` merges `m` (now home in the carve) with `x` (still in `general`).
    let q = node(vec![m_id, x_id], NodeKind::Message, 4, "q", 1_300);
    let q_id = common::id(&q);

    let mut log = FrameLog::new(SPACE);
    log.cursor = Some(StreamCursor { epoch: 1, seq: 6 });
    // A Hub log states where it sits: frame `i` is `seq` `1 + i`. Without
    // positions the cache cannot claim the interleaving and uses the op-log
    // rule (`FrameLog::start_seq`), which is not what this test is about.
    log.start_seq = Some(1);
    // A log built from a Hub carries the merge anchors it recorded: `q`'s
    // continuing side is `x`, the parent still in the topic it was posted into
    // (RFC 001 §3.4). No `Frame` holds this (#69).
    log.merge_anchors = vec![(q_id, x_id)];
    for frame in [
        Frame::Node(root),
        Frame::NamingOp(create_topic_op(general_of(), root_id, 1_000)),
        Frame::Node(x),
        Frame::Node(m),
        Frame::NamingOp(carve_of(m_id)),
        Frame::Node(q),
    ] {
        log.push(frame);
    }

    let mut core = Core::open_in_memory(
        std::sync::Arc::new(ArchiveSigner),
        std::sync::Arc::new(ArchiveClock),
    )
    .expect("core");
    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register");

    core.replay(&log).expect("the stream applies");

    let state = core.cache().space_state(SPACE).expect("state");
    let home = passband_dag::ownership::resolve(&state);
    assert_eq!(
        home.home_of(&q_id),
        Some(general_of()),
        "a stream replayed as given keeps q in the room it was posted into"
    );
    assert_eq!(
        state.merge_homes.get(&q_id),
        Some(&x_id),
        "and the merge continues through the parent still in that room"
    );
}
