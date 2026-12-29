//! `Core::topic_rhythm`: the RFC 001 §4.1 liveness inputs a shell reads.
//!
//! The numbers are `passband_dag::rhythm`'s, unchanged. What these tests pin is
//! that the *core read* hands a shell exactly that answer for the states a
//! renderer actually meets — a topic nothing has landed in, one message with no
//! gaps yet, and rooms whose gap distribution has a median and sparse histogram
//! that can be checked by hand — plus the clock rules: the instant is the
//! caller's, it is echoed back, and it never enters the measurement, because a
//! liveness read that moved with the clock would make one topic answer
//! differently at two moments (the stale-score problem RFC 001 §4.1 exists to
//! avoid).

mod common;

use std::sync::Arc;

use common::{SPACE, create_topic_op, node, topic};
use passband_core::{Core, NodeSigner, SpaceCache, SpaceConfig, SystemEnvironment};
use passband_proto::{
    NodeId, NodeKind, PrincipalId, ReactionPayload, Signature, SpaceId, SpaceVisibility, TopicId,
    node_id,
};

/// Signs with the fixture `me()` identity's certified device key, so the
/// drafts core signs really verify against that identity's key log (#191).
struct TestSigner(common::Identity);

impl NodeSigner for TestSigner {
    fn author(&self) -> PrincipalId {
        self.0.principal
    }
    fn device_seq(&self) -> u32 {
        self.0.device_seq
    }
    fn sign(&self, message: &[u8]) -> Result<Signature, String> {
        Ok(self.0.sign_message(message))
    }
}

fn core() -> Core {
    let core = Core::open_in_memory(
        Arc::new(TestSigner(common::me())),
        Arc::new(SystemEnvironment),
    )
    .expect("in-memory core");
    core.register_space(SpaceConfig {
        space_id: SPACE,
        visibility: SpaceVisibility::PublicSigned,
    })
    .expect("register space");
    common::install_fixture_identities(core.cache());
    core
}

/// Seeds `core`'s mirror the way a sync would: a causal chain of messages, then
/// the `CreateTopic` that makes them a room. Returns the topic id and the node
/// ids in causal order.
fn room(core: &mut Core, byte: u8, times: &[i64]) -> (TopicId, Vec<NodeId>) {
    let topic_id = topic(byte);
    let mut ids: Vec<NodeId> = Vec::with_capacity(times.len());
    for (index, at_ms) in times.iter().enumerate() {
        let parents = ids.last().copied().into_iter().collect::<Vec<_>>();
        let wire = node(
            parents,
            NodeKind::Message,
            // `(space, author, nonce)` is unique per stored node; the index is.
            u8::try_from(index + 1).expect("small fixture"),
            "a message",
            *at_ms,
        );
        common::ingest(core.cache_mut(), &wire).expect("ingest");
        ids.push(node_id(&wire.envelope));
    }
    common::ingest_op(
        core.cache_mut(),
        &create_topic_op(topic_id, ids[0], times[0]),
    )
    .expect("create topic");
    (topic_id, ids)
}

#[test]
fn a_topic_with_nothing_in_it_has_no_evidence_not_a_zero_score() {
    let core = core();
    // Two distinct absences: a topic the partition knows and one it has never
    // heard of. A renderer must treat both as "young, alive" — never as
    // "infinitely quiet", which a zero score would say.
    for candidate in [topic(0x21), topic(0x22)] {
        let rhythm = core
            .topic_rhythm(SPACE, candidate, 1_800_000_000_000)
            .expect("rhythm");
        assert_eq!(rhythm.last_authored_ms, 0, "no authoring time to report");
        assert_eq!(rhythm.median_gap_ms, 0);
        assert_eq!(rhythm.gap_count, 0);
        assert!(
            rhythm.log_gap_histogram.is_none(),
            "no nodes is `no evidence`, which is not an empty histogram"
        );
    }
}

#[test]
fn a_one_message_topic_is_measured_and_has_no_gaps() {
    let mut core = core();
    let (general, _) = room(&mut core, 0x23, &[1_700_000_000_000]);

    let rhythm = core
        .topic_rhythm(SPACE, general, 1_700_000_500_000)
        .expect("rhythm");
    assert_eq!(rhythm.last_authored_ms, 1_700_000_000_000);
    assert_eq!(rhythm.gap_count, 0, "one node has no gap after it");
    assert_eq!(rhythm.median_gap_ms, 0);
    assert_eq!(
        rhythm.log_gap_histogram,
        Some(Vec::new()),
        "one node is evidence with no gaps: an empty histogram, not a missing one"
    );
}

#[test]
fn median_and_histogram_are_the_arithmetic_a_renderer_expects() {
    let mut core = core();
    // Gaps of 1 s, 4 s, 2 s in causal order — sorted: 1000, 2000, 4000.
    // `log_gap_bucket` with a 1000 ms base and a 5/4 ratio puts those in buckets
    // 1, 4 and 7 respectively (1 in bucket 1 starts at 1000 ms; bucket 4 at
    // ~1953 ms; bucket 7 at ~3814 ms), so the sparse histogram is one gap each.
    let (general, _) = room(
        &mut core,
        0x24,
        &[1_000_000, 1_001_000, 1_005_000, 1_007_000],
    );

    let rhythm = core
        .topic_rhythm(SPACE, general, 1_008_000)
        .expect("rhythm");
    assert_eq!(rhythm.last_authored_ms, 1_007_000);
    assert_eq!(rhythm.gap_count, 3, "four nodes make three gaps");
    assert_eq!(rhythm.median_gap_ms, 2_000, "the middle of 1 s, 2 s, 4 s");
    let histogram = rhythm.log_gap_histogram.expect("histogram");
    assert_eq!(histogram, vec![(1_u8, 1_u32), (4, 1), (7, 1)]);
    assert!(
        histogram.iter().all(|(bucket, _)| *bucket < 60),
        "buckets stay inside the pinned 60"
    );
    assert_eq!(
        histogram.iter().map(|(_, count)| count).sum::<u32>(),
        rhythm.gap_count,
        "the histogram accounts for every measured gap"
    );
}

#[test]
fn an_even_gap_count_takes_the_mean_of_the_middle_pair() {
    let mut core = core();
    // Gaps of 1 s, 4 s, 2 s, 8 s — sorted: 1000, 2000, 4000, 8000. An even count
    // has no middle element, so the median is (2000 + 4000) / 2.
    let (general, _) = room(
        &mut core,
        0x25,
        &[1_000_000, 1_001_000, 1_005_000, 1_007_000, 1_015_000],
    );

    let rhythm = core
        .topic_rhythm(SPACE, general, 1_020_000)
        .expect("rhythm");
    assert_eq!(rhythm.gap_count, 4);
    assert_eq!(rhythm.median_gap_ms, 3_000);
    let buckets: Vec<u8> = rhythm
        .log_gap_histogram
        .expect("histogram")
        .into_iter()
        .map(|(bucket, _)| bucket)
        .collect();
    assert_eq!(buckets, vec![1, 4, 7, 10], "8 s lands in bucket 10");
}

#[test]
fn gaps_are_measured_in_causal_order_and_never_go_negative() {
    let mut core = core();
    // The child claims a time before its parent. Arrival order, or an unsigned
    // subtraction, would make this an enormous gap; DAG order with a saturating
    // difference measures it as no gap at all.
    let (general, _) = room(&mut core, 0x26, &[1_000_000, 999_000]);

    let rhythm = core
        .topic_rhythm(SPACE, general, 1_000_000)
        .expect("rhythm");
    assert_eq!(rhythm.last_authored_ms, 999_000);
    assert_eq!(rhythm.gap_count, 1, "the edge is still measured");
    assert_eq!(rhythm.median_gap_ms, 0, "a reversed pair is no gap");
    assert_eq!(rhythm.log_gap_histogram, Some(vec![(0, 1)]));
}

#[test]
fn an_annotation_rides_its_target_and_adds_no_gap() {
    let mut core = core();
    let (general, ids) = room(&mut core, 0x27, &[1_000_000, 1_003_000]);
    let before = core
        .topic_rhythm(SPACE, general, 9_999_999)
        .expect("rhythm");
    assert_eq!(before.gap_count, 1);

    // A detached reaction is not topology (RFC 001 §2.3, `REQ-DAG-11`): it rides
    // its target's home but is not an authored step in the room's pace.
    let reaction = common::other().annotation(
        SPACE,
        NodeKind::Reaction,
        passband_proto::NodePayload::Reaction(ReactionPayload {
            emote_ref: passband_proto::EmoteRef::Unicode {
                value: "wave".to_owned(),
            },
            placement: None,
            remove: false,
        }),
        0x77,
        Some(ids[0]),
        1_500_000,
    );
    common::ingest(core.cache_mut(), &reaction).expect("ingest");

    let after = core
        .topic_rhythm(SPACE, general, 9_999_999)
        .expect("rhythm");
    assert_eq!(
        after, before,
        "an annotation must not change the room's measured pace"
    );
}

#[test]
fn the_clock_is_the_callers_and_never_part_of_the_measurement() {
    let mut core = core();
    let (general, _) = room(&mut core, 0x28, &[1_000_000, 1_001_000, 1_003_000]);

    let early = core
        .topic_rhythm(SPACE, general, 1_010_000)
        .expect("rhythm");
    let late = core
        .topic_rhythm(SPACE, general, 1_900_000)
        .expect("rhythm");
    assert_eq!(
        early, late,
        "the measurement depends on authored content alone; the instant is the caller's"
    );
}

#[test]
fn a_space_this_cache_does_not_hold_reads_as_no_evidence_like_its_siblings() {
    // `topics` and `ownership_defects` answer an unregistered Space with an empty
    // list rather than an error (a shell asks about Spaces it registered). A
    // rhythm read has to agree with them: empty is empty. What it must never do
    // is invent numbers, which the zeros below check.
    let core = core();
    let other = SpaceId([0x99; 32]);
    assert!(
        core.topics(other).expect("topics").is_empty()
            && core.ownership_defects(other).expect("defects").is_empty()
    );
    let rhythm = core.topic_rhythm(other, topic(0x29), 1).expect("rhythm");
    assert_eq!(rhythm.last_authored_ms, 0);
    assert_eq!(rhythm.gap_count, 0);
    assert!(rhythm.log_gap_histogram.is_none());
}

#[test]
fn the_engine_read_is_the_pure_function_on_the_rebuilt_state() {
    // The FFI method is a thin wrapper: `Core::topic_rhythm` runs
    // `passband_dag::rhythm` over `cache.space_state`. This asserts the seam, so
    // a shell's numbers cannot drift from the protocol's definition.
    let mut core = core();
    let (general, _) = room(&mut core, 0x2A, &[5_000, 6_500, 9_500, 20_000]);
    let state = SpaceCache::space_state(core.cache(), SPACE).expect("state");
    assert_eq!(
        core.topic_rhythm(SPACE, general, 1).expect("rhythm"),
        passband_dag::rhythm(&state, general, 1)
    );
    assert_eq!(
        core.topic_rhythm(SPACE, general, 1)
            .expect("rhythm")
            .gap_count,
        3
    );
}
