//! Replay has two orders, and only one of them is for a log that still has its
//! `seq` stream (RFC 001 §3.6, RFC 003 §1.4).
//!
//! [`replay`] sorts by `(prev_op_id causal edges, authored_at_ms, op_id)`. That
//! is the *recovery* order, for a Space rebuilt from a union of client caches
//! "without an unbroken `seq` stream". A Hub, Mirror or client that holds the
//! stream must not re-sort it: the seq order *is* the total order, and
//! `authored_at_ms` is a client clock that RFC 001 §2.5 lets lag.
//!
//! These tests pin both halves: the seq entry point applies its input verbatim,
//! and the recency order demonstrably diverges from it on the same log.

mod common;

use common::*;
use passband_dag::{NodeHeader, PostTarget, SpaceState, post, replay, replay_seq};
use passband_proto::{
    LensKind, NamingOpKind, NodeKind, PrincipalId, Signature, SignedNamingOp, SpaceId, TopicId,
};

/// A two-topic space with a branch the carve can take.
fn carved_space() -> (SpaceState, TopicId, TopicId) {
    let (mut space, general) = seeded();
    reply(&mut space, 2, &[1], general, 1_100);
    let other = tid(2);
    // A second top-level topic, so the carve has a legal destination pattern.
    post(
        &mut space,
        NodeHeader::topology(nid(9), vec![], NodeKind::Message, 1_050),
        PostTarget::NewTopic {
            topic_id: other,
            slug: "other".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("second root");
    (space, general, other)
}

fn name(topic: TopicId, tops: &[u8], slug: &str) -> NamingOpKind {
    NamingOpKind::Name {
        topic_id: topic,
        tops: tops.iter().map(|p| nid(*p)).collect(),
        slug: slug.to_owned(),
        default_lens: LensKind::Stream,
    }
}

fn rename(topic: TopicId, slug: &str) -> NamingOpKind {
    NamingOpKind::Rename {
        topic_id: topic,
        slug: slug.to_owned(),
    }
}

fn sign(at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: [0u8; 32].into(),
        space_id: SpaceId([0x11; 32]),
        actor: PrincipalId([0x09; 32]),
        device_seq: 1,
        prev_op_id: None,
        authored_at_ms: at_ms,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0x22; 64]),
    };
    record.op_id = record.compute_op_id().into();
    record
}

// r[verify req-dag-13]
#[test]
fn the_seq_order_entry_point_applies_its_input_verbatim() {
    // The #88 round-3 counterexample in pure form: the carve is authored at
    // t=2000, the dependent Rename at t=1000. In seq order the Rename follows the
    // carve and applies. Handed to `replay` (the recovery order) the Rename sorts
    // first and is skipped, because at that point its topic does not exist.
    let (start, general, _other) = carved_space();
    let carve = sign(2_000, name(tid(3), &[2], "tangent"));
    let renaming = sign(1_000, rename(tid(3), "tangent-renamed"));

    // The seq stream says: carve, then rename.
    let log = vec![carve.clone(), renaming.clone()];

    let mut in_seq = start.clone();
    let report = replay_seq(&mut in_seq, &log).expect("seq replay");
    assert_eq!(
        report.applied.len(),
        2,
        "both ops apply in seq order: {report:?}"
    );
    assert!(
        report.skipped.is_empty(),
        "the seq order never skips a live log: {report:?}"
    );
    assert_eq!(
        in_seq.topics.get(&tid(3)).map(|row| row.slug.as_str()),
        Some("tangent-renamed"),
        "the rename landed on the topic the carve opened"
    );

    // The same log in the same (seq) order through the recovery entry point is
    // exactly what #131 reports: the timestamp sort reorders it and loses the
    // rename.
    let mut recovery = start.clone();
    let report = replay(&mut recovery, &log).expect("recovery replay");
    assert_eq!(
        report.skipped,
        vec![*renaming.op_id],
        "the timestamp sort skips the dependent rename: {report:?}"
    );
    assert_ne!(
        recovery.to_layer2(),
        in_seq.to_layer2(),
        "the two orders really do produce different partitions"
    );
    // And `general` is untouched by the carve either way.
    assert_eq!(
        in_seq.topics.get(&general).map(|row| row.slug.as_str()),
        Some("general")
    );
}

// r[verify req-dag-13]
#[test]
fn the_seq_order_entry_point_does_not_re_sort_a_reversed_stream() {
    // A stream handed over back-to-front is not a seq stream; `replay_seq` applies
    // it as given and reports the op the order could not satisfy, rather than
    // silently re-ordering. That is the property that makes "the caller passed
    // seq order" checkable.
    let (start, _general, _other) = carved_space();
    let carve = sign(1_000, name(tid(3), &[2], "tangent"));
    let renaming = sign(2_000, rename(tid(3), "tangent-renamed"));

    let mut reversed = start.clone();
    let report = replay_seq(&mut reversed, &[renaming.clone(), carve.clone()]).expect("replay");
    assert_eq!(report.applied, vec![*carve.op_id]);
    assert_eq!(
        report.skipped,
        vec![*renaming.op_id],
        "the Rename asked for a topic that did not exist yet: {report:?}"
    );
    assert!(
        reversed.topics.get(&tid(3)).map(|row| row.slug.as_str()) == Some("tangent"),
        "the carve still opened its topic under the slug it signed"
    );
}

// r[verify req-dag-13]
#[test]
fn the_seq_order_entry_point_is_idempotent() {
    let (start, _general, _other) = carved_space();
    let log = vec![
        sign(1_000, name(tid(3), &[2], "tangent")),
        sign(2_000, rename(tid(3), "tangent-renamed")),
    ];
    let mut twice = start.clone();
    replay_seq(&mut twice, &log).expect("first pass");
    let second = replay_seq(&mut twice, &log).expect("second pass");
    assert_eq!(
        twice.to_layer2(),
        {
            let mut once = start.clone();
            replay_seq(&mut once, &log).expect("one pass");
            once.to_layer2()
        },
        "replaying the same seq stream twice changes nothing"
    );
    assert!(second.skipped.is_empty(), "and skips nothing: {second:?}");
}
