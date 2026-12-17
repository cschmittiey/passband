//! Randomized op sequences: the partition invariants must hold after *every*
//! step, refusals must be atomic, and a live sequence must be reproducible from
//! the signed naming-op log alone.

mod common;

use common::*;
use minicbor::bytes::ByteArray;
use passband_dag::carve::preview;
use passband_dag::ops::{move_run, name, rename, unname};
use passband_dag::ownership::resolve;
use passband_dag::{NodeHeader, PostTarget, SpaceState, post, replay};
use passband_proto::{
    LensKind, NamingOpKind, NodeKind, PrincipalId, Signature, SignedNamingOp, SpaceId, TopicId,
};

/// Deterministic xorshift so a failure is reproducible from the seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 { 0 } else { self.next() % bound }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// Builds a pseudo-random thread in `general`: 12 replies whose parents are
/// earlier nodes, so the graph gains branches and merges.
fn random_graph(seed: u64) -> (SpaceState, TopicId) {
    let (mut space, general) = seeded();
    let mut rng = Rng(seed | 1);
    let mut ids: Vec<u8> = vec![1];
    for id in 2..=12u8 {
        let parent_count = 1 + rng.below(2) as usize;
        let mut parents: Vec<u8> = Vec::new();
        for _ in 0..parent_count {
            let parent = *rng.pick(&ids);
            if !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        let kind = if id % 4 == 0 {
            NodeKind::SystemEvent
        } else if id == 7 {
            NodeKind::Proposal
        } else {
            NodeKind::Message
        };
        reply_kind(
            &mut space,
            id,
            &parents,
            general,
            kind,
            1_000 + i64::from(id) * 10,
        );
        ids.push(id);
    }
    (space, general)
}

fn signed(prev: Option<[u8; 32]>, at_ms: i64, op: NamingOpKind) -> SignedNamingOp {
    let mut record = SignedNamingOp {
        op_id: ByteArray::from([0u8; 32]),
        space_id: SpaceId([0x11; 32]),
        actor: PrincipalId([0x09; 32]),
        device_seq: 1,
        prev_op_id: prev.map(ByteArray::from),
        authored_at_ms: at_ms,
        op,
        proposal_ref: None,
        signature: Signature::Ed25519([0x22; 64]),
    };
    record.op_id = ByteArray::from(record.compute_op_id());
    record
}

/// Applies one naming op through the live code path, returning its signed
/// record.
fn apply_live(
    space: &mut SpaceState,
    prev: Option<[u8; 32]>,
    at_ms: i64,
    op: NamingOpKind,
) -> SignedNamingOp {
    let ctx = ctx(at_ms);
    match &op {
        NamingOpKind::Name {
            topic_id,
            tops,
            slug,
            default_lens,
        } => {
            name(space, tops, slug, *default_lens, ctx, *topic_id).expect("live name");
        },
        NamingOpKind::Move { tops, dest_topic } => {
            move_run(space, tops, *dest_topic, ctx).expect("live move");
        },
        NamingOpKind::Rename { topic_id, slug } => rename(space, *topic_id, slug).expect("rename"),
        NamingOpKind::Unname { topic_id } => unname(space, *topic_id).expect("unname"),
        NamingOpKind::CreateTopic { .. } => panic!("the sweep only produces carve ops"),
    }
    signed(prev, at_ms, op)
}

// r[related req-dag-05]
// r[verify req-dag-07]
// r[verify req-dag-08]
#[test]
fn every_step_of_a_random_sequence_keeps_the_partition_sound() {
    for seed in [
        0x9e37_79b9_u64,
        0x1234_5678,
        0xdead_beef,
        0x1,
        0x2,
        0x3,
        0x4,
        0x5,
    ] {
        let (mut space, _general) = random_graph(seed);
        let mut rng = Rng(seed ^ 0x5555);
        assert_invariants(&space);

        for step in 0u64..60 {
            let nodes: Vec<u8> = space.nodes.keys().map(|id| id.0[0]).collect();
            let topics: Vec<TopicId> = space.topics.keys().copied().collect();
            let before = space.clone();
            let at_ms = 10_000 + i64::try_from(step).unwrap_or(0) * 100;

            match rng.below(5) {
                0 => {
                    // Name a random run and check preview parity.
                    let top = nid(*rng.pick(&nodes));
                    let target = tid(120 + u8::try_from(step).expect("small"));
                    let source_home = resolve(&space).home_of(&top);
                    let plan = preview(&space, &[top]);
                    let outcome = name(
                        &mut space,
                        &[top],
                        &format!("t{step}"),
                        LensKind::Board,
                        ctx(at_ms),
                        target,
                    );
                    match (plan, outcome) {
                        (Ok(plan), Ok(topic)) => {
                            assert_eq!(
                                resolve(&space).members(topic),
                                plan.nodes,
                                "seed {seed} step {step}: preview disagreed with name"
                            );
                            assert_eq!(
                                Some(plan.home),
                                source_home,
                                "a carve's home is its tops' shared home"
                            );
                            assert_invariants(&space);
                        },
                        (Err(refusal), Err(other)) => assert_eq!(
                            refusal, other,
                            "seed {seed} step {step}: preview and name refused differently"
                        ),
                        (Ok(plan), Err(err)) => panic!(
                            "seed {seed} step {step}: preview returned {plan:?} but name refused with {err:?}"
                        ),
                        (Err(err), Ok(_)) => panic!(
                            "seed {seed} step {step}: preview refused with {err:?} but name succeeded"
                        ),
                    }
                },
                1 => {
                    let top = nid(*rng.pick(&nodes));
                    let dest = *rng.pick(&topics);
                    let outcome = move_run(&mut space, &[top], dest, ctx(at_ms));
                    match outcome {
                        Ok(()) => assert_invariants(&space),
                        Err(_) => assert_eq!(space, before, "a refusal must not mutate"),
                    }
                },
                2 => {
                    let topic = *rng.pick(&topics);
                    let slug = format!("s{}", rng.below(5));
                    match rename(&mut space, topic, &slug) {
                        Ok(()) => assert_invariants(&space),
                        Err(_) => assert_eq!(space, before, "a refusal must not mutate"),
                    }
                },
                3 => {
                    let topic = *rng.pick(&topics);
                    match unname(&mut space, topic) {
                        Ok(()) => assert_invariants(&space),
                        Err(_) => assert_eq!(space, before, "a refusal must not mutate"),
                    }
                },
                _ => {
                    // A fresh reply or a detached annotation: Post must never
                    // break the partition either.
                    let mut rng2 = Rng(seed ^ step ^ 0xabcd);
                    let id = 100 + u8::try_from(step).expect("small");
                    let parent = nid(*rng2.pick(&nodes));
                    let home = resolve(&space).home_of(&parent);
                    if let Some(home) = home {
                        post(
                            &mut space,
                            NodeHeader::topology(nid(id), vec![parent], NodeKind::Message, at_ms),
                            PostTarget::Topic(home),
                        )
                        .expect("reply into the parent's home");
                        assert_invariants(&space);
                    }
                },
            }
        }
    }
}

// r[verify req-dag-13]
#[test]
fn replaying_the_signed_log_rebuilds_the_live_state_byte_for_byte() {
    let (mut space, general, other) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    reply(&mut space, 3, &[2], general, 1_200);
    reply(&mut space, 4, &[2], general, 1_300);
    let start = space.clone();

    // A live sequence, each op signed as the Hub would append it.
    let mut previous: Option<[u8; 32]> = None;
    let mut log: Vec<SignedNamingOp> = Vec::new();

    let first = apply_live(
        &mut space,
        previous,
        2_000,
        NamingOpKind::Name {
            topic_id: tid(3),
            tops: vec![nid(3)],
            slug: "tangent".to_owned(),
            default_lens: LensKind::TopicStream,
        },
    );
    previous = Some(*first.op_id);
    log.push(first);

    let second = apply_live(
        &mut space,
        previous,
        2_100,
        NamingOpKind::Rename {
            topic_id: tid(3),
            slug: "tangent-renamed".to_owned(),
        },
    );
    previous = Some(*second.op_id);
    log.push(second);

    let third = apply_live(
        &mut space,
        previous,
        2_200,
        NamingOpKind::Move {
            tops: vec![nid(3)],
            dest_topic: other,
        },
    );
    previous = Some(*third.op_id);
    log.push(third);

    let fourth = apply_live(
        &mut space,
        previous,
        2_300,
        NamingOpKind::Name {
            topic_id: tid(4),
            tops: vec![nid(2)],
            slug: "branch".to_owned(),
            default_lens: LensKind::Board,
        },
    );
    previous = Some(*fourth.op_id);
    log.push(fourth);

    let fifth = apply_live(
        &mut space,
        previous,
        2_400,
        NamingOpKind::Unname { topic_id: tid(4) },
    );
    log.push(fifth);

    assert_invariants(&space);
    assert!(
        !space.topics.contains_key(&tid(4)),
        "the unname took effect"
    );

    // Replay in the order the ops were authored.
    let mut in_order = start.clone();
    let report = replay(&mut in_order, &log).expect("replay");
    assert_eq!(report.applied.len(), 5, "every op applied: {:?}", report);
    assert_eq!(in_order.topics, space.topics, "same topic rows");
    assert_eq!(in_order.merge_homes, space.merge_homes, "same merge homes");
    assert_eq!(in_order.move_ledger, space.move_ledger, "same ledger");
    assert_eq!(
        in_order.to_layer2(),
        space.to_layer2(),
        "byte-identical Layer 2"
    );

    // Replay in arrival order — the RFC 003 §1.4 HealPush case — must agree.
    let mut shuffled = start.clone();
    let mut reversed = log.clone();
    reversed.reverse();
    let report = replay(&mut shuffled, &reversed).expect("replay");
    assert_eq!(report.applied.len(), 5, "shuffled log still applies fully");
    assert_eq!(
        shuffled.to_layer2(),
        space.to_layer2(),
        "same result from any arrival order"
    );
    assert_eq!(
        shuffled.move_ledger, space.move_ledger,
        "ledger is order-independent"
    );

    // And replaying twice is a no-op in state. A log that creates and later
    // unnames a topic legitimately re-applies that pair — `Unname` erased the
    // evidence — so the partition is what has to match, not the report.
    let mut twice = start.clone();
    replay(&mut twice, &log).expect("replay");
    let second_pass = replay(&mut twice, &log).expect("replay again");
    assert_eq!(
        twice.to_layer2(),
        space.to_layer2(),
        "replay is state-idempotent"
    );
    assert_eq!(
        twice.move_ledger, space.move_ledger,
        "and cannot duplicate ledger rows: {:?} vs {:?}",
        twice.move_ledger, space.move_ledger
    );
    assert!(
        second_pass.skipped.is_empty(),
        "no op is refused on a second pass: {:?}",
        second_pass.skipped
    );

    // Ops whose evidence survives are recognised outright on the second pass.
    let mut renamed = start.clone();
    let only_rename = vec![log[1].clone()];
    replay(&mut renamed, &only_rename).expect("replay");
    let repeat = replay(&mut renamed, &only_rename).expect("replay again");
    assert!(
        repeat.applied.is_empty(),
        "an already-applied Rename is skipped: {:?}",
        repeat.applied
    );
}

// r[verify req-dag-13]
#[test]
fn replay_skips_ops_whose_invariants_no_longer_hold() {
    let (mut space, general, _other) = two_topics();
    reply(&mut space, 2, &[1], general, 1_100);
    let start = space.clone();

    // A Name for a node that does not exist in this state: skipped, not fatal.
    let broken = signed(
        None,
        3_000,
        NamingOpKind::Name {
            topic_id: tid(7),
            tops: vec![nid(99)],
            slug: "ghost".to_owned(),
            default_lens: LensKind::Stream,
        },
    );
    let mut replayed = start.clone();
    let report = replay(&mut replayed, &[broken]).expect("replay");
    assert_eq!(report.applied.len(), 0);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(replayed.to_layer2(), start.to_layer2(), "state untouched");
}

// r[verify req-dag-13]
// #134-5 review round 5 item 1: out-of-order arrival must apply in RFC 001
// §3.6 deterministic order, and an effect-free op must be reported `unchanged`
// rather than `skipped` so a storage layer can settle it permanently instead of
// retrying it after later history.
#[test]
fn replay_reports_effect_free_ops_as_unchanged_and_orders_arrivals_deterministically() {
    let (_space, general, _other) = two_topics();
    let start = _space;

    // Two racing renames from the same head: `early` authored first, `late`
    // second. Both are valid; deterministic order is (authored_at_ms, op_id), so
    // `late` must be the final slug regardless of arrival order.
    let early = signed(
        None,
        4_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "early".to_owned(),
        },
    );
    let late = signed(
        None,
        5_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "late".to_owned(),
        },
    );

    for arrival in [
        vec![early.clone(), late.clone()],
        vec![late.clone(), early.clone()],
    ] {
        let mut replayed = start.clone();
        let report = replay(&mut replayed, &arrival).expect("replay");
        assert_eq!(
            report.skipped.len(),
            0,
            "both renames are valid: {report:?}"
        );
        assert_eq!(
            replayed.topics[&general].slug, "late",
            "the later-authored rename wins independent of arrival order"
        );
    }

    // A same-slug Rename is effect-free: `applied` must not claim it changed
    // the state, and it must be reported in `unchanged` (settled), never
    // `skipped` (which means a missing prerequisite worth retrying).
    let noop = signed(
        None,
        6_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "general".to_owned(),
        },
    );
    let mut replayed = start.clone();
    let report = replay(&mut replayed, std::slice::from_ref(&noop)).expect("replay");
    assert!(
        report.applied.is_empty(),
        "effect-free op is not `applied`: {report:?}"
    );
    assert!(
        report.skipped.is_empty(),
        "effect-free op is not `skipped`: {report:?}"
    );
    assert_eq!(
        report.unchanged,
        vec![*noop.op_id],
        "effect-free op is `unchanged`"
    );
    assert_eq!(replayed.to_layer2(), start.to_layer2(), "state untouched");

    // Running the same settled op again after a later valid rename must not
    // flip the slug back.
    let rename = signed(
        None,
        7_000,
        NamingOpKind::Rename {
            topic_id: general,
            slug: "renamed".to_owned(),
        },
    );
    let mut replayed = start.clone();
    replay(&mut replayed, &[noop.clone(), rename.clone()]).expect("replay");
    assert_eq!(replayed.topics[&general].slug, "renamed");
}
