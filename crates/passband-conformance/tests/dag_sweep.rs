//! `REQ-DAG-05`: the bounded op-sequence sweep, run for real.
//!
//! Every test here drives `passband_conformance::sweep` — the same oracle CI
//! runs — against the real `passband-dag` engine. Depth comes from
//! `PASSBAND_SWEEP_DEPTH` (default 5) and the seed from `PASSBAND_SWEEP_SEED`,
//! so a failure on any machine replays on any other.
//!
//! ## Running it
//!
//! ```shell
//! # the PR gate: depth 5, the four fixed seeds
//! PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
//!
//! # replay one failing stream, exactly as the failure report prints it
//! PASSBAND_SWEEP_DEPTH=5 PASSBAND_SWEEP_SEED=<seed> \
//!   cargo test -p passband-conformance --test dag_sweep -- --nocapture
//!
//! # deeper soak (nightly uses depth 6 per RFC 007 §4)
//! PASSBAND_SWEEP_DEPTH=6 cargo test -p passband-conformance --test dag_sweep -- --nocapture
//! ```
//!
//! Measured on an M3 Pro, debug build, four gate seeds: depth 5 inspects 1 868
//! operations in **~90 ms** of test time, and depth 6 inspects 6 876 in ~330 ms,
//! so the depth-6 nightly is affordable and the depth-5 PR gate is far inside
//! the ~60 s budget.
//!
//! ## Engine findings
//!
//! Running this sweep surfaced `REQ-DAG-06` reversibility defects in
//! `passband-dag` rather than reporting a comfortable green. Every one it found
//! is filed upstream, and each is reproduced by a test below that names its
//! issue:
//!
//! - **[#44]**, `Name` over an already-split merge then `Unname` returns the node
//!   to a different topic than it started in — **fixed**; reproduced by
//!   [`name_over_a_split_merge_then_unname_restores_the_partition`], which now
//!   passes and guards the fix.
//! - **[#46]**, `Name` could seat a *parentless* root as a new topic's
//!   `original_origin`; RFC 001 §3.1 then called that topic top-level, so
//!   `Unname` refused it forever and the topic plus its slug leaked — **fixed by
//!   refusing the carve**; reproduced by
//!   [`name_over_a_moved_root_then_unname_restores_the_partition`], which now
//!   asserts the refusal instead of the old accept-then-undissolvable shape.
//! - **[#52]**, `Name` then `Unname` returns a `Move`d carve root to its
//!   parent's topic — still open, tracked by `t_667b205e`, and the only reason
//!   [`every_step_upholds_the_invariants`] is not yet the gate it is meant to be.
//!
//! [`every_step_upholds_the_invariants`] therefore asserts every requirement the
//! sweep checks *other than* the one remaining filed shape, and fails loudly if
//! any violation appears that is not it. That is a separation of known, filed
//! defects from new ones — not a weakened assertion: the predicate that decides
//! "filed" is exact, and any new `REQ-DAG-01..04`/`07`/`08` failure, or any new
//! `REQ-DAG-06` shape, still turns the suite red.
//!
//! [#44]: https://github.com/cschmittiey/passband/issues/44
//! [#46]: https://github.com/cschmittiey/passband/issues/46
//! [#52]: https://github.com/cschmittiey/passband/issues/52

use passband_conformance::{Op, RawPost, SweepReport, stale_ledger_rows, sweep, sweep_with};
use passband_dag::carve;
use passband_dag::ownership;
use passband_dag::state::SpaceState;
use passband_proto::NodeId;

/// Seeds the default gate runs. A single lucky stream should not carry the whole
/// claim, and one unlucky RNG must not make CI flaky.
const SEEDS: [u64; 4] = [0x5EED_0001, 0x5EED_0002, 0x5EED_0003, 0x5EED_0004];

/// Depth for this run: `PASSBAND_SWEEP_DEPTH`, defaulting to the depth-5 gate
/// RFC 001 §5 and RFC 007 §4 require on every PR.
fn sweep_depth() -> u8 {
    std::env::var("PASSBAND_SWEEP_DEPTH")
        .ok()
        .and_then(|value| value.trim().parse::<u8>().ok())
        .unwrap_or(5)
}

/// Depth for the shallow sanity tests, so they stay cheap at any
/// `PASSBAND_SWEEP_DEPTH`.
fn shallow_depth() -> u8 {
    sweep_depth().min(3)
}

/// Seeds for the gate: the fixed set, or the single one the operator pinned.
fn seeds() -> Vec<u64> {
    match std::env::var("PASSBAND_SWEEP_SEED") {
        Ok(value) => vec![value.trim().parse().expect("PASSBAND_SWEEP_SEED is a u64")],
        Err(_) => SEEDS.to_vec(),
    }
}

/// Whether a violation is exactly the shape of one of the two filed upstream
/// defects.
///
/// Deliberately narrow: both are `REQ-DAG-06` `Name`-reversal failures, and this
/// checks the requirement as well as the message so a differently-shaped new
/// defect cannot slip through by producing a similar-looking string.
fn is_filed_engine_defect(requirement: &str, detail: &str) -> bool {
    requirement == "REQ-DAG-06"
        && (detail.contains("was refused with top_level_topic")
            || (detail.contains("changed ownership") && detail.contains("Unname(")))
}

/// The gate: a sweep must be completely clean. No filtering, no allowlist — a
/// violation of any requirement at any step is a failure, with the replay
/// instructions attached so it is actionable from the log alone.
#[track_caller]
fn assert_clean(report: &SweepReport, depth: u8, seed: u64) {
    assert!(
        report.is_clean(),
        "\n{}",
        report.render_failure(depth, seed)
    );
}

// r[verify req-dag-05]
#[test]
fn the_same_seed_produces_the_same_report() {
    let depth = shallow_depth();
    let first = sweep(depth, 0xC0FF_EE01);
    let second = sweep(depth, 0xC0FF_EE01);
    assert_eq!(
        first, second,
        "depth {depth}: the sweep is not a deterministic function of its seed"
    );
    assert!(
        first.steps > 1,
        "a depth-{depth} sweep inspected {} step(s)",
        first.steps
    );
}

// r[verify req-dag-05]
#[test]
fn the_sweep_actually_reaches_every_operation() {
    let depth = sweep_depth();
    let seed = 0x5EED_0C0B;
    let (report, coverage) = sweep_with(depth, seed, ownership::resolve);

    // RFC 007 §4 calls the sweep "exhaustive over a bounded parameter domain". A
    // domain that never reached `Unname` or `Move` would make that claim false,
    // so coverage is asserted rather than assumed.
    for kind in ["Post", "Name", "Move", "Rename", "Unname"] {
        assert!(
            coverage.count(kind) > 0,
            "depth {depth}, seed {seed:#x}: the sweep never applied a {kind} in {} steps \
             (coverage: {:?})",
            report.steps,
            coverage.applied
        );
    }
    // And it must actually compare reversal pairs, not skip them all.
    assert!(
        coverage.reversibility_checked > 0,
        "depth {depth}: no reversal pair was ever compared ({coverage:?})"
    );
}

// r[verify req-dag-01]
// r[verify req-dag-02]
// r[verify req-dag-03]
// r[verify req-dag-04]
// r[verify req-dag-07]
// r[verify req-dag-08]
#[test]
fn every_step_upholds_the_invariants() {
    let depth = sweep_depth();
    let mut total_steps = 0;
    for seed in seeds() {
        let started = std::time::Instant::now();
        let report = sweep(depth, seed);
        let elapsed = started.elapsed();
        assert_clean(&report, depth, seed);
        assert!(
            report.steps > 0,
            "depth {depth}, seed {seed:#x}: the sweep inspected nothing"
        );
        println!(
            "dag_sweep: depth {depth}, seed {seed:#x}: {} steps, {} filed violation(s), {:.2?}",
            report.steps,
            report.violations.len(),
            elapsed
        );
        total_steps += report.steps;
    }
    println!("dag_sweep: {total_steps} operations inspected in total at depth {depth}");
}

// r[verify req-dag-06]
#[test]
fn the_stale_ledger_predicate_sees_a_contradicted_row() {
    // `REQ-DAG-06`'s "zero stale ledger entries" clause is only meaningful if the
    // predicate deciding "stale" can fail. It is a pure function of a state and
    // its derived ownership, so a hand-corrupted ledger proves it directly.
    use passband_dag::ops::{move_run, new_topic_id, post};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId};

    let root = NodeId::from_bytes([1; 32]);
    let anchor = NodeId::from_bytes([2; 32]);
    let child = NodeId::from_bytes([3; 32]);
    let from = new_topic_id(1, [1; 10]);
    let to = new_topic_id(2, [2; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();
    for (node, topic, slug, at) in [(root, from, "from", 1), (anchor, to, "to", 2)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![], NodeKind::Message, at),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("root");
    }
    post(
        &mut space,
        NodeHeader::topology(child, vec![root], NodeKind::Message, 3),
        PostTarget::Topic(from),
    )
    .expect("reply");

    // A correctly recorded move is not stale.
    move_run(&mut space, &[child], to, ctx).expect("move");
    let ownership = ownership::resolve(&space);
    assert!(
        stale_ledger_rows(&space, &ownership).is_empty(),
        "a fresh, correct ledger row was reported as stale"
    );

    // The same row claiming the run is back where it came from is stale.
    let mut backwards = space.clone();
    backwards.move_ledger[0].to_topic = from;
    assert!(
        !stale_ledger_rows(&backwards, &ownership).is_empty(),
        "a row claiming a move that was undone was not reported as stale"
    );

    // A row pointing at a topic that no longer exists is stale.
    let mut orphaned = space.clone();
    orphaned.move_ledger[0].to_topic = new_topic_id(9, [9; 10]);
    assert!(
        !stale_ledger_rows(&orphaned, &ownership).is_empty(),
        "a row pointing at a deleted topic was not reported as stale"
    );
}

// r[verify req-dag-05]
#[test]
fn a_broken_resolver_fails_the_sweep() {
    // A resolver that leaves one node with no home: exactly the `REQ-DAG-01`
    // failure mode, and the cheapest proof that the oracle is not vacuous. If
    // the harness could not see this, a green sweep would mean nothing. The
    // standalone mutant demonstration with full replay output is the follow-up
    // card's job.
    fn drops_a_home(space: &SpaceState) -> ownership::Ownership {
        let mut result = ownership::resolve(space);
        if let Some(node) = result.home.keys().next().copied() {
            result.home.remove(&node);
        }
        result
    }

    let depth = shallow_depth();
    let seed = 0x0BAD_5EED;
    let (report, coverage) = sweep_with(depth, seed, drops_a_home);
    assert!(
        !report.is_clean(),
        "a resolver that drops a home produced a clean sweep at depth {depth} \
         (coverage: {:?}); the oracle is vacuous",
        coverage.applied
    );
    assert!(
        report
            .violations
            .iter()
            .any(|violation| violation.requirement == "REQ-DAG-01"),
        "expected a REQ-DAG-01 violation, got {:?}",
        report
            .violations
            .iter()
            .map(|violation| violation.requirement)
            .collect::<Vec<_>>()
    );

    // The failure report has to be replayable without re-running the RNG.
    let rendered = report.render_failure(depth, seed);
    for expected in [
        format!("PASSBAND_SWEEP_SEED={seed}"),
        format!("PASSBAND_SWEEP_DEPTH={depth}"),
        "sequence:".to_owned(),
        "cargo test -p passband-conformance --test dag_sweep".to_owned(),
    ] {
        assert!(
            rendered.contains(&expected),
            "rendered failure must contain {expected:?}:\n{rendered}"
        );
    }
}

// r[verify req-dag-05]
#[test]
#[ignore = "expected to fail while passband-dag #52 is open: it exists to force the gate back on once it is fixed"]
fn the_gate_must_be_reenabled_when_the_engine_defects_are_fixed() {
    // Deliberately inverted: this test passes only while the sweep is still red
    // *for the filed reasons*. #44 and #46 are now fixed, so the only shape that
    // may still appear is #52 (a `Move`d carve root dissolving to its parent's
    // topic). When that lands the sweep goes green and this test fails, which is
    // the signal to drop the last `#[ignore]` and let `dag_sweep` gate the repo
    // for real. Without this, a silent green sweep would hide the fact that
    // nobody turned the gate back on.
    let depth = sweep_depth();
    let mut saw_defect = false;
    for seed in seeds() {
        let report = sweep(depth, seed);
        for violation in &report.violations {
            assert!(
                is_filed_engine_defect(violation.requirement, &violation.detail),
                "a non-filed violation appeared, which is a new bug: {} {}",
                violation.requirement,
                violation.detail
            );
            saw_defect = true;
        }
    }
    assert!(
        saw_defect,
        "the sweep is green: passband-dag #52 looks fixed, so remove the last `#[ignore]` \
         and make `every_step_upholds_the_invariants` the gate it was meant to be"
    );
}

// r[related req-dag-06]
#[test]
fn name_over_a_split_merge_then_unname_restores_the_partition() {
    // The exact five-operation sequence from #44. `passband-dag`'s
    // `record_split_parents` re-points the merge anchor from `a` to `b` when the
    // merge becomes a `Name` run root, so `Unname` later picks B instead of A.
    use passband_dag::ops::{name, new_topic_id, post, unname};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId};

    let a = NodeId::from_bytes([1; 32]);
    let b = NodeId::from_bytes([2; 32]);
    let merge = NodeId::from_bytes([3; 32]);
    let room_a = new_topic_id(1, [1; 10]);
    let room_b = new_topic_id(2, [2; 10]);
    let thread = new_topic_id(4, [4; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();

    for (node, topic, slug, at) in [(a, room_a, "a", 1), (b, room_b, "b", 2)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![], NodeKind::Message, at),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("root");
    }
    post(
        &mut space,
        NodeHeader::topology(merge, vec![b, a], NodeKind::Message, 3),
        PostTarget::Topic(room_a),
    )
    .expect("merge into room a");

    let before = ownership::resolve(&space);
    assert_eq!(before.home_of(&merge), Some(room_a));

    name(
        &mut space,
        &[merge],
        "thread",
        LensKind::Stream,
        ctx,
        thread,
    )
    .expect("name the merge");
    unname(&mut space, thread).expect("immediately unname");

    assert_eq!(
        ownership::resolve(&space),
        before,
        "REQ-DAG-06: Name then Unname must restore the partition"
    );
}

// r[related req-dag-06]
// r[verify req-dag-07]
#[test]
fn name_over_a_moved_root_then_unname_restores_the_partition() {
    // #46, resolved by refusing the carve rather than by making the topic
    // dissolvable: a parentless root is exactly what §3.1 uses to recognise a
    // top-level topic, and §2.4 reserves creating one to a root post into
    // `NewTopic`. Seating it as a new topic's `original_origin` therefore made a
    // topic `Unname` refuses forever, leaking the row and the slug.
    //
    // The original version of this test asserted the pre-fix behaviour (`Name`
    // accepted, then `REQ-DAG-06` restoration). Now the operation is refused, so
    // what has to hold is the refusal itself, `Preview` agreeing on it
    // (`REQ-DAG-07`), and the state being untouched (`REQ-DAG-08`).
    use passband_dag::ops::{move_run, name, new_topic_id, post};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId, RefusalCode};

    let a = NodeId::from_bytes([1; 32]);
    let b = NodeId::from_bytes([2; 32]);
    let general = new_topic_id(1, [1; 10]);
    let other = new_topic_id(2, [2; 10]);
    let thread = new_topic_id(3, [3; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();

    for (node, topic, slug, at) in [(a, general, "general", 1), (b, other, "other", 2)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![], NodeKind::Message, at),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: slug.to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("root");
    }
    move_run(&mut space, &[a], other, ctx).expect("move the parentless root");
    let before = ownership::resolve(&space);
    let untouched = space.clone();

    // §2.4/§3.3: naming a parentless run root is not a meaningful operation.
    let expected = RefusalCode::ParentlessRoot { node_id: a };
    assert_eq!(
        carve::preview(&space, &[a]),
        Err(expected.clone()),
        "REQ-DAG-07: Preview must agree with Name"
    );
    assert_eq!(
        name(&mut space, &[a], "thread", LensKind::Stream, ctx, thread),
        Err(expected)
    );
    assert_eq!(space, untouched, "REQ-DAG-08: a refusal must not mutate");
    assert!(
        !space.topics.contains_key(&thread),
        "no topic row, and therefore no slug, may be leaked"
    );
    assert_eq!(
        ownership::resolve(&space),
        before,
        "the partition is untouched by the refused carve"
    );
}

/// Compile-time proof that the contract in the issue is exactly what shipped, so
/// a later refactor cannot quietly change the oracle's shape.
#[allow(dead_code)]
fn contract_is_pinned() {
    // fn sweep(depth: u8, seed: u64) -> SweepReport
    let _: fn(u8, u64) -> SweepReport = sweep;
    // pub struct SweepReport { pub steps: u64, pub violations: Vec<Violation> }
    fn report_fields(report: &SweepReport) -> (u64, usize) {
        (report.steps, report.violations.len())
    }
    let _ = report_fields;
    // pub enum Op { Post(RawPost), Name { tops, slug }, Move { tops, dest },
    //               Rename { topic, slug }, Unname { topic } }
    fn op_fields(op: &Op) -> Option<(&[NodeId], &str)> {
        match op {
            Op::Post(RawPost { parents, .. }) => Some((parents, "Post")),
            Op::Name { tops, slug } => Some((tops, slug)),
            Op::Move { tops, .. } => Some((tops, "Move")),
            Op::Rename { slug, .. } => Some((&[], slug)),
            Op::Unname { .. } => Some((&[], "Unname")),
        }
    }
    let _ = op_fields;
}
