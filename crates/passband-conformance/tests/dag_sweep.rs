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
//! Measured on an M3 Pro, debug build, the four gate seeds
//! (`0x5eed0001..=0x5eed0004`): depth 5 inspects 1 804 operations in **80.0 ms**
//! of sweep time (25.04 + 12.50 + 18.42 + 24.04 ms), so the depth-5 PR gate is
//! far inside the ~60 s budget. Depth 6 — what the nightly runs — inspects 6 468
//! operations in **359.4 ms** (4.5× depth 5), so
//! [`the_depth_six_gate_seeds_are_clean`] costs ~0.4 s and the deeper soak stays
//! cheap.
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
//! - **[#52]**, `Name` then `Unname` returned a `Move`d carve root to its
//!   parent's topic instead of the topic `Move` seated it in — **fixed**;
//!   `ops::unname` now resolves the seat from the `move_ledger` row that put the
//!   run there, reproduced at gate depth by seeds 7, 12, 15 and 20, all of which
//!   are clean here and in the seed sweep.
//! - **[#56]**, a *harness* bug rather than an engine one: [`stale_ledger_rows`]
//!   read `move_ledger[].node_ids` as a durable claim, so a later legal subset
//!   `Move` made an earlier, still-correct row look stale. It only fired at depth
//!   6 — the nightly depth — so the nightly would have gone red for the oracle
//!   instead of for the engine. **Fixed** by checking immutable run membership
//!   rather than current homes; reproduced by
//!   [`a_subset_move_does_not_make_an_earlier_row_stale`] and
//!   [`a_run_root_carried_away_by_another_run_is_not_stale`], and the nightly
//!   depth is now pinned by [`the_depth_six_gate_seeds_are_clean`].
//!
//! Every filed shape is therefore closed, and [`every_step_upholds_the_invariants`]
//! is the plain gate: [`SweepReport::is_clean`] over every seed, with no filter,
//! no allowlist, and no `#[ignore]`. A violation of any requirement at any step
//! turns the suite red.
//!
//! ## Proving the oracle has teeth
//!
//! A gate that never fails is indistinguishable from a gate that cannot. Two
//! tests point the sweep at a deliberately broken resolver through
//! [`sweep_with`]'s hook, so `passband-dag` itself is never modified:
//!
//! - [`sweep_detects_broken_resolve`] drops RFC 001 §3.2 rule 3 — a merged node
//!   goes to `parents[0]`'s home instead of through `merge_homes`. It asserts the
//!   same `(depth, seed)` is clean against the real resolver first, then that the
//!   mutant trips `REQ-DAG-04` and `REQ-DAG-03` with a full op trace and a
//!   replayable seed line. Deliberately sabotaging the mutant back to the real
//!   resolver makes it fail with "the oracle is vacuous", which is the check's
//!   own control.
//! - [`a_broken_resolver_fails_the_sweep`] removes a home outright, the plainest
//!   `REQ-DAG-01` break.
//!
//! [#44]: https://github.com/cschmittiey/passband/issues/44
//! [#46]: https://github.com/cschmittiey/passband/issues/46
//! [#52]: https://github.com/cschmittiey/passband/issues/52
//! [#56]: https://github.com/cschmittiey/passband/issues/56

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

    // So is a row whose *source* is gone: the engine drops a deleted topic's
    // rows (`Move`/`Unname` both retain on `from_topic` and `to_topic`), so a
    // survivor naming one is corruption, not history.
    let mut orphaned_source = space.clone();
    orphaned_source.move_ledger[0].from_topic = new_topic_id(8, [8; 10]);
    assert!(
        !stale_ledger_rows(&orphaned_source, &ownership).is_empty(),
        "a row naming a deleted source topic was not reported as stale"
    );

    // A row claiming nodes that are not part of its run at all — no operation
    // ever carried them with it — is stale. This is the `node_ids` clause `#56`
    // replaced: the old "not owned by the destination" wording went red for
    // correct ledgers, so it now checks immutable run membership instead, and a
    // fabricated member still fires.
    let mut fabricated = space.clone();
    let never_moved = NodeId::from_bytes([77; 32]);
    post(
        &mut fabricated,
        NodeHeader::topology(never_moved, vec![root], NodeKind::Message, 4),
        PostTarget::Topic(from),
    )
    .expect("a node that stayed in `from`");
    fabricated.move_ledger[0].node_ids.push(never_moved);
    let fabricated_ownership = ownership::resolve(&fabricated);
    let stale = stale_ledger_rows(&fabricated, &fabricated_ownership);
    assert!(
        stale.iter().any(|row| row.contains("not part of that run")),
        "a row whose node_ids include a node outside its run must be stale, got {stale:?}"
    );

    // Two rows in sequence — `A -> B` then a subset `B -> C` — are both true,
    // which is the whole of #56. Neither may be reported, and the first row must
    // not be "rescued" merely because a second row exists for another run.
    let third = new_topic_id(3, [3; 10]);
    post(
        &mut space,
        NodeHeader::topology(NodeId::from_bytes([4; 32]), vec![], NodeKind::Message, 4),
        PostTarget::NewTopic {
            topic_id: third,
            slug: "third".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("third root");
    move_run(&mut space, &[child], third, ctx).expect("subset move onwards");
    let ownership = ownership::resolve(&space);
    assert!(
        stale_ledger_rows(&space, &ownership).is_empty(),
        "a row superseded by a later, recorded move is still correct: {:?}",
        stale_ledger_rows(&space, &ownership)
    );
}

// r[verify req-dag-06]
#[test]
fn a_subset_move_does_not_make_an_earlier_row_stale() {
    // #56, reproduced on the engine alone — no sweep, no RNG.
    //
    // `move_ledger[].node_ids` is a time-scoped snapshot of *what one operation
    // moved*, not a durable claim for the life of the row. Naming `{2,3}` out
    // of `general` records `2: general -> gamma node_ids={2,3}`; a later legal
    // subset `Move` of `3` into `other` records its own row and leaves the
    // first row's snapshot correct-but-historical. The partition is sound, so
    // the predicate must not call the first row stale.
    use passband_dag::ops::{move_run, name, new_topic_id, post};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId};

    let root = NodeId::from_bytes([1; 32]);
    let reply = NodeId::from_bytes([2; 32]);
    let deeper = NodeId::from_bytes([3; 32]);
    let other_root = NodeId::from_bytes([50; 32]);
    let general = new_topic_id(1, [1; 10]);
    let other = new_topic_id(2, [2; 10]);
    let gamma = new_topic_id(3, [3; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();

    post(
        &mut space,
        NodeHeader::topology(root, vec![], NodeKind::Message, 1),
        PostTarget::NewTopic {
            topic_id: general,
            slug: "general".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("root");
    for (node, parent, at) in [(reply, root, 2), (deeper, reply, 3)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![parent], NodeKind::Message, at),
            PostTarget::Topic(general),
        )
        .expect("reply");
    }
    name(
        &mut space,
        &[reply, deeper],
        "gamma",
        LensKind::Stream,
        ctx,
        gamma,
    )
    .expect("name the reply chain");
    post(
        &mut space,
        NodeHeader::topology(other_root, vec![], NodeKind::Message, 4),
        PostTarget::NewTopic {
            topic_id: other,
            slug: "other".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("other root");
    move_run(&mut space, &[deeper], other, ctx).expect("legal subset move");

    let ownership = ownership::resolve(&space);
    assert_eq!(ownership.home_of(&reply), Some(gamma));
    assert_eq!(ownership.home_of(&deeper), Some(other));
    assert_eq!(
        space.move_ledger.len(),
        2,
        "the subset move adds its own row instead of rewriting the carve's"
    );
    let stale = stale_ledger_rows(&space, &ownership);
    assert!(
        stale.is_empty(),
        "#56: a legal subset Move must not make the earlier, still-correct row stale: {stale:?}"
    );
}

// r[verify req-dag-06]
#[test]
fn a_run_root_carried_away_by_another_run_is_not_stale() {
    // The run-root (rather than `node_ids`) half of #56, and the reason the
    // supersession test guards that clause too.
    //
    // A multi-parent merge is a run root. Moving that merge into `b` records
    // `merge: a -> b`; the same merge then travels back to `a` as part of `b`'s
    // own run when `b_root` moves there, and that second row lists it in
    // `node_ids`. The first row's destination is now correct-and-historical, so
    // it must not read as "the run is back in from_topic" — the second row is
    // exactly the record of it arriving. `Move` keeps the ledger for a run that
    // rejoins by inheritance (RFC 001 §3.1 at most one row per run root), which
    // is what makes the earlier row the only explanation available.
    use passband_dag::ops::{move_run, new_topic_id, post};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId};

    let a_root = NodeId::from_bytes([1; 32]);
    let b_root = NodeId::from_bytes([50; 32]);
    let merge = NodeId::from_bytes([9; 32]);
    let a = new_topic_id(1, [1; 10]);
    let b = new_topic_id(2, [2; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();

    for (node, topic, slug, at) in [(a_root, a, "a", 1), (b_root, b, "b", 2)] {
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
        NodeHeader::topology(merge, vec![a_root, b_root], NodeKind::Message, 3),
        PostTarget::Topic(a),
    )
    .expect("merge into a");

    move_run(&mut space, &[merge], b, ctx).expect("move the merge alone");
    move_run(&mut space, &[b_root], a, ctx).expect("move b's run back into a");

    let ownership = ownership::resolve(&space);
    assert_eq!(ownership.home_of(&merge), Some(a));
    assert_eq!(ownership.home_of(&b_root), Some(a));
    assert!(
        space
            .move_ledger
            .iter()
            .any(|row| { row.run_root == merge && row.from_topic == a && row.to_topic == b }),
        "the earlier row for the merge is still on the ledger"
    );
    let stale = stale_ledger_rows(&space, &ownership);
    assert!(
        stale.is_empty(),
        "#56: a run root carried along by a later recorded move must not look stale: {stale:?}"
    );
}

// r[verify req-dag-06]
#[test]
fn a_row_whose_successor_was_consumed_is_not_stale() {
    // The case that rules out "require a live successor row" as the fix, and
    // which seed 24 of the depth-6 soak actually hits.
    //
    // `Name({2,3})` records `2: beta -> gamma node_ids={2,3}`. `Move(3)` back to
    // beta records its own row, and `Name(3) -> delta` then `Unname(delta)`
    // dissolves it again — at which point `move_ledger` retains on both
    // `from_topic` and `to_topic`, so the `3: gamma -> beta` row is dropped
    // (RFC 001 §3.1 keeps at most one row per run root). The first row's
    // `node_ids` still lists `3`, correctly: it *did* move with that carve.
    // Nothing explains `3`'s absence but the immutable parent graph, so run
    // membership — not a live successor row — is what keeps the check sound.
    use passband_dag::ops::{move_run, name, new_topic_id, post, unname};
    use passband_dag::{NodeHeader, OpContext, PostTarget};
    use passband_proto::{LensKind, NodeKind, PrincipalId};

    let root = NodeId::from_bytes([1; 32]);
    let reply = NodeId::from_bytes([2; 32]);
    let deeper = NodeId::from_bytes([3; 32]);
    let beta = new_topic_id(1, [1; 10]);
    let gamma = new_topic_id(2, [2; 10]);
    let delta = new_topic_id(3, [3; 10]);
    let ctx = OpContext::new(PrincipalId([9; 32]), 100);
    let mut space = SpaceState::new();

    post(
        &mut space,
        NodeHeader::topology(root, vec![], NodeKind::Message, 1),
        PostTarget::NewTopic {
            topic_id: beta,
            slug: "beta".to_owned(),
            default_lens: LensKind::Stream,
        },
    )
    .expect("root");
    for (node, parent, at) in [(reply, root, 2), (deeper, reply, 3)] {
        post(
            &mut space,
            NodeHeader::topology(node, vec![parent], NodeKind::Message, at),
            PostTarget::Topic(beta),
        )
        .expect("reply");
    }
    name(
        &mut space,
        &[reply, deeper],
        "gamma",
        LensKind::Stream,
        ctx,
        gamma,
    )
    .expect("name");
    move_run(&mut space, &[deeper], beta, ctx).expect("subset move back to beta");
    name(&mut space, &[deeper], "delta", LensKind::Stream, ctx, delta).expect("name again");
    unname(&mut space, delta).expect("unname delta");

    let ownership = ownership::resolve(&space);
    assert_eq!(ownership.home_of(&reply), Some(gamma));
    assert_eq!(ownership.home_of(&deeper), Some(beta));
    assert!(
        space.move_ledger.iter().all(|row| row.run_root != deeper),
        "the engine consumed the row for `deeper`, so its move is no longer recorded"
    );
    let stale = stale_ledger_rows(&space, &ownership);
    assert!(
        stale.is_empty(),
        "#56: a row whose successor was legitimately consumed is still correct: {stale:?}"
    );
}

// r[verify req-dag-06]
#[test]
fn the_depth_six_gate_seeds_are_clean() {
    // The nightly sweeps depth 6 (RFC 007 §4, `.github/workflows/ci.yml`), and
    // #56 was a harness false positive that only fired there — so the four gate
    // seeds are pinned at the depth CI actually runs them, independently of
    // `PASSBAND_SWEEP_DEPTH`. Seeds 2 and 3 are the ones #56 tripped; all four
    // are asserted so a future predicate regression cannot hide behind one
    // lucky stream. ~0.4 s at depth 6, so this stays cheap next to the gate.
    for seed in SEEDS {
        let report = sweep(6, seed);
        assert_clean(&report, 6, seed);
    }
}

/// A resolver that forgets RFC 001 §3.2 rule 3: a merged node whose parents
/// span topics must continue through `merge_homes[node]`, and this one sends it
/// to `parents[0]`'s home instead.
///
/// This is the mutant `REQ-DAG-05` is pointed at. It is deliberately *not* a
/// random perturbation of the partition: it is the single most likely way to
/// break `resolve` while still returning a total, plausible-looking map — the
/// shape you would get by "simplifying" the tie-break to the first parent. A
/// partition with the merge anchor dropped is a real `REQ-DAG-04` break (the
/// node is filed under a topic whose frontier no longer reaches it, so
/// `REQ-DAG-03`'s `leaves` goes stale in both topics at once), not something the
/// checks would flag by accident.
///
/// It lives here, in the conformance crate's test target, and is passed to the
/// sweep through the [`sweep_with`] hook — nothing in `passband-dag` changes, so
/// `main` never ships a broken engine.
fn continues_through_the_first_parent(space: &SpaceState) -> ownership::Ownership {
    let mut result = ownership::resolve(space);
    for node in space.merge_homes.keys() {
        // Origins are placed by rule 1, which the mutant keeps intact.
        if space
            .topics
            .values()
            .any(|topic| topic.origins.contains(node))
        {
            continue;
        }
        let Some(home) = space
            .nodes
            .get(node)
            .and_then(|header| header.parents.first())
            .and_then(|parent| result.home.get(parent).copied())
        else {
            continue;
        };
        result.home.insert(*node, home);
    }
    result
}

// r[verify req-dag-05]
#[test]
fn sweep_detects_broken_resolve() {
    // The acceptance criterion of M1-03: a deliberately broken `resolve` must
    // make the sweep fail. Without this, a green `every_step_upholds_the_invariants`
    // would only mean the harness ran, not that it looked.
    //
    // Depth and seed are pinned constants rather than `sweep_depth()`/`seeds()`
    // so the proof is a fixed, cheap replay (`PASSBAND_SWEEP_DEPTH=6` on the
    // nightly must not make this test slower, and a different gate seed set must
    // not change what it asserts).
    const DEPTH: u8 = 4;
    const SEED: u64 = 0x0BAD_5EEF;

    // Negative control first: the same depth and seed are clean against the real
    // resolver. Without this, "the mutant was caught" could be "this stream was
    // already red".
    let baseline = sweep(DEPTH, SEED);
    assert_clean(&baseline, DEPTH, SEED);

    let (report, coverage) = sweep_with(DEPTH, SEED, continues_through_the_first_parent);
    assert!(
        !report.is_clean(),
        "the mutant resolver produced a clean sweep at depth {DEPTH}, seed {SEED:#x} \
         (coverage: {:?}); the oracle is vacuous",
        coverage.applied
    );

    // Assert the *specific* invariant, not just "something is red": the
    // requirement a dropped merge anchor breaks is REQ-DAG-04, and the stale
    // frontier it leaves behind also breaks REQ-DAG-03.
    let requirements: Vec<&str> = report
        .violations
        .iter()
        .map(|violation| violation.requirement)
        .collect();
    for expected in ["REQ-DAG-04", "REQ-DAG-03"] {
        assert!(
            requirements.contains(&expected),
            "expected a {expected} violation from the mutant, got {requirements:?}"
        );
    }

    // The REQ-DAG-04 diagnostic has to name the node and the anchor it took
    // instead, or a human reading the log cannot tell what the mutant did.
    let merge_violation = report
        .violations
        .iter()
        .find(|violation| violation.requirement == "REQ-DAG-04")
        .expect("a REQ-DAG-04 violation");
    assert!(
        merge_violation.detail.contains("continues through"),
        "the REQ-DAG-04 diagnostic does not name the merge anchor: {}",
        merge_violation.detail
    );

    // The trace must end with the operation that created the offending state,
    // and it must be long enough to be a sequence rather than a single step.
    assert!(
        merge_violation.sequence.len() >= 2,
        "the violation trace has {} op(s): {:?}",
        merge_violation.sequence.len(),
        merge_violation.sequence
    );
    assert!(
        merge_violation
            .sequence
            .last()
            .is_some_and(|op| op.starts_with("Name(tops=[")),
        "the trace does not end with the carve that split the merge: {:?}",
        merge_violation.sequence
    );

    // The failure output must be replayable without re-running the RNG: the
    // depth and seed in the exact env form, the replay command, and every op of
    // the offending sequence verbatim.
    let rendered = report.render_failure(DEPTH, SEED);
    let mut expected = vec![
        format!(
            "  PASSBAND_SWEEP_DEPTH={DEPTH} PASSBAND_SWEEP_SEED={SEED} \
             cargo test -p passband-conformance --test dag_sweep -- --nocapture\n"
        ),
        "REQ-DAG-04".to_owned(),
    ];
    for (position, op) in merge_violation.sequence.iter().enumerate() {
        expected.push(format!("      {position}: {op}"));
    }
    for needle in &expected {
        assert!(
            rendered.contains(needle),
            "rendered failure must contain {needle:?}:\n{rendered}"
        );
    }
    println!("{rendered}");
    // And the mutant itself replays from this test, which is the only place it
    // exists — the env-var replay above regenerates the same *op sequence*.
    println!(
        "replay the mutant: cargo test -p passband-conformance --test dag_sweep \
         sweep_detects_broken_resolve -- --nocapture"
    );

    // Determinism: the same (depth, seed, resolver) must produce the same
    // violations, or the printed replay line would be a lie.
    let (again, _) = sweep_with(DEPTH, SEED, continues_through_the_first_parent);
    assert_eq!(report, again, "the mutant sweep is not deterministic");
}

// r[verify req-dag-05]
#[test]
fn a_broken_resolver_fails_the_sweep() {
    // The other half of "not vacuous": a resolver that leaves one node with no
    // home at all, which is the plainest `REQ-DAG-01` failure mode. Cheaper and
    // cruder than [`sweep_detects_broken_resolve`] on purpose — it shows the
    // checker sees even a partition that is obviously incomplete, so a bug in
    // the merge-home rule (the plausible regression) cannot hide behind a
    // checker that only fails on grosser damage.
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
fn the_sweep_is_green_so_the_gate_is_on() {
    // This test used to be inverted: it passed only while the sweep was still
    // red for the filed defects (#44, #46, #52), and failing was the signal to
    // take the `#[ignore]` off `every_step_upholds_the_invariants`. All three
    // are fixed, so that gate is on and this test now says so positively: at the
    // gate depth, over every seed, the sweep must report nothing at all. It is
    // the regression tripwire for someone re-adding an allowlist or a filter to
    // the harness — a sweep that tolerates a filed defect shape would pass
    // `every_step_upholds_the_invariants` while silently going red for users.
    let depth = sweep_depth();
    for seed in seeds() {
        let report = sweep(depth, seed);
        assert!(
            report.is_clean(),
            "depth {depth}, seed {seed:#x}: the gate is on, so a filed defect \
             shape must not reappear\n{}",
            report.render_failure(depth, seed)
        );
    }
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
