//! `dag_sweep`: the authoritative DAG naming oracle (RFC 001 §5, RFC 007 §4).
//!
//! This module enumerates bounded operation sequences over
//! `{Post, Name, Move, Rename, Unname}` against the real `passband-dag` engine
//! and re-checks every single-home invariant after **every** applied step, so a
//! green run is a claim about behaviour rather than intent (`REQ-DAG-05`).
//!
//! ## What is exhaustive, and what is sampled
//!
//! RFC 007 §4 calls this fuzzer "exhaustive … over a bounded parameter domain
//! that the harness documents". That domain is:
//!
//! - at most [`MAX_NODES`] topology nodes and [`MAX_TOPICS`] topics;
//! - at most [`MAX_BRANCH`] candidate operations per visited state, always
//!   including the first candidate of every operation kind the state admits, so
//!   a state that can be renamed is always renamed at least once;
//! - the four-word slug alphabet [`SLUGS`], plus deliberately colliding slugs;
//! - `tops` built from one owned node, from a node plus one of its in-topic
//!   children, from the run root of a whole topic, from an empty list
//!   (`EmptyTops`), and from an unknown node (`UnknownNode`);
//! - `Move` destinations drawn from a different real topic, from the run's own
//!   home (a no-op), and from an unknown topic (`UnknownTopic`);
//! - roots posted into a brand-new top-level topic, into an emptied top-level
//!   topic, and into a non-empty topic (`EmptyParentsOnNonEmptyTopic`).
//!
//! Traversal is a depth-first search to `depth` steps that does not expand a
//! state twice, so it searches distinct reachable states rather than distinct
//! syntactic sequences — which is what keeps depth 5 affordable. [`MAX_EXPLORED`]
//! caps runtime. Ordering is a function of `(depth, seed)` alone, so a failure
//! replays exactly.
//!
//! ## Invariants checked after every step
//!
//! `REQ-DAG-01`..`REQ-DAG-04` on the post-state of every applied operation;
//! `REQ-DAG-06` and `REQ-DAG-07` at every step where they apply; `REQ-DAG-08` for
//! every refusal; and `REQ-DAG-11` because an annotation that stopped following
//! its target is exactly the kind of bug a carve can introduce.
//!
//! Refusals are legitimate outcomes — the sweep asserts invariants, never that
//! an operation succeeded. What it does assert about a refusal is that it left
//! `SpaceState` structurally identical, which is the whole of `REQ-DAG-08`:
//! [`SpaceState`] is `PartialEq + Eq`, so that comparison covers every Layer 2
//! row and every Layer 1 header field exactly.
//!
//! Violations are collected, never asserted early, so one run reports everything
//! it found instead of only the first problem.

use std::collections::{BTreeMap, BTreeSet};

use passband_dag::ownership::{self, Ownership};
use passband_dag::{NodeHeader, OpContext, PostTarget, SpaceState, carve, ops};
use passband_proto::{LensKind, NodeId, NodeKind, PrincipalId, RefusalCode, TopicId};

/// Upper bound on topology nodes a sweep will grow a space to.
pub const MAX_NODES: usize = 32;
/// Upper bound on topics a sweep will grow a space to.
pub const MAX_TOPICS: usize = 7;
/// Candidate operations tried per visited state.
pub const MAX_BRANCH: usize = 8;
/// Maximum number of states expanded in one sweep.
pub const MAX_EXPLORED: usize = 20_000;
/// The small slug alphabet the sweep names and renames within.
pub const SLUGS: [&str; 4] = ["alpha", "beta", "gamma", "delta"];

/// The actor every synthetic naming operation is attributed to.
const ACTOR: PrincipalId = PrincipalId([0x09; 32]);
/// Fixed authoring epoch; the sweep supplies the clock because the crate never
/// reads one (RFC 001 §3.1).
const EPOCH_MS: i64 = 1_700_000_000_000;

/// A `Post` reduced to the parameters that determine the resulting node and its
/// placement: exactly what [`passband_dag::ops::post`] needs, and nothing that
/// depends on the disk or the wall clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPost {
    /// Content address the synthetic node claims.
    pub node_id: NodeId,
    /// Immutable parent edges; empty for a root or a detached annotation.
    pub parents: Vec<NodeId>,
    /// Node kind, which decides whether the node is carved topology.
    pub kind: NodeKind,
    /// Annotation target; `Some` exactly for `Edit`/`Redact`/`Reaction`/`Vote`
    /// (RFC 001 §2.3).
    pub target: Option<NodeId>,
    /// Which topic the post attaches to (RFC 001 §2.4).
    pub topic: PostTarget,
    /// Client-asserted authoring time; influences nothing but the ledger row and
    /// the rhythm inputs.
    pub authored_at_ms: i64,
}

/// One naming or authoring operation the sweep can apply (RFC 001 §3.3).
///
/// `Name` carries no `TopicId`, because the contract for this oracle does not
/// include one and a caller-supplied UUIDv7 is the caller's business: the
/// harness mints it deterministically from `(seed, counter)`, so replaying a
/// seed reconstructs the identical sequence of ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Append one authored node.
    Post(RawPost),
    /// Carve `tops` into a brand-new topic called `slug`.
    Name {
        /// Carve tips.
        tops: Vec<NodeId>,
        /// Slug for the new topic.
        slug: String,
    },
    /// Relocate the run defined by `tops` into `dest`.
    Move {
        /// Carve tips.
        tops: Vec<NodeId>,
        /// Destination topic.
        dest: TopicId,
    },
    /// Update a topic's slug.
    Rename {
        /// Subject topic.
        topic: TopicId,
        /// Replacement slug.
        slug: String,
    },
    /// Dissolve a carved topic back into its parents' homes.
    Unname {
        /// Subject topic.
        topic: TopicId,
    },
}

impl Op {
    /// The operation kind name, used for coverage counts and diagnostics.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Post(_) => "Post",
            Self::Name { .. } => "Name",
            Self::Move { .. } => "Move",
            Self::Rename { .. } => "Rename",
            Self::Unname { .. } => "Unname",
        }
    }

    /// Renders the operation as a single replayable trace line.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Post(raw) => format!(
                "Post(node={}, parents=[{}], kind={:?}, target={}, topic={})",
                raw.node_id,
                join_ids(&raw.parents),
                raw.kind,
                raw.target
                    .map_or_else(|| "none".to_owned(), |target| target.to_string()),
                describe_topic_target(&raw.topic)
            ),
            Self::Name { tops, slug } => {
                format!("Name(tops=[{}], slug={slug:?})", join_ids(tops))
            },
            Self::Move { tops, dest } => {
                format!("Move(tops=[{}], dest={dest})", join_ids(tops))
            },
            Self::Rename { topic, slug } => format!("Rename(topic={topic}, slug={slug:?})"),
            Self::Unname { topic } => format!("Unname(topic={topic})"),
        }
    }
}

/// One broken invariant, with the full operation trace that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// The `REQ-*` code that was violated, e.g. `"REQ-DAG-06"`.
    pub requirement: &'static str,
    /// One-based count of operations inspected when the violation was recorded.
    pub step: u64,
    /// The operations applied along the explored path, ending with the
    /// offending one.
    pub sequence: Vec<String>,
    /// What exactly was wrong.
    pub detail: String,
}

/// The result of one sweep (`REQ-DAG-05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Operations applied and inspected, successful or refused.
    pub steps: u64,
    /// Every invariant broken along the way; empty means the sweep is clean.
    pub violations: Vec<Violation>,
}

impl SweepReport {
    /// Returns `true` when every invariant held after every step.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }

    /// Renders a copy-pastable failure report naming the depth and seed needed
    /// to replay it, so nobody has to reconstruct an RNG by hand.
    #[must_use]
    pub fn render_failure(&self, depth: u8, seed: u64) -> String {
        let mut out = format!(
            "dag_sweep found {} violation(s) in {} steps at depth {depth}, seed {seed}.\n\
             Replay with:\n  PASSBAND_SWEEP_DEPTH={depth} PASSBAND_SWEEP_SEED={seed} \
             cargo test -p passband-conformance --test dag_sweep -- --nocapture\n",
            self.violations.len(),
            self.steps
        );
        for (index, violation) in self.violations.iter().enumerate() {
            out.push_str(&format!(
                "\n[{index}] {} at step {}: {}\n    sequence:\n",
                violation.requirement, violation.step, violation.detail
            ));
            for (position, op) in violation.sequence.iter().enumerate() {
                out.push_str(&format!("      {position}: {op}\n"));
            }
        }
        out
    }
}

/// The ownership resolver the sweep checks against (`REQ-DAG-01`/`02`).
///
/// Production runs pass [`passband_dag::ownership::resolve`]. Exposing the hook
/// lets the harness be pointed at a mutated resolver, which is how the suite
/// proves the oracle is not vacuous: a broken partition must produce violations
/// rather than a green run.
pub type Resolver = fn(&SpaceState) -> Ownership;

/// What a sweep actually reached, so a vacuous run is detectable instead of
/// quietly green.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpCoverage {
    /// Successful applications per [`Op::kind`].
    pub applied: BTreeMap<&'static str, u64>,
    /// `Name`+`Unname` and `Move`+reverse-`Move` pairs whose restoration was
    /// actually compared.
    pub reversibility_checked: u64,
    /// Pairs that were *not* compared because the forward operation reshaped the
    /// run, so the reverse carve was no longer the same set of nodes. Counted so
    /// the gap is visible rather than silently assumed to be a pass.
    pub reversibility_skipped: u64,
}

impl OpCoverage {
    /// Successful applications of `kind`.
    #[must_use]
    pub fn count(&self, kind: &str) -> u64 {
        self.applied.get(kind).copied().unwrap_or(0)
    }
}

/// Runs the sweep to `depth` steps from `seed` against the production resolver.
// r[impl req-dag-05]
#[must_use]
pub fn sweep(depth: u8, seed: u64) -> SweepReport {
    sweep_with(depth, seed, ownership::resolve).0
}

/// Runs the sweep with an explicit ownership resolver.
///
/// The second return value is per-operation coverage, which the tests use to
/// show the sweep actually reaches every operation it claims to cover.
// (the oracle itself, not a spec requirement: RFC 007 §4 item `dag_sweep`)
#[must_use]
pub fn sweep_with(depth: u8, seed: u64, resolver: Resolver) -> (SweepReport, OpCoverage) {
    let mut sweeper = Sweeper::new(seed, resolver);
    let mut space = SpaceState::new();
    let mut rng = Rng::new(seed);
    sweeper.explore(&mut space, depth, &mut rng);
    let report = SweepReport {
        steps: sweeper.steps,
        violations: std::mem::take(&mut sweeper.violations),
    };
    (report, sweeper.coverage)
}

/// A deterministic xorshift RNG: no external nondeterminism, so every draw is a
/// function of `seed` alone and a failure reproduces exactly.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // xorshift collapses to zero from a zero state, so fold it off.
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        if items.is_empty() {
            None
        } else {
            items.get(self.below(items.len())).copied()
        }
    }
}

/// A successful operation, as far as the invariant checks care.
enum Outcome {
    Posted,
    Named(TopicId),
    Moved,
    Renamed,
    Unnamed,
}

struct Sweeper {
    seed: u64,
    resolver: Resolver,
    /// Monotonic id source, so every minted `NodeId`/`TopicId` is unique within
    /// a sweep and deterministic from the seed.
    next_id: u64,
    steps: u64,
    explored: usize,
    visited: BTreeSet<String>,
    violations: Vec<Violation>,
    /// Descriptions of the operations applied along the current DFS path,
    /// including the one being inspected.
    trace: Vec<String>,
    coverage: OpCoverage,
}

impl Sweeper {
    fn new(seed: u64, resolver: Resolver) -> Self {
        Self {
            seed,
            resolver,
            next_id: 0,
            steps: 0,
            explored: 0,
            visited: BTreeSet::new(),
            violations: Vec::new(),
            trace: Vec::new(),
            coverage: OpCoverage::default(),
        }
    }

    /// Depth-first expansion of the reachable state graph.
    fn explore(&mut self, space: &mut SpaceState, remaining: u8, rng: &mut Rng) {
        if remaining == 0 || self.explored >= MAX_EXPLORED {
            return;
        }
        self.explored += 1;
        self.visited.insert(snapshot(space));

        for candidate in self.candidates(space, rng) {
            self.steps += 1;
            self.trace.push(candidate.describe());
            let mut next = space.clone();
            match self.apply(&mut next, &candidate) {
                // REQ-DAG-08: a refusal must leave Layer 1 and Layer 2 exactly
                // as they were. `SpaceState: Eq` makes this a full structural
                // comparison, not a spot check on the fields we happened to
                // remember to look at.
                Err(code) => {
                    if next != *space {
                        self.violate(
                            "REQ-DAG-08",
                            format!("refused with {code} but the state still changed"),
                        );
                    }
                },
                Ok(outcome) => {
                    *self.coverage.applied.entry(candidate.kind()).or_insert(0) += 1;
                    self.check_reversibility(space, &next, &candidate, &outcome);
                    self.check_invariants(&next);
                    // Expand a state at most once: the operation-level checks
                    // above already ran for `candidate`, whatever the path.
                    if self.visited.insert(snapshot(&next)) {
                        self.explore(&mut next, remaining - 1, rng);
                    }
                },
            }
            self.trace.pop();
        }
    }

    /// Applies one operation onto `space`.
    fn apply(&mut self, space: &mut SpaceState, op: &Op) -> Result<Outcome, RefusalCode> {
        let ctx = OpContext::new(ACTOR, EPOCH_MS + self.steps as i64);
        match op {
            Op::Post(raw) => {
                let header = NodeHeader {
                    node_id: raw.node_id,
                    parents: raw.parents.clone(),
                    kind: raw.kind,
                    target: raw.target,
                    authored_at_ms: raw.authored_at_ms,
                    // A sweep has no receipt clock: it partitions, and never asks
                    // for rhythm, so the clamp basis is not exercised here.
                    received_at_ms: None,
                };
                ops::post(space, header, raw.topic.clone())?;
                Ok(Outcome::Posted)
            },
            Op::Name { tops, slug } => {
                let expected = carve::preview(space, tops);
                let topic_id = self.mint_topic_id();
                let actual = ops::name(space, tops, slug, LensKind::Stream, ctx, topic_id);
                self.check_preview_parity(space, tops, &expected, &actual);
                actual.map(Outcome::Named)
            },
            Op::Move { tops, dest } => {
                ops::move_run(space, tops, *dest, ctx)?;
                Ok(Outcome::Moved)
            },
            Op::Rename { topic, slug } => {
                ops::rename(space, *topic, slug)?;
                Ok(Outcome::Renamed)
            },
            Op::Unname { topic } => {
                ops::unname(space, *topic)?;
                Ok(Outcome::Unnamed)
            },
        }
    }

    /// `REQ-DAG-07`: `Preview(tops)` must agree with `Name(tops)` — same carved
    /// node set, same refusal code — on the same graph state.
    ///
    /// `expected` comes from the pre-op state; `space` is Name's post-state.
    /// Check actual topology ownership, not the plan that the writer consumed.
    fn check_preview_parity(
        &mut self,
        space: &SpaceState,
        tops: &[NodeId],
        expected: &Result<carve::CarvePlan, RefusalCode>,
        actual: &Result<TopicId, RefusalCode>,
    ) {
        match (expected, actual) {
            (Ok(plan), Ok(topic)) => {
                let actual_nodes = (self.resolver)(space).members(*topic);
                if actual_nodes != plan.nodes {
                    let missing: Vec<_> = plan.nodes.difference(&actual_nodes).copied().collect();
                    let unexpected: Vec<_> =
                        actual_nodes.difference(&plan.nodes).copied().collect();
                    self.violate(
                        "REQ-DAG-07",
                        format!(
                            "Name(tops=[{}]) disagrees with Preview: missing [{}], unexpected [{}]",
                            join_ids(tops),
                            join_ids(&missing),
                            join_ids(&unexpected)
                        ),
                    );
                }
            },
            (Err(want), Err(got)) if want == got => {},
            (Ok(_), Err(got)) => self.violate(
                "REQ-DAG-07",
                format!(
                    "Preview accepted tops=[{}] but Name refused with {got}",
                    join_ids(tops)
                ),
            ),
            (Err(want), Ok(_)) => self.violate(
                "REQ-DAG-07",
                format!(
                    "Preview refused with {want} but Name accepted tops=[{}]",
                    join_ids(tops)
                ),
            ),
            (Err(want), Err(got)) => self.violate(
                "REQ-DAG-07",
                format!(
                    "Preview refused with {want} but Name refused with {got} for tops=[{}]",
                    join_ids(tops)
                ),
            ),
        }
    }

    /// `REQ-DAG-06`: `Name` then `Unname`, and `Move` then reverse-`Move`, must
    /// restore the identical ownership partition and leave no stale ledger row.
    ///
    /// The reverse-`Move` half only applies while the source topic still exists.
    /// RFC 001 §3.3 deliberately consumes and deletes a *carved* source topic
    /// that loses its last run, so there is nothing left to move back into —
    /// that is a property of the operation, not a narrowed check.
    fn check_reversibility(
        &mut self,
        before: &SpaceState,
        after: &SpaceState,
        op: &Op,
        outcome: &Outcome,
    ) {
        match (op, outcome) {
            (Op::Name { slug, .. }, Outcome::Named(topic_id)) => {
                let before_ownership = (self.resolver)(before);
                let mut reversed = after.clone();
                if let Err(code) = ops::unname(&mut reversed, *topic_id) {
                    self.violate(
                        "REQ-DAG-06",
                        format!("Name({slug:?}) then Unname({topic_id}) was refused with {code}"),
                    );
                    return;
                }
                self.coverage.reversibility_checked += 1;
                self.expect_restored(
                    "REQ-DAG-06",
                    format!("Name({slug:?}) then Unname({topic_id})"),
                    &reversed,
                    &before_ownership,
                );
            },
            (Op::Move { tops, dest }, Outcome::Moved) => {
                let Ok(forward) = carve::solve(before, tops) else {
                    return;
                };
                let source = forward.home;
                if source == *dest || !after.topics.contains_key(&source) {
                    // A no-op move, or a carved source the move consumed.
                    self.coverage.reversibility_skipped += 1;
                    return;
                }
                // A `Move` that deleted a topic (RFC 001 §3.3 consumes a carved
                // topic that loses its last run) cannot be reversed by moving
                // the run back: the topic it would return to no longer exists,
                // and its ledger row was legitimately dropped with it. A pair
                // like that is not an inverse, so it is not evidence either way.
                if !before
                    .topics
                    .keys()
                    .all(|topic| after.topics.contains_key(topic))
                {
                    self.coverage.reversibility_skipped += 1;
                    return;
                }
                // The inverse has to relocate the *same* run. Moving a run can
                // change what a carve of its root returns — a node left behind
                // may now inherit the run root's new home, pulling it into the
                // carve — and then moving that larger set back is a different
                // operation, not an inverse. Asserting reversibility over a
                // reshaped run would be a false positive, so the pair only
                // qualifies when the reverse carve is the forward carve.
                let Ok(reverse) = carve::solve(after, &[forward.run_root]) else {
                    self.coverage.reversibility_skipped += 1;
                    return;
                };
                if reverse.nodes != forward.nodes {
                    self.coverage.reversibility_skipped += 1;
                    return;
                }
                let before_ownership = (self.resolver)(before);
                let mut reversed = after.clone();
                let ctx = OpContext::new(ACTOR, EPOCH_MS + self.steps as i64);
                if let Err(code) = ops::move_run(&mut reversed, &[forward.run_root], source, ctx) {
                    self.violate(
                        "REQ-DAG-06",
                        format!(
                            "Move(tops=[{}], dest={dest}) then reverse-Move into {source} was \
                             refused with {code}",
                            join_ids(tops)
                        ),
                    );
                    return;
                }
                self.coverage.reversibility_checked += 1;
                self.expect_restored(
                    "REQ-DAG-06",
                    format!(
                        "Move(tops=[{}], dest={dest}) then reverse-Move into {source}",
                        join_ids(tops)
                    ),
                    &reversed,
                    &before_ownership,
                );
            },
            _ => {},
        }
    }

    /// Compares a reversed state against the original: same partition, and the
    /// same ledger rows modulo their timestamps.
    fn expect_restored(
        &mut self,
        requirement: &'static str,
        label: String,
        reversed: &SpaceState,
        before_ownership: &Ownership,
    ) {
        let restored = (self.resolver)(reversed);
        if restored != *before_ownership {
            self.violate(
                requirement,
                format!(
                    "{label} changed ownership: {}",
                    ownership_diff(before_ownership, &restored)
                ),
            );
        }
        // `REQ-DAG-06`: a reversal leaves zero *stale* entries, meaning no row
        // still claims a move the partition no longer reflects.
        let stale = stale_ledger_rows(reversed, &restored);
        if !stale.is_empty() {
            self.violate(
                requirement,
                format!(
                    "{label} left {} stale ledger row(s): {}",
                    stale.len(),
                    stale.join("; ")
                ),
            );
        }
    }

    /// Re-checks `REQ-DAG-01`..`REQ-DAG-04` (and `REQ-DAG-11` alongside) on the
    /// post-state of an applied operation.
    fn check_invariants(&mut self, space: &SpaceState) {
        let ownership = (self.resolver)(space);

        // REQ-DAG-01, first half: the partition pass must place every node.
        let resolution = ownership::resolve_with_defects(space);
        if !resolution.is_clean() {
            self.violate(
                "REQ-DAG-01",
                format!(
                    "the ownership pass could not place: {:?}",
                    resolution.defects
                ),
            );
        }

        // REQ-DAG-01, second half: every node has a home, and that home exists.
        // Annotations are homed by target (REQ-DAG-11) so they are excluded from
        // the topology count but still need a home.
        let mut unowned: Vec<String> = Vec::new();
        let mut dangling: Vec<String> = Vec::new();
        for node in space.nodes.keys() {
            match ownership.home_of(node) {
                Some(topic) if space.topics.contains_key(&topic) => {},
                Some(topic) => dangling.push(format!("{node} -> {topic}")),
                None => unowned.push(node.to_string()),
            }
        }
        if !unowned.is_empty() {
            self.violate(
                "REQ-DAG-01",
                format!(
                    "{} node(s) have no home: [{}]",
                    unowned.len(),
                    unowned.join(", ")
                ),
            );
        }
        if !dangling.is_empty() {
            self.violate(
                "REQ-DAG-01",
                format!(
                    "{} node(s) are homed in a topic that does not exist: [{}]",
                    dangling.len(),
                    dangling.join(", ")
                ),
            );
        }

        for (topic_id, topic) in &space.topics {
            let members = ownership.members(*topic_id);

            // Origins must be real topology nodes: a detached annotation in
            // `origins` would ride two homes at once (REQ-DAG-11).
            for origin in &topic.origins {
                if !space.is_topology(origin) {
                    self.violate(
                        "REQ-DAG-11",
                        format!(
                            "{origin} is listed in the origins of {topic_id} but is not topology"
                        ),
                    );
                }
            }

            // REQ-DAG-02: every non-origin member has an in-topic parent.
            for node in &members {
                if topic.origins.contains(node) {
                    continue;
                }
                let has_in_topic_parent = space
                    .nodes
                    .get(node)
                    .is_some_and(|header| header.parents.iter().any(|pair| members.contains(pair)));
                if !has_in_topic_parent {
                    self.violate(
                        "REQ-DAG-02",
                        format!("{node} is owned by {topic_id} but has no parent in that topic"),
                    );
                }
            }

            // REQ-DAG-03: `leaves` is exactly the members with no in-topic child.
            let expected = ownership::leaves_for(&ownership, *topic_id, space);
            if topic.leaves.0 != expected {
                self.violate(
                    "REQ-DAG-03",
                    format!(
                        "topic {topic_id} leaves are [{}] but the exact frontier is [{}]",
                        join_ids(&topic.leaves.0.iter().copied().collect::<Vec<_>>()),
                        join_ids(&expected.iter().copied().collect::<Vec<_>>())
                    ),
                );
            }
        }

        // REQ-DAG-04: every multi-parent node spanning more than one topic has a
        // merge-home naming one of its real parents, and — unless rule 1 placed
        // it as an origin — that parent sits in the node's own home.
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
            let is_origin = space
                .topics
                .values()
                .any(|topic| topic.origins.contains(node));
            let Some(record) = space.merge_homes.get(node) else {
                self.violate(
                    "REQ-DAG-04",
                    format!(
                        "{node} spans {} topics (parents [{}], homes [{}]) with no merge_home",
                        homes.len(),
                        join_ids(&header.parents),
                        homes
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                );
                continue;
            };
            if !header.parents.contains(record) {
                self.violate(
                    "REQ-DAG-04",
                    format!("{node} continues through {record}, which is not one of its parents"),
                );
            } else if !is_origin
                && ownership.home.get(record).copied() != ownership.home.get(node).copied()
            {
                self.violate(
                    "REQ-DAG-04",
                    format!(
                        "{node} continues through {record}, owned by {} instead of {}",
                        describe_home(&ownership, *record),
                        describe_home(&ownership, *node)
                    ),
                );
            }
        }

        // REQ-DAG-11: annotations follow their target and never enter the carve
        // topology. A `Name` that forgot to carry one would otherwise only show
        // up in the dag crate's own tests.
        for (node, header) in &space.nodes {
            if !header.is_annotation() {
                continue;
            }
            if space.merge_homes.contains_key(node) {
                self.violate("REQ-DAG-11", format!("annotation {node} is in merge_homes"));
            }
            let Some(target) = header.target else {
                self.violate("REQ-DAG-11", format!("annotation {node} has no target"));
                continue;
            };
            if ownership.home_of(node) != ownership.home_of(&target) {
                self.violate(
                    "REQ-DAG-11",
                    format!(
                        "annotation {node} is homed in {} but its target {target} is in {}",
                        describe_home(&ownership, *node),
                        describe_home(&ownership, target)
                    ),
                );
            }
        }
    }

    /// Records a violation with the trace to the offending operation.
    fn violate(&mut self, requirement: &'static str, detail: String) {
        self.violations.push(Violation {
            requirement,
            step: self.steps,
            sequence: self.trace.clone(),
            detail,
        });
    }

    /// Mints a UUIDv7 topic id from `(seed, counter)` — never from a clock or an
    /// OS RNG, so a replay mints byte-identical ids (RFC 001 §3.6).
    fn mint_topic_id(&mut self) -> TopicId {
        let n = self.take_id();
        let mixed = mix(self.seed, n).to_le_bytes();
        let mut entropy = [0u8; 10];
        entropy[..8].copy_from_slice(&mixed);
        entropy[8] = (n >> 8) as u8;
        entropy[9] = n as u8;
        // A strictly increasing timestamp keeps v7 ids ordered and unique.
        ops::new_topic_id(EPOCH_MS + i64::try_from(n).unwrap_or(0), entropy)
    }

    /// Mints a content address from `(seed, counter)`.
    fn mint_node_id(&mut self) -> NodeId {
        let n = self.take_id();
        NodeId::from_bytes(node_bytes(self.seed, n))
    }

    fn take_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Builds the bounded candidate set for one state.
    ///
    /// The pool holds every candidate the documented domain admits; the first of
    /// each operation kind is always kept, so a state that can be renamed is
    /// always renamed at least once, and the remaining slots are filled from the
    /// seeded RNG.
    fn candidates(&mut self, space: &SpaceState, rng: &mut Rng) -> Vec<Op> {
        let mut pool: Vec<Op> = Vec::new();
        let topics: Vec<TopicId> = space.topics.keys().copied().collect();
        let nodes: Vec<NodeId> = space
            .nodes
            .iter()
            .filter(|(_, header)| !header.is_annotation())
            .map(|(node, _)| *node)
            .collect();
        let ownership = (self.resolver)(space);

        if space.nodes.len() < MAX_NODES {
            self.post_candidates(space, &topics, &nodes, &ownership, rng, &mut pool);
        }
        self.name_candidates(space, &nodes, &ownership, rng, &mut pool);
        self.move_candidates(&topics, &nodes, &ownership, rng, &mut pool);
        self.rename_candidates(space, &topics, rng, &mut pool);
        self.unname_candidates(space, &topics, rng, &mut pool);

        select_bounded(&pool, rng)
    }

    /// `Post` candidates that exercise every §2.4 placement rule.
    fn post_candidates(
        &mut self,
        space: &SpaceState,
        topics: &[TopicId],
        nodes: &[NodeId],
        ownership: &Ownership,
        rng: &mut Rng,
        pool: &mut Vec<Op>,
    ) {
        // A reply that inherits its parent's home.
        if let Some((parent, home)) = rng
            .pick(nodes)
            .and_then(|parent| ownership.home_of(&parent).map(|home| (parent, home)))
        {
            pool.push(Op::Post(RawPost {
                node_id: self.mint_node_id(),
                parents: vec![parent],
                kind: NodeKind::Message,
                target: None,
                topic: PostTarget::Topic(home),
                authored_at_ms: EPOCH_MS + self.steps as i64,
            }));
        }

        // A merge whose parents span two topics. One targets the *second*
        // parent's home, so the merge anchor is deliberately not `parents[0]` —
        // the shape RFC 001 §2.4 pins and a later carve must preserve.
        if let Some((first, second)) = cross_topic_pair(ownership, nodes) {
            if let Some(home) = ownership.home_of(&second) {
                pool.push(Op::Post(RawPost {
                    node_id: self.mint_node_id(),
                    parents: vec![first, second],
                    kind: NodeKind::Message,
                    target: None,
                    topic: PostTarget::Topic(home),
                    authored_at_ms: EPOCH_MS + self.steps as i64,
                }));
            }
            if let Some(home) = ownership.home_of(&first) {
                pool.push(Op::Post(RawPost {
                    node_id: self.mint_node_id(),
                    parents: vec![second, first],
                    kind: NodeKind::SystemEvent,
                    target: None,
                    topic: PostTarget::Topic(home),
                    authored_at_ms: EPOCH_MS + self.steps as i64,
                }));
            }
        }

        // A root opening a brand-new top-level topic — the only way to create
        // one (RFC 001 §2.4).
        if topics.len() < MAX_TOPICS {
            pool.push(Op::Post(RawPost {
                node_id: self.mint_node_id(),
                parents: Vec::new(),
                kind: NodeKind::Message,
                target: None,
                topic: PostTarget::NewTopic {
                    topic_id: self.mint_topic_id(),
                    slug: self.fresh_slug(space, rng),
                    default_lens: LensKind::Stream,
                },
                authored_at_ms: EPOCH_MS + self.steps as i64,
            }));
        }

        // A root refilling an emptied top-level topic (§2.4) and a root posted
        // into a non-empty one (`EmptyParentsOnNonEmptyTopic`).
        let (emptied, non_empty) = topic_edges(space, topics, ownership);
        if emptied.is_some() || non_empty.is_some() {
            if let Some(emptied) = emptied {
                pool.push(Op::Post(RawPost {
                    node_id: self.mint_node_id(),
                    parents: Vec::new(),
                    kind: NodeKind::Message,
                    target: None,
                    topic: PostTarget::Topic(emptied),
                    authored_at_ms: EPOCH_MS + self.steps as i64,
                }));
            }
            if let Some(non_empty) = non_empty {
                pool.push(Op::Post(RawPost {
                    node_id: self.mint_node_id(),
                    parents: Vec::new(),
                    kind: NodeKind::Message,
                    target: None,
                    topic: PostTarget::Topic(non_empty),
                    authored_at_ms: EPOCH_MS + self.steps as i64,
                }));
            }
        }

        // A detached annotation riding an existing node (REQ-DAG-11). Its post
        // target is ignored by `ops::post`; the target *node* is what places it.
        if let Some(target) = rng.pick(nodes) {
            let node_id = self.mint_node_id();
            pool.push(Op::Post(RawPost {
                node_id,
                parents: Vec::new(),
                kind: NodeKind::Reaction,
                target: Some(target),
                topic: PostTarget::Topic(TopicId::from_bytes([0u8; 16])),
                authored_at_ms: EPOCH_MS + self.steps as i64,
            }));
        }
    }

    /// `Name` candidates: one owned node, a node plus an in-topic child, a whole
    /// topic, an empty list, and an unknown node.
    fn name_candidates(
        &mut self,
        space: &SpaceState,
        nodes: &[NodeId],
        ownership: &Ownership,
        rng: &mut Rng,
        pool: &mut Vec<Op>,
    ) {
        if let Some(anchor) = rng.pick(nodes) {
            pool.push(Op::Name {
                tops: vec![anchor],
                slug: self.fresh_slug(space, rng),
            });
            if let Some(child) = in_topic_child(space, ownership, anchor) {
                pool.push(Op::Name {
                    tops: vec![anchor, child],
                    slug: self.fresh_slug(space, rng),
                });
            }
            if let Some(whole) = whole_topic_root(space, ownership, anchor) {
                pool.push(Op::Name {
                    tops: vec![whole],
                    slug: self.fresh_slug(space, rng),
                });
            }
        }
        pool.push(Op::Name {
            tops: Vec::new(),
            slug: self.fresh_slug(space, rng),
        });
        let unknown = self.mint_node_id();
        pool.push(Op::Name {
            tops: vec![unknown],
            slug: self.fresh_slug(space, rng),
        });
    }

    /// `Move` candidates: another real topic, the run's own home, and an unknown
    /// topic.
    fn move_candidates(
        &mut self,
        topics: &[TopicId],
        nodes: &[NodeId],
        ownership: &Ownership,
        rng: &mut Rng,
        pool: &mut Vec<Op>,
    ) {
        if topics.len() < 2 {
            return;
        }
        let Some(anchor) = rng.pick(nodes) else {
            return;
        };
        let home = ownership.home_of(&anchor);
        if let Some(other) = topics.iter().copied().find(|topic| Some(*topic) != home) {
            pool.push(Op::Move {
                tops: vec![anchor],
                dest: other,
            });
        }
        if let Some(home) = home {
            pool.push(Op::Move {
                tops: vec![anchor],
                dest: home,
            });
        }
        let unknown = self.mint_topic_id();
        pool.push(Op::Move {
            tops: vec![anchor],
            dest: unknown,
        });
    }

    /// `Rename` candidates: a fresh slug, a colliding slug, and an unknown topic.
    fn rename_candidates(
        &mut self,
        space: &SpaceState,
        topics: &[TopicId],
        rng: &mut Rng,
        pool: &mut Vec<Op>,
    ) {
        if let Some(topic) = rng.pick(topics) {
            pool.push(Op::Rename {
                topic,
                slug: self.fresh_slug(space, rng),
            });
            if let Some(collision) = topics
                .iter()
                .copied()
                .find(|other| *other != topic)
                .and_then(|other| space.topics.get(&other).map(|row| row.slug.clone()))
            {
                pool.push(Op::Rename {
                    topic,
                    slug: collision,
                });
            }
        }
        let unknown = self.mint_topic_id();
        pool.push(Op::Rename {
            topic: unknown,
            slug: SLUGS[0].to_owned(),
        });
    }

    /// `Unname` candidates: a carved topic, a top-level topic, and an unknown one.
    fn unname_candidates(
        &mut self,
        space: &SpaceState,
        topics: &[TopicId],
        rng: &mut Rng,
        pool: &mut Vec<Op>,
    ) {
        let (carved, top_level): (Vec<TopicId>, Vec<TopicId>) = topics
            .iter()
            .copied()
            .partition(|topic| !ownership::is_top_level(space, *topic));
        if let Some(topic) = rng.pick(&carved) {
            pool.push(Op::Unname { topic });
        }
        if let Some(topic) = rng.pick(&top_level) {
            pool.push(Op::Unname { topic });
        }
        let unknown = self.mint_topic_id();
        pool.push(Op::Unname { topic: unknown });
    }

    /// Picks a slug no topic currently holds, so `Name`/`Rename` reach the happy
    /// path instead of always colliding.
    fn fresh_slug(&mut self, space: &SpaceState, rng: &mut Rng) -> String {
        let start = rng.below(SLUGS.len());
        for offset in 0..SLUGS.len() {
            let slug = SLUGS[(start + offset) % SLUGS.len()];
            if !space.topics.values().any(|row| row.slug == slug) {
                return slug.to_owned();
            }
        }
        // Every word is taken: mint one that cannot collide.
        let n = self.take_id();
        format!("s{n}")
    }
}

/// Stale ledger rows: entries that contradict the partition they sit in.
///
/// `REQ-DAG-06` asks a reversal to "leave zero stale ledger entries". A *stale*
/// entry is one still describing a move that is no longer true, so this check is
/// on the post-reversal ledger alone, not a diff against the pre-reversal one:
///
/// - a row whose `to_topic` no longer exists (the engine drops the rows of a
///   topic it deletes, so a survivor is corruption), or
/// - a row whose `from_topic` no longer exists, for the same reason, or
/// - a row whose run root is no longer owned by `to_topic` (a run root keeps at
///   most one row, and recording a new move replaces it, so the row present for
///   a root is by construction the latest word on where that run went), or
/// - a row whose `node_ids` contain a node **outside the run** — one that is not
///   `run_root` or a descendant of it in the immutable parent graph.
///
/// The last clause is deliberately *structural* rather than a home comparison
/// (`#56`). `node_ids` is a time-scoped snapshot of what one operation moved,
/// not a durable claim for the life of the row, so a node leaving `to_topic`
/// later is normal — and not always recorded: a later `Move` of a subset records
/// its own row, but a dissolve or a re-inheritance may legitimately drop that
/// row, because `move_ledger` keeps at most one row per run root by design
/// (RFC 001 §3.1). Requiring a live successor row per moved node would make the
/// predicate red for correct ledgers, which is exactly the harness bug in #56.
/// Parent edges, by contrast, are immutable (RFC 001 §2.2), so run membership
/// never goes stale: a node that was ever carried with `run_root` still is, and
/// one that was not still is not. That keeps the check able to catch a
/// mis-recorded run without reading history into a snapshot.
///
/// Two clauses are qualified by *supersession*, which is the one departure a
/// row cannot see on its own: another row whose `from_topic` is this row's
/// `to_topic` and which lists the node in `node_ids` is the record of that node
/// leaving — a run root carried along by a different run, for instance.
///
/// A *missing* row is deliberately not a stale row: `move_ledger` keeps at most
/// one row per run root by design (RFC 001 §3.1), so re-recording a row for the
/// same run necessarily replaces whatever history it had. Requiring the old row
/// back would be a stricter rule than the RFC states, and a test asserting it
/// would be wrong about the contract rather than the code.
pub fn stale_ledger_rows(space: &SpaceState, ownership: &Ownership) -> Vec<String> {
    let mut stale = Vec::new();
    for row in &space.move_ledger {
        // `true` when some other row records `node` leaving this row's
        // destination, i.e. the claim this row made has since been superseded.
        let superseded = |node: &NodeId| {
            space.move_ledger.iter().any(|later| {
                later.run_root != row.run_root
                    && later.from_topic == row.to_topic
                    && later.node_ids.contains(node)
            })
        };
        if !space.topics.contains_key(&row.to_topic) {
            stale.push(format!(
                "{}: {} -> {} but the destination no longer exists",
                row.run_root, row.from_topic, row.to_topic
            ));
            continue;
        }
        if !space.topics.contains_key(&row.from_topic) {
            stale.push(format!(
                "{}: {} -> {} but the source no longer exists",
                row.run_root, row.from_topic, row.to_topic
            ));
            continue;
        }
        let run_home = ownership.home.get(&row.run_root).copied();
        if run_home != Some(row.to_topic) && !superseded(&row.run_root) {
            stale.push(format!(
                "{}: claims {} -> {} but the run is now in {}",
                row.run_root,
                row.from_topic,
                row.to_topic,
                run_home.map_or_else(|| "no topic".to_owned(), |topic| topic.to_string())
            ));
            continue;
        }
        // Run membership is a property of the immutable parent graph, so this
        // clause can never fire for a row the engine wrote — not even after the
        // nodes have moved on.
        let run = run_members(space, row.run_root);
        let outside: Vec<NodeId> = row
            .node_ids
            .iter()
            .copied()
            .filter(|node| !run.contains(node))
            .collect();
        if !outside.is_empty() {
            stale.push(format!(
                "{}: claims {} -> {} but {} node(s) in node_ids are not part of that run: [{}]",
                row.run_root,
                row.from_topic,
                row.to_topic,
                outside.len(),
                join_ids(&outside)
            ));
        }
    }
    stale
}

/// `root` plus every node reachable from it along parent edges, in stable order.
fn run_members(space: &SpaceState, root: NodeId) -> BTreeSet<NodeId> {
    let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for (node, header) in &space.nodes {
        for parent in &header.parents {
            children.entry(*parent).or_default().push(*node);
        }
    }
    let mut members = BTreeSet::from([root]);
    let mut frontier = vec![root];
    while let Some(node) = frontier.pop() {
        for child in children.get(&node).map_or(&[][..], Vec::as_slice) {
            if members.insert(*child) {
                frontier.push(*child);
            }
        }
    }
    members
}

/// Keeps at most [`MAX_BRANCH`] candidates: the first of each operation kind the
/// pool offers, then deterministic picks to fill the remaining slots.
fn select_bounded(pool: &[Op], rng: &mut Rng) -> Vec<Op> {
    let mut chosen: Vec<Op> = Vec::new();
    let mut seen: BTreeSet<&'static str> = BTreeSet::new();
    for op in pool {
        if chosen.len() >= MAX_BRANCH {
            break;
        }
        if seen.insert(op.kind()) {
            chosen.push(op.clone());
        }
    }
    let mut rest: Vec<&Op> = pool.iter().filter(|op| !chosen.contains(op)).collect();
    while chosen.len() < MAX_BRANCH && !rest.is_empty() {
        let index = rng.below(rest.len());
        chosen.push(rest.remove(index).clone());
    }
    chosen
}

/// A deterministic 32-byte node id derived from `(seed, counter)`.
fn node_bytes(seed: u64, counter: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (index, chunk) in bytes.chunks_mut(8).enumerate() {
        let mixed = mix(seed ^ 0xDEAD_BEEF, counter.wrapping_add(index as u64));
        chunk.copy_from_slice(&mixed.to_le_bytes());
    }
    bytes
}

/// The splitmix64 finalizer: cheap, deterministic, no dependency.
const fn mix(seed: u64, counter: u64) -> u64 {
    let mut z = seed.wrapping_add(counter.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn join_ids(ids: &[NodeId]) -> String {
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn describe_topic_target(target: &PostTarget) -> String {
    match target {
        PostTarget::Topic(topic) => format!("Topic({topic})"),
        PostTarget::NewTopic { topic_id, slug, .. } => format!("NewTopic({topic_id}, {slug:?})"),
    }
}

fn describe_home(ownership: &Ownership, node: NodeId) -> String {
    ownership
        .home_of(&node)
        .map_or_else(|| "no home".to_owned(), |topic| topic.to_string())
}

/// A canonical, deterministic rendering of a whole state, used as the
/// visited-set key. `SpaceState`'s derives are all `BTree*`, so `Debug` output
/// is stable across runs and platforms.
fn snapshot(space: &SpaceState) -> String {
    format!("{space:?}")
}

/// Renders the difference between two partitions, for failure messages.
fn ownership_diff(before: &Ownership, after: &Ownership) -> String {
    let mut parts = Vec::new();
    for (node, home) in &before.home {
        match after.home.get(node) {
            Some(other) if other != home => parts.push(format!("{node}: {home} -> {other}")),
            None => parts.push(format!("{node}: {home} -> unowned")),
            Some(_) => {},
        }
    }
    for (node, home) in after
        .home
        .iter()
        .filter(|(node, _)| !before.home.contains_key(node))
    {
        parts.push(format!("{node}: unowned -> {home}"));
    }
    for (node, home) in &before.annotations {
        if after.annotations.get(node) != Some(home) {
            parts.push(format!("annotation {node}: {home} -> moved"));
        }
    }
    if parts.is_empty() {
        "ledger or merge-home rows differ".to_owned()
    } else {
        parts.join("; ")
    }
}

/// Two owned nodes whose homes differ, in stable order.
fn cross_topic_pair(ownership: &Ownership, nodes: &[NodeId]) -> Option<(NodeId, NodeId)> {
    let mut seen: BTreeMap<TopicId, NodeId> = BTreeMap::new();
    for node in nodes {
        let Some(home) = ownership.home.get(node).copied() else {
            continue;
        };
        match seen.get(&home) {
            Some(first) => return Some((*first, *node)),
            None => {
                seen.insert(home, *node);
            },
        }
    }
    None
}

/// A child of `anchor` that shares its home, if one exists.
fn in_topic_child(space: &SpaceState, ownership: &Ownership, anchor: NodeId) -> Option<NodeId> {
    let home = ownership.home_of(&anchor)?;
    space
        .nodes
        .iter()
        .filter(|(_, header)| !header.is_annotation())
        .find(|(node, header)| {
            **node != anchor
                && ownership.home.get(*node).copied() == Some(home)
                && header.parents.contains(&anchor)
        })
        .map(|(node, _)| *node)
}

/// The run root of `anchor`'s home topic, when `anchor` is already that root.
///
/// Naming it must take the whole topic, so `Preview` and `Name` both have to
/// refuse with `WholeTopic` (RFC 001 §3.3, `REQ-DAG-07`).
fn whole_topic_root(space: &SpaceState, ownership: &Ownership, anchor: NodeId) -> Option<NodeId> {
    let home = ownership.home_of(&anchor)?;
    let members = ownership.members(home);
    let mut cursor = anchor;
    loop {
        let header = space.nodes.get(&cursor)?;
        let Some(parent) = header
            .parents
            .iter()
            .copied()
            .find(|pair| members.contains(pair))
        else {
            break;
        };
        cursor = parent;
    }
    (cursor == anchor).then_some(anchor)
}

/// The first emptied top-level topic and the first non-empty topic, if any.
///
/// An emptied top-level topic is the one legal `parents = []` into an existing
/// topic; posting a root into any other existing topic is `EmptyParentsOnNonEmptyTopic`
/// (RFC 001 §2.4).
fn topic_edges(
    space: &SpaceState,
    topics: &[TopicId],
    ownership: &Ownership,
) -> (Option<TopicId>, Option<TopicId>) {
    let mut emptied = None;
    let mut non_empty = None;
    for topic in topics {
        let Some(row) = space.topics.get(topic) else {
            continue;
        };
        if !ownership.members(*topic).is_empty() {
            non_empty.get_or_insert(*topic);
        } else if ownership::is_top_level(space, *topic) && row.leaves.0.is_empty() {
            emptied.get_or_insert(*topic);
        }
    }
    (emptied, non_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    // r[verify req-dag-07]
    #[test]
    fn sweep_detects_a_successful_name_with_the_wrong_carve_set() {
        let root = NodeId::from_bytes([1; 32]);
        let reply = NodeId::from_bytes([2; 32]);
        let room = ops::new_topic_id(1, [1; 10]);
        let mut space = SpaceState::new();
        ops::post(
            &mut space,
            NodeHeader::topology(root, vec![], NodeKind::Message, 1),
            PostTarget::NewTopic {
                topic_id: room,
                slug: "room".to_owned(),
                default_lens: LensKind::Stream,
            },
        )
        .expect("create room");
        ops::post(
            &mut space,
            NodeHeader::topology(reply, vec![root], NodeKind::Message, 2),
            PostTarget::Topic(room),
        )
        .expect("post reply");
        let name = Op::Name {
            tops: vec![reply],
            slug: "thread".to_owned(),
        };
        let mut baseline = Sweeper::new(1, ownership::resolve);
        let mut carved = space.clone();
        assert!(matches!(
            baseline.apply(&mut carved, &name),
            Ok(Outcome::Named(_))
        ));
        assert!(baseline.violations.is_empty());

        // Pretend Name also moved the unselected room root. Both ops still
        // succeed, so comparing just their result variants cannot catch this.
        fn includes_unselected_root(space: &SpaceState) -> Ownership {
            let mut resolved = ownership::resolve(space);
            let root = NodeId::from_bytes([1; 32]);
            let reply = NodeId::from_bytes([2; 32]);
            resolved.home.insert(root, resolved.home[&reply]);
            resolved
        }
        let mut mutant = Sweeper::new(1, includes_unselected_root);
        assert!(matches!(
            mutant.apply(&mut space, &name),
            Ok(Outcome::Named(_))
        ));
        assert_eq!(mutant.violations.len(), 1);
        assert_eq!(mutant.violations[0].requirement, "REQ-DAG-07");
        assert!(mutant.violations[0].detail.contains(&root.to_string()));
    }
}
