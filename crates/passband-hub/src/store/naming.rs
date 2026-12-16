// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use passband_dag::SpaceState;
use passband_proto::{
    LensKind, MoveEntry, NamingOpKind, NodeId, SignedNamingOp, SpaceId, Topic, TopicId,
    canonical_cbor, canonical_decode, encode_hex,
};

use crate::StreamCursor;

use super::{
    EventKind, HubStore, SignatureVerifier, SpaceWrite, StoreError, VerifiedNode, id_from_row,
    read_seq, sync::load_state, timestamp,
};

/// A Layer 2 write set, produced by the caller from the pure DAG result. A
/// missing map entry leaves a row alone; an explicit `None` removes it. Topic
/// upserts replace their origin and leaf sets without touching unrelated topics.
#[derive(Debug, Default)]
pub struct RefChanges {
    pub topics: BTreeMap<TopicId, Option<Topic>>,
    pub merge_homes: BTreeMap<NodeId, Option<NodeId>>,
    pub move_ledger: BTreeMap<NodeId, Option<MoveEntry>>,
}

impl RefChanges {
    /// Whether this write set changes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.topics.is_empty() && self.merge_homes.is_empty() && self.move_ledger.is_empty()
    }

    /// The difference between two replay results, as a write set.
    ///
    /// The one place the Hub decides *which* rows the pure engine says changed,
    /// so a seeded write and a live write can never disagree about what a Layer 2
    /// delta is. `move_ledger` is keyed by `run_root` because RFC 003 §3.1 keeps
    /// `(space_id, run_root)` unique.
    ///
    /// Only rows that actually differ appear, which is what makes re-running a
    /// seed upload idempotent: replaying a log the Hub already holds produces no
    /// diff, so nothing is written.
    #[must_use]
    pub fn diff(before: &SpaceState, after: &SpaceState) -> Self {
        let mut refs = Self::default();
        for (id, topic) in &after.topics {
            if before.topics.get(id) != Some(topic) {
                refs.topics.insert(*id, Some(topic.clone()));
            }
        }
        for id in before.topics.keys() {
            if !after.topics.contains_key(id) {
                refs.topics.insert(*id, None);
            }
        }
        for (node, parent) in &after.merge_homes {
            if before.merge_homes.get(node) != Some(parent) {
                refs.merge_homes.insert(*node, Some(*parent));
            }
        }
        for node in before.merge_homes.keys() {
            if !after.merge_homes.contains_key(node) {
                refs.merge_homes.insert(*node, None);
            }
        }
        let before_rows: BTreeMap<NodeId, &MoveEntry> = before
            .move_ledger
            .iter()
            .map(|entry| (entry.run_root, entry))
            .collect();
        let after_rows: BTreeMap<NodeId, &MoveEntry> = after
            .move_ledger
            .iter()
            .map(|entry| (entry.run_root, entry))
            .collect();
        for (root, entry) in &after_rows {
            if before_rows.get(root) != Some(entry) {
                refs.move_ledger.insert(*root, Some((*entry).clone()));
            }
        }
        for root in before_rows.keys() {
            if !after_rows.contains_key(root) {
                refs.move_ledger.insert(*root, None);
            }
        }
        refs
    }
}

/// What one write may create, re-label, remove, or restructure in Layer 2.
///
/// Derived from the **verified signed ops the write commits with**, never from
/// the write set itself. That distinction is the whole point: a ref plan can
/// carry any row, so a plan that no signed op justifies is a plan that could
/// rename a topic nobody renamed. A live Post is the one exception and gets
/// [`Self::post`], because a Post's placement is derived from the engine rather
/// than from a naming op (RFC 001 §3.3).
#[derive(Debug, Default)]
pub struct Layer2Allowance {
    /// Topics this write may insert (justified by `CreateTopic`/`Name`).
    new_topics: BTreeSet<TopicId>,
    /// Topics whose slug this write may change (justified by `Rename`).
    renamed: BTreeSet<TopicId>,
    /// Topics this write may delete (justified by `Unname`).
    removed: BTreeSet<TopicId>,
    /// Whether `merge_homes` and `move_ledger` rows may change. A carve or a
    /// Post is the only thing that writes them.
    structural: bool,
    /// Slug, lens and (when the op pins it) origin each `CreateTopic`/`Name`
    /// asked for, so a seeded insert is checked against its own signed bytes.
    created: BTreeMap<TopicId, (String, LensKind, Option<NodeId>)>,
    /// Slug each `Rename` asked for.
    rename_slugs: BTreeMap<TopicId, String>,
    /// Topics a `Move` may have consumed. Filled by [`Self::consume`] from the
    /// pre-move graph, because "the move emptied this topic" is a graph fact the
    /// diff cannot state.
    consuming: BTreeSet<TopicId>,
}

impl Layer2Allowance {
    /// The rights one verified naming op carries.
    #[must_use]
    pub fn from_op(op: &SignedNamingOp) -> Self {
        Self::from_ops(std::iter::once(op))
    }

    /// The rights a whole verified op log carries.
    #[must_use]
    pub fn from_ops<'a>(ops: impl IntoIterator<Item = &'a SignedNamingOp>) -> Self {
        let mut allowance = Self::default();
        for op in ops {
            match &op.op {
                NamingOpKind::CreateTopic {
                    topic_id,
                    root,
                    slug,
                    default_lens,
                } => {
                    allowance.new_topics.insert(*topic_id);
                    allowance
                        .created
                        .insert(*topic_id, (slug.clone(), *default_lens, Some(*root)));
                },
                NamingOpKind::Name {
                    topic_id,
                    slug,
                    default_lens,
                    ..
                } => {
                    allowance.new_topics.insert(*topic_id);
                    // A `Name` seats the carve's run root, which the operation
                    // itself does not carry; the solver is the only thing that
                    // knows it, so the origin is only checked structurally.
                    allowance
                        .created
                        .insert(*topic_id, (slug.clone(), *default_lens, None));
                    allowance.structural = true;
                },
                NamingOpKind::Rename { topic_id, slug } => {
                    allowance.renamed.insert(*topic_id);
                    allowance.rename_slugs.insert(*topic_id, slug.clone());
                },
                NamingOpKind::Unname { topic_id } => {
                    allowance.removed.insert(*topic_id);
                    allowance.structural = true;
                },
                // A `Move` that takes the last run out of a *carved* source topic
                // consumes that topic (RFC 001 §3.3). The move is therefore what
                // justifies deleting it — otherwise `Unname` would be the only op
                // that could, and a legal consuming `Move` would be refused on the
                // live path by a rule about signed justification, not about the
                // partition.
                NamingOpKind::Move { .. } => allowance.structural = true,
            }
        }
        allowance
    }

    /// The rights a live `Post` carries: it seats one node, so it may open the
    /// one topic its signed `CreateTopic` names, move a frontier, and record a
    /// split parent — and nothing else.
    #[must_use]
    pub fn post(create_topic: Option<&SignedNamingOp>) -> Self {
        let mut allowance = Self {
            structural: true,
            ..Self::default()
        };
        if let Some(op) = create_topic {
            let rights = Self::from_op(op);
            allowance.new_topics = rights.new_topics;
            allowance.created = rights.created;
        }
        allowance
    }

    /// Refuses a write set these ops do not justify.
    ///
    /// `existing` is the set of topics the Space already had, because "may this
    /// row be inserted" and "may this row's slug change" are different questions
    /// and only the caller knows which rows are new. Checked before any row is
    /// touched, so a rejected plan leaves Layer 2 byte-identical (RFC 001 §3.5).
    ///
    /// Public so a seeding caller (and its tests) can validate a diff before
    /// opening the write transaction; the writer calls the same body.
    ///
    /// An existing topic's slug is *not* compared here: `apply_refs` matches the
    /// carried row against the stored one, so a slug this write does not claim to
    /// change has to equal what is already in the database. What this adds is the
    /// converse — a slug this write does claim to change must carry the signed
    /// `Rename`'s exact bytes.
    pub fn assert_justified(
        &self,
        refs: &RefChanges,
        existing: &BTreeSet<TopicId>,
    ) -> Result<(), StoreError> {
        for (id, topic) in &refs.topics {
            let Some(topic) = topic else {
                // A removal is justified by an `Unname`, or (checked at the end of
                // this function) by a `Move` that consumed the topic. Skipped here
                // rather than accepted, because only the graph can tell which.
                continue;
            };
            if existing.contains(id) {
                if let Some(slug) = self.rename_slugs.get(id)
                    && topic.slug != *slug
                {
                    return Err(StoreError::InvalidPlan(
                        "slug differs from the signed Rename",
                    ));
                }
                continue;
            }
            let Some((slug, lens, root)) = self.created.get(id) else {
                return Err(StoreError::InvalidPlan(
                    "no signed CreateTopic or Name justifies this topic",
                ));
            };
            // The end state of a seeded topic is *after* every op that touches
            // it, so a `Rename` in the same log wins over the slug its
            // `CreateTopic` opened with.
            let slug = self.rename_slugs.get(id).unwrap_or(slug);
            if topic.slug != *slug || topic.default_lens != *lens {
                return Err(StoreError::InvalidPlan(
                    "topic metadata differs from signed operation",
                ));
            }
            if root.is_some_and(|root| topic.original_origin != root) {
                return Err(StoreError::InvalidPlan(
                    "CreateTopic must name its topic's original origin",
                ));
            }
        }
        if (!refs.merge_homes.is_empty() || !refs.move_ledger.is_empty()) && !self.structural {
            return Err(StoreError::InvalidPlan(
                "no carve or Post justifies split-parent or move-ledger changes",
            ));
        }
        // A removal is justified by an `Unname` or by a `Move` that consumed the
        // topic; the latter needs the graph and the op, so it is checked by the
        // writer with [`assert_removals_consumed`].
        for (id, topic) in &refs.topics {
            if topic.is_none() && !self.removed.contains(id) && !self.consuming.contains(id) {
                return Err(StoreError::InvalidPlan(
                    "no signed Unname justifies removing this topic",
                ));
            }
        }
        Ok(())
    }

    /// Whether the slug `topic` carries is exactly the one a signed `Rename`
    /// asked for. Used by the writer, which has to know whether a carried slug is
    /// a change it may make or a value it must match.
    fn slug_may_change(&self, id: &TopicId, slug: &str) -> bool {
        self.rename_slugs.get(id).is_some_and(|want| want == slug)
    }

    /// Records that `move_op` consumed the topics it emptied in `before`.
    ///
    /// RFC 001 §3.3: relocating a *carved* topic's last run deletes that topic, while
    /// an emptied *top-level* topic always survives. So a deletion a `Move` makes is
    /// legal exactly when the topic is the run's source home, is not top-level, and
    /// every node it owned is part of the run that just left.
    pub fn consume(&mut self, move_op: &SignedNamingOp, before: &SpaceState) {
        let NamingOpKind::Move { tops, dest_topic } = &move_op.op else {
            return;
        };
        let Ok(plan) = passband_dag::solve(before, tops) else {
            return;
        };
        if plan.home == *dest_topic || passband_dag::ownership::is_top_level(before, plan.home) {
            return;
        }
        let owned = passband_dag::ownership::resolve(before).members(plan.home);
        if owned.is_empty() || !owned.iter().all(|node| plan.nodes.contains(node)) {
            return;
        }
        self.consuming.insert(plan.home);
    }

    /// Refuses a removal that neither an `Unname` nor a consuming `Move` accounts
    /// for. Called by the writer after [`Self::consume`], so a plan cannot delete a
    /// topic on the strength of a `Move` that did not empty it.
    pub fn assert_removals_consumed(&self, refs: &RefChanges) -> Result<(), StoreError> {
        for removed in refs
            .topics
            .iter()
            .filter_map(|(id, t)| t.is_none().then_some(id))
        {
            if !self.removed.contains(removed) && !self.consuming.contains(removed) {
                return Err(StoreError::InvalidPlan(
                    "no signed Unname justifies removing this topic",
                ));
            }
        }
        Ok(())
    }

    /// Topics these ops may insert.
    fn new_topics(&self) -> &BTreeSet<TopicId> {
        &self.new_topics
    }
}

/// What one seeded Layer 2 write did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeededNaming {
    /// Op ids newly appended to the Space stream, in append order.
    pub appended: Vec<[u8; 32]>,
    /// Op ids the seeding pass could not apply, in the order it met them.
    ///
    /// Two sources, both real signals:
    ///
    /// * a **stored** stream op that no longer replays in its own order — a stored
    ///   stream is seq-ordered and every op in it was admitted by this Hub in that
    ///   order, so a skip is a stored log that no longer replays;
    /// * an **uploaded** suffix op the replay skipped, which is ordinary (a cache
    ///   can hold an op whose nodes never reached it) but still reported, so a
    ///   caller can tell "refused to apply" from "never arrived".
    ///
    /// Skipped suffix ops are still **appended** to the stream (they are signed
    /// history, and `origin/main` appended every fresh op), so this vector is not
    /// the complement of [`Self::appended`].
    pub skipped: Vec<[u8; 32]>,
    /// Op ids this upload **finally applied** although the Hub had already
    /// recorded them, in the order they applied.
    ///
    /// This is the partial-cache retry (RFC 003 §1.4). A `HealPush` can deliver a
    /// `CreateTopic` before the root node it names: the op is stored at its `seq`
    /// and skipped. When the root arrives later it lands at a higher `seq`, and
    /// the convergence pass in [`HubStore::seed_naming`](crate::store::HubStore)
    /// re-evaluates the skipped rows against the final state. The op keeps its
    /// original `seq` (so the stream stays gapless and the byte-exact history is
    /// preserved) but its effect now exists — which is what makes the retry
    /// idempotent instead of permanently lost.
    ///
    /// An op that applies on this pass but was never stored before appears in
    /// [`Self::appended`], not here.
    pub applied_retry: Vec<[u8; 32]>,
    /// Whether the Layer 2 rows changed.
    pub refs_written: bool,
    /// The Space cursor after the write.
    pub cursor: StreamCursor,
}

/// An admitted naming result paired with the exact signed command and the
/// Space snapshot it was computed against. A `CarvePlan` alone lacks the
/// changed refs and cannot describe a Rename, Unname or CreateTopic.
#[derive(Debug)]
pub struct NamingPlan {
    pub base: StreamCursor,
    pub op_id: [u8; 32],
    pub refs: RefChanges,
}

/// A live Post's admitted ref changes. New topics require the actor's signed
/// CreateTopic record in the same transaction as the new root.
#[derive(Clone, Copy)]
pub struct PostPlan<'a> {
    pub base: StreamCursor,
    pub refs: &'a RefChanges,
    pub create_topic: Option<&'a VerifiedNamingOp>,
}

/// A naming command with the actor's signature checked. Authorization and the
/// result of replaying the command are still the caller's responsibility.
///
/// Owns its canonical bytes: a `HealPush` verifies ops it built from a decoded
/// frame, and a seed keeps them past the frame's lifetime, so borrowing would
/// force every caller to hold a buffer alive for the whole write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNamingOp {
    op: SignedNamingOp,
    cbor: Vec<u8>,
}

impl VerifiedNamingOp {
    pub fn verify(cbor: &[u8], verifier: &impl SignatureVerifier) -> Result<Self, StoreError> {
        let op: SignedNamingOp = canonical_decode(cbor)?;
        if !verifier.verify(
            op.actor,
            op.device_seq,
            b"passband:v1:naming-op",
            &op.op_id,
            &op.signature,
        ) {
            return Err(StoreError::UnverifiedSignature);
        }
        Ok(Self {
            op,
            cbor: cbor.to_vec(),
        })
    }

    /// Checks the actor's signature over the canonical bytes of `op`.
    pub fn verified(
        op: &SignedNamingOp,
        verifier: &impl SignatureVerifier,
    ) -> Result<Self, StoreError> {
        Self::verify(&canonical_cbor(op), verifier)
    }

    pub fn record(&self) -> &SignedNamingOp {
        &self.op
    }

    /// The exact bytes the actor signed.
    pub fn cbor(&self) -> &[u8] {
        &self.cbor
    }
}

impl HubStore {
    /// Persists an admitted Layer 2 result and its original signed command as
    /// one event in one locked transaction. This does not derive ownership.
    ///
    /// After checking the Space, operation ID and visibility, a retry of an
    /// existing operation ID returns its original sequence without checking
    /// the plan cursor or applying any changes. The first signed bytes stay
    /// intact even if the retry has a different valid signature. The caller
    /// remains responsible for authorization.
    ///
    /// The plan's write set is checked against [`Layer2Allowance::from_op`], so
    /// a plan can only touch the rows its own signed op justifies: a `Rename`
    /// cannot carry a new topic, an `Unname` cannot carry a slug change, and no
    /// op but a carve or `Move` can rewrite `merge_homes`/`move_ledger`.
    // r[related req-dag-13] Durable log only; the pure engine owns replay.
    // r[related req-dag-10+2] Store the plan's merge homes; the pure engine computes them.
    pub async fn apply_naming(
        &self,
        space: SpaceId,
        plan: &NamingPlan,
        signed: &VerifiedNamingOp,
    ) -> Result<u64, StoreError> {
        self.apply_naming_in(space, plan, signed, None).await
    }

    /// [`Self::apply_naming`], optionally on a write the caller already locked.
    ///
    /// The live naming path passes its own [`crate::store::LockedSpace`] in: the
    /// capability check that authorized the op and the plan it justifies were taken
    /// under that lock, so the append has to happen under the same one. Opening a
    /// second write here would re-acquire the advisory lock on a different
    /// connection after the first was released, which is the window this closes.
    ///
    /// # Errors
    /// As [`Self::apply_naming`].
    pub(crate) async fn apply_naming_in(
        &self,
        space: SpaceId,
        plan: &NamingPlan,
        signed: &VerifiedNamingOp,
        locked: Option<crate::store::LockedSpace>,
    ) -> Result<u64, StoreError> {
        if space != signed.op.space_id {
            return Err(StoreError::WrongSpace);
        }
        if plan.op_id.as_slice() != signed.op.op_id.as_slice() {
            return Err(StoreError::InvalidPlan("operation ID mismatch"));
        }
        let mut write = match locked {
            Some(locked) => locked.into_write(),
            None => {
                let mut write = self.write_space(space).await?;
                write.require_visibility(false)?;
                // r[impl req-syn-09]
                write.require_active().await?;
                write
            },
        };
        let seq = Self::naming_body(&mut write, space, plan, signed).await?;
        write.tx.commit().await?;
        Ok(seq)
    }

    /// The checks and writes of one naming op, inside the caller's locked write.
    async fn naming_body(
        write: &mut SpaceWrite,
        space: SpaceId,
        plan: &NamingPlan,
        signed: &VerifiedNamingOp,
    ) -> Result<u64, StoreError> {
        if let Some(seq) = write.naming_seq(&plan.op_id).await? {
            return read_seq(seq);
        }
        write.require_cursor(plan.base)?;
        // Everything below is a check or a write justified by `signed`, so the
        // allowance is built from it alone.
        let mut allowance = Layer2Allowance::from_op(&signed.op);
        // A `Move` that takes a carved topic's last run deletes that topic, which
        // only the pre-move graph can prove (RFC 001 §3.3). Read lazily: `Name`,
        // `Rename` and `Unname` never remove a topic they were not told to, and a
        // whole-graph read on every naming write would be a cost paid for one op.
        if matches!(signed.op.op, NamingOpKind::Move { .. }) {
            let before = load_state(&mut write.tx, space).await?;
            allowance.consume(&signed.op, &before);
        }
        let existing = write.topic_ids().await?;
        // A `Rename` carries no extent change, but its pure-engine diff does
        // report the topic row (`passband_dag::rename` sets the slug on it). So
        // the rule cannot be "empty diff": it is that every row a `Rename` carries
        // is exactly the signed slug, which is what `assert_justified` decides.
        if matches!(signed.op.op, NamingOpKind::Rename { .. })
            && allowance.assert_justified(&plan.refs, &existing).is_err()
        {
            return Err(StoreError::InvalidPlan("Rename changes only the slug"));
        }
        if let NamingOpKind::Unname { topic_id } = &signed.op.op
            && !matches!(plan.refs.topics.get(topic_id), Some(None))
        {
            return Err(StoreError::InvalidPlan("Unname must remove its subject"));
        }
        allowance.assert_justified(&plan.refs, &existing)?;
        allowance.assert_removals_consumed(&plan.refs)?;
        let seq = write.next_seq().await?;
        write.apply_refs(&plan.refs, &allowance).await?;
        if let NamingOpKind::Rename { topic_id, slug } = &signed.op.op
            && !plan.refs.topics.contains_key(topic_id)
        {
            // A `Rename` may travel as a bare slug change: renaming alters
            // neither extent nor frontiers, so there is no topic row to carry.
            let result =
                sqlx::query("UPDATE topics SET slug = $3 WHERE space_id = $1 AND topic_id = $2")
                    .bind(space.0.as_slice())
                    .bind(topic_id.0)
                    .bind(slug)
                    .execute(&mut *write.tx)
                    .await?;
            if result.rows_affected() != 1 {
                return Err(StoreError::UnknownTopic(*topic_id));
            }
        }
        write.naming_event(seq, signed).await?;
        read_seq(seq)
    }

    /// Merges a verified naming-op log into a Space by replaying it, without
    /// trusting anything the caller says about the resulting partition.
    ///
    /// This is the seeding half of `REQ-SYN-10` and the only naming writer that
    /// derives its own plan. It runs under the Space write lock and:
    ///
    /// 1. reads the Space's own **stream** — nodes and naming ops at the one
    ///    `seq` the Hub minted for both (`load_stream`),
    /// 2. drops uploaded ops whose `op_id` is already in that stream (so
    ///    uploading the same cache twice appends nothing and writes nothing),
    /// 3. replays the stored stream in `seq` order
    ///    ([`passband_dag::replay_stream`]), so every node and op is applied at
    ///    the position it actually had,
    /// 4. then replays the uploaded suffix in the deterministic recovery order
    ///    ([`passband_dag::replay`]), over the state the stream produced,
    /// 5. diffs the result against the stored rows and writes only the
    ///    difference, and
    /// 6. appends each newly accepted op with its original signed bytes.
    ///
    /// **Why both orders, and why they cannot be conflated (#131).** The stored
    /// stream is this Hub's own: real `seq`s, and RFC 001 §3.6's total order
    /// applies to the ops in it. It must not be re-sorted, and it must not be
    /// flattened into "all nodes then all ops" either — `dag_nodes.seq` and
    /// `space_events.seq` come from one counter, so a node sequenced after a
    /// carve was not present when that carve ran. Rebuilding with every node
    /// first lets the carve's descendant closure take a node the Hub left where
    /// it was, silently (RFC 001 §3.4; the owner's counterexample on #131).
    ///
    /// The uploaded suffix has no `seq` at all — a `HealPush` cannot reuse a
    /// deposed Hub's numbers (RFC 003 §1.3) — so the deterministic
    /// `(prev_op_id, authored_at_ms, op_id)` order is the only one its signatures
    /// support. It runs after the stream, and each op it applies is committed
    /// with the next `seq` in the order it was applied, so a later rebuild of
    /// this Hub reads back the same order that produced these rows.
    ///
    /// # Errors
    /// Unknown Space, an op for another Space, an unrepresentable row, or a diff
    /// the ops do not justify ([`StoreError::InvalidPlan`]).
    // r[impl req-syn-10]
    pub async fn seed_naming(
        &self,
        space: SpaceId,
        ops: &[VerifiedNamingOp],
    ) -> Result<SeededNaming, StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(false)?;
        // r[impl req-syn-09]
        write.require_active().await?;
        for op in ops {
            if op.op.space_id != space {
                return Err(StoreError::WrongSpace);
            }
        }
        let before = load_state(&mut write.tx, space).await?;
        let stream = load_stream(&mut write.tx, space).await?;
        let stored_ids: BTreeSet<[u8; 32]> = stream
            .iter()
            .filter_map(|(_, step)| match step {
                passband_dag::StreamStep::Naming(op) => Some(*op.op_id),
                passband_dag::StreamStep::Node { .. } => None,
            })
            .collect();
        // Uploads this Hub has already recorded are **kept**, not dropped: an op
        // the stream skipped because its subject had not arrived is retryable
        // once it has (RFC 003 §1.4 partial-cache convergence), and the only way
        // to retry it is to re-evaluate it. The append loop below recognises a
        // stored id and does not mint a second `seq` for it.
        let mut fresh: Vec<&VerifiedNamingOp> = Vec::new();
        let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
        for op in ops {
            let id = *op.op.op_id;
            if !seen.insert(id) {
                continue;
            }
            fresh.push(op);
        }
        // The stored stream, at the positions it actually had. A node the stream
        // cannot place is a `refused` entry rather than a silent drop.
        //
        // Replayed from an **empty** state, not from the stored rows: `before` is
        // the partition the last write left, and replaying an op over it would let
        // the op see nodes that were sequenced *after* it. That is the whole
        // divergence — a carve's descendant closure taken against a graph that
        // already contained a later reply (#131).
        let mut after = passband_dag::SpaceState::new();
        let stored_steps: Vec<passband_dag::StreamStep> =
            stream.into_iter().map(|(_, step)| step).collect();
        let stream_report = passband_dag::replay_stream(&mut after, &stored_steps);
        if !stream_report.refused.is_empty() {
            // A Hub's own stream has its parents before its children, so this is
            // a corrupt row, not a caller mistake.
            return Err(StoreError::InvalidPlan(
                "stored stream has a node it cannot place",
            ));
        }
        let stored_ops: Vec<&SignedNamingOp> = stored_steps
            .iter()
            .filter_map(|step| match step {
                passband_dag::StreamStep::Naming(op) => Some(op.as_ref()),
                passband_dag::StreamStep::Node { .. } => None,
            })
            .collect();
        let fresh_ops: Vec<SignedNamingOp> = fresh.iter().map(|op| op.op.clone()).collect();
        // The state the stream produced, before any uploaded suffix is folded in:
        // a `Move` in the suffix is judged against this, not against the state its
        // own successors left.
        let stream_state = after.clone();
        let fresh_applied = passband_dag::replay(&mut after, &fresh_ops)
            .map_err(|_| StoreError::InvalidPlan("seeded naming ops cannot be applied"))?;
        // The uploaded order the suffix was **evaluated** in, applied and skipped
        // alike. `SeededNaming::skipped` was documented as such from the start and
        // a skipped upload is still part of the signed history: `origin/main`
        // appended every fresh op, and dropping one would lose bytes a later
        // rebuild has to see (RFC 001 §3.6, RFC 003 §2.3).
        let fresh_evaluated: Vec<[u8; 32]> = fresh_applied.evaluated.clone();

        // --- Partial-cache convergence (RFC 003 §1.4) -----------------------
        //
        // A stream this Hub wrote can hold an op it *recorded* but never
        // admitted. A `HealPush` uploads a `CreateTopic` before the root node
        // reaches us: the op is stored at its `seq` and skipped. When the root
        // finally arrives it lands at a *higher* `seq`, so a positional replay
        // always meets the op before its root, the op is skipped again, and the
        // topic never appears — the bytes are preserved but the retry is
        // impossible. That is exactly the convergence RFC 003 §1.4 requires of
        // a merge from partial caches, so the ops the positional pass skipped
        // are re-evaluated **once**, in stored order, against the state the
        // whole stream produced.
        //
        // This retries; it does not forgive. An op whose preconditions are
        // still unmet — a slug another topic holds, a node that never arrived —
        // stays skipped and is still reported in `skipped`. And because a
        // genuinely `seq`-ordered stream has no skips at all (every op applied
        // when the Hub admitted it), the retry pass is a no-op for a healthy
        // stream: it only ever fires on the recorded-but-skipped rows a partial
        // upload leaves behind.
        let skipped_stored: Vec<SignedNamingOp> = stream_report
            .skipped
            .iter()
            .filter_map(|op_id| {
                stored_ops
                    .iter()
                    .find(|op| op.op_id.as_slice() == op_id.as_slice())
                    .map(|op| (*op).clone())
            })
            .collect();
        let retried = if skipped_stored.is_empty() {
            passband_dag::ReplayReport::default()
        } else {
            passband_dag::replay_seq(&mut after, &skipped_stored).map_err(|_| {
                StoreError::InvalidPlan("a recorded-but-skipped op cannot be evaluated")
            })?
        };

        // Replaying an already-applied log is a no-op, which is what makes a
        // re-upload idempotent — but a healed node set arrives with no naming op
        // of its own, so the frontier would never learn about it. Recomputing the
        // partition after the replay places those nodes through the same pass a
        // live write uses (REQ-DAG-03), and an unchanged state still yields an
        // empty diff.
        passband_dag::ownership::rebalance(&mut after);
        // An op that no longer satisfies its preconditions is skipped inside the
        // replay (RFC 001 §3.6). Its bytes are still part of the signed history,
        // so they are appended; the Layer 2 rows it cannot produce are simply
        // absent from the diff, and the allowance check below refuses anything a
        // signed op does not justify.
        let refs = RefChanges::diff(&before, &after);

        // The right to write these rows comes from the ops the replays actually
        // **applied**, in the order they applied them — not from every op that
        // was present.
        //
        // That distinction is finding 3a on #131: a skipped `Rename` still sat
        // in the allowance, so `assert_justified` demanded the rebuilt topic
        // carry a slug the replay had refused to write, and a Hub whose stream
        // held one skipped upload failed its own rebuild with `InvalidPlan`.
        // The allowance is the set of rows the write is entitled to produce, so
        // it is the applied set, stated once.
        let mut applied_refs: Vec<&SignedNamingOp> = Vec::new();
        for op_id in stream_report
            .applied_ops
            .iter()
            .chain(fresh_applied.applied.iter())
            .chain(retried.applied.iter())
        {
            if let Some(op) = stored_ops
                .iter()
                .copied()
                .chain(fresh_ops.iter())
                .find(|op| op.op_id.as_slice() == op_id.as_slice())
            {
                applied_refs.push(op);
            }
        }
        let mut allowance = Layer2Allowance::from_ops(
            applied_refs
                .iter()
                .copied()
                .filter(|op| usable_as_new(op, &before)),
        );
        // A seeded log can contain a `Move` that consumed a carved topic, so the
        // same graph proof the live writer uses has to run here — otherwise the
        // removal is a row the replay produced and the allowance refuses. Each
        // pass is rebuilt by applying exactly the ops the replays applied, in the
        // order they applied them, so each `Move` is judged against the state it
        // actually saw rather than a second guess at the ordering rule.
        let mut replayed = stream_state;
        for op_id in &stream_report.applied_ops {
            let Some(op) = stored_ops.iter().find(|op| op.op_id.as_slice() == op_id) else {
                continue;
            };
            // `consume` needs the graph *before* the move, and that state is the
            // stream replayed without it.
            let mut upto = passband_dag::SpaceState::new();
            let _ = passband_dag::replay_stream(&mut upto, &steps_through(&stored_steps, op_id));
            allowance.consume(op, &upto);
        }
        for op_id in &fresh_applied.applied {
            let Some(op) = fresh_ops.iter().find(|op| op.op_id.as_slice() == op_id) else {
                continue;
            };
            allowance.consume(op, &replayed);
            let _ = passband_dag::replay(&mut replayed, std::slice::from_ref(op));
        }
        let existing: BTreeSet<TopicId> = before.topics.keys().copied().collect();
        allowance.assert_justified(&refs, &existing)?;
        allowance.assert_removals_consumed(&refs)?;
        let mut seeded = SeededNaming {
            // A stored op the positional pass skipped but the convergence pass
            // applied is no longer skipped — it took effect on this write. What
            // stays here is what is *still* unapplied.
            skipped: stream_report
                .skipped
                .iter()
                .copied()
                .filter(|op_id| !retried.applied.contains(op_id))
                .collect(),
            ..SeededNaming::default()
        };
        if !refs.is_empty() {
            write.apply_refs(&refs, &allowance).await?;
            seeded.refs_written = true;
        }
        // Append every fresh op the suffix pass **evaluated**, applied or skipped,
        // in that order. A skip is an outcome (RFC 001 §3.6 preconditions the state
        // does not meet) and not a reason to drop the signed bytes: the op was
        // uploaded as part of the history, `origin/main` appended it, and a later
        // rebuild of this Hub's own stream has to meet it in the same position to
        // reach the same partition. Both appends use one counter, so the seq order
        // is the order the suffix pass produced the rows in.
        //
        // `skipped` reports the suffix skips too, so a caller can tell "the Hub
        // refused to apply this uploaded op" from "it never arrived".
        let mut last_seq = None;
        for op_id in &fresh_evaluated {
            let Some(op) = fresh.iter().find(|op| op.op.op_id.as_slice() == op_id) else {
                continue;
            };
            // An op the Hub already recorded is not appended a second time: the
            // stream's `seq` is one position per op (`space_events_naming_idem`).
            // That is the retryable-skip case — the bytes are already at their
            // original `seq`, and the convergence pass above is what made them
            // able to apply. It must still be reported, so the caller sees that
            // this upload did finally take effect.
            if stored_ids.contains(op_id.as_slice()) {
                if fresh_applied.applied.contains(op_id) || retried.applied.contains(op_id) {
                    seeded.applied_retry.push(*op.op.op_id);
                } else {
                    seeded.skipped.push(*op.op.op_id);
                }
                continue;
            }
            let seq = write.next_seq().await?;
            write.naming_event(seq, op).await?;
            last_seq = Some(read_seq(seq)?);
            seeded.appended.push(*op.op.op_id);
            if fresh_applied.skipped.contains(op_id) {
                seeded.skipped.push(*op.op.op_id);
            }
        }
        seeded.cursor = StreamCursor::new(write.cursor.epoch, last_seq.unwrap_or(write.cursor.seq));
        write.tx.commit().await?;
        Ok(seeded)
    }

    /// Returns the persisted frontier, distinguishing an empty topic from an
    /// unknown ID. No ownership is computed on this read path.
    pub async fn leaves(&self, topic: TopicId) -> Result<BTreeSet<NodeId>, StoreError> {
        let rows: Vec<Option<Vec<u8>>> = sqlx::query_scalar(
            "SELECT l.node_id FROM topics t LEFT JOIN topic_leaves l USING (topic_id) WHERE t.topic_id = $1",
        )
        .bind(topic.0)
        .fetch_all(&self.pool)
        .await?;
        if rows.is_empty() {
            return Err(StoreError::UnknownTopic(topic));
        }
        rows.into_iter().flatten().map(id_from_row).collect()
    }
}

impl RefChanges {
    fn referenced_nodes(&self) -> BTreeSet<NodeId> {
        let mut refs = BTreeSet::new();
        for topic in self.topics.values().flatten() {
            refs.insert(topic.original_origin);
            refs.extend(topic.origins.iter());
            refs.extend(topic.leaves.iter());
        }
        for (node, parent) in &self.merge_homes {
            if let Some(parent) = parent {
                refs.extend([*node, *parent]);
            }
        }
        for entry in self.move_ledger.values().flatten() {
            refs.insert(entry.run_root);
            refs.extend(entry.from_seat);
            refs.extend(entry.to_seat);
            refs.extend(&entry.node_ids);
        }
        refs
    }
}

impl SpaceWrite {
    /// The topics this Space already has, so a write set can be checked for
    /// "is this row new" without re-reading the whole state.
    pub(super) async fn topic_ids(&mut self) -> Result<BTreeSet<TopicId>, StoreError> {
        let rows: Vec<sqlx::types::Uuid> =
            sqlx::query_scalar("SELECT topic_id FROM topics WHERE space_id = $1")
                .bind(self.id.0.as_slice())
                .fetch_all(&mut *self.tx)
                .await?;
        Ok(rows
            .into_iter()
            .map(|id| TopicId::from_bytes(*id.as_bytes()))
            .collect())
    }

    async fn naming_seq(&mut self, op_id: &[u8; 32]) -> Result<Option<i64>, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT seq FROM space_events WHERE space_id = $1 AND naming_op_id = $2",
        )
        .bind(self.id.0.as_slice())
        .bind(op_id.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    pub(super) async fn naming_event(
        &mut self,
        seq: i64,
        signed: &VerifiedNamingOp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO space_events (space_id, seq, event_kind, naming_op_id, payload_cbor, admitted_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(EventKind::Naming as i16)
        .bind(signed.op.op_id.as_slice())
        .bind(signed.cbor())
        .bind(self.admitted_at_ms)
        .execute(&mut *self.tx)
        .await?;
        Ok(())
    }

    pub(super) async fn apply_post_refs(
        &mut self,
        plan: PostPlan<'_>,
        node: &VerifiedNode<'_>,
    ) -> Result<(), StoreError> {
        let envelope = &node.wire().envelope;
        if envelope.kind.is_annotation() {
            return if plan.refs.is_empty() && plan.create_topic.is_none() {
                Ok(())
            } else {
                Err(StoreError::InvalidPlan(
                    "annotations do not change Layer 2 refs",
                ))
            };
        }
        if plan.refs.topics.is_empty()
            || plan.refs.topics.values().any(Option::is_none)
            || !plan.refs.move_ledger.is_empty()
        {
            return Err(StoreError::InvalidPlan(
                "Post must update topic refs without deleting topics or changing the move ledger",
            ));
        }
        let allowance = Layer2Allowance::post(plan.create_topic.map(VerifiedNamingOp::record));
        if let Some(signed) = plan.create_topic {
            if signed.op.space_id != self.id {
                return Err(StoreError::WrongSpace);
            }
            let NamingOpKind::CreateTopic { root, .. } = &signed.op.op else {
                return Err(StoreError::InvalidPlan(
                    "Post requires CreateTopic to open a topic",
                ));
            };
            if *root != node.node_id() || !envelope.parents.is_empty() {
                return Err(StoreError::InvalidPlan(
                    "CreateTopic must name the new parentless root",
                ));
            }
        }
        // The allowance is derived from the signed CreateTopic (if any), so a
        // Post can only open the one topic it was admitted with and never
        // removes a topic or renames one.
        let existing = self.topic_ids().await?;
        allowance.assert_justified(plan.refs, &existing)?;
        self.apply_refs(plan.refs, &allowance).await?;
        if let Some(signed) = plan.create_topic {
            let seq = self.next_seq().await?;
            self.naming_event(seq, signed).await?;
        }
        Ok(())
    }

    pub(super) async fn apply_refs(
        &mut self,
        refs: &RefChanges,
        allowance: &Layer2Allowance,
    ) -> Result<(), StoreError> {
        let space = self.id.0.as_slice();
        let nodes = node_ids(refs.referenced_nodes().iter());
        if !nodes.is_empty() {
            // This is referential integrity, not topology or partition logic.
            let missing: Option<Vec<u8>> = sqlx::query_scalar(
                "SELECT r.id FROM unnest($2::bytea[]) r(id) LEFT JOIN dag_nodes d
                   ON d.node_id = r.id AND d.space_id = $1 AND d.target_id IS NULL
                 WHERE d.node_id IS NULL LIMIT 1",
            )
            .bind(space)
            .bind(nodes)
            .fetch_optional(&mut *self.tx)
            .await?;
            if let Some(missing) = missing {
                return Err(StoreError::UnknownNode(id_from_row(missing)?));
            }
        }

        // Check final uniqueness, not the transient order of ref replacement.
        sqlx::query("SET CONSTRAINTS topics_space_id_slug_key DEFERRED")
            .execute(&mut *self.tx)
            .await?;
        for (id, topic) in &refs.topics {
            let Some(topic) = topic else {
                let result =
                    sqlx::query("DELETE FROM topics WHERE space_id = $1 AND topic_id = $2")
                        .bind(space)
                        .bind(id.0)
                        .execute(&mut *self.tx)
                        .await?;
                if result.rows_affected() != 1 {
                    return Err(StoreError::UnknownTopic(*id));
                }
                continue;
            };
            if *id != topic.topic_id || !id.is_v7() {
                return Err(StoreError::InvalidPlan(
                    "topic key does not match a UUIDv7 topic",
                ));
            }
            let lens = match topic.default_lens {
                LensKind::Custom(hash) => format!("custom:{}", encode_hex(&hash)),
                kind => kind.as_str().to_owned(),
            };
            // Only a topic the caller's signed ops justify may be new.
            if allowance.new_topics().contains(id) {
                sqlx::query("INSERT INTO topics (topic_id, space_id, slug, default_lens, original_origin) VALUES ($1, $2, $3, $4, $5)")
                    .bind(id.0).bind(space).bind(&topic.slug).bind(lens).bind(topic.original_origin.0.as_slice())
                    .execute(&mut *self.tx).await?;
            } else {
                // Ref plans cannot smuggle a lens or origin change alongside the
                // signed operation: those are not Layer 2 ops at all. A slug may
                // change only where the write carries a signed `Rename` for it.
                let mut same: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM topics WHERE topic_id = $1 AND space_id = $2 AND default_lens = $3 AND original_origin = $4)",
                ).bind(id.0).bind(space).bind(lens).bind(topic.original_origin.0.as_slice())
                    .fetch_one(&mut *self.tx).await?;
                if same && !allowance.slug_may_change(id, &topic.slug) {
                    let stored: String = sqlx::query_scalar(
                        "SELECT slug FROM topics WHERE topic_id = $1 AND space_id = $2",
                    )
                    .bind(id.0)
                    .bind(space)
                    .fetch_one(&mut *self.tx)
                    .await?;
                    same = stored == topic.slug;
                }
                if !same {
                    return Err(StoreError::InvalidPlan(
                        "existing topic metadata differs from the ref plan",
                    ));
                }
                if allowance.slug_may_change(id, &topic.slug) {
                    sqlx::query(
                        "UPDATE topics SET slug = $3 WHERE topic_id = $1 AND space_id = $2",
                    )
                    .bind(id.0)
                    .bind(space)
                    .bind(&topic.slug)
                    .execute(&mut *self.tx)
                    .await?;
                }
            }
            replace_topic_refs(&mut self.tx, topic).await?;
        }

        for (node, continued_parent) in &refs.merge_homes {
            if let Some(parent) = continued_parent {
                sqlx::query(
                    "INSERT INTO merge_homes (space_id, node_id, continued_parent) VALUES ($1, $2, $3)
                     ON CONFLICT (space_id, node_id) DO UPDATE SET continued_parent = EXCLUDED.continued_parent",
                ).bind(space).bind(node.0.as_slice()).bind(parent.0.as_slice()).execute(&mut *self.tx).await?;
                // The admission record, append-only and never pruned (#131,
                // finding 4). `merge_homes` above is Layer 2 — the projection
                // the *current* partition needs — so a later carve legitimately
                // deletes an anchor. The node's own stream position still needs
                // it, and no signature carries it (#69), so the choice is kept
                // here at the moment it is made.
                sqlx::query(
                    "INSERT INTO dag_node_merge_anchors (space_id, node_id, continued_parent) VALUES ($1, $2, $3)
                     ON CONFLICT (space_id, node_id) DO NOTHING",
                ).bind(space).bind(node.0.as_slice()).bind(parent.0.as_slice()).execute(&mut *self.tx).await?;
            } else {
                sqlx::query("DELETE FROM merge_homes WHERE space_id = $1 AND node_id = $2")
                    .bind(space)
                    .bind(node.0.as_slice())
                    .execute(&mut *self.tx)
                    .await?;
            }
        }
        for (root, entry) in &refs.move_ledger {
            if let Some(entry) = entry {
                if *root != entry.run_root {
                    return Err(StoreError::InvalidPlan("move ledger key mismatch"));
                }
                sqlx::query(
                    "INSERT INTO move_ledger (space_id, run_root, from_topic, to_topic, from_seat, to_seat, node_ids, actor_id, moved_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                     ON CONFLICT (space_id, run_root) DO UPDATE SET from_topic = EXCLUDED.from_topic,
                        to_topic = EXCLUDED.to_topic, from_seat = EXCLUDED.from_seat, to_seat = EXCLUDED.to_seat,
                        node_ids = EXCLUDED.node_ids, actor_id = EXCLUDED.actor_id, moved_at = EXCLUDED.moved_at",
                ).bind(space).bind(root.0.as_slice()).bind(entry.from_topic.0).bind(entry.to_topic.0)
                    .bind(entry.from_seat.as_ref().map(|id| id.0.as_slice()))
                    .bind(entry.to_seat.as_ref().map(|id| id.0.as_slice()))
                    .bind(node_ids(entry.node_ids.iter())).bind(entry.actor.0.as_slice()).bind(timestamp(entry.moved_at_ms)?)
                    .execute(&mut *self.tx).await?;
            } else {
                sqlx::query("DELETE FROM move_ledger WHERE space_id = $1 AND run_root = $2")
                    .bind(space)
                    .bind(root.0.as_slice())
                    .execute(&mut *self.tx)
                    .await?;
            }
        }
        Ok(())
    }
}

fn node_ids<'a>(ids: impl Iterator<Item = &'a NodeId>) -> Vec<Vec<u8>> {
    ids.map(|id| id.0.to_vec()).collect()
}

/// Whether `op` may populate the allowance's `new_topics` set.
///
/// A `CreateTopic`/`Name` for a topic that already exists must NOT be in the
/// allowance: `apply_refs` classifies "this op may insert this row" from it, and
/// inserting a row that is already there would collide. Only those two kinds
/// populate that set, so only they need the check.
fn usable_as_new(op: &SignedNamingOp, before: &passband_dag::SpaceState) -> bool {
    match &op.op {
        NamingOpKind::CreateTopic { topic_id, .. } | NamingOpKind::Name { topic_id, .. } => {
            !before.topics.contains_key(topic_id)
        },
        NamingOpKind::Rename { .. } | NamingOpKind::Unname { .. } | NamingOpKind::Move { .. } => {
            true
        },
    }
}

/// The prefix of `steps` up to and **excluding** the naming step whose op id is
/// `op_id`.
///
/// Used to rebuild the graph one `Move` was judged against: `consume` needs the
/// state *before* the move, and that state is the stream replayed without it.
fn steps_through(
    steps: &[passband_dag::StreamStep],
    op_id: &[u8; 32],
) -> Vec<passband_dag::StreamStep> {
    let mut out = Vec::new();
    for step in steps {
        if let passband_dag::StreamStep::Naming(op) = step
            && op.op_id.as_slice() == op_id
        {
            break;
        }
        out.push(step.clone());
    }
    out
}

/// `(seq, node_id, kind, target_id, authored_at_ms)` from `dag_nodes`.
type StreamHeaderRow = (i64, Vec<u8>, i16, Option<Vec<u8>>, i64);

/// One Space's stored stream, ready to replay (RFC 001 §3.6, `REQ-DAG-13`).
///
/// `dag_nodes.seq` and `space_events.seq` are minted by one `next_seq`
/// (`SpaceWrite::next_seq`), so the two lists are positions in **one** order.
/// Reading them apart and concatenating is what made a rebuild diverge from the
/// live partition: a carve's descendant closure takes whatever nodes are already
/// in the graph, so "every node, then every op" is not the state any op actually
/// saw (#131, and the owner's addition to it).
///
/// Every node is a [`passband_dag::StreamStep::Node`] and its placement is
/// derived by the replayer at its stream position (RFC 001 §3.2 rule 2). The one
/// placement the stream cannot supply is a multi-parent merge's **continuing
/// side**: that is a client choice no signature carries (RFC 001 §3.4, and why
/// `Frame` has no field for it yet, #69), recorded in `merge_homes` when the node
/// was admitted.
///
/// A detached annotation is seated by its target, which is signed.
///
/// The ops are the stored `SignedNamingOp` bytes, unmodified.
pub(super) async fn load_stream(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    space: SpaceId,
) -> Result<Vec<(i64, passband_dag::StreamStep)>, StoreError> {
    // `dag_edges` orders by `ord`, so the vector is the order the author stated
    // (RFC 001 §2.2), which `merge_homes` resolution depends on.
    let edges: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT e.child_id, e.parent_id FROM dag_edges e
         JOIN dag_nodes n ON n.node_id = e.child_id AND n.space_id = $1
         ORDER BY e.child_id, e.ord",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let mut parents: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
    for (child, parent) in edges {
        parents
            .entry(id_from_row(child)?)
            .or_default()
            .push(id_from_row(parent)?);
    }
    // The continuing side of every merge, from the **admission** record, not
    // from `merge_homes` (#131, finding 4). `merge_homes` is Layer 2: it holds
    // only the split records the current partition needs, and `prune_merge_homes`
    // deletes one as soon as the node's parents are back in one topic. A later
    // carve or unname can therefore remove an anchor that this node's *own*
    // earlier stream position still needs — and since no signature carries it
    // (#69), dropping it here makes the merge unplaceable and the dependent carve
    // after it skipped, silently. `dag_node_merge_anchors` is append-only for
    // exactly this reason.
    let anchors: BTreeMap<NodeId, NodeId> = sqlx::query_as::<_, (Vec<u8>, Vec<u8>)>(
        "SELECT node_id, continued_parent FROM dag_node_merge_anchors WHERE space_id = $1",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?
    .into_iter()
    .map(|(node, parent)| Ok((id_from_row(node)?, id_from_row(parent)?)))
    .collect::<Result<_, StoreError>>()?;

    let headers: Vec<StreamHeaderRow> = sqlx::query_as(
        "SELECT seq, node_id, kind, target_id,
                (EXTRACT(EPOCH FROM authored_at) * 1000)::bigint
         FROM dag_nodes WHERE space_id = $1 ORDER BY seq",
    )
    .bind(space.0.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let mut steps: Vec<(i64, passband_dag::StreamStep)> = Vec::with_capacity(headers.len());
    for (seq, node_bytes, kind, target, authored_at_ms) in headers {
        let node_id = id_from_row(node_bytes)?;
        let kind = u16::try_from(kind)
            .ok()
            .and_then(passband_proto::NodeKind::from_u16)
            .ok_or(StoreError::InvalidRow("node kind"))?;
        let mut node_parents = parents.remove(&node_id).unwrap_or_default();
        // A merge is seated by the parent it continues (RFC 001 §3.1 records the
        // anchor as a parent of the node). Pass that parent so the replayer uses
        // the client's choice rather than guessing one.
        let anchor = anchors
            .get(&node_id)
            .copied()
            .filter(|anchor| node_parents.contains(anchor));
        if let Some(anchor) = anchor
            && let Some(at) = node_parents.iter().position(|parent| *parent == anchor)
        {
            // `post` records `merge_homes` as the first target-owned parent, so
            // put the admitted anchor first and the row reproduces byte-exactly.
            node_parents.swap(0, at);
        }
        let header = passband_dag::NodeHeader {
            node_id,
            parents: node_parents,
            kind,
            target: target.map(id_from_row).transpose()?,
            authored_at_ms,
        };
        let step = match anchor {
            Some(anchor) => passband_dag::StreamStep::merge(header, anchor),
            None => passband_dag::StreamStep::node(header),
        };
        steps.push((seq, step));
    }

    let naming: Vec<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT seq, payload_cbor FROM space_events
         WHERE space_id = $1 AND event_kind = $2 ORDER BY seq",
    )
    .bind(space.0.as_slice())
    .bind(EventKind::Naming as i16)
    .fetch_all(&mut **tx)
    .await?;
    for (seq, bytes) in naming {
        let op: SignedNamingOp = canonical_decode(&bytes)?;
        steps.push((seq, passband_dag::StreamStep::naming(op)));
    }

    // One counter, so one sort: this is the interleaving the Hub sequenced, not
    // two lists that happen to be individually ordered.
    steps.sort_by_key(|(seq, _)| *seq);
    Ok(steps)
}

async fn replace_topic_refs(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    topic: &Topic,
) -> Result<(), StoreError> {
    // Reconcile a keyed set with the planner's replacement, without writing
    // back members that did not change.
    for (delete, insert, ids) in [
        (
            "DELETE FROM topic_origins WHERE topic_id = $1 AND node_id <> ALL($2::bytea[])",
            "INSERT INTO topic_origins (topic_id, node_id) SELECT $1, id FROM unnest($2::bytea[]) refs(id) ON CONFLICT DO NOTHING",
            &topic.origins,
        ),
        (
            "DELETE FROM topic_leaves WHERE topic_id = $1 AND node_id <> ALL($2::bytea[])",
            "INSERT INTO topic_leaves (topic_id, node_id) SELECT $1, id FROM unnest($2::bytea[]) refs(id) ON CONFLICT DO NOTHING",
            &topic.leaves,
        ),
    ] {
        let bytes = node_ids(ids.iter());
        sqlx::query(delete)
            .bind(topic.topic_id.0)
            .bind(&bytes)
            .execute(&mut **tx)
            .await?;
        sqlx::query(insert)
            .bind(topic.topic_id.0)
            .bind(&bytes)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
