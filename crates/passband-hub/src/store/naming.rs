// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{
    LensKind, MoveEntry, NamingOpKind, NodeId, SignedNamingOp, SpaceId, Topic, TopicId,
    canonical_decode, encode_hex,
};

use crate::StreamCursor;

use super::{
    EventKind, HubStore, SignatureVerifier, SpaceWrite, StoreError, VerifiedNode, id_from_row,
    read_seq, timestamp,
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
    pub create_topic: Option<&'a VerifiedNamingOp<'a>>,
}

/// A naming command with the actor's signature checked. Authorization and the
/// result of replaying the command are still the caller's responsibility.
pub struct VerifiedNamingOp<'a> {
    op: SignedNamingOp,
    cbor: &'a [u8],
}

impl<'a> VerifiedNamingOp<'a> {
    pub fn verify(cbor: &'a [u8], verifier: &impl SignatureVerifier) -> Result<Self, StoreError> {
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
        Ok(Self { op, cbor })
    }

    pub fn record(&self) -> &SignedNamingOp {
        &self.op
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
    // r[related req-dag-13] Durable log only; the pure engine owns replay.
    // r[related req-dag-10+2] Store the plan's merge homes; the pure engine computes them.
    pub async fn apply_naming(
        &self,
        space: SpaceId,
        plan: &NamingPlan,
        signed: &VerifiedNamingOp<'_>,
    ) -> Result<u64, StoreError> {
        if space != signed.op.space_id {
            return Err(StoreError::WrongSpace);
        }
        if plan.op_id.as_slice() != signed.op.op_id.as_slice() {
            return Err(StoreError::InvalidPlan("operation ID mismatch"));
        }
        let mut write = self.write_space(space).await?;
        write.require_visibility(false)?;
        // r[impl req-syn-09]
        write.require_active().await?;
        if let Some(seq) = write.naming_seq(&plan.op_id).await? {
            write.tx.commit().await?;
            return read_seq(seq);
        }
        write.require_cursor(plan.base)?;
        let seq = write.next_seq().await?;
        match &signed.op.op {
            NamingOpKind::CreateTopic {
                topic_id,
                root,
                slug,
                default_lens,
            } => {
                plan.refs
                    .check_new_topic(*topic_id, Some(*root), slug, *default_lens)?;
                write.apply_refs(&plan.refs, Some(*topic_id)).await?;
            },
            NamingOpKind::Name {
                topic_id,
                slug,
                default_lens,
                ..
            } => {
                plan.refs
                    .check_new_topic(*topic_id, None, slug, *default_lens)?;
                write.apply_refs(&plan.refs, Some(*topic_id)).await?;
            },
            NamingOpKind::Rename { topic_id, slug } => {
                if !plan.refs.is_empty() {
                    return Err(StoreError::InvalidPlan("Rename changes only the slug"));
                }
                let result = sqlx::query(
                    "UPDATE topics SET slug = $3 WHERE space_id = $1 AND topic_id = $2",
                )
                .bind(space.0.as_slice())
                .bind(topic_id.0)
                .bind(slug)
                .execute(&mut *write.tx)
                .await?;
                if result.rows_affected() != 1 {
                    return Err(StoreError::UnknownTopic(*topic_id));
                }
            },
            NamingOpKind::Unname { topic_id } => {
                if !matches!(plan.refs.topics.get(topic_id), Some(None)) {
                    return Err(StoreError::InvalidPlan("Unname must remove its subject"));
                }
                write.apply_refs(&plan.refs, None).await?;
            },
            NamingOpKind::Move { .. } => write.apply_refs(&plan.refs, None).await?,
        }
        write.naming_event(seq, signed).await?;
        write.tx.commit().await?;
        read_seq(seq)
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
    fn is_empty(&self) -> bool {
        self.topics.is_empty() && self.merge_homes.is_empty() && self.move_ledger.is_empty()
    }

    fn check_new_topic(
        &self,
        id: TopicId,
        root: Option<NodeId>,
        slug: &str,
        lens: LensKind,
    ) -> Result<(), StoreError> {
        match self.topics.get(&id) {
            Some(Some(topic))
                if topic.slug == slug
                    && topic.default_lens == lens
                    && root.is_none_or(|root| topic.original_origin == root) =>
            {
                Ok(())
            },
            _ => Err(StoreError::InvalidPlan(
                "topic metadata differs from signed operation",
            )),
        }
    }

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
    async fn naming_seq(&mut self, op_id: &[u8; 32]) -> Result<Option<i64>, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT seq FROM space_events WHERE space_id = $1 AND naming_op_id = $2",
        )
        .bind(self.id.0.as_slice())
        .bind(op_id.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?)
    }

    async fn naming_event(
        &mut self,
        seq: i64,
        signed: &VerifiedNamingOp<'_>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO space_events (space_id, seq, event_kind, naming_op_id, payload_cbor)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(EventKind::Naming as i16)
        .bind(signed.op.op_id.as_slice())
        .bind(signed.cbor)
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
        if let Some(signed) = plan.create_topic {
            if signed.op.space_id != self.id {
                return Err(StoreError::WrongSpace);
            }
            let NamingOpKind::CreateTopic {
                topic_id,
                root,
                slug,
                default_lens,
            } = &signed.op.op
            else {
                return Err(StoreError::InvalidPlan(
                    "Post requires CreateTopic to open a topic",
                ));
            };
            if *root != node.node_id() || !envelope.parents.is_empty() {
                return Err(StoreError::InvalidPlan(
                    "CreateTopic must name the new parentless root",
                ));
            }
            plan.refs
                .check_new_topic(*topic_id, Some(*root), slug, *default_lens)?;
            self.apply_refs(plan.refs, Some(*topic_id)).await?;
            let seq = self.next_seq().await?;
            self.naming_event(seq, signed).await?;
        } else {
            self.apply_refs(plan.refs, None).await?;
        }
        Ok(())
    }

    async fn apply_refs(
        &mut self,
        refs: &RefChanges,
        new_topic: Option<TopicId>,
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
            // Only the topic named by a verified CreateTopic/Name can be new.
            if new_topic == Some(*id) {
                sqlx::query("INSERT INTO topics (topic_id, space_id, slug, default_lens, original_origin) VALUES ($1, $2, $3, $4, $5)")
                    .bind(id.0).bind(space).bind(&topic.slug).bind(lens).bind(topic.original_origin.0.as_slice())
                    .execute(&mut *self.tx).await?;
            } else {
                // Ref plans cannot smuggle a rename or lens change alongside
                // the signed operation. Existing metadata must match the DB.
                let same: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM topics WHERE topic_id = $1 AND space_id = $2 AND slug = $3 AND default_lens = $4 AND original_origin = $5)",
                ).bind(id.0).bind(space).bind(&topic.slug).bind(lens).bind(topic.original_origin.0.as_slice())
                    .fetch_one(&mut *self.tx).await?;
                if !same {
                    return Err(StoreError::InvalidPlan(
                        "existing topic metadata differs from the ref plan",
                    ));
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
