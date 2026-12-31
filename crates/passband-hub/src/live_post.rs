// SPDX-License-Identifier: AGPL-3.0-only

//! A live Post, from verified signature to committed Layer 2 (RFC 001 §2.4–§2.5,
//! §3.3; RFC 005 §2.1).
//!
//! The capability check, the placement and the append all run under one Space
//! lock. A grant that is revoked, or a slug that is taken, by a concurrent writer
//! is therefore either before this Post or after it, never in between.
//!
//! # Roots
//!
//! A root opens a topic, so it needs the author's signed `CreateTopic`. The client
//! sends that `NamingOp` first and the root next, on the same session. The op is
//! held on the [`Session`] and committed with the root or not at all.

use passband_proto::{
    Capability, CapabilityScope, MAX_FUTURE_SKEW_MS, NodeKind, RefusalCode, SignedNamingOp, SpaceId,
};

use crate::hub::LiveHub;
use crate::layer2::{Admission, PostDenial};
use crate::live_governance::{Verified, refusal};
use crate::session::{Reaction, Session};
use crate::store::{PostPlan, StoreError, VerifiedNamingOp, VerifiedNode};

impl LiveHub {
    /// Admits and commits one Post whose node signature is already verified.
    pub(crate) async fn dispatch_post(
        &self,
        session: &mut Session,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        devices: &Verified,
    ) -> Reaction {
        let envelope = &verified.wire().envelope;
        let is_root = envelope.parents.is_empty() && !envelope.kind.is_annotation();
        let create = if is_root {
            session.take_create_topic()
        } else {
            None
        };
        match self.commit_post(space, verified, create, devices).await {
            Ok(ack) => {
                self.announce(space).await;
                Reaction::one_verdict(
                    space,
                    passband_proto::WriteTag::Node,
                    verified.node_id(),
                    Some(ack.seq),
                    ack.governance_head,
                )
            },
            Err(PostError::Refused(code)) => Reaction::refuse(code),
            Err(PostError::Store(error)) => refusal(error),
        }
    }

    async fn commit_post(
        &self,
        space: SpaceId,
        verified: &VerifiedNode<'_>,
        create: Option<SignedNamingOp>,
        devices: &Verified,
    ) -> Result<crate::store::AppendAck, PostError> {
        let envelope = &verified.wire().envelope;
        let now_ms = self.now_ms();
        let mut locked = self.store.lock_one(space, now_ms).await?;
        // A retry of a Post the Hub already holds is answered before any other
        // rule: the client is asking "did it land", and it did.
        if let Some(ack) = locked.stored_node(verified).await? {
            locked.commit().await?;
            return Ok(ack);
        }
        let latest = now_ms.saturating_add(MAX_FUTURE_SKEW_MS);
        let in_window = |at_ms: i64| (0..=latest).contains(&at_ms);
        if !in_window(envelope.authored_at_ms)
            || create
                .as_ref()
                .is_some_and(|op| !in_window(op.authored_at_ms))
        {
            return Err(RefusalCode::ClockSkew { hub_now_ms: now_ms }.into());
        }
        let graph = locked.state().await?;
        // `Edit`, `Redact` and `SystemEvent` have rules of their own, which
        // `live_kind_rules` has already applied.
        // r[impl req-agt-01]
        if !matches!(
            envelope.kind,
            NodeKind::Edit | NodeKind::Redact | NodeKind::SystemEvent
        ) {
            let authority = locked.authority(&self.store, devices).await?;
            // An annotation is judged where its target lives, a reply where its
            // parents do. A root has no topic yet, so it needs the Space grant.
            let homes = passband_dag::ownership::resolve(&graph);
            let home = match envelope.target {
                Some(target) => homes.home_of(&target),
                None => passband_dag::ownership::shared_home(&envelope.parents, |parent| {
                    homes.home_of(parent)
                }),
            };
            let scope = match home {
                Some(topic_id) => CapabilityScope::Topic {
                    space_id: space,
                    topic_id,
                },
                None => CapabilityScope::Space { id: space },
            };
            authority.require(
                envelope.author,
                &scope,
                crate::seed::capability_for_node(envelope.kind),
                now_ms,
            )?;
        }

        let create = create
            .map(|op| signed_by_author(&op, space, verified, devices))
            .transpose()?;
        let Admission { refs, .. } = match &create {
            Some(op) => crate::layer2::admit_root(
                &graph,
                verified.node_id(),
                envelope.kind,
                envelope.authored_at_ms,
                op.record(),
            ),
            None => crate::layer2::admit(
                &graph,
                verified.node_id(),
                envelope.parents.clone(),
                envelope.kind,
                envelope.target,
                envelope.authored_at_ms,
            ),
        }
        .map_err(|denial| match denial {
            PostDenial::Refused(code) => code,
            // Neither has a wire code of its own in v1 (#69).
            PostDenial::NeedsCreateTopic | PostDenial::NotAPostChange => {
                RefusalCode::DisconnectedRun
            },
        })?;
        let base = locked.base();
        let ack = locked
            .append_post(
                verified,
                PostPlan {
                    base,
                    refs: &refs,
                    create_topic: create.as_ref(),
                },
            )
            .await?;
        locked.commit().await?;
        Ok(ack)
    }
}

/// The `CreateTopic` a root needs has to come from the root's own author.
///
/// The author's `Post` capability is what authorizes the pair (RFC 001 §3.3), so an
/// op signed by anybody else would open a topic in a name nobody checked.
fn signed_by_author(
    op: &SignedNamingOp,
    space: SpaceId,
    root: &VerifiedNode<'_>,
    devices: &Verified,
) -> Result<VerifiedNamingOp, PostError> {
    if op.space_id != space || op.actor != root.wire().envelope.author {
        return Err(RefusalCode::DisconnectedRun.into());
    }
    match VerifiedNamingOp::verified(op, devices) {
        Err(StoreError::UnverifiedSignature) => Err(RefusalCode::PermissionDenied {
            capability: Capability::Post,
        }
        .into()),
        other => Ok(other?),
    }
}

enum PostError {
    Refused(RefusalCode),
    Store(StoreError),
}

impl From<RefusalCode> for PostError {
    fn from(code: RefusalCode) -> Self {
        Self::Refused(code)
    }
}

impl From<StoreError> for PostError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}
