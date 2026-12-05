// SPDX-License-Identifier: AGPL-3.0-only

//! Layered prompt context (RFC 005 §3).
//!
//! Four layers (space, topic, agent persona, user preferences) are versioned
//! and inspectable. [`ContextEnvelope`] hands them to an agent next to the
//! room's messages, but in a different field: governance text and untrusted
//! node content never share a string (`REQ-AGT-03`). Nothing here renders a
//! prompt; concatenation is the consumer's job, and the types make the trust
//! boundary visible to it.
//!
//! RFC 005 §3 calls the layers "signed space/topic metadata" but pins no wire
//! record for them. Until it does, the Hub stores the authorized text with
//! its provenance ([`PromptRecord`]) and admits it through the same
//! capability check as every other write: `UpdatePrompt` at the matching scope.
//! A plaintext book is never built for an E2EE space, where prompt layers are
//! encrypted like any other content (`REQ-CRY-06`).

use std::collections::BTreeMap;

use passband_proto::{
    Capability, CapabilityScope, NodeId, NodeKind, PrincipalId, RefusalCode, SpaceId,
    SpaceVisibility, TopicId,
};

use crate::agents::GrantBook;

/// Which layer a prompt belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PromptLayer {
    /// `space.prompt`: community rules and norms.
    Space,
    /// `topic.prompt`: channel- or board-specific instructions.
    Topic(TopicId),
    /// `agent.prompt`: one agent's persona and tool instructions.
    Agent(PrincipalId),
    /// `user.agent_prefs`: how agents should treat one user.
    UserPrefs(PrincipalId),
}

/// One version of one layer, with who set it and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptRecord {
    pub layer: PromptLayer,
    /// 1 for the first version, then +1 per accepted update.
    pub version: u64,
    pub text: String,
    pub set_by: PrincipalId,
    pub set_at_ms: i64,
    /// The approved Proposal that set it, for `UpdateTopicPrompt`.
    pub proposal: Option<NodeId>,
}

/// The current version of every layer that applies to one agent turn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PromptStack {
    pub space: Option<PromptRecord>,
    pub topic: Option<PromptRecord>,
    pub agent: Option<PromptRecord>,
    pub user_prefs: Option<PromptRecord>,
}

/// One untrusted record from the room, as data.
///
/// `body` is whatever a member wrote. It is never promoted into
/// [`ContextEnvelope::governance`], whatever it claims to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedRecord {
    pub node_id: NodeId,
    pub author: PrincipalId,
    pub authored_at_ms: i64,
    pub kind: NodeKind,
    pub body: String,
}

/// What an agent receives: governance layers and room content, separated.
// r[impl req-agt-03]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextEnvelope {
    pub space: SpaceId,
    pub topic: TopicId,
    /// Trusted, capability-gated layers.
    pub governance: PromptStack,
    /// Untrusted member content, one structured record per node.
    pub records: Vec<UntrustedRecord>,
}

/// Versioned prompt layers for one space.
#[derive(Debug, Clone)]
pub struct PromptBook {
    space: SpaceId,
    history: BTreeMap<PromptLayer, Vec<PromptRecord>>,
}

/// A plaintext prompt book was requested for an E2EE space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedSpace;

impl PromptBook {
    /// A book for a space that stores plaintext.
    ///
    /// # Errors
    /// [`EncryptedSpace`] for `E2eePrivate`: the Hub never holds its prompts.
    pub fn new(space: SpaceId, visibility: SpaceVisibility) -> Result<Self, EncryptedSpace> {
        if visibility == SpaceVisibility::E2eePrivate {
            return Err(EncryptedSpace);
        }
        Ok(Self {
            space,
            history: BTreeMap::new(),
        })
    }

    /// Sets a new version of `layer`, returning its version number.
    ///
    /// Every layer needs `UpdatePrompt` at its scope, because a writable
    /// prompt is an injection channel (RFC 005 §3): space and topic layers at
    /// that scope, the agent and user-preference layers at space scope *and*
    /// only by their own principal.
    ///
    /// # Errors
    /// `PermissionDenied { capability: UpdatePrompt }`.
    pub fn set(
        &mut self,
        layer: PromptLayer,
        text: String,
        by: PrincipalId,
        at_ms: i64,
        grants: &GrantBook,
    ) -> Result<u64, RefusalCode> {
        match layer {
            PromptLayer::Space => grants.require(
                by,
                &CapabilityScope::Space { id: self.space },
                Capability::UpdatePrompt,
                at_ms,
            )?,
            PromptLayer::Topic(topic_id) => grants.require(
                by,
                &CapabilityScope::Topic {
                    space_id: self.space,
                    topic_id,
                },
                Capability::UpdatePrompt,
                at_ms,
            )?,
            PromptLayer::Agent(owner) | PromptLayer::UserPrefs(owner) if owner == by => grants
                .require(
                    by,
                    &CapabilityScope::Space { id: self.space },
                    Capability::UpdatePrompt,
                    at_ms,
                )?,
            PromptLayer::Agent(_) | PromptLayer::UserPrefs(_) => {
                return Err(RefusalCode::PermissionDenied {
                    capability: Capability::UpdatePrompt,
                });
            },
        }
        Ok(self.push(layer, text, by, at_ms, None))
    }

    /// Records a topic prompt set by an approved `UpdateTopicPrompt`. The
    /// proposal engine has already checked paired authority.
    pub(crate) fn set_from_proposal(
        &mut self,
        topic: TopicId,
        text: String,
        approver: PrincipalId,
        at_ms: i64,
        proposal: NodeId,
    ) -> u64 {
        self.push(
            PromptLayer::Topic(topic),
            text,
            approver,
            at_ms,
            Some(proposal),
        )
    }

    fn push(
        &mut self,
        layer: PromptLayer,
        text: String,
        set_by: PrincipalId,
        set_at_ms: i64,
        proposal: Option<NodeId>,
    ) -> u64 {
        let versions = self.history.entry(layer).or_default();
        let version = versions.len() as u64 + 1;
        versions.push(PromptRecord {
            layer,
            version,
            text,
            set_by,
            set_at_ms,
            proposal,
        });
        version
    }

    /// Every version of `layer`, oldest first.
    #[must_use]
    pub fn history(&self, layer: PromptLayer) -> &[PromptRecord] {
        self.history.get(&layer).map_or(&[], Vec::as_slice)
    }

    /// The current version of each layer for one agent turn.
    #[must_use]
    pub fn stack(&self, topic: TopicId, agent: PrincipalId, user: PrincipalId) -> PromptStack {
        let current = |layer| self.history(layer).last().cloned();
        PromptStack {
            space: current(PromptLayer::Space),
            topic: current(PromptLayer::Topic(topic)),
            agent: current(PromptLayer::Agent(agent)),
            user_prefs: current(PromptLayer::UserPrefs(user)),
        }
    }

    /// Composes the envelope for one agent turn. The caller supplies the
    /// room's records (already filtered by what `agent` may read).
    #[must_use]
    pub fn compose_context(
        &self,
        topic: TopicId,
        agent: PrincipalId,
        user: PrincipalId,
        records: impl IntoIterator<Item = UntrustedRecord>,
    ) -> ContextEnvelope {
        ContextEnvelope {
            space: self.space,
            topic,
            governance: self.stack(topic, agent, user),
            records: records.into_iter().collect(),
        }
    }
}
