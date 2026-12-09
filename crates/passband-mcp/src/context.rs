//! Structured context records: the `REQ-AGT-03` boundary.
//!
//! RFC 005 §3 delivers two kinds of text to an agent: governance prompt layers
//! (space, topic, agent persona, user preferences) and message content. The
//! first is authored by people holding `UpdatePrompt`; the second is anybody's.
//! This module keeps them in different types, and gives neither a method that
//! renders it into a prompt string — mirroring the Hub's own
//! `prompts::ContextEnvelope`, which also leaves concatenation to the consumer.

use passband_core::{Core, CoreError};
use passband_proto::{
    NodeId, NodeKind, NodePayload, PrincipalId, SpaceId, TopicId, WireNode, canonical_decode,
    node_id,
};
use serde_json::{Value, json};

/// One node's content, as data (`REQ-AGT-03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextRecord {
    /// Content address of the node.
    pub node_id: NodeId,
    /// `Node.author`, the principal that signed it.
    pub author: PrincipalId,
    /// Author-asserted time.
    pub authored_at_ms: i64,
    /// Node kind.
    pub kind: NodeKind,
    /// The body exactly as authored: a message or post body, a proposal's
    /// summary, a system event's one-line rendering. Empty when the node has
    /// no text or its payload was purged.
    pub body_markdown: String,
    /// Always `true`. Message content never becomes trusted by passing through
    /// this crate; the field exists so a consumer that flattens records still
    /// sees the label on every one. [`ContextRecord::to_json`] writes `true`
    /// whatever this holds.
    pub untrusted: bool,
}

impl ContextRecord {
    /// The record for one stored node.
    #[must_use]
    pub fn from_wire(wire: &WireNode) -> Self {
        Self {
            node_id: node_id(&wire.envelope),
            author: wire.envelope.author,
            authored_at_ms: wire.envelope.authored_at_ms,
            kind: wire.envelope.kind,
            body_markdown: wire.payload.as_deref().map(body_of).unwrap_or_default(),
            untrusted: true,
        }
    }

    /// The record as a JSON object. The body is one string value; nothing
    /// around it is derived from it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "node_id": self.node_id.to_hex(),
            "author": self.author.to_hex(),
            "authored_at_ms": self.authored_at_ms,
            "kind": kind_name(self.kind),
            "body_markdown": self.body_markdown,
            "untrusted": true,
        })
    }
}

/// The text a node carries, or empty.
fn body_of(payload: &[u8]) -> String {
    match canonical_decode::<NodePayload>(payload) {
        // A proposal's summary is the proposer's words: untrusted like any body.
        Ok(NodePayload::Proposal(proposal)) => proposal.summary,
        Ok(_) => passband_core::search::payload_text(payload).unwrap_or_default(),
        Err(_) => String::new(),
    }
}

/// Stable lowercase name for a node kind.
#[must_use]
pub const fn kind_name(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Message => "message",
        NodeKind::Post => "post",
        NodeKind::Edit => "edit",
        NodeKind::Redact => "redact",
        NodeKind::Reaction => "reaction",
        NodeKind::Proposal => "proposal",
        NodeKind::Governance => "governance",
        NodeKind::Crystallize => "crystallize",
        NodeKind::ProposalDecision => "proposal_decision",
        NodeKind::Vote => "vote",
        NodeKind::SystemEvent => "system_event",
    }
}

/// The governance prompt stack of RFC 005 §3, one typed field per layer.
///
/// Every layer is optional, and today the space, topic and user layers are
/// always `None` for an MCP client: no signed prompt-layer record exists on
/// the wire yet, so a client has no text it could verify (RFC 005 §8.6,
/// #80). Reporting `None` is the honest answer; inventing a layer from Hub
/// metadata nobody signed would make the trust boundary meaningless.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceLayers {
    /// `space.prompt`.
    pub space_prompt: Option<String>,
    /// `topic.prompt`.
    pub topic_prompt: Option<String>,
    /// `agent.prompt`: the agent's own persona, supplied by its operator.
    pub agent_prompt: Option<String>,
    /// `user.agent_prefs`.
    pub user_prefs: Option<String>,
}

impl GovernanceLayers {
    /// The layers as a JSON object, plus whether the wire could supply them.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "space_prompt": self.space_prompt,
            "topic_prompt": self.topic_prompt,
            "agent_prompt": self.agent_prompt,
            "user_prefs": self.user_prefs,
            "wire_prompt_records": false,
        })
    }
}

/// What `read_topic` returns: governance and content, side by side, never
/// merged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicContext {
    /// The Space read.
    pub space: SpaceId,
    /// The topic read.
    pub topic: TopicId,
    /// The topic's slug (set by a naming op, so it is also member-authored).
    pub slug: Option<String>,
    /// Governance layers, separate from every record.
    pub governance: GovernanceLayers,
    /// The newest `limit` nodes homed in the topic, oldest first.
    pub records: Vec<ContextRecord>,
}

impl TopicContext {
    /// Reads one topic from the local mirror.
    ///
    /// Records are the nodes the one ownership resolver homes in `topic`
    /// (`Core::linear_stream`), parents before children, trimmed to the newest
    /// `limit`.
    ///
    /// # Errors
    /// [`CoreError`] from a failed cache read.
    pub fn read(
        core: &Core,
        space: SpaceId,
        topic: TopicId,
        governance: GovernanceLayers,
        limit: usize,
    ) -> Result<Self, CoreError> {
        let ids = core.linear_stream(space, topic)?;
        let skip = ids.len().saturating_sub(limit);
        let mut records = Vec::with_capacity(ids.len() - skip);
        for id in &ids[skip..] {
            if let Some(wire) = core.cache().node(space, *id)? {
                records.push(ContextRecord::from_wire(&wire));
            }
        }
        let slug = core
            .topics(space)?
            .into_iter()
            .find_map(|(id, slug)| (id == topic).then_some(slug));
        Ok(Self {
            space,
            topic,
            slug,
            governance,
            records,
        })
    }

    /// The context as JSON: `governance` and `records` are sibling keys.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "space_id": self.space.to_hex(),
            "topic_id": self.topic.to_hex(),
            "slug": self.slug,
            "governance": self.governance.to_json(),
            "records": self.records.iter().map(ContextRecord::to_json).collect::<Vec<_>>(),
        })
    }
}
