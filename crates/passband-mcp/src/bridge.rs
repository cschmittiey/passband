//! The quick-prompt bridge (RFC 005 §5 item 3).
//!
//! For a community admin who wants an agent without writing one: paste a
//! prompt, pick triggers, point the bridge at a command that talks to whatever
//! model they use. The bridge watches the mirrored Spaces, and when a trigger
//! fires it hands that command one structured JSON request and posts the text
//! that comes back as a reply.
//!
//! What keeps it an *unprivileged* client:
//!
//! * It writes through [`passband_core::Core::enqueue`] and a plain
//!   [`HubTransport`] — the node path every member's client uses. It never
//!   holds a [`crate::GovernanceTransport`], so it cannot even send a naming
//!   op, let alone a capability grant.
//! * Its identity may only request [`ALLOWED_CAPABILITIES`]; a config asking
//!   for anything else (`ManageCapabilities`, `DecideProposals`, `Moderate`,
//!   `UpdatePrompt`, …) is refused before the bridge starts. RFC 005 §3: an
//!   agent that reads untrusted content should hold `Propose`, not
//!   execution rights.
//! * There is no model client in here. The request goes to an
//!   operator-configured command over stdin, so no provider SDK, key or bill
//!   ever touches this crate or the Hub.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};

use passband_core::{Core, CoreError, Draft, HubTransport};
use passband_proto::{
    AgentBadge, AgentMetadata, Capability, NodeId, NodeKind, PrincipalId, RuntimeKind, SortedSet,
    SpaceId, TopicId,
};
use serde_json::{Value, json};

use crate::context::{ContextRecord, GovernanceLayers, TopicContext};

/// What wakes the bridge (RFC 005 §5: `@mention`, `on_thread_settle`,
/// `on_report`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Trigger {
    /// A new message names the bridge's handle (`@handle`).
    Mention,
    /// A topic with new activity has been quiet for `settle_ms`.
    ThreadSettle,
    /// A member reported a node to the Space's moderators.
    ///
    /// Accepted as a name, refused as a config: no report record exists on
    /// the wire yet (RFC 008 §7.2, `REQ-ECO-07`), so there is nothing a client
    /// could watch for. [`BridgeConfig::validate`] says so instead of
    /// pretending to listen.
    Report,
}

impl Trigger {
    /// The config spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mention => "mention",
            Self::ThreadSettle => "thread_settle",
            Self::Report => "report",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "mention" | "@mention" => Some(Self::Mention),
            "thread_settle" | "on_thread_settle" => Some(Self::ThreadSettle),
            "report" | "on_report" => Some(Self::Report),
            _ => None,
        }
    }
}

/// The only capabilities a bridge identity may request: speak, react, and
/// propose. Everything that executes or administers is a human's (or a
/// reviewed agent's) to hold.
pub const ALLOWED_CAPABILITIES: [Capability; 3] =
    [Capability::Post, Capability::React, Capability::Propose];

/// Why a bridge could not be configured or run.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// The config is malformed.
    #[error("config: {0}")]
    Config(String),
    /// The config asks for a capability a bridge must not hold.
    #[error("a bridge is an unprivileged client and may not request {0:?}")]
    PrivilegedCapability(Capability),
    /// The config enables a trigger that has nothing on the wire to watch.
    #[error("trigger `{0}` is unavailable: no report record exists on the wire yet (RFC 008 §7.2)")]
    TriggerUnavailable(&'static str),
    /// The client engine failed.
    #[error("core: {0}")]
    Core(#[from] CoreError),
}

/// A validated bridge configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeConfig {
    /// The handle members mention, without `@`.
    pub handle: String,
    /// The admin's pasted prompt: the bridge's `agent.prompt` layer.
    pub prompt: String,
    /// Enabled triggers.
    pub triggers: BTreeSet<Trigger>,
    /// Quiet time before `ThreadSettle` fires.
    pub settle_ms: i64,
    /// Records of context sent with each request.
    pub context_limit: usize,
    /// Capabilities the bridge identity requests; a subset of
    /// [`ALLOWED_CAPABILITIES`].
    pub capabilities: BTreeSet<Capability>,
    /// Spaces to watch.
    pub spaces: Vec<SpaceId>,
    /// The responder command, `argv[0]` first.
    pub responder: Vec<String>,
}

impl BridgeConfig {
    /// Parses and validates a JSON config.
    ///
    /// ```json
    /// { "handle": "helper", "prompt": "Be kind and brief.",
    ///   "triggers": ["mention", "thread_settle"], "settle_ms": 600000,
    ///   "context_limit": 30, "capabilities": ["post", "propose"],
    ///   "spaces": ["<64 hex>"], "responder": ["./answer.sh"] }
    /// ```
    ///
    /// # Errors
    /// [`BridgeError::Config`], [`BridgeError::PrivilegedCapability`] or
    /// [`BridgeError::TriggerUnavailable`].
    pub fn from_json(value: &Value) -> Result<Self, BridgeError> {
        let cfg = |msg: &str| BridgeError::Config(msg.to_owned());
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| cfg(&format!("`{key}` must be a string")))
        };
        let list = |key: &str| -> Result<Vec<String>, BridgeError> {
            value
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| cfg(&format!("`{key}` must be an array of strings")))?
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| cfg(&format!("`{key}` must be an array of strings")))
                })
                .collect()
        };
        let triggers = list("triggers")?
            .iter()
            .map(|name| {
                Trigger::parse(name).ok_or_else(|| cfg(&format!("unknown trigger `{name}`")))
            })
            .collect::<Result<_, _>>()?;
        let capabilities = match value.get("capabilities") {
            None => [Capability::Post].into_iter().collect(),
            Some(_) => list("capabilities")?
                .iter()
                .map(|name| {
                    capability(name).ok_or_else(|| cfg(&format!("unknown capability `{name}`")))
                })
                .collect::<Result<_, _>>()?,
        };
        let spaces = list("spaces")?
            .iter()
            .map(|hex| SpaceId::from_hex(hex).map_err(|e| cfg(&format!("space `{hex}`: {e}"))))
            .collect::<Result<_, _>>()?;
        let config = Self {
            handle: text("handle")?,
            prompt: text("prompt")?,
            triggers,
            settle_ms: value
                .get("settle_ms")
                .map_or(Some(10 * 60 * 1000), Value::as_i64)
                .ok_or_else(|| cfg("`settle_ms` must be an integer"))?,
            context_limit: value
                .get("context_limit")
                .map_or(Some(30), Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| cfg("`context_limit` must be a positive integer"))?,
            capabilities,
            spaces,
            responder: list("responder")?,
        };
        config.validate()?;
        Ok(config)
    }

    /// Checks the rules a running bridge relies on.
    ///
    /// # Errors
    /// As [`BridgeConfig::from_json`].
    pub fn validate(&self) -> Result<(), BridgeError> {
        if let Some(cap) = self
            .capabilities
            .iter()
            .find(|cap| !ALLOWED_CAPABILITIES.contains(cap))
        {
            return Err(BridgeError::PrivilegedCapability(*cap));
        }
        if !self.capabilities.contains(&Capability::Post) {
            return Err(BridgeError::Config(
                "a bridge that answers needs `post`".to_owned(),
            ));
        }
        if self.triggers.contains(&Trigger::Report) {
            return Err(BridgeError::TriggerUnavailable(Trigger::Report.name()));
        }
        if self.triggers.is_empty() {
            return Err(BridgeError::Config(
                "enable at least one trigger".to_owned(),
            ));
        }
        if self.handle.is_empty() || self.handle.contains(char::is_whitespace) {
            return Err(BridgeError::Config(
                "`handle` must be one word without spaces".to_owned(),
            ));
        }
        if self.settle_ms < 1_000 || self.context_limit == 0 {
            return Err(BridgeError::Config(
                "`settle_ms` must be at least 1000 and `context_limit` at least 1".to_owned(),
            ));
        }
        if self.responder.is_empty() {
            return Err(BridgeError::Config(
                "`responder` needs a command".to_owned(),
            ));
        }
        if self.spaces.is_empty() {
            return Err(BridgeError::Config("watch at least one Space".to_owned()));
        }
        Ok(())
    }

    /// The bridge's agent identity metadata (RFC 005 §2): a `QuickPrompt`
    /// runtime requesting only this config's capabilities.
    ///
    /// # Errors
    /// [`BridgeError::Config`] when `label` is not 1..=32 bytes.
    pub fn agent_metadata(
        &self,
        operator: PrincipalId,
        label: &str,
    ) -> Result<AgentMetadata, BridgeError> {
        let display_badge = AgentBadge {
            label: label.to_owned(),
            model_hint: None,
        };
        display_badge
            .validate()
            .map_err(|e| BridgeError::Config(e.to_string()))?;
        Ok(AgentMetadata {
            operator,
            display_badge,
            runtime_kind: RuntimeKind::QuickPrompt,
            capabilities_requested: SortedSet(self.capabilities.clone()),
        })
    }
}

fn capability(name: &str) -> Option<Capability> {
    Some(match name {
        "post" => Capability::Post,
        "react" => Capability::React,
        "name_topic" => Capability::NameTopic,
        "move_run" => Capability::MoveRun,
        "rename_topic" => Capability::RenameTopic,
        "unname_topic" => Capability::UnnameTopic,
        "crystallize" => Capability::Crystallize,
        "apply_label" => Capability::ApplyLabel,
        "moderate" => Capability::Moderate,
        "update_prompt" => Capability::UpdatePrompt,
        "propose" => Capability::Propose,
        "decide_proposals" => Capability::DecideProposals,
        "speak" => Capability::Speak,
        "video" => Capability::Video,
        "screen_share" => Capability::ScreenShare,
        "invite" => Capability::Invite,
        "manage_capabilities" => Capability::ManageCapabilities,
        _ => return None,
    })
}

/// Turns one structured request into reply text.
///
/// The request is JSON with `governance` and `context.records` as separate
/// fields (`REQ-AGT-03`); a responder that builds a model prompt from it is
/// the one place where trusted and untrusted text meet, and it is the
/// operator's code, not this crate's.
pub trait Responder {
    /// The reply to post, `None` to stay quiet.
    ///
    /// # Errors
    /// A human-readable reason; the bridge logs it and posts nothing.
    fn respond(&self, request: &Value) -> Result<Option<String>, String>;
}

/// Runs a command per request: JSON on stdin, reply text on stdout. An empty
/// stdout means "no reply".
#[derive(Debug, Clone)]
pub struct CommandResponder {
    argv: Vec<String>,
}

impl CommandResponder {
    /// A responder running `argv`.
    #[must_use]
    pub fn new(argv: Vec<String>) -> Self {
        Self { argv }
    }
}

impl Responder for CommandResponder {
    fn respond(&self, request: &Value) -> Result<Option<String>, String> {
        let (program, args) = self.argv.split_first().ok_or("no responder command")?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("spawn {program}: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("responder stdin unavailable")?
            .write_all(request.to_string().as_bytes())
            .map_err(|e| format!("write request: {e}"))?;
        let output = child
            .wait_with_output()
            .map_err(|e| format!("wait for {program}: {e}"))?;
        if !output.status.success() {
            return Err(format!("{program} exited with {}", output.status));
        }
        let text = String::from_utf8(output.stdout).map_err(|_| "reply is not UTF-8")?;
        let text = text.trim();
        Ok((!text.is_empty()).then(|| text.to_owned()))
    }
}

/// One trigger that fired during a poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fired {
    /// Which trigger.
    pub trigger: Trigger,
    /// Where.
    pub space: SpaceId,
    /// Which topic.
    pub topic: TopicId,
    /// The node a reply answers.
    pub reply_parents: Vec<NodeId>,
    /// The reply node the bridge queued, if the responder answered.
    pub reply: Option<NodeId>,
    /// Why there is no reply: the responder failed, or said something unpostable.
    pub error: Option<String>,
}

/// A running bridge's memory: what it has already seen and answered.
#[derive(Debug)]
pub struct Bridge {
    config: BridgeConfig,
    me: PrincipalId,
    seen: BTreeSet<NodeId>,
    settled: BTreeMap<(SpaceId, TopicId), i64>,
    /// Spaces that have synced at least once, so what follows there is new.
    primed: BTreeSet<SpaceId>,
    trouble: Vec<String>,
}

impl Bridge {
    /// A bridge posting as `me` (the principal whose device signs for the
    /// [`Core`] it is polled with).
    #[must_use]
    pub fn new(config: BridgeConfig, me: PrincipalId) -> Self {
        Self {
            config,
            me,
            seen: BTreeSet::new(),
            settled: BTreeMap::new(),
            primed: BTreeSet::new(),
            trouble: Vec::new(),
        }
    }

    /// One pass: sync, look for triggers, ask the responder, post replies.
    ///
    /// Until a Space has synced once, a pass only learns what is already there, so
    /// starting a bridge on a busy Space does not answer its whole history.
    ///
    /// # Errors
    /// [`BridgeError::Core`] when the cache fails. A transport failure during
    /// sync or flush is not an error: the replies stay queued in the outbox
    /// and the next pass retries them.
    pub fn poll(
        &mut self,
        core: &mut Core,
        transport: &dyn HubTransport,
        responder: &dyn Responder,
        now_ms: i64,
    ) -> Result<Vec<Fired>, BridgeError> {
        // A down Hub is the same as a quiet one for one pass.
        let synced = core.sync(transport)?;
        self.trouble = synced
            .failures
            .iter()
            .map(|(space, error)| format!("space {space}: {error}"))
            .collect();
        let mut due = Vec::new();
        for space in self.config.spaces.clone() {
            for (topic, _) in core.topics(space)? {
                self.scan_topic(core, space, topic, now_ms, &mut due)?;
            }
        }
        due.retain(|(_, space, ..)| self.primed.contains(space));
        self.primed
            .extend(synced.spaces.iter().map(|space| space.space_id));
        let mut fired = Vec::with_capacity(due.len());
        for (trigger, space, topic, reply_parents) in due {
            let context = TopicContext::read(
                core,
                space,
                topic,
                self.governance(),
                self.config.context_limit,
            )?;
            let request = request_json(trigger, &context, &reply_parents);
            let (reply, error) = match responder.respond(&request) {
                Ok(Some(text)) => {
                    let draft = Draft::text(space, reply_parents.clone(), &text).in_topic(topic);
                    match core.enqueue(draft) {
                        Ok(write) => (write.node_id(), None),
                        Err(error) => (None, Some(error.to_string())),
                    }
                },
                Ok(None) => (None, None),
                Err(error) => (None, Some(error)),
            };
            fired.push(Fired {
                trigger,
                space,
                topic,
                reply_parents,
                reply,
                error,
            });
        }
        // Always, because an earlier pass may have left replies queued. A refused reply
        // stays in the outbox, marked, and is not sent again.
        match core.flush_outbox(transport) {
            Ok(report) => self.trouble.extend(
                report
                    .refused
                    .iter()
                    .map(|(_, code)| format!("a reply was refused: {}", code.code())),
            ),
            Err(error) => self.trouble.push(error.to_string()),
        }
        Ok(fired)
    }

    /// What the Hub could not do, or refused, during the last [`Bridge::poll`].
    #[must_use]
    pub fn trouble(&self) -> &[String] {
        &self.trouble
    }

    fn governance(&self) -> GovernanceLayers {
        GovernanceLayers {
            agent_prompt: Some(self.config.prompt.clone()),
            ..GovernanceLayers::default()
        }
    }

    fn scan_topic(
        &mut self,
        core: &Core,
        space: SpaceId,
        topic: TopicId,
        now_ms: i64,
        due: &mut Vec<(Trigger, SpaceId, TopicId, Vec<NodeId>)>,
    ) -> Result<(), BridgeError> {
        let mut last: Option<ContextRecord> = None;
        for id in core.linear_stream(space, topic)? {
            let Some(wire) = core.cache().node(space, id)? else {
                continue;
            };
            let record = ContextRecord::from_wire(&wire);
            if self.seen.insert(id)
                && self.config.triggers.contains(&Trigger::Mention)
                && record.author != self.me
                && matches!(record.kind, NodeKind::Message | NodeKind::Post)
                && mentions(&record.body_markdown, &self.config.handle)
            {
                due.push((Trigger::Mention, space, topic, vec![id]));
            }
            last = Some(record);
        }
        let Some(last) = last else {
            return Ok(());
        };
        let settled = self.settled.entry((space, topic)).or_insert(i64::MIN);
        if last.authored_at_ms > *settled
            && now_ms.saturating_sub(last.authored_at_ms) >= self.config.settle_ms
        {
            *settled = last.authored_at_ms;
            if self.config.triggers.contains(&Trigger::ThreadSettle) && last.author != self.me {
                due.push((
                    Trigger::ThreadSettle,
                    space,
                    topic,
                    core.topic_leaves(space, topic)?,
                ));
            }
        }
        Ok(())
    }
}

/// The request a responder receives. `governance` holds the admin's prompt;
/// `context.records` holds member messages, each marked untrusted. The two
/// are never joined into one string here (`REQ-AGT-03`).
// r[impl req-agt-03] The bridge's request keeps prompt and content apart.
#[must_use]
pub fn request_json(trigger: Trigger, context: &TopicContext, reply_to: &[NodeId]) -> Value {
    let context_json = context.to_json();
    json!({
        "trigger": trigger.name(),
        "governance": context_json["governance"],
        "context": {
            "space_id": context_json["space_id"],
            "topic_id": context_json["topic_id"],
            "slug": context_json["slug"],
            "records": context_json["records"],
        },
        "reply_to": reply_to.iter().map(NodeId::to_hex).collect::<Vec<_>>(),
    })
}

/// Whether `body` mentions `@handle` as a whole word (ASCII case-insensitive).
#[must_use]
pub fn mentions(body: &str, handle: &str) -> bool {
    let needle = format!("@{}", handle.to_ascii_lowercase());
    let haystack = body.to_ascii_lowercase();
    haystack.match_indices(&needle).any(|(at, _)| {
        let before_ok = haystack[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        let after_ok = haystack[at + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        before_ok && after_ok
    })
}
