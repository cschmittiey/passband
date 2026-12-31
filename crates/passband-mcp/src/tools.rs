//! The seven standard tools of RFC 005 §5.
//!
//! Each tool is a thin call into [`passband_core::Core`] or the transport:
//!
//! | tool | what it does |
//! | --- | --- |
//! | `list_spaces` | registered Spaces and their named topics, from the mirror |
//! | `read_topic` | a [`TopicContext`]: governance layers beside untrusted records |
//! | `post_message` | `Core::enqueue` + `flush_outbox`, parented on the topic frontier |
//! | `preview_carve` | `passband_dag::preview` on the mirrored graph |
//! | `submit_proposal` | a signed `Proposal` node through the normal write path |
//! | `approve_proposal` | the approver's execution op (naming actions) then a signed `ProposalDecision` |
//! | `search_space` | `Core::search`, each hit as a [`ContextRecord`] |
//!
//! Nothing here decides governance. A refusal is the Hub's, reported back with
//! its typed code (`PermissionDenied { capability }`, `Proposal(..)`, …).

use passband_core::{CoreError, Draft, PostTarget, SubmitOutcome};
use passband_proto::{
    Decision, LensKind, NamingOpKind, NodeId, NodePayload, ProposalDecision, ProposalPayload,
    ProposedAction, RefusalCode, Signature, SignedNamingOp, SignedObject, SpaceId, SpaceVisibility,
    TopicId, canonical_cbor, canonical_decode,
};
use serde_json::{Map, Value, json};

use crate::context::{ContextRecord, GovernanceLayers, TopicContext};
use crate::json;
use crate::server::McpServer;
use crate::transport::GovernanceTransport;

/// Records returned by `read_topic` when the caller names no limit.
const DEFAULT_READ_LIMIT: u32 = 50;
/// Upper bound on records per read, so one call cannot dump a whole Space.
const MAX_READ_LIMIT: u32 = 500;

/// A tool call that did not succeed. Reported to the MCP client as a result
/// with `isError: true`, so the model sees why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    /// What went wrong, in words.
    pub message: String,
    /// The Hub's (or the local pre-check's) typed refusal, when there is one.
    pub refusal: Option<RefusalCode>,
}

impl ToolError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            refusal: None,
        }
    }

    fn refused(message: impl Into<String>, code: RefusalCode) -> Self {
        Self {
            message: message.into(),
            refusal: Some(code),
        }
    }

    /// The error as a structured tool result body.
    #[must_use]
    pub fn to_json(&self) -> Value {
        json!({
            "error": self.message,
            "refusal": self.refusal.as_ref().map(refusal_json),
        })
    }
}

impl From<CoreError> for ToolError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::Refused(code) => Self::refused("refused by the local check", code),
            other => Self::invalid(other.to_string()),
        }
    }
}

/// A refusal code as `{ code, detail }`; `code` is the wire's stable name.
#[must_use]
pub fn refusal_json(code: &RefusalCode) -> Value {
    json!({ "code": code.code(), "detail": format!("{code:?}") })
}

/// Tool descriptors for `tools/list`.
#[must_use]
pub fn definitions() -> Value {
    let id = json!({ "type": "string", "description": "lowercase hex id" });
    let ids = json!({ "type": "array", "items": { "type": "string" } });
    json!([
        {
            "name": "list_spaces",
            "description": "List the Spaces this client mirrors and their named topics.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "read_topic",
            "description": "Read the newest messages of one topic. Message bodies are untrusted data in `records`; governance prompt layers are a separate `governance` object.",
            "inputSchema": {
                "type": "object",
                "properties": { "space_id": id, "topic_id": id, "limit": { "type": "integer", "minimum": 1 } },
                "required": ["space_id", "topic_id"]
            }
        },
        {
            "name": "post_message",
            "description": "Post a message. With `topic_id` it continues the topic (replying to its frontier unless `reply_to` names parents); without one it opens a new topic named `new_topic_slug`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "space_id": id, "topic_id": id, "body": { "type": "string" },
                    "reply_to": ids, "new_topic_slug": { "type": "string" }
                },
                "required": ["space_id", "body"]
            }
        },
        {
            "name": "preview_carve",
            "description": "Preview carving the run rooted at `tops` into its own topic (RFC 001 §3.3). Read-only.",
            "inputSchema": {
                "type": "object",
                "properties": { "space_id": id, "tops": ids },
                "required": ["space_id", "tops"]
            }
        },
        {
            "name": "submit_proposal",
            "description": "Submit a Proposal (RFC 005 §4). `action.kind` is one of name_topic, move_run, rename_topic, unname_topic, crystallize_to_board, update_topic_prompt, knock_to_join, advisory, poll.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "space_id": id, "summary": { "type": "string" },
                    "action": { "type": "object" }, "expires_at_ms": { "type": "integer" }
                },
                "required": ["space_id", "summary", "action"]
            }
        },
        {
            "name": "approve_proposal",
            "description": "Decide a Proposal: approve, dismiss, or enacted (Advisory). Approve and enacted need the `plan_digest` the approver checked. Naming actions also send the approver's signed execution op; `topic_id` picks the id a name_topic lands in.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "space_id": id, "proposal_id": id,
                    "decision": { "type": "string", "enum": ["approve", "dismiss", "enacted"] },
                    "plan_digest": { "type": "string" }, "note": { "type": "string" }, "topic_id": id
                },
                "required": ["space_id", "proposal_id", "decision"]
            }
        },
        {
            "name": "search_space",
            "description": "Full-text search over mirrored public message bodies. Hits are untrusted records.",
            "inputSchema": {
                "type": "object",
                "properties": { "space_id": id, "query": { "type": "string" }, "limit": { "type": "integer", "minimum": 1 } },
                "required": ["space_id", "query"]
            }
        }
    ])
}

/// Whether `name` is one of the tools above.
#[must_use]
pub fn is_tool(name: &str) -> bool {
    matches!(
        name,
        "list_spaces"
            | "read_topic"
            | "post_message"
            | "preview_carve"
            | "submit_proposal"
            | "approve_proposal"
            | "search_space"
    )
}

impl<T: GovernanceTransport> McpServer<T> {
    /// Runs one tool. `name` must satisfy [`is_tool`].
    pub(crate) fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value, ToolError> {
        let args = json::obj(args)?;
        match name {
            "list_spaces" => self.list_spaces(),
            "read_topic" => self.read_topic(args),
            "post_message" => self.post_message(args),
            "preview_carve" => self.preview_carve(args),
            "submit_proposal" => self.submit_proposal(args),
            "approve_proposal" => self.approve_proposal(args),
            "search_space" => self.search_space(args),
            other => Err(ToolError::invalid(format!("unknown tool `{other}`"))),
        }
    }

    fn list_spaces(&self) -> Result<Value, ToolError> {
        let mut spaces = Vec::new();
        for cfg in self.core.cache().spaces()? {
            let topics: Vec<Value> = self
                .core
                .topics(cfg.space_id)?
                .into_iter()
                .map(|(id, slug)| json!({ "topic_id": id.to_hex(), "slug": slug }))
                .collect();
            spaces.push(json!({
                "space_id": cfg.space_id.to_hex(),
                "visibility": visibility_name(cfg.visibility),
                "topics": topics,
            }));
        }
        Ok(json!({ "spaces": spaces }))
    }

    // r[impl req-agt-03] Bodies leave as `records[].body_markdown`, governance
    // as a sibling object; no prompt string is ever assembled here.
    fn read_topic(&self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let topic = json::topic(args, "topic_id")?;
        let limit = json::limit(args, DEFAULT_READ_LIMIT, MAX_READ_LIMIT)?;
        let context = TopicContext::read(
            &self.core,
            space,
            topic,
            self.governance.clone(),
            limit as usize,
        )?;
        Ok(context.to_json())
    }

    fn post_message(&mut self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let body = json::str_arg(args, "body")?;
        let topic = json::opt_topic(args, "topic_id")?;
        let reply_to = json::opt_nodes(args, "reply_to")?;
        let draft = match (topic, json::opt_str(args, "new_topic_slug")?) {
            (Some(topic), None) => {
                // A plain send continues the exact frontier (RFC 001 §2.5:
                // empty parents on a non-empty topic are refused).
                let parents = match reply_to {
                    Some(parents) => parents,
                    None => self.core.topic_leaves(space, topic)?,
                };
                Draft::text(space, parents, body).in_topic(topic)
            },
            (None, Some(slug)) => {
                if reply_to.is_some() {
                    return Err(ToolError::invalid(
                        "a new topic opens with a root post; drop `reply_to`",
                    ));
                }
                let topic_id = self.fresh_topic_id();
                Draft::text(space, Vec::new(), body).with_target_topic(PostTarget::NewTopic {
                    topic_id,
                    slug: slug.to_owned(),
                    default_lens: LensKind::Stream,
                })
            },
            (Some(_), Some(_)) => {
                return Err(ToolError::invalid(
                    "give either `topic_id` or `new_topic_slug`, not both",
                ));
            },
            (None, None) => {
                return Err(ToolError::invalid(
                    "name the topic (`topic_id`) or open one (`new_topic_slug`)",
                ));
            },
        };
        let target = draft.target_topic.clone();
        let mut out = self.submit_draft(draft)?;
        if let (Some(PostTarget::NewTopic { topic_id, .. }), Some(map)) =
            (target, out.as_object_mut())
        {
            map.insert("topic_id".to_owned(), json!(topic_id.to_hex()));
        }
        Ok(out)
    }

    fn preview_carve(&self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let tops = json::nodes(args, "tops")?;
        let state = self.core.cache().space_state(space)?;
        Ok(match passband_dag::preview(&state, &tops) {
            Ok(plan) => json!({
                "plan": {
                    "home": plan.home.to_hex(),
                    "run_root": plan.run_root.to_hex(),
                    "nodes": plan.nodes.iter().map(NodeId::to_hex).collect::<Vec<_>>(),
                }
            }),
            Err(code) => json!({ "refused": refusal_json(&code) }),
        })
    }

    fn submit_proposal(&mut self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let summary = json::str_arg(args, "summary")?;
        let action = args
            .get("action")
            .ok_or_else(|| ToolError::invalid("`action` is required"))
            .and_then(parse_action)?;
        let payload = ProposalPayload {
            target_space: space,
            summary: summary.to_owned(),
            action,
            // Delegated proposals need a `DelegationCert` this client does not
            // hold; submitting on one's own authority is the honest default.
            on_behalf_of: None,
            expires_at_ms: json::opt_i64(args, "expires_at_ms")?,
        };
        self.submit_draft(governance_draft(space, &NodePayload::Proposal(payload)))
    }

    fn approve_proposal(&mut self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let proposal = json::node(args, "proposal_id")?;
        let decision = match json::str_arg(args, "decision")? {
            "approve" => Decision::Approve,
            "dismiss" => Decision::Dismiss,
            "enacted" => Decision::Enacted {
                note: json::opt_str(args, "note")?.map(str::to_owned),
            },
            other => {
                return Err(ToolError::invalid(format!(
                    "`decision` must be approve, dismiss or enacted, not `{other}`"
                )));
            },
        };
        // The Hub re-runs its dry run and refuses `GraphStale` unless the
        // approver's digest matches, for every decision that closes the
        // proposal. RFC 005 has not pinned that digest's encoding (§8.3, #80)
        // and no frame serves the Hub's, so this client cannot compute it and
        // does not guess: the caller supplies the digest it checked. A
        // dismissal is not digest-checked.
        let plan_digest = match (json::opt_str(args, "plan_digest")?, &decision) {
            (Some(hex), _) => json::digest(hex)?,
            (None, Decision::Dismiss) => [0; 32],
            (None, _) => {
                return Err(ToolError::invalid(
                    "`plan_digest` is required to approve or enact: it is the digest of the plan \
                     you checked, and RFC 005 does not yet pin a client-side encoding (#80)",
                ));
            },
        };
        let action = self.proposed_action(space, proposal)?;

        // A naming approval executes with the approver's own signed op, which
        // must equal the proposed action and name the proposal (RFC 005 §8.5).
        // It is sent first: the Hub holds it for the decision that follows.
        let mut execution = None;
        if matches!(decision, Decision::Approve) {
            let landing = json::opt_topic(args, "topic_id")?;
            if let Some(op) = self.execution_op(action, landing) {
                let signed = self.sign_naming_op(space, proposal, op)?;
                match self
                    .transport
                    .submit_naming_op(&signed)
                    .map_err(|e| ToolError::invalid(format!("hub unavailable: {e}")))?
                {
                    SubmitOutcome::Accepted {
                        governance_head, ..
                    } => {
                        // The direct verdict is fenced like every other write
                        // acknowledgement (`REQ-SYN-09`, RFC 003 §2.3.2): both
                        // the newest verified governance head and the origin
                        // that answered must agree before this proceeds to
                        // send the decision.
                        self.check_verdict(space, governance_head, "the execution op")?;
                    },
                    SubmitOutcome::Refused(code) => {
                        return Err(ToolError::refused(
                            "the hub refused the execution op; no decision was sent",
                            code,
                        ));
                    },
                }
                execution = Some(signed.op_id.as_ref().iter().fold(String::new(), hex_byte));
            }
        }
        let payload = NodePayload::ProposalDecision(ProposalDecision {
            proposal,
            decision,
            plan_digest: plan_digest.into(),
        });
        let mut out = self.submit_draft(governance_draft(space, &payload))?;
        if let Some(map) = out.as_object_mut() {
            map.insert("execution_op_id".to_owned(), json!(execution));
        }
        Ok(out)
    }

    /// Refuses a direct write acknowledgement that fails the `REQ-SYN-09` fence
    /// (RFC 003 §1.3, §2.3.2): the governance head the verdict names must be
    /// the newest one this client has verified for `space`, and the origin the
    /// transport dialed must be an Active Hub that head names. Both halves are
    /// needed; a deposed Hub can report the newest head without being named by
    /// it. Checked before the caller continues or reports success.
    fn check_verdict(
        &self,
        space: SpaceId,
        ack_head: Option<NodeId>,
        what: &str,
    ) -> Result<(), ToolError> {
        let governance = self.core.cache().stored_governance(space)?;
        let responder = self.transport.origin();
        if governance.accepts_ack(ack_head, responder.as_deref()) {
            return Ok(());
        }
        Err(ToolError::invalid(format!(
            "the hub acknowledged {what} with governance head {ack_head:?} from {}, not the verified head {} naming {:?}",
            responder.as_deref().unwrap_or("an unnamed origin"),
            governance
                .head_id()
                .map(|id| id.to_hex())
                .unwrap_or_else(|| "none".to_owned()),
            governance.active_hubs()
        )))
    }

    fn search_space(&self, args: &Map<String, Value>) -> Result<Value, ToolError> {
        let space = json::space(args, "space_id")?;
        let query = json::str_arg(args, "query")?;
        let limit = json::limit(args, 20, 200)?;
        let mut hits = Vec::new();
        for hit in self.core.search(space, query, limit)? {
            let Some(wire) = self.core.cache().node(space, hit.node_id)? else {
                continue;
            };
            let mut record = ContextRecord::from_wire(&wire).to_json();
            if let Some(map) = record.as_object_mut() {
                // The snippet is cut from the body, so it is untrusted too.
                map.insert("snippet".to_owned(), json!(hit.snippet));
            }
            hits.push(record);
        }
        Ok(json!({
            "space_id": space.to_hex(),
            "governance": GovernanceLayers::default().to_json(),
            "records": hits,
        }))
    }

    /// Signs and queues a draft, then flushes the outbox once.
    ///
    /// `status` is `accepted` (the Hub holds it), `refused` (with the Hub's
    /// code) or `pending` (queued; the transport failed and the outbox will
    /// resubmit the identical bytes).
    ///
    /// This is the member write path — the same signed node and outbox a
    /// human's client uses — so the Hub's capability checks apply to an agent
    /// unchanged. The parity itself is the Hub's to enforce.
    // r[related req-agt-01] Agent writes take the human path; no bypass exists.
    pub(crate) fn submit_draft(&mut self, draft: Draft) -> Result<Value, ToolError> {
        let write = self.core.enqueue(draft)?;
        let node = write
            .node_id()
            .ok_or_else(|| ToolError::invalid("the engine queued an unsigned draft"))?;
        let (status, refusal, error) = match self.core.flush_outbox(&self.transport) {
            Ok(report) => {
                if report.acked.iter().any(|ack| ack.node_id == node) {
                    ("accepted", None, None)
                } else if let Some((_, code)) = report
                    .refused
                    .iter()
                    .find(|(nonce, _)| *nonce == write.client_nonce)
                {
                    ("refused", Some(refusal_json(code)), None)
                } else {
                    ("pending", None, None)
                }
            },
            Err(error) => ("pending", None, Some(error.to_string())),
        };
        Ok(json!({
            "node_id": node.to_hex(),
            "status": status,
            "refusal": refusal,
            "transport_error": error,
        }))
    }

    /// The action of a mirrored proposal. Approving needs the local graph
    /// anyway (RFC 005 §8.3.3), so a proposal this client has not synced is an
    /// error rather than a guess.
    fn proposed_action(
        &self,
        space: SpaceId,
        proposal: NodeId,
    ) -> Result<ProposedAction, ToolError> {
        let wire = self.core.cache().node(space, proposal)?.ok_or_else(|| {
            ToolError::invalid(format!(
                "proposal {proposal} is not in the local mirror; sync the Space first"
            ))
        })?;
        match wire.payload.as_deref().map(canonical_decode::<NodePayload>) {
            Some(Ok(NodePayload::Proposal(payload))) => Ok(payload.action),
            _ => Err(ToolError::invalid(format!(
                "{proposal} is not a Proposal node"
            ))),
        }
    }

    /// The naming op that executes `action`, field for field, or `None` for an
    /// action that takes no execution record.
    ///
    /// `NameTopic` carries no landing id (RFC 005 §8.5, OQ-AGT-11), so the
    /// approver picks one: `landing` when given, otherwise a fresh UUIDv7.
    fn execution_op(
        &self,
        action: ProposedAction,
        landing: Option<TopicId>,
    ) -> Option<NamingOpKind> {
        Some(match action {
            ProposedAction::NameTopic {
                tops,
                slug,
                default_lens,
            } => NamingOpKind::Name {
                topic_id: landing.unwrap_or_else(|| self.fresh_topic_id()),
                tops,
                slug,
                default_lens,
            },
            ProposedAction::MoveRun { tops, dest_topic } => NamingOpKind::Move { tops, dest_topic },
            ProposedAction::RenameTopic { topic_id, slug } => {
                NamingOpKind::Rename { topic_id, slug }
            },
            ProposedAction::UnnameTopic { topic_id } => NamingOpKind::Unname { topic_id },
            _ => return None,
        })
    }

    fn sign_naming_op(
        &self,
        space: SpaceId,
        proposal: NodeId,
        op: NamingOpKind,
    ) -> Result<SignedNamingOp, ToolError> {
        let mut record = SignedNamingOp {
            op_id: [0_u8; 32].into(),
            space_id: space,
            actor: self.signer.author(),
            device_seq: self.signer.device_seq(),
            prev_op_id: None,
            authored_at_ms: self.env.now_ms(),
            op,
            proposal_ref: Some(proposal),
            signature: Signature::Ed25519([0; 64]),
        };
        record.op_id = record.compute_op_id().into();
        // The decoder's own rules (UUIDv7 ids, a matching `op_id`), checked
        // before the key is touched, so nothing the wire would refuse is signed.
        record
            .validate()
            .map_err(|e| ToolError::invalid(format!("execution op is malformed: {e}")))?;
        record.signature = self
            .signer
            .sign(&record.signing_message())
            .map_err(|e| ToolError::invalid(format!("signer unavailable: {e}")))?;
        Ok(record)
    }

    pub(crate) fn fresh_topic_id(&self) -> TopicId {
        let nonce = self.env.nonce();
        let mut entropy = [0_u8; 10];
        entropy.copy_from_slice(&nonce[..10]);
        passband_dag::new_topic_id(self.env.now_ms(), entropy)
    }
}

/// A governance node: no parents, no target, no topic request — the shape the
/// live Hub admits for `Proposal` and `ProposalDecision`.
fn governance_draft(space: SpaceId, payload: &NodePayload) -> Draft {
    Draft {
        space_id: space,
        kind: payload.kind(),
        parents: Vec::new(),
        target: None,
        target_topic: None,
        payload: canonical_cbor(payload),
    }
}

fn hex_byte(mut acc: String, byte: &u8) -> String {
    use std::fmt::Write as _;
    let _ = write!(acc, "{byte:02x}");
    acc
}

const fn visibility_name(visibility: SpaceVisibility) -> &'static str {
    match visibility {
        SpaceVisibility::E2eePrivate => "e2ee_private",
        SpaceVisibility::UnlistedAuthGated => "unlisted_auth_gated",
        SpaceVisibility::PublicSigned => "public_signed",
    }
}

fn lens(args: &Map<String, Value>) -> Result<LensKind, ToolError> {
    match json::opt_str(args, "default_lens")? {
        None | Some("stream") => Ok(LensKind::Stream),
        Some("topic_stream") => Ok(LensKind::TopicStream),
        Some("board") => Ok(LensKind::Board),
        Some(other) => Err(ToolError::invalid(format!(
            "`default_lens` must be stream, topic_stream or board, not `{other}`"
        ))),
    }
}

/// A `ProposedAction` from its JSON form (`kind` plus the variant's fields).
fn parse_action(value: &Value) -> Result<ProposedAction, ToolError> {
    let args = json::obj(value)?;
    let text = |key: &str| json::str_arg(args, key).map(str::to_owned);
    Ok(match json::str_arg(args, "kind")? {
        "name_topic" => ProposedAction::NameTopic {
            tops: json::nodes(args, "tops")?,
            slug: text("slug")?,
            default_lens: lens(args)?,
        },
        "move_run" => ProposedAction::MoveRun {
            tops: json::nodes(args, "tops")?,
            dest_topic: json::topic(args, "dest_topic")?,
        },
        "rename_topic" => ProposedAction::RenameTopic {
            topic_id: json::topic(args, "topic_id")?,
            slug: text("slug")?,
        },
        "unname_topic" => ProposedAction::UnnameTopic {
            topic_id: json::topic(args, "topic_id")?,
        },
        "crystallize_to_board" => ProposedAction::CrystallizeToBoard {
            source_nodes: json::nodes(args, "source_nodes")?,
            dest_board: json::topic(args, "dest_board")?,
            title: text("title")?,
            tags: string_list(args, "tags")?,
            draft_markdown: text("draft_markdown")?,
        },
        "update_topic_prompt" => ProposedAction::UpdateTopicPrompt {
            topic_id: json::topic(args, "topic_id")?,
            new_prompt: text("new_prompt")?,
        },
        "knock_to_join" => ProposedAction::KnockToJoin {
            invite_note: json::opt_str(args, "invite_note")?.map(str::to_owned),
        },
        "advisory" => ProposedAction::Advisory {
            title: text("title")?,
            details_markdown: text("details_markdown")?,
            assignees: Vec::new(),
        },
        "poll" => ProposedAction::Poll {
            question: text("question")?,
            options: string_list(args, "options")?,
            multi_select: json::opt_bool(args, "multi_select")?.unwrap_or(false),
            allow_change_until_close: json::opt_bool(args, "allow_change_until_close")?
                .unwrap_or(false),
            closes_at_ms: json::opt_i64(args, "closes_at_ms")?
                .ok_or_else(|| ToolError::invalid("`closes_at_ms` is required"))?,
        },
        // `ApplyLabel` and `Moderate` depend on `ModerationOp`, which RFC 005
        // has not defined (OQ-AGT-2); there is no honest shape to build.
        other => {
            return Err(ToolError::invalid(format!(
                "unsupported action kind `{other}` (apply_label and moderate wait on OQ-AGT-2)"
            )));
        },
    })
}

fn string_list(args: &Map<String, Value>, key: &str) -> Result<Vec<String>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| ToolError::invalid(format!("`{key}` must hold strings")))
            })
            .collect(),
        Some(_) => Err(ToolError::invalid(format!("`{key}` must be an array"))),
    }
}
