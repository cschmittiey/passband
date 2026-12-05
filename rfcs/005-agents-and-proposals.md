# RFC 005: Agent-Native Principals, Layered Prompts, and Proposals

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002

## 1. Philosophy: Citizens, Not Fragile Bot Frameworks

Discord bots require bespoke slash-command plumbing, intent flags, brittle webhook glue, and separate permission silos. Passband treats AI agents as **first-class cryptographic principals** on the exact same protocol as humans:
- An agent can be a quiet lurker, a helpful participant, a thread curator, a board crystallizer, a moderator, or a full space admin — governed by the exact same capability system as human accounts.
- We do **NOT** reinvent an LLM runtime or multi-provider billing platform inside `passband-hub`. Instead, Passband provides a **clean, minimal protocol surface + standard MCP / OpenAI / Anthropic / OAuth bridge** so users can plug in their existing Claude, Codex/OpenAI, local Ollama/vLLM, or stateful personal agent (e.g. Hermes) in seconds.

## 2. Agent Identity & Transparency

As defined in RFC 002 §2.3, every Agent account has a `PrincipalId` whose signed identity document declares:
```rust
pub struct AgentMetadata {
    pub operator: PrincipalId,           // Accountable human or steward council
    pub display_badge: AgentBadge,       // Visible indicator (e.g. "Agent", optional model/runtime hint)
    pub runtime_kind: RuntimeKind,       // McpBridge | QuickPrompt | ExternalClient (closed enum, not free text)
    pub capabilities_requested: Vec<Capability>,
}
```
Communities control whether agents are allowed per space/topic and which capabilities they hold.

- This is the canonical shape; RFC 002 §2.3 refers to it as `PrincipalKind::Agent(AgentMetadata)`.
- `operator` is shown only when an `OperatorAttestation` signed by that operator accompanies it (RFC 002 §2.3, `REQ-AGT-06`).
- `Capability` is used throughout RFC 005 and RFC 006 but not yet defined anywhere (OQ-AGT-1).

## 3. Layered Prompt Context

Instead of hardcoding bot behavior in code, communities and users attach versioned, inspectable **Prompt Layers** stored as signed space/topic metadata:

1. **Space Prompt (`space.prompt`):** Community culture, rules, terminology, crystallization guidelines, and moderation norms.
2. **Topic Prompt (`topic.prompt`):** Channel- or board-specific instructions (e.g., *"in `#bugs`, propose crystallizing confirmed root-cause threads into `#known-issues`"*).
3. **Agent Persona Prompt (`agent.prompt`):** The individual agent's role, voice, and tool instructions.
4. **User Interaction Preferences (`user.agent_prefs`):** Per-user preferences for how agents interact with them (e.g., *"keep answers technical"*, *"never auto-ping me"*).

When an Agent Principal reads a room via the event stream or MCP bridge, the Hub/core delivers the composed prompt stack cleanly separated by trust boundary (system/governance prompts strictly demarcated from untrusted user message payloads to resist prompt injection!).

Structural separation reduces prompt injection but does not prevent it: models can still follow instructions that arrive as data. The real boundary is capability scoping. An agent that reads untrusted content SHOULD hold `Propose` rather than direct-execution capabilities, so that an injected instruction can at worst produce a Proposal that a human dismisses (§4). Editing any prompt layer requires its own capability (`UpdateTopicPrompt`), because a writable prompt layer is itself an injection channel. In E2EE spaces, prompt layers are encrypted like any other content (`REQ-CRY-06`).

## 4. Protocol-Native Proposals (Shared by Humans AND Agents!)

Derived from `mux`'s invariant *"views propose; authoring records"*, Passband elevates **Proposals** into a first-class Layer 1 `NodeKind::Proposal` usable by **both humans and agents**:

```rust
pub struct ProposalPayload {
    pub proposal_id: ProposalId,
    pub target_space: SpaceId,
    pub summary: String,                 // Human-readable explanation of why
    pub action: ProposedAction,          // Typed, dry-run-verifiable protocol op
    pub expires_at_ms: Option<i64>,
}

pub enum ProposedAction {
    NameTopic { tops: Vec<NodeId>, slug: String, default_lens: LensKind },
    MoveRun { tops: Vec<NodeId>, dest_topic: TopicId },
    RenameTopic { topic_id: TopicId, slug: String },   // added: the remaining RFC 001 naming ops
    UnnameTopic { topic_id: TopicId },                 // added
    CrystallizeToBoard {
        source_nodes: Vec<NodeId>,
        dest_board: TopicId,
        title: String,
        tags: Vec<String>,
        draft_markdown: String,
    },
    ApplyLabel { target: LabelTarget, code: String, severity: LabelSeverity, reason: String },
    Moderate { target: NodeId, op: ModerationOp, reason: String },
    UpdateTopicPrompt { topic_id: TopicId, new_prompt: String },
}
```

- **Identity:** a Proposal is a Layer 1 node, so its `NodeId` already identifies it. `ProposalId := NodeId` of the Proposal node, and `target_space` MUST equal the node's `space_id` (or is dropped); otherwise the two can disagree.
- **Decisions are signed nodes:** approving or dismissing is itself a signed node, `ProposalDecision { proposal: NodeId, decision: Approve | Dismiss, plan_digest }`, by a principal holding the matching capability. The Hub executes the action atomically with recording the decision and logs both `proposer` and `approver` (`REQ-AGT-04`).
- **Staleness:** a proposal is *graph-stale* when re-running `Preview` (RFC 001 §3.3) at approval time yields a plan whose digest differs from the `plan_digest` the approver was shown.
- **No self-approval:** the author of a Proposal can never approve it (`REQ-AGT-05`). Otherwise, an agent holding both `Propose` and approval rights would have no human in the loop.
- `ModerationOp` is not defined yet (OQ-AGT-2).

### 4.1 Why Proposals Are a Superpower
- **Smooth Autonomy Dial:** A community can grant an agent (or regular human member!) `Capability::Propose` before trusting them with `Capability::Execute`. Any Steward or authorized Admin (human **or** trusted agent!) sees a crisp native diff/preview card and clicks **Approve** or **Dismiss** in one gesture.
- **Automatic vs. Opt-In Crystallization:** A community can configure a room's crystallization policy as:
  - `Disabled` — never propose board crystallization.
  - `ProposeOnQuiet` — when a substantive carved tangent settles, an agent emits a `CrystallizeToBoard` proposal with full commit citations; any participant or admin approves with one click.
  - `AutoCrystallize` — trusted curator agent publishes directly (still reversible and linked back to the raw immutable DAG!).
- **Human-to-Admin Proposals:** Regular users can propose carving a messy tangent, promoting an amazing reply into a board guide, or flagging spam without needing full mod permissions.

## 5. Thin Agent Integration Surface (Reuse, Don't Reinvent!)

To keep Passband's codebase lean while letting anyone connect agents immediately:
1. **Standard Protocol Client SDK (`passband-core`):** Any external agent framework (Hermes, LangGraph, custom scripts) connects as a normal authenticated client over QUIC/WS using its `DeviceCert`.
2. **Official MCP Server Adapter (`passband-mcp`):** Thin wrapper over `passband-core` exposing standard MCP tools (`list_spaces`, `read_topic`, `post_message`, `preview_carve`, `submit_proposal`, `approve_proposal`, `search_space`) and resource subscriptions — pluggable directly into Claude, Codex, Hermes, or any MCP-compatible agent!
3. **Optional "Quick-Prompt Bridge" (`passband-agent-bridge`):** A tiny separate sidecar binary for non-technical community admins where they simply connect their preferred provider, paste a prompt, and pick trigger rules (`@mention`, `on_thread_settle`, `on_report`). Runs strictly as an unprivileged client of the Hub protocol — zero LLM SDK bloat inside `passband-hub`!
   - **Provider credentials:** an API key (Anthropic, OpenAI, or an OpenAI-compatible local endpoint), or an OAuth flow only where the provider offers one for third-party apps.
     - OpenAI offers one: "Sign in with ChatGPT" (plan usage launched at DevDay, September 2026) has an open-source-app flow that lets ChatGPT Plus/Pro users spend their plan on Responses API requests without an API key. That covers "sign in with your ChatGPT/Codex account" for this open-source bridge; check its eligibility terms for self-hosted deployments.
     - Claude has no equivalent: Anthropic's terms prohibit using Claude Free/Pro/Max OAuth tokens in third-party tools (clarified in February 2026), so the bridge must not offer "sign in with Claude".
     - Check each provider's current terms before adding a sign-in flow.

## 6. Conformance Requirements

> r[req-agt-01]
> - **`REQ-AGT-01` Equal capability enforcement:** Hub MUST enforce identical capability checks on human and agent `PrincipalId`s; an agent without `Capability::NameTopic` MUST receive `PermissionDenied` on `Name` while succeeding on `Proposal(NameTopic)` if granted `Capability::Propose`. `PermissionDenied { capability }` is the typed refusal for any operation attempted without the needed capability.

> r[req-agt-02]
> - **`REQ-AGT-02` Proposal idempotency & race safety:** Approving an already-approved, dismissed, expired, or graph-stale `Proposal` MUST fail cleanly with a typed status code and execute zero side effects. The codes are `ProposalRefusal::{AlreadyApproved, AlreadyDismissed, Expired, GraphStale, SelfApproval}`.

> r[req-agt-03]
> - **`REQ-AGT-03` Prompt-injection boundary:** `passband-mcp` and the wire context API MUST return untrusted message content as structured data records separate from governance/space prompt layers — never concatenating raw user text into unescaped system prompt strings.

> r[req-agt-04]
> - **`REQ-AGT-04` Transparent provenance:** Every executed action resulting from a `Proposal` MUST record both `proposer: PrincipalId` and `approver: PrincipalId` in the space event log / modlog.

> r[req-agt-05]
> - **`REQ-AGT-05` No self-approval:** A Proposal's author approving it receives `SelfApproval`, and nothing executes.

> r[req-agt-06]
> - **`REQ-AGT-06` Operator attestation:** An agent identity whose `operator` lacks a valid `OperatorAttestation` (RFC 002 §2.3) is displayed with no operator.

## 7. Open Questions

- **OQ-AGT-1 Capability catalog and grants (blocks M1-09).** `Capability` appears across RFCs (`Propose`, `Execute`, `NameTopic`, `Speak`) but is never defined, and nothing says how capabilities are granted, scoped to a Space or topic, revoked, or stored. `Execute` is also ambiguous next to per-operation capabilities. *Recommendation:* a closed enum of per-operation capabilities, granted through signed role grants scoped to a Space or topic, replacing the blanket `Execute`. A starting set: `Post`, `React`, `NameTopic`, `MoveRun`, `RenameTopic`, `UnnameTopic`, `Crystallize`, `ApplyLabel`, `Moderate`, `UpdateTopicPrompt`, `Propose`, `DecideProposals`, `Speak`, `Video`, `ScreenShare`, `Invite`, `ManageCapabilities`.
- **OQ-AGT-2 Moderation operations.** Define `ModerationOp` (for example hide, redact, lock topic, mute, kick, ban, slow mode) and how it relates to redaction (RFC 001 OQ-DAG-3) and to labels (RFC 004 §3).
