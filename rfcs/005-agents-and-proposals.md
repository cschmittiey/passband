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
    pub capabilities_requested: Vec<Capability>, // strictly ascending, no duplicates
}

pub struct AgentBadge {
    pub label: String,              // 1..=32 bytes, e.g. "Agent"
    pub model_hint: Option<String>, // 1..=64 bytes when present
}

#[repr(u8)]
pub enum RuntimeKind { McpBridge = 0, QuickPrompt = 1, ExternalClient = 2 }
```
Communities control whether agents are allowed per space/topic and which capabilities they hold.

- Canonical bytes, the `metadata_digest` an `OperatorAttestation` signs, and its signer are pinned in RFC 002 §2.5.3 and §2.5.7. `AgentMetadata` lives in the agent's genesis key-log entry, so it cannot change without a new `PrincipalId`.

- This is the canonical shape; RFC 002 §2.3 refers to it as `PrincipalKind::Agent(AgentMetadata)`.
- `operator` is shown only when an `OperatorAttestation` signed by that operator accompanies it (RFC 002 §2.3, `REQ-AGT-06`).

### 2.1 Capability Catalog & Signed Grants (Resolves OQ-AGT-1)
Passband uses a **closed per-operation `Capability` enum** (replacing the ambiguous blanket `Execute` verb) granted identically to human and agent principals via signed `CapabilityGrant` records (signed under `passband:v1:capability-grant` by a principal holding `ManageCapabilities` or a Steward quorum):

```rust
#[repr(u16)]
pub enum Capability {
    Post = 0,
    React = 1,
    NameTopic = 2,
    MoveRun = 3,
    RenameTopic = 4,
    UnnameTopic = 5,
    Crystallize = 6,
    ApplyLabel = 7,
    Moderate = 8,
    UpdatePrompt = 9,       // Scoped to Space (space.prompt) or Topic (topic.prompt)
    Propose = 10,
    DecideProposals = 11,
    Speak = 12,
    Video = 13,
    ScreenShare = 14,
    Invite = 15,
    ManageCapabilities = 16,
}

pub enum CapabilityScope {
    Space(SpaceId),
    Topic(SpaceId, TopicId),
}

pub struct CapabilityGrant {
    pub grant_id: [u8; 32],                  // BLAKE3 of canonical CBOR without grant_id AND signature (RFC 002 §2.5.2)
    pub subject: PrincipalId,                // Human or Agent
    pub scope: CapabilityScope,
    pub capabilities: BTreeSet<Capability>,  // Effective grant set (replaces prior grant for same (subject, scope))
    pub issued_by: PrincipalId,
    pub issuer_device_seq: u32,              // issued_by's certified device that signs this grant
    pub issued_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub signature: Signature,
}
```

- **Bytes and signer:** RFC 002 §2.5.5 pins the array layout, the `grant_id` and signature preimages, and the signer: the `issuer_device_seq` device of `issued_by`. Whether `issued_by` may issue a given grant is policy, evaluated here (M1-09), not in `passband-crypto`.
- **Scoping & presets:** Grants apply to a whole `Space` or a single `Topic` (effective capabilities in a topic = union of active Space-level and Topic-level grants; revoking issues a newer `CapabilityGrant` with the reduced/empty set). Clients SHOULD present ergonomic role presets (`Member`, `Curator`, `Moderator`, `Admin`) that stamp `BTreeSet<Capability>` sets rather than exposing raw permission matrices.
- **Proposal approval pairing (`REQ-AGT-08`):** Approving a `Proposal` for action `X` requires **both** `Capability::DecideProposals` AND the underlying capability required to perform `X` in that scope (for example, approving `NameTopic` requires `DecideProposals` + `NameTopic`; approving `Moderate` requires `DecideProposals` + `Moderate`). A helper granted `DecideProposals` + `NameTopic` can never approve moderation bans or prompt edits.

## 3. Layered Prompt Context

Instead of hardcoding bot behavior in code, communities and users attach versioned, inspectable **Prompt Layers** stored as signed space/topic metadata:

1. **Space Prompt (`space.prompt`):** Community culture, rules, terminology, crystallization guidelines, and moderation norms.
2. **Topic Prompt (`topic.prompt`):** Channel- or board-specific instructions (e.g., *"in `#bugs`, propose crystallizing confirmed root-cause threads into `#known-issues`"*).
3. **Agent Persona Prompt (`agent.prompt`):** The individual agent's role, voice, and tool instructions.
4. **User Interaction Preferences (`user.agent_prefs`):** Per-user preferences for how agents interact with them (e.g., *"keep answers technical"*, *"never auto-ping me"*).

When an Agent Principal reads a room via the event stream or MCP bridge, the Hub/core delivers the composed prompt stack cleanly separated by trust boundary (system/governance prompts strictly demarcated from untrusted user message payloads to resist prompt injection!).

Structural separation reduces prompt injection but does not prevent it: models can still follow instructions that arrive as data. The real boundary is capability scoping. An agent that reads untrusted content SHOULD hold `Propose` rather than direct-execution capabilities, so that an injected instruction can at worst produce a Proposal that a human dismisses (§4). Editing any prompt layer requires `Capability::UpdatePrompt` at the matching scope (§2.1), because a writable prompt layer is itself an injection channel. In E2EE spaces, prompt layers are encrypted like any other content (`REQ-CRY-06`).

## 4. Protocol-Native Proposals (Shared by Humans AND Agents!)

Derived from `mux`'s invariant *"views propose; authoring records"*, Passband elevates **Proposals** into a first-class Layer 1 `NodeKind::Proposal` usable by **both humans and agents**:

```rust
pub struct ProposalPayload {
    pub proposal_id: ProposalId,
    pub target_space: SpaceId,
    pub summary: String,                     // Human-readable explanation of why
    pub action: ProposedAction,              // Typed, dry-run-verifiable protocol op
    pub on_behalf_of: Option<DelegationRef>, // Optional verified delegation (RFC 002 §2.3.1)
    pub expires_at_ms: Option<i64>,
}

pub struct DelegationRef {
    pub cert_id: DelegationId,               // References a verified, non-revoked DelegationCert
    pub delegator: PrincipalId,              // Principal being represented (must match cert.delegator)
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
    KnockToJoin { invite_note: Option<String> },       // Human/agent membership request (RFC 008 §7.1)
    Advisory {                                         // Human-for-human off-protocol proposal (§4.3)
        title: String,
        details_markdown: String,
        assignees: Vec<PrincipalId>,
    },
    Poll {                                             // Non-binding community vote (§4.3)
        question: String,
        options: Vec<String>,
        multi_select: bool,
        allow_change_until_close: bool,
        closes_at_ms: i64,
    },
}
```

- **Identity:** a Proposal is a Layer 1 node, so its `NodeId` already identifies it. `ProposalId := NodeId` of the Proposal node, and `target_space` MUST equal the node's `space_id` (or is dropped); otherwise the two can disagree.
- **Decisions are signed nodes:** approving, dismissing, or recording human enactment is itself a signed node, `ProposalDecision { proposal: NodeId, decision: Approve | Dismiss | Enacted { note: Option<String> }, plan_digest }`, by a principal holding the matching capability (or a designated Steward/assignee for `Advisory`). The Hub executes protocol-level actions atomically with recording the decision and logs `signer`, `on_behalf_of`, and `approver` (`REQ-AGT-04`).
- **Staleness:** a proposal is *graph-stale* when re-running `Preview` (RFC 001 §3.3) at approval time yields a plan whose digest differs from the `plan_digest` the approver was shown.
- **No self-approval:** neither the author (`Node.author`) nor the represented `delegator` (when `on_behalf_of` is set) of a Proposal may approve it (`REQ-AGT-05`). Otherwise, an agent holding both `Propose` and approval rights — or a principal delegating to an agent and then approving their own delegated proposal — would bypass two-party review.
- `ModerationOp` is not defined yet (OQ-AGT-2).

### 4.1 Why Proposals Are a Superpower
- **Smooth Autonomy Dial:** A community can grant an agent (or regular human member!) `Capability::Propose` before trusting them with direct per-operation capabilities (`NameTopic`, `Crystallize`, `Moderate`, etc.). Any Steward or authorized Admin (human **or** trusted agent!) sees a crisp native diff/preview card and clicks **Approve** or **Dismiss** in one gesture.
- **Automatic vs. Opt-In Crystallization:** A community can configure a room's crystallization policy as:
  - `Disabled` — never propose board crystallization.
  - `ProposeOnQuiet` — when a substantive carved tangent settles, an agent emits a `CrystallizeToBoard` proposal with full commit citations; any participant or admin approves with one click.
  - `AutoCrystallize` — trusted curator agent publishes directly (still reversible and linked back to the raw immutable DAG!).
- **Human-to-Admin Proposals:** Regular users can propose carving a messy tangent, promoting an amazing reply into a board guide, or flagging spam without needing full mod permissions.

### 4.2 Delegated Proposals ("On Behalf Of")
A user's agent may submit a `Proposal` on that user's behalf, **and vice versa** (a human operator or teammate may submit a `Proposal` on an agent's behalf, e.g., when manually intervening for an agent's workflow or curating an agent-owned board):

1. **Cryptographic Attribution Stays Honest:** The enclosing DAG `Node.author` and `Node.signature` ALWAYS belong to the actual submitter (`delegate`). `ProposalPayload.on_behalf_of` attaches a `DelegationRef` referencing a valid, unexpired, non-revoked `DelegationCert` (RFC 002 §2.3.1) signed by `delegator` that explicitly covers the `ProposedAction` variant and `target_space`.
2. **Permission & Policy Evaluation:**
   - The Hub verifies `Node.signature` against `Node.author == cert.delegate`, verifies `cert.delegator_signature` against `cert.delegator == on_behalf_of.delegator`, and verifies `cert` is unexpired, unrevoked, and scoped to `target_space` and `action`.
   - Capability checks require that `delegator` holds `Capability::Propose` (and any action-specific proposal capability) in `target_space`, AND that the space policy permits delegated proposals (default: enabled for members; spaces may disable or restrict via `SpacePolicy::delegated_proposals`).
   - Submitting a delegated proposal NEVER grants automatic approval — approval still requires a signed `ProposalDecision` from an independent principal holding the matching capability (`REQ-AGT-05`).
3. **Client UX & Provenance:**
   - Clients MUST render both principals transparently (e.g., `jade (on behalf of @ellie)` or `@ellie (on behalf of curator-agent)`) with a verified delegation indicator — never hiding who actually signed the proposal.
   - Revoking `cert_id` immediately blocks future delegated proposals from `delegate` without invalidating already-committed historical provenance in Layer 1.

### 4.3 Human-Enacted Advisory Proposals & Community Polls (`Vote`)
Proposals are not limited to Hub-automated operations:
- **Advisory Proposals (`ProposedAction::Advisory`):** Any human or agent with `Capability::Propose` can submit an off-protocol proposal for humans to discuss and enact (e.g., *"spin up a second Mirror Hub"*, *"update community art rules"*, *"schedule an event"*). Discussion replies attach directly to the Proposal node in the DAG, and an authorized Steward/assignee closes the loop by signing `ProposalDecision::Enacted { note }` (or `Dismiss`) — creating a verifiable decision trail with zero automated Hub mutation.
- **Non-Binding Polls (`ProposedAction::Poll`) & Temperature-Check Votes (`NodeKind::Vote`):**
  - A `Poll` is a Proposal with zero automated execution whose options are voted on via detached `NodeKind::Vote` annotations (`parents = []`, `target = Some(proposal_id)`, RFC 001 §2.3) so hundreds of ballots never pollute `topic.leaves` or block carves (`REQ-AGT-09`).
  - `NodeKind::Vote` MAY also target any other `Proposal` (`Advisory`, `RenameTopic`, `UpdatePrompt`, etc.) as a non-binding community temperature check visible to decision-makers on the Proposal card.
  - **One principal, one ballot:** Each `PrincipalId` counts at most once per Proposal (if `allow_change_until_close` is true, the latest valid `Vote` with `authored_at_ms <= closes_at_ms` supersedes prior votes; votes after `closes_at_ms` are ignored in the tally).
  - **Honest privacy note:** Because Passband votes are signed by `PrincipalId`, native polls are **verifiable non-secret ballots** (clients MAY mask live tallies until the user votes or until close, but MUST NOT claim cryptographic ballot secrecy; secret-ballot ZK/blind-signature elections are explicitly out of scope for v1).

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

> r[req-agt-04+2]
> - **`REQ-AGT-04` Transparent provenance:** Every executed action resulting from a `Proposal` MUST record `signer: PrincipalId` (`Node.author`), `on_behalf_of: Option<PrincipalId>` (when delegated, plus `cert_id`), and `approver: PrincipalId` in the space event log / modlog.

> r[req-agt-05+2]
> - **`REQ-AGT-05` No self-approval:** A Proposal's author (`Node.author`) or represented `delegator` (when `on_behalf_of` is set) attempting to approve it receives `SelfApproval`, and nothing executes.

> r[req-agt-06]
> - **`REQ-AGT-06` Operator attestation:** An agent identity whose `operator` lacks a valid `OperatorAttestation` (RFC 002 §2.3) is displayed with no operator.

> r[req-agt-07]
> - **`REQ-AGT-07` Bidirectional delegated proposals:** Both human-delegating-to-agent and agent-delegating-to-human `Proposal` submissions MUST succeed when backed by a valid `DelegationCert` (RFC 002 §2.3.1), and MUST be rejected with a typed refusal when the cert is missing, expired, revoked, out-of-scope, or exceeds `delegator`'s capabilities.

> r[req-agt-08]
> - **`REQ-AGT-08` Paired proposal approval authority:** Approving a `Proposal` for action `X` MUST require BOTH `Capability::DecideProposals` and the underlying capability for `X` in the target scope; lacking either returns `PermissionDenied { capability }` with zero side effects.

> r[req-agt-09]
> - **`REQ-AGT-09` Advisory proposals & one-ballot-per-principal polls:** `Advisory` and `Poll` proposals MUST execute zero automated Hub mutations; `Vote` tallies MUST count at most one valid ballot per `PrincipalId` (applying latest-wins only when `allow_change_until_close` is true and rejecting/ignoring votes cast after `closes_at_ms`).

## 7. Open Questions

- **OQ-AGT-1** *(Resolved → §2.1, `REQ-AGT-08`)*: Closed per-operation `Capability` enum (dropping blanket `Execute`) granted via signed `CapabilityGrant` records scoped to Space or Topic, with paired `DecideProposals` + action capability on approval.
- **OQ-AGT-2 Moderation operations.** Define `ModerationOp` (for example hide, redact, lock topic, mute, kick, ban, slow mode) and how it relates to redaction (RFC 001 §2.2/§2.3) and to labels (RFC 004 §3).
