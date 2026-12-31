# RFC 005: Agent-Native Principals, Layered Prompts, and Proposals

- **Status:** Draft (Foundational)
- **License:** Apache-2.0 OR MIT
- **Depends On:** RFC 000, RFC 001, RFC 002
- **Proposed amendment (§8):** §8 is a draft for review under issue #80, not a rule. It is written in lowercase obligation words on purpose — RFC 000 §7 makes only all-capital keywords normative — and it deliberately adds no `REQ-*` id and no `r[...]` marker, so `tracey` does not treat any of it as a rule and no code may cite it yet. §4 and §6 stand as written until this amendment is accepted; §8.2 names every sentence it would replace, and §8.13 is the list of questions an owner has to answer before any of it is normative.

## 1. Philosophy: Citizens, Not Fragile Bot Frameworks

Discord bots require bespoke slash-command plumbing, intent flags, brittle webhook glue, and separate permission silos. Passband treats AI agents as **first-class cryptographic principals** on the exact same protocol as humans:
- An agent can be a quiet lurker, a helpful participant, a thread curator, a board crystallizer, a moderator, or a full space admin — governed by the exact same capability system as human accounts.
- We do **NOT** reinvent an LLM runtime or multi-provider billing platform inside `passband-hub`. Instead, Passband provides a **clean, minimal protocol surface + standard MCP / OpenAI / Anthropic / OAuth bridge** so users can plug in their existing Claude, Codex/OpenAI, local Ollama/vLLM, or stateful personal agent (e.g. Hermes) in seconds.

**Design rationale (informative).** A first-class identity makes an agent accountable for its own actions. It does not entitle the agent to an audience. Consider a quiet room: a requested summary with links back to the speakers helps a returning member; generating chatter to make the room look busy misrepresents the community. A signature identifies the signing principal. It cannot establish whether someone used a writing assistant before signing.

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
- **Scoping & presets:** Grants apply to a whole `Space` or a single `Topic` (effective capabilities in a topic = union of active Space-level and Topic-level grants; revoking issues a newer `CapabilityGrant` with the reduced/empty set). A reply names no topic, so Hubs and clients judge a `Message`, `Post` or `Crystallize` node in the home topic its parents share (RFC 001 §3.2) at that position in the stream. A root, or a reply whose parents span topics, needs the Space-level grant. Clients SHOULD present ergonomic role presets (`Member`, `Curator`, `Moderator`, `Admin`) that stamp `BTreeSet<Capability>` sets rather than exposing raw permission matrices.
- **Proposal approval pairing (`REQ-AGT-08`):** Approving a `Proposal` for action `X` requires **both** `Capability::DecideProposals` AND the underlying capability required to perform `X` in that scope (for example, approving `NameTopic` requires `DecideProposals` + `NameTopic`; approving `Moderate` requires `DecideProposals` + `Moderate`). A helper granted `DecideProposals` + `NameTopic` can never approve moderation bans or prompt edits.

### 2.2 When a Capability Is Judged (Admission Position, Not the Signer's Clock)

A signer chooses `authored_at_ms`; a Hub chooses when it admits the frame. A capability must therefore be judged at one clock both sides agree on. RFC 005 §8.8 states that for grants, delegation expiry, revocation and decisions the Hub judges at **its admission time**, never at the signer's timestamp, so a lapsed grant cannot be revived by backdating. This section states the matching rule for the client, because a client that judged the same frame at `authored_at_ms` could refuse a frame the Hub accepted and stop syncing the whole Space.

> r[req-agt-10]
> - **`REQ-AGT-10` Admission-position capability judgement:** A Hub MUST judge a capability, delegation expiry, revocation and decision at its admission time (§8.8). A client MUST judge a frame that carries a Hub stream position by the grants in force **at that position** — the `CapabilityGrant` records sequenced at or before it, reduced per `(subject, scope)` to the newest by `(issued_at_ms, grant_id)` — not by the frame's `authored_at_ms`. A frame with no stream position (a legacy seq-less frontier reply, a cursorless archive) keeps the signer-timestamp window as its only evidence.

- **Why position and not `authored_at_ms`.** `dag_nodes.seq` / `space_events.seq` (RFC 003 §2.3) is the Hub's durable admission order in one `(space, epoch)` stream, and a client already replays that stream in order. The grants in force at a position are exactly what the Hub checked when it admitted the frame at that position, for a first grant, a renewal or a reduction alike: a message dated before its author's first grant, or before a renewal that still carries the capability, is admitted by both sides; a message whose author's grant was reduced at an earlier position is refused by both. Backdating cannot revive a revoked or reduced grant because the newer grant is a later record in the same stream.
- **Expiry, which the client cannot see from the Hub's clock.** A client does not observe when the Hub received a message, so it cannot re-evaluate `expires_at_ms` against `hub_now_ms`. It uses the one bound RFC 001 §2.5 rule 5 already gives it: every admitted frame has `authored_at_ms <= hub_now_ms + MAX_FUTURE_SKEW_MS`. A grant is live at the Hub while `at_ms < expires_at_ms` (the Hub and Core both treat expiry as exclusive), so the latest admission it can cover is `E - 1`. The latest authored time such an admission can explain is therefore `E - 1 + MAX_FUTURE_SKEW_MS`. A frame dated at or after `E + MAX_FUTURE_SKEW_MS` cannot have been admitted while the grant was live and MUST be refused; a frame dated at or before `E - 1 + MAX_FUTURE_SKEW_MS` is judged at its position. The residual window is the skew constant, not the whole history; a frame admitted after `E` but dated inside `[E, E + skew]` is the Hub's refusal to make, and the Hub already refuses it at `now_ms` (the client accepts it at its position if it arrives, since the Hub would not have sent it).
- **One unacceptable frame.** A client MUST NOT accept a frame its rules refuse, and MUST NOT skip one and advance the cursor past it: RFC 002 §2.5.4 and RFC 001 §2.5 make the stream a sequence of verified frames, and the batch commits or rolls back as one savepoint (`REQ-SYN-02`). What it MUST do is fail with a typed error naming the capability and the stream position that refused it (for example `holds no Post ... at stream position 12`), so an operator sees which frame wedged the sync. With this rule the Hub and the client reach the same answer for a positioned mirror of what the Hub accepted, so that error is a divergence signal, not the ordinary result of a renewal.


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

- **Identity:** a Proposal is a Layer 1 node, so its verified envelope `NodeId` is its sole identity (`ProposalId := NodeId` of the Proposal node). `ProposalPayload` deliberately carries **no** `proposal_id` field, because `payload_digest` is part of the `NodeId` preimage (RFC 001 §2.1) and embedding the ID inside its own hash input is circular. Producers construct, hash, and sign the payload normally, and both producers and Hub proposal admission derive `ProposalId` from the verified envelope `NodeId` (#60). `target_space` MUST equal the node's `space_id` (or is refused at admission); otherwise the two could disagree.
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
- **OQ-AGT-3 … OQ-AGT-14** *(proposed, not resolved)*: the seven questions from issue #80 plus the follow-ups this section found while drafting — `Preview` on the wire, prompt records, ballot grace, staleness versus being behind, quorum, advisory self-dealing, the refusal split, timestamp equality, `NameTopic`'s missing id, prompt replication, admission position, and where the grace lives. Each is a decision this section drafts an answer for and an owner has to accept, change or reject; see §8.13.

## 8. Proposed Amendment: Shared Signing and Ballot Contract (for review, issue #80)

> **Status of this section: proposal only.** Nothing here is a rule. This section assigns no `REQ-*` id, adds no `r[...]` marker and no wire tag, so `tracey` does not count it and no code may cite it. Obligation words appear in lowercase throughout for exactly that reason: RFC 000 §7 makes only all-capital keywords normative, and this section does not claim that status. §8.2 lists every existing sentence this section would replace. §8.13 lists what an owner still has to decide.

### 8.0 The problem this section solves

Two independent clients must agree on two things before a shared Hub can be used by more than one of them:

1. **What the approver approved.** §4 requires a `plan_digest` and never defines how to compute one. The only definition in existence is `passband_hub::proposals::dry_run`, and the doc comment on its domain constant says as much. A second implementation would either copy that function line for line or drift, and the drift would surface as `GraphStale` on a plan nobody changed — the reader would believe the graph moved when in fact the digest was computed differently.
2. **What a ballot means.** Who counts, when the count stops moving, and what a "support" is on a proposal that is not a poll. Today those are three separate implicit answers in one Hub binary.

The rest of this section answers the seven questions in issue #80 in a fixed order. Each answer separates three things that are easy to confuse:

- **Current Hub behaviour** — what `passband-hub` does today. This is a description, not a rule. It is here so a reviewer can see the delta, and it is not an endorsement.
- **Interop requirement** — what two implementations must agree on for a shared space to work at all. These are the parts that cannot be left to policy.
- **Proposed decision** — a product and security choice this section drafts. Some are clean; several are marked open, and §8.13 collects the ones an owner must settle.

### 8.1 What is actually shared, and what is not

A proposal, its decision and its ballots are already Layer 1 nodes (RFC 005 §4), so their bytes and identities are shared by construction. What is not shared is everything derived from them:

- the digest an approver is shown and signs;
- the mapping from proposal state to a refusal code;
- which principal's key authorises an execution;
- the shape of a prompt-layer record;
- the ballot tally, its close condition and its ordering.

Those five are the interop surface. Everything else in this section is product policy layered on top.

### 8.2 Sentences this section would replace

If adopted, this section would replace or extend exactly these statements, and no others:

- §3, "communities and users attach versioned, inspectable **Prompt Layers** stored as signed space/topic metadata" — replaced by the record in §8.6, which pins what "signed" means (or the sentence retreats to "authorised metadata").
- §4, "The Hub executes protocol-level actions atomically with recording the decision" — replaced by §8.5, which names the signer.
- §4, "a proposal is *graph-stale* when re-running `Preview` … yields a plan whose digest differs from the `plan_digest` the approver was shown" — kept in meaning, extended by the pinned preimage in §8.3.
- §4.3, "the latest valid `Vote` with `authored_at_ms <= closes_at_ms` supersedes prior votes" — that sentence blends two rules. The change policy it implies is superseded by §8.7 (first ballot stands unless a `Poll` opts in), and the close test by §8.8.
- `REQ-AGT-02`'s profile of five refusal codes — extended by the sixth code in §8.4 (which is a wire change and therefore not made here).
- `REQ-AGT-09`'s one-ballot-per-principal wording — kept, and extended by §8.7 for the non-`Poll` case.

Nothing in §2.1, §4.2, §5 or the capability model changes. In particular this section does not reopen `REQ-AGT-05` (no self-approval) or `REQ-AGT-08` (paired capability).

### 8.3 Question 1 — pin `plan_digest`

#### Current Hub behaviour

`passband_hub::proposals::dry_run` composes:

```text
BLAKE3( "passband:v1:hub-plan-digest" || canonical_cbor(action) || <effect bytes> )
```

The effect bytes are an unframed concatenation, and their order and count differ per action:

| action | effect bytes, in hash order |
| --- | --- |
| `NameTopic` | `canonical_cbor(plan.home)`, `canonical_cbor(plan.run_root)`, then `canonical_cbor(node)` for each node in `plan.nodes` |
| `MoveRun` | one byte: whether the source topic still exists after the move, then the `NameTopic` carve block |
| `RenameTopic` | `canonical_cbor(current_slug)` — the slug the topic holds at dry-run time |
| `UnnameTopic` | for each topic whose `origins` changed: `canonical_cbor(topic_id)`, `canonical_cbor(after.origins)`; then for each changed `merge_homes` entry: `canonical_cbor(node)`, `canonical_cbor(parent)` |
| `UpdateTopicPrompt`, `CrystallizeToBoard` | nothing beyond an existence check |
| `Advisory`, `Poll`, every other variant | nothing |

Two consequences follow, and both are the reason this needs pinning rather than documenting. First, the domain string is implementation-branded (`hub-plan-digest`), so the value is by construction not a protocol value. Second, the effect is a bare concatenation and not a single CBOR value, so the bytes do not say where they end or how many items they hold; a reader recovers the structure only by re-deriving its own view of the effect. That makes the preimage impossible to version and easy to misread.

#### Interop requirement

Any two implementations must produce the same 32 bytes from the same `(action, plan)` pair, and an approver must be able to compute those bytes **without asking a Hub**. That second half is the part that is genuinely required: a client that must ask the Hub is not verifying anything.

#### Proposed decision

Pin a versioned preimage:

```text
plan_digest = BLAKE3( "passband:v1:plan-digest" || canonical_cbor( [1, action, effect] ) )
```

- `[1, action, effect]` is a three-element CBOR array. `1` is the digest version. A second version is a new tag number, not a changed field order, and a verifier rejects a version it does not know rather than guessing.
- `action` is the `ProposedAction` exactly as it appears in the signed `ProposalPayload`. It is already reproducible from the proposal node, so the digest is bound to the proposal identity as well as to the plan.
- `effect` is a single value per action, listed in §8.3.1. It carries only graph facts the approval outcome depends on. Nothing about the approver, the clock, the device or the Hub enters the digest — an approval signed at one address must verify at another.
- The `hub-plan-digest` domain is retired with the implementation that used it. The Rust constant stays until the Hub changes; this section does not edit it (that is #78's card).

#### 8.3.1 Effect encodings

`carve` below means the three-element array `[home, run_root, [node…]]`, with `nodes` in the order `CarvePlan.nodes` yields (a `BTreeSet<NodeId>`, so ascending by bytes). Topic ids are 16-byte UUIDv7 byte strings; node ids are 32-byte strings.

| action | `effect` | why that is the whole effect |
| --- | --- | --- |
| `NameTopic { tops, slug, default_lens }` | `[0, carve]` | the carve plus the new topic is the entire mutation; `slug` and `default_lens` are in `action`. **The new topic's own id is not bound** — `ProposedAction::NameTopic` has no `topic_id` field, because the actor picks it when applying (see below) |
| `MoveRun { tops, dest_topic }` | `[1, carve, source_survives]` | `dest_topic` is in `action`; `source_survives` is the RFC 001 §3.3 rule that a carved source which loses its last node is consumed, and it flips the outcome from "relocate" to "relocate and delete" |
| `RenameTopic { topic_id, slug }` | `[2, current_slug]` | only the slug changes, so only the slug's value at preview time can make the plan stale |
| `UnnameTopic { topic_id }` | `[3, [[run_root, destination_topic]…]]` | one entry per run leaving the dissolved topic, ascending by `run_root`; this is exactly RFC 001 §3.3's "one destination per run" |
| `CrystallizeToBoard { source_nodes, … }` | `[4, [node…]]` | the source set as given, in `action` order, so a cite list that lost a node is stale |
| `ApplyLabel`, `Moderate` | `[5, …]` / `[6, …]` | shape deferred: both depend on `ModerationOp` (`OQ-AGT-2`), which is still undefined, so the payload after the tag is not pinned here |
| `UpdateTopicPrompt { topic_id, new_prompt }` | `[7]` | no *prompt* facts are reachable: a client's store holds no prompt text and no prompt version, so there is nothing an approver could compute, and two approvals of the same text on the same topic share this digest. That does **not** make the proposal non-staleable — `dry_run` still runs a topic existence check, and `decide` reports its refusal as `GraphStale`; see the note below |
| `KnockToJoin` | `[8]` | no graph facts |
| `Advisory` | `[9]` | no graph facts, so it can never be stale |
| `Poll` | `[10]` | no graph facts, so it can never be stale |

The leading number is the action's own `ProposedAction` tag (`passband-proto`'s `ProposedActionKind`). Reusing it rather than minting a second enumeration is deliberate: a reader can decode the effect without a lookup table, and a new action cannot acquire an effect tag that disagrees with its wire tag. These numbers are not wire tags themselves — nothing here is added to `passband-proto` — and a future `ProposedAction` variant gets the same treatment for free.

`carve` is always the plan the action would apply, never the post-action state: `home` is the source topic, `run_root` and `nodes` are what travels. So the digest is a function of `(action, plan)` and of nothing else.

Two entries in that table are honest gaps rather than complete effects, and both need to be read as gaps:

- **`NameTopic` does not bind the new topic's id.** `ProposedAction::NameTopic` is `{ tops, slug, default_lens }`; the id is chosen by the acting device when it signs the `SignedNamingOp` (`passband_dag::name(space, tops, slug, lens, ctx, topic_id)` takes it as an argument), so it is not in the proposal at all. The digest therefore binds *what is carved* and *under which slug* but not *which id the new topic receives*. Two approvals of one proposal that designate different `topic_id`s produce the same digest. §8.5's field-for-field equality check does not close this either, because it has nothing to compare against. The options are to add `topic_id` to the action (a wire change to `passband-proto`, so not this card), or to accept it and say so — and accepting it is defensible only if the reader understands what it costs: the approver is signing "carve this run out under this slug", not "…into this id". Because `SignedNamingOp::validate` requires the id to be UUIDv7 and `name` refuses an id another topic already holds (`space.topics.contains_key(&topic_id)`, `passband-dag/src/ops.rs:291`; the neighbouring `ensure_slug_free` refuses a duplicate *slug*, and `insert` is a node insert with no topic argument), the landing id is at least constrained to a fresh topic; it is not attacker-chosen among existing ones. This section records the gap and recommends adding the field (OQ-AGT-11), rather than claiming coverage it does not have.
- **`UpdateTopicPrompt` has no computable *prompt* effect, but that is not the same as having no staleness rule.** The action carries `new_prompt` but no base version, and nothing a client can reach carries one: `passband-core`'s store has no prompt table and no prompt text at all (`grep -c prompt` over `ffi.rs` and `lib.rs` is zero), no frame carries prompt text or a version, and the Hub's `PromptBook` is in-memory and constructed only in tests. So an approver cannot compute a prompt-sharing digest, which means the effect cannot be anything but the bare tag `[7]`, and two approvals of the same text on the same topic share one digest. What follows is narrower than an earlier draft of this section claimed. The digest is *not* blind to the text being written: `new_prompt` is part of `action`, and `action` is in the preimage, so two different texts on the same topic give different digests (§8.3.2 I's inputs with only the text changed: `256995072c4841fd…` for text A versus `4e580035283e334e…` for text B). What the digest does not bind is the **base state** — the prompt the edit replaces. A proposal to write text `X` digests identically whether the topic currently holds `P` or `Q`, which is exactly what §8.3.2's I and J show: identical action bytes, identical effect `[7]`, identical digest, two different world states. So the digest is not the staleness test for this action — but staleness is **not** eliminated. `dry_run` still runs a topic existence check for this variant:

  ```text
  proposals/mod.rs:827   ProposedAction::UpdateTopicPrompt { topic_id, .. } => {
  proposals/mod.rs:828       topic_exists(graph, *topic_id)?;
  proposals/mod.rs:829       None
  proposals/mod.rs:863   fn topic_exists(graph: &SpaceState, topic_id: TopicId) -> Result<(), RefusalCode> {
  proposals/mod.rs:867       Err(RefusalCode::UnknownTopic { topic_id })
  ```

  and `decide` turns *any* `dry_run` error into a refusal, because the `closes` branch maps it that way:

  ```text
  proposals/mod.rs:434   dry_run(targets.graph, action).map_err(|_| refusal(ProposalRefusal::GraphStale))?;
  ```

  A topic can leave the graph between proposal and approval through ordinary traffic — `move_run` consumes an emptied non-top-level source (`passband-dag/src/ops.rs:337`) and `unname` dissolves one (`ops.rs:484`) — so an `Approve` on a prompt proposal whose `topic_id` was unnamed in the meantime returns `GraphStale` today. A client therefore has to replicate **topic existence** to predict whether its approval will be refused; §8.3's current-behaviour table says exactly this (line 291: "`UpdateTopicPrompt`, `CrystallizeToBoard` | nothing beyond an existence check"), and this note is the elaboration of it. Approving a prompt proposal is a statement about who may edit the text plus that the topic exists, not about what the text currently is. Binding the *base* prompt — the version an edit replaces — depends on §8.6 Option A, which is where a version first exists — but note the ordering: Option A's record does *not* by itself give approvers a usable preimage, because an approver would still need the record for `topic_id` from its own replicated state. Making prompt edits stale against the base text is therefore a follow-up that depends on §8.6 resolving to A *and* on prompt records reaching clients (OQ-AGT-4 and OQ-AGT-12). This section does not pretend the dependency is already satisfied.

#### 8.3.2 Concrete examples

Every byte string and digest below was produced by `passband-proto`'s own `canonical_cbor` and `blake3` while this proposal was written, not by hand arithmetic. They are worked examples for review, not golden vectors: the change that makes this normative must add them to `passband-proto/testdata/` with `r[verify req-...]` coverage, and until then no test in the tree asserts them.

```text
plan_digest = BLAKE3( "passband:v1:plan-digest" || canonical_cbor( [1, action, effect] ) )
```

Common inputs: topic `H` = `0192f3a45b6c7d8e9f0123456789abcd`, destination `DEST` = `0192f3a45b6c7d8e9f01aaaaaaaabbbb`, nodes `N1` = `11…11`, `N2` = `22…22`, `N3` = `33…33` (32 bytes each).

**A. `RenameTopic` from the topic's current slug `lounge` to `lobby`.**

```text
action    8302500192f3a45b6c7d8e9f0123456789abcd656c6f626279
effect    8202666c6f756e6765
digest    ab55192fc012c0e6bdf6bd2e8b6f973a53031e3a12feafc1490e639513f58961
```

**B. The same action after a third party renamed the topic to `salon` between preview and approval. The action bytes are identical; the effect and the digest are not. This is a genuine `GraphStale`.**

```text
action    8302500192f3a45b6c7d8e9f0123456789abcd656c6f626279
effect    82026573616c6f6e
digest    e2cdeeff5e7f20041ebc8be0ba8ad1186f54290dc5a81a2cf75ecf115b842f62
```

**C. `MoveRun` of the run `[N1, N2]` out of `H` into `DEST`, where `H` also holds other traffic, so the source topic survives.**

```text
action    83018158201111111111111111111111111111111111111111111111111111111111111111500192f3a45b6c7d8e9f01aaaaaaaabbbb
effect    830183500192f3a45b6c7d8e9f0123456789abcd58201111111111111111111111111111111111111111111111111111111111111111825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222f5
digest    af7c36296d7e72251253a88360fe4893ef4b83d4802f740792f95add08956b41
```

**D. The same move once `H` holds only that run. The move would consume `H`, so the last effect byte flips from `f5` to `f4` and the digest changes with it.**

```text
action    83018158201111111111111111111111111111111111111111111111111111111111111111500192f3a45b6c7d8e9f01aaaaaaaabbbb
effect    830183500192f3a45b6c7d8e9f0123456789abcd58201111111111111111111111111111111111111111111111111111111111111111825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222f4
digest    7c1dcd24c1ad7e77f53c3a24eaf663258bde3525c46f7d339504d49993805efd
```

**E. `NameTopic` carving `[N1, N2]` out of `H` as `nix-flake-debug` with the `Stream` lens.**

```text
action    840081582011111111111111111111111111111111111111111111111111111111111111116f6e69782d666c616b652d64656275678100
effect    820083500192f3a45b6c7d8e9f0123456789abcd58201111111111111111111111111111111111111111111111111111111111111111825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222
digest    55f39eed7629a3a328fa89aae33b99608a62c6b615d0014a246d42e5c3751e6d
```

**F. The same carve after one more reply joined the run, so the plan grew to `[N1, N2, N3]`. Same action, different digest, correctly stale.**

```text
action    840081582011111111111111111111111111111111111111111111111111111111111111116f6e69782d666c616b652d64656275678100
effect    820083500192f3a45b6c7d8e9f0123456789abcd5820111111111111111111111111111111111111111111111111111111111111111183582011111111111111111111111111111111111111111111111111111111111111115820222222222222222222222222222222222222222222222222222222222222222258203333333333333333333333333333333333333333333333333333333333333333
digest    8ce673d4a98324dcf66cb95fabc96b5d1ee3d4835e9098b870bce04743655c56
```

**G. `UnnameTopic` on `H`, where both of its runs land back in `DEST`.**

```text
action    8203500192f3a45b6c7d8e9f0123456789abcd
effect    8203828258201111111111111111111111111111111111111111111111111111111111111111500192f3a45b6c7d8e9f01aaaaaaaabbbb8258202222222222222222222222222222222222222222222222222222222222222222500192f3a45b6c7d8e9f01aaaaaaaabbbb
digest    3b8b856d3d8e8239f75770d5a3008791c48c4689b303e99ca15e41b2935a396a
```

**H. The same `UnnameTopic` once a third run `N3` would return to `H` instead of following `N1` and `N2` to `DEST`. The approver now approves a different placement list.**

```text
action    8203500192f3a45b6c7d8e9f0123456789abcd
effect    8203838258201111111111111111111111111111111111111111111111111111111111111111500192f3a45b6c7d8e9f01aaaaaaaabbbb8258202222222222222222222222222222222222222222222222222222222222222222500192f3a45b6c7d8e9f01aaaaaaaabbbb8258203333333333333333333333333333333333333333333333333333333333333333500192f3a45b6c7d8e9f0123456789abcd
digest    611aa5113b93cf5bef95be0ca3417d1b3aef37e7d140ec96bb54c0ea11de4ffb
```

**I. `UpdateTopicPrompt` on `H`. The effect is the bare tag, because a client holds no prompt text and no prompt version, so there is no prompt fact to encode.**

```text
action    8307500192f3a45b6c7d8e9f0123456789abcd783c696e2023627567732c2070726f706f7365206372797374616c6c697a696e6720636f6e6669726d656420726f6f742d63617573652074687265616473
effect    8107
digest    256995072c4841fd7edf9f5e21b8f89aa58d80aaf3f060c3885dfd5afd527287
```

**J. The same proposal after the topic's prompt was edited in between — identical bytes, identical digest.** The effect is the bare tag in both cases, because a client holds no prompt text and no prompt version. An approver is approving *authority to change the text*, plus that the topic exists — not the text's current value. This is the one pair in this section that the *digest* does not catch: the two plans are indistinguishable to a verifier, and it is why §8.3.1 records the gap rather than claiming the effect is complete. It is not a pair the staleness rule ignores outright — `dry_run` still refuses `UnknownTopic` for this action and `decide` reports `GraphStale` — but the difference being exercised here is one the digest is blind to.

```text
action    8307500192f3a45b6c7d8e9f0123456789abcd783c696e2023627567732c2070726f706f7365206372797374616c6c697a696e6720636f6e6669726d656420726f6f742d63617573652074687265616473
effect    8107
digest    256995072c4841fd7edf9f5e21b8f89aa58d80aaf3f060c3885dfd5afd527287
```

**K. `Advisory`. The effect is the bare tag, which is why an advisory can never be stale.**

```text
action    8409781b7370696e2075702061207365636f6e64204d6972726f7220487562737365652023383020666f722064657461696c7380
effect    8109
digest    52de7809d205b1047c2142471734ef91cc93875d1accdc707bf3a89613934307
```

**L. `Poll`. The same.**

```text
action    860a68736869702069743f8267736869702069746477616974f4f51b000001a27adc7d00
effect    810a
digest    32a9a6aa87b2c75ae6a55d6715c1d528496e6396ff09542df30a151b5b5fac7a
```

**M. `CrystallizeToBoard`, whose effect is the source set the approver was shown.**

```text
action    8604825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222500192f3a45b6c7d8e9f01aaaaaaaabbbb78194e697820666c616b6520646562756767696e67206e6f74657381636e6978656472616674
effect    8204825820111111111111111111111111111111111111111111111111111111111111111158202222222222222222222222222222222222222222222222222222222222222222
digest    2a608fdf29a926da46191d218058b73255d1b32172d051b4a5fc139729914942
```

The pairs that matter are the ones where the action is identical and only the effect moves: A versus B, C versus D, E versus F, G versus H. Those are the cases a stale plan must catch, and each one is a real change in what the approval would do. A reply landing in a renamed topic moves neither A nor B, which is the property that makes the digest usable: it tracks the plan, not the room's traffic. I versus J is the exception, and is included on purpose: it is a pair the digest *cannot* separate today, because a prompt proposal has no computable prompt effect (§8.3.1). Colliding digests there are not a licence to skip the existence check, though: the refusal for a topic that left the graph still fires, it just does not come from the digest.

#### 8.3.3 Where a client gets the plan

There is no `Preview` frame in `passband-proto::Frame` and no Hub route returns `dry_run`; the Hub's `dry_run` is a Rust function only. The local half already exists, though: `passband-core` exposes `preview_carve` and `carve_closure` over UniFFI, and both run the same pure solver as `Preview` (RFC 001 §3.3, RFC 001 §3.6). So an approver computes the plan and the digest from its own store today, without a new frame.

That is the only design that keeps the Hub from being trusted, but it has a cost worth naming: **a client can only approve a plan it can compute, so it must hold the graph facts the action touches.**

Three consequences, all of them product decisions rather than accidents:

- A thin client that has not synced the affected topic cannot compute a digest, so it cannot approve. It must sync first. This is the same rule RFC 001 §3.6 already imposes on Mirrors, applied to approvers.
- A client whose view is *ahead* of the Hub's produces a digest the Hub cannot match. The Hub re-runs the plan at admission and refuses `GraphStale`, which is the honest answer: the approver approved a future the Hub does not have.
- A client whose view is *behind* the Hub's also refuses, for the mirrored reason. The refusal is the same code, so a user-visible explanation has to distinguish "your graph moved" from "you have not caught up yet" — which needs a field the refusal does not carry today (§8.13, OQ-AGT-6).

Whether to add a `Preview` frame (so a thin client can approve without a full local graph) is **open**: it would make approval possible on a 1 Mbps link with a cold cache, but it would also make the Hub's computation the thing an approver signs, which weakens the verification story in §8.3's interop requirement. This section recommends against it for v1 and in favour of requiring the local graph.

### 8.4 Question 2 — `AlreadyEnacted`

#### Current Hub behaviour

`ProposalEngine::decide` maps both `Approved` and `Enacted` to `ProposalRefusal::AlreadyApproved`:

```rust
ProposalStatus::Approved | ProposalStatus::Enacted => {
    return Err(refusal(ProposalRefusal::AlreadyApproved));
}
```

`ProposalRefusal` is `AlreadyApproved = 0, AlreadyDismissed = 1, Expired = 2, GraphStale = 3, SelfApproval = 4`. There is no fifth value for "already enacted", and no frame in `passband-proto` carries a proposal's status: it lives in the Hub's in-memory `ProposalRecord` and comes back only in `ProposalOutcome`, which is produced by the decision that already succeeded. So a second decision is the only way a client learns anything, and what it learns is a falsehood.

#### Interop requirement

A client rendering an Advisory must be able to tell "a human already enacted this" from "an approver already approved this". They are different states with different UI (an advisory has no approval; it is closed by enactment). Today the refusal code cannot express the difference, and nothing else on the wire can either.

#### Proposed decision

Add a sixth code, `AlreadyEnacted`, and reserve it for a decision on a proposal whose status is already `Enacted`. The sub-decisions:

- **Which decision gets it.** A second `Enacted`, an `Approve` or a `Dismiss` against an `Enacted` proposal should all return `AlreadyEnacted`, because in each case the true statement is "this is already closed by enactment", not "this was approved" or "this was dismissed".
- **Wire change, therefore not here.** Adding the variant changes `ProposalRefusal`'s discriminants on the wire. This section does not do it. It records the requirement so the change gets its own card, its own golden vectors and its own `passband-core` `FfiRefusal::Proposal` mapping check.
- **Open: split versus parameterise.** `AlreadyApproved` plus `AlreadyEnacted` is a two-value split, but note that both mean "terminal". An alternative is one `AlreadyDecided { status }` carrying the status. That is a payload shape change and therefore a larger wire change; this section recommends the split because it keeps every `ProposalRefusal` variant payload-free, which is what lets `passband-core` flatten it to a `u8`.

There is a second, subtler problem the code alone does not fix: the order of the checks decides which code a caller actually sees. `decide` runs `require_authority` and then the no-self-approval rule **before** the status match, so:

- a principal without `DecideProposals` asking about a closed proposal gets `PermissionDenied`, not `AlreadyApproved`;
- the proposal's own author, if they do hold the paired capabilities, gets `SelfApproval` rather than `AlreadyApproved` when they retry their own dead proposal.

A UI cannot therefore ask "is this closed?" by attempting a decision, because the answer depends on who is asking. That needs a status read that is not a decision, which is **open** and belongs with the preview question in §8.3.3.

### 8.5 Question 3 — who signs execution

#### Current Hub behaviour

The Hub holds no signing key for any member. `ProposalEngine::decide` therefore requires the **approver** to supply the execution record: a `SignedNamingOp` whose `actor == approver`, whose `proposal_ref == Some(proposal_id)`, and whose `op` equals the proposed action exactly (`apply_naming` then replays it). The device must be authorised at the naming op's own `authored_at_ms`. Nothing else is accepted, and `ExecutionUnavailable` refuses approval outright for the actions the Hub cannot carry out yet.

RFC 005 §4 says only "The Hub executes protocol-level actions atomically with recording the decision", which reads as though the Hub is the actor. It never is, and it cannot be.

#### Interop requirement

Two things must be pinned or two clients will disagree about what a valid approval looks like:

- the signer of the execution record (the approver, not the Hub, not the proposal author);
- whether the execution record is required to be *equal* to the proposed action, or merely *equivalent* to it. Equality is the only rule that cannot be gamed: a newer `SignedNamingOp` for the same action with a different `topic_id` would change where the carve lands while still "matching the proposal". **This argument does not hold for `NameTopic` as the type stands**, and the section says so below rather than leaving the claim in place.

#### Proposed decision

Replace §4's sentence with: *the approver signs the execution record; the Hub holds no key and applies the operation only when it names the proposal and equals the proposed action field for field, atomically with the decision node and its log row.* Concretely, in one transaction:

1. the decision node (`NodeKind::ProposalDecision`) with the digest the approver checked against;
2. the approver's `SignedNamingOp` with `proposal_ref` set;
3. its Layer 2 refs (topics, origins, leaves, `merge_homes`, move ledger);
4. the modlog row carrying `signer`, `on_behalf_of`, `approver`, `decision` and `plan_digest`.

`UpdateTopicPrompt` takes no naming op (the Hub applies it into the prompt book); `Advisory` and `Poll` take none and execute nothing.

**Where "field for field" is not yet enforceable.** The rule above is written as if the proposal and the execution record carry the same fields. They do not, for one action: `ProposedAction::NameTopic` is `{ tops, slug, default_lens }` while `NamingOpKind::Name` is `{ topic_id, tops, slug, default_lens }`. The Hub's `check_execution` matches the three shared fields (`tops`, `slug`, `default_lens` — `tops == t && slug == s && default_lens == l`, `proposals/mod.rs:594-607`) and its `NamingOpKind::Name { .. }` pattern lets `topic_id` through unchecked, so today an execution record that lands the carve in a *different* fresh topic than the approver intended still passes. That is the exact failure the paragraph above describes, in the one action the paragraph claims to have closed. The fix is a field on the action (OQ-AGT-11), not a stricter comparison in the Hub — there is nothing to compare until the proposal names the id. Until then, the honest reading of the equality rule is: **equal on every field the proposal carries**, which for `NameTopic` excludes the landing id.

One point is settled by §8.3 and needs no decision: the equivalence rules cannot be loosened without reopening the digest, because the digest pins the action's fields. Two things remain open:

- **Open: quorum versus single approver.** Today one principal with paired `DecideProposals` + action capability is enough. A steward quorum is a different record (`GovernanceApproval`, RFC 002 §4) and is not consulted here. Whether an approval may require M-of-N approvers, and if so whether each of them signs a decision node or one aggregate record, is unresolved. This section does not assume a quorum.
- **Open: execution date versus decision date.** The naming op carries its own `authored_at_ms`, checked against device validity at that time. If the two nodes are dated differently, a device could be valid for one and not the other. This section recommends requiring the two timestamps to be equal when the naming op is admitted through a decision, and leaving the general case alone.

### 8.6 Question 4 — a wire record for prompt layers

#### Current Hub behaviour

`PromptBook` keeps `PromptRecord { layer, version, text, set_by, set_at_ms, proposal }` in memory, and `PromptBook::new` returns `EncryptedSpace` rather than build one for an `E2eePrivate` space. Nothing about it is signed, nothing about it is on the wire, and there is no way for a client to verify that the text an agent was given is the text a moderator authorised. The Hub's own documentation says so: §3 calls the layers "signed space/topic metadata" and pins no record.

#### Interop requirement

If §3 keeps the word "signed", a record must exist and be verifiable by a client that does not trust the Hub. If §3 retreats to "authorised", no record is needed, but the honest description becomes: in a non-E2EE space a prompt layer is Hub-held plaintext with an audit row, and in an E2EE space there are no prompt layers at all, because `PromptBook` refuses to exist for one. That second half is the cost — an agent invited into an encrypted room would receive no community rules or topic instructions at all, which is a product decision nobody has made explicitly.

So one of two things has to happen, and this is the sharpest open question in the section:

- **Option A (proposed):** define a signed prompt-layer record, and make the Hub a verifier rather than an authority for it. Sketch:

  ```text
  PromptLayerRecord = [ space_id, layer, version, previous_digest, text, set_by, device_seq,
                        set_at_ms, proposal_ref, signature ]
  layer             = [0]                      ; space.prompt
                    / [1, topic_id]            ; topic.prompt
                    / [2, principal]           ; agent.prompt
                    / [3, principal]           ; user.agent_prefs
  previous_digest   = bstr(32) / null          ; the prior version's record digest
  set_at_ms         = i64
  proposal_ref      = bstr(32) / null          ; the approved UpdateTopicPrompt, when there is one
  ```

  Signed by `set_by`'s certified device under its own context string, with the record digest computed the RFC 002 §2.5.2 way (signature and any embedded id removed). `previous_digest` makes the versions a hash chain per layer, so a client can detect a Hub that reordered or dropped a version instead of trusting the version counter. In an E2EE space the record travels inside the ciphertext stream, which is what `REQ-CRY-06` already requires.

- **Option B:** drop "signed" from §3, keep the Hub's `PromptBook`, and state plainly that a prompt layer is not independently verifiable. Cheaper, but it means an agent's governance text is exactly as trustworthy as the Hub operator — and §3's whole injection argument rests on that text being a trust boundary the client can see.

This section proposes A and flags it as needing an owner decision, because A costs a new `SignedRecord` variant (tag unassigned here — assigning one would be a wire-tag change, which is out of scope for this card) plus a decision about what a client does when the chain breaks.

Two smaller points, both proposed:

- `version` is redundant with the chain and should be documented as a display hint, never as the ordering authority. Ordering comes from `previous_digest`.
- For `UpdateTopicPrompt` the record should be signed by the same principal as the decision. `PromptBook::set_from_proposal` already stores the approver as `set_by`, so this is what the Hub does today — but for a `set()` call made directly, `set_by` is merely whoever holds `UpdatePrompt`, and a record can then attribute a change to someone who never saw the proposal. Making the two coincide for proposal-driven updates is the recommendation; two signatures for one authorised change invites exactly the mismatch the record exists to catch.

### 8.7 Question 5 — temperature-check ballots on a non-`Poll` proposal

#### Current Hub behaviour

`VotePayload` is `{ choices: Vec<u16>, abstain: bool }`, and it is the same type for a poll and for a temperature check. `tally_votes` then:

- for a `Poll`, validates `choices` against `options`, `multi_select`, and rejects a choice list that is empty, repeated, out of range, longer than one on a single-select poll, or present alongside `abstain`;
- for anything else, requires `choices` to be **empty** and counts every non-abstaining ballot as `support`, with `per_option` empty;
- applies no change policy, because there is no field for one: **the first valid ballot from a principal stands**, and later ones are counted as invalidated.

That is a defensible set of answers, but none of them is written down anywhere a client can read, and one of them is a real trap: a temperature check has no `closes_at_ms`, so `closed` is always false and the tally is a moving snapshot with no defined end.

#### Interop requirement

- What a `choices` value means when there are no options. Today: it means nothing, and a ballot carrying one is silently dropped from `support` but still admitted as a node. Two clients could disagree about whether that ballot "counted".
- Whether a temperature check ever closes.
- What "the first ballot stands" is measured against — signed time or admission order — because the two differ for an offline voter (§8.8).

#### Proposed decision

- `choices` must be empty for any target that is not a `Poll`. This should be a decode-time or admission-time rule, not a tally-time one, so a malformed ballot is refused at the door rather than silently ignored later. (Today it is tally-time only; the node is admitted and then discarded, which means it appears in every client's DAG forever as a vote that counted for nothing.)
- `abstain = true` is the only other legal ballot. A non-`Poll` ballot therefore has exactly two meanings, support or abstain, and that is the entire vocabulary. No severity, no score, no integer weight — an integer weight on a signed ballot is a Sybil amplifier.
- A temperature check's tally is a **snapshot** and is labelled as one. It has no `closed` transition of its own, because it has no close time. It stops changing when the proposal it targets reaches a terminal status, and until then a client must render it as "current count", never as a result.
- First-valid-ballot-stands stays, and is measured against the **signed total order** `(authored_at_ms, node_id)` — the same order §8.8 settles on, and the order the Hub already implements (`tally_votes` sorts by `(at_ms, node)`). An earlier draft of this section said "admission order"; that was wrong on two counts, and §8.8 explains why.
- **Open:** whether a temperature check should instead honour `allow_change_until_close`. It cannot today, because the flag lives on `Poll` and not on `VotePayload`. Adding it to `VotePayload` is a wire change, so this section does not propose it; it records that the asymmetry exists and that a client cannot express "let people change their mind" about a non-poll.

### 8.8 Question 6 — close, and whose clock decides

This is the question with the largest offline cost, so it gets a worked example.

#### Current Hub behaviour

- **Ballots** are judged by the voter's signed `authored_at_ms`: `closes_at_ms` is compared to that, and a ballot dated after close is invalidated. `closed` flips when `now_ms > closes_at_ms`.
- **Grants, delegation expiry and revocation, and decisions** are judged at `now_ms`, the Hub's admission time, never at the signer's timestamp, precisely so a lapsed grant cannot be revived by backdating.

So the same binary uses two different clocks for two kinds of record from the same principal.

#### The offline trade-off, stated plainly

A signed timestamp is chosen by the signer. That is fine when the stakes are "did this ballot arrive before the bell" and unacceptable when the stakes are "is this grant still live". A ballot is in the first category: the worst a backdater achieves is voting in a poll that already closed, on a record that is permanently visible with its date on it. A grant is in the second, which is why it is judged at admission.

Judging ballots at admission instead would be *stricter*, but it would silently disenfranchise exactly the voters the architecture is built for: someone on a 1 Mbps link, offline for two days, whose ballot is signed at hour 3 of a 72-hour poll and admitted at hour 80. Under admission-time judging that vote does not count, and no rule in the RFC says so.

#### Three candidate rules, the same ten ballots from nine principals

Poll: `closes_at_ms = 1797357600000` (`2026-12-15T18:00:00Z`), three options, single-select, no change policy. Proposed grace: 24 h.

| principal | signed | admitted | ballot | outcome under each rule |
| --- | --- | --- | --- | --- |
| ana | close−180 min | close−170 min | `[0]` | counts under all three |
| ana (again) | close−30 min | close−20 min | `[1]` | superseded under all three (first stands) |
| bo | close−1 min | close+5 h | `[1]` | counts under signed and grace; dropped under admitted |
| cy | close−1 min | close+30 h | `[0]` | counts under signed only (past grace) |
| dee | close+1 ms | close+1 ms | `[1]` | invalid under all three (after close) |
| eli | close exactly | close exactly | `[1]` | counts under all three (close is inclusive) |
| fay | close−10 min | close−9 min | abstain | abstains under all three |
| gus | close−10 min | close−9 min | `[0,1]` | malformed under all three (single-select) |
| hal | close−10 min | close−9 min | `[3]` | malformed under all three (out of range) |
| ivy | close−10 min | close+23 h 59 min | `[2]` | counts under signed and grace; dropped under admitted |

Ten ballots, nine principals: `ana` votes twice, and exactly one of her ballots counts under every rule.

Resulting tallies:

| rule | counted | support | abstain | invalidated | per-option |
| --- | --- | --- | --- | --- | --- |
| signed time only | ana, bo, cy, eli, fay, ivy | 5 | 1 | ana×1, dee, gus, hal | `[2, 2, 1]` |
| signed time + 24 h grace | ana, bo, eli, fay, ivy | 4 | 1 | ana×1, cy, dee, gus, hal | `[1, 2, 1]` |
| admission time only | ana, eli, fay | 2 | 1 | ana×1, bo, cy, dee, gus, hal, ivy | `[1, 1, 0]` |

The middle rule changes the outcome from `[2, 2, 1]` to `[1, 2, 1]` — option 1 goes from tied to winning. That is the size of the decision.

The `admitted` column is illustrative, not verifiable by a reader of this RFC: as the next subsection says, admission position is Hub-local today, so two clients could fill that column differently for `bo`, `cy` and `ivy` and reach different finals. The arithmetic is sound; the input is not yet shared. That is precisely what makes this question a wire decision rather than a formatting one.

#### Proposed decision

- A ballot counts when **both** hold: its signed `authored_at_ms <= closes_at_ms`, and it was admitted at or before `closes_at_ms + ballot_grace`. The first half is the signer's clock; the second half is the Hub's, and it needs a per-record admission position **delivered to and stored by clients**, which no frame and no client table carries today (see the next bullet).
- **Admission position is not currently available to a client, and the previous draft of this section was wrong to claim it was shared.** What actually exists: `dag_nodes.seq` is durable and monotonic **per space** on the Active Hub, assigned under a per-space single-writer lock (RFC 003 §3.2, *Concurrency & Serialization* — `rfcs/003-hubs-sync-and-mirrors.md:79`), with `UNIQUE (space_id, seq)` — so for one epoch it is a genuine total order that every Mirror *could* agree on. What is missing is the delivery and the storage of it: `seq` is **not carried in `Node`** (`{ version, space_id, parents, author, device_seq, authored_at_ms, kind, target, payload_digest, payload_len, client_nonce, signature }` — `device_seq` is the author's own counter, unrelated), no frame returns it per record (`FrontierReply` gives `missing_from_client: Vec<NodeId>` in stream order plus `current: StreamCursor`, and live `Node` frames give nothing), so a client can only infer position from the order it happened to receive frames; `passband-core`'s `nodes` table has no position column at all, only a per-space `sync_cursors` high-water mark; and `epoch` is re-minted on failover (RFC 003 §2.2), so positions restart and a `HealPush`ed ballot is assigned a *new* position under the new epoch. Two clients that reach the same leaves by different paths — live delta, frontier diff, `HealPush` — can therefore hold the same ballots in different inferred orders, and both are legitimately "replicating the same stream". So the grace rule as stated is a **proposal that depends on a wire change**, and it is priced accordingly below (OQ-AGT-5, OQ-AGT-13).
- Because of that, the grace half is only implementable in one of two ways, and this section states both rather than assuming one: **(a)** carry an admission position on the wire (a new field on the node envelope, or a Hub-signed admission receipt), which makes the rule portable and makes every Mirror agree; or **(b)** define "admitted" as *the first time the ballot appears in the receiving client's own applied stream*, which needs no wire change but is per-client, so two clients can render different final tallies for the same poll. **(a)** is recommended and **(b)** is the fallback that costs agreement. Neither is in this card.
- `ballot_grace_ms` is a **space-policy value, not a constant**, and its default is 24 h. A space that wants strictness sets it to zero; a space with satellite members sets it higher. **There is no field for it anywhere today**: `SpacePolicy` is a Hub-local `struct` in `passband-hub::proposals` with one boolean (`delegated_proposals`), and `GovernancePayload` carries `visibility`, `steward_threshold`, `stewards`, `active_hubs`, `mirror_hubs`, `forked_from` — no policy map. Putting `ballot_grace_ms` on the governance record is therefore a **new signed-record field**, which is a wire change and is not made here. This is one of the two places in §8.10 where the wire-impact column previously said "none" and was wrong; the other is the admission position above.
- A client that predates the field must **refuse to tally a poll with a grace policy it does not understand**, rather than assume a grace of zero. Assuming zero silently disenfranchises exactly the offline voters the rule exists for, and it does so invisibly.
- A poll has three phases rather than today's boolean: `accepting` until `closes_at_ms`, `provisional` between close and close plus grace, and `final` after. A tally taken in the first two phases is non-final and must say so, so a UI cannot present `[1, 2, 1]` as a result while `bo`'s ballot is still in flight. `VoteTally::closed` is a single `bool` today and would need to become this three-value state — another additive change, in the Hub's own type rather than the wire.
- Within a principal, ordering is the **signed total order** `(authored_at_ms, node_id)`. That is what `tally_votes` already does (`ordered.sort_by_key(|b| (b.at_ms, b.node))`), so this half is a description of shipped behaviour being pinned, not a change. An earlier draft said "admission order", which contradicted both the code and the fact that admission position is Hub-local.
- Close is inclusive: a ballot signed exactly at `closes_at_ms` counts; one millisecond later does not.
- Nothing changes for grants, delegation expiry or decisions: they stay at admission time, for the reason in §8.8's second paragraph. This section explicitly does *not* unify the two clocks, and says why rather than leaving the difference to be discovered. Note the asymmetry this leaves: ballots are ordered by the signer's clock but gated by the Hub's.

**Open:** the grace value itself (24 h is a default, not a decision), and whether a space may have a per-poll override on top of the space policy. This section recommends space policy only, because a per-poll knob is a knob an author can use to shorten the window on a poll that is going their way.

### 8.9 Question 7 — the Advisory lifecycle

#### Current Hub behaviour

- `Approve` on an `Advisory` is refused (`DecisionNotApplicable`), because an advisory has nothing to approve.
- `Enacted { note }` on anything that is not an `Advisory` is refused, for the same reason.
- Only a steward or one of the proposal's `assignees` may close an advisory (`NotStewardOrAssignee`).
- `Enacted` and `Dismiss` are the only closes; both are terminal.
- The staleness check runs for every close that is not a `Dismiss`, so `Enacted` must also carry the digest — which for an advisory is the constant from §8.3.2 K.

#### Interop requirement

- Who may close, and whether that is a capability or a role. Today it is a role: stewards plus per-proposal assignees, neither of which is a `Capability`.
- Whether closing an advisory is a decision that can go stale.

#### Proposed decision

- Confirm the Hub's shape: an advisory closes only through `Enacted` or `Dismiss`, only by a steward or an assignee, and `Approve` is never valid on one. This is the one question in the seven where the current behaviour is right as it stands; the work is writing it down and closing the self-dealing gap below.
- **Proposed change:** exempt `Enacted` from the staleness check. An enactment records what humans did outside the protocol; there is no plan for it to be stale against, and the digest it currently has to carry is a constant that proves nothing. Keep the `plan_digest` field populated (the wire struct has no optional there) but stop *checking* it for `Enacted`. `Dismiss` is already exempt.
- Advisory close does not depend on ballots. A temperature check on an advisory informs the humans who close it and never gates them. This should be said explicitly, because "polls bind nothing" is easy to assume and hard to find written down.
- **Open:** whether a non-assignee steward can close an advisory whose assignees are all inactive, and whether an assignee can close one they were assigned by a proposal they authored. Today both are permitted. The second is a self-dealing hole: an author who assigns themselves can close their own advisory with `Enacted`, which `REQ-AGT-05`'s intent would forbid for `Approve`. This section recommends extending the self-approval rule to `Enacted` and flags it as a security decision, not a tidiness one.

### 8.10 Compatibility

| change | wire impact | who breaks |
| --- | --- | --- |
| `plan_digest` preimage (§8.3) | none — it is a digest, computed on both sides | every client that took a digest from a Hub's dry run. The value has never been pinned and no released client persists one, and `passband-core` has no proposal FFI at all yet (`enqueue_*` covers messages, annotations, reactions, edits and redactions only), so nothing in the tree stores a digest today. This is a hard cutover that is cheap exactly once — before an approval UI ships — and expensive afterwards. Note that two effects in §8.3.1 are incomplete (§8.3.1's gap note): `NameTopic`'s landing id and `UpdateTopicPrompt`'s absent prompt state — the second is a gap in what the digest covers, not a licence to skip the existence check. Adopting this preimage does not fix those; it only stops them being invisible. |
| `AlreadyEnacted` (§8.4) | new `ProposalRefusal` value | a client that switches on the five codes exhaustively. `passband-core` flattens it to a `u8`, so the Swift/Kotlin surface needs no change beyond the mapping. |
| execution signer (§8.5) | none — it pins behaviour that already exists | nobody, unless a client assumed the Hub signs, which it cannot. The `NameTopic` id gap is a `passband-proto` change only if OQ-AGT-11 is accepted; otherwise it is a documented hole and no client breaks. |
| prompt record (§8.6) | new `SignedRecord` variant, tag unassigned | additive; a client that ignores the variant keeps working and loses verification, which is the status quo. |
| temperature-check ballots (§8.7) | none for `choices` (it is a decode rule), one for `allow_change_until_close` if adopted | a client that sends `choices` on a non-poll starts being refused at admission instead of being silently ignored. That is the intended break. |
| close rule (§8.8) | **two changes, both deferred**: deliver and store a per-record admission position, and add `ballot_grace_ms` to the signed governance record | a client that renders a tally as final at close: under this rule the answer keeps moving for up to the grace period. A client that does not know the field must **refuse to tally** rather than default the grace to zero. `VoteTally::closed` becoming a three-phase state is a Hub-type change, not a wire change. |
| advisory lifecycle (§8.9) | none | a client that pre-checks staleness for `Enacted` locally would refuse a close the Hub now accepts; the local check is advisory anyway. |
| `ProposalPayload` drops `proposal_id` (#60) | CBOR array arity 6 → 5; `node-proposal.hex` golden vector regenerated (pre-release wire fix under `Draft` RFCs, same precedent as `2c30798`) | any decoder holding old 6-element `ProposalPayload` bytes fails `expect_array(5)`. No released client stores or constructs proposals yet (`passband-core` has no proposal FFI), and the old 6-element shape was unconstructible because `ProposalId` was inside its own `payload_digest` preimage. `PROTOCOL_VERSION` stays `1`. |

The previous draft of this table said the close rule had no wire impact. It has two: an admission position (durable on the Hub, but carried in no frame and stored in no client column) and `ballot_grace_ms` (which has no home — `SpacePolicy` is Hub-local and `GovernancePayload` carries no policy map). Both are additive and both are explicitly deferred, but a table that called them "none" would have let a second implementer build against a rule the wire cannot express.

Nothing in this section changes an existing tag, field order or discriminant. The four additions it names (`ProposalRefusal`, `SignedRecord`, an admission position, and `ballot_grace_ms` on the governance record) are all additive and all explicitly deferred to their own changes. Every one of them is out of scope for this card, which edits no Rust and no wire type.

### 8.11 Offline trade-offs, collected

The section's choices trade different things, and it is worth seeing them side by side:

- **Digest computed locally** buys verification and costs a full local graph. A cold thin client cannot approve until it syncs. Recommended, and the alternative (a `Preview` frame) is open in §8.13.
- **Ballot close at signed time *and* admitted within grace** buys offline voters their vote and costs a final tally that is not known at close. The room sees a number that is still moving for up to a day. Recommended, with the state made visible rather than hidden — and priced honestly: it needs an admission position that no frame carries today, so until that lands the rule is either unportable or per-client (§8.8).
- **Prompt record as a hash chain** buys a client the ability to detect a dropped or reordered version. It costs a second signature path and one more failure mode (a broken chain) that clients have to render.
- **Single approver, no quorum** buys simplicity and costs the ability to require two people. Open.
- **Refusing `choices` on a non-poll at admission** buys an unambiguous ballot and costs a client that was sending them a hard error instead of a silent no-op.
- **Leaving `NameTopic`'s landing id unbound** buys no wire change to `passband-proto` and costs a real guarantee: an approver cannot tell two executions of the same approval apart when they land in different fresh topics (§8.3.1, §8.5). Listed here rather than buried because it is one of the two places (§8.3.1's gap note) where this section's completeness claim was false.
- **Leaving `UpdateTopicPrompt`'s *base* text out of the digest** buys a digest an approver can actually compute and costs the digest any binding to the prompt being replaced. The text an edit *writes* is hashed — different texts on the same topic give different digests (`256995072c4841fd…` versus `4e580035283e334e…` on §8.3.2 I's inputs) — but nothing in the preimage says what the topic currently holds, so the same proposal stays verifiable after the text changed underneath it (§8.3.2 I vs J: identical action bytes, identical digest, two different world states). It does **not** cost the staleness rule entirely — `dry_run` still refuses `UnknownTopic` and `decide` reports `GraphStale`, so a prompt approval whose topic was consumed or unnamed in the meantime is still refused — but a client must replicate topic existence to predict that, since the digest cannot say it. This is the second of the two gaps in §8.3.1, and it is a consequence of there being no prompt state on the wire, not a design preference.

### 8.12 What this section deliberately does not do

- It does not assign a wire tag, change a field order, or add a variant to any type in `passband-proto`.
- It does not edit `passband-hub`, including the `PLAN_DIGEST_DOMAIN` constant, `dry_run`, `ProposalEngine` or `PromptBook`. Wiring the governance engine into the live write path is #78's card and stays there.
- It does not claim any of this is already implemented, and it adds no `r[impl …]` or `r[verify …]` annotation anywhere.
- It does not resolve `OQ-AGT-2` (`ModerationOp`), which two of the effect encodings depend on, or the RFC 002 questions in #69 and #83.

### 8.13 What an owner still has to decide

Each of these is a real fork, listed with the recommendation this section makes so the decision is accept-or-change rather than start-from-blank.

- **OQ-AGT-3 — `Preview` on the wire?** Recommended: no for v1; approvers compute the plan locally. Accepting costs a cold thin client the ability to approve.
- **OQ-AGT-4 — prompt records: signed record or Hub-held text?** Recommended: signed record with a `previous_digest` chain (Option A, §8.6). Accepting the other option means deleting "signed" from §3.
- **OQ-AGT-5 — ballot grace.** Recommended: space policy, default 24 h, no per-poll override. The numbers in §8.8 are the consequence of picking 24 h.
- **OQ-AGT-6 — distinguishing staleness from being behind.** Both refuse `GraphStale` today. Adding a field or a code is a wire change; not adding one means a user cannot be told which happened.
- **OQ-AGT-7 — quorum approvals.** Recommended: keep single-approver for v1 and leave `GovernanceApproval` out of it.
- **OQ-AGT-8 — advisory self-dealing.** Recommended: extend the no-self-approval rule to `Enacted`, so an author cannot close their own advisory. This is the only item here that closes a hole rather than settling a preference.
- **OQ-AGT-9 — `AlreadyApproved` versus `AlreadyEnacted`.** Recommended: add the sixth payload-free code (§8.4). Alternative is one parameterised code, which is a larger wire change.
- **OQ-AGT-10 — same timestamp for decision and execution.** Recommended: require equality when a naming op is admitted through a decision.
- **OQ-AGT-11 — does `NameTopic` gain a `topic_id`?** Recommended: **yes**, add the field to `ProposedAction::NameTopic` so the digest and the execution check bind the landing topic. Accepting the other option (leave the type alone) means §8.5 cannot claim field-for-field equality for carves, and an approver's approval does not name the topic it creates. Either way this is a `passband-proto` change and belongs to its own card, not this one.
- **OQ-AGT-12 — do prompt records reach clients at all?** Option A's signed record (§8.6) only helps an approver if a client can *read* the current record for a topic from its own replicated state. Today no store table, frame or FFI call carries prompt text or a version, so even under Option A the `UpdateTopicPrompt` effect stays the bare tag until a prompt record is replicated to clients. Recommended: yes, replicate the record and add a read path, and only then can the *base* version enter the preimage — the ordering matters, because a version an approver cannot obtain is not a staleness check. Note what this does and does not buy: prompt proposals are already refused as `GraphStale` when their topic is gone, so what is missing today is not refusal but any binding to the prompt the edit replaces: the digest covers the text being written, not the text it overwrites.
- **OQ-AGT-13 — how is a ballot's admission position represented?** Recommended: (a), deliver the Active Hub's durable `seq` (or an equivalent position) to clients and store it, so Mirrors agree within an epoch. Accepting (b) instead means "admitted before close + grace" is evaluated per client and two clients may show different final tallies for the same poll. Zero-choice option: drop the grace half entirely and judge at signed time only, which is the status quo and disenfranchises nobody who signed in time but leaves late-arriving ballots counted — that is what the ten-ballot example measures. Note that whichever is chosen must say what happens across an epoch change, where positions restart.
- **OQ-AGT-14 — where does `ballot_grace_ms` live?** Recommended: a field on the signed governance record, defaulted and explicit, with clients that do not know it refusing to tally. Alternative: a Hub-local `SpacePolicy` field, which is cheaper but means a client cannot tell what grace a poll was tallied under and two Hubs in one space can disagree.

