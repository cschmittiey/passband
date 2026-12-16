import CryptoKit
import Foundation

// MARK: - Capabilities (RFC 005 §2.1)

/// One `Capability` discriminant, as RFC 005 §2.1's closed enum defines it.
///
/// The raw values are the wire values (`passband_proto::Capability`), so a
/// capability that reaches the app as `FfiRefusal.permissionDenied(capability:)`
/// can be named instead of numbered. The set is closed on purpose: RFC 005 §2.1
/// replaced the old blanket `Execute` verb with one per operation, and a
/// proposal's approval is paired against a *specific* one (`REQ-AGT-08`).
enum GovernanceCapability: UInt16, CaseIterable, Identifiable {
    case post = 0
    case react
    case nameTopic
    case moveRun
    case renameTopic
    case unnameTopic
    case crystallize
    case applyLabel
    case moderate
    case updatePrompt
    case propose
    case decideProposals
    case speak
    case video
    case screenShare
    case invite
    case manageCapabilities

    var id: UInt16 { rawValue }

    /// The capability a person would recognise, in the words the app uses.
    var title: String {
        switch self {
        case .post: "Send messages"
        case .react: "React"
        case .nameTopic: "Start a topic"
        case .moveRun: "Move messages between topics"
        case .renameTopic: "Rename a topic"
        case .unnameTopic: "Dissolve a topic"
        case .crystallize: "Publish to the board"
        case .applyLabel: "Apply labels"
        case .moderate: "Moderate"
        case .updatePrompt: "Edit a room's instructions"
        case .propose: "Propose changes"
        case .decideProposals: "Decide proposals"
        case .speak: "Speak"
        case .video: "Share video"
        case .screenShare: "Share your screen"
        case .invite: "Invite people"
        case .manageCapabilities: "Manage permissions"
        }
    }

    init?(wire: UInt16) {
        self.init(rawValue: wire)
    }
}

// MARK: - Authority (REQ-AGT-08, REQ-AGT-05)

/// What the person reading a proposal may do about it.
///
/// RFC 005 §2.1 (`REQ-AGT-08`) is a pairing rule, not a single check: approving
/// an action needs **both** `DecideProposals` and the capability for the action
/// itself. Keeping the two apart here — rather than one `canApprove` flag — is
/// what lets the card say *which* half is missing, which is the difference
/// between a dead button and a sentence someone can act on.
///
/// The action's own capability is not stored here: it comes from the card's
/// `ProposalAction` (`ProposalCard.actionCapability`), which is total over the
/// enum. A card therefore cannot claim a paired approval while naming no action
/// capability, and there is no `nil` that could be read as "allowed".
struct ProposalAuthority: Equatable {
    /// Whether this person holds `DecideProposals` in the target scope.
    var canDecide: Bool
    /// Whether this person holds the capability the proposal's action needs.
    var holdsAction: Bool

    /// Nothing known: the honest default when no grant has reached this device.
    static let none = ProposalAuthority(canDecide: false, holdsAction: false)

    /// For an action that changes nothing on the hub, which needs only the
    /// right to decide (an `Advisory`; RFC 005 §4.3).
    static func deciding(_ canDecide: Bool) -> ProposalAuthority {
        ProposalAuthority(canDecide: canDecide, holdsAction: true)
    }
}

/// Who signed a proposal, and who they say they are acting for.
///
/// RFC 005 §4.2 keeps the two facts separate on purpose: `Node.author` and the
/// signature always belong to the submitter, and a delegation is an extra claim
/// that only counts when a `DelegationCert` verifies. So a delegation this
/// device cannot check is *not* discarded — losing it would hide that the
/// proposal claims to act for someone — but it is never shown as "on behalf of".
struct ProposalAuthorship: Equatable {
    /// The 32-byte `Node.author`.
    let signer: Data
    let signerName: String
    /// Whether this proposal delegates, and on what evidence.
    ///
    /// `on_behalf_of` is payload data (RFC 005 §4.2). A proposal whose
    /// payload could not be read must not be treated as plain.
    let delegation: Delegation

    enum Delegation: Equatable {
        /// Known not to delegate: the payload was read and named no delegator.
        case none
        /// A delegation backed by a verified, unrevoked certificate.
        case verified(Delegator)
        /// A claimed delegation this device could not verify. Rendered as a
        /// claim, never as provenance, and it grants nothing.
        case unverified(Delegator)
        /// The payload is missing or could not be decoded.
        case unreadable
    }

    struct Delegator: Equatable {
        let principal: Data
        let name: String
    }

    init(signer: Data, signerName: String, delegation: Delegation) {
        self.signer = signer
        self.signerName = signerName
        self.delegation = delegation
    }

    /// A delegation backed by a verified, unrevoked certificate.
    var onBehalfOf: Delegator? {
        if case let .verified(delegator) = delegation { return delegator }
        return nil
    }

    /// A claimed delegation this device could not verify.
    var unverifiedClaim: Delegator? {
        if case let .unverified(delegator) = delegation { return delegator }
        return nil
    }

    /// The delegation clause on a card, as one fact.
    ///
    /// Lives here rather than in the view so the rule is testable where it
    /// matters — a test can ask what a card *says* about a projection, instead of
    /// only asserting that the model's optional is nil and hoping the view agrees.
    /// Only `.none` may say "no delegation", and only a verified certificate may
    /// say the delegation verified.
    var delegationFact: String {
        switch delegation {
        case .none: return "no delegation"
        case .verified: return "delegation verified"
        case .unverified: return "delegation unverified"
        case .unreadable: return "delegation not readable on this device"
        }
    }

    /// Name the signer, and the represented principal only if verified.
    ///
    /// RFC 005 §4.2 requires both principals be rendered transparently, and
    /// never the delegate hidden behind the delegator.
    var line: String {
        guard let onBehalfOf else { return signerName }
        return "\(signerName) (on behalf of \(onBehalfOf.name))"
    }

    /// The principals that may not approve this proposal (`REQ-AGT-05`): the
    /// author, and the delegator it represents.
    func selfApprovalPrincipals() -> Set<Data> {
        var principals: Set<Data> = [signer]
        if let onBehalfOf { principals.insert(onBehalfOf.principal) }
        return principals
    }
}

// MARK: - What a proposal asks for

/// The actions RFC 005 §4 enumerates, in the app's terms.
///
/// Carrying `tops` (not only a count) is deliberate: a preview of a carve needs
/// the exact starting rows, so the app can ask `passband-core`'s solver the same
/// question `Name` would. A count could not be previewed, only described.
enum ProposalAction: Equatable {
    case nameTopic(slug: String, tops: [Data])
    case moveRun(tops: [Data], destination: String)
    case renameTopic(topic: String)
    case unnameTopic(topic: String)
    case crystallize(board: String, nodes: Int, title: String)
    case applyLabel(code: String)
    case moderate(reason: String)
    case updatePrompt(topic: String)
    case knockToJoin

    /// The capability paired with `DecideProposals` for this action
    /// (`REQ-AGT-08`). Every arm is named; a new protocol action has to land
    /// here before it can be approved, which is the point.
    var capability: GovernanceCapability {
        switch self {
        case .nameTopic: .nameTopic
        case .moveRun: .moveRun
        case .renameTopic: .renameTopic
        case .unnameTopic: .unnameTopic
        case .crystallize: .crystallize
        case .applyLabel: .applyLabel
        case .moderate: .moderate
        case .updatePrompt: .updatePrompt
        case .knockToJoin: .invite
        }
    }

    /// The action's kind, as a short label. The card's header uses this so the
    /// header and the "would do" line are two different sentences rather than the
    /// same one printed twice.
    var kindLabel: String {
        switch self {
        case let .nameTopic(slug, _): "A new topic · #\(slug)"
        case let .moveRun(_, destination): "Move messages · #\(destination)"
        case let .renameTopic(topic): "Rename · #\(topic)"
        case let .unnameTopic(topic): "Dissolve · #\(topic)"
        case let .crystallize(board, _, title): "Publish “\(title)” · #\(board)"
        case let .applyLabel(code): "Apply the label “\(code)”"
        case .moderate: "Moderation"
        case let .updatePrompt(topic): "Change #\(topic)'s instructions"
        case .knockToJoin: "Let someone join"
        }
    }

    /// What approving it would do, in one line.
    ///
    /// A carve proposal names *starting points*, not a total: core takes each
    /// whole run below them (RFC 001 §3.4), so the count here is the number of
    /// messages named and the preview reports what would move. Saying "starting
    /// messages" keeps those two counts from reading as a contradiction.
    var summary: String {
        switch self {
        case let .nameTopic(slug, tops):
            "Start #\(slug) from \(Self.startingPoints(tops.count))"
        case let .moveRun(tops, destination):
            "Move \(Self.startingPoints(tops.count)) into #\(destination)"
        case let .renameTopic(topic): "Rename #\(topic)"
        case let .unnameTopic(topic): "Dissolve #\(topic)"
        case let .crystallize(board, nodes, title):
            "Publish “\(title)” to #\(board) from \(nodes) message\(nodes == 1 ? "" : "s")"
        case let .applyLabel(code): "Label a message “\(code)”"
        case let .moderate(reason): "Moderate: \(reason)"
        case let .updatePrompt(topic): "Change #\(topic)'s instructions"
        case .knockToJoin: "Let someone join"
        }
    }

    /// The rows a preview must run over, for the actions this build can preview.
    ///
    /// `moveRun` is deliberately absent. `preview_carve` answers "what would this
    /// carve take", which is the whole question for `Name` — but it is not the
    /// whole question for `Move`: the Hub's dry run calls `move_run` with the
    /// destination and folds *whether the source topic survives* into the digest
    /// (`crates/passband-hub/src/proposals/mod.rs:856-864`). This build's FFI has
    /// no read-only move solver (only `apply_naming_op`, which mutates), so a
    /// preview here could only answer half the question. Recording that half as a
    /// plan is how a card ends up approving a Move into a topic that no longer
    /// exists — so `Move` offers no Preview at all and says why.
    var previewableTops: [Data]? {
        switch self {
        case let .nameTopic(_, tops): tops
        default: nil
        }
    }

    /// Why this action has no plan to preview, or `nil` when it has one.
    ///
    /// Per action, because "no preview" is four different facts: `Move` needs a
    /// solver this build does not have, `Rename` structurally cannot change what
    /// a topic holds, and the rest are actions whose plan this app has no surface
    /// for at all. One sentence for all of them would be true for none.
    var planOmissionReason: String? {
        switch self {
        case .nameTopic:
            return nil
        case .moveRun:
            return "Checking a move needs a dry run that says where the messages would land and "
                + "whether the topic they leave would be left empty, and this build has no way to "
                + "ask that. Previewing only the messages would leave the move itself unchecked, "
                + "so there is no plan here to approve."
        case .renameTopic:
            return "A rename cannot change what a topic holds, so there is no plan to preview: "
                + "only the name changes."
        case .unnameTopic:
            return "Dissolving a topic needs the same ownership answer a carve does, and this "
                + "build has no plan to show for it here yet."
        case .crystallize, .applyLabel, .moderate, .updatePrompt, .knockToJoin:
            return "This build has no plan to show for this kind of change yet."
        }
    }

    /// The naming verb this action corresponds to, so a preview runs the same
    /// solver the commit would (`passband-core`'s `preview_carve`). `nil` for an
    /// action this app has no carve surface for.
    var carveVerb: NamingVerb? {
        switch self {
        case .nameTopic: .name
        case .moveRun: .move
        case .renameTopic: .rename
        case .unnameTopic: .unname
        case .crystallize, .applyLabel, .moderate, .updatePrompt, .knockToJoin: nil
        }
    }

    private static func count(_ nodes: Int) -> String {
        nodes == 1 ? "1 message" : "\(nodes) messages"
    }

    /// The named starting points, said as starting points.
    private static func startingPoints(_ nodes: Int) -> String {
        nodes == 1 ? "1 starting message" : "\(nodes) starting messages"
    }
}

/// The parts of an `Advisory` proposal a card needs (RFC 005 §4.3).
///
/// An advisory changes nothing on the hub: it is closed by a steward or an
/// assignee marking it enacted or dismissed. There is no action to approve.
struct AdvisoryContent: Equatable {
    let title: String
    let details: String
    let assignees: [Assignee]

    struct Assignee: Equatable {
        let principal: Data
        let name: String
    }
}

/// A poll's question and its rules (RFC 005 §4.3, `REQ-AGT-09`).
///
/// `closesAt` is part of the proposal's own payload, so "closed" is a fact
/// about the clock, not something a client remembers.
struct PollContent: Equatable {
    let question: String
    let options: [String]
    let multiSelect: Bool
    /// When true, the latest ballot before close wins; otherwise the first
    /// stands. Both are one ballot per principal either way.
    let allowChangeUntilClose: Bool
    let closesAt: Date
    /// Who may cast a ballot. RFC 005 does not fix this, so it is a value that
    /// can say so rather than a guess.
    let ballotPermission: BallotPermission

    enum BallotPermission: Equatable {
        case pinned(GovernanceCapability)
        case unpinned(reason: String)
    }
}

// MARK: - The card

/// One proposal, as a card draws it.
///
/// Everything here is a fact the store gave the app, never a guess: the signer,
/// the (verified) delegation, the expiry, the phase, and the authority this
/// device believes the reader holds. `content` is `.unreadable` when core holds
/// a proposal whose payload this build cannot decode — which is the state every
/// proposal is in today, and saying so is the whole point.
struct ProposalCard: Identifiable, Equatable {
    enum Content: Equatable {
        case action(ProposalAction)
        case advisory(AdvisoryContent)
        case poll(PollContent)
        /// Core holds the node and its payload, but this build cannot decode a
        /// proposal's contents. Never rendered as an empty proposal.
        case unreadable
        /// Core holds the envelope but no payload: it was purged, or sent
        /// header-only (`REQ-DAG-12`). A legal takedown is not a compatibility
        /// gap, so the card must not say its details "do not reach this device
        /// yet" — a person reading that would go looking for a missing feature
        /// instead of seeing that the content is gone by design.
        case purged
    }

    enum Phase: Equatable {
        case proposed
        case approved(by: String?, at: Date?)
        case dismissed(by: String?, at: Date?)
        case enacted(by: String?, at: Date?, note: String?)
        /// Closed by the clock: `expiresAt` has passed.
        case expired
        /// A poll whose own closing time has passed. The result stands; nothing
        /// is decided, so this is not an approval or a dismissal.
        ///
        /// Separate from `.expired` on purpose: the two are closed by the same
        /// clock but mean different things, and a poll must not be offered a
        /// dismissal its kind never has.
        case pollClosed
        /// This device holds the proposal's envelope but not the decision it
        /// carries, so it cannot say whether the proposal is open.
        ///
        /// Not `.proposed`: a proposal whose decision could not be decoded may
        /// well have been approved already, and drawing it as open is the
        /// fabrication the acceptance rule about unavailable governance data
        /// forbids. The card says it cannot tell.
        case decisionUnreadable
    }

    /// 32-byte `NodeId` of the proposal (RFC 005 §4: `ProposalId := NodeId`).
    let id: Data
    let author: ProposalAuthorship
    let authored: Date
    let content: Content
    let expiresAt: Date?
    /// The state stored on the card: what the device read, never what a clock
    /// has since made true. Display and gating both go through
    /// `effectivePhase(now:)` instead, so a header and a gate cannot disagree
    /// about an expiry they read at the same instant.
    let phase: Phase
    let authority: ProposalAuthority
    /// The agent identity behind the signer, when this device has one (see
    /// `AgentIdentity`). `nil` is the normal state: identity documents are not
    /// on the wire to a shell yet.
    let agent: AgentIdentity?

    /// The state on the clock, which is not always the state stored here.
    ///
    /// Two lifecycle facts are derived rather than stored, and both come from
    /// the same injected clock so a card's header and its gate agree:
    ///
    /// - An ordinary proposal whose `expiresAt` has passed is closed. The stored
    ///   phase is still `.proposed` — nothing wrote a `.expired` node — so a
    ///   header reading `phase` directly said "Open for discussion" above a gate
    ///   that said Expired.
    /// - A poll whose `closesAt` has passed is closed, by the Hub's own boundary
    ///   (`now_ms > closes_at_ms`, so exactly-at-close is still open). `PollTally`
    ///   already used that boundary; nothing else did.
    func effectivePhase(now: Date) -> Phase {
        switch phase {
        case .proposed:
            // An ordinary proposal's expiry is `closes` in the Hub's terms, and
            // its check is `now_ms >= expires_at_ms` — so exactly-at-expiry is
            // already closed, one ms earlier than a poll's boundary. The two
            // really are different comparisons and both are copied, not guessed.
            if let expiresAt, now >= expiresAt { return .expired }
            if case let .poll(poll) = content, now > poll.closesAt { return .pollClosed }
            return .proposed
        default:
            return phase
        }
    }

    /// Whether the proposal is still open at `now`.
    ///
    /// The clock-aware answer is the only one there is: a clock-blind `isOpen`
    /// existed beside this and let a header call an expired card open. Read by
    /// the gate and by the card, so the two cannot come apart.
    func isOpen(at now: Date) -> Bool {
        effectivePhase(now: now) == .proposed
    }

    /// The label the card puts at its top: the kind of change asked for, or the
    /// advisory's own title or the poll's question. Never the action's sentence,
    /// which is what "Would do" is for.
    var title: String {
        switch content {
        case let .action(action): action.kindLabel
        case let .advisory(advisory): advisory.title
        case let .poll(poll): poll.question
        case .unreadable, .purged: "Proposal"
        }
    }

    /// The action's capability, when the proposal has one to pair.
    var actionCapability: GovernanceCapability? {
        guard case let .action(action) = content else { return nil }
        return action.capability
    }

    /// Whether an advisory is the kind that is never "approved".
    var isAdvisory: Bool {
        if case .advisory = content { return true }
        return false
    }

    /// Whether this is a poll: counted by ballots, closed by its own clock.
    var isPoll: Bool {
        if case .poll = content { return true }
        return false
    }
}

// MARK: - Preview, staleness, and the approval gate

/// What a preview was computed against.
///
/// The fingerprint is **this device's** reading of the plan, not a hub-signed
/// digest: `DigestTrust` says whether anyone else could check an approval over
/// it. Keeping the two ideas apart is what stops the app from presenting a
/// local hash as the thing a hub would verify.
struct PlanBasis: Equatable {
    /// The rows the plan would act on, in the solver's order.
    let nodes: [Data]

    var summary: String {
        nodes.count == 1 ? "1 message" : "\(nodes.count) messages"
    }

    /// A stable local fingerprint of the node set. Order-independent, because
    /// two solvers naming the same set in a different order describe one plan.
    var fingerprint: Data {
        let sorted = nodes.map(\.hex).sorted().joined(separator: ",")
        return Data(SHA256.hash(data: Data("passband.plan.v1:\(sorted)".utf8)))
    }
}

/// Whether an approval over a `PlanBasis` fingerprint is checkable elsewhere.
///
/// RFC 005 §4 says an approval carries the `plan_digest` the approver was shown,
/// and the encoding of that digest is still being settled across the protocol.
/// Until it is, a decision signed here could not be verified by another client,
/// so this build refuses to present Approve as available — with this reason,
/// in a person's words.
enum DigestTrust: Equatable {
    /// Every approval therefore carries a digest only this device can compute.
    case unpinned(reason: String)
    /// The encoding is settled; a decision over a fingerprint is verifiable.
    case pinned

    var isPinned: Bool { self == .pinned }

    var reason: String? {
        if case let .unpinned(reason) = self { return reason }
        return nil
    }
}

/// Whether a decision can be recorded anywhere.
///
/// A proposal decision is a signed node the hub stores and executes atomically
/// (RFC 005 §4). There is no live hub write path for one in this build, so a
/// local "approval" would change nothing while looking like it did.
enum DecisionEndpoint: Equatable {
    case none(reason: String)
    case live

    var reason: String? {
        if case let .none(reason) = self { return reason }
        return nil
    }
}

/// A preview that has rendered, bound to the plan basis it described.
struct ReviewedPlan: Equatable {
    /// What the solver said would change.
    let basis: PlanBasis
    /// One sentence for the card, in the app's words.
    let summary: String
    /// When it was computed, so a card can say how old the preview is.
    let computedAt: Date

    /// The fingerprint an approval would carry. Shown on the card as *this
    /// device's* reading of the plan.
    var digest: Data { basis.fingerprint }
}

/// What re-solving a recorded preview answers *now*.
///
/// Staleness is usually a comparison between two node sets, but not always: the
/// same run can stop being previewable at all (a `Name` over a run that has
/// since become the whole carved topic), and a re-check that could not answer is
/// not evidence that the plan still holds. Both of those mean the recorded plan
/// no longer describes what an approval would do, so both are kept apart here and
/// the card says which happened rather than calling every one of them "stale".
enum PlanCurrency: Equatable {
    /// Core still plans this change, over these rows.
    case solved(PlanBasis)
    /// Core now refuses to plan it: the action cannot be previewed, so nothing
    /// an approval carried could be applied.
    case refused(FfiRefusal)
    /// The re-check could not answer (a read failed, or the solver returned
    /// nothing). Fail closed: an unchecked plan is not a current one.
    case unknown
}

/// The reviewer's flow: what has been previewed, and which decision is chosen.
///
/// This is the proposal counterpart of `CarveFlow`: a `ReviewedPlan` is bound to
/// the basis it was computed against, and nothing in the view can unlock Approve
/// on its own. It deliberately holds no `approve()` — there is nothing honest to
/// call, so the gate's job is to say why (see `ProposalGate`).
struct ProposalReview: Equatable {
    /// The proposal this review is about. A review cannot outlive that.
    let proposal: Data
    /// The room the preview was run in. A plan describes a run *in one room*, so
    /// re-checking it anywhere else asks a different question: the same node ids
    /// resolved in another room come back as unknown nodes, which would report a
    /// valid plan as stale for a reason that never happened. Stored, not inferred
    /// from whatever room happens to be on screen when a reload lands.
    private(set) var room: Data?
    /// The plan that rendered, or `nil` before one has.
    private(set) var plan: ReviewedPlan?
    /// The rows the plan was asked about — the proposal's own `tops`, which is
    /// what has to be re-solved to tell whether the plan still applies. Kept
    /// beside the plan because a stale check is a second solver call over the
    /// same question, and the answer's members are not the question.
    private(set) var previewedTops: [Data]?
    /// The verb and slug the preview was computed for. A re-check has to ask the
    /// *same* question the preview asked: `Name` refuses a whole-topic run where
    /// `Move` allows it, so a re-check that only re-solved the closure would
    /// report a plan as current that its own verb can no longer produce.
    private(set) var previewedVerb: NamingVerb?
    private(set) var previewedSlug: String?
    /// What re-solving the recorded question answered last time it was checked,
    /// supplied by whoever can answer it (the model, from core). Comparing it
    /// with the plan is the one staleness definition.
    var current: PlanCurrency?

    enum Decision: Equatable {
        case approve
        case dismiss
        case enacted(note: String)

        var title: String {
            switch self {
            case .approve: "Approve"
            case .dismiss: "Dismiss"
            case .enacted: "Mark enacted"
            }
        }

        /// The decision as a verb phrase, for a sentence that has to say what
        /// could not be recorded. "approving" / "dismissing" / "marking it
        /// enacted" — a wall is explained for the decision a person is making.
        var gerund: String {
            switch self {
            case .approve: "approving"
            case .dismiss: "dismissing"
            case .enacted: "marking it enacted"
            }
        }
    }

    init(proposal: Data) {
        self.proposal = proposal
    }

    mutating func record(
        _ plan: ReviewedPlan, tops: [Data]? = nil, verb: NamingVerb? = nil, slug: String? = nil,
        room: Data? = nil
    ) {
        self.plan = plan
        self.previewedTops = tops
        self.previewedVerb = verb
        self.previewedSlug = slug
        self.room = room
        current = .solved(plan.basis)
    }

    /// Drops the preview. Called when the thing it described changes, so a stale
    /// plan can never be the one an approval refers to.
    mutating func invalidate() {
        plan = nil
        previewedTops = nil
        previewedVerb = nil
        previewedSlug = nil
        room = nil
        current = nil
    }

    /// Whether the preview still describes what an approval would apply.
    ///
    /// One definition, and it is `stalenessBlock`: a bool here and a sentence
    /// there would be two ways to disagree about the same fact.
    func isStale(for proposal: Data) -> Bool {
        stalenessBlock(for: proposal) != nil
    }

    /// The block a card shows when its preview no longer describes what an
    /// approval would apply, or `nil` when the plan is current.
    ///
    /// One definition, read by the gate: the three ways a plan can stop
    /// applying each get their own sentence, because "out of date" is not the
    /// same fact as "core refuses this now" or "nothing re-checked it".
    func stalenessBlock(for proposal: Data) -> ApprovalBlock? {
        guard plan != nil else { return nil }
        guard proposal == self.proposal else {
            return .planUnchecked(
                reason: "This preview belongs to a different proposal, so it says nothing about "
                    + "what would happen here. Preview again."
            )
        }
        switch current {
        case .none:
            return nil
        case .unknown:
            return .planUnchecked(reason: ApprovalBlock.uncheckedReason)
        case let .refused(refusal):
            let reason = refusal.explanation.detail
            return .planNoLongerApplies(
                reason: "Re-checking this preview now answers: \(refusal.explanation.summary.lowercased()). "
                    + reason + " Preview again once the room allows it."
            )
        case let .solved(basis):
            guard basis != plan?.basis else { return nil }
            return .planStale(reviewed: plan?.basis ?? PlanBasis(nodes: []), now: basis)
        }
    }
}

/// Why Approve (or Dismiss / Enacted) is not available, one reason per line.
///
/// Ordered: the first block is the one the card leads with. Every case is a real
/// state, and each names what it is waiting for, because "disabled" with no
/// reason is the thing ui-direction §3 forbids.
enum ApprovalBlock: Equatable {
    /// This build cannot read the proposal's contents at all.
    case contentsUnavailable
    /// Core holds the envelope but no payload: purged, or sent header-only.
    case contentsPurged
    /// The proposal is already closed, or was closed by the clock.
    case notOpen(ProposalCard.Phase)
    /// No preview has rendered for this proposal.
    case previewRequired
    /// This action has no plan this build can compute at all, so "Preview first"
    /// would point at a control that can never answer. The reason is the action's
    /// own (`ProposalAction.planOmissionReason`).
    case actionPlanUnavailable(reason: String)
    /// The preview described something else.
    case planStale(reviewed: PlanBasis, now: PlanBasis)
    /// Re-checking the recorded preview no longer produces a plan at all: the
    /// action it described cannot be previewed (or applied) any more.
    case planNoLongerApplies(reason: String)
    /// The preview could not be re-checked, so nothing vouches for it.
    case planUnchecked(reason: String)
    /// The reader is the author, or the delegator it represents.
    case selfApproval(name: String, delegator: String?)
    /// `DecideProposals` is missing.
    case missingDecideProposals
    /// The action's own capability is missing (`REQ-AGT-08`'s other half).
    case missingActionCapability(GovernanceCapability)
    /// An advisory has nothing to approve: it is enacted or dismissed.
    case advisoryHasNothingToApprove
    /// A poll has nothing to approve either: ballots and the clock decide it.
    case pollHasNothingToApprove
    /// An advisory is closed by a steward or an assignee — and by nobody else.
    /// `DecideProposals` is a different grant and does not stand in for either
    /// (`RFC 005 §4.3`; the Hub's `require_authority` returns before it looks at
    /// grants at all). The assignee names are carried so the sentence can say who
    /// can close it.
    case advisoryNeedsStewardOrAssignee(assignees: [String])
    /// Only an advisory can be marked enacted: an ordinary action is approved
    /// (and carried out) or dismissed. This is the Hub's `DecisionNotApplicable`,
    /// said on the control instead of left for a press to fail.
    case enactmentNeedsAnAdvisory
    /// The digest an approval would carry cannot be checked elsewhere.
    case digestUnpinned(reason: String)
    /// There is nowhere to record a decision.
    case noEndpoint(reason: String)
    /// A poll's ballot permission is not fixed by the protocol.
    case ballotPermissionUnpinned(reason: String)

    /// One short line for the card's disabled state, for the decision in hand.
    ///
    /// Decision-aware because the same missing grant is not the same fact for
    /// every decision: a dismissal is not an approval, so "Approving needs …"
    /// beside a disabled Dismiss explains the wrong control.
    func summary(for decision: ProposalReview.Decision) -> String {
        switch self {
        case .contentsUnavailable: "Can't be reviewed here"
        case .contentsPurged: "Its content was purged"
        case let .notOpen(phase):
            switch phase {
            case .proposed: "Open"  // unreachable: `.proposed` is open
            case .approved: "Already approved"
            case .dismissed: "Already dismissed"
            case .enacted: "Already enacted"
            case .expired: "Expired"
            case .pollClosed: "Voting closed"
            case .decisionUnreadable: "Decision state unreadable"
            }
        case .previewRequired: "Preview first"
        case .actionPlanUnavailable: "This change can't be previewed here"
        case .planStale: "The preview is out of date"
        case .planNoLongerApplies: "The preview no longer applies"
        case .planUnchecked: "The preview needs checking"
        case .selfApproval: "You can't approve your own proposal"
        case .missingDecideProposals: "You can't decide proposals here"
        case let .missingActionCapability(capability):
            "\(decision.gerund.capitalized) needs “\(capability.title)” too"
        case .advisoryHasNothingToApprove: "Nothing to approve"
        case .pollHasNothingToApprove: "Nothing to approve"
        case .advisoryNeedsStewardOrAssignee:
            "Only a steward or an assignee can close this"
        case .enactmentNeedsAnAdvisory: "Only an advisory can be marked enacted"
        case .digestUnpinned: "Approvals can't be checked yet"
        case .noEndpoint: "Decisions can't be recorded yet"
        case .ballotPermissionUnpinned: "Voting rules aren't settled"
        }
    }

    /// The short line for an approval, which is the card's leading decision.
    var summary: String { summary(for: .approve) }

    /// The sentence under it, for the decision it blocks.
    ///
    /// A dismissal's panel must not restate the approval's paragraph: it is a
    /// different decision behind the same wall, so it gets its own sentence. When
    /// one panel covers *both* decisions (`decision == nil`), the sentence must
    /// not name either — a shared heading over "so marking it enacted could not be
    /// recorded" claims to explain a Dismiss it never mentions.
    func detail(for decision: ProposalReview.Decision?) -> String {
        switch self {
        case let .noEndpoint(reason):
            guard let decision else {
                return "There is no Hub connection yet, so a decision could not be recorded where "
                    + "it counts. Nothing recorded here would change anything, and it would look "
                    + "like it had."
            }
            guard decision != .approve else { return reason }
            return "There is no Hub connection yet, so \(decision.gerund) could not be recorded "
                + "where it counts. Nothing recorded here would change anything, and it would "
                + "look like it had."
        case let .missingActionCapability(capability):
            // "the first"/"the second" pointed at an order the sentence had
            // already left behind: a reader saw "...as well as the right to decide
            // proposals — and this device has not been granted the first", which
            // names a position in a list of two rather than the missing right.
            // Read back off frame 1c, where it sent you looking for which one
            // "first" was. Each branch now names the half it means.
            guard let decision else {
                return "Marking it enacted and dismissing it are checked against the same two "
                    + "rights: the right to decide proposals, and the right to “"
                    + "\(capability.title)”. This device has not been granted "
                    + "“\(capability.title)”."
            }
            guard decision != .approve else {
                return "Approving carries the change out, so it needs the right to “"
                    + "\(capability.title)” as well as the right to decide proposals — and this "
                    + "device has not been granted “\(capability.title)”."
            }
            return "Recording this is checked against the same two rights as an approval: the "
                + "right to decide proposals, and the right to “\(capability.title)”. This "
                + "device has not been granted “\(capability.title)”."
        case let .advisoryNeedsStewardOrAssignee(assignees):
            let who = assignees.isEmpty
                ? "Nobody is assigned to it, so only a steward can close it."
                : "It is assigned to \(assignees.joined(separator: ", "))."
            return who + " Being able to decide other proposals does not stand in for either: an "
                + "advisory carries no change to approve."
        default:
            return detail
        }
    }

    /// The sentence under it: what stands in the way, and what would clear it.
    var detail: String {
        switch self {
        case .contentsUnavailable:
            "This build can read the proposal's node, signer and time, but not what it asks for. "
                + "The full card appears when proposal contents can be read on this device."
        case .contentsPurged:
            "Its content was removed from the Hub, and the envelope that remains is what keeps the "
                + "record honest: the signer, the time and the signatures are intact. There is "
                + "nothing left here to preview or to approve."
        case let .notOpen(phase):
            switch phase {
            case .proposed: ""
            case .approved:
                "A proposal is decided once. Approving an approved proposal changes "
                    + "nothing."
            case .dismissed: "It was dismissed, and a dismissal is final for this proposal."
            case .enacted: "It was recorded as enacted, which closed it."
            case .expired:
                // Only about the clock. It used to promise "a dismissal is still
                // possible", which was false whenever authority or an endpoint
                // blocked the Dismiss button right below it — the same defect as
                // a bright control that fails, in prose.
                "Its expiry passed, so it can no longer be approved or marked enacted. Expiry "
                    + "closes those two decisions; whether a dismissal is recorded depends on the "
                    + "reasons below it."
            case .pollClosed:
                "Its closing time has passed, so the result is whatever the ballots said. A poll "
                    + "is not approved, dismissed or marked enacted."
            case .decisionUnreadable:
                "This device holds the proposal's signer and time, but not the decision it "
                    + "carries, so it cannot tell whether anything was decided. Treating it as "
                    + "open would be a guess."
            }
        case .previewRequired:
            "Preview shows exactly what approving would change, and an approval refers to the "
                + "plan you saw. Run it before deciding."
        case let .actionPlanUnavailable(reason):
            reason
        case let .planStale(reviewed, now):
            "The preview covered \(reviewed.summary); the room now holds \(now.summary). "
                + "Preview again so the approval refers to what would really happen."
        case let .planNoLongerApplies(reason):
            reason
        case let .planUnchecked(reason):
            reason
        case let .selfApproval(name, delegator):
            if let delegator {
                "\(name) signed it on behalf of \(delegator). Neither of you may approve it: a "
                    + "proposal needs a second person."
            } else {
                "\(name) signed it. A proposal needs a second person to approve it."
            }
        case .missingDecideProposals:
            "Approving any proposal needs the right to decide proposals in this room, and this "
                + "device has not been granted it."
        case let .missingActionCapability(capability):
            "Approving carries the change out, so it needs the right to “\(capability.title)” as "
                + "well as the right to decide proposals — and this device has not been granted "
                + "“\(capability.title)”."
        case .advisoryHasNothingToApprove:
            "An advisory changes nothing on the hub, so there is nothing to approve. A steward or "
                + "an assignee closes it by marking it enacted or dismissed."
        case .pollHasNothingToApprove:
            "A poll changes nothing on the hub: it counts ballots, and when its closing time "
                + "passes the result stands. There is nothing for an approval to carry out."
        case .advisoryNeedsStewardOrAssignee:
            "An advisory is closed by a steward or by someone it is assigned to. Being able to "
                + "decide other proposals is a different right and does not stand in for either."
        case .enactmentNeedsAnAdvisory:
            "An advisory is the one kind of proposal that is marked enacted, because nothing "
                + "happens when it closes. This one would carry out a change, so it is approved or "
                + "dismissed instead."
        case let .digestUnpinned(reason): reason
        case let .noEndpoint(reason): reason
        case let .ballotPermissionUnpinned(reason): reason
        }
    }

    /// Whether this block is about the preview, rather than about the proposal or
    /// the reader. A card shows the preview's own state beside the Preview
    /// control; the rest belong in the reasons panel.
    var isStaleness: Bool {
        switch self {
        case .planStale, .planNoLongerApplies, .planUnchecked: true
        default: false
        }
    }

    /// The sentence for a preview whose re-check never answered. One value, so
    /// the gate and the test cannot drift.
    static let uncheckedReason =
        "The room could not be checked since this preview, so nothing vouches for the plan you "
        + "saw. Preview again."
}

/// The gate's answer: every reason Approve is unavailable, in reading order.
struct ApprovalGate: Equatable {
    let blocks: [ApprovalBlock]

    var isOpen: Bool { blocks.isEmpty }
    var primary: ApprovalBlock? { blocks.first }

    /// What a card shows beside a disabled button: the first reason, and how
    /// many more there are. Never an empty "disabled".
    var line: String {
        guard let primary else { return "Ready" }
        if blocks.count == 1 { return primary.summary }
        return "\(primary.summary) · and \(blocks.count - 1) more"
    }

    /// The short form of whichever preview block this gate carries, for the line
    /// beside the Preview control — or `nil` when the preview is fine.
    ///
    /// All three staleness blocks are here, not only the count comparison: a
    /// person who has just run Preview needs to know *why* it no longer counts,
    /// and the long sentence in the panel below is easy to scroll past.
    var previewStateLine: String? {
        for block in blocks {
            switch block {
            case let .planStale(_, now):
                return "The room has moved since this preview: \(now.summary) now."
            case .planNoLongerApplies:
                return "This can no longer be previewed: the room changed in a way the preview "
                    + "does not describe. Nothing from it applies."
            case .planUnchecked:
                return "This preview has not been checked against the room since it ran."
            default:
                continue
            }
        }
        return nil
    }
}

/// One decision a card offers, with the gate that says whether it is available.
///
/// A card draws exactly two controls, and which two depends on the kind of
/// proposal: an advisory offers Mark enacted and Dismiss, an action offers
/// Approve and Dismiss. The reasons panel has to explain *these* controls — an
/// advisory used to show the approval gate's reasons ("Nothing to approve", plus
/// the approval's digest wall) beside buttons that were not approvals at all.
/// Kept as a value so a test can hold the panel's contents to the buttons.
struct OfferedDecision: Equatable {
    let decision: ProposalReview.Decision
    let gate: ApprovalGate
}

/// The reasons a card shows, grouped so one cause is said once.
///
/// When every offered decision is closed for the same reasons they share one
/// panel ("Neither decision is available"); when they differ each keeps its own,
/// because two identical paragraphs imply two different problems.
struct ReasonPanel: Equatable {
    let heading: String
    /// The decision this panel explains, or `nil` when it speaks for both.
    ///
    /// `nil` is not "unknown": a shared panel covers every offered decision, so
    /// its sentences must name none of them. A string comparison on the heading
    /// would be a second way to decide the same thing.
    let decision: ProposalReview.Decision?
    let gate: ApprovalGate
}

extension ProposalGate {
    /// The decisions `card` really offers, each with its own gate.
    static func offered(
        card: ProposalCard,
        review: ProposalReview?,
        viewer: Data,
        now: Date,
        trust: DigestTrust,
        endpoint: DecisionEndpoint,
        isStewardOrAssignee: Bool = false
    ) -> [OfferedDecision] {
        func gate(_ decision: ProposalReview.Decision) -> ApprovalGate {
            Self.gate(
                card: card, review: review, viewer: viewer, now: now, decision: decision,
                trust: trust, endpoint: endpoint, isStewardOrAssignee: isStewardOrAssignee
            )
        }
        let dismiss = OfferedDecision(decision: .dismiss, gate: gate(.dismiss))
        // A poll has no decision pair: `PollPanel` explains how it closes.
        guard !card.isPoll else { return [] }
        if card.isAdvisory {
            return [OfferedDecision(decision: .enacted(note: ""), gate: gate(.enacted(note: ""))), dismiss]
        }
        return [OfferedDecision(decision: .approve, gate: gate(.approve)), dismiss]
    }

    /// The panels a card draws under its buttons: only the decisions that are
    /// actually closed, with their own sentences.
    static func reasonPanels(_ offered: [OfferedDecision]) -> [ReasonPanel] {
        let closed = offered.filter { !$0.gate.isOpen }
        guard let first = closed.first else { return [] }
        let sameCause = closed.count == offered.count
            && closed.allSatisfy { $0.gate.blocks == first.gate.blocks }
        if sameCause {
            return [
                ReasonPanel(
                    heading: offered.count > 1
                        ? "Neither decision is available"
                        : "\(first.decision.title) is not available",
                    // Two controls behind one heading: the sentence may name a
                    // decision only when exactly one is being explained.
                    decision: offered.count > 1 ? nil : first.decision,
                    gate: first.gate
                ),
            ]
        }
        return closed.map {
            ReasonPanel(
                heading: "\($0.decision.title) is not available",
                decision: $0.decision, gate: $0.gate
            )
        }
    }
}

/// The single place a proposal becomes (or fails to become) approvable.
///
/// Read by the card's buttons and by the tests. There is no second definition of
/// "may approve" anywhere in the app, so a view cannot offer a control the model
/// would refuse — the rule M1-13c established for carving, applied here.
enum ProposalGate {
    /// Whether `viewer` is one of an advisory's assignees. Read from the card so
    /// the gate cannot be told a different answer than the payload gives.
    static func isAssignee(of card: ProposalCard, viewer: Data) -> Bool {
        guard case let .advisory(advisory) = card.content else { return false }
        return advisory.assignees.contains { $0.principal == viewer }
    }

    /// The names of an advisory's assignees, for the sentence that says who can
    /// close it. Read from the card for the same reason: the payload's own list.
    static func assigneeNames(of card: ProposalCard) -> [String] {
        guard case let .advisory(advisory) = card.content else { return [] }
        return advisory.assignees.map(\.name)
    }

    /// `viewer` is the principal reading the card; a self-approval is decided
    /// against the *author and delegator*, never against a name.
    static func gate(
        card: ProposalCard,
        review: ProposalReview?,
        viewer: Data,
        now: Date,
        decision: ProposalReview.Decision,
        trust: DigestTrust,
        endpoint: DecisionEndpoint,
        isStewardOrAssignee: Bool = false
    ) -> ApprovalGate {
        var blocks: [ApprovalBlock] = []

        // 1. A proposal this build cannot read has no gate at all.
        switch card.content {
        case .unreadable:
            return ApprovalGate(blocks: [.contentsUnavailable])
        case .purged:
            return ApprovalGate(blocks: [.contentsPurged])
        case .action, .advisory, .poll:
            break
        }
        // 2. A poll has no decisions at all — not before its close and not after.
        //    Its kind is the leading fact, so it is answered before the clock:
        //    otherwise a closed poll led with "Voting closed" for Approve and
        //    "Nothing to approve" for Dismiss, which is one card giving two
        //    answers. Its close is a *display* fact (the phase chip and the
        //    closing line), not a gate reason.
        if card.isPoll {
            blocks.append(.pollHasNothingToApprove)
            if case let .poll(poll) = card.content,
               case let .unpinned(reason) = poll.ballotPermission
            {
                blocks.append(.ballotPermissionUnpinned(reason: reason))
            }
            if let reason = endpoint.reason {
                blocks.append(.noEndpoint(reason: reason))
            }
            return ApprovalGate(blocks: blocks)
        }
        // 3. Closed proposals stay closed: already decided, or the clock ran out.
        //
        //    The clock is read here, not taken from the stored phase: a card's
        //    stored phase is what the device read, and nothing writes an
        //    `.expired` node. Reading `phase` directly let a proposal whose
        //    expiry had passed report `.proposed` and fall through to the rest of
        //    the gate — while the header, reading `effectivePhase`, said Expired.
        //
        //    One decision survives a clock closure: Dismiss. The Hub's expiry
        //    check is `closes`, which a dismissal is not
        //    (`proposals/mod.rs:425,448-455`), so dismissing something whose clock
        //    ran out is legal and changes nothing. That exemption is applied once,
        //    here, for *both* representations of expiry (a stored `.expired`
        //    phase and a `.proposed` card whose `expiresAt` has passed) — those
        //    used to disagree, and a reader who saw "it can still be dismissed"
        //    beside a disabled Dismiss was looking at the disagreement.
        let phase = card.effectivePhase(now: now)
        switch phase {
        case .proposed:
            break
        case .expired:
            if decision != .dismiss {
                blocks.append(.notOpen(phase))
                return ApprovalGate(blocks: blocks)
            }
        case .pollClosed:
            // Unreachable: polls were answered above, before the clock.
            break
        case .approved, .dismissed, .enacted, .decisionUnreadable:
            blocks.append(.notOpen(phase))
            return ApprovalGate(blocks: blocks)
        }
        // 4. An advisory has no action to approve; only enactment or dismissal.
        if card.isAdvisory, decision == .approve {
            blocks.append(.advisoryHasNothingToApprove)
        }
        // 4a. And only an advisory may be marked enacted. The Hub refuses
        //     `Decision::Enacted` on anything else (`DecisionNotApplicable`,
        //     `proposals/mod.rs:404-410`), so the control says so here rather
        //     than failing on a press.
        if !card.isAdvisory, decision != .approve, case .enacted = decision {
            blocks.append(.enactmentNeedsAnAdvisory)
        }
        // 5. Preview before Approve, and a preview that still describes the room.
        //    An advisory is exempt on purpose: RFC 005 §4.3 closes it by
        //    enactment or dismissal, so there is no plan for it to refer to.
        let reviewForCard = review.flatMap { $0.proposal == card.id ? $0 : nil }
        if !card.isAdvisory, !card.isPoll, decision == .approve {
            if let reviewForCard {
                if let block = reviewForCard.stalenessBlock(for: card.id) {
                    blocks.append(block)
                }
            } else if case let .action(action) = card.content,
                      let omission = action.planOmissionReason
            {
                // "Preview first" would point at a control that cannot answer.
                // The action says why it has no plan, and Approve stays shut
                // because an approval refers to a plan.
                blocks.append(.actionPlanUnavailable(reason: omission))
            } else {
                blocks.append(.previewRequired)
            }
        }
        // 6. No self-approval, and no approval by the represented delegator.
        let selfApproval = card.author.selfApprovalPrincipals().contains(viewer)
        if selfApproval, decision == .approve {
            blocks.append(
                .selfApproval(
                    name: card.author.signerName,
                    delegator: card.author.onBehalfOf?.name
                )
            )
        }
        // 7. Authority, read the way the Hub reads it (`require_authority`,
        //    `proposals/mod.rs:526-558`).
        //
        //    - An advisory: a steward or an assignee, and nothing else. The Hub
        //      returns there *before* looking at grants, so `DecideProposals`
        //      cannot substitute for either role. The card carries its
        //      assignees, so that half is read here rather than trusted from a
        //      caller; the steward half is facts this build has no source for.
        //    - Everything else, for **every** decision, not only an approval: the
        //      Hub calls `require_authority` before it looks at the decision, so
        //      a dismissal needs the same paired authority an approval does.
        //      Dismiss is the narrower ask in exactly one respect — it applies
        //      nothing, so it carries no plan digest and no preview.
        if card.isAdvisory {
            let assignees = Self.assigneeNames(of: card)
            let assignee = Self.isAssignee(of: card, viewer: viewer)
            if !isStewardOrAssignee && !assignee {
                blocks.append(.advisoryNeedsStewardOrAssignee(assignees: assignees))
            }
        } else {
            if !card.authority.canDecide {
                blocks.append(.missingDecideProposals)
            } else if !card.authority.holdsAction, let capability = card.actionCapability {
                blocks.append(.missingActionCapability(capability))
            }
        }
        // 7a. A poll's ballots need a permission the protocol has not fixed.
        if case let .poll(poll) = card.content, case let .unpinned(reason) = poll.ballotPermission {
            blocks.append(.ballotPermissionUnpinned(reason: reason))
        }
        // 8. The two walls this build really has: an unverifiable digest, and
        //    nowhere to record the decision. Both name what they wait for.
        //
        //    The digest wall applies to an *approval* only. RFC 005 §4 puts the
        //    `plan_digest` in the decision because an approval applies a plan; a
        //    dismissal applies nothing and carries no plan, so quoting the
        //    approval-digest reason beside a disabled Dismiss would explain the
        //    wrong decision.
        if decision == .approve, let reason = trust.reason {
            blocks.append(.digestUnpinned(reason: reason))
        }
        if let reason = endpoint.reason {
            blocks.append(.noEndpoint(reason: reason))
        }
        return ApprovalGate(blocks: blocks)
    }
}

// MARK: - Polls (REQ-AGT-09)

/// One signed ballot (`NodeKind::Vote`, RFC 001 §2.3, RFC 005 §4.3).
struct PollBallot: Equatable {
    /// 32-byte `PrincipalId` of the voter.
    let principal: Data
    /// Indices into the poll's options.
    let choices: [UInt16]
    let abstain: Bool
    /// The ballot's own `authored_at_ms`, which is what "before close" means.
    let authored: Date
    /// The ballot's `NodeId`. It is the tie-break the Hub sorts by
    /// (`Ballot.node`), and the reason this value carries it: when a poll forbids
    /// changes the *first* ballot stands, and "first" is `(authored_at_ms,
    /// NodeId)` — not wherever the caller happened to put it in an array.
    let node: Data

    init(principal: Data, choices: [UInt16], abstain: Bool, authored: Date, node: Data = Data()) {
        self.principal = principal
        self.choices = choices
        self.abstain = abstain
        self.authored = authored
        self.node = node
    }
}

/// A poll's tally, counted the one way RFC 005 §4.3 allows.
///
/// `REQ-AGT-09` is precise: at most one valid ballot per `PrincipalId`; the
/// latest one before `closes_at_ms` supersedes the rest *only* when the poll
/// allows changes; ballots cast after close are ignored. The counts below are
/// derived from those rules and nothing else, so a mask, a card and a test all
/// agree on what a poll currently says.
///
/// Every rule here is checked against the Hub's `tally_votes`
/// (`proposals/mod.rs:685-767`), including the ones that are easy to get subtly
/// wrong: ordering by `(authored_at_ms, NodeId)` rather than array position,
/// counting a malformed ballot as *invalid* rather than partly, and the close
/// boundary itself (`now_ms > closes_at_ms`, so a ballot authored exactly at
/// close still counts).
struct PollTally: Equatable {
    /// One count per option.
    let counts: [Int]
    /// Ballots that counted and chose nothing.
    let abstained: Int
    /// Distinct principals that cast a ballot that counted.
    let ballotsCounted: Int
    /// Ballots dropped because they arrived after close (reported, not silent:
    /// a person whose ballot did not count deserves to know why).
    let ballotsAfterClose: Int
    /// Ballots dropped because a later one from the same principal replaced them.
    let ballotsSuperseded: Int
    /// Ballots that were malformed and counted for nothing: an empty ballot, an
    /// abstention with choices, a repeated choice, an option out of range, or
    /// several choices on a single-select poll. The Hub counts these as
    /// `invalidated` and never partly (`well_formed`, `proposals/mod.rs:920`).
    let ballotsMalformed: Int
    /// Whether the poll is closed, from the clock alone.
    let closed: Bool

    static func tally(_ poll: PollContent, ballots: [PollBallot], now: Date) -> PollTally {
        // The Hub's `closed` is `now_ms > closes_at_ms`: a ballot authored
        // exactly at close is in time, so the display cannot flip one
        // millisecond early.
        let closed = now > poll.closesAt
        // `(authored_at_ms, NodeId)` — the order the Hub sorts by before it walks
        // the ballots, and what makes "the first ballot" a fact rather than an
        // artifact of the caller's array.
        let ordered = ballots.sorted(by: Self.precedes)
        var afterClose = 0
        var malformed = 0
        var kept: [Data: PollBallot] = [:]
        var superseded = 0
        for ballot in ordered {
            // Eligibility is decided in one place: `counts`. Reporting still
            // separates a late ballot from a malformed one, and only for
            // rejected ballots — any future rule added to `counts` reaches
            // counting and revelation together (#155).
            guard Self.counts(ballot, for: poll) else {
                if ballot.authored > poll.closesAt { afterClose += 1 } else { malformed += 1 }
                continue
            }
            if kept[ballot.principal] != nil {
                superseded += 1
                // Changes allowed: the latest valid ballot wins. Not allowed: the
                // first stands, and since the walk is in time order that is
                // already what `kept` holds.
                if poll.allowChangeUntilClose { kept[ballot.principal] = ballot }
            } else {
                kept[ballot.principal] = ballot
            }
        }
        var counts = [Int](repeating: 0, count: poll.options.count)
        var abstained = 0
        for ballot in kept.values {
            if ballot.abstain {
                abstained += 1
                continue
            }
            for choice in ballot.choices {
                counts[Int(choice)] += 1
            }
        }
        return PollTally(
            counts: counts, abstained: abstained, ballotsCounted: kept.count,
            ballotsAfterClose: afterClose, ballotsSuperseded: superseded,
            ballotsMalformed: malformed, closed: closed
        )
    }

    /// `(authored_at_ms, NodeId)` ascending — the Hub's `sort_by_key` for
    /// ballots, arm for arm. Written out because Swift's tuple `<` does not exist
    /// for three heterogeneous elements.
    private static func precedes(_ lhs: PollBallot, _ rhs: PollBallot) -> Bool {
        if lhs.authored != rhs.authored { return lhs.authored < rhs.authored }
        return lhs.node.lexicographicallyPrecedes(rhs.node)
    }

    /// The Hub's `well_formed` rule, arm for arm: an abstention chooses nothing,
    /// a ballot on a poll chooses 1...options distinct in-range indices, and a
    /// single-select poll accepts exactly one. A temperature check (no options)
    /// accepts only an abstention — this app never draws one, but the rule is
    /// here so the two implementations cannot drift.
    private static func wellFormed(_ ballot: PollBallot, poll: PollContent) -> Bool {
        if ballot.abstain { return ballot.choices.isEmpty }
        guard !ballot.choices.isEmpty else { return false }
        let distinct = Set(ballot.choices)
        guard distinct.count == ballot.choices.count else { return false }
        guard poll.multiSelect || ballot.choices.count == 1 else { return false }
        return ballot.choices.allSatisfy { Int($0) < poll.options.count }
    }

    /// Whether `ballot` is eligible to count in `poll` (on or before close, and
    /// well-formed under `wellFormed`). The single eligibility gate for
    /// `PollTally.tally` and `TallyDisplay.display`, so counting and revelation
    /// cannot diverge when the rules change (#155).
    static func counts(_ ballot: PollBallot, for poll: PollContent) -> Bool {
        ballot.authored <= poll.closesAt && wellFormed(ballot, poll: poll)
    }

    /// The leading option, or `nil` on a tie or an empty poll — a poll is not an
    /// election, and picking a "winner" out of equal counts would be inventing a
    /// result.
    var leading: Int? {
        let best = counts.max() ?? 0
        guard best > 0, counts.filter({ $0 == best }).count == 1 else { return nil }
        return counts.firstIndex(of: best)
    }

    var isTie: Bool {
        let best = counts.max() ?? 0
        return best > 0 && counts.filter { $0 == best }.count > 1
    }
}

/// Whether the tallies are on screen yet.
///
/// RFC 005 §4.3 allows a client to mask live tallies until the reader votes or
/// until the poll closes. That is a courtesy, not secrecy: ballots are signed
/// `PrincipalId`s, and the note beside the mask has to say so (`MUST NOT claim
/// cryptographic ballot secrecy`).
enum TallyReveal: Equatable {
    /// Tallies appear once you have voted, or once the poll closes.
    case afterYouVote
    /// Tallies are always visible.
    case always

    /// The caption that must accompany a mask. It never claims secrecy.
    static let privacyNote =
        "Ballots are signed, so anyone can check a tally. Hiding it until you vote is a courtesy, "
        + "not a secret ballot."

    /// The caption once the poll takes no more ballots: the masking rule ("until
    /// you vote") has no time left to run, so saying it would describe a promise
    /// that expired with the poll. The signature fact stays true either way.
    static let closedPrivacyNote =
        "Ballots are signed, so anyone can check a tally. This poll takes no more ballots, so "
        + "nothing is being withheld from you."
}

/// What a poll card draws for its results.
///
/// Three states, not two, because "no ballot reaches this device" and "nobody
/// has voted" are different facts and only one of them is something the app
/// knows. Handing `TallyDisplay.display` an empty array and letting it say
/// "0 people have voted" would be inventing a tally out of a read the app could
/// not do — the acceptance rule is to render unavailable governance data
/// honestly, not to substitute zero.
enum TallyDisplay: Equatable {
    /// Feeding the numbers would spoil a poll you have not answered yet. The
    /// count is of ballots this device can see, which is not a claim about how
    /// many were cast.
    case masked(count: Int)
    /// This device cannot associate ballots with the proposal at all, so there
    /// is no count to mask or to show.
    case unavailable(reason: String)
    case shown(PollTally)

    /// `voted` is whether this principal already cast a counting ballot.
    static func display(
        _ poll: PollContent, ballots: [PollBallot], viewer: Data, policy: TallyReveal, now: Date
    ) -> TallyDisplay {
        let tally = PollTally.tally(poll, ballots: ballots, now: now)
        if tally.closed { return .shown(tally) }
        switch policy {
        case .always:
            return .shown(tally)
        case .afterYouVote:
            let voted = ballots.contains { $0.principal == viewer && PollTally.counts($0, for: poll) }
            return voted ? .shown(tally) : .masked(count: tally.ballotsCounted)
        }
    }

    /// One line for the mask, so a hidden tally is never just a blank space.
    ///
    /// `canVote` is false when this build cannot record a ballot. The line then
    /// must not promise "results after you vote": voting is impossible here, so
    /// the tallies would never appear and the mask would be a promise the app
    /// cannot keep.
    ///
    /// `pollClosed` says the poll's own clock has passed. That is a third fact
    /// again: the mask's "until you vote" is not a promise the app can keep once
    /// there is no "until" left, and the privacy note beside it ("hiding it until
    /// you vote") would misdescribe a poll that takes no more ballots.
    func maskLine(canVote: Bool = true, pollClosed: Bool = false) -> String? {
        switch self {
        case let .masked(count):
            let who = count == 1 ? "1 person has voted" : "\(count) people have voted"
            if pollClosed { return "\(who)." }
            return canVote ? "\(who). Results appear after you vote." : "\(who)."
        case let .unavailable(reason):
            return reason
        case .shown:
            return nil
        }
    }
}

// MARK: - Agent identity (REQ-AGT-06, ui-direction §1.4)

/// The operator a person may see, and only with a verified attestation.
///
/// `REQ-AGT-06` is a display rule with teeth: an agent whose `operator` has no
/// valid `OperatorAttestation` is shown with **no operator**, not with an
/// unverified one. Encoding that as a type — this value cannot hold a name
/// unless it was built by `verified` — means a view cannot leak an unverified
/// operator by reading an optional. This build verifies no attestations (none
/// reach a shell), so every identity it can build is `.withheld`.
struct OperatorDisclosure: Equatable {
    /// The operator's 32-byte principal. `nil` when withheld.
    let principal: Data?
    /// The operator's display name. `nil` when withheld.
    let name: String?

    static let withheld = OperatorDisclosure(principal: nil, name: nil)

    /// The only way to name an operator: an attestation that verified. Passing
    /// `verified: false` yields `.withheld` even with a principal in hand, so an
    /// unverified claim has nowhere to be stored and therefore nowhere to show.
    static func operatorDisclosure(
        principal: Data, name: String, verified: Bool
    ) -> OperatorDisclosure {
        verified ? OperatorDisclosure(principal: principal, name: name) : .withheld
    }

    var isWithheld: Bool { principal == nil }
}

/// An agent principal's declared identity (RFC 005 §2, RFC 002 §2.3).
///
/// All of it lives in the agent's genesis key-log entry, which is why
/// `operator` cannot change without a new principal. Nothing here is on the wire
/// to a shell yet; the app builds one only when something that *can* verify it
/// supplies it (see `PeopleDirectory`), so the badge and its rule are in place
/// before the data is.
struct AgentIdentity: Equatable {
    /// `RuntimeKind` (RFC 005 §2): closed, not free text.
    enum Runtime: UInt8, CaseIterable {
        case mcpBridge = 0
        case quickPrompt = 1
        case externalClient = 2

        var title: String {
            switch self {
            case .mcpBridge: "Connected agent"
            case .quickPrompt: "Quick prompt"
            case .externalClient: "External client"
            }
        }
    }

    /// `AgentBadge`: a short label, plus an optional model hint.
    struct Badge: Equatable {
        /// 1...32 bytes on the wire, and what the badge shows.
        let label: String
        /// 1...64 bytes when present.
        let modelHint: String?
    }

    let principal: Data
    let badge: Badge
    let runtime: Runtime
    /// The capabilities the identity requested, in ascending order.
    let requested: [GovernanceCapability]
    /// Shown only when an attestation verified (`REQ-AGT-06`).
    let operatorDisclosure: OperatorDisclosure

    /// The badge's words: the label, with the model hint when it is short
    /// enough to sit on a name's line.
    var badgeText: String {
        guard let hint = badge.modelHint, !hint.isEmpty else { return badge.label }
        return "\(badge.label) · \(hint)"
    }

    /// The operator line for a profile card, or `nil` when it must not show.
    var operatorLine: String? {
        guard let name = operatorDisclosure.name else { return nil }
        return "Run by \(name)"
    }

    /// Why there is no operator line, for the card's small print.
    static let operatorWithheldNote =
        "No verified operator attestation reached this device, so no operator is shown."
}

// MARK: - Crystallization (ui-direction §2, RFC 005 §4)

/// A citation on a crystallized post: an exact span of one immutable source.
///
/// The span is a `QuoteSpan` on purpose — it is the app's only byte↔index
/// boundary (RFC 001 §2.2), so a citation can never drift from the words it
/// cites by counting characters instead of bytes.
struct CrystalCitation: Equatable {
    let span: QuoteSpan
}

/// The editorial post being written from a run of messages.
///
/// "Immutable sources left, living post with citations right": the sources are
/// read-only ids, and every citation points back into one of them. Nothing here
/// rewrites a source, and nothing claims the post updates when the chat does.
struct CrystallizationDraft: Equatable {
    /// The rows the post is being written from. Immutable for the session.
    let sources: [Data]
    var title = ""
    var body = ""
    var tags: [String] = []
    private(set) var citations: [CrystalCitation] = []

    init(sources: [Data]) {
        self.sources = sources
    }

    /// Cites a span of one of the sources. Refused when the span is not in a
    /// source, so a post cannot cite words it was not written from.
    @discardableResult
    mutating func cite(_ span: QuoteSpan) -> Bool {
        guard sources.contains(span.node) else { return false }
        guard !citations.contains(where: { $0.span == span }) else { return true }
        citations.append(CrystalCitation(span: span))
        return true
    }

    func citations(of node: Data) -> [CrystalCitation] {
        citations.filter { $0.span.node == node }
    }

    /// The sources no citation points at yet.
    var uncitedSources: [Data] {
        sources.filter { citations(of: $0).isEmpty }
    }

    /// What stands between this draft and a post, or `nil` when it is complete.
    ///
    /// Publishing is the one gap that never clears in this build: there is no
    /// way to submit a `Crystallize` node, and the pane says so instead of
    /// offering a Save that would quietly drop the work.
    func gap(rows: [StreamRow]) -> CrystallizationGap? {
        if sources.isEmpty { return .nothingSelected }
        if title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return .missingTitle }
        if body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return .missingBody }
        let held = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for source in sources where held[source] == nil { return .sourceNotHeld(source) }
        for citation in citations {
            guard let row = held[citation.span.node], let text = row.text else {
                return .sourceNotHeld(citation.span.node)
            }
            guard citation.span.text(in: text) != nil else {
                return .citationNotFound(node: citation.span.node, span: citation.span)
            }
        }
        if !uncitedSources.isEmpty { return .uncitedSources(uncitedSources.count) }
        return .publishingUnavailable
    }
}

/// Why a draft is not a post yet.
enum CrystallizationGap: Equatable {
    case nothingSelected
    case missingTitle
    case missingBody
    case sourceNotHeld(Data)
    case citationNotFound(node: Data, span: QuoteSpan)
    /// Sources the post does not cite. A board post is a claim about a run, so
    /// every source should be visible in it.
    case uncitedSources(Int)
    /// Complete, and still unpublishable in this build.
    case publishingUnavailable

    /// The pane's line. `publishingUnavailable` is the only one that is not the
    /// writer's to fix, and it says so.
    var message: String {
        switch self {
        case .nothingSelected: "Select the messages the post is written from (S)."
        case .missingTitle: "Give the post a headline."
        case .missingBody: "Write the post."
        case .sourceNotHeld: "One of the sources is no longer on this device."
        case .citationNotFound: "A citation no longer points at the words it came from."
        case let .uncitedSources(count):
            count == 1
                ? "One source message is not cited yet."
                : "\(count) source messages are not cited yet."
        case .publishingUnavailable:
            "This build cannot publish a board post yet. Nothing here is saved, so copy it if you "
                + "want to keep it."
        }
    }

    /// Whether the writer can clear it, or whether it is a missing capability of
    /// the app itself.
    var isWritersToFix: Bool { self != .publishingUnavailable }
}

/// An open Duplex split: the run on the left, the post being written on the
/// right, and nothing in the stream changed while it is up.
struct DuplexSession: Equatable {
    let room: Data
    let sources: [Data]
    var draft: CrystallizationDraft

    init(room: Data, sources: [Data]) {
        self.room = room
        self.sources = sources
        draft = CrystallizationDraft(sources: sources)
    }

    /// The sources this device holds, in the *stream's* order.
    ///
    /// `sources` is core's closure (`FfiCarveClosure.nodes`), which is a
    /// `BTreeSet` of `NodeId`s — id-sorted, and ids are per-install random. Drawn
    /// as-is, the left column would read in a different order on every install
    /// and never match the stream beside it. Putting it in `rows` order is
    /// *reading* the timeline order core already gave (`(authored_at_ms,
    /// NodeId)`), not deriving an order here — so this stays inside AGENTS.md
    /// rule 2.
    ///
    /// A source this device no longer holds is left out; the pane names it
    /// separately rather than dropping it silently.
    func sources(in rows: [StreamRow]) -> [StreamRow] {
        let held = Set(sources)
        return rows.filter { held.contains($0.id) }
    }

    /// Sources named by the run that this device cannot draw.
    func sourcesNotHeld(in rows: [StreamRow]) -> [Data] {
        let present = Set(rows.map(\.id))
        return sources.filter { !present.contains($0) }
    }

    /// What the pane says while it is open: it is a draft, and it is not a post.
    static let headline = "Crystallize a run into a board post"

    static let honesty =
        "The messages on the left are immutable. The post on the right is a draft that cites them; "
        + "it does not change when they do. Editing it replaces the unsaved draft in this pane — "
        + "nothing older is kept, so copy it out if you want to keep a version."
}

// MARK: - What this build can honestly offer

/// The three walls between this build and a working proposal card, in one place
/// so the card, the structure pane and the tests cannot disagree about them.
///
/// Each is a real, current fact, and each names what would clear it. None is a
/// stand-in for work this card could have done: reading a proposal's payload,
/// pinning the approval digest and recording a decision are protocol and Hub
/// work, not view work. The issue numbers live in `apps/macos/README.md`
/// (ui-review-checklist rule 6: a person's surface does not cite them).
enum GovernanceAvailability {
    /// Core holds a proposal node and its payload; `FfiEntry` decodes text for
    /// messages, posts and system events only, so a proposal's contents never
    /// reach a shell. Signer, kind and time do (`FfiEntry`).
    static let contentsReason =
        "This build can show a proposal's signer, time and identity, but not what it asks for. "
        + "Proposal contents do not reach this device yet, so there is no action to preview or "
        + "approve here."

    /// RFC 005 §4: an approval carries the `plan_digest` the approver was shown.
    /// The encoding of that digest is not settled across the protocol yet, which
    /// is why a fingerprint this device computes is not an approval.
    static let digestReason =
        "An approval has to carry a digest of the plan it approved, and how that digest is written "
        + "is still being settled for every client. One computed here could not be checked by "
        + "anyone else, so it would not mean an approval."

    /// RFC 005 §4: a proposal decision is a signed node the Hub stores and acts
    /// on atomically. The app has no live Hub session, so nothing would land.
    static let endpointReason =
        "There is no Hub connection yet, so a decision could not be recorded where it counts. "
        + "A decision here would change nothing and look like it had."

    /// RFC 005 §4.3: a ballot is a `Vote` node detached from any topic. Its
    /// target is payload data, and a payload cannot be read here, so this build
    /// can neither send a ballot nor tell whose ballot a node is.
    static let ballotReason =
        "Polls cannot be voted in yet: a ballot has to name the proposal it answers, and this "
        + "build cannot read that from a vote yet."

    /// Tallies stay hidden until you vote, which is the courtesy RFC 005 §4.3
    /// allows. It is not secrecy, and the note beside the mask says so.
    static let tallyReveal: TallyReveal = .afterYouVote

    /// RFC 005 does not say which capability lets a principal vote in a poll
    /// (it fixes one ballot per principal, not a gate). Rather than assume
    /// `React` or `Post`, a poll card says the rule is unset.
    static let ballotPermission: PollContent.BallotPermission = .unpinned(
        reason: "Who may vote in a poll is not settled in the protocol yet, so this build does not "
            + "guess at it."
    )

    /// Why a poll card cannot show a count at all. Distinct from "nobody has
    /// voted": an empty list is not evidence of an empty poll.
    static let tallyReason =
        "This device cannot yet tell which ballots answer this poll — a ballot's target is part "
        + "of its payload, which does not reach a shell — so there is no count to show. The card "
        + "does not show zero, because zero would be a claim about votes it cannot see."

    /// Whether a ballot can be cast at all. A ballot is a `Vote` naming its
    /// proposal, and this build cannot express one, so a poll must not say
    /// "results appear after you vote".
    enum BallotEndpoint: Equatable {
        case none(reason: String)
        case live

        var isLive: Bool { self == .live }
    }

    static let ballotEndpoint = BallotEndpoint.none(reason: ballotReason)

    /// What every card in this build must report, until the digest encoding is
    /// pinned and a Hub session exists.
    static var digestTrust: DigestTrust { .unpinned(reason: digestReason) }
    static var endpoint: DecisionEndpoint { .none(reason: endpointReason) }
}
