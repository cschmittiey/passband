@testable import Passband
import XCTest

/// M1-13d: proposal cards, the approval gate, agent display, polls, and the
/// transient Duplex split.
///
/// Two kinds of test live here, kept apart on purpose:
///
/// - **Against a real core database** (`test…InARealStore`), for the things this
///   build can really do: read a row's envelope, project it, open and close the
///   split, and prove the stream is unchanged across it.
/// - **On values**, for the rules a store cannot yet produce a proposal to
///   exercise — no client can enqueue a `Proposal` over the FFI. Those build a
///   `ProposalCard` by hand and assert the gate, so the rule is pinned now and
///   starts biting the day a real proposal exists.
@MainActor
final class GovernanceTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-governance-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var database: URL { directory.appendingPathComponent("core.sqlite") }
    private var readStateURL: URL { directory.appendingPathComponent("read-state.json") }

    private func makeModel(world: DemoWorld, hub: DemoHub) async throws -> AppModel {
        let model = AppModel(
            client: try CoreClient(databaseURL: database, signer: world.me), hub: hub,
            people: world.people, rooms: world.rooms,
            readStore: ReadStateStore(url: readStateURL)
        )
        await model.load()
        return model
    }

    private func seededModel() async throws -> (AppModel, DemoWorld) {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        return (try await makeModel(world: world, hub: hub), world)
    }

    // MARK: - Fixtures

    private func people(_ extra: [AgentIdentity] = []) throws -> PeopleDirectory {
        PeopleDirectory(
            me: try DemoSigner(name: "You"),
            others: try ["Ada"].map { try DemoSigner(name: $0) },
            agents: extra
        )
    }

    private func agent(
        name: String = "Curator", verifiedOperator: String? = nil, requested: [GovernanceCapability] = [.propose]
    ) -> AgentIdentity {
        let principal = Data.demoID("agent:\(name)")
        let operatorPrincipal = Data.demoID("operator:\(verifiedOperator ?? "none")")
        return AgentIdentity(
            principal: principal,
            badge: AgentIdentity.Badge(label: "Agent", modelHint: "local model"),
            runtime: .mcpBridge,
            requested: requested,
            operatorDisclosure: OperatorDisclosure.operatorDisclosure(
                principal: operatorPrincipal,
                name: verifiedOperator ?? "",
                // The rule under test: an unverified attestation cannot name an
                // operator, so passing `false` here must yield `.withheld`.
                verified: verifiedOperator != nil
            )
        )
    }

    /// A card for a proposal with a real action, by default approvable in every
    /// way except this build's two walls — so a test can remove one wall at a
    /// time and see the gate open.
    private func card(
        action: ProposalAction = .nameTopic(slug: "tangent", tops: [Data(repeating: 1, count: 32)]),
        author: ProposalAuthorship? = nil,
        phase: ProposalCard.Phase = .proposed,
        expiresAt: Date? = nil,
        authority: ProposalAuthority = ProposalAuthority(canDecide: true, holdsAction: true),
        content: ProposalCard.Content? = nil,
        agent: AgentIdentity? = nil
    ) -> ProposalCard {
        ProposalCard(
            id: Data(repeating: 0xAB, count: 32),
            author: author ?? ProposalAuthorship(
                signer: Data.demoID("person:Ada"), signerName: "Ada", delegation: .none
            ),
            authored: Date(timeIntervalSince1970: 1_700_000_000),
            content: content ?? .action(action),
            expiresAt: expiresAt,
            phase: phase,
            authority: authority,
            agent: agent
        )
    }

    private let pinned = DigestTrust.pinned
    private let live = DecisionEndpoint.live
    private let me = Data.demoID("person:You")

    private func gate(
        _ card: ProposalCard, review: ProposalReview? = nil, viewer: Data? = nil,
        now: Date = Date(timeIntervalSince1970: 1_800_000_000),
        decision: ProposalReview.Decision = .approve,
        trust: DigestTrust? = nil, endpoint: DecisionEndpoint? = nil,
        steward: Bool = false
    ) -> ApprovalGate {
        ProposalGate.gate(
            card: card, review: review, viewer: viewer ?? me, now: now, decision: decision,
            trust: trust ?? pinned, endpoint: endpoint ?? live, isStewardOrAssignee: steward
        )
    }

    /// A review that has previewed exactly `nodes` and still matches.
    private func reviewed(_ card: ProposalCard, nodes: [Data]) -> ProposalReview {
        var review = ProposalReview(proposal: card.id)
        review.record(
            ReviewedPlan(
                basis: PlanBasis(nodes: nodes), summary: "\(nodes.count) messages",
                computedAt: Date(timeIntervalSince1970: 1_700_000_100)
            )
        )
        return review
    }

    // MARK: - Preview before Approve (ui-direction §3)

    /// The header names the kind of change and the "would do" line states it, so
    /// the two are different sentences (a card that prints one sentence twice
    /// reads as a rendering bug).
    func testTheCardHeaderDoesNotRepeatTheActionLine() {
        let card = self.card(action: .nameTopic(slug: "release-notes", tops: []))
        XCTAssertEqual(card.title, "A new topic · #release-notes")
        if case let .action(action) = card.content {
            XCTAssertEqual(action.summary, "Start #release-notes from 0 starting messages")
            XCTAssertNotEqual(card.title, action.summary)
        } else {
            XCTFail("expected an action")
        }
    }

    /// The acceptance rule: the approval control is unreachable before a Preview
    /// has rendered, whatever else is true.
    func testApproveIsUnreachableUntilAPreviewRendered() {
        let card = self.card()
        let noPreview = gate(card, review: nil)
        XCTAssertFalse(noPreview.isOpen)
        XCTAssertEqual(noPreview.primary, .previewRequired)

        let nodes = [Data(repeating: 1, count: 32)]
        let previewed = gate(card, review: reviewed(card, nodes: nodes))
        XCTAssertTrue(previewed.isOpen, "every other condition is met, so only the preview gated it")
        XCTAssertEqual(previewed.line, "Ready")
    }

    /// A preview that no longer describes the room blocks the decision, and says
    /// which plan it described and what is there now — "plan_digest staleness"
    /// with a cause, not a silent disabled button.
    func testAPreviewGoesStaleWhenTheRoomChangesUnderIt() {
        let card = self.card()
        let reviewedNodes = [Data(repeating: 1, count: 32)]
        var review = reviewed(card, nodes: reviewedNodes)
        review.current = .solved(PlanBasis(nodes: reviewedNodes + [Data(repeating: 2, count: 32)]))

        let stale = gate(card, review: review)
        XCTAssertFalse(stale.isOpen)
        guard case let .planStale(reviewedBasis, nowBasis)? = stale.primary else {
            return XCTFail("expected planStale, got \(String(describing: stale.primary))")
        }
        XCTAssertEqual(reviewedBasis.nodes.count, 1)
        XCTAssertEqual(nowBasis.nodes.count, 2)
        XCTAssertTrue(stale.primary?.detail.contains("1 message") ?? false)
        XCTAssertTrue(stale.primary?.detail.contains("2 messages") ?? false)
    }

    /// A review of *another* proposal never unlocks this one.
    func testAReviewBelongsToItsProposal() {
        let card = self.card()
        var foreign = ProposalReview(proposal: Data(repeating: 0x11, count: 32))
        foreign.record(
            ReviewedPlan(basis: PlanBasis(nodes: [1].map { Data(repeating: UInt8($0), count: 32) }), summary: "1 message", computedAt: Date())
        )
        XCTAssertFalse(gate(card, review: foreign).isOpen)
        XCTAssertEqual(gate(card, review: foreign).primary, .previewRequired)
    }

    /// A dismissal needs no preview: there is no plan to refer to when nothing
    /// would be applied.
    func testDismissDoesNotRequireAPreview() {
        let card = self.card()
        let dismiss = gate(card, decision: .dismiss)
        XCTAssertTrue(dismiss.isOpen, "dismissing applies nothing, so no plan is involved")
    }

    /// But a dismissal is still a decision: where none can be recorded, it is
    /// closed for the same reason Approve is. A card that offers an enabled
    /// Dismiss while saying decisions cannot be recorded is the defect this
    /// pins.
    func testDismissIsClosedWhenNoDecisionCanBeRecorded() {
        let card = self.card()
        let dismiss = gate(card, decision: .dismiss, endpoint: GovernanceAvailability.endpoint)
        XCTAssertFalse(dismiss.isOpen)
        XCTAssertEqual(dismiss.primary, .noEndpoint(reason: GovernanceAvailability.endpointReason))
    }

    /// The unpinned digest is an **approval's** wall: RFC 005 §4 puts the
    /// `plan_digest` in the decision because an approval applies a plan. A
    /// dismissal applies nothing and carries no plan, so quoting the approval
    /// reason beside a disabled Dismiss would explain the wrong decision.
    func testTheDigestWallBlockADismissalNever() {
        let card = self.card()
        let dismiss = gate(card, decision: .dismiss, trust: GovernanceAvailability.digestTrust)
        XCTAssertTrue(dismiss.isOpen, "a dismissal carries no plan digest")
        let approve = gate(card, review: reviewed(card, nodes: [Data(repeating: 1, count: 32)]),
                           trust: GovernanceAvailability.digestTrust)
        XCTAssertEqual(approve.primary, .digestUnpinned(reason: GovernanceAvailability.digestReason))
    }

    // MARK: - Self-approval (REQ-AGT-05)

    /// The author cannot approve, and the refusal comes *before* the preview
    /// complaint so the person is told the real reason first.
    func testTheAuthorCannotApproveAndIsToldWhy() {
        let author = Data.demoID("person:Ada")
        let card = self.card(
            author: ProposalAuthorship(signer: author, signerName: "Ada", delegation: .none)
        )
        let result = gate(card, review: reviewed(card, nodes: [Data(repeating: 1, count: 32)]), viewer: author)
        XCTAssertFalse(result.isOpen)
        guard case let .selfApproval(name, delegator)? = result.primary else {
            return XCTFail("expected selfApproval, got \(String(describing: result.primary))")
        }
        XCTAssertEqual(name, "Ada")
        XCTAssertNil(delegator)
    }

    /// A delegated proposal is self-approval for the delegator too (REQ-AGT-05:
    /// "author **or represented delegator**"), which is the hole two-party review
    /// exists to close.
    func testTheDelegatorCannotApproveADelegatedProposal() {
        let signer = Data.demoID("agent:Curator")
        let delegator = Data.demoID("person:Ellie")
        let card = self.card(
            author: ProposalAuthorship(
                signer: signer, signerName: "Curator",
                delegation: .verified(.init(principal: delegator, name: "Ellie"))
            )
        )
        let nodes = [Data(repeating: 1, count: 32)]
        // A third party may approve it.
        XCTAssertEqual(gate(card, review: reviewed(card, nodes: nodes)).primary, nil)
        // The signer may not…
        let asSigner = gate(card, review: reviewed(card, nodes: nodes), viewer: signer)
        XCTAssertEqual(asSigner.primary, .selfApproval(name: "Curator", delegator: "Ellie"))
        // …and neither may the principal it represents.
        let asDelegator = gate(card, review: reviewed(card, nodes: nodes), viewer: delegator)
        guard case .selfApproval? = asDelegator.primary else {
            return XCTFail("the represented delegator is a self-approval, got \(String(describing: asDelegator.primary))")
        }
    }

    /// A delegation line names both principals and never hides the signer
    /// (RFC 005 §4.2: "never hiding who actually signed the proposal").
    func testADelegationLineNamesBothPrincipals() {
        let authorship = ProposalAuthorship(
            signer: Data.demoID("agent:Curator"), signerName: "Curator",
            delegation: .verified(.init(principal: Data.demoID("person:Ellie"), name: "Ellie"))
        )
        XCTAssertEqual(authorship.line, "Curator (on behalf of Ellie)")
        XCTAssertEqual(authorship.selfApprovalPrincipals().count, 2)
        XCTAssertEqual(ProposalAuthorship(signer: Data(), signerName: "Ada", delegation: .none).line, "Ada")
    }

    // MARK: - Delegation provenance (RFC 005 §4.2)

    /// Only a proposal *known* not to delegate may say "no delegation".
    ///
    /// This is the copy-selection boundary, not a restatement of the optional:
    /// an unreadable payload is a distinct state that a real delegated proposal
    /// also reaches in this build, so printing "no delegation" there hides the
    /// represented principal on exactly the cards provenance exists for. A test
    /// that only asserted `onBehalfOf == nil` could not see it.
    func testOnlyAKnownPlainProposalSaysNoDelegation() {
        let signer = Data.demoID("agent:Curator")
        let ellie = ProposalAuthorship.Delegator(principal: Data.demoID("person:Ellie"), name: "Ellie")

        XCTAssertEqual(
            ProposalAuthorship(signer: signer, signerName: "Curator", delegation: .none).delegationFact,
            "no delegation"
        )
        XCTAssertEqual(
            ProposalAuthorship(signer: signer, signerName: "Curator", delegation: .verified(ellie)).delegationFact,
            "delegation verified"
        )
        XCTAssertEqual(
            ProposalAuthorship(signer: signer, signerName: "Curator", delegation: .unverified(ellie)).delegationFact,
            "delegation unverified"
        )
        let unreadable = ProposalAuthorship(
            signer: signer, signerName: "Curator", delegation: .unreadable
        ).delegationFact
        XCTAssertEqual(unreadable, "delegation not readable on this device")
        XCTAssertFalse(
            unreadable.contains("no delegation"),
            "an unread delegation is not a known absence: \(unreadable)"
        )
        // The state only names a delegator when one was actually read.
        XCTAssertNil(ProposalAuthorship(signer: signer, signerName: "C", delegation: .unreadable).onBehalfOf)
        XCTAssertNil(ProposalAuthorship(signer: signer, signerName: "C", delegation: .unreadable).unverifiedClaim)
        XCTAssertNil(ProposalAuthorship(signer: signer, signerName: "C", delegation: .none).unverifiedClaim)
    }

    /// A projected proposal — the shape every real proposal takes in this build —
    /// reports its delegation as unreadable, and the card's own line says so
    /// (the default `card()` helper's plain authorship is the control).
    func testAProjectedProposalDoesNotClaimItHasNoDelegation() throws {
        let ada = try DemoSigner(name: "Ada")
        let directory = try people()
        let row = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 0x55, count: 32), author: ada.principal,
                authoredAtMs: 1_700_000_000_000, kind: 5, parents: [], text: nil,
                payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: directory, sending: false
        )
        let card = try XCTUnwrap(ProposalProjection.card(row: row, people: directory, now: Date()))
        XCTAssertEqual(card.author.delegation, .unreadable)
        XCTAssertEqual(card.author.delegationFact, "delegation not readable on this device")
        XCTAssertFalse(
            card.author.delegationFact.contains("no delegation"),
            "a proposal whose payload was never decoded cannot be known not to delegate"
        )
    }

    // MARK: - Paired authority (REQ-AGT-08)

    /// `DecideProposals` alone is not enough for a `NameTopic` proposal, and the
    /// gate names the missing half rather than a generic refusal.
    func testApprovalNeedsBothDecideAndTheActionCapability() {
        let card = self.card(
            action: .nameTopic(slug: "tangent", tops: [Data(repeating: 1, count: 32)]),
            authority: ProposalAuthority(canDecide: true, holdsAction: false)
        )
        let nodes = [Data(repeating: 1, count: 32)]
        let result = gate(card, review: reviewed(card, nodes: nodes))
        XCTAssertFalse(result.isOpen)
        XCTAssertEqual(result.primary, .missingActionCapability(.nameTopic))
        XCTAssertTrue(
            result.primary?.summary.contains("Start a topic") ?? false,
            "it names the capability the approval is paired with"
        )
        XCTAssertTrue(
            result.primary?.detail.contains("as well as the right to decide proposals") ?? false,
            "and it says the approval is what needs it, not that the proposal is impossible"
        )
        XCTAssertFalse(
            result.primary?.detail.contains("only someone who may") ?? true,
            "it must not read as \"nobody may approve this proposal\""
        )
        // **The sentence names the right, not a position in a list.** It used to
        // end "...this device has not been granted the first", which points at an
        // order the sentence had already left behind: read back off frame 1c, it
        // sent you looking for which one "first" was. The capability's own words
        // have to appear on both halves, and no ordinal may stand in for them.
        let affordance = try? XCTUnwrap(result.primary?.detail)
        for ordinal in ["the first", "the second"] {
            XCTAssertFalse(
                affordance?.contains(ordinal) ?? false,
                "an ordinal is not a right: “\(ordinal)” in \(affordance ?? "")"
            )
        }
        XCTAssertTrue(
            affordance?.contains("Start a topic") ?? false,
            "the missing right is named where it is missing: \(affordance ?? "")"
        )

        // With the action capability but no decide right, the other half is named.
        let noDecide = self.card(authority: ProposalAuthority(canDecide: false, holdsAction: true))
        XCTAssertEqual(gate(noDecide, review: reviewed(noDecide, nodes: nodes)).primary, .missingDecideProposals)
    }

    /// Every action names the capability paired with `DecideProposals`, so a new
    /// action cannot slip through as "no capability needed".
    func testEveryActionNamesItsPairedCapability() {
        let actions: [ProposalAction] = [
            .nameTopic(slug: "s", tops: []),
            .moveRun(tops: [], destination: "d"),
            .renameTopic(topic: "t"),
            .unnameTopic(topic: "t"),
            .crystallize(board: "b", nodes: 2, title: "T"),
            .applyLabel(code: "spam"),
            .moderate(reason: "r"),
            .updatePrompt(topic: "t"),
            .knockToJoin,
        ]
        for action in actions {
            let capability = action.capability
            let card = self.card(action: action, authority: ProposalAuthority(canDecide: true, holdsAction: false))
            let nodes = action.previewableTops ?? [Data(repeating: 1, count: 32)]
            let result = gate(card, review: reviewed(card, nodes: nodes))
            XCTAssertEqual(
                result.primary, .missingActionCapability(capability),
                "\(action) must pair with \(capability)"
            )
        }
    }

    // MARK: - Closed proposals (REQ-AGT-02)

    func testAClosedProposalCannotBeDecided() {
        let cases: [(ProposalCard.Phase, String)] = [
            (.approved(by: "Ada", at: nil), "Already approved"),
            (.dismissed(by: "Ada", at: nil), "Already dismissed"),
            (.enacted(by: "Ada", at: nil, note: nil), "Already enacted"),
            (.expired, "Expired"),
        ]
        for (phase, expected) in cases {
            let card = self.card(phase: phase)
            let result = gate(card, review: reviewed(card, nodes: [Data(repeating: 1, count: 32)]))
            XCTAssertFalse(result.isOpen, "\(phase) must not be decidable")
            XCTAssertEqual(result.primary?.summary, expected)
        }
    }

    /// Expiry is a fact about the clock, not about a client remembering: a card
    /// whose expiry has passed is closed even while its phase still reads open.
    func testAnExpiredProposalIsClosedByTheClock() {
        let expiry = Date(timeIntervalSince1970: 1_700_000_500)
        let card = self.card(expiresAt: expiry)
        let nodes = [Data(repeating: 1, count: 32)]
        let after = gate(card, review: reviewed(card, nodes: nodes), now: expiry.addingTimeInterval(1))
        XCTAssertEqual(after.primary, .notOpen(.expired))
        let before = gate(card, review: reviewed(card, nodes: nodes), now: expiry.addingTimeInterval(-1))
        XCTAssertTrue(before.isOpen, "before expiry it is still open")
    }

    // MARK: - Advisory (RFC 005 §4.3)

    /// An advisory has nothing to approve, ever — enacting or dismissing is the
    /// only way it closes, and that is said rather than shown as a dead button.
    func testAnAdvisoryHasNothingToApprove() {
        let advisory = AdvisoryContent(
            title: "Second mirror", details: "Spin up a mirror in Frankfurt.",
            assignees: [.init(principal: Data.demoID("person:Ada"), name: "Ada")]
        )
        let card = self.card(authority: .deciding(true), content: .advisory(advisory))
        let approve = gate(card, decision: .approve, steward: true)
        XCTAssertEqual(approve.primary, .advisoryHasNothingToApprove)
        XCTAssertTrue(approve.primary?.detail.contains("enacted or dismissed") ?? false)
        // And it is the only reason: a reader who may decide has no capability gap
        // to report, so the card is not padded with walls that do not apply.
        XCTAssertEqual(approve.blocks.count, 1, "\(approve.blocks)")

        // Enacting an advisory needs no plan: there is no automated action.
        let enact = gate(card, decision: .enacted(note: "done"), steward: true)
        XCTAssertTrue(enact.isOpen)
    }

    /// A steward or assignee may close an advisory even without `DecideProposals`,
    /// which is exactly what RFC 005 §4.3 says; anyone else may not — and
    /// `DecideProposals` is **not** a substitute for either role, which is the
    /// rule the Hub applies before it looks at grants at all.
    func testOnlyAStewardOrAssigneeClosesAnAdvisory() {
        let advisory = AdvisoryContent(
            title: "Schedule an event", details: "",
            assignees: [.init(principal: me, name: "You")]
        )
        let card = self.card(authority: .none, content: .advisory(advisory))
        XCTAssertTrue(gate(card, decision: .dismiss, steward: false).isOpen, "an assignee closes it")
        XCTAssertTrue(
            gate(card, decision: .enacted(note: ""), steward: false).isOpen,
            "and marks it enacted"
        )
        // Not an assignee and no steward: closed to them, and the sentence names
        // what can close it rather than complaining about a grant.
        let stranger = self.card(authority: .none, content: .advisory(advisory))
        let refusal = gate(stranger, viewer: Data.demoID("person:Someone"), decision: .dismiss)
        XCTAssertEqual(
            refusal.primary, .advisoryNeedsStewardOrAssignee(assignees: ["You"])
        )
        XCTAssertTrue(refusal.primary?.detail(for: .dismiss).contains("assigned to You") ?? false)
    }

    /// **The fail-open the round-3 review caught.** A person with `DecideProposals`
    /// who is neither steward nor assignee cannot close an advisory: the Hub
    /// returns from `require_authority` before grants are consulted
    /// (`proposals/mod.rs:535-540`), so a generic decide right is not a role.
    func testDecideProposalsDoesNotCloseAnAdvisory() {
        let advisory = AdvisoryContent(
            title: "Second mirror", details: "",
            assignees: [.init(principal: Data.demoID("person:Ada"), name: "Ada")]
        )
        let withDecide = self.card(authority: .deciding(true), content: .advisory(advisory))
        for decision in [ProposalReview.Decision.dismiss, .enacted(note: "")] {
            let result = gate(withDecide, viewer: me, decision: decision)
            XCTAssertFalse(
                result.isOpen,
                "\(decision.title) must not be open for a non-assignee with DecideProposals"
            )
            XCTAssertEqual(
                result.primary, .advisoryNeedsStewardOrAssignee(assignees: ["Ada"]),
                "\(decision.title) is refused by the role rule, not by a grant"
            )
        }
        // A steward closes it, which is the other half of the same rule.
        XCTAssertTrue(gate(withDecide, decision: .dismiss, steward: true).isOpen)
    }

    /// Dismissing an ordinary action needs the same paired authority an approval
    /// does — the Hub calls `require_authority` for *every* decision. The
    /// no-endpoint wall used to hide this: with a live endpoint the card offered
    /// a Dismiss it could not carry.
    func testDismissNeedsTheSamePairedAuthorityAsAnApproval() {
        let noDecide = self.card(authority: .none)
        let result = gate(noDecide, decision: .dismiss)
        XCTAssertFalse(result.isOpen, "a live endpoint does not make Dismiss free")
        XCTAssertEqual(result.primary, .missingDecideProposals)

        // Half the pairing is still a refusal, and the sentence is about the
        // action's own capability rather than about deciding.
        let halfCapability = self.card(
            authority: ProposalAuthority(canDecide: true, holdsAction: false)
        )
        let dismissed = gate(halfCapability, decision: .dismiss)
        XCTAssertEqual(dismissed.primary, .missingActionCapability(.nameTopic))
        XCTAssertTrue(
            dismissed.primary?.detail(for: .dismiss).contains("Recording this") ?? false,
            "the dismissal panel explains the dismissal: \(dismissed.primary?.detail(for: .dismiss) ?? "")"
        )

        // With both halves it opens, which is what proves the refusal above was
        // about authority and not about the preview.
        let both = self.card(authority: ProposalAuthority(canDecide: true, holdsAction: true))
        XCTAssertTrue(gate(both, decision: .dismiss).isOpen)
    }

    /// Only an advisory can be marked enacted. The Hub refuses the decision on
    /// anything else (`DecisionNotApplicable`), so the control says so instead of
    /// failing on a press.
    func testOnlyAnAdvisoryCanBeMarkedEnacted() {
        let action = self.card(authority: ProposalAuthority(canDecide: true, holdsAction: true))
        let result = gate(action, decision: .enacted(note: ""))
        XCTAssertFalse(result.isOpen)
        XCTAssertTrue(result.blocks.contains(.enactmentNeedsAnAdvisory), "\(result.blocks)")
    }

    /// An expired proposal can no longer be approved or enacted — but it can
    /// still be dismissed, because the Hub's expiry check is `closes`, and a
    /// dismissal closes nothing.
    func testAnExpiredProposalCanStillBeDismissed() {
        let expiry = Date(timeIntervalSince1970: 1_700_000_500)
        let card = self.card(
            expiresAt: expiry, authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let after = expiry.addingTimeInterval(1)
        XCTAssertEqual(
            gate(card, review: reviewed(card, nodes: [Data(repeating: 1, count: 32)]), now: after)
                .primary,
            .notOpen(.expired)
        )
        XCTAssertTrue(
            gate(card, now: after, decision: .dismiss).isOpen,
            "a dismissal applies nothing, so the clock does not close it"
        )
    }

    /// **The panel explains the buttons that are on screen.** An advisory drew the
    /// approval gate's reasons — "Nothing to approve" and the approval's digest
    /// wall — beside Mark enacted and Dismiss, so the person was told why a control
    /// they did not have was unavailable, and not why the ones they did have were
    /// shut.
    func testAnAdvisorysPanelExplainsItsOwnControls() {
        let advisory = AdvisoryContent(
            title: "Second mirror", details: "",
            assignees: [.init(principal: Data.demoID("person:Ada"), name: "Ada")]
        )
        // A person who may decide proposals, but is not a steward or assignee.
        let card = self.card(authority: .deciding(true), content: .advisory(advisory))
        let offered = ProposalGate.offered(
            card: card, review: nil, viewer: me, now: Date(timeIntervalSince1970: 1_800_000_000),
            trust: pinned, endpoint: live
        )
        XCTAssertEqual(
            offered.map(\.decision), [.enacted(note: ""), .dismiss],
            "an advisory offers enact and dismiss, not approve"
        )
        let panels = ProposalGate.reasonPanels(offered)
        XCTAssertEqual(panels.count, 1, "both are closed for the same reason, so it is said once")
        let panel = try? XCTUnwrap(panels.first)
        guard let panel else { return XCTFail("expected a panel") }
        XCTAssertEqual(panel.heading, "Neither decision is available")
        // A panel that covers both controls may name neither of them.
        XCTAssertNil(panel.decision, "the panel speaks for both decisions")
        for block in panel.gate.blocks {
            XCTAssertNotEqual(
                block.summary, "Nothing to approve",
                "an advisory's panel must not explain an approval"
            )
            XCTAssertNotEqual(
                block.summary, "Approvals can't be checked yet",
                "and it must not quote the approval-only digest wall"
            )
        }
        // And its sentence is about "a decision", not one of the two.
        let endpoint = ApprovalBlock.noEndpoint(reason: GovernanceAvailability.endpointReason)
        XCTAssertFalse(
            endpoint.detail(for: ProposalReview.Decision?.none).contains("marking it enacted"),
            "a shared panel must not name one decision: \(endpoint.detail(for: ProposalReview.Decision?.none))"
        )
        XCTAssertTrue(
            endpoint.detail(for: ProposalReview.Decision?.none).contains("a decision could not be recorded"),
            endpoint.detail(for: ProposalReview.Decision?.none)
        )
        XCTAssertEqual(
            panel.gate.primary, .advisoryNeedsStewardOrAssignee(assignees: ["Ada"]),
            "it names the role rule that actually closes these controls"
        )
    }

    /// A card with no decision at all (a poll) draws no reasons panel, and one
    /// whose two decisions are closed for *different* reasons keeps them apart.
    func testReasonPanelsSeparateDifferentCauses() {
        // A poll: no decisions offered, so no panel.
        let poll = self.card(
            authority: .none,
            content: .poll(poll(allowChange: true, closesAt: Date(timeIntervalSince1970: 1_800_000_000)))
        )
        let offered = ProposalGate.offered(
            card: poll, review: nil, viewer: me, now: Date(timeIntervalSince1970: 1_700_000_000),
            trust: pinned, endpoint: live
        )
        XCTAssertTrue(offered.isEmpty, "a poll has no Approve/Dismiss at all")
        XCTAssertTrue(ProposalGate.reasonPanels(offered).isEmpty)

        // Different causes: Dismiss needs no preview, so an unpinned-digest build
        // closes Approve on the digest while Dismiss is open — one panel, for
        // Approve, and it does not pretend to be about Dismiss.
        let card = self.card(authority: ProposalAuthority(canDecide: true, holdsAction: true))
        let mixed = ProposalGate.offered(
            card: card, review: nil, viewer: me, now: Date(timeIntervalSince1970: 1_800_000_000),
            trust: GovernanceAvailability.digestTrust, endpoint: live
        )
        let panels = ProposalGate.reasonPanels(mixed)
        XCTAssertEqual(
            panels.map(\.decision), [.approve],
            "only Approve is closed, and a single closed decision is named"
        )
        XCTAssertEqual(panels.first?.heading, "Approve is not available")
    }

    /// A dismissal's explanation is about dismissing. The defect this pins: both
    /// panels showed the approval's paragraph, so a disabled Dismiss explained a
    /// decision the person was not making.
    func testTheDismissalExplanationIsAboutDismissing() {
        let card = self.card()
        let dismiss = gate(card, decision: .dismiss, endpoint: GovernanceAvailability.endpoint)
        let primary = try? XCTUnwrap(dismiss.primary)
        guard let primary else { return XCTFail("expected a reason") }
        let text = primary.detail(for: .dismiss)
        XCTAssertFalse(text.contains("pproving"), "a dismissal panel must not mention approving: \(text)")
        XCTAssertTrue(text.contains("ismiss"), "it must be about dismissing: \(text)")
        // The approval's own paragraph is unchanged for the approval's panel.
        XCTAssertTrue(primary.detail.contains("decision"))
    }

    // MARK: - Polls (REQ-AGT-09)

    private func poll(allowChange: Bool, closesAt: Date, options: [String] = ["A", "B"]) -> PollContent {
        PollContent(
            question: "Which?", options: options, multiSelect: false,
            allowChangeUntilClose: allowChange, closesAt: closesAt,
            ballotPermission: .pinned(.react)
        )
    }

    /// One principal, one ballot: the later vote replaces the earlier one *only*
    /// when the poll allows changes, and the tally never counts a principal twice.
    func testABallotCountsOncePerPrincipal() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let alice = Data.demoID("person:alice")
        let bob = Data.demoID("person:bob")
        let ballots = [
            PollBallot(principal: alice, choices: [0], abstain: false, authored: closes.addingTimeInterval(-300)),
            PollBallot(principal: alice, choices: [1], abstain: false, authored: closes.addingTimeInterval(-200)),
            PollBallot(principal: bob, choices: [0], abstain: false, authored: closes.addingTimeInterval(-100)),
        ]
        let now = closes.addingTimeInterval(-50)

        // Changes allowed: Alice's latest wins.
        let changing = PollTally.tally(poll(allowChange: true, closesAt: closes), ballots: ballots, now: now)
        XCTAssertEqual(changing.ballotsCounted, 2, "two principals, two ballots")
        XCTAssertEqual(changing.counts, [1, 1], "Alice moved to B, Bob stays on A")
        XCTAssertEqual(changing.ballotsSuperseded, 1)

        // Changes not allowed: her first ballot stands, and the later one is
        // reported rather than silently ignored.
        let fixed = PollTally.tally(poll(allowChange: false, closesAt: closes), ballots: ballots, now: now)
        XCTAssertEqual(fixed.counts, [2, 0], "the first ballot from each principal counts")
        XCTAssertEqual(fixed.ballotsSuperseded, 1)
        XCTAssertEqual(fixed.ballotsCounted, 2)
    }

    /// A ballot cast after close is ignored, and the count of those is reported:
    /// a person whose ballot did not count is told.
    func testBallotsAfterCloseDoNotCountAndAreReported() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let ballots = [
            PollBallot(principal: Data.demoID("a"), choices: [0], abstain: false, authored: closes.addingTimeInterval(-60)),
            PollBallot(principal: Data.demoID("b"), choices: [0], abstain: false, authored: closes.addingTimeInterval(60)),
        ]
        let tally = PollTally.tally(poll(allowChange: true, closesAt: closes), ballots: ballots, now: closes.addingTimeInterval(120))
        XCTAssertEqual(tally.counts, [1, 0])
        XCTAssertEqual(tally.ballotsAfterClose, 1)
        XCTAssertTrue(tally.closed, "closed is a fact about the clock")
    }

    /// An abstention counts as a ballot (it is one principal voting) but not as
    /// a choice.
    func testAnAbstentionIsABallotAndNotAChoice() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let abstainer = PollBallot(
            principal: Data.demoID("c"), choices: [], abstain: true,
            authored: closes.addingTimeInterval(-10)
        )
        let tally = PollTally.tally(poll(allowChange: true, closesAt: closes), ballots: [abstainer], now: closes)
        XCTAssertEqual(tally.counts, [0, 0])
        XCTAssertEqual(tally.abstained, 1)
        XCTAssertEqual(tally.ballotsCounted, 1)
        XCTAssertNil(tally.leading, "an abstention is not a lead")
    }

    /// A tie has no winner: a poll is not an election, and picking one of two
    /// equal counts would be inventing a result.
    func testATieHasNoWinner() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let ballots = [
            PollBallot(principal: Data.demoID("a"), choices: [0], abstain: false, authored: closes.addingTimeInterval(-9)),
            PollBallot(principal: Data.demoID("b"), choices: [1], abstain: false, authored: closes.addingTimeInterval(-8)),
        ]
        let tally = PollTally.tally(poll(allowChange: true, closesAt: closes), ballots: ballots, now: closes)
        XCTAssertTrue(tally.isTie)
        XCTAssertNil(tally.leading)
    }

    /// Masked until you vote (RFC 005 §4.3), and the mask says how many people
    /// have voted — a blank space is not a state.
    func testTalliesAreMaskedUntilYouVote() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let now = closes.addingTimeInterval(-100)
        let content = poll(allowChange: true, closesAt: closes)
        let ballots = [
            PollBallot(principal: Data.demoID("a"), choices: [0], abstain: false, authored: closes.addingTimeInterval(-500)),
        ]
        let masked = TallyDisplay.display(content, ballots: ballots, viewer: me, policy: .afterYouVote, now: now)
        guard case let .masked(count) = masked else { return XCTFail("a live poll masks before you vote") }
        XCTAssertEqual(count, 1)
        XCTAssertTrue(masked.maskLine()?.contains("1 person has voted") ?? false)

        // Once this principal has voted, the tallies show.
        let voted = ballots + [
            PollBallot(principal: me, choices: [1], abstain: false, authored: closes.addingTimeInterval(-400)),
        ]
        guard case .shown = TallyDisplay.display(content, ballots: voted, viewer: me, policy: .afterYouVote, now: now) else {
            return XCTFail("voting reveals the tallies to you")
        }
        // A closed poll shows them to everyone.
        guard case .shown = TallyDisplay.display(content, ballots: ballots, viewer: me, policy: .afterYouVote, now: closes.addingTimeInterval(1)) else {
            return XCTFail("a closed poll shows its tallies")
        }
    }

    /// A malformed viewer ballot counts for nothing and must NOT reveal a live
    /// masked poll tally (#155). A valid ballot or poll close still reveals it,
    /// and unreadable ballot targets stay `.unavailable`.
    func testMalformedViewerBallotDoesNotUnmaskLivePollTally() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let now = closes.addingTimeInterval(-100)
        let singleSelect = poll(allowChange: true, closesAt: closes)
        let otherBallot = PollBallot(
            principal: Data.demoID("a"), choices: [0], abstain: false,
            authored: closes.addingTimeInterval(-500)
        )
        // Two choices on a single-select poll is malformed under `PollTally.wellFormed`.
        let malformedViewer = PollBallot(
            principal: me, choices: [0, 1], abstain: false,
            authored: closes.addingTimeInterval(-400)
        )
        let outOfRangeViewer = PollBallot(
            principal: me, choices: [99], abstain: false,
            authored: closes.addingTimeInterval(-350)
        )
        let abstainWithChoice = PollBallot(
            principal: me, choices: [0], abstain: true,
            authored: closes.addingTimeInterval(-300)
        )
        let withMalformed = [otherBallot, malformedViewer, outOfRangeViewer, abstainWithChoice]

        let masked = TallyDisplay.display(
            singleSelect, ballots: withMalformed, viewer: me, policy: .afterYouVote, now: now
        )
        guard case let .masked(count) = masked else {
            return XCTFail("malformed viewer ballots must keep a live tally masked (#155)")
        }
        XCTAssertEqual(count, 1, "only the valid non-viewer ballot counts")

        // A valid viewer ballot reveals the tally.
        let validViewer = PollBallot(
            principal: me, choices: [1], abstain: false,
            authored: closes.addingTimeInterval(-200)
        )
        guard case let .shown(shownAfterVote) = TallyDisplay.display(
            singleSelect, ballots: withMalformed + [validViewer],
            viewer: me, policy: .afterYouVote, now: now
        ) else {
            return XCTFail("a valid viewer ballot must still reveal the tally")
        }
        XCTAssertEqual(shownAfterVote.ballotsCounted, 2)
        XCTAssertEqual(shownAfterVote.ballotsMalformed, 3)

        // Poll close still reveals the tally even when the viewer only sent malformed ballots.
        guard case .shown = TallyDisplay.display(
            singleSelect, ballots: withMalformed,
            viewer: me, policy: .afterYouVote, now: closes.addingTimeInterval(1)
        ) else {
            return XCTFail("poll close must still reveal the tally")
        }
    }

    /// The close boundary is the Hub's: `now_ms > closes_at_ms`. A poll whose
    /// closing time *is* now is still open, and a ballot authored exactly at close
    /// still counts — the display must not flip a millisecond early.
    func testTheCloseBoundaryMatchesTheHub() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let content = poll(allowChange: true, closesAt: closes)
        let ballot = PollBallot(
            principal: Data.demoID("a"), choices: [0], abstain: false, authored: closes
        )
        // Exactly at close: still open, and the ballot counts.
        let atClose = PollTally.tally(content, ballots: [ballot], now: closes)
        XCTAssertFalse(atClose.closed, "the Hub closes on `now > closes_at`, not `>=`")
        XCTAssertEqual(atClose.counts, [1, 0])
        XCTAssertEqual(atClose.ballotsAfterClose, 0)
        // One millisecond later the poll is closed — but a ballot *authored* at
        // close was in time and still counts, because the Hub judges each ballot
        // by its own `at_ms` against `closes_at`.
        let after = PollTally.tally(content, ballots: [ballot], now: closes.addingTimeInterval(0.001))
        XCTAssertTrue(after.closed)
        XCTAssertEqual(after.counts, [1, 0], "a ballot at close is in time even once the poll closes")
        XCTAssertEqual(after.ballotsAfterClose, 0)
        // A ballot authored a moment after close is the one that does not count.
        let late = PollBallot(
            principal: Data.demoID("b"), choices: [0], abstain: false,
            authored: closes.addingTimeInterval(0.002)
        )
        let closed = PollTally.tally(
            content, ballots: [ballot, late], now: closes.addingTimeInterval(1)
        )
        XCTAssertEqual(closed.counts, [1, 0])
        XCTAssertEqual(closed.ballotsAfterClose, 1)
    }

    /// The first ballot stands when changes are forbidden, and "first" is
    /// `(authored_at_ms, NodeId)` — not the caller's array order. Reversing the
    /// input must not change the answer.
    func testTheFirstBallotIsOrderedNotPositional() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let alice = Data.demoID("person:alice")
        let early = PollBallot(
            principal: alice, choices: [0], abstain: false,
            authored: closes.addingTimeInterval(-300), node: Data(repeating: 0x01, count: 32)
        )
        let late = PollBallot(
            principal: alice, choices: [1], abstain: false,
            authored: closes.addingTimeInterval(-200), node: Data(repeating: 0x02, count: 32)
        )
        let content = poll(allowChange: false, closesAt: closes)
        let now = closes.addingTimeInterval(-100)
        let forwards = PollTally.tally(content, ballots: [early, late], now: now)
        let backwards = PollTally.tally(content, ballots: [late, early], now: now)
        XCTAssertEqual(forwards, backwards, "the tally is a function of the ballots, not their order")
        XCTAssertEqual(forwards.counts, [1, 0], "the earlier ballot is the one that stands")
        XCTAssertEqual(forwards.ballotsSuperseded, 1)
    }

    /// A malformed ballot counts for nothing at all — the Hub's `well_formed`, not
    /// a partial count. Two choices on a single-select poll used to increment both
    /// options.
    func testMalformedBallotsCountForNothing() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let now = closes.addingTimeInterval(-100)
        let single = poll(allowChange: true, closesAt: closes, options: ["A", "B"])
        let malformed: [(String, PollBallot)] = [
            ("two choices on a single-select poll", PollBallot(principal: Data.demoID("a"), choices: [0, 1], abstain: false, authored: now)),
            ("a repeated choice", PollBallot(principal: Data.demoID("b"), choices: [0, 0], abstain: false, authored: now)),
            ("an out-of-range option", PollBallot(principal: Data.demoID("c"), choices: [7], abstain: false, authored: now)),
            ("an empty ballot", PollBallot(principal: Data.demoID("d"), choices: [], abstain: false, authored: now)),
            ("an abstention that also chose", PollBallot(principal: Data.demoID("e"), choices: [0], abstain: true, authored: now)),
        ]
        for (name, ballot) in malformed {
            let tally = PollTally.tally(single, ballots: [ballot], now: now)
            XCTAssertEqual(tally.counts, [0, 0], "\(name) must count for nothing")
            XCTAssertEqual(tally.ballotsCounted, 0, "\(name)")
            XCTAssertEqual(tally.ballotsMalformed, 1, "\(name) is reported, not swallowed")
        }
        // And a multi-select poll accepts two distinct choices, which is what
        // proves the rule is `multiSelect` and not "one choice ever".
        let multi = PollContent(
            question: "Which?", options: ["A", "B", "C"], multiSelect: true,
            allowChangeUntilClose: false, closesAt: closes, ballotPermission: .pinned(.react)
        )
        let tally = PollTally.tally(
            multi,
            ballots: [PollBallot(principal: Data.demoID("f"), choices: [0, 2], abstain: false, authored: now)],
            now: now
        )
        XCTAssertEqual(tally.counts, [1, 0, 1])
        XCTAssertEqual(tally.ballotsMalformed, 0)
    }

    /// **The model's own answer, so the view cannot substitute zero.** The card
    /// draws `AppModel.pollTally`; feeding `TallyDisplay.display` an empty ballot
    /// list instead would answer `.masked(count: 0)`, and the panel would print
    /// "0 people have voted" — a claim about ballots this device cannot read.
    func testTheModelNeverSubstitutesZeroForAnUnreadableTally() async throws {
        let (model, _) = try await seededModel()
        let unreadable = model.pollTally
        guard case let .unavailable(reason) = unreadable else {
            return XCTFail("a build with no readable ballots must say so, got \(unreadable)")
        }
        XCTAssertEqual(reason, GovernanceAvailability.tallyReason)
        let line = unreadable.maskLine(canVote: false) ?? ""
        XCTAssertTrue(line.contains("cannot yet tell which ballots"), line)
        XCTAssertFalse(line.contains("0 people"), "never a count it cannot see: \(line)")

        // What the tempting call would have produced, so the difference is pinned
        // rather than assumed: an empty list is not an empty poll.
        let tempting = TallyDisplay.display(
            PollContent(
                question: "Which?", options: ["A"], multiSelect: false,
                allowChangeUntilClose: false, closesAt: Date(timeIntervalSince1970: 1_800_000_000),
                ballotPermission: .pinned(.post)
            ),
            ballots: [], viewer: model.people.me, policy: .afterYouVote, now: Date()
        )
        XCTAssertNotEqual(tempting, unreadable)
        XCTAssertTrue(tempting.maskLine(canVote: false)?.contains("0 people have voted") ?? false)
    }

    /// **The acceptance rule, on the UI path.** No ballot reaches this device, so
    /// the card must say the count is unavailable rather than draw "0 people have
    /// voted" from an empty list. Empty input is not evidence.
    func testAPollWithNoReadableBallotsShowsNoCountRatherThanZero() {
        let display = TallyDisplay.unavailable(reason: GovernanceAvailability.tallyReason)
        let line = try? XCTUnwrap(display.maskLine(canVote: false))
        let text = line ?? ""
        XCTAssertTrue(text.contains("cannot yet tell which ballots"), text)
        XCTAssertFalse(text.contains("0 people"), "an unavailable tally must never read as zero")
        XCTAssertFalse(text.contains("nobody"), text)
        XCTAssertNil(TallyDisplay.shown(PollTally.tally(
            PollContent(
                question: "Q", options: ["A"], multiSelect: false, allowChangeUntilClose: false,
                closesAt: Date(timeIntervalSince1970: 1), ballotPermission: .pinned(.post)
            ),
            ballots: [], now: Date(timeIntervalSince1970: 2)
        )).maskLine(), "a shown tally has no mask line")
        // And the reason itself never claims a count of zero.
        XCTAssertFalse(GovernanceAvailability.tallyReason.contains("0 "))
    }

    /// The privacy note must never claim a secret ballot (RFC 005 §4.3).
    func testThePollNoteNeverClaimsSecrecy() {
        let note = TallyReveal.privacyNote
        XCTAssertTrue(note.contains("not a secret ballot"))
        XCTAssertFalse(note.contains("anonymous"))
        XCTAssertFalse(note.contains("secret ballot,"), "it must not say ballots are secret")
    }

    /// **A poll does not contradict its own closing time.** The card printed
    /// "Expiry not readable on this device" directly above "Closes Jan 15, 2027",
    /// which is the kind of thing only a person reading the frame catches: a
    /// proposal's expiry is payload data this build cannot read, but a poll's
    /// closing time *is* the poll, and `PollPanel` prints it.
    func testAPollDoesNotClaimItsClosingTimeIsUnreadable() {
        let closes = Date(timeIntervalSince1970: 1_800_000_000)
        let poll = self.card(authority: .none, content: .poll(poll(allowChange: true, closesAt: closes)))
        XCTAssertNil(poll.expiresAt, "a poll's expiry is not a proposal expiry")
        XCTAssertTrue(poll.isPoll)
        // The visible consequence: the card has no closing line of its own, so
        // the only closing time on screen is the one `PollPanel` prints.
        XCTAssertNil(
            poll.closingLine,
            "a poll must not print 'expiry not readable' beside a printed close time"
        )
        // A proposal with an unreadable expiry still says so, which is the other
        // half of the same rule.
        let proposal = self.card()
        XCTAssertEqual(proposal.closingLine?.text, "Expiry not readable on this device")
        XCTAssertEqual(proposal.closingLine?.isWarning, false)
        // And a known expiry is printed once, as a clock fact.
        let dated = self.card(expiresAt: Date(timeIntervalSince1970: 1_800_000_000))
        XCTAssertTrue(dated.closingLine(now: Date(timeIntervalSince1970: 1_700_000_000))?.text.hasPrefix("Closes ") ?? false)
        // Once the clock passes it, the same line says Expired — the header above
        // it must not still say the card is open.
        let past = dated.closingLine(now: Date(timeIntervalSince1970: 1_800_000_001))
        XCTAssertTrue(past?.text.hasPrefix("Expired ") ?? false, past?.text ?? "nil")
        XCTAssertEqual(past?.isWarning, true)
    }

    /// **The header and the gate read the same clock.** A proposal whose expiry
    /// has passed reported `.proposed` to anything reading the stored phase, so
    /// the header said "Open for discussion" while the gate said Expired.
    func testAnExpiredCardDoesNotDisplayAsOpen() {
        let expiry = Date(timeIntervalSince1970: 1_800_000_000)
        let card = self.card(expiresAt: expiry)
        XCTAssertEqual(card.effectivePhase(now: expiry.addingTimeInterval(-1)), .proposed)
        // The Hub's expiry check is `now_ms >= expires_at_ms`, so exactly at the
        // expiry is already closed — one boundary, copied.
        XCTAssertEqual(card.effectivePhase(now: expiry), .expired)
        XCTAssertEqual(card.effectivePhase(now: expiry.addingTimeInterval(1)), .expired)
        XCTAssertFalse(card.isOpen(at: expiry))
        XCTAssertEqual(PhaseChip(phase: card.effectivePhase(now: expiry)).labelForTest, "Expired")
    }

    /// **A poll's close is a display fact too.** `PollTally.closed` had the right
    /// boundary, but nothing on the card used it: a closed poll still said "Open
    /// for discussion" and printed "Closes <a past time>" in the future tense.
    func testAClosedPollDoesNotDisplayAsOpen() {
        let closes = Date(timeIntervalSince1970: 1_800_000_000)
        let card = self.card(authority: .none, content: .poll(poll(allowChange: true, closesAt: closes)))
        // Exactly at close the poll is still open, because the Hub compares
        // `now_ms > closes_at_ms`. That is one millisecond later than a proposal
        // expiry's `>=`, and both are the Hub's, not a guess.
        XCTAssertEqual(card.effectivePhase(now: closes), .proposed)
        XCTAssertEqual(card.effectivePhase(now: closes.addingTimeInterval(0.001)), .pollClosed)
        XCTAssertEqual(
            PhaseChip(phase: card.effectivePhase(now: closes.addingTimeInterval(1))).labelForTest,
            "Voting closed"
        )
        // The gate leads with the kind, before and after the close: a poll has no
        // decisions at all, so its own rule is the reason either way — the close
        // is a display fact, not a gate reason. That also keeps one card from
        // giving Approve and Dismiss two different answers.
        let after = gate(card, now: closes.addingTimeInterval(1), decision: .dismiss)
        XCTAssertEqual(after.primary, .pollHasNothingToApprove)
        let before = gate(card, now: closes.addingTimeInterval(-1), decision: .dismiss)
        XCTAssertEqual(before.primary, .pollHasNothingToApprove)
        XCTAssertEqual(
            gate(card, now: closes.addingTimeInterval(1), decision: .approve).primary,
            .pollHasNothingToApprove
        )
    }

    /// **Dismiss behaves the same for both representations of expiry.** The Hub
    /// exempts Dismiss from its expiry check, and `.notOpen(.expired)` told the
    /// reader "it can still be dismissed" — but a card whose phase was already
    /// `.expired` refused every decision, so the promise and the button
    /// disagreed. A stored `.expired` and a `.proposed` card whose expiry passed
    /// are one fact and must gate identically.
    func testDismissIsOpenOnBothRepresentationsOfExpiry() {
        let expiry = Date(timeIntervalSince1970: 1_800_000_000)
        let after = expiry.addingTimeInterval(1)

        let stored = self.card(phase: .expired)
        let derived = self.card(expiresAt: expiry)

        for (name, card) in [("stored .expired", stored), ("derived from the clock", derived)] {
            XCTAssertTrue(
                gate(card, now: after, decision: .dismiss).isOpen,
                "\(name): a dismissal applies nothing, so the clock does not close it"
            )
            XCTAssertEqual(
                gate(card, now: after, decision: .approve).primary, .notOpen(.expired),
                "\(name): approval is closed by the clock"
            )
            XCTAssertEqual(
                gate(card, now: after, decision: .enacted(note: "")).primary,
                .notOpen(.expired), "\(name): so is enactment"
            )
        }
        // An already-decided proposal is a different fact: nothing reopens it.
        for phase: ProposalCard.Phase in [
            .approved(by: "Ada", at: nil), .dismissed(by: "Ada", at: nil),
            .enacted(by: "Ada", at: nil, note: nil), .decisionUnreadable,
        ] {
            let card = self.card(phase: phase)
            XCTAssertFalse(
                gate(card, now: after, decision: .dismiss).isOpen,
                "\(phase): a decided proposal does not take a second decision"
            )
        }
    }

    /// A poll has no decision pair at all: ballots and its own clock decide it.
    /// Before this, a poll card offered Approve/Dismiss and led with "Preview
    /// first" — advice about a plan a poll cannot have.
    func testAPollHasNoApproveOrDismiss() {
        let closes = Date(timeIntervalSince1970: 1_800_000_000)
        let card = self.card(authority: .none, content: .poll(poll(allowChange: true, closesAt: closes)))
        let approve = gate(card, decision: .approve)
        XCTAssertFalse(approve.isOpen)
        XCTAssertEqual(approve.primary, .pollHasNothingToApprove)
        let dismiss = gate(card, decision: .dismiss)
        XCTAssertFalse(dismiss.isOpen)
        XCTAssertNotNil(
            dismiss.primary,
            "a poll offers no dismissal either, so the reason must be there"
        )
        XCTAssertNotNil(card.previewOmittedReason, "and no Preview section")
        XCTAssertTrue(card.isPoll)
        XCTAssertFalse(card.isAdvisory, "a poll is its own kind, not an advisory")
    }

    /// This build has no ballot permission to assume, so a poll says so.
    func testAPollWithoutASettledBallotRuleSaysSo() {
        let content = PollContent(
            question: "Which?", options: ["A"], multiSelect: false,
            allowChangeUntilClose: false, closesAt: Date(timeIntervalSince1970: 1_800_000_000),
            ballotPermission: GovernanceAvailability.ballotPermission
        )
        let card = self.card(authority: .deciding(false), content: .poll(content))
        let result = gate(card, decision: .dismiss)
        // A poll is never decided by Approve or Dismiss, so that is the leading
        // reason; the unsettled ballot rule follows it, because it is the thing
        // that would let a person actually take part.
        XCTAssertEqual(result.primary, .pollHasNothingToApprove)
        guard case let .ballotPermissionUnpinned(reason)? = result.blocks.first(where: {
            if case .ballotPermissionUnpinned = $0 { return true }
            return false
        }) else {
            return XCTFail("expected the unsettled ballot rule, got \(String(describing: result.blocks))")
        }
        XCTAssertEqual(reason, GovernanceAvailability.ballotPermission.reasonForTest)
    }

    /// A mask must not promise a reveal this build cannot deliver: voting is
    /// impossible here, so "results appear after you vote" would never come true.
    func testAMaskDoesNotPromiseAVoteThatCannotBeCast() {
        let closes = Date(timeIntervalSince1970: 1_700_100_000)
        let content = poll(allowChange: true, closesAt: closes)
        let ballots = [
            PollBallot(principal: Data.demoID("a"), choices: [0], abstain: false,
                       authored: closes.addingTimeInterval(-500)),
        ]
        let masked = TallyDisplay.display(
            content, ballots: ballots, viewer: me, policy: .afterYouVote,
            now: closes.addingTimeInterval(-100)
        )
        XCTAssertTrue(masked.maskLine(canVote: false)?.contains("1 person has voted") ?? false)
        XCTAssertFalse(
            masked.maskLine(canVote: false)?.contains("Results appear") ?? true,
            "a build that cannot record a ballot must not promise the tallies will appear"
        )
        // Where voting is possible the promise is correct and stays.
        XCTAssertTrue(masked.maskLine(canVote: true)?.contains("Results appear after you vote") ?? false)
        XCTAssertFalse(GovernanceAvailability.ballotEndpoint.isLive, "this build cannot record a ballot")
    }

    /// An advisory's enact/dismiss is a decision too: with nowhere to record one,
    /// both are closed — the same rule as Dismiss on a normal proposal.
    func testAnAdvisorysEnactAndDismissAreGatedLikeAnyDecision() {
        let advisory = AdvisoryContent(
            title: "Second mirror", details: "", assignees: [.init(principal: me, name: "You")]
        )
        let card = self.card(authority: .none, content: .advisory(advisory))
        let enact = gate(card, decision: .enacted(note: ""), endpoint: GovernanceAvailability.endpoint)
        let dismiss = gate(card, decision: .dismiss, endpoint: GovernanceAvailability.endpoint)
        XCTAssertFalse(enact.isOpen, "an enactment is a decision")
        XCTAssertFalse(dismiss.isOpen, "a dismissal is a decision")
        XCTAssertEqual(enact.primary, .noEndpoint(reason: GovernanceAvailability.endpointReason))
    }

    // MARK: - Operator attestation (REQ-AGT-06)

    /// An unverified attestation cannot name an operator, and the badge still
    /// draws. The type makes it impossible to store the name, not merely to
    /// render it.
    func testAnUnverifiedAttestationNamesNoOperator() {
        let unverified = agent(verifiedOperator: nil)
        XCTAssertTrue(unverified.operatorDisclosure.isWithheld)
        XCTAssertNil(unverified.operatorDisclosure.name)
        XCTAssertNil(unverified.operatorLine)
        XCTAssertEqual(unverified.badge.label, "Agent", "the badge still says what it is")

        let verified = agent(verifiedOperator: "Ellie")
        XCTAssertFalse(verified.operatorDisclosure.isWithheld)
        XCTAssertEqual(verified.operatorLine, "Run by Ellie")
    }

    /// Passing a principal with `verified: false` yields nothing: there is no
    /// "unverified operator" state to leak.
    func testDisclosureWithholdsAnUnverifiedPrincipal() {
        let disclosure = OperatorDisclosure.operatorDisclosure(
            principal: Data.demoID("op"), name: "Ellie", verified: false
        )
        XCTAssertEqual(disclosure, .withheld)
        XCTAssertNil(disclosure.principal)
    }

    // MARK: - Inline badge is opt-in (ui-direction §1.4)

    func testInlineBadgesAreOffByDefaultAndOptIn() async throws {
        let (model, world) = try await seededModel()
        XCTAssertEqual(model.inlineAgentBadges, .off, "the default is off, as ui-direction §1.4 says")
        // The demo cast are people, so no row wears a badge either way.
        XCTAssertTrue(model.rows.allSatisfy { !model.showsInlineAgentBadge(for: $0) })
        model.inlineAgentBadges = .on
        XCTAssertTrue(
            model.rows.allSatisfy { !model.showsInlineAgentBadge(for: $0) },
            "on still requires the principal to be an agent"
        )
        _ = world
    }

    /// With an agent in the directory, the setting decides — and the profile
    /// identity is available regardless.
    func testAnAgentGetsABadgeOnlyWhenTheSettingIsOn() throws {
        let curator = agent()
        let directory = try people([curator])
        let row = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 3, count: 32), author: curator.principal,
                authoredAtMs: 1_700_000_000_000, kind: 0, parents: [],
                text: "hello", payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: directory, sending: false
        )
        XCTAssertTrue(directory.isAgent(row.author))
        XCTAssertNotNil(directory.identity(of: row.author), "a profile can always show it")
        XCTAssertEqual(InlineAgentBadges.off.isEnabled, false)
        XCTAssertEqual(InlineAgentBadges.on.isEnabled, true)
    }

    // MARK: - Projection from a real store

    /// The room's rows contain no proposal (nothing can enqueue one), so the
    /// Proposals section is empty rather than showing a fabricated card.
    func testARealRoomHasNoProposalCardsAndSaysSo() async throws {
        let (model, _) = try await seededModel()
        XCTAssertTrue(model.proposalCards.isEmpty)
        XCTAssertFalse(GovernanceSurface.readingIsLive.isEmpty)
    }

    /// Every governance kind is recognised by its wire discriminant, so a row
    /// cannot be half-governance.
    func testGovernanceKindsMatchTheWireDiscriminants() {
        XCTAssertEqual(GovernanceNodeKind.allCases.map(\.rawValue), [5, 6, 7, 8, 9])
        XCTAssertEqual(GovernanceNodeKind(rowKind: 5), .proposal)
        XCTAssertNil(GovernanceNodeKind(rowKind: 0), "a message is not governance")
        for kind in GovernanceNodeKind.allCases {
            let row = StreamRow(
                entry: FfiEntry(
                    nodeId: Data(repeating: 1, count: 32), author: Data(repeating: 2, count: 32),
                    authoredAtMs: 0, kind: kind.rawValue, parents: [], text: nil,
                    payloadPresent: true, quotes: [], status: .confirmed
                ),
                people: try! people(), sending: false
            )
            XCTAssertNotNil(row.governanceLine, "\(kind) says what it is instead of 'body unavailable'")
            XCTAssertFalse(row.governanceLine?.contains("purged") ?? true)
        }
    }

    /// **A purged governance row is not a compatibility gap.** Core separates the
    /// two with `payload_present` (`REQ-DAG-12`), and the copy-selection boundary
    /// used to ignore it whenever the row was governance: a proposal whose payload
    /// was taken down said "its details do not reach this device yet", which sends
    /// a person looking for a missing feature instead of showing them that the
    /// content is gone on purpose.
    func testAPurgedGovernanceRowSaysPurgedAndKeepsItsKind() throws {
        let directory = try people()
        func row(payloadPresent: Bool) -> StreamRow {
            StreamRow(
                entry: FfiEntry(
                    nodeId: Data(repeating: 0x60, count: 32), author: Data.demoID("person:Ada"),
                    authoredAtMs: 1_700_000_000_000, kind: GovernanceNodeKind.proposal.rawValue,
                    parents: [], text: nil, payloadPresent: payloadPresent, quotes: [],
                    status: .confirmed
                ),
                people: directory, sending: false
            )
        }

        // Purged: the takedown is the fact, and the kind survives it.
        let purged = row(payloadPresent: false)
        guard case .bodyUnavailable(.purged) = purged.presentation else {
            return XCTFail("core said the payload is gone, so the row must say purged")
        }
        let purgedLine = try XCTUnwrap(purged.governanceLine(for: .purged))
        XCTAssertTrue(purgedLine.contains("proposal"), purgedLine)
        XCTAssertTrue(purgedLine.lowercased().contains("purged"), purgedLine)
        XCTAssertFalse(
            purgedLine.contains("do not reach this device"),
            "a takedown is not a decoder gap: \(purgedLine)"
        )
        // The card agrees, and its gate says so rather than "can't be reviewed".
        let card = try XCTUnwrap(ProposalProjection.card(row: purged, people: directory, now: Date()))
        XCTAssertEqual(card.content, .purged)
        XCTAssertEqual(card.author.delegationFact, "delegation not readable on this device")
        XCTAssertEqual(card.cardTitle, "A proposal whose content was purged")
        XCTAssertEqual(
            card.defaultGate(viewer: me, now: Date(), decision: .approve).primary,
            .contentsPurged
        )
        XCTAssertEqual(card.previewOmittedReason, ProposalCard.purgedNoPlanReason)

        // Unreadable: the compatibility gap, said as one — and it is a different
        // sentence from the purged one.
        let unreadable = row(payloadPresent: true)
        let unreadableLine = try XCTUnwrap(unreadable.governanceLine(for: .unreadable))
        XCTAssertTrue(unreadableLine.contains("do not reach this device"), unreadableLine)
        XCTAssertFalse(unreadableLine.lowercased().contains("purged"), unreadableLine)
        let unreadableCard = try XCTUnwrap(
            ProposalProjection.card(row: unreadable, people: directory, now: Date())
        )
        XCTAssertEqual(unreadableCard.content, .unreadable)
        XCTAssertNotEqual(purgedLine, unreadableLine)
    }

    func testAProposalRowProjectsItsEnvelopeAndAdmitsUnreadableContents() throws {
        let ada = try DemoSigner(name: "Ada")
        let directory = try people()
        let row = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 0x55, count: 32), author: ada.principal,
                authoredAtMs: 1_700_000_000_000, kind: 5, parents: [], text: nil,
                payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: directory, sending: false
        )
        let card = try XCTUnwrap(ProposalProjection.card(row: row, people: directory, now: Date()))
        XCTAssertEqual(card.id, row.id)
        XCTAssertEqual(card.author.signerName, "Ada")
        // Not "no delegation": the payload holding `on_behalf_of` was never
        // decoded, so this device cannot tell a plain proposal from a delegated
        // one. Saying "none" hid the represented principal on real delegated
        // proposals, which reach this projection with the same empty value.
        XCTAssertEqual(card.author.delegation, .unreadable)
        if case .unreadable = card.content {} else {
            XCTFail("a proposal's contents cannot be read here, so the card must say so")
        }
        XCTAssertEqual(card.cardTitle, "A proposal this build cannot read")
        // The gate's first reason, in the state this build is really in.
        XCTAssertEqual(
            card.defaultGate(viewer: me, now: Date(), decision: .approve).primary,
            .contentsUnavailable
        )

        // **The projection must not invent an open lifecycle.** A decision on a
        // proposal is a separate node whose `proposal` field is payload data, so
        // this device cannot tell whether the card was already approved. It used
        // to be projected as `.proposed`, which `PhaseChip` rendered as "Open for
        // discussion" — a fabricated state on a card that may already be closed.
        XCTAssertEqual(card.phase, .decisionUnreadable)
        XCTAssertNotEqual(
            card.effectivePhase(now: Date()), .proposed,
            "an unreadable decision state must never project as open"
        )
        XCTAssertEqual(
            PhaseChip(phase: card.effectivePhase(now: Date())).labelForTest,
            "Decision state unreadable"
        )
        XCTAssertFalse(
            card.isOpen(at: Date()),
            "nothing about a card whose decision is unreadable is open for discussion"
        )
    }

    // MARK: - This build's two walls, named

    /// With every proposal-side condition met, the two properties of this build
    /// are what remain — and each says what it waits for, so the card is never a
    /// dead button with no explanation.
    func testTheBuildsOwnWallsAreNamedAfterEverythingElseIsMet() {
        let card = self.card()
        let nodes = [Data(repeating: 1, count: 32)]
        let review = reviewed(card, nodes: nodes)

        let trustOnly = gate(card, review: review, trust: GovernanceAvailability.digestTrust)
        XCTAssertEqual(trustOnly.primary, .digestUnpinned(reason: GovernanceAvailability.digestReason))
        XCTAssertTrue(trustOnly.primary?.detail.contains("digest") ?? false)

        let endpointOnly = gate(card, review: review, endpoint: GovernanceAvailability.endpoint)
        XCTAssertEqual(endpointOnly.primary, .noEndpoint(reason: GovernanceAvailability.endpointReason))

        let both = gate(
            card, review: review,
            trust: GovernanceAvailability.digestTrust, endpoint: GovernanceAvailability.endpoint
        )
        XCTAssertEqual(both.blocks.count, 2)
        XCTAssertTrue(both.line.hasSuffix("and 1 more"), both.line)
    }

    /// The build reports no capabilities of its own, so a real card says the
    /// reader cannot decide rather than assuming they can.
    func testTheBuildClaimsNoCapabilitiesForTheReader() async throws {
        let (model, _) = try await seededModel()
        let room = try XCTUnwrap(model.selectedRoomID)
        XCTAssertEqual(model.authority(in: room, action: .nameTopic), .none)
        XCTAssertNil(model.people.heldCapabilities(in: room), "no grant has reached this device")
    }

    // MARK: - Copy is for the person, not the repo (ui-review-checklist rule 6)

    /// The string literals on one source line, in order. Good enough for a copy
    /// grep: it splits on `"` and takes the odd-numbered pieces, which is every
    /// literal on a line of hand-written Swift (no multi-line raw strings are
    /// used for UI copy).
    private func literals(in line: String) -> [String] {
        line.split(separator: "\"", omittingEmptySubsequences: false)
            .enumerated()
            .filter { $0.offset % 2 == 1 }
            .map { String($0.element) }
    }

    /// The governing-pane strings are read by people, so they say what happened
    /// and what to do — never an RFC section, a requirement id, an issue number or
    /// an FFI name. `UnreadTests.testEveryVerbNamesItsGap` pins the deck's own
    /// reason; this is the same rule over every string in the governance model and
    /// its views, which is where the proposal copy lives.
    ///
    /// A source grep rather than a string walk: the rule is about the literal that
    /// ships, and a view's interpolations cannot be enumerated at runtime. Comments
    /// are skipped — the README and the code comment are exactly where a citation
    /// belongs.
    func testGovernanceCopyNeverCitesTheRepo() throws {
        let sources = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Passband")
        let files = [
            "Model/Carve.swift",
            "Model/Governance.swift", "Model/GovernancePresentation.swift",
            "Model/ProposalCard.swift", "Model/ProposalRefusal.swift",
            "Model/Refusal.swift", "Views/ProposalCardView.swift", "Views/AgentBadge.swift",
        ]
        let leaks = ["RFC ", "REQ-", "OQ-", "M1-", "passband-core", "FFI ", "preview_carve",
                     "carve_closure", "node_homes", "CreateTopic", "DecideProposals"]
        var found: [String] = []
        for name in files {
            let text = try String(contentsOf: sources.appendingPathComponent(name), encoding: .utf8)
            for (index, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                // A comment is where a citation belongs.
                guard !trimmed.hasPrefix("//") else { continue }
                // Only the literal a person reads: a Swift identifier that happens
                // to spell a word (`missingDecideProposals`) is not UI copy, and
                // matching it would make this test demand a rename instead of a
                // copy fix.
                for literal in literals(in: String(line)) {
                    for leak in leaks where literal.contains(leak) {
                        found.append("\(name):\(index + 1) leaks “\(leak)” in “\(literal)”")
                    }
                }
            }
        }
        XCTAssertTrue(found.isEmpty, found.joined(separator: "; "))
    }

    // MARK: - Proposal refusals (RFC 005 §6)

    func testEveryProposalRefusalHasWordsAndTheRightRecovery() throws {
        for reason in ProposalRefusalReason.allCases {
            let explanation = try XCTUnwrap(
                FfiRefusal.proposal(reason: reason.rawValue).proposalExplanation
            )
            XCTAssertFalse(explanation.summary.isEmpty, "\(reason) has no summary")
            XCTAssertFalse(explanation.detail.isEmpty, "\(reason) has no detail")
        }
        // The two that tell a card its state is out of date offer a real reload;
        // the stale plan offers a new preview; a self-approval offers nothing,
        // because there is nothing the author can do.
        XCTAssertEqual(
            FfiRefusal.proposal(reason: 0).proposalExplanation?.recovery, .refresh
        )
        XCTAssertEqual(
            FfiRefusal.proposal(reason: 3).proposalExplanation?.recovery, .previewAgain
        )
        XCTAssertNil(FfiRefusal.proposal(reason: 4).proposalExplanation?.recovery)
        XCTAssertEqual(
            FfiRefusal.proposal(reason: 2).proposalExplanation?.phase, .expired
        )
    }

    /// An unknown discriminant is not silently mapped to a known one.
    func testAnUnknownProposalRefusalIsNotInvented() {
        XCTAssertNil(FfiRefusal.proposal(reason: 200).proposalExplanation)
        XCTAssertTrue(FfiRefusal.proposal(reason: 200).isProposalRefusal)
        XCTAssertFalse(FfiRefusal.disconnectedRun.proposalExplanation != nil)
    }

    /// A proposal refusal attaches to the card that caused it, never the
    /// page-wide strip (the M1-13c invariant, applied here).
    func testAProposalRefusalLandsOnItsCardAndNotTheErrorStrip() async throws {
        let (model, _) = try await seededModel()
        let card = self.card()
        model.noteProposalRefusal(.proposal(reason: 0), on: card)
        XCTAssertNotNil(model.refusalToShow(for: card))
        XCTAssertNil(model.lastError, "the error strip is for reads that failed")

        // A *different* proposal's card: the refusal must not follow it.
        let other = ProposalCard(
            id: Data(repeating: 0xCD, count: 32), author: card.author,
            authored: card.authored, content: .unreadable, expiresAt: nil,
            phase: .proposed, authority: .none, agent: nil
        )
        XCTAssertNil(model.refusalToShow(for: other), "a refusal never appears on another card")
        model.dismissProposalRefusal()
        XCTAssertNil(model.refusalToShow(for: card))
    }

    // MARK: - Duplex: acceptance (ui-direction §2)

    /// The acceptance criterion, against a real store: the split opens only when
    /// invoked, and closing it restores the stream *unchanged*.
    func testTheDuplexSplitOpensOnlyWhenInvokedAndRestoresTheStream() async throws {
        let (model, _) = try await seededModel()

        // Closed on arrival, with no session for any room.
        XCTAssertEqual(model.duplex, .closed)
        XCTAssertNil(model.duplexSession)
        let before = model.streamLayout
        XCTAssertEqual(before.rowIDs, model.rows.map(\.id))
        XCTAssertNil(before.duplex)
        // A real room has more items than rows (the opening conversation is one
        // `New · N` boundary), so an *item count* is a second, structural check:
        // comparing rows alone let a thrown-in divider pass, because
        // `streamItems` happened to be empty in that fixture.
        XCTAssertFalse(before.items.isEmpty, "the fixture must draw something")
        XCTAssertEqual(before.rowIDs.count, model.rows.count)

        // Invoked: select a run, then open it.
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        let sources = model.selection.members
        XCTAssertFalse(sources.isEmpty)
        XCTAssertTrue(model.beginDuplex())
        let open = model.streamLayout
        XCTAssertEqual(open.rowIDs, before.rowIDs, "opening the split must not touch the rows")
        XCTAssertEqual(open.items, before.items, "nor the items around them")
        XCTAssertEqual(open.items.count, before.items.count, "nor their number")
        let session = try XCTUnwrap(open.duplex)
        XCTAssertEqual(session.sources, sources, "the sources are the resolved run, not the tops")
        XCTAssertEqual(session.room, model.selectedRoomID)

        // Closed: exactly the stream that was there.
        model.closeDuplex()
        let after = model.streamLayout
        XCTAssertEqual(after.rowIDs, before.rowIDs)
        XCTAssertEqual(after.items, before.items)
        XCTAssertEqual(after.items.count, before.items.count)
        XCTAssertNil(after.duplex)
    }

    /// It does not open without a run: "opens only when invoked" includes not
    /// opening by itself when someone presses the verb with nothing selected.
    func testTheSplitDoesNotOpenWithoutARun() async throws {
        let (model, _) = try await seededModel()
        XCTAssertFalse(model.beginDuplex(), "nothing is selected")
        XCTAssertEqual(model.duplex, .closed)
        XCTAssertNil(model.duplexSession)
    }

    /// Esc closes the split first, because it is the innermost transient layer.
    func testEscapeClosesTheSplitBeforeTheInspector() async throws {
        let (model, _) = try await seededModel()
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        _ = model.beginDuplex()
        model.inspectorPresented = true
        XCTAssertTrue(model.popTransientLayer())
        XCTAssertEqual(model.duplex, .closed)
        XCTAssertTrue(model.inspectorPresented, "the split popped before the inspector")
    }

    /// A draft edits the open post and nothing else, and a citation is refused
    /// unless the span really points into one of the sources.
    func testTheDraftCitesOnlyItsOwnSourcesAndRefusesAStraySpan() async throws {
        let (model, _) = try await seededModel()
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        _ = model.beginDuplex()
        let session = try XCTUnwrap(model.duplexSession)
        let source = try XCTUnwrap(model.rows.first { session.sources.contains($0.id) })
        let body = try XCTUnwrap(source.text)

        model.updateDuplex(title: "Headline", body: "The post.")
        XCTAssertEqual(model.duplexSession?.draft.title, "Headline")
        XCTAssertEqual(model.duplexSession?.draft.body, "The post.")

        // A span in a source is accepted.
        let range = try XCTUnwrap(body.utf8Range(of: String(body.prefix(6))))
        let inSource = QuoteSpan(node: source.id, start: range.lowerBound, end: range.upperBound)
        XCTAssertTrue(model.citeInDuplex(inSource))
        XCTAssertEqual(model.duplexSession?.draft.citations.count, 1)
        XCTAssertTrue(model.citeInDuplex(inSource), "the same span twice is still one citation")
        XCTAssertEqual(model.duplexSession?.draft.citations.count, 1)

        // A span in a row that is not a source is refused.
        let stray = try XCTUnwrap(model.rows.first { !session.sources.contains($0.id) })
        let straySpan = QuoteSpan(node: stray.id, start: 0, end: 1)
        XCTAssertFalse(model.citeInDuplex(straySpan), "a post cannot cite outside its sources")
        XCTAssertEqual(model.duplexSession?.draft.citations.count, 1)
    }

    /// Every gap is said, and only the publish wall is not the writer's to fix.
    func testTheDraftSaysWhatItIsStillMissing() async throws {
        let (model, _) = try await seededModel()
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        _ = model.beginDuplex()
        XCTAssertEqual(model.duplexGap(), .missingTitle)

        model.updateDuplex(title: "Headline")
        XCTAssertEqual(model.duplexGap(), .missingBody)

        // Complete but for citations, then complete but unpublishable.
        let session = try XCTUnwrap(model.duplexSession)
        model.updateDuplex(body: "The post.")
        for source in model.rows where session.sources.contains(source.id) {
            if let text = source.text {
                model.citeInDuplex(QuoteSpan(node: source.id, start: 0, end: UInt32(text.utf8.count)))
            }
        }
        XCTAssertEqual(model.duplexGap(), .publishingUnavailable)
        XCTAssertEqual(model.duplexGap()?.isWritersToFix, false, "publishing is this build's gap")
        XCTAssertTrue(CrystallizationGap.missingTitle.isWritersToFix)
    }

    /// A citation whose source has gone is reported, not silently kept: the post
    /// would otherwise claim words nothing here can show.
    func testAGapWithAMissingSourceIsReported() {
        let gone = Data(repeating: 0xEE, count: 32)
        var draft = CrystallizationDraft(sources: [gone])
        draft.title = "T"
        draft.body = "B"
        XCTAssertEqual(draft.gap(rows: []), .sourceNotHeld(gone))
    }

    /// Switching rooms closes a split rather than leaving one room's draft alive
    /// behind another room's stream.
    func testChangingRoomsClosesTheSplit() async throws {
        let (model, _) = try await seededModel()
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        _ = model.beginDuplex()
        XCTAssertNotNil(model.duplexSession)
        let other = try XCTUnwrap(model.rooms.first { $0.id != model.selectedRoomID && $0.hasStream })
        model.selectRoom(other.id)
        XCTAssertEqual(model.duplex, .closed)
    }

    /// **A plan belongs to the room it was previewed in.** A reload of room B used
    /// to re-ask room A's question against B's graph, which answers with unknown
    /// nodes: A's card then showed a refusal for something that never happened,
    /// and stayed wrong because switching rooms does not reload.
    func testAReloadInAnotherRoomDoesNotInvalidateAPlanInTheFirst() async throws {
        let (model, world) = try await seededModel()
        let roomA = try XCTUnwrap(model.selectedRoomID)
        let roomB = try XCTUnwrap(
            world.rooms.first { $0.id != roomA && $0.hasStream }?.id
        )

        // Preview in A.
        let rowsA = model.rows
        let card = self.card(
            action: .nameTopic(slug: "tangent", tops: [rowsA[1].id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let previewed = await model.previewProposal(card)
        XCTAssertTrue(previewed, "core can plan this run in A")
        XCTAssertNil(model.gate(for: card, now: Date()).blocks.first(where: \.isStaleness))
        XCTAssertEqual(model.proposalReviews[card.id]?.room, roomA, "the plan remembers its room")

        // Reload in B — a room whose graph does not hold A's nodes at all.
        model.selectRoom(roomB)
        await model.reloadAll()
        // A's plan is untouched: B's reload never asked A's question.
        let inB = model.proposalReviews[card.id]
        XCTAssertNotNil(inB?.plan, "a reload in another room must not drop A's plan")
        XCTAssertEqual(inB?.current, .solved(try XCTUnwrap(inB?.plan?.basis)), "and must not rewrite its currency")

        // Back in A: the card still reads as current, not as a refusal inherited
        // from B. Switching rooms does not reload, which is exactly why the scope
        // has to be stored rather than read from the room on screen.
        model.selectRoom(roomA)
        let gate = model.gate(for: card, now: Date())
        XCTAssertEqual(gate.blocks.first(where: \.isStaleness), nil, "\(gate.blocks)")
        XCTAssertEqual(
            gate.primary, .digestUnpinned(reason: GovernanceAvailability.digestReason),
            "the only thing standing in the way is this build's own wall"
        )
    }

    /// A review is bound to the room it was computed in, so a re-check in another
    /// room is a no-op rather than a fabricated refusal.
    func testAReviewIsBoundToItsRoom() async throws {
        let (model, world) = try await seededModel()
        let roomA = try XCTUnwrap(model.selectedRoomID)
        let roomB = try XCTUnwrap(world.rooms.first { $0.id != roomA && $0.hasStream }?.id)
        let card = self.card(
            action: .nameTopic(slug: "tangent", tops: [model.rows[1].id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let previewed = await model.previewProposal(card)
        XCTAssertTrue(previewed)
        let plan = try XCTUnwrap(model.proposalReviews[card.id]?.plan)
        XCTAssertEqual(model.proposalReviews[card.id]?.room, roomA)

        // Even with B on screen, an explicit re-check asks A's question in A.
        model.selectRoom(roomB)
        await model.refreshProposalBasis(card)
        XCTAssertEqual(
            model.proposalReviews[card.id]?.current, .solved(plan.basis),
            "the plan re-solved against its own room, not against B"
        )
    }

    // MARK: - Preview binds a plan (the acceptance item, against a real store)

    /// **The model path, not the value:** running the card's Preview has to end
    /// with a plan recorded on *that proposal*, or "Preview first" never changes
    /// and "plan_digest staleness" can never occur.
    ///
    /// This is the test whose absence let `recordProposalPreview` ship with no
    /// caller: the gate's value semantics were pinned, but nothing proved the
    /// app ever reaches them.
    func testPreviewingAProposalRecordsItsPlanAgainstTheRealSolver() async throws {
        let (model, _) = try await seededModel()

        // A proposal over a real run: row 1 is a reply, so its closure is a
        // carveable (not whole-topic) run and `nameTopic` is legal.
        let rows = model.rows
        XCTAssertGreaterThan(rows.count, 2)
        let card = self.card(
            action: .nameTopic(slug: "release-notes", tops: [rows[1].id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )

        // Before a Preview: no plan, and the gate says so.
        XCTAssertNil(model.review(for: card))
        XCTAssertEqual(model.gate(for: card).primary, .previewRequired)

        // Preview runs the same solver the commit would, and records the answer.
        let previewed = await model.previewProposal(card)
        XCTAssertTrue(previewed, "core can resolve and plan this run")
        let review = try XCTUnwrap(model.review(for: card), "Preview records a plan on the card")
        let plan = try XCTUnwrap(review.plan)
        XCTAssertFalse(plan.basis.nodes.isEmpty)
        XCTAssertEqual(review.previewedTops, [rows[1].id], "bound to the rows it was asked about")
        XCTAssertEqual(plan.summary, plan.basis.summary)
        XCTAssertFalse(review.isStale(for: card.id), "a fresh preview describes the room")

        // And the gate that said "Preview first" now says the *next* real reason
        // instead — this build's own walls, not a missing preview.
        let after = model.gate(for: card)
        XCTAssertNotEqual(after.primary, .previewRequired, "the preview is what unlocked that")
        XCTAssertEqual(after.primary, .digestUnpinned(reason: GovernanceAvailability.digestReason))

        // The pane's own selection and flow are the person's: a card preview
        // borrows them and gives them back.
        XCTAssertTrue(model.selection.isEmpty, "a card preview does not leave a selection behind")
    }

    /// Staleness as a *state with a cause*, observed: when the run a preview
    /// described changes, the card reports both counts and Approve closes.
    func testAPreviewOfAProposalGoesStaleWhenTheRunGrows() async throws {
        let (model, _) = try await seededModel()
        let rows = model.rows
        // One reply's run: rows[1] plus its descendants in the topic.
        let tops = [rows[1].id]
        let card = self.card(
            action: .nameTopic(slug: "tangent", tops: tops),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let previewed = await model.previewProposal(card)
        XCTAssertTrue(previewed)
        let reviewed = try XCTUnwrap(model.review(for: card)?.plan?.basis.nodes)
        XCTAssertFalse(reviewed.isEmpty)

        // The room moves: a message lands in the same topic, below the run.
        model.toggleSelectionMode()
        _ = await model.select(model.rows.last ?? rows[0])
        model.toggleSelectionMode()
        model.draft = "and one more thing"
        await model.send()
        XCTAssertNil(model.lastError)

        // Re-solving the same question is what observes the change.
        await model.refreshProposalBasis(card)
        let gate = model.gate(for: card)
        guard case let .planStale(before, now)? = gate.primary else {
            return XCTFail("expected planStale, got \(String(describing: gate.primary))")
        }
        XCTAssertEqual(before.nodes.count, reviewed.count)
        XCTAssertGreaterThan(now.nodes.count, before.nodes.count, "the run grew under the preview")
        XCTAssertTrue(gate.primary?.detail.contains(before.summary) ?? false)
        XCTAssertTrue(gate.primary?.detail.contains(now.summary) ?? false)
    }

    /// A Preview that refuses leaves no plan behind, and a plan can never be
    /// borrowed by a card asking a different question.
    func testARefusedPreviewLeavesNoPlanAndAPlanCannotBeBorrowed() async throws {
        let (model, _) = try await seededModel()
        let rows = model.rows

        // The whole topic in one run: `Name` refuses that (RFC 001 §3.3), so the
        // preview answers with a refusal instead of a plan.
        let wholeTopic = self.card(
            action: .nameTopic(slug: "everything", tops: [rows[0].id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let refused = await model.previewProposal(wholeTopic)
        XCTAssertFalse(refused)
        XCTAssertNil(model.review(for: wholeTopic), "a refused preview records no plan")
        XCTAssertNotNil(
            model.previewRefusal(for: wholeTopic),
            "and it says why, on the card, in the solver's own words"
        )

        // A plan is bound to the run it was computed for. Recorded against one
        // question, it must not answer another — even for the same proposal id.
        let asked = self.card(
            action: .nameTopic(slug: "tangent", tops: [rows[1].id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        let previewed = await model.previewProposal(asked)
        XCTAssertTrue(previewed)
        XCTAssertNotNil(model.review(for: asked)?.plan)

        let other = ProposalCard(
            id: asked.id, author: asked.author, authored: asked.authored,
            content: .action(.nameTopic(slug: "tangent", tops: [rows[2].id])),
            expiresAt: nil, phase: .proposed, authority: asked.authority, agent: nil
        )
        XCTAssertNil(model.review(for: other), "a plan answers the run it was asked about")
        XCTAssertEqual(model.gate(for: other).primary, .previewRequired)

        // And a Preview that refuses drops the plan recorded for the same
        // proposal: leaving it would draw "Previewed" beside a refusal, and let
        // the gate pass on a plan nobody just saw.
        let refusedAgain = ProposalCard(
            id: asked.id, author: asked.author, authored: asked.authored,
            content: .action(.nameTopic(slug: "everything", tops: [rows[0].id])),
            expiresAt: nil, phase: .proposed, authority: asked.authority, agent: nil
        )
        let refusedSecond = await model.previewProposal(refusedAgain)
        XCTAssertFalse(refusedSecond)
        XCTAssertNil(model.review(for: asked)?.plan, "the refused preview took the old plan with it")
    }

    /// An advisory (or any non-carve action) has nothing to preview, and says so
    /// instead of offering a control that cannot answer.
    func testANonCarveActionHasNothingToPreview() async throws {
        let (model, _) = try await seededModel()
        let advisory = self.card(
            authority: .none,
            content: .advisory(
                AdvisoryContent(title: "Mirror", details: "A second mirror.", assignees: [])
            )
        )
        let previewed = await model.previewProposal(advisory)
        XCTAssertFalse(previewed)
        XCTAssertNil(model.review(for: advisory))
        // And no card-wide plan was created as a side effect.
        XCTAssertTrue(model.proposalReviews.isEmpty)

        // Each kind says its own true reason. The one thing an advisory must not
        // say is that its contents are unreadable: its own rationale is on screen
        // right above the sentence.
        XCTAssertEqual(advisory.previewOmittedReason, ProposalCard.advisoryNoPlanReason)
        XCTAssertFalse(
            advisory.previewOmittedReason?.contains("not what it asks for") ?? true,
            "an advisory with visible contents must not claim they are unreadable"
        )
        let poll = self.card(
            authority: .none,
            content: .poll(
                PollContent(
                    question: "Thursdays?", options: ["Yes", "No"], multiSelect: false,
                    allowChangeUntilClose: true, closesAt: Date(timeIntervalSince1970: 1_900_000_000),
                    ballotPermission: .pinned(.post)
                )
            )
        )
        XCTAssertEqual(poll.previewOmittedReason, ProposalCard.pollNoPlanReason)
        XCTAssertNotEqual(advisory.previewOmittedReason, poll.previewOmittedReason)
        // And an unreadable card is the only one that says contents are missing.
        let unreadable = self.card(authority: .none, content: .unreadable)
        XCTAssertEqual(unreadable.previewOmittedReason, GovernanceAvailability.contentsReason)
    }

    /// **A Move is not previewable here, and says so instead of half-previewing.**
    ///
    /// The Hub's Move dry run calls `move_run` with the destination and folds
    /// whether the source topic survives into the digest
    /// (`crates/passband-hub/src/proposals/mod.rs:856-864`). `preview_carve` only
    /// answers which messages the run holds, so a Move preview built on it would
    /// record a plan while leaving the destination unchecked — and an approval
    /// refers to that plan. This build has no read-only move solver, so the card
    /// offers no Preview and names the wall.
    func testAMoveOffersNoPreviewBecauseItsDestinationCannotBeChecked() async throws {
        let (model, _) = try await seededModel()
        let rows = model.rows

        // A Move card over a real run, with a destination that is not a topic in
        // this store — the exact case a carve-only preview would have called fine.
        let move = self.card(
            action: .moveRun(tops: [rows[1].id], destination: "a-topic-that-does-not-exist"),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )
        guard case let .action(action) = move.content else { return XCTFail("expected an action card") }
        XCTAssertNil(action.previewableTops, "Move must not offer a carve-only preview")

        // The control is not offered, and the reason is per action — not the
        // generic "a different kind of action" sentence that said nothing.
        let reason = try XCTUnwrap(move.previewUnavailableReason)
        XCTAssertTrue(reason.contains("where the messages would land"), reason)
        XCTAssertFalse(
            reason.contains("This build previews carves and moves"),
            "the old sentence promised Move previews, which is the defect"
        )
        XCTAssertNotEqual(
            reason, (self.card(action: .renameTopic(topic: "t"))).previewUnavailableReason,
            "a rename and a move are refused for different reasons"
        )
        // A rename's reason is structural, a move's is a missing solver.
        XCTAssertTrue(
            self.card(action: .renameTopic(topic: "t")).previewUnavailableReason?
                .contains("cannot change what a topic holds") ?? false
        )

        // Pressing it anyway records nothing at all.
        let previewed = await model.previewProposal(move)
        XCTAssertFalse(previewed)
        XCTAssertNil(model.review(for: move), "no plan was recorded for a half-checked move")
        // And Approve is therefore still blocked, on an honest reason rather than
        // "Preview first" — which would point at a control the card does not
        // draw. The card can never approve a move nobody verified.
        guard case let .actionPlanUnavailable(reason)? = model.gate(for: move).primary else {
            return XCTFail("expected the missing-plan reason, got \(String(describing: model.gate(for: move).primary))")
        }
        XCTAssertTrue(reason.contains("where the messages would land"), reason)
    }

    /// **The fail-open edge.** A refreshed proposal must not count as current when
    /// the *full* Preview now refuses.
    ///
    /// The node set is unchanged in this scenario, so comparing closures alone
    /// reports "current": a `Name` previewed over one reply is legal, and after
    /// that reply's run is carved into its own topic the closure for the same top
    /// is the same set of nodes — but the run is now the whole topic, which
    /// `Name` refuses (`WholeTopic`) and `CarvePlan.permits(.name)` forbids. The
    /// old plan therefore cannot be the plan an approval refers to.
    func testARefreshFailsClosedWhenTheActionCanNoLongerBePreviewed() async throws {
        let (model, _) = try await seededModel()
        let rows = model.rows
        let tip = rows[1]
        let card = self.card(
            action: .nameTopic(slug: "tangent", tops: [tip.id]),
            authority: ProposalAuthority(canDecide: true, holdsAction: true)
        )

        let previewed = await model.previewProposal(card)
        XCTAssertTrue(previewed)
        let reviewed = try XCTUnwrap(model.review(for: card)?.plan?.basis.nodes)
        XCTAssertFalse(reviewed.isEmpty)
        XCTAssertNil(model.gate(for: card).blocks.first { $0.isStaleness }, "current to start with")

        // The room really changes: Structure carves that very run into a topic.
        model.toggleSelectionMode()
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case .applied = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the carve must land, or the scenario is not the one under test")
        }

        // The closure for the same top is still the same set of nodes — which is
        // exactly why a closure-only refresh could not tell this had happened.
        let client = try CoreClient(databaseURL: database, signer: try DemoSigner(name: "You"))
        let closure = try await client.carveClosure(
            space: try XCTUnwrap(model.selectedRoomID), tops: [tip.id]
        )
        guard case let .run(run) = closure else { return XCTFail("the run still resolves") }
        XCTAssertEqual(Set(run.nodes), Set(reviewed), "the members did not change; the verdict did")

        // No extra nudge: the commit already reloaded the room, and the reload is
        // what re-checks open previews. This is the path a person actually takes.
        let gate = model.gate(for: card)
        guard case let .planNoLongerApplies(reason)? = gate.blocks.first(where: \.isStaleness) else {
            return XCTFail("expected the refusal to close the plan, got \(String(describing: gate.blocks))")
        }
        XCTAssertTrue(reason.lowercased().contains("whole topic"), reason)
        XCTAssertFalse(gate.isOpen, "an approval cannot refer to a plan the solver now refuses")

        // And explicitly re-checking says the same thing, so the answer is the
        // model's, not a side effect of one call order.
        await model.refreshProposalBasis(card)
        XCTAssertEqual(model.gate(for: card).blocks.first(where: \.isStaleness), .planNoLongerApplies(reason: reason))
        XCTAssertFalse(model.gate(for: card).isOpen)
    }

    /// A re-check that cannot answer is not evidence that the plan holds: the card
    /// fails closed rather than leaving Approve open on an unverified plan.
    func testAnUnansweredRefreshIsNotACurrentPlan() {
        let card = self.card()
        let nodes = [Data(repeating: 1, count: 32)]
        var review = reviewed(card, nodes: nodes)
        review.current = .unknown
        let gate = self.gate(card, review: review)
        XCTAssertFalse(gate.isOpen)
        XCTAssertEqual(gate.primary, .planUnchecked(reason: ApprovalBlock.uncheckedReason))
        // And the line beside the Preview control says the same thing, so a person
        // who scrolled past the panel still sees why the plan does not count.
        XCTAssertEqual(
            gate.previewStateLine,
            "This preview has not been checked against the room since it ran."
        )
    }

    // MARK: - Duplex sources read in the stream's order

    /// The left column is the run in the timeline's order, not core's id-sorted
    /// closure: the closure is a `BTreeSet<NodeId>`, and ids are per-install
    /// random, so drawing it directly gives a different reading order per
    /// install and never matches the stream beside it.
    func testDuplexSourcesAreOrderedAsTheStreamReadsThem() async throws {
        let (model, _) = try await seededModel()
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        XCTAssertTrue(model.beginDuplex())
        let session = try XCTUnwrap(model.duplexSession)
        XCTAssertGreaterThan(session.sources.count, 1, "one source cannot show an order")

        // The open pane's left column is the stream's subsequence of the run —
        // whichever order core's closure happened to come back in.
        let drawn = session.sources(in: model.rows)
        XCTAssertEqual(drawn.map(\.id), model.rows.filter { session.sources.contains($0.id) }.map(\.id))
        let timelinePositions = drawn.map { row in
            model.rows.firstIndex(where: { $0.id == row.id }) ?? -1
        }
        XCTAssertEqual(timelinePositions, timelinePositions.sorted())

        // Deterministic half: a run whose closure order is *not* the stream's
        // order must still be drawn in the stream's order. A fixture whose two
        // orders happen to coincide would prove nothing, and node ids are random
        // per install, so this cannot rely on the seeded store.
        let rows = model.rows
        let run = rows.prefix(3).map(\.id)
        let session2 = DuplexSession(room: try XCTUnwrap(model.selectedRoomID), sources: run.reversed())
        XCTAssertEqual(session2.sources(in: rows).map(\.id), run, "drawn in the stream's order")
        XCTAssertNotEqual(session2.sources, run, "and the session really did hold them reversed")
        XCTAssertEqual(session2.sourcesNotHeld(in: rows), [], "every source is held here")
        XCTAssertEqual(
            session2.sourcesNotHeld(in: Array(rows.dropFirst())),
            [run[0]],
            "a source this device lost is named, not silently dropped"
        )
    }

    // MARK: - Command Deck

    /// `crystallize` really runs now, and `propose` still says plainly that it
    /// does nothing — in a person's words, with no issue numbers.
    func testCrystallizeIsAvailableAndProposeNamesItsGap() {
        XCTAssertEqual(DeckVerb.allCases.map(\.rawValue), ["carve", "move", "crystallize", "propose"])
        XCTAssertNil(DeckVerb.crystallize.missing)
        XCTAssertTrue(DeckVerb.crystallize.isAvailable)
        let propose = DeckVerb.propose.missing ?? ""
        XCTAssertFalse(propose.isEmpty)
        XCTAssertTrue(propose.contains("not"), propose)
        for leak in ["#", "passband-core", "FFI", "M1-", "RFC ", "enqueue"] {
            XCTAssertFalse(propose.contains(leak), "propose leaks “\(leak)”: \(propose)")
        }
    }
}

private extension PollContent.BallotPermission {
    /// The reason, for a test that asserts the gate quotes it.
    var reasonForTest: String {
        if case let .unpinned(reason) = self { return reason }
        return ""
    }
}
