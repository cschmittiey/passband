@testable import Passband
import AppKit
import SwiftUI
import XCTest

/// Renders the real window content offscreen into PNGs for review.
///
/// Skipped unless `PASSBAND_SNAPSHOT_DIR` is set (pass it to xcodebuild as
/// `TEST_RUNNER_PASSBAND_SNAPSHOT_DIR=<dir>`). These are pictures for a human,
/// not assertions; the behavior is covered by the other suites.
@MainActor
final class SnapshotTests: XCTestCase {
    private func outputDirectory() throws -> URL {
        guard let path = ProcessInfo.processInfo.environment["PASSBAND_SNAPSHOT_DIR"], !path.isEmpty else {
            throw XCTSkip("set PASSBAND_SNAPSHOT_DIR to render snapshots")
        }
        let url = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func seededModel(hubOnline: Bool = true) async throws -> AppModel {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-snap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let database = directory.appendingPathComponent("core.sqlite")
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        hub.setOnline(hubOnline)
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let model = AppModel(
            client: client, hub: hub, people: world.people, rooms: world.rooms,
            readStore: ReadStateStore(url: directory.appendingPathComponent("read-state.json"))
        )
        await model.load()
        return model
    }

    /// Seeds the demo world and opens it once, so the read position is where
    /// the first launch left it, then writes `count` messages from Ada into
    /// `roomName` and opens a second model — a relaunch arriving to news.
    private func seededModel(withBacklog count: Int, in roomName: String) async throws -> AppModel {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-snap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let database = directory.appendingPathComponent("core.sqlite")
        let readState = directory.appendingPathComponent("read-state.json")
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)

        // First launch: nothing here is news yet.
        let firstLaunch = AppModel(
            client: try CoreClient(databaseURL: database, signer: world.me), hub: hub,
            people: world.people, rooms: world.rooms, readStore: ReadStateStore(url: readState)
        )
        await firstLaunch.load()

        let room = try XCTUnwrap(world.rooms.first { $0.name == roomName })
        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: room.id).last
        var parent = try XCTUnwrap(latest).nodeId
        var ids: [Data] = []
        for index in 1 ... count {
            let entry = try await outside.enqueueText(
                space: room.id, parents: [parent], body: "Written while you were away (\(index))."
            )
            parent = entry.nodeId
            ids.append(entry.nodeId)
        }
        let deliveryHub = DemoHub()
        deliveryHub.expect(ids)
        _ = try await outside.flush(via: deliveryHub, expecting: ids)

        let model = AppModel(
            client: try CoreClient(databaseURL: database, signer: world.me), hub: DemoHub(),
            people: world.people, rooms: world.rooms, readStore: ReadStateStore(url: readState)
        )
        await model.load()
        return model
    }

    /// Renders any view, for surfaces that live in their own window (a sheet).
    private func renderView<Content: View>(_ view: Content, named name: String, dark: Bool = false,
                                          size: NSSize = NSSize(width: 1180, height: 720),
                                          into dir: URL) throws {
        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
            backing: .buffered, defer: false
        )
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.title = "Passband"
        let host = NSHostingView(rootView: view)
        window.contentView = host
        window.orderFrontRegardless()
        for _ in 0 ..< 20 {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        host.layoutSubtreeIfNeeded()
        let frame = window.contentView?.superview ?? host
        guard let rep = frame.bitmapImageRepForCachingDisplay(in: frame.bounds) else {
            return XCTFail("no bitmap for \(name)")
        }
        frame.cacheDisplay(in: frame.bounds, to: rep)
        let png = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        try png.write(to: dir.appendingPathComponent("\(name).png"))
        window.orderOut(nil)
    }

    private func render(_ model: AppModel, named name: String, dark: Bool = false, into dir: URL) throws {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1180, height: 720),
            styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
            backing: .buffered, defer: false
        )
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.title = "Passband"
        let host = NSHostingView(rootView: RootView(model: model))
        window.contentView = host
        window.orderFrontRegardless()
        for _ in 0 ..< 20 {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        host.layoutSubtreeIfNeeded()
        let frame = window.contentView?.superview ?? host
        guard let rep = frame.bitmapImageRepForCachingDisplay(in: frame.bounds) else {
            return XCTFail("no bitmap for \(name)")
        }
        frame.cacheDisplay(in: frame.bounds, to: rep)
        let png = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        try png.write(to: dir.appendingPathComponent("\(name).png"))
        window.orderOut(nil)
    }

    func testRenderReviewSnapshots() async throws {
        let dir = try outputDirectory()

        let launch = try await seededModel()
        try render(launch, named: "1-launch-stream-inspector-closed", into: dir)
        try render(launch, named: "1b-launch-dark", dark: true, into: dir)

        let merge = try await seededModel()
        merge.reply(to: merge.rows[1], adding: false)
        merge.reply(to: merge.rows[3], adding: true)
        merge.draft = "Both answers, one reply."
        merge.inspectorMode = .structure
        merge.inspectorPresented = true
        try render(merge, named: "2-merge-reply-structure-inspector", into: dir)
        try render(merge, named: "2b-merge-reply-dark", dark: true, into: dir)

        let context = try await seededModel()
        context.inspect(context.rows[4])
        try render(context, named: "3-context-inspector-node-id", into: dir)

        let offline = try await seededModel(hubOnline: false)
        offline.draft = "Written while the hub is down."
        await offline.send()
        offline.inspect(try XCTUnwrap(offline.rows.last))
        try render(offline, named: "4-offline-in-outbox", into: dir)

        let encrypted = try await seededModel()
        encrypted.selectRoom(encrypted.rooms.first { $0.section == .direct }?.id)
        encrypted.inspectorPresented = true
        try render(encrypted, named: "5-e2ee-dm-label-not-yet", into: dir)

        // M1-13b: the arrival boundary, the Catch-up card and the Attention pane.
        let arriving = try await seededModel(withBacklog: 4, in: "general")
        arriving.inspectorMode = .attention
        arriving.inspectorPresented = true
        try render(arriving, named: "6-attention-inspector-catch-up", into: dir)
        try render(arriving, named: "6b-attention-inspector-dark", dark: true, into: dir)

        // The four rail marks. The rail itself is a sidebar material and comes
        // out black offscreen (see the README), so the marks are rendered on
        // their own with the same view the rail draws.
        try renderView(
            UnreadModesSnapshot(), named: "7-unread-modes",
            size: NSSize(width: 420, height: 220), into: dir
        )

        // The Command Deck is a sheet; render it on its own so the picture is
        // legible, then the same deck filtered to a verb with no engine path.
        let deck = try await seededModel()
        deck.openDeck()
        try renderView(
            CommandDeckView(model: deck), named: "8-command-deck",
            size: NSSize(width: 560, height: 600), into: dir
        )
        let verbs = try await seededModel()
        verbs.openDeck()
        verbs.deck.query = "c"
        try renderView(
            CommandDeckView(model: verbs), named: "9-command-deck-verb-unavailable",
            size: NSSize(width: 560, height: 600), into: dir
        )

        // M1-13c: the Structure pane with a quote and a selection, the
        // Preview-before-Approve gate, and refusals inline on a row.
        let quoting = try await seededModel()
        let target = quoting.rows[1]
        // A whole-word span: the byte math is right either way, but a snapshot
        // cut mid-word reads as a broken quote rather than a partial one.
        let body = target.text ?? ""
        let words = body.split(separator: " ")
        let selection = words.prefix(3).joined(separator: " ")
        _ = quoting.quote(selection, from: target)
        quoting.draft = "Yes — and the outbox keeps it."
        quoting.inspectorMode = .structure
        quoting.inspectorPresented = true
        try render(quoting, named: "10-structure-quote-and-reply", into: dir)

        // Selection mode with core's closure resolved: the row that was clicked and
        // every in-topic descendant it takes, plus the Preview the gate requires.
        let selecting = try await seededModel()
        selecting.toggleSelectionMode()
        _ = await selecting.select(selecting.rows[1])
        selecting.carveFlow.slug = "tangent"
        _ = await selecting.previewCarve()
        selecting.inspectorMode = .structure
        selecting.inspectorPresented = true
        try render(selecting, named: "11-selection-mode-and-preview", into: dir)

        // A committed carve, with its departure stub and Undo in the stream.
        let carved = try await seededModel()
        carved.toggleSelectionMode()
        _ = await carved.select(carved.rows[1])
        carved.carveFlow.slug = "tangent"
        _ = await carved.previewCarve()
        _ = await carved.apply(.name, slug: "tangent")
        carved.inspectorMode = .structure
        carved.inspectorPresented = true
        try render(carved, named: "12-departure-stub-and-undo", into: dir)

        // Leaving selection mode: Rename and Dissolve act on a whole topic.
        // Frame 13 shows Rename; 13b shows Dissolve preview on a carved topic
        // (with core's move-ledger destination) so both verbs are visually checked.
        let renaming = try await seededModel()
        renaming.carveFlow.verb = .rename
        renaming.carveFlow.topic = renaming.topicsByRoom[renaming.selectedRoomID ?? Data()]?.first?.topicId
        renaming.inspectorMode = .structure
        renaming.inspectorPresented = true
        try render(renaming, named: "13-rename-and-dissolve", into: dir)

        let dissolving = try await seededModel()
        dissolving.toggleSelectionMode()
        _ = await dissolving.select(dissolving.rows[1])
        dissolving.carveFlow.slug = "tangent"
        _ = await dissolving.previewCarve()
        if case let .applied(carvedTopic, _)? = await dissolving.apply(.name, slug: "tangent") {
            dissolving.carveFlow.verb = .unname
            dissolving.carveFlow.topic = carvedTopic
            _ = await dissolving.previewCarve()
        }
        dissolving.inspectorMode = .structure
        dissolving.inspectorPresented = true
        try render(dissolving, named: "13b-dissolve-preview", into: dir)

        // Real stream with inspector CLOSED and a StrandedReply carve refusal
        // attached directly to the offending row (#134 finding 1 & M4).
        let stranded = try await seededModel()
        stranded.inspectorPresented = false
        stranded.toggleSelectionMode()
        _ = await stranded.select(stranded.rows[1])
        _ = await stranded.removeFromSelection(stranded.rows[2])
        try render(stranded, named: "14b-refusal-attached-to-row", into: dir)

        // The typed refusals ui-direction §3.5 names by hand, each with the one
        // click that resolves it. Drawn with the same tokens and the same shape
        // `InlineRefusal` uses, at a size that fits them all, because no single
        // run can produce five refusals at once.
        try renderView(
            RefusalNoteSnapshot(), named: "14-refusals-inline",
            size: NSSize(width: 560, height: 620), into: dir
        )

        try await renderGovernanceFrames(into: dir)
    }
}

/// Refusals as a person reads them: the short chip, the sentence, and the one
/// click that resolves it — for every code ui-direction §3.5 names by hand.
private struct RefusalNoteSnapshot: View {
    private let cases: [(RefusalExplanation, String)] = [
        (
            FfiRefusal.strandedReply(
                topic: Data(repeating: 0x31, count: 16), node: Data(repeating: 0x32, count: 32)
            ).explanation,
            "Stranded reply · Include it adds the offending node"
        ),
        (
            FfiRefusal.wholeTopic(topic: Data(repeating: 0x31, count: 16)).explanation,
            "Whole topic · Rename topic instead"
        ),
        (
            FfiRefusal.duplicateSlug(slug: "general").explanation,
            "Duplicate slug · caught while typing"
        ),
        (
            FfiRefusal.topLevelTopic(topic: Data(repeating: 0x31, count: 16)).explanation,
            "Top-level topic · cannot be dissolved"
        ),
        (FfiRefusal.disconnectedRun.explanation, "Disconnected run · explained, no fake fix"),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text("Refusals, inline")
                .themeFont(Theme.TypeScale.titleBar)
                .foregroundStyle(Roles.ink)
            ForEach(Array(cases.enumerated()), id: \.offset) { _, entry in
                VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                    Text(entry.1)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                    Text(entry.0.summary)
                        .themeFont(Theme.TypeScale.bodySm)
                        .foregroundStyle(Roles.warningOnChip)
                    Text(entry.0.detail)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                    if let recovery = entry.0.recovery {
                        Text("→ \(recovery.title)")
                            .themeFont(Theme.TypeScale.bodySm)
                            .foregroundStyle(Roles.accent)
                    }
                }
                .padding(Theme.Spacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
            }
        }
        .padding(Theme.Spacing.lg)
        // A fixed size, not `.infinity`: an `NSHostingView` with no proposed
        // height resolves `maxHeight: .infinity` to its intrinsic content size,
        // which made this render 1120×14212 with the whole sheet repeated at the
        // bottom. A card set is a fixed-size picture, so it says so.
        .frame(width: 560, height: 620, alignment: .topLeading)
        .background(Roles.canvas)
    }
}

/// The four unread marks side by side, exactly as a rail row draws them.
///
/// The real rail is a sidebar material and renders black in an offscreen
/// capture, so this sheet is the only way a reviewer sees the marks.
private struct UnreadModesSnapshot: View {
    private struct Case: Identifiable {
        let mode: String
        let presentation: UnreadPresentation
        var id: String { mode }
    }

    private let cases = [
        Case(mode: "Counts · 7 unread", presentation: .count(7)),
        Case(mode: "Dots", presentation: .dot),
        Case(mode: "Rhythm · unavailable", presentation: .rhythmUnavailable(reason: RhythmAvailability.reason)),
        Case(mode: "Off", presentation: .none),
        Case(mode: "Always count mentions", presentation: .count(2)),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            Text("Unread display")
                .themeFont(Theme.TypeScale.titleBar)
                .foregroundStyle(Roles.ink)
            ForEach(cases) { item in
                HStack(spacing: Theme.Spacing.sm) {
                    Text(item.mode)
                        .themeFont(Theme.TypeScale.bodyMd)
                        .foregroundStyle(Roles.ink)
                        .frame(width: 190, alignment: .leading)
                    UnreadIndicator(presentation: item.presentation)
                    Spacer(minLength: 0)
                }
            }
        }
        .padding(Theme.Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(Roles.canvas)
    }
}

// MARK: - M1-13d frames

/// The proposal, badge and Duplex frames.
///
/// A real store cannot hold a proposal (nothing can enqueue one), so the proposal
/// frames are rendered from hand-built cards at the sizes a person reads them —
/// the same view the pane draws, with the same gate. The Duplex frames are a real
/// session over a real seeded room.
extension SnapshotTests {
    private func governanceCard(
        _ content: ProposalCard.Content,
        authority: ProposalAuthority = ProposalAuthority(canDecide: true, holdsAction: false),
        author: ProposalAuthorship? = nil,
        agent: AgentIdentity? = nil,
        expires: Date? = nil,
        phase: ProposalCard.Phase = .proposed
    ) -> ProposalCard {
        ProposalCard(
            id: Data(repeating: 0x7A, count: 32),
            author: author ?? ProposalAuthorship(
                signer: Data.demoID("person:Ines"), signerName: "Ines", delegation: .none
            ),
            authored: Date(timeIntervalSince1970: 1_700_000_000),
            content: content,
            expiresAt: expires,
            phase: phase,
            authority: authority,
            agent: agent
        )
    }

    private func agentIdentity() -> AgentIdentity {
        AgentIdentity(
            principal: Data.demoID("agent:curator"),
            badge: AgentIdentity.Badge(label: "Agent", modelHint: "local"),
            runtime: .mcpBridge,
            requested: [.propose],
            operatorDisclosure: OperatorDisclosure.operatorDisclosure(
                principal: Data.demoID("person:Ellie"), name: "Ellie", verified: true
            )
        )
    }

    func renderGovernanceFrames(into dir: URL) async throws {
        // 1. A delegated carve proposal: signer, "on behalf of", the action's
        //    capability, and the gate's reasons in reading order.
        let model = try await seededModel()
        let delegated = governanceCard(
            .action(.nameTopic(slug: "release-notes", tops: [model.rows[1].id, model.rows[2].id])),
            author: ProposalAuthorship(
                signer: Data.demoID("agent:curator"), signerName: "Curator",
                delegation: .verified(.init(principal: Data.demoID("person:Ines"), name: "Ines"))
            ),
            agent: agentIdentity(),
            expires: Date(timeIntervalSince1970: 1_800_000_000)
        )
        try renderView(
            ProposalCardSnapshot(cards: [(delegated, model)]),
            named: "1-proposal-card-delegated", size: NSSize(width: 620, height: 700), into: dir
        )
        try renderView(
            ProposalCardSnapshot(cards: [(delegated, model)]),
            named: "1b-proposal-card-delegated-dark", dark: true,
            size: NSSize(width: 620, height: 700), into: dir
        )

        // 1c/1d. The same card after a real Preview, and after the room moved
        //    under that preview. These are the plan_digest states — a preview is
        //    a property of the model, so this frame is rendered from a model that
        //    really ran one, not from a hand-built `ProposalReview`.
        let previewable = try await seededModel()
        let carved = governanceCard(
            .action(.nameTopic(slug: "release-notes", tops: [previewable.rows[1].id])),
            author: ProposalAuthorship(
                signer: Data.demoID("agent:curator"), signerName: "Curator",
                delegation: .verified(.init(principal: Data.demoID("person:Ines"), name: "Ines"))
            ),
            agent: agentIdentity(),
            expires: Date(timeIntervalSince1970: 1_800_000_000)
        )
        _ = await previewable.previewProposal(carved)
        try renderView(
            ProposalCardSnapshot(cards: [(carved, previewable)]),
            named: "1c-proposal-card-previewed", size: NSSize(width: 620, height: 760), into: dir
        )
        // The room moves, then the open preview is re-checked: the card must say
        // what the preview covered and what the room holds now.
        previewable.draft = "One more message, after the preview."
        await previewable.send()
        await previewable.refreshProposalBasis(carved)
        try renderView(
            ProposalCardSnapshot(cards: [(carved, previewable)]),
            named: "1d-proposal-card-stale", size: NSSize(width: 620, height: 820), into: dir
        )

        // 2. An advisory, which can never be approved, and a poll with a masked
        //    tally until you vote — including the note that it is not secret.
        let advisory = governanceCard(
            .advisory(
                AdvisoryContent(
                    title: "Second mirror in Frankfurt",
                    details: "A mirror closer to the EU members would cut sync time to under a second.",
                    assignees: [.init(principal: Data.demoID("person:Ada"), name: "Ada")]
                )
            ),
            authority: .none
        )
        let poll = governanceCard(
            .poll(
                PollContent(
                    question: "Move design review to Thursdays?",
                    options: ["Thursday", "Keep Tuesday"],
                    multiSelect: false,
                    allowChangeUntilClose: true,
                    closesAt: Date(timeIntervalSince1970: 1_800_000_000),
                    ballotPermission: GovernanceAvailability.ballotPermission
                )
            ),
            authority: .none
        )
        try renderView(
            ProposalCardSnapshot(cards: [(advisory, model), (poll, model)]),
            named: "2-advisory-and-poll", size: NSSize(width: 620, height: 900), into: dir
        )

        // 2b. A poll whose own clock has passed: the chip says Voting closed, the
        //     closing line is past tense, and no decision is offered — the state
        //     nothing on the card used to show.
        let closedPoll = governanceCard(
            .poll(
                PollContent(
                    question: "Move design review to Thursdays?",
                    options: ["Thursday", "Keep Tuesday"],
                    multiSelect: false,
                    allowChangeUntilClose: true,
                    closesAt: Date(timeIntervalSince1970: 1_700_100_000),
                    ballotPermission: GovernanceAvailability.ballotPermission
                )
            ),
            authority: .none
        )
        try renderView(
            ProposalCardSnapshot(cards: [(closedPoll, model)]),
            named: "2b-poll-closed", size: NSSize(width: 620, height: 620), into: dir
        )

        // 2c. An ordinary proposal whose expiry has passed: the chip and the
        //     closing line both say Expired, and Dismiss is still the one open
        //     decision. This used to say "Open for discussion" under a gate that
        //     said Expired.
        let expired = governanceCard(
            .action(.nameTopic(slug: "release-notes", tops: [model.rows[1].id])),
            expires: Date(timeIntervalSince1970: 1_700_100_000)
        )
        try renderView(
            ProposalCardSnapshot(cards: [(expired, model)]),
            named: "2c-proposal-expired", size: NSSize(width: 620, height: 700), into: dir
        )

        // 2d. A Move: no Preview control at all, its own reason for that, and
        //     Approve shut on the missing plan rather than on "Preview first".
        let move = governanceCard(
            .action(.moveRun(tops: [model.rows[1].id], destination: "design-notes"))
        )
        try renderView(
            ProposalCardSnapshot(cards: [(move, model)]),
            named: "2d-move-no-preview", size: NSSize(width: 620, height: 700), into: dir
        )

        // 2e. A proposal projected from a real row: the envelope is readable, the
        //     decision is not, and the card says so instead of calling it open.
        let projectedModel = try await seededModel()
        let directory = projectedModel.people
        let signer = try DemoSigner(name: "Ines")
        let projectedRow = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 0x61, count: 32), author: signer.principal,
                authoredAtMs: 1_700_000_000_000, kind: GovernanceNodeKind.proposal.rawValue,
                parents: [], text: nil, payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: directory, sending: false
        )
        let projected = try XCTUnwrap(
            ProposalProjection.card(
                row: projectedRow, people: directory, now: Date(timeIntervalSince1970: 1_800_000_000)
            )
        )
        try renderView(
            ProposalCardSnapshot(cards: [(projected, projectedModel)]),
            named: "2e-projection-decision-unreadable",
            size: NSSize(width: 620, height: 760), into: dir
        )

        // 2f. The two delegation states a person can tell apart from a verified
        //     certificate: a proposal known not to delegate, and one whose claim
        //     this device could not verify. Frame 2e above is the third state —
        //     no delegation readable at all — and it must not read "no
        //     delegation", because nothing was read.
        let plain = governanceCard(
            .advisory(.init(
                title: "Agree on the wording", details: "Nothing to do but agree.", assignees: []
            )),
            author: ProposalAuthorship(signer: Data.demoID("person:Ines"), signerName: "Ines", delegation: .none)
        )
        let claimed = governanceCard(
            .advisory(.init(
                title: "Agree on the wording", details: "Nothing to do but agree.", assignees: []
            )),
            author: ProposalAuthorship(
                signer: Data.demoID("agent:curator"), signerName: "Curator",
                delegation: .unverified(.init(principal: Data.demoID("person:Ines"), name: "Ines"))
            )
        )
        try renderView(
            ProposalCardSnapshot(cards: [(plain, model), (claimed, model)]),
            named: "2f-delegation-states", size: NSSize(width: 620, height: 820), into: dir
        )

        // 3. The agent identity card, with and without a verified operator.
        let unverified = AgentIdentity(
            principal: Data.demoID("agent:quiet"), badge: .init(label: "Agent", modelHint: nil),
            runtime: .quickPrompt, requested: [.propose, .react],
            operatorDisclosure: .withheld
        )
        try renderView(
            AgentCardSnapshot(identities: [
                ("with a verified operator", agentIdentity()),
                ("no attestation this device can verify", unverified),
            ]),
            named: "3-agent-identity-card", size: NSSize(width: 420, height: 420), into: dir
        )

        // 4. The Duplex split over a real seeded room: sources, a draft, and a
        //    citation pointing at an exact span.
        let duplex = try await seededModel()
        duplex.toggleSelectionMode()
        _ = await duplex.select(duplex.rows[1])
        _ = duplex.beginDuplex()
        if let session = duplex.duplexSession, let source = duplex.rows.first(where: { session.sources.contains($0.id) }),
           let text = source.text {
            let words = text.split(separator: " ").prefix(4).joined(separator: " ")
            if let range = text.utf8Range(of: words) {
                _ = duplex.citeInDuplex(
                    QuoteSpan(node: source.id, start: range.lowerBound, end: range.upperBound)
                )
            }
            duplex.updateDuplex(
                title: "Sessions reconnect on their own",
                body: "After the hub upgrade, existing sessions came back without a restart. "
                    + "Drafts survive too: they are signed when queued, so a retry sends the same node."
            )
        }
        // The inspector is closed for this frame: the split is the subject.
        duplex.inspectorPresented = false
        try render(duplex, named: "4-duplex-split", into: dir)
        if let session = duplex.duplexSession {
            // The pane on its own, in a frame it cannot grow out of: this is how
            // to tell a pane that overflows from a split that mis-sizes it.
            try renderView(
                FixedPane { DuplexPane(session: session, model: duplex) {} },
                named: "4z-duplex-alone-560", size: NSSize(width: 560, height: 700), into: dir
            )
        }
        try render(duplex, named: "4b-duplex-split-dark", dark: true, into: dir)
        duplex.closeDuplex()
        try render(duplex, named: "5-duplex-closed-stream-restored", into: dir)
    }
}

/// One or more proposal cards, at the width the Structure pane gives them.
private struct ProposalCardSnapshot: View {
    let cards: [(ProposalCard, AppModel)]

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                ForEach(Array(cards.enumerated()), id: \.offset) { _, entry in
                    ProposalCardView(card: entry.0, model: entry.1)
                }
            }
            .padding(Theme.Spacing.lg)
        }
        .frame(width: 620, height: cards.count > 1 ? 900 : 700, alignment: .topLeading)
        .background(Roles.canvas)
    }
}

/// The identity card, for two agents with different attestation states.
private struct AgentCardSnapshot: View {
    let identities: [(String, AgentIdentity)]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
            ForEach(Array(identities.enumerated()), id: \.offset) { _, entry in
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(entry.0)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                    AgentCard(identity: entry.1, name: entry.1.badge.label)
                }
                .padding(Theme.Spacing.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: Theme.Radius.md).fill(Roles.card))
            }
        }
        .padding(Theme.Spacing.lg)
        .frame(width: 420, height: 420, alignment: .topLeading)
        .background(Roles.canvas)
    }
}


/// A view pinned to a known size, so a snapshot of it cannot grow to its
/// intrinsic height (which is how `maxHeight: .infinity` in an `NSHostingView`
/// once produced a 1120x14212 frame).
private struct FixedPane<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        content
            .frame(width: 560, height: 700, alignment: .topLeading)
            .background(Roles.canvas)
    }
}
