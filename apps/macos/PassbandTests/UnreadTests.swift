@testable import Passband
import XCTest

/// Unread display, the arrival boundary and the Command Deck.
///
/// Everything runs against a real `passband-core` database in a temp dir, like
/// `AppModelTests`: the read position is this device's, but what it counts is
/// core's timeline.
@MainActor
final class UnreadTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-unread-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var database: URL { directory.appendingPathComponent("core.sqlite") }
    private var readStateURL: URL { directory.appendingPathComponent("read-state.json") }

    private func makeModel(
        world: DemoWorld, hub: DemoHub, readState: URL? = nil
    ) async throws -> AppModel {
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let model = AppModel(
            client: client, hub: hub, people: world.people, rooms: world.rooms,
            readStore: ReadStateStore(url: readState ?? readStateURL)
        )
        await model.load()
        return model
    }

    private func seededWorld() throws -> (DemoWorld, DemoHub) {
        (try DemoWorld(), DemoHub())
    }

    // MARK: The read cursor

    /// A fresh install reads what is already there: the opening conversation is
    /// history, not news.
    func testFirstLaunchStartsRead() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        XCTAssertEqual(model.totalUnread, 0)
        XCTAssertNil(model.dividerBoundary(for: try XCTUnwrap(model.selectedRoomID)))
        XCTAssertFalse(hasDivider(model.streamItems))
    }

    /// Someone else writes while the app is closed. After a relaunch the rail
    /// counts it and the divider sits at the exact boundary the old session
    /// left — the acceptance criterion for issue #13.
    func testNewDividerLandsAfterRelaunch() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })

        let first = try await makeModel(world: world, hub: hub)
        let readBeforeRelaunch = first.rows.count
        XCTAssertEqual(readBeforeRelaunch, 5)

        // Two lines arrive from someone else while the app is not running.
        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: general.id).last
        let tip = try XCTUnwrap(latest)
        var newIDs: [Data] = []
        for text in ["came in later", "and this one too"] {
            let entry = try await outside.enqueueText(space: general.id, parents: [tip.nodeId], body: text)
            newIDs.append(entry.nodeId)
        }
        let deliveryHub = DemoHub()
        deliveryHub.expect(newIDs)
        _ = try await outside.flush(via: deliveryHub, expecting: newIDs)

        // The relaunched app opens `general`, so it draws the arrival it found.
        let relaunched = try await makeModel(world: world, hub: DemoHub())
        XCTAssertEqual(relaunched.streamItems.count, readBeforeRelaunch + newIDs.count + 1)

        guard let dividerIndex = relaunched.streamItems.firstIndex(where: isDivider),
              case let .newDivider(count, lost) = relaunched.streamItems[dividerIndex]
        else { return XCTFail("no New · N divider after relaunch") }
        XCTAssertEqual(count, 2)
        XCTAssertFalse(lost, "the boundary node is still in the store")

        // The divider sits between the rows read before the restart and the
        // first new one, not at the top of the room.
        let before = relaunched.streamItems[..<dividerIndex].compactMap { rowID($0) }
        let after = relaunched.streamItems[(dividerIndex + 1)...].compactMap { rowID($0) }
        XCTAssertEqual(before.count, readBeforeRelaunch)
        // Two messages authored in the same millisecond are ordered by core's
        // causal tie-break (#92), so compare the set, not the order.
        XCTAssertEqual(Set(after), Set(newIDs))
        XCTAssertTrue(newIDs.contains(try XCTUnwrap(relaunched.jumpTarget(for: general.id))))
    }

    /// Launching into a room with new messages draws the divider; coming back
    /// to it later, with nothing new since, does not.
    func testDividerIsDrawnOnLaunchThenClearsOnTheNextVisit() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        let design = try XCTUnwrap(world.rooms.first { $0.name == "design-review" })
        _ = try await makeModel(world: world, hub: hub)

        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: general.id).last
        let entry = try await outside.enqueueText(
            space: general.id, parents: [try XCTUnwrap(latest).nodeId], body: "one more"
        )
        let deliveryHub = DemoHub()
        deliveryHub.expect([entry.nodeId])
        _ = try await outside.flush(via: deliveryHub, expecting: [entry.nodeId])

        // The model opens `general`, so the arrival is drawn and then read.
        let model = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(model.selectedRoomID, general.id)
        XCTAssertTrue(hasDivider(model.streamItems), "the launch visit draws the boundary it found")
        XCTAssertEqual(model.unread(general.id).unread, 0)
        guard let divider = model.streamItems.first(where: isDivider),
              case let .newDivider(count, _) = divider
        else { return XCTFail("no divider") }
        XCTAssertEqual(count, 1)

        // The rail's selection binding and `selectRoom` both report the change
        // for one click; a second arrival in the same room must not mark it
        // read again and drop the divider it just drew.
        model.roomSelectionDidChange()
        XCTAssertTrue(hasDivider(model.streamItems), "the second report is the same visit")

        // Leaving ends the visit: nothing new arrived, so returning is quiet.
        model.selectRoom(design.id)
        XCTAssertNil(model.dividerBoundary(for: general.id))
        model.selectRoom(general.id)
        XCTAssertFalse(hasDivider(model.streamItems), "a read room draws no boundary")
    }

    /// A boundary the local timeline no longer holds must say so instead of
    /// hiding traffic behind a lost position.
    ///
    /// The lost cursor is on the room the app does not open, so the count is
    /// visible in the rail before the visit reads it.
    func testLostBoundaryCountsEverythingAndSaysWhy() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        let design = try XCTUnwrap(world.rooms.first { $0.name == "design-review" })

        var state = ReadState()
        state.didSeedCursors = true
        state.setCursor(Data(repeating: 0xAB, count: 32), for: design.id)
        try JSONEncoder().encode(state).write(to: readStateURL)

        let model = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(model.selectedRoomID, general.id)
        let summary = model.unread(design.id)
        XCTAssertEqual(summary.unread, 2, "every row not mine counts")
        XCTAssertTrue(summary.boundaryLost, "the cursor names a node this store does not hold")
        XCTAssertEqual(model.presentation(for: design), .count(2))

        model.selectRoom(design.id)
        guard let divider = model.streamItems.first(where: isDivider),
              case let .newDivider(count, lost) = divider
        else { return XCTFail("no divider for a lost boundary") }
        XCTAssertEqual(count, 2)
        XCTAssertTrue(lost, "the divider says the position is lost")
        // Unplaceable means the top: no row above it claims to be read.
        guard let index = model.streamItems.firstIndex(where: isDivider) else { return XCTFail() }
        XCTAssertEqual(index, 0, "the divider sits above every row when the position is lost")
        XCTAssertFalse(model.streamItems[..<index].contains { rowID($0) != nil })
    }

    /// "Mark read" on the Catch-up card dismisses the card and the divider
    /// without leaving the room.
    func testMarkReadDismissesTheCard() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        _ = try await makeModel(world: world, hub: hub)

        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: general.id).last
        var parent = try XCTUnwrap(latest).nodeId
        var ids: [Data] = []
        for text in ["a", "b", "c"] {
            let entry = try await outside.enqueueText(space: general.id, parents: [parent], body: text)
            parent = entry.nodeId
            ids.append(entry.nodeId)
        }
        let deliveryHub = DemoHub()
        deliveryHub.expect(ids)
        _ = try await outside.flush(via: deliveryHub, expecting: ids)

        // The relaunched app arrives in `general` with three waiting.
        let model = try await makeModel(world: world, hub: hub)
        guard let card = model.streamItems.first, case let .catchUp(summary, cardRoom) = card else {
            return XCTFail("the Catch-up card comes first")
        }
        XCTAssertEqual(cardRoom, general.id, "the card names the room it belongs to")
        XCTAssertEqual(summary.count, 3)
        XCTAssertEqual(summary.authorLine, "Ada 3")
        XCTAssertTrue(hasDivider(model.streamItems))

        model.dismissArrival(general.id)
        XCTAssertFalse(model.streamItems.contains { if case .catchUp = $0 { true } else { false } })
        XCTAssertFalse(hasDivider(model.streamItems))
        XCTAssertEqual(model.unread(general.id).unread, 0)
        XCTAssertEqual(model.selectedRoomID, general.id, "Mark read does not navigate away")
    }

    /// Two messages is a glance, not a gap: no Catch-up card, but the divider
    /// still draws. Three arrivals is the gap the card exists for.
    func testCatchUpCardNeedsALargeGap() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        _ = try await makeModel(world: world, hub: hub)

        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: general.id).last
        var parent = try XCTUnwrap(latest).nodeId
        var ids: [Data] = []
        for text in ["one", "two"] {
            let entry = try await outside.enqueueText(space: general.id, parents: [parent], body: text)
            parent = entry.nodeId
            ids.append(entry.nodeId)
        }
        let deliveryHub = DemoHub()
        deliveryHub.expect(ids)
        _ = try await outside.flush(via: deliveryHub, expecting: ids)

        let small = try await makeModel(world: world, hub: hub)
        XCTAssertFalse(
            small.streamItems.contains { if case .catchUp = $0 { true } else { false } },
            "two arrivals do not warrant a card"
        )
        XCTAssertTrue(hasDivider(small.streamItems), "but the boundary is still drawn")

        // The second visit read those two. Three more arrive while the app is
        // closed: that is the gap the card exists for.
        var later: [Data] = []
        for text in ["three", "four", "five"] {
            let entry = try await outside.enqueueText(space: general.id, parents: [parent], body: text)
            parent = entry.nodeId
            later.append(entry.nodeId)
        }
        let secondHub = DemoHub()
        secondHub.expect(later)
        _ = try await outside.flush(via: secondHub, expecting: later)
        let large = try await makeModel(world: world, hub: hub)
        guard let card = large.streamItems.first, case let .catchUp(summary, _) = card else {
            return XCTFail("three arrivals offer the Catch-up card")
        }
        XCTAssertEqual(summary.count, 3)
        XCTAssertEqual(UnreadPolicy.catchUpThreshold, 3, "the threshold is where the card starts")
    }

    func testOwnMessagesAreNotUnread() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        model.draft = "mine, obviously"
        await model.send()
        XCTAssertEqual(model.unread(try XCTUnwrap(model.selectedRoomID)).unread, 0)
        XCTAssertEqual(model.totalUnread, 0)
    }

    /// Reading a room advances the cursor on disk, so the next launch counts
    /// from there instead of replaying everything the visit already showed.
    func testReadCursorAdvanceSurvivesRelaunch() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        let design = try XCTUnwrap(world.rooms.first { $0.name == "design-review" })
        _ = try await makeModel(world: world, hub: hub)

        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let latest = try await outside.timeline(space: general.id).last
        let entry = try await outside.enqueueText(
            space: general.id, parents: [try XCTUnwrap(latest).nodeId], body: "read on the next visit"
        )
        let deliveryHub = DemoHub()
        deliveryHub.expect([entry.nodeId])
        _ = try await outside.flush(via: deliveryHub, expecting: [entry.nodeId])

        // Second launch: `general` has one waiting, and arriving reads it.
        let reading = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(reading.selectedRoomID, general.id)
        XCTAssertEqual(reading.readState.cursor(for: general.id), entry.nodeId, "the cursor moved to it")
        XCTAssertEqual(reading.readState.cursor(for: design.id), reading.rowsByRoom[design.id]?.last?.id)

        // Third launch: nothing new, and specifically not the message already read.
        let quiet = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(quiet.unread(general.id).unread, 0, "the advance was persisted")
        XCTAssertEqual(quiet.totalUnread, 0)
        XCTAssertNil(quiet.dividerBoundary(for: general.id))
        XCTAssertFalse(hasDivider(quiet.streamItems))
    }

    /// Core's `timeline` appends this device's queued drafts *after* the
    /// mirrored nodes, so the last row of a room can be an unconfirmed draft.
    /// Pointing the read cursor there would silently mark every peer message
    /// sorted before it as already read. The cursor must name the last
    /// confirmed row.
    func testQueuedDraftDoesNotBecomeTheReadCursor() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        let design = try XCTUnwrap(world.rooms.first { $0.name == "design-review" })

        // Start in `design` so `general` is not the room being visited yet.
        let model = try await makeModel(world: world, hub: hub)
        model.selectRoom(design.id)
        let designTip = try XCTUnwrap(model.rowsByRoom[design.id]?.last)
        XCTAssertEqual(model.readState.cursor(for: design.id), designTip.id)

        // Queue a draft in `general` through a second handle on the same store
        // and never flush it: core keeps it as a pending outbox row, and
        // `timeline` sorts it after every mirrored node.
        let mine = try CoreClient(databaseURL: database, signer: world.me)
        let generalTip = try XCTUnwrap(model.rowsByRoom[general.id]?.last)
        let draft = try await mine.enqueueText(
            space: general.id, parents: [generalTip.id], body: "still in the outbox"
        )

        // Reload with `design` still selected, so nothing marks `general` read.
        await model.reloadAll()
        XCTAssertEqual(model.readState.cursor(for: general.id), generalTip.id, "reload alone reads nothing")

        let rows = try XCTUnwrap(model.rowsByRoom[general.id])
        XCTAssertEqual(rows.last?.id, draft.nodeId, "the queued draft really is the last row")
        XCTAssertEqual(rows.last?.delivery, .inOutbox, "and it is not confirmed")

        // Now arrive. The boundary must be the last row someone actually
        // confirmed — never this device's own unsent draft.
        model.selectRoom(general.id)
        XCTAssertEqual(
            model.readState.cursor(for: general.id), generalTip.id,
            "an unsent draft is not something anyone has read"
        )
        XCTAssertNotEqual(model.readState.cursor(for: general.id), draft.nodeId)
    }

    /// A message that lands while the room is open is marked read, but the
    /// boundary it created is still recorded — otherwise the `New · N` divider
    /// the user is looking at would silently vanish on the next refresh, which
    /// is the opposite of what a read boundary is for.
    func testArrivalInAnOpenRoomStillDrawsItsBoundary() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })

        // Open the room and read it. Nothing is waiting, so no boundary.
        let model = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(model.selectedRoomID, general.id)
        XCTAssertFalse(hasDivider(model.streamItems))
        let readUpTo = try XCTUnwrap(model.readState.cursor(for: general.id))

        // Ada writes while `general` is the room on screen.
        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        let entry = try await outside.enqueueText(
            space: general.id, parents: [readUpTo], body: "arrived while you watched"
        )
        let deliveryHub = DemoHub()
        deliveryHub.expect([entry.nodeId])
        _ = try await outside.flush(via: deliveryHub, expecting: [entry.nodeId])

        // The refresh that picks it up is what a live room does continuously.
        await model.reloadAll()

        // It is read (the room is open), and the boundary is still drawn.
        XCTAssertEqual(model.unread(general.id).unread, 0, "a room on screen is read")
        XCTAssertEqual(model.readState.cursor(for: general.id), entry.nodeId, "the cursor caught up")
        guard let divider = model.streamItems.first(where: isDivider),
              case let .newDivider(count, _) = divider
        else { return XCTFail("the arrival's boundary must still be drawn") }
        XCTAssertEqual(count, 1, "exactly the one message that landed")
    }

    // MARK: Display modes
    func testDMsCountAsMentionsAndMentionCountSurvivesOff() async throws {
        let other = Data(repeating: 0x22, count: 32)
        let people = PeopleDirectory(me: try DemoSigner(name: "You"), others: [try DemoSigner(name: "Ada")])
        let rows = (0 ..< 2).map { index in
            StreamRow(
                entry: FfiEntry(
                    nodeId: Data([UInt8(index + 1)] + [UInt8](repeating: 0, count: 31)),
                    author: other, authoredAtMs: Int64(index), kind: 0, parents: [],
                    text: "hi", payloadPresent: true, quotes: [], status: .confirmed
                ),
                people: people, sending: false
            )
        }
        let direct = UnreadSummary.compute(rows: rows, lastRead: nil, isDirect: true)
        XCTAssertEqual(direct.unread, 2)
        XCTAssertEqual(direct.mentions, 2, "a DM counts as a mention")

        // A room's messages are not mentions: nothing on the wire says so (#92).
        let room = UnreadSummary.compute(rows: rows, lastRead: nil, isDirect: false)
        XCTAssertEqual(room.mentions, 0)

        var policy = UnreadPolicy()
        policy.alwaysCountMentions = true
        XCTAssertEqual(policy.presentation(for: direct, mode: .dots), .count(2))
        XCTAssertEqual(policy.presentation(for: direct, mode: .off), .count(2))
        XCTAssertEqual(policy.presentation(for: direct, mode: .rhythm), .count(2))

        policy.alwaysCountMentions = false
        XCTAssertEqual(policy.presentation(for: direct, mode: .dots), .dot)
        XCTAssertEqual(policy.presentation(for: direct, mode: .off), .none)
        guard case let .rhythmUnavailable(reason) = policy.presentation(for: direct, mode: .rhythm) else {
            return XCTFail("Rhythm without its inputs must say so, not draw a fake sparkline")
        }
        XCTAssertEqual(reason, RhythmAvailability.reason)
    }

    /// Counts is the default, all four modes switch live, and a room override
    /// wins over the global setting without touching the others.
    func testModesSwitchLiveAndOverridePerRoom() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let general = try XCTUnwrap(world.rooms.first { $0.name == "general" })
        let design = try XCTUnwrap(world.rooms.first { $0.name == "design-review" })
        _ = try await makeModel(world: world, hub: hub)

        let ada = try DemoSigner(name: "Ada")
        let outside = try CoreClient(databaseURL: database, signer: ada)
        var ids: [Data] = []
        for room in [general, design] {
            let latest = try await outside.timeline(space: room.id).last
            let tip = try XCTUnwrap(latest)
            ids.append(try await outside.enqueueText(space: room.id, parents: [tip.nodeId], body: "new").nodeId)
        }
        let deliveryHub = DemoHub()
        deliveryHub.expect(ids)
        _ = try await outside.flush(via: deliveryHub, expecting: ids)

        let model = try await makeModel(world: world, hub: hub)
        XCTAssertEqual(model.readState.mode, .counts, "counts are the default")
        // The app opens `general`, so its single arrival was read on the way in;
        // `design-review` is untouched and still counts.
        XCTAssertEqual(model.unread(general.id).unread, 0)
        XCTAssertEqual(model.unread(design.id).unread, 1)
        XCTAssertEqual(model.presentation(for: design), .count(1))

        for mode in UnreadMode.allCases {
            model.setGlobalMode(mode)
            XCTAssertEqual(model.readState.mode, mode)
            switch mode {
            case .counts: XCTAssertEqual(model.presentation(for: design), .count(1))
            case .dots: XCTAssertEqual(model.presentation(for: design), .dot)
            case .off: XCTAssertEqual(model.presentation(for: design), .none)
            case .rhythm:
                guard case .rhythmUnavailable = model.presentation(for: design) else {
                    return XCTFail("Rhythm must report its missing inputs")
                }
            }
        }

        model.setGlobalMode(.counts)
        model.setMode(.off, for: design.id)
        XCTAssertEqual(model.presentation(for: design), .none, "the override wins for its room")
        XCTAssertEqual(model.presentation(for: general), .none, "and only its room has one")
        XCTAssertEqual(ReadStateStore(url: readStateURL).state.overrideMode(for: design.id), .off)

        // Clear the override: it follows the global again, while the other
        // room's absence of an override is untouched.
        model.setMode(nil, for: design.id)
        XCTAssertEqual(model.presentation(for: design), .count(1), "clearing follows the global again")
        XCTAssertNil(ReadStateStore(url: readStateURL).state.overrideMode(for: design.id))
        XCTAssertNil(model.readState.overrideMode(for: general.id))
    }

    func testDockBadgeFollowsTheGlobalMode() async throws {
        let policy = UnreadPolicy(globalMode: .counts, alwaysCountMentions: false, overrides: [:])
        XCTAssertEqual(policy.dockBadge(unread: 4, mentions: 0), "4")
        var dots = policy
        dots.globalMode = .dots
        XCTAssertEqual(dots.dockBadge(unread: 4, mentions: 0), "•")
        var off = policy
        off.globalMode = .off
        XCTAssertNil(off.dockBadge(unread: 4, mentions: 0))
        off.alwaysCountMentions = true
        XCTAssertEqual(off.dockBadge(unread: 4, mentions: 1), "1", "mentions still count when a room is Off")
        XCTAssertNil(off.dockBadge(unread: 0, mentions: 0))
    }

    private func isDivider(_ item: StreamItem) -> Bool {
        if case .newDivider = item { return true }
        return false
    }

    private func hasDivider(_ items: [StreamItem]) -> Bool {
        items.contains(where: isDivider)
    }

    private func rowID(_ item: StreamItem) -> Data? {
        if case let .row(row) = item { return row.id }
        return nil
    }

    // MARK: Command Deck

    func testDeckOffersRoomsAndTheAgentVerbs() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        model.openDeck()
        XCTAssertTrue(model.deckPresented)
        let all = model.deckItems
        XCTAssertEqual(all.filter { if case .room = $0.kind { return true } else { return false } }.count, world.rooms.count)
        let verbs = all.compactMap { item -> DeckVerb? in
            if case let .verb(verb) = item.kind { return verb } else { return nil }
        }
        XCTAssertEqual(verbs, [.carve, .move, .crystallize, .propose], "the exact MCP verb set")

        model.deck.query = "car"
        XCTAssertEqual(model.deckItems.count, 1)
        let carve = try XCTUnwrap(model.deckItems.first)
        XCTAssertTrue(carve.isAvailable, "the carve flow is wired, so the verb runs")
        XCTAssertEqual(carve.detail, DeckVerb.carve.summary, "an available verb says what it does")
        XCTAssertNil(DeckVerb.carve.missing)

        // Choosing it opens the Structure pane in selection mode, where Preview and
        // Approve actually live — the deck never commits anything itself.
        XCTAssertTrue(model.runHighlightedDeckItem())
        XCTAssertFalse(model.deckPresented)
        XCTAssertTrue(model.inspectorPresented)
        XCTAssertEqual(model.inspectorMode, .structure)
        XCTAssertTrue(model.selectionMode)
        XCTAssertEqual(model.carveFlow.verb, .name)

        // `crystallize` runs: with a run selected it opens the Duplex split, and
        // with nothing selected it opens the pane in selection mode rather than
        // showing an empty split. It never publishes anything — the pane says
        // that publishing is not built.
        model.openDeck()
        model.deck.query = "crys"
        XCTAssertEqual(model.deckItems.count, 1)
        XCTAssertTrue(model.deckItems[0].isAvailable, "crystallize opens the split now")
        XCTAssertTrue(model.runHighlightedDeckItem())
        XCTAssertFalse(model.deckPresented)
        XCTAssertEqual(model.duplex, .closed, "nothing was selected, so no split opened")
        XCTAssertTrue(model.selectionMode)
        model.toggleSelectionMode()

        // An unavailable verb runs nothing and leaves the deck open.
        model.openDeck()
        model.deck.query = "pro"
        XCTAssertEqual(model.deckItems.count, 1)
        XCTAssertFalse(model.runHighlightedDeckItem())
        XCTAssertTrue(model.deckPresented)
        model.closeDeck()

        model.deck.query = "des"
        XCTAssertEqual(model.deckItems.first?.title, "design-review")
        XCTAssertTrue(model.runHighlightedDeckItem())
        XCTAssertFalse(model.deckPresented)
        XCTAssertEqual(model.selectedRoom?.name, "design-review")
    }

    func testDeckKeyboardNavigationAndEscape() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        model.openDeck()
        XCTAssertEqual(model.deck.highlighted, 0)
        model.moveDeckHighlight(by: 1)
        XCTAssertEqual(model.deck.highlighted, 1)
        model.moveDeckHighlight(by: -5)
        XCTAssertEqual(model.deck.highlighted, 0, "the highlight clamps at the top")
        for _ in 0 ..< 100 {
            model.moveDeckHighlight(by: 1)
        }
        XCTAssertEqual(model.deck.highlighted, model.deckItems.count - 1)

        // Esc closes the deck before anything else.
        model.inspectorPresented = true
        XCTAssertTrue(model.popTransientLayer())
        XCTAssertFalse(model.deckPresented)
        XCTAssertTrue(model.inspectorPresented)
        XCTAssertEqual(model.deck.query, "", "reopening starts from an empty query")
    }

    /// Every command a person can type is a verb `passband-core` would run for
    /// an agent too; the deck never invents an action core does not have, and
    /// never blames core for a gap that is the app's own.
    func testEveryVerbNamesItsGap() {
        XCTAssertEqual(
            DeckVerb.allCases.map(\.rawValue), ["carve", "move", "crystallize", "propose"],
            "the deck's verb set is the one ui-direction §2 fixes"
        )
        // Core has preview_carve, the naming ops (#97), `CreateTopic` /
        // `carve_closure` / `node_homes` (#108), and the Structure inspector runs
        // the carve flow — so carve and move are offered with no excuse at all.
        // `crystallize` opens the Duplex split (M1-13d), which is a real action
        // even though publishing a board post is not possible. Anything still
        // listed has to name a gap that really exists.
        for verb in [DeckVerb.carve, .move, .crystallize] {
            XCTAssertNil(
                verb.missing,
                "\(verb.rawValue) runs in this app; a reason here would be a lie"
            )
            XCTAssertTrue(verb.isAvailable)
        }
        for verb in [DeckVerb.propose] {
            let reason = try! XCTUnwrap(verb.missing)
            // ui-review-checklist rule 6: the deck is a person's launcher, so its
            // copy says what happened and what to do, not which crate or issue owns
            // the gap. Those live in `apps/macos/README.md`'s table. A grep here is
            // the mechanical half of the rule the checklist says could be linted.
            for leak in ["#", "passband-core", "FFI", "M1-", "RFC ", "enqueue"] {
                XCTAssertFalse(
                    reason.contains(leak),
                    "\(verb.rawValue)'s reason leaks “\(leak)” into a person's surface: \(reason)"
                )
            }
            XCTAssertTrue(
                reason.contains("not"),
                "\(verb.rawValue) must say plainly what it cannot do, not imply it works"
            )
        }
        for verb in DeckVerb.allCases {
            XCTAssertEqual(verb.isAvailable, verb.missing == nil, "\(verb.rawValue)")
            if let missing = verb.missing {
                XCTAssertFalse(missing.isEmpty)
            }
        }
    }

    /// A deck whose highlight points past the end still runs the last item, so
    /// narrowing the query can never swallow Return.
    func testDeckHighlightClampsAfterTheQueryNarrows() async throws {
        let (world, hub) = try seededWorld()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        model.openDeck()
        for _ in 0 ..< 100 { model.moveDeckHighlight(by: 1) }
        XCTAssertEqual(model.deck.highlighted, model.deckItems.count - 1)

        model.deck.query = "des"
        XCTAssertEqual(model.deck.highlighted, 0, "typing starts the highlight again")
        model.deck.highlighted = 40
        XCTAssertTrue(model.runHighlightedDeckItem(), "an out-of-range highlight still runs something")
        XCTAssertEqual(model.selectedRoom?.name, "design-review")
    }

    // MARK: Read state file

    func testReadStateIsLenientAndAtomic() throws {
        let store = ReadStateStore(url: readStateURL)
        XCTAssertEqual(store.state, ReadState(), "no file yet means the defaults")

        var state = ReadState()
        state.mode = .rhythm
        state.alwaysCountMentions = true
        let room = Data(repeating: 0x01, count: 32)
        let node = Data(repeating: 0x02, count: 32)
        state.setCursor(node, for: room)
        state.setOverrideMode(.dots, for: room)
        XCTAssertNil(store.save(state))

        let reloaded = ReadStateStore(url: readStateURL).state
        XCTAssertEqual(reloaded.mode, .rhythm)
        XCTAssertTrue(reloaded.alwaysCountMentions)
        XCTAssertEqual(reloaded.cursor(for: room), node)
        XCTAssertEqual(reloaded.overrideMode(for: room), .dots)

        // Garbage on disk leaves the defaults instead of throwing.
        try Data("not json at all".utf8).write(to: readStateURL)
        XCTAssertEqual(ReadStateStore(url: readStateURL).state, ReadState())

        // An unknown mode in an otherwise valid file falls back per field.
        try Data(#"{"version":1,"mode":"sideways","alwaysCountMentions":true}"#.utf8)
            .write(to: readStateURL)
        let partial = ReadStateStore(url: readStateURL).state
        XCTAssertEqual(partial.mode, .counts)
        XCTAssertTrue(partial.alwaysCountMentions)

        // A version this build does not know is not parsed with these rules.
        try Data(#"{"version":99,"mode":"off","alwaysCountMentions":true}"#.utf8).write(to: readStateURL)
        XCTAssertEqual(ReadStateStore(url: readStateURL).state, ReadState(), "an unknown schema is not guessed")

        // A malformed id is dropped, not guessed: an odd-length or non-hex key
        // never becomes a cursor for some other room, and the entries that do
        // parse are kept.
        let goodSpace = Data(repeating: 0x11, count: 32)
        let damagedJSON = "{\"version\":1,\"lastRead\":{"
            + "\"abc\":\"zzzz\","           // odd-length space id
            + "\"not-hex\":\"0011\","       // a space id that is not hex
            + "\"1122\":\"0011\","          // too short to be a 32-byte id
            + "\"\"\":\"0011\"}}"
        try Data(damagedJSON.utf8).write(to: readStateURL)
        let damaged = ReadStateStore(url: readStateURL).state
        XCTAssertTrue(damaged.lastRead.isEmpty, "every key in that file is unusable")
        XCTAssertNil(Data(idHex: String(repeating: "1", count: 63)), "63 characters is not an id")
        XCTAssertNil(Data(idHex: String(repeating: "z", count: 64)), "not hex")
        XCTAssertEqual(Data(idHex: goodSpace.hex), goodSpace)
        XCTAssertNil(Data(hex: "abc"), "odd length")
        XCTAssertNil(Data(hex: "zz"), "not hex")
        XCTAssertNil(Data(hex: "0g"), "not hex")
        XCTAssertEqual(Data(hex: "00ff"), Data([0x00, 0xFF]))
        XCTAssertEqual(Data(hex: "00FF"), Data([0x00, 0xFF]), "uppercase is accepted")
        XCTAssertEqual(
            Data(hex: goodSpace.hex), goodSpace, "and the ids this app writes round-trip"
        )
    }
}