@testable import Passband
import XCTest

/// The app model against a real `passband-core` database in a temp dir.
@MainActor
final class AppModelTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private var database: URL { directory.appendingPathComponent("core.sqlite") }

    private func makeModel(world: DemoWorld, hub: DemoHub) async throws -> AppModel {
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let model = AppModel(
            client: client, hub: hub, people: world.people, rooms: world.rooms,
            readStore: ReadStateStore(url: readStateURL)
        )
        await model.load()
        return model
    }

    /// The device-local read state lives beside the core database.
    private var readStateURL: URL { directory.appendingPathComponent("read-state.json") }

    func testSeedGoesThroughCoreAndEveryRowIsAccepted() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        XCTAssertEqual(model.selectedRoom?.name, "general")
        XCTAssertEqual(model.rows.count, 5)
        XCTAssertEqual(Set(model.rows.map(\.authorName)), ["Ada", "Ines", "Rook"])
        XCTAssertTrue(model.rows.allSatisfy { $0.delivery == .hubAccepted })
        XCTAssertEqual(hub.accepted, 8, "every scripted line was submitted and acknowledged")
        XCTAssertNil(model.lastError)
    }

    func testInspectorIsClosedOnFirstLaunch() async throws {
        let world = try DemoWorld()
        let model = try await makeModel(world: world, hub: DemoHub())
        XCTAssertFalse(model.inspectorPresented)
    }

    /// Optimistic send: the row is on screen, signed and queued, while the
    /// hub is unreachable; it turns accepted only when the hub takes it.
    func testOfflineSendRendersAtOnceThenDeliversWhenTheHubReturns() async throws {
        let world = try DemoWorld()
        let hub = DemoHub(online: false)
        let model = try await makeModel(world: world, hub: hub)
        let general = try XCTUnwrap(model.selectedRoom)

        model.draft = "  written on a plane  "
        await model.send()

        XCTAssertEqual(model.draft, "", "the composer clears once core has the draft")
        let row = try XCTUnwrap(model.rows.last)
        XCTAssertEqual(row.text, "written on a plane")
        XCTAssertTrue(row.isMine)
        XCTAssertEqual(row.delivery, .inOutbox)
        XCTAssertEqual(hub.accepted, 0)

        await model.setHubOnline(true)
        let delivered = try XCTUnwrap(model.rows.first { $0.id == row.id })
        XCTAssertEqual(delivered.delivery, .hubAccepted)
        XCTAssertEqual(hub.accepted, 1)
        XCTAssertEqual(model.selectedRoom, general)
    }

    /// A merge reply goes to core with every parent; core accepts parents it
    /// holds and refuses ones it has never seen.
    func testMergeReplyCarriesEveryParentAndCoreValidatesThem() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)
        let first = model.rows[0]
        let third = model.rows[2]

        model.reply(to: first, adding: false)
        model.reply(to: third, adding: true)
        XCTAssertTrue(model.replies.isMerge)
        model.draft = "both of these"
        await model.send()

        XCTAssertNil(model.lastError)
        XCTAssertTrue(model.replies.isEmpty, "sending consumes the reply targets")
        // Core decides where a branch reply sits in the causal order; the
        // app only shows it.
        let merge = try XCTUnwrap(model.rows.first { $0.text == "both of these" })
        XCTAssertEqual(merge.delivery, .hubAccepted)
        let order = model.rows.map(\.id)
        let mergeIndex = try XCTUnwrap(order.firstIndex(of: merge.id))
        XCTAssertGreaterThan(mergeIndex, try XCTUnwrap(order.firstIndex(of: third.id)), "parents first")

        // A parent core has never stored is refused by core, and the draft
        // stays in the composer.
        let phantom = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 0x5A, count: 32), author: world.me.principal,
                authoredAtMs: 0, kind: 0, parents: [], text: "ghost", payloadPresent: true,
                quotes: [], status: .confirmed
            ),
            people: world.people, sending: false
        )
        model.reply(to: phantom, adding: false)
        model.draft = "reply to nothing"
        await model.send()
        XCTAssertNotNil(model.lastError)
        XCTAssertEqual(model.draft, "reply to nothing")
        XCTAssertFalse(model.rows.contains { $0.text == "reply to nothing" })
    }

    /// The outbox is core's, on disk: a relaunch shows the queued draft,
    /// delivers it, AND creates the room's opening topic so the row has a home
    /// (#134 finding 9).
    func testQueuedDraftSurvivesRelaunch() async throws {
        let world = try DemoWorld()
        let offline = DemoHub(online: false)
        do {
            let model = try await makeModel(world: world, hub: offline)
            model.draft = "survives a restart"
            await model.send()
            XCTAssertEqual(model.rows.last?.delivery, .inOutbox)
        }
        let relaunched = try await makeModel(world: world, hub: DemoHub(online: true))
        let room = try XCTUnwrap(relaunched.selectedRoomID)
        let row = try XCTUnwrap(relaunched.rows.first { $0.text == "survives a restart" })
        XCTAssertEqual(row.delivery, .hubAccepted, "load() flushes the outbox when the hub is up")
        let topics = relaunched.topicsByRoom[room] ?? []
        XCTAssertEqual(topics.count, 1, "relaunch flush must apply the persisted CreateTopic op")
        let created = try XCTUnwrap(topics.first)
        XCTAssertEqual(row.home, created.topicId, "the delivered root must be homed in its new topic")
    }

    /// A hub that acknowledges the wrong id is caught by core, not believed.
    func testMismatchedAcknowledgementIsReportedNotTrusted() async throws {
        let world = try DemoWorld()
        let hub = DemoHub(online: false)
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let general = try XCTUnwrap(world.rooms.first)
        try await client.register(space: general.id, visibility: .publicSigned)
        _ = try await client.enqueueText(space: general.id, parents: [], body: "check me")

        hub.setOnline(true)
        do {
            _ = try await client.flush(via: hub, expecting: [Data(repeating: 0x01, count: 32)])
            XCTFail("core accepted an acknowledgement for a different node")
        } catch {}
        let timeline = try await client.timeline(space: general.id)
        let row = try XCTUnwrap(timeline.last)
        guard case let .pending(attempts) = row.status else {
            return XCTFail("row left the outbox on a bad acknowledgement")
        }
        XCTAssertEqual(attempts, 1)
        XCTAssertEqual(DeliveryState(status: row.status, sending: false), .retrying(attempts: 1))
    }

    func testEscapePopsTheInnermostLayerFirst() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)
        let row = model.rows[0]

        model.inspect(row)
        model.reply(to: row, adding: false)
        XCTAssertTrue(model.popTransientLayer())
        XCTAssertTrue(model.replies.isEmpty)
        XCTAssertTrue(model.inspectorPresented)
        XCTAssertTrue(model.popTransientLayer())
        XCTAssertFalse(model.inspectorPresented)
        XCTAssertTrue(model.popTransientLayer())
        XCTAssertNil(model.selectedRowID)
        XCTAssertFalse(model.popTransientLayer())
    }

    func testKeyboardNavigation() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        model.moveSelection(by: 1)
        XCTAssertEqual(model.selectedRowID, model.rows.first?.id, "j from nothing selects the first row")
        model.moveSelection(by: 1)
        XCTAssertEqual(model.selectedRowID, model.rows[1].id)
        model.moveSelection(by: -5)
        XCTAssertEqual(model.selectedRowID, model.rows.first?.id, "k clamps at the top")

        let start = model.selectedRoomID
        model.cycleRoom(by: 1)
        XCTAssertNotEqual(model.selectedRoomID, start)
        XCTAssertNil(model.selectedRowID, "changing room clears the row selection")
        model.cycleRoom(by: -1)
        XCTAssertEqual(model.selectedRoomID, start)
        model.cycleRoom(by: -1)
        XCTAssertEqual(model.selectedRoom?.name, "Reader", "cycling wraps around the rail")
    }
}
