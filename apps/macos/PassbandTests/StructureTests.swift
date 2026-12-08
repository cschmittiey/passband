@testable import Passband
import XCTest

/// M1-13c: reply context, partial quotes, inline refusals, and the
/// Preview-before-Approve gate.
///
/// These run against a real `passband-core` database where they touch core, and
/// are pure values where they do not. The carve flow itself cannot be exercised
/// end to end yet — a client store has no topics, because this app does not call
/// the `CreateTopic` / `carveClosure` / `nodeHomes` surface core now provides —
/// so this suite proves the parts that *can* run and pins the gate that must
/// hold when the app wires that flow.
@MainActor
final class StructureTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-structure-\(UUID().uuidString)", isDirectory: true)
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

    /// A loaded model over a real store whose `general` Space has a topic.
    ///
    /// `DemoWorld.seed` opens each room's topic the way a real first message does
    /// (a `NewTopic` root plus its `CreateTopic` op), so this is just a loaded model
    /// that asserts the fixture really has the topic a carve needs.
    private func modelWithTopics() async throws -> AppModel {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)
        XCTAssertFalse(
            model.topicsByRoom[try roomID(of: model)]?.isEmpty ?? true,
            "the seeded store must have a topic, or nothing below can be exercised"
        )
        return model
    }

    /// A handle for reading core's own answer back, so a test asserts on the store
    /// rather than on the model that just wrote to it.
    private func client(of model: AppModel) throws -> CoreClient {
        _ = model
        return try CoreClient(databaseURL: database, signer: try DemoSigner(name: "You"))
    }

    private func roomID(of model: AppModel) throws -> Data {
        try XCTUnwrap(model.selectedRoomID)
    }

    // MARK: Reply context (RFC 001 §2.4)

    /// A reply says what it answers, and a merge says so — read from the signed
    /// `parents`, not from where the timeline happened to draw the row.
    func testReplyContextNamesTheParentAndMarksAMerge() throws {
        let me = try DemoSigner(name: "You")
        let ada = try DemoSigner(name: "Ada")
        let ines = try DemoSigner(name: "Ines")
        let people = PeopleDirectory(me: me, others: [ada, ines])
        let rootID = Data(repeating: 1, count: 32)
        let otherID = Data(repeating: 2, count: 32)

        func row(_ parents: [Data], id: UInt8) -> StreamRow {
            StreamRow(
                entry: FfiEntry(
                    nodeId: Data(repeating: id, count: 32), author: ada.principal,
                    authoredAtMs: 1_700_000_000_000, kind: 0, parents: parents,
                    text: "body \(id)", payloadPresent: true, quotes: [], status: .confirmed
                ),
                people: people, sending: false
            )
        }

        let root = row([], id: 1)
        let other = row([], id: 2)
        let reply = row([rootID], id: 3)
        let merge = row([rootID, otherID], id: 4)
        let rows = [
            root,
            StreamRow(
                entry: FfiEntry(
                    nodeId: rootID, author: ada.principal, authoredAtMs: 1_700_000_000_000,
                    kind: 0, parents: [], text: "root", payloadPresent: true, quotes: [],
                    status: .confirmed
                ),
                people: people, sending: false
            ),
            other,
            reply, merge,
        ]

        // A root answers nothing, so it says nothing extra.
        XCTAssertNil(ReplyContext(row: root, in: rows))

        let replyContext = try XCTUnwrap(ReplyContext(row: reply, in: rows))
        XCTAssertFalse(replyContext.isMerge)
        XCTAssertEqual(replyContext.label, "Replying to Ada")

        let mergeContext = try XCTUnwrap(ReplyContext(row: merge, in: rows))
        XCTAssertTrue(mergeContext.isMerge)
        XCTAssertEqual(
            mergeContext.label, "Merge reply · Ada (2)",
            "both parents are Ada's, so the count says so instead of repeating her name"
        )
    }

    /// A parent this device does not hold must be named as missing, not silently
    /// dropped and not invented.
    func testReplyContextAdmitsAParentItCannotSee() throws {
        let me = try DemoSigner(name: "You")
        let ada = try DemoSigner(name: "Ada")
        let people = PeopleDirectory(me: me, others: [ada])
        let ghost = Data(repeating: 0x9A, count: 32)
        let row = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 3, count: 32), author: ada.principal,
                authoredAtMs: 1_700_000_000_000, kind: 0, parents: [ghost],
                text: "answers something gone", payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: people, sending: false
        )
        let context = try XCTUnwrap(ReplyContext(row: row, in: [row]))
        XCTAssertEqual(context.label, "Replying to 1 message this device does not hold")
        XCTAssertNil(context.parents.first?.authorName)
    }

    // MARK: Partial quotes (RFC 001 §2.2)

    /// The span is UTF-8 **bytes**, so a multi-byte selection keeps its exact
    /// length. This is the bug the type exists to prevent: a character count
    /// would quote the wrong words for every emoji and accent.
    func testQuoteSpanCountsUTF8BytesNotCharacters() throws {
        let body = "café ☕️ done"  // é = 2 bytes, ☕️ = 7 bytes (U+2615 U+FE0F)
        let selection = "é ☕️"
        let range = try XCTUnwrap(body.utf8Range(of: selection))
        XCTAssertEqual(range.lowerBound, 3, "“caf” is three bytes")
        XCTAssertEqual(Int(range.upperBound - range.lowerBound), selection.utf8.count)
        XCTAssertNotEqual(
            Int(range.upperBound - range.lowerBound), selection.count,
            "the byte length differs from the character count, which is the point"
        )

        let span = QuoteSpan(node: Data(repeating: 7, count: 32), start: range.lowerBound, end: range.upperBound)
        XCTAssertEqual(span.text(in: body), selection, "the span cuts the exact selection back out")
    }

    /// A span that lands inside a multi-byte character is refused, not mangled.
    func testQuoteSpanRefusesASpanThatSplitsACharacter() {
        let body = "café"
        // “é” starts at byte 3 and is two bytes, so 3..<4 splits it.
        XCTAssertNil(QuoteSpan.stringRange(start: 3, end: 4, in: body))
        XCTAssertNil(QuoteSpan.stringRange(start: 0, end: 99, in: body))
        XCTAssertNil(QuoteSpan.stringRange(start: 4, end: 4, in: body), "an empty span is not a quote")
        XCTAssertEqual(QuoteSpan.stringRange(start: 0, end: 3, in: body).map { String(body[$0]) }, "caf")
    }

    /// The model builds the quote core expects, and quoting a message also
    /// answers it — a span with no parent would be refused by a real hub.
    func testQuotingARowCarriesTheExactSpanAndAnswersIt() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)
        let row = model.rows[0]
        let body = try XCTUnwrap(row.text)
        let selection = String(body.prefix(8))

        XCTAssertTrue(model.quote(selection, from: row))
        let quote = try XCTUnwrap(model.quote)
        XCTAssertEqual(quote.span.node, row.id)
        XCTAssertEqual(quote.span.text(in: body), selection)
        XCTAssertEqual(quote.authorName, row.authorName)
        XCTAssertEqual(model.replies.parentIDs, [row.id], "quoting answers the quoted message")

        model.draft = "yes, that part"
        await model.send()
        XCTAssertNil(model.lastError)
        XCTAssertNil(model.quote, "sending consumes the quote")
        let sent = try XCTUnwrap(model.rows.first { $0.text == "yes, that part" })
        XCTAssertEqual(sent.quotes.count, 1, "the span reached the signed payload")
        XCTAssertEqual(sent.quotes.first?.node, row.id)
        XCTAssertEqual(sent.quotes.first?.start, quote.span.start)
        XCTAssertEqual(sent.quotes.first?.end, quote.span.end)
    }

    /// A selection that is not in the body is refused rather than pointed
    /// somewhere else.
    func testQuotingTextTheBodyDoesNotContainIsRefused() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)
        XCTAssertFalse(model.quote("not in this message at all", from: model.rows[0]))
        XCTAssertNil(model.quote)
        XCTAssertTrue(model.replies.isEmpty, "a failed quote starts no reply either")
    }

    // MARK: Inline refusals (RFC 001 §3.5, ui-direction §3.5)

    /// Every code gets words, a short label and — where the app can really do
    /// it — a recovery. A code with no explanation would be a rule the app
    /// cannot cite, and the Rust side makes the match exhaustive so none slips.
    func testEveryRefusalHasWordsAndTheRightRecovery() {
        let node = Data(repeating: 4, count: 32)
        let topic = Data(repeating: 5, count: 16)
        let codes: [FfiRefusal] = [
            .wholeTopic(topic: topic),
            .strandedReply(topic: topic, node: node),
            .disconnectedRun,
            .unattachedReply(suggestedTopic: topic),
            .emptyParentsOnNonEmptyTopic(topic: topic),
            .topLevelTopic(topic: topic),
            .duplicateSlug(slug: "general"),
            .unknownNode(node: node),
            .unknownTopic(topic: topic),
            .topsSpanTopics,
            .emptyTops,
            .parentlessRoot(node: node),
            .clockSkew(hubNowMs: 1),
            .nonceReuse(existing: node),
            .permissionDenied(capability: 3),
            .proposal(reason: 1),
        ]
        for code in codes {
            let explanation = code.explanation
            XCTAssertFalse(explanation.summary.isEmpty, "\(code) has no summary")
            XCTAssertFalse(explanation.detail.isEmpty, "\(code) has no detail")
            XCTAssertFalse(code.shortLabel.isEmpty, "\(code) has no chip label")
        }

        // The recoveries ui-direction §3.5 names by hand.
        XCTAssertEqual(
            FfiRefusal.strandedReply(topic: topic, node: node).explanation.recovery,
            .includeNode(node),
            "StrandedReply offers “Include it” on the exact offending reply"
        )
        XCTAssertEqual(
            FfiRefusal.wholeTopic(topic: topic).explanation.recovery, .renameTopic(topic),
            "WholeTopic offers “Rename topic instead”"
        )
        XCTAssertEqual(
            FfiRefusal.duplicateSlug(slug: "general").explanation.recovery, .changeSlug("general"),
            "DuplicateSlug is a field-level fix"
        )
        // And the refusal that names a node attaches to it.
        XCTAssertEqual(FfiRefusal.strandedReply(topic: topic, node: node).explanation.offendingNode, node)
    }

    /// A refused row shows why, on the row, and the app does not call it a
    /// generic failure.
    func testARefusedRowCarriesItsReason() throws {
        let me = try DemoSigner(name: "You")
        let people = PeopleDirectory(me: me, others: [])
        let refused = FfiRefusal.wholeTopic(topic: Data(repeating: 5, count: 16))
        let row = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 1, count: 32), author: me.principal,
                authoredAtMs: 0, kind: 0, parents: [], text: "hi", payloadPresent: true,
                quotes: [], status: .refused(refusal: refused)
            ),
            people: people, sending: false
        )
        guard case let .refused(carried) = row.delivery else {
            return XCTFail("the refusal did not survive the row")
        }
        XCTAssertEqual(carried, refused)
        XCTAssertEqual(row.delivery.label, "Whole topic")
        XCTAssertFalse(row.delivery.label.contains("hub"), "not the old generic sentence")
    }

    // MARK: Preview before Approve (ui-direction §3, issue #13 acceptance)

    /// The gate, in the model: a commit is unreachable until a Preview has
    /// answered with a plan for exactly the current selection and slug.
    func testCommitIsUnreachableUntilAPreviewRenders() {
        let tops = [Data(repeating: 1, count: 32), Data(repeating: 2, count: 32)]
        let home = Data(repeating: 9, count: 16)
        var flow = CarveFlow()
        flow.slug = "tangent"

        XCTAssertFalse(flow.canCommit(for: tops), "no preview yet")
        XCTAssertNil(flow.plan)

        flow.record(
            .plan(CarvePlan(home: home, nodes: tops, runRoot: tops[0], wholeTopic: false)),
            tops: tops
        )
        XCTAssertTrue(flow.canCommit(for: tops), "a plan for these tops and slug may be committed")

        // A refusal is not a plan, so it can never unlock Approve.
        flow.record(.refused(.wholeTopic(topic: home)), tops: tops)
        XCTAssertFalse(flow.canCommit(for: tops), "a refused preview must not offer Approve")
        XCTAssertNotNil(flow.refusal)
        XCTAssertNil(flow.plan)
    }

    /// RFC 001 §3.3: `Name` never consumes a whole topic, but `Move` may relocate
    /// one — so the same preview must gate the two verbs differently.
    func testAWholeTopicPlanCanBeMovedButNotNamed() {
        let tops = [Data(repeating: 1, count: 32)]
        let home = Data(repeating: 9, count: 16)
        var flow = CarveFlow()
        flow.verb = .move
        flow.destination = Data(repeating: 7, count: 16)
        flow.record(
            .plan(CarvePlan(home: home, nodes: tops, runRoot: tops[0], wholeTopic: true)),
            tops: tops
        )
        XCTAssertTrue(flow.canCommit(for: tops), "moving a whole carved topic is legal (RFC 001 §3.3)")

        // The same plan under `Name` is refused, because `Name` cannot consume a
        // topic: it would be the old topic with a new name.
        flow.verb = .name
        flow.slug = "tangent"
        XCTAssertNil(flow.plan, "changing the verb invalidates the plan it described")
        flow.record(
            .plan(CarvePlan(home: home, nodes: tops, runRoot: tops[0], wholeTopic: true)),
            tops: tops
        )
        XCTAssertFalse(flow.canCommit(for: tops), "a whole topic may not be named")
    }

    /// Changing an input the plan described makes it stale, and stale means no
    /// commit — the "plan_digest staleness" rule in ui-direction §3.
    func testAPlanGoesStaleWhenTheSelectionOrSlugChanges() {
        let tops = [Data(repeating: 1, count: 32)]
        var flow = CarveFlow()
        flow.slug = "tangent"
        flow.record(
            .plan(CarvePlan(home: Data(repeating: 9, count: 16), nodes: tops, runRoot: tops[0], wholeTopic: false)),
            tops: tops
        )
        XCTAssertTrue(flow.canCommit(for: tops))

        // A different selection.
        let moreTops = tops + [Data(repeating: 2, count: 32)]
        XCTAssertFalse(flow.canCommit(for: moreTops), "a plan for other tops cannot be committed")
        XCTAssertTrue(flow.isStale(for: moreTops))
        XCTAssertFalse(
            flow.canCommit(for: []), "an emptied selection is not the plan's selection either"
        )

        // A different slug.
        flow.slug = "different"
        XCTAssertNil(flow.plan, "typing a new slug drops the plan outright")
        XCTAssertFalse(flow.canCommit(for: tops))
    }

    /// A `Move` plan is bound to its destination too: pointing the picker somewhere
    /// else must make the preview stale, not silently move to the new topic.
    func testAMovePlanGoesStaleWhenTheDestinationChanges() {
        let tops = [Data(repeating: 1, count: 32)]
        let first = Data(repeating: 7, count: 16)
        var flow = CarveFlow()
        flow.verb = .move
        flow.destination = first
        flow.record(
            .plan(CarvePlan(home: Data(repeating: 9, count: 16), nodes: tops, runRoot: tops[0], wholeTopic: false)),
            tops: tops
        )
        XCTAssertTrue(flow.canCommit(for: tops))
        flow.destination = Data(repeating: 8, count: 16)
        XCTAssertNil(flow.plan)
        XCTAssertFalse(flow.canCommit(for: tops))
    }

    /// `move` needs a destination, `name` needs a slug *and* a topic id to create,
    /// and a verb missing its input cannot become an operation at all.
    func testNamingVerbsNeedTheirInputBeforeTheyBecomeAnOperation() {
        let topic = Data(repeating: 9, count: 16)
        let minted = TopicID.make()
        let tops = [Data(repeating: 1, count: 32)]
        XCTAssertNil(
            NamingVerb.name.op(topic: topic, tops: tops, slug: "", destination: nil, minted: minted)
        )
        XCTAssertNil(
            NamingVerb.name.op(topic: topic, tops: tops, slug: "tangent", destination: nil, minted: nil),
            "a name needs the UUIDv7 id it will create (RFC 001 §3.6)"
        )
        XCTAssertNotNil(
            NamingVerb.name.op(topic: topic, tops: tops, slug: "tangent", destination: nil, minted: minted)
        )
        XCTAssertNil(
            NamingVerb.move.op(topic: topic, tops: tops, slug: "", destination: nil, minted: nil)
        )
        XCTAssertNotNil(
            NamingVerb.move.op(topic: topic, tops: tops, slug: "", destination: topic, minted: nil)
        )
        XCTAssertNotNil(
            NamingVerb.unname.op(topic: topic, tops: [], slug: "", destination: nil, minted: nil)
        )
        // The id a `Name` carries is the minted one, not the source topic: a carve
        // creates a topic rather than renaming the one it came from.
        guard case let .name(created, _, _)? = NamingVerb.name.op(
            topic: topic, tops: tops, slug: "tangent", destination: nil, minted: minted
        ) else {
            return XCTFail("a name with its inputs is an operation")
        }
        XCTAssertEqual(created, minted)
        XCTAssertNotEqual(created, topic)
    }

    /// A UUIDv7 id is what the wire rule demands: version 7 in byte 6, variant `10`
    /// in byte 8, and time first so ids sort roughly by creation.
    func testMintedTopicIdsAreUUIDv7() {
        let id = TopicID.make(at: Date(timeIntervalSince1970: 1_700_000_000), entropy: 0)
        XCTAssertEqual(id.count, 16)
        XCTAssertTrue(TopicID.isV7(id))
        let bytes = [UInt8](id)
        XCTAssertEqual(bytes[6] >> 4, 7)
        XCTAssertEqual(bytes[8] >> 6, 0b10)
        // The timestamp is the high 48 bits, big-endian.
        let millis: UInt64 = bytes[0 ..< 6].reduce(0) { ($0 << 8) | UInt64($1) }
        XCTAssertEqual(millis, 1_700_000_000_000)
        // Two ids in the same millisecond still differ (the entropy is the rest).
        XCTAssertNotEqual(TopicID.make(at: Date(timeIntervalSince1970: 1_700_000_000)), id)
        XCTAssertFalse(TopicID.isV7(Data(repeating: 0, count: 16)), "a v4-shaped id is not a topic id")
        XCTAssertFalse(TopicID.isV7(Data(repeating: 0, count: 15)))
    }

    // MARK: Live slug validation (RFC 001 §3.5)

    /// Core compares slugs byte-exactly (OQ-DAG-6 stays open), so the field's
    /// verdict must too: no lowercasing, no trimming, no Unicode folding.
    func testSlugCheckIsByteExact() {
        XCTAssertEqual(SlugCheck.check("", existing: ["general"]), .empty)
        XCTAssertEqual(SlugCheck.check("tangent", existing: ["general"]), .ok)
        XCTAssertEqual(SlugCheck.check("general", existing: ["general"]), .duplicate("general"))
        XCTAssertEqual(
            SlugCheck.check("General", existing: ["general"]), .ok,
            "core's comparison is byte-exact, so case is not folded"
        )
        XCTAssertEqual(
            SlugCheck.check("general ", existing: ["general"]), .ok,
            "a trailing space is a different slug to core"
        )
        XCTAssertTrue(SlugCheck.check("tangent", existing: []).isUsable)
        XCTAssertNotNil(SlugCheck.check("general", existing: ["general"]).message)
        XCTAssertNil(SlugCheck.check("tangent", existing: []).message)
    }

    // MARK: The carve flow, end to end against a real core database

    /// The whole M1-13c flow, driven through the model against a real store: a
    /// click resolves the run from core, Preview renders a plan, Approve commits
    /// it, and the departure stub says how many messages actually moved.
    ///
    /// This is the test the previous attempt said would fail the day core shipped
    /// `CreateTopic`/`carveClosure`/`nodeHomes`. It is the signal being acted on.
    func testSelectionPreviewApproveNamesARunAndSaysWhatMoved() async throws {
        let model = try await modelWithTopics()
        let rows = model.rows
        XCTAssertGreaterThan(rows.count, 2)

        model.toggleSelectionMode()
        // Row 1 is a reply, so its run is not the whole topic and `Name` is legal.
        let tip = rows[1]
        let resolved = await model.select(tip)
        XCTAssertTrue(resolved, "core can resolve a closure now")
        XCTAssertTrue(model.selection.isResolved)
        XCTAssertTrue(model.selection.contains(tip.id))
        XCTAssertGreaterThan(
            model.selection.count, 1,
            "clicking one row auto-includes its in-topic descendants (RFC 001 §3.4)"
        )
        XCTAssertTrue(
            model.selection.members.contains(rows[2].id),
            "the descendant core included is outlined too"
        )
        XCTAssertEqual(model.selection.tops, [tip.id], "but only the clicked row is a top")
        XCTAssertNotNil(model.selection.home)
        XCTAssertFalse(model.canCommitCarve, "nothing may be committed before a Preview")

        model.carveFlow.slug = "tangent"
        let answer = await model.previewCarve()
        guard case let .plan(plan)? = answer else {
            return XCTFail("a preview of a real run must plan, got \(String(describing: answer))")
        }
        XCTAssertEqual(plan.nodes, model.selection.members, "the preview and the closure agree")
        XCTAssertFalse(plan.wholeTopic, "carving one reply is not the whole topic")
        XCTAssertTrue(model.canCommitCarve)

        let outcome = await model.apply(.name, slug: "tangent")
        guard case let .applied(landed)? = outcome else {
            return XCTFail("Name must apply, got \(String(describing: outcome))")
        }
        let topic = try XCTUnwrap(landed, "Name lands on the topic it created")
        let room = try roomID(of: model)
        let topics = try await client(of: model).topics(space: room)
        XCTAssertTrue(topics.contains { $0.topicId == topic }, "the new topic is in core's list")
        XCTAssertTrue(topics.contains { $0.slug == "tangent" })
        XCTAssertFalse(model.selectionMode, "a commit leaves selection mode")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first)
        XCTAssertEqual(stub.kind, .named)
        XCTAssertEqual(stub.count, plan.nodes.count, "the stub counts what core actually moved")
        XCTAssertTrue(stub.summary.contains("#tangent"), stub.summary)
        XCTAssertEqual(stub.undo, .unname(topic: topic), "a name is reversible by dissolving it")
    }

    /// `Undo` really reverses a `Name`: the run's home goes back to the topic it was
    /// carved out of, and the stub disappears.
    func testUndoDissolvesTheTopicANameCreated() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        model.toggleSelectionMode()
        let tip = model.rows[1]
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(newTopic)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the carve must land first")
        }
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, newTopic, "the run moved")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first)
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "core accepts the inverse op")
        XCTAssertEqual(
            model.rows.first { $0.id == tip.id }?.home, origin,
            "the run is back in the topic it was carved out of"
        )
        let topics = try await client(of: model).topics(space: room)
        XCTAssertFalse(topics.contains { $0.topicId == newTopic }, "the created topic is gone")
        XCTAssertTrue(model.departureStubs(for: room).isEmpty, "the stub is dismissed by its own undo")
    }

    /// `Rename` needs no Preview (RFC 001 §3.3 — it cannot alter extent) but does
    /// need a live slug check, and keeping the topic's own name is not a collision.
    func testRenameChangesOnlyTheSlugAndCanBeUndone() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let topic = try XCTUnwrap(model.topicsByRoom[room]?.first)
        let before = model.rows.map(\.home)

        model.carveFlow.verb = .rename
        model.carveFlow.topic = topic.topicId
        model.carveFlow.slug = topic.slug
        let unchanged = await model.slugCheck()
        XCTAssertEqual(unchanged, .ok, "renaming a topic to its own slug is not a collision")

        model.carveFlow.slug = "general-renamed"
        guard case .applied? = await model.apply(.rename, slug: "general-renamed") else {
            return XCTFail("a rename with a free slug applies")
        }
        XCTAssertEqual(
            model.rows.map(\.home), before,
            "a rename changes no node's home: it is structurally unable to (RFC 001 §3.3)"
        )
        let renamed = try await client(of: model).topics(space: room)
        XCTAssertEqual(renamed.first { $0.topicId == topic.topicId }?.slug, "general-renamed")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first)
        XCTAssertEqual(stub.kind, .renamed)
        XCTAssertEqual(stub.count, 0)
        let undoneRename = await model.undo(stub)
        XCTAssertTrue(undoneRename, "the old name is a legal rename back")
        let restored = try await client(of: model).topics(space: room)
        XCTAssertEqual(restored.first { $0.topicId == topic.topicId }?.slug, topic.slug)
    }

    /// `Move` relocates a run into an existing topic, and `Undo` moves it back —
    /// RFC 001 §3.3 keeps the pair lossless by rejoining where it hung off.
    func testMoveAndUndoReturnTheRunToItsTopic() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Name a second topic out of one reply, so there are two to move between.
        model.toggleSelectionMode()
        let tip = model.rows[1]
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(destination)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the first carve must land")
        }

        // Now move the *other* reply's run into it.
        model.toggleSelectionMode()
        let mover = try XCTUnwrap(model.rows.last { $0.home == origin && $0.id != tip.id })
        _ = await model.select(mover)
        model.carveFlow.verb = .move
        model.carveFlow.destination = destination
        _ = await model.previewCarve()
        XCTAssertTrue(model.canCommitCarve, "a Move with a destination may be committed")
        guard case .applied? = await model.apply(.move, destination: destination) else {
            return XCTFail("Move applies")
        }
        XCTAssertEqual(model.rows.first { $0.id == mover.id }?.home, destination)

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .moved })
        XCTAssertEqual(stub.undo, .move(tops: [mover.id], destination: origin))
        let undoneMove = await model.undo(stub)
        XCTAssertTrue(undoneMove)
        XCTAssertEqual(model.rows.first { $0.id == mover.id }?.home, origin)
    }

    /// `Dissolve` puts a carved topic's runs back, and honestly says it cannot be
    /// undone — its runs went to different homes, and rebuilding it would make a
    /// different topic.
    func testDissolveReturnsRunsAndAdmitsItHasNoInverse() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        model.toggleSelectionMode()
        let tip = model.rows[1]
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(carved)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the carve must land")
        }

        // Dissolve needs its own preview, from core's ownership pass: naming the
        // topic alone must not make the commit reachable, or a person could dissolve
        // a topic without ever seeing which runs leave it.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = carved
        XCTAssertFalse(model.canCommitCarve, "no dissolve preview yet, so no Dissolve")
        let refused = await model.apply(.unname)
        XCTAssertNil(refused, "and the commit path refuses rather than mutating")
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, carved, "nothing moved")

        _ = await model.previewCarve()
        XCTAssertNotNil(model.carveFlow.dissolve)
        XCTAssertTrue(model.canCommitCarve, "a dissolve preview unlocks Dissolve")
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("Dissolve applies to a carved topic")
        }
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, origin, "the run went home")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        XCTAssertNil(stub.undo, "a dissolve has no inverse this app can honestly offer")
        XCTAssertNotNil(stub.undoNote, "and the stub says why instead of hiding the button")
        XCTAssertTrue(stub.summary.contains("returned"), stub.summary)
    }

    /// A top-level topic cannot be dissolved (RFC 001 §3.1, §3.3), and core's
    /// refusal reaches the pane attached to the flow rather than a toast.
    func testDissolvingATopLevelTopicIsRefusedInline() async throws {
        let model = try await modelWithTopics()
        let topLevel = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        model.carveFlow.verb = .unname
        model.carveFlow.topic = topLevel
        _ = await model.previewCarve()
        guard case let .refused(refusal)? = await model.apply(.unname) else {
            return XCTFail("core refuses a top-level dissolve")
        }
        guard case .topLevelTopic = refusal else {
            return XCTFail("expected TopLevelTopic, got \(refusal)")
        }
        XCTAssertNotNil(model.carveFlow.refusal ?? model.selection.refusal, "the reason stays inline")
        XCTAssertEqual(refusal.explanation.recovery, .renameTopic(topLevel), "and offers a rename")
        XCTAssertTrue(model.rows.allSatisfy { $0.home != nil }, "nothing moved")
    }

    /// An Undo that core refuses puts the reason beside the button it came from —
    /// on that stub, not in the page-wide strip that a failed read would use.
    /// The regressing behaviour: `lastError = refusal.explanation.detail` reached
    /// the strip under the composer, nowhere near the stub the person clicked.
    func testARefusedUndoExplainsItselfOnTheStubNotInTheErrorStrip() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)

        // Carve a run out so there is a stub with a real inverse.
        model.toggleSelectionMode()
        let tip = model.rows[1]
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(carved)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the carve must land")
        }
        let stub = try XCTUnwrap(model.departureStubs(for: room).first)
        XCTAssertNil(model.undoRefusal(for: stub), "nothing has been refused yet")

        // Reach past the flow and dissolve the topic first, so the stub's undo
        // (an `Unname` of that topic) is refused by core: the state the stub
        // described is gone. This is what a concurrent device would cause.
        let direct = try await client(of: model).applyNamingOp(
            space: room, op: .unname(topic: try XCTUnwrap(carved))
        )
        guard case .applied = direct else { return XCTFail("the direct dissolve must land") }

        let undone = await model.undo(stub)
        XCTAssertFalse(undone, "core refuses an undo whose state is already gone")
        let reason = try XCTUnwrap(
            model.undoRefusal(for: stub),
            "the refusal belongs on the stub that offered the button"
        )
        XCTAssertFalse(reason.summary.isEmpty)
        XCTAssertNil(
            model.lastError,
            "and not in the page-wide strip, which is for reads that failed"
        )

        // Dismissing the stub takes its reason with it rather than leaving it to
        // attach itself to a later stub of the same kind.
        model.dismissDeparture(stub)
        XCTAssertNil(model.undoRefusal(for: stub))
        XCTAssertTrue(model.departureStubs(for: room).isEmpty)
    }

    /// `StrandedReply`'s "Include it" resolves inside the flow: it adds the stranded
    /// reply as a top and re-solves, which is what ui-direction §3.5 asks for.
    func testIncludeItRecoversFromAStrandedReply() async throws {
        let model = try await modelWithTopics()
        let tip = model.rows[1]
        let home = try XCTUnwrap(tip.home)

        model.toggleSelectionMode()
        // Select the deepest row of the topic, so the rows above it are not beneath
        // the tip and no longer in the run — the shape that strands a reply.
        let deepest = try XCTUnwrap(model.rows.last { $0.home == home } ?? tip)
        _ = await model.select(deepest)
        selectionMustNotBeWholeTopic: do {
            XCTAssertNotEqual(deepest.id, tip.id, "the fixture has more than one row in the topic")
        }

        let strandedNode = model.rows[2].id
        let before = model.selection.tops
        let recovered = await model.recover(from: .includeNode(strandedNode))
        let reasonCleared = model.selection.refusal == nil
        XCTAssertTrue(
            model.selection.tops.count == before.count + 1,
            "Include it adds exactly the named reply to the tops, got \(model.selection.tops.count)"
        )
        XCTAssertTrue(model.selection.tops.contains(strandedNode))
        XCTAssertTrue(before.allSatisfy(model.selection.tops.contains), "and keeps the ones already there")
        // Whether core now accepts the run is core's answer; the point is that the
        // recovery re-asked instead of leaving the old reason on screen.
        XCTAssertEqual(recovered, reasonCleared)
    }

    /// Live slug validation excludes the topic being renamed, which is exactly what
    /// core's `ensure_slug_free` does.
    func testRenameSlugCheckExcludesItsOwnTopic() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)

        // A second topic, so a collision is possible at all: name a run out of a
        // reply (the same flow the pane runs).
        model.toggleSelectionMode()
        _ = await model.select(model.rows[1])
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the second topic must land")
        }

        let topics = try await client(of: model).topics(space: room)
        XCTAssertEqual(topics.count, 2, "two topics in the Space, so a slug can collide")
        let mine = try XCTUnwrap(topics.first { $0.slug == "general" })
        let other = try XCTUnwrap(topics.first { $0.slug == "tangent" })

        model.carveFlow.verb = .rename
        model.carveFlow.topic = mine.topicId
        model.carveFlow.slug = mine.slug
        let own = await model.slugCheck()
        XCTAssertEqual(own, .ok, "renaming a topic to its own slug is not a collision")

        // A *different* topic's slug is still a collision.
        model.carveFlow.slug = other.slug
        let collides = await model.slugCheck()
        XCTAssertEqual(collides, .duplicate(other.slug))
    }

    /// A quote whose target is not in the timeline must not be sent pointing at
    /// nothing. The model cannot name the ghost as a parent, so core refuses the
    /// whole draft rather than storing a span into a body nobody holds — and the
    /// point is that no quote is silently rewritten to fit.
    func testAQuoteForAMissingTargetIsNeverSentPointingAtNothing() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let model = try await makeModel(world: world, hub: hub)

        // A row from a view that has gone stale: the model can still hold it,
        // but no timeline entry has this id.
        let ghost = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 0x77, count: 32), author: try DemoSigner(name: "Ada").principal,
                authoredAtMs: 1_700_000_000_000, kind: 0, parents: [], text: "gone with a reload",
                payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: world.people, sending: false
        )
        XCTAssertTrue(model.quote("gone", from: ghost))

        model.draft = "quoting a ghost"
        await model.send()

        // The draft did not become a row at all: core refused it, the text is
        // still in the composer, and nothing was written with a dangling span.
        XCTAssertNotNil(model.lastError, "core refuses a parent it does not hold")
        XCTAssertEqual(model.draft, "quoting a ghost")
        XCTAssertFalse(model.rows.contains { $0.text == "quoting a ghost" })
        XCTAssertNotNil(model.quote, "the quote survives so it can be fixed, not lost")
    }
}
