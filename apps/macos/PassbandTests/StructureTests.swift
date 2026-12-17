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
        let dest = Data(repeating: 7, count: 16)
        flow.destination = dest
        flow.record(
            .plan(CarvePlan(home: home, nodes: tops, runRoot: tops[0], wholeTopic: true, destination: dest)),
            tops: tops
        )
        XCTAssertTrue(flow.canCommit(for: tops), "moving a whole carved topic is legal (RFC 001 §3.3)")

        // The same plan under `Name` is refused, because `Name` cannot consume a
        // topic: it would be the old topic with a new name.
        flow.verb = .name
        flow.slug = "tangent"
        XCTAssertNil(flow.plan, "changing the verb invalidates the plan it described")
        flow.record(
            .plan(CarvePlan(home: home, nodes: tops, runRoot: tops[0], wholeTopic: true, destination: dest)),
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
            .plan(CarvePlan(home: Data(repeating: 9, count: 16), nodes: tops, runRoot: tops[0], wholeTopic: false, destination: first)),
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
        guard case let .applied(landed, _)? = outcome else {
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
        guard case let .applied(newTopic, _)? = await model.apply(.name, slug: "tangent") else {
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

    func testCopiedNodeFindsItsCurrentTopic() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let reply = model.rows[1]
        let copied = reply.id.hex
        model.toggleSelectionMode()
        _ = await model.select(reply)
        model.carveFlow.slug = "clouds"
        _ = await model.previewCarve()
        guard case let .applied(topic, _)? = await model.apply(.name, slug: "clouds") else {
            return XCTFail("expected a new topic")
        }
        model.carveFlow.verb = .rename
        model.carveFlow.topic = topic
        model.carveFlow.slug = "photography"
        guard case .applied? = await model.apply(.rename, slug: "photography") else {
            return XCTFail("expected the rename to land")
        }
        model.cycleRoom(by: 1)
        XCTAssertNotEqual(model.selectedRoomID, room)
        model.openDeck()
        model.deck.query = String(copied.dropLast())
        XCTAssertTrue(model.deckItems.isEmpty)
        model.deck.query = String(repeating: "0", count: 64)
        XCTAssertFalse(model.runHighlightedDeckItem())
        XCTAssertTrue(model.deckPresented)
        model.deck.query = "  \(copied.uppercased())\n"
        let result = try XCTUnwrap(model.deckItems.first)
        XCTAssertTrue(result.detail.contains("#photography"))
        XCTAssertTrue(model.runHighlightedDeckItem())
        model.roomSelectionDidChange() // The rail observes the programmatic switch too.
        XCTAssertEqual(model.selectedRoomID, room)
        XCTAssertEqual(model.selectedRow?.id, reply.id)
        XCTAssertFalse(model.deckPresented)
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
        guard case let .applied(destination, _)? = await model.apply(.name, slug: "tangent") else {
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

    /// `Dissolve` previews through core's `preview_unname`, puts a carved topic's
    /// runs back, and Undo restores the exact TopicId, slug, and node set
    /// (#134 finding 10).
    func testDissolvePreviewAndVerifiedUndoRestoresExactTopicId() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        model.toggleSelectionMode()
        let tip = model.rows[1]
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(carved, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("the carve must land")
        }
        let carvedID = try XCTUnwrap(carved)
        let carvedMembersBefore = Set(model.rows.filter { $0.home == carvedID }.map(\.id))

        // Dissolve needs its own preview from core's `preview_unname`.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = carvedID
        XCTAssertFalse(model.canCommitCarve, "no dissolve preview yet, so no Dissolve")
        let refused = await model.apply(.unname)
        XCTAssertNil(refused, "and the commit path refuses rather than mutating")
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, carvedID, "nothing moved")

        _ = await model.previewCarve()
        let dissolve = try XCTUnwrap(model.carveFlow.dissolve)
        XCTAssertEqual(dissolve.destinations, [origin])
        XCTAssertTrue(model.canCommitCarve, "a dissolve preview unlocks Dissolve")
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("Dissolve applies to a carved topic")
        }
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, origin, "the run went home")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        XCTAssertNotNil(stub.undo, "dissolve offers verified Undo (#134 finding 10)")
        XCTAssertTrue(stub.summary.contains("returned"), stub.summary)

        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "Undo restores the dissolved topic")
        let restoredTopics = try await client(of: model).topics(space: room)
        XCTAssertTrue(
            restoredTopics.contains { $0.topicId == carvedID && $0.slug == "tangent" },
            "Undo restores the exact original TopicId and slug"
        )
        let restoredMembers = Set(model.rows.filter { $0.home == carvedID }.map(\.id))
        XCTAssertEqual(restoredMembers, carvedMembersBefore, "exact membership restored")
    }

    /// A top-level topic cannot be dissolved (RFC 001 §3.1, §3.3): Preview itself
    /// refuses with `TopLevelTopic`, never builds a false dissolve plan, and keeps
    /// Dissolve unreachable (#134 finding 2).
    func testDissolvingATopLevelTopicIsRefusedAtPreviewTime() async throws {
        let model = try await modelWithTopics()
        let topLevel = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        model.carveFlow.verb = .unname
        model.carveFlow.topic = topLevel
        let answer = await model.previewCarve()
        guard case let .refused(refusal)? = answer else {
            return XCTFail("preview must refuse a top-level dissolve, got \(String(describing: answer))")
        }
        guard case .topLevelTopic = refusal else {
            return XCTFail("expected TopLevelTopic, got \(refusal)")
        }
        XCTAssertNil(model.carveFlow.dissolve, "must not build a false dissolve plan for a top-level topic")
        XCTAssertFalse(model.canCommitCarve, "Dissolve must stay disabled for a top-level topic")
        let commitOutcome = await model.apply(.unname)
        XCTAssertNil(commitOutcome, "apply(.unname) must be unreachable without a valid dissolve plan")
        XCTAssertNotNil(model.activeCarveRefusal, "the reason stays inline")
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
        guard case let .applied(carved, _)? = await model.apply(.name, slug: "tangent") else {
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

    /// `StrandedReply`'s "Include it" resolves BOTH:
    /// 1. Deselecting an in-topic descendant (`removeFromSelection`), which must
    ///    NOT add it to `tops` and must attach `StrandedReply` inline on that row;
    /// 2. A real core tunnel `StrandedReply` (`A(T1) -> B(T2) -> C(T1)`), where
    ///    core itself refuses `carveClosure([A])` with `StrandedReply(C)` and
    ///    "Include it" adds `C` to `tops` (#134 findings 1 & 8).
    func testIncludeItRecoversFromAStrandedReply() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let tip = model.rows[1]
        let descendant = model.rows[2]

        // Part 1: removing a closure-included descendant does NOT add it as a top
        // and surfaces a real `StrandedReply` attached directly to `descendant`.
        model.inspectorPresented = false
        model.toggleSelectionMode()
        let selectedTip = await model.select(tip)
        XCTAssertTrue(selectedTip)
        XCTAssertTrue(model.selection.contains(descendant.id))
        XCTAssertFalse(model.selection.isTop(descendant.id))

        let removed = await model.removeFromSelection(descendant)
        XCTAssertFalse(removed, "removing an in-topic descendant is refused as StrandedReply")
        XCTAssertFalse(
            model.selection.isTop(descendant.id),
            "Remove from selection must never add a descendant as a top (#134 finding 8)"
        )
        guard case let .strandedReply(_, offending)? = model.selection.refusal else {
            return XCTFail("expected StrandedReply refusal, got \(String(describing: model.selection.refusal))")
        }
        XCTAssertEqual(offending, descendant.id)
        // Finding 1: attached directly to the offending row, even with inspector closed.
        XCTAssertNotNil(
            model.carveRefusal(for: descendant),
            "carve refusal must attach to the offending row even when inspector is closed"
        )
        XCTAssertNil(
            model.carveRefusal(for: tip),
            "non-offending rows must not display another row's node-specific refusal"
        )
        let recoveredDescendant = await model.recover(from: .includeNode(descendant.id))
        XCTAssertTrue(recoveredDescendant)
        XCTAssertNil(model.activeCarveRefusal)
        XCTAssertTrue(model.selection.contains(descendant.id))
        XCTAssertEqual(model.selection.tops, [tip.id], "re-including a descendant keeps tops clean")

        // Part 2: real core tunnel `StrandedReply` — A(T1) -> B(T2) -> C(T1).
        // Carve rows[2] (B + C) into #tunnel, then move rows[3] (C) back into T1.
        let origin = try XCTUnwrap(tip.home)
        let nodeB = model.rows[2]
        let nodeC = model.rows[3]
        let selectedB = await model.select(nodeB)
        XCTAssertTrue(selectedB)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "tunnel"
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.name, slug: "tunnel") else {
            return XCTFail("carving tunnel must succeed")
        }
        model.toggleSelectionMode()
        let selectedC = await model.select(nodeC)
        XCTAssertTrue(selectedC)
        model.carveFlow.verb = .move
        model.carveFlow.destination = origin
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.move, destination: origin) else {
            return XCTFail("moving C back to origin must succeed")
        }

        // Now A (tip, in origin) -> B (in #tunnel) -> C (in origin).
        // Selecting A causes core's `carveClosure` to genuinely refuse with StrandedReply(C).
        model.toggleSelectionMode()
        let selectedA = await model.select(tip)
        XCTAssertFalse(selectedA, "core must refuse selecting A because C is stranded across #tunnel")
        guard case let .strandedReply(_, coreOffending)? = model.selection.refusal else {
            return XCTFail("expected real core StrandedReply, got \(String(describing: model.selection.refusal))")
        }
        XCTAssertEqual(coreOffending, nodeC.id)
        let rowC = try XCTUnwrap(model.rows.first { $0.id == nodeC.id })
        XCTAssertEqual(model.carveRefusal(for: rowC)?.offendingNode, nodeC.id)

        // "Include it" adds C to tops and core's closure succeeds.
        let recoveredTunnel = await model.recover(from: .includeNode(nodeC.id))
        XCTAssertTrue(recoveredTunnel, "including the stranded reply resolves core's closure")
        XCTAssertNil(model.selection.refusal)
        XCTAssertEqual(Set(model.selection.tops), Set([tip.id, nodeC.id]))
        _ = room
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

    // MARK: #134 M1-13c post-merge defect regressions

    /// #134 finding 3: Move must NOT inherit Name's `ParentlessRoot` refusal.
    /// Exact repro: move a whole top-level topic into an occupied topic, then
    /// select that moved parentless-root run for another Move back.
    func testMovePermitsParentlessRootRunAfterWholeTopicMove() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" }?.topicId)
        let root = try XCTUnwrap(model.rows.first { $0.parents.isEmpty })

        // Create a second top-level topic #second with its own parentless root.
        let secondTopic = TopicID.make()
        let raw = try client(of: model)
        let hub = DemoHub()
        let secondRoot = try await raw.enqueueText(
            space: room, parents: [], body: "second top-level root",
            targetTopic: .newTopic(topic: secondTopic, slug: "second")
        )
        _ = try await raw.flush(via: hub, expecting: [secondRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: secondTopic, root: secondRoot.nodeId, slug: "second")
        )
        await model.reloadAll()

        // Move whole #general (including parentless `root`) into occupied #second.
        model.toggleSelectionMode()
        let selectedRoot = await model.select(root)
        XCTAssertTrue(selectedRoot)
        model.carveFlow.verb = .move
        model.carveFlow.destination = secondTopic
        guard case .plan? = await model.previewCarve() else {
            return XCTFail("moving whole top-level topic must preview cleanly")
        }
        guard case .applied? = await model.apply(.move, destination: secondTopic) else {
            return XCTFail("moving whole top-level topic must apply")
        }

        // Now select `root` inside #second: Name refuses with ParentlessRoot,
        // while Move back to #general must preview as a valid Plan and apply!
        model.toggleSelectionMode()
        let movedRoot = try XCTUnwrap(model.rows.first { $0.id == root.id })
        let selectedMovedRoot = await model.select(movedRoot)
        XCTAssertTrue(selectedMovedRoot)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "illegal-name"
        if case let .refused(nameRefusal)? = await model.previewCarve() {
            guard case .parentlessRoot = nameRefusal else {
                return XCTFail("expected ParentlessRoot for Name, got \(nameRefusal)")
            }
        } else {
            return XCTFail("Name must refuse a parentless-root run")
        }

        model.carveFlow.verb = .move
        model.carveFlow.destination = general
        guard case let .plan(movePlan)? = await model.previewCarve() else {
            return XCTFail("Move must permit a parentless-root run (#134 finding 3)")
        }
        XCTAssertEqual(movePlan.home, secondTopic)
        XCTAssertTrue(model.canCommitCarve)
        guard case .applied? = await model.apply(.move, destination: general) else {
            return XCTFail("Move of parentless-root run must apply")
        }
        XCTAssertEqual(model.rows.first { $0.id == root.id }?.home, general)
    }

    /// #134 finding 4: Preview is bound to room and graph revision; sending a new
    /// message or switching rooms invalidates the preview so a stale plan can
    /// never be committed.
    func testCarvePreviewGoesStaleOnSendAndRoomSwitch() async throws {
        let model = try await modelWithTopics()
        let firstRoom = try roomID(of: model)
        let secondRoom = try XCTUnwrap(model.rooms.first { $0.hasStream && $0.id != firstRoom }?.id)
        let tip = model.rows[1]

        model.toggleSelectionMode()
        let selected = await model.select(tip)
        XCTAssertTrue(selected)
        model.carveFlow.slug = "stale-check"
        guard case .plan? = await model.previewCarve() else {
            return XCTFail("initial preview must succeed")
        }
        XCTAssertTrue(model.canCommitCarve)
        XCTAssertFalse(model.isCarvePreviewStale)

        // Posting a new reply mutates the room graph — the old preview is now stale.
        model.draft = "reply arriving after preview"
        await model.send()
        XCTAssertTrue(model.isCarvePreviewStale, "a new message must mark the preview stale")
        XCTAssertFalse(model.canCommitCarve, "a stale preview must disable Approve")
        let staleApply = await model.apply(.name, slug: "stale-check")
        XCTAssertNil(staleApply, "commit must refuse a stale plan")

        // Preview freshly, then switch to another room: selection and preview clear.
        guard case .plan? = await model.previewCarve() else {
            return XCTFail("fresh preview must succeed")
        }
        XCTAssertTrue(model.canCommitCarve)
        model.selectRoom(secondRoom)
        XCTAssertFalse(model.selectionMode)
        XCTAssertTrue(model.selection.isEmpty)
        XCTAssertFalse(model.canCommitCarve, "switching rooms must invalidate the carve preview")
        let switchedApply = await model.apply(.name, slug: "stale-check")
        XCTAssertNil(switchedApply)
    }

    /// #134 finding 5: Approve must never be enabled with an empty slug, a
    /// duplicate slug, or a missing Move destination.
    func testApproveDisabledWhenRequiredInputsAreMissingOrInvalid() async throws {
        let model = try await modelWithTopics()
        let tip = model.rows[1]

        model.toggleSelectionMode()
        let selected = await model.select(tip)
        XCTAssertTrue(selected)

        // Empty slug: preview computes the run, but Approve stays disabled.
        model.carveFlow.verb = .name
        model.carveFlow.slug = ""
        _ = await model.previewCarve()
        XCTAssertFalse(model.canCommitCarve, "empty slug must keep Approve disabled")
        let emptyApply = await model.apply(.name, slug: "")
        XCTAssertNil(emptyApply)

        // Duplicate slug ("general"): Approve stays disabled.
        model.carveFlow.slug = "general"
        _ = await model.previewCarve()
        XCTAssertEqual(model.currentSlugCheck(), .duplicate("general"))
        XCTAssertFalse(model.canCommitCarve, "duplicate slug must keep Approve disabled")
        let dupApply = await model.apply(.name, slug: "general")
        XCTAssertNil(dupApply)

        // Move with nil destination: cannot preview or commit.
        model.carveFlow.verb = .move
        model.carveFlow.destination = nil
        let missingDestPreview = await model.previewCarve()
        XCTAssertNil(missingDestPreview, "Move without destination must not produce a plan")
        XCTAssertFalse(model.canCommitCarve)
        let missingDestApply = await model.apply(.move, destination: nil)
        XCTAssertNil(missingDestApply)
    }

    /// #134 finding 6: Move Undo must record `plan.home` as origin, never the
    /// shared Rename/Dissolve picker (`carveFlow.topic`).
    func testMoveUndoOriginIgnoresSharedRenameDissolvePicker() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Carve #tangent from rows[3] so we have a second topic.
        model.toggleSelectionMode()
        let firstTip = model.rows[3]
        let selectedFirst = await model.select(firstTip)
        XCTAssertTrue(selectedFirst)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(tangentOpt, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("carving #tangent must land")
        }
        let tangent = try XCTUnwrap(tangentOpt)

        // Select a run in #general, then visit Rename and pick #tangent (polluting
        // carveFlow.topic), then return to Move into #tangent.
        model.toggleSelectionMode()
        let mover = model.rows[2]
        XCTAssertEqual(mover.home, origin)
        let selectedMover = await model.select(mover)
        XCTAssertTrue(selectedMover)
        model.carveFlow.verb = .rename
        model.carveFlow.topic = tangent
        model.carveFlow.verb = .move
        model.carveFlow.destination = tangent
        _ = await model.previewCarve()
        XCTAssertTrue(model.canCommitCarve)
        guard case .applied? = await model.apply(.move, destination: tangent) else {
            return XCTFail("Move must apply")
        }

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .moved })
        XCTAssertEqual(
            stub.undo, .move(tops: [mover.id], destination: origin),
            "Move Undo must target plan.home (#general), not the Rename picker (#tangent)"
        )
        let undone = await model.undo(stub)
        XCTAssertTrue(undone)
        XCTAssertEqual(model.rows.first { $0.id == mover.id }?.home, origin)
    }

    /// #134 finding 7: Moving a whole carved topic deletes the emptied source
    /// topic in core; Undo must recreate that exact TopicId and slug rather than
    /// failing with UnknownTopic.
    func testUndoAfterMovingWholeCarvedTopicRecreatesExactTopic() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Carve #tangent out of rows[2].
        model.toggleSelectionMode()
        let tip = model.rows[2]
        let selectedTip = await model.select(tip)
        XCTAssertTrue(selectedTip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(carvedOpt, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("carve must land")
        }
        let carved = try XCTUnwrap(carvedOpt)

        // Move the ENTIRE #tangent topic back into #general — core deletes #tangent.
        model.toggleSelectionMode()
        let carvedRow = try XCTUnwrap(model.rows.first { $0.id == tip.id })
        let selectedCarved = await model.select(carvedRow)
        XCTAssertTrue(selectedCarved)
        model.carveFlow.verb = .move
        model.carveFlow.destination = origin
        guard case let .plan(movePlan)? = await model.previewCarve() else {
            return XCTFail("whole-carved-topic move must preview")
        }
        XCTAssertTrue(movePlan.sourceConsumed, "preview must report source topic consumption")
        guard case .applied? = await model.apply(.move, destination: origin) else {
            return XCTFail("move must apply")
        }
        XCTAssertFalse(
            (model.topicsByRoom[room] ?? []).contains { $0.topicId == carved },
            "core deleted the emptied carved topic"
        )

        // Undo must recreate #tangent with the exact same TopicId and slug!
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .moved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "Undo must recreate the consumed carved topic instead of failing UnknownTopic")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(topicsAfter.contains { $0.topicId == carved && $0.slug == "tangent" })
        XCTAssertEqual(model.rows.first { $0.id == tip.id }?.home, carved)
    }

    /// #134 finding 10: Dissolve Undo must restore multi-source runs with the
    /// exact TopicId and slug, AND refuse with zero mutation if intervening edits
    /// changed the dissolved run.
    func testDissolveUndoRestoresMultiSourceRunsAndRefusesInterveningEdits() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" }?.topicId)

        // Create a second independent top-level topic #ops with root -> opsReply.
        let ops = TopicID.make()
        let raw = try client(of: model)
        let hub = DemoHub()
        let opsRoot = try await raw.enqueueText(
            space: room, parents: [], body: "ops root",
            targetTopic: .newTopic(topic: ops, slug: "ops")
        )
        _ = try await raw.flush(via: hub, expecting: [opsRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: ops, root: opsRoot.nodeId, slug: "ops")
        )
        let opsReply = try await raw.enqueueText(
            space: room, parents: [opsRoot.nodeId], body: "ops tangent",
            targetTopic: .topic(topic: ops)
        )
        _ = try await raw.flush(via: hub, expecting: [opsReply.nodeId])
        await model.reloadAll()

        // Carve a run from #general into #multi, then Move opsReply from #ops into #multi.
        model.toggleSelectionMode()
        let genTip = model.rows[2]
        let selectedGen = await model.select(genTip)
        XCTAssertTrue(selectedGen)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "multi"
        _ = await model.previewCarve()
        guard case let .applied(multiOpt, _)? = await model.apply(.name, slug: "multi") else {
            return XCTFail("carve #multi must land")
        }
        let multi = try XCTUnwrap(multiOpt)

        model.toggleSelectionMode()
        let opsRow = try XCTUnwrap(model.rows.first { $0.id == opsReply.nodeId })
        let selectedOps = await model.select(opsRow)
        XCTAssertTrue(selectedOps)
        model.carveFlow.verb = .move
        model.carveFlow.destination = multi
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.move, destination: multi) else {
            return XCTFail("move opsReply into #multi must land")
        }
        let expectedMultiMembers = Set(model.rows.filter { $0.home == multi }.map(\.id))
        XCTAssertTrue(expectedMultiMembers.contains(genTip.id))
        XCTAssertTrue(expectedMultiMembers.contains(opsReply.nodeId))

        // Dissolve #multi -> runs fan back out to BOTH #general and #ops.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = multi
        _ = await model.previewCarve()
        XCTAssertEqual(Set(model.carveFlow.dissolve?.destinations ?? []), Set([general, ops]))
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolve #multi must land")
        }
        XCTAssertEqual(model.rows.first { $0.id == genTip.id }?.home, general)
        XCTAssertEqual(model.rows.first { $0.id == opsReply.nodeId }?.home, ops)

        // Part A: Undo restores BOTH runs into the exact TopicId `multi` and slug "multi".
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undoneMulti = await model.undo(stub)
        XCTAssertTrue(undoneMulti, "multi-source dissolve Undo must restore both runs")
        let restoredTopics = try await client(of: model).topics(space: room)
        XCTAssertTrue(restoredTopics.contains { $0.topicId == multi && $0.slug == "multi" })
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == multi }.map(\.id)),
            expectedMultiMembers,
            "every run from both sources must be back in #multi"
        )

        // Part B: Dissolve again, then post an intervening reply to the
        // SECONDARY run (`opsReply`) -> Undo MUST refuse with zero mutation
        // rather than silently swallowing the new reply into `#multi`.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = multi
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("second dissolve must land")
        }
        let stub2 = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })

        // Intervening reply attached to opsReply (secondary run) in #ops.
        let opsReplyRow = try XCTUnwrap(model.rows.first { $0.id == opsReply.nodeId })
        model.reply(to: opsReplyRow, adding: false)
        model.draft = "intervening reply on secondary run after dissolve"
        await model.send()

        let undoneAfterSecondaryEdit = await model.undo(stub2)
        XCTAssertFalse(undoneAfterSecondaryEdit, "Undo must refuse when secondary run changed")
        XCTAssertNotNil(model.undoRefusal(for: stub2), "refusal must appear on the stub")
        let topicsAfterSecondaryRefusal = try await client(of: model).topics(space: room)
        XCTAssertFalse(
            topicsAfterSecondaryRefusal.contains { $0.topicId == multi },
            "refused Undo must leave the store untouched (zero partial mutation)"
        )

        // Intervening reply attached to genTip (primary run) in #general too.
        let genTipRow = try XCTUnwrap(model.rows.first { $0.id == genTip.id })
        model.reply(to: genTipRow, adding: false)
        model.draft = "intervening reply after dissolve"
        await model.send()

        let undoneAfterEdit = await model.undo(stub2)
        XCTAssertFalse(undoneAfterEdit, "Undo must refuse when an intervening edit changed the run")
        XCTAssertNotNil(model.undoRefusal(for: stub2), "refusal must appear on the stub")
        let topicsAfterRefusal = try await client(of: model).topics(space: room)
        XCTAssertFalse(
            topicsAfterRefusal.contains { $0.topicId == multi },
            "refused Undo must leave the store untouched (zero partial mutation)"
        )
    }

    /// #134 minor findings M1 & M2: preview refusals preserve the run outline,
    /// recovery clears old refusals, and departure stubs appear at the bottom of
    /// `streamItems` where the stream is scrolled.
    func testPreviewRefusalPreservesOutlineRecoveryClearsRefusalAndStubIsAtBottom() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let root = try XCTUnwrap(model.rows.first { $0.parents.isEmpty })

        // Selecting the whole topic and previewing Name refuses with WholeTopic,
        // yet keeps selection.members intact so the outline stays visible (M1).
        model.toggleSelectionMode()
        let selectedRoot = await model.select(root)
        XCTAssertTrue(selectedRoot)
        let outlinedCount = model.selection.members.count
        XCTAssertGreaterThan(outlinedCount, 0)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "whole-topic"
        guard case let .refused(wholeRefusal)? = await model.previewCarve() else {
            return XCTFail("naming the whole topic must refuse")
        }
        XCTAssertEqual(
            model.selection.members.count, outlinedCount,
            "preview refusal must preserve the run outline (M1)"
        )
        // Clicking recovery ("Rename topic instead") clears the refusal (M1).
        let recovery = try XCTUnwrap(wholeRefusal.explanation.recovery)
        let recovered = await model.recover(from: recovery)
        XCTAssertTrue(recovered)
        XCTAssertNil(model.activeCarveRefusal, "recovery must clear old refusal state (M1)")

        // Committing a carve puts the departure stub at the bottom of streamItems (M2).
        model.toggleSelectionMode()
        let selectedTip = await model.select(model.rows[1])
        XCTAssertTrue(selectedTip)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "bottom-stub"
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.name, slug: "bottom-stub") else {
            return XCTFail("carve must land")
        }
        let stub = try XCTUnwrap(model.departureStubs(for: room).first)
        XCTAssertEqual(
            model.streamItems.last, .departure(stub),
            "newest departure stub must sit at the bottom of streamItems (M2)"
        )
    }

    // MARK: #160 (PR #156 post-merge) regressions

    /// #134-1: a top-level Dissolve refusal must attach to that topic's own
    /// row, never to a lingering selected row from another topic (including
    /// with the inspector closed, which uses `carveRefusal(for:)` per row).
    func testTopLevelDissolveRefusalAttachesToTheRefusingTopicRowNotALingeringSelection() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" })

        // Create a second top-level topic #second with its own root.
        let secondTopic = TopicID.make()
        let raw = try client(of: model)
        let secondHub = DemoHub()
        let secondRoot = try await raw.enqueueText(
            space: room, parents: [], body: "second top-level root",
            targetTopic: .newTopic(topic: secondTopic, slug: "second")
        )
        _ = try await raw.flush(via: secondHub, expecting: [secondRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: secondTopic, root: secondRoot.nodeId, slug: "second")
        )
        await model.reloadAll()

        // Resolve a selection in topic A (#general) — lingering tops + anchor.
        model.inspectorPresented = false
        model.toggleSelectionMode()
        let rowInA = model.rows[1]
        let selected = await model.select(rowInA)
        XCTAssertTrue(selected)
        XCTAssertFalse(model.selection.tops.isEmpty)

        // Switch to Dissolve and pick top-level topic B (#second).
        model.carveFlow.verb = .unname
        model.carveFlow.topic = secondTopic
        let answer = await model.previewCarve()
        guard case .refused(.topLevelTopic(topic: secondTopic))? = answer else {
            return XCTFail("top-level dissolve must refuse, got \(String(describing: answer))")
        }

        // The refusal belongs to B's row only — not to A's still-selected row.
        let rowB = try XCTUnwrap(model.rows.first { $0.home == secondTopic })
        XCTAssertNotNil(
            model.carveRefusal(for: rowB),
            "TopLevelTopic(B) must render under B's own row"
        )
        XCTAssertNil(
            model.carveRefusal(for: rowInA),
            "a lingering selection in topic A must not receive topic B's refusal"
        )
        XCTAssertNil(
            model.carveRefusal(for: try XCTUnwrap(model.rows.first { $0.home == general.topicId && $0.id != rowInA.id })),
            "other rows in topic A must not receive topic B's refusal either"
        )
    }

    /// #134-1 / #160 (review round 5 item 4): an older selection refusal
    /// (`StrandedReply` from a lingering selection in topic A) must not mask a
    /// fresh whole-topic Dissolve refusal for topic B. Previewing Dissolve of
    /// top-level B records `TopLevelTopic(B)`; B's row must show it, and A's
    /// old selection refusal must not take precedence.
    func testOlderSelectionRefusalDoesNotMaskTopLevelDissolveRefusal() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" })

        // Second top-level topic #second with its own root.
        let secondTopic = TopicID.make()
        let raw = try client(of: model)
        let secondHub = DemoHub()
        let secondRoot = try await raw.enqueueText(
            space: room, parents: [], body: "second top-level root",
            targetTopic: .newTopic(topic: secondTopic, slug: "second")
        )
        _ = try await raw.flush(via: secondHub, expecting: [secondRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: secondTopic, root: secondRoot.nodeId, slug: "second")
        )
        await model.reloadAll()

        // Select a run in topic A (#general) and remove a closure descendant,
        // producing a lingering `StrandedReply` on `selection`.
        model.inspectorPresented = false
        model.toggleSelectionMode()
        let rowInA = model.rows[1]
        let descendant = model.rows[2]
        let selected = await model.select(rowInA)
        XCTAssertTrue(selected)
        let removed = await model.removeFromSelection(descendant)
        XCTAssertFalse(removed)
        guard case .strandedReply? = model.selection.refusal else {
            return XCTFail("expected a lingering StrandedReply, got \(String(describing: model.selection.refusal))")
        }

        // Switch to Dissolve, pick top-level B (#second), and Preview.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = secondTopic
        let answer = await model.previewCarve()
        guard case .refused(.topLevelTopic(topic: secondTopic))? = answer else {
            return XCTFail("top-level dissolve must refuse, got \(String(describing: answer))")
        }

        // The fresh flow refusal wins over the older selection refusal.
        guard case let .topLevelTopic(topic: refusing)? = model.activeCarveRefusal else {
            return XCTFail(
                "expected TopLevelTopic(B) as the active refusal, got \(String(describing: model.activeCarveRefusal))"
            )
        }
        XCTAssertEqual(refusing, secondTopic)
        let rowB = try XCTUnwrap(model.rows.first { $0.home == secondTopic })
        XCTAssertNotNil(model.carveRefusal(for: rowB), "TopLevelTopic(B) renders under B's own row")
        XCTAssertNil(
            model.carveRefusal(for: descendant),
            "the stale selection refusal must not mask the current Dissolve refusal"
        )
        XCTAssertNil(model.carveRefusal(for: rowInA), "nor attach to A's selected row")
        XCTAssertEqual(general.slug, "general")
    }

    /// #134-10 (review round 5 item 2): moving one reply back out before
    /// Dissolve must not make immediate Undo report Changed. G has g -> a -> b
    /// -> c; Name T from a; Move c back to G; Dissolve T; immediately Undo.
    func testDissolveUndoRestoresWhenADescendantWasMovedOutBeforeDissolve() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "moved-out g root",
            targetTopic: .newTopic(topic: g, slug: "moved-out-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "moved-out-g")
        )
        let a = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "moved-out a", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [a.nodeId])
        let b = try await raw.enqueueText(
            space: room, parents: [a.nodeId], body: "moved-out b", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [b.nodeId])
        let c = try await raw.enqueueText(
            space: room, parents: [b.nodeId], body: "moved-out c", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [c.nodeId])

        let t = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [a.nodeId], slug: "moved-out-t")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [c.nodeId], destination: g)
        )
        await model.reloadAll()
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t }.map(\.id)),
            Set([a.nodeId, b.nodeId]),
            "T owns a and b; c was moved back out to G"
        )

        // Dissolve T; its run returns to G, where its closure now includes c.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving T must land")
        }
        XCTAssertEqual(model.rows.first { $0.id == a.nodeId }?.home, g)
        XCTAssertEqual(model.rows.first { $0.id == c.nodeId }?.home, g)

        // Immediate Undo (no intervening edit) must restore T exactly.
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "immediate Undo must restore T even with a moved-out descendant")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(
            topicsAfter.contains { $0.topicId == t && $0.slug == "moved-out-t" },
            "exact TopicId and slug restored"
        )
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t }.map(\.id)),
            Set([a.nodeId, b.nodeId]),
            "exact membership restored"
        )
        XCTAssertEqual(
            model.rows.first { $0.id == c.nodeId }?.home, g,
            "the moved-out descendant stays in G"
        )
    }

    /// #134-4/#134-5: an async Move preview is bound to the exact request; a
    /// response whose selection or destination changed while core was working
    /// is discarded, and a commit uses only the captured (previewed) inputs.
    func testAsyncPreviewDiscardsResponsesForChangedInputsAndBlocksStaleApply() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Carve #tangent out of rows[3] so there is a second destination.
        model.toggleSelectionMode()
        let firstTip = model.rows[3]
        _ = await model.select(firstTip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(tangentOpt, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("carving #tangent must land")
        }
        let tangent = try XCTUnwrap(tangentOpt)

        // Select run A in #general and start a Move preview A -> #tangent.
        model.toggleSelectionMode()
        let runA = model.rows[2]
        XCTAssertEqual(runA.home, origin)
        let selectedA = await model.select(runA)
        XCTAssertTrue(selectedA)
        model.carveFlow.verb = .move
        model.carveFlow.destination = tangent

        // Interleave: as soon as core answers the preview, change the
        // destination to #general (back home) before the model can record it.
        var hookFired = 0
        model.coreAwaitHook = { event in
            guard event == "preview", hookFired == 0 else { return }
            hookFired += 1
            model.carveFlow.destination = origin
        }
        let stalePreview = await model.previewCarve()
        model.coreAwaitHook = nil
        XCTAssertNil(stalePreview, "answer for destination X must be discarded after switching to Y")
        XCTAssertEqual(hookFired, 1, "the race actually happened")
        XCTAssertNil(model.carveFlow.plan, "no plan may be recorded for changed inputs")
        XCTAssertFalse(model.canCommitCarve, "Approve must stay unreachable")
        let blocked = await model.apply(.move, destination: origin)
        XCTAssertNil(blocked, "no unseen reply can be moved through a discarded preview")

        // Now the selection races instead: start preview for run A, then swap
        // to a different run B before the response lands.
        model.carveFlow.destination = tangent
        let runB = try XCTUnwrap(model.rows.last { $0.home == origin && $0.id != runA.id })
        let selectedB = await model.select(runB)
        XCTAssertTrue(selectedB)
        // Restore the captured inputs for run A by selecting run A again, start
        // the preview, and change selection mid-await.
        let selectedAAgain = await model.select(runA)
        XCTAssertTrue(selectedAAgain)
        model.carveFlow.verb = .move
        model.carveFlow.destination = tangent
        var selectionHook = 0
        model.coreAwaitHook = { event in
            guard event == "preview", selectionHook == 0 else { return }
            selectionHook += 1
            // The person clicks another row while the preview is still in
            // flight: the selection is no longer the captured one.
            _ = await model.select(runB)
        }
        let racedSelection = await model.previewCarve()
        model.coreAwaitHook = nil
        XCTAssertEqual(selectionHook, 1)
        XCTAssertNil(racedSelection, "answer for run A must be discarded after selecting run B")
        XCTAssertNil(model.carveFlow.plan)
        XCTAssertFalse(model.canCommitCarve)

        // A clean selection + clean preview for run B -> #tangent works; then a
        // graph change inside the apply window aborts the commit at the boundary.
        let selectedBClean = await model.select(runB)
        XCTAssertTrue(selectedBClean)
        model.carveFlow.verb = .move
        model.carveFlow.destination = tangent
        guard case .plan? = await model.previewCarve() else {
            return XCTFail("clean preview for run B must plan")
        }
        XCTAssertTrue(model.canCommitCarve)
        var graphHook = 0
        model.coreAwaitHook = { event in
            guard event == "apply-before", graphHook == 0 else { return }
            graphHook += 1
            // #134-5: a reply is posted, accepted and mirrored into core's
            // state through another handle — WITHOUT reloading the model, so
            // its cached `RoomGraphBasis` is unchanged and the old cache-only
            // guard would pass. Core's own commit-boundary check sees the
            // live mirrored graph and refuses the stale commit.
            let raw = try! CoreClient(databaseURL: self.database, signer: DemoSigner(name: "You"))
            let lateHub = DemoHub()
            let late = try! await raw.enqueueText(
                space: room, parents: [runB.id], body: "late reply below the run",
                targetTopic: .topic(topic: origin)
            )
            _ = try! await raw.flush(via: lateHub, expecting: [late.nodeId])
        }
        let blockedApply = await model.apply(.move, destination: tangent)
        model.coreAwaitHook = nil
        XCTAssertEqual(graphHook, 1, "the apply-window race actually happened")
        XCTAssertNil(blockedApply, "core must refuse a commit whose effect changed since preview")
        await model.reloadAll()
        XCTAssertEqual(
            model.rows.first { $0.id == runB.id }?.home, origin,
            "the unseen reply's run was not moved"
        )
        XCTAssertFalse(
            model.rows.contains { $0.id == runB.id && $0.home == tangent },
            "no part of the run reached the destination"
        )
        XCTAssertTrue(
            model.rows.contains { $0.parents.contains(runB.id) },
            "the unseen mirrored reply is present and stayed home"
        )
    }

    /// #134-7: consumed-topic Undo must succeed even when the destination now
    /// owns exactly the moved run (an empty top-level topic after the move),
    /// where core's `preview_carve` answers `WholeTopic` and the old Undo exited.
    func testUndoAfterMovingWholeCarvedTopicIntoEmptyTopLevelDestination() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Create a second top-level topic #second, then EMPTY it into #general
        // so moving a carved run into it makes the run the whole destination.
        let secondTopic = TopicID.make()
        let raw = try client(of: model)
        let hub = DemoHub()
        let secondRoot = try await raw.enqueueText(
            space: room, parents: [], body: "second root",
            targetTopic: .newTopic(topic: secondTopic, slug: "second")
        )
        _ = try await raw.flush(via: hub, expecting: [secondRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: secondTopic, root: secondRoot.nodeId, slug: "second")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [secondRoot.nodeId], destination: origin)
        )
        await model.reloadAll()

        // Carve #tangent out of rows[2], then move the WHOLE #tangent topic into
        // the now-empty top-level #second; #tangent is consumed.
        model.toggleSelectionMode()
        let tip = model.rows[2]
        let selectedTip = await model.select(tip)
        XCTAssertTrue(selectedTip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(carvedOpt, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("carve must land")
        }
        let carved = try XCTUnwrap(carvedOpt)

        model.toggleSelectionMode()
        let carvedRow = try XCTUnwrap(model.rows.first { $0.id == tip.id })
        let selectedCarved = await model.select(carvedRow)
        XCTAssertTrue(selectedCarved)
        model.carveFlow.verb = .move
        model.carveFlow.destination = secondTopic
        guard case let .plan(movePlan)? = await model.previewCarve() else {
            return XCTFail("whole-carved-topic move into empty destination must preview")
        }
        XCTAssertTrue(movePlan.sourceConsumed)
        guard case .applied? = await model.apply(.move, destination: secondTopic) else {
            return XCTFail("move must apply")
        }
        XCTAssertFalse((model.topicsByRoom[room] ?? []).contains { $0.topicId == carved })
        // Precondition now: #second owns exactly the moved run.
        let destinationMembers = Set(model.rows.filter { $0.home == secondTopic }.map(\.id))
        XCTAssertEqual(destinationMembers, Set(movePlan.nodes), "destination owns exactly the moved run")

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .moved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "Undo must restore the consumed topic when the destination owns exactly the run")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(topicsAfter.contains { $0.topicId == carved && $0.slug == "tangent" })
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == carved }.map(\.id)), Set(movePlan.nodes),
            "exact run membership restored"
        )
        XCTAssertNil(model.undoRefusal(for: stub), "no refusal remains on the dismissed stub")
    }

    /// #134-10 (whole-topic returned run): move whole top-level A into carved
    /// C, move C's original run away, then Dissolve C. The run returns to A
    /// which owns exactly it, so every `preview_carve` candidate is
    /// `WholeTopic` — Undo must still restore C exactly.
    func testDissolveUndoRestoresWhenReturnedRunIsTheWholeOfItsDestination() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" }?.topicId)
        let raw = try client(of: model)

        // Top-level topic A (#alpha) with its own root.
        let alpha = TopicID.make()
        let alphaHub = DemoHub()
        let alphaRoot = try await raw.enqueueText(
            space: room, parents: [], body: "alpha root",
            targetTopic: .newTopic(topic: alpha, slug: "alpha")
        )
        _ = try await raw.flush(via: alphaHub, expecting: [alphaRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: alpha, root: alphaRoot.nodeId, slug: "alpha")
        )
        await model.reloadAll()

        // Carved topic C from a run of #general (rows[4] is a run root-ish row
        // with descendants; use rows[1]-descendant run rows[3] that carves cleanly).
        model.toggleSelectionMode()
        let cTip = model.rows[3]
        let selectedC = await model.select(cTip)
        XCTAssertTrue(selectedC)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "carved"
        _ = await model.previewCarve()
        guard case let .applied(cOpt, _)? = await model.apply(.name, slug: "carved") else {
            return XCTFail("carve #carved must land")
        }
        let carved = try XCTUnwrap(cOpt)
        let cRunIDs = Set(model.rows.filter { $0.home == carved }.map(\.id))

        // Move whole top-level A into C.
        model.toggleSelectionMode()
        let alphaRow = try XCTUnwrap(model.rows.first { $0.id == alphaRoot.nodeId })
        let selectedAlpha = await model.select(alphaRow)
        XCTAssertTrue(selectedAlpha)
        model.carveFlow.verb = .move
        model.carveFlow.destination = carved
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.move, destination: carved) else {
            return XCTFail("moving whole A into C must land")
        }
        XCTAssertTrue(
            (model.topicsByRoom[room] ?? []).contains { $0.topicId == alpha },
            "an emptied top-level topic survives the move (RFC 001 §3.3)"
        )

        // Move C's original run away into #general.
        model.toggleSelectionMode()
        let originalRunRow = try XCTUnwrap(model.rows.first { cRunIDs.contains($0.id) && $0.id == cTip.id })
        let selectedOriginal = await model.select(originalRunRow)
        XCTAssertTrue(selectedOriginal)
        model.carveFlow.verb = .move
        model.carveFlow.destination = general
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.move, destination: general) else {
            return XCTFail("moving C's original run away must land")
        }

        // Dissolve C: A's run returns to the empty top-level A.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = carved
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving C must land")
        }
        XCTAssertFalse((model.topicsByRoom[room] ?? []).contains { $0.topicId == carved })
        XCTAssertEqual(
            model.rows.first { $0.id == alphaRoot.nodeId }?.home, alpha,
            "A's run returned to the emptied top-level A"
        )
        // The exact state where every old primary candidate was `WholeTopic`.
        let rawAfter = try client(of: model)
        if case let .refused(precondition) = try await rawAfter.previewCarve(
            space: room, tops: [alphaRoot.nodeId]
        ) {
            guard case .wholeTopic = precondition else {
                return XCTFail("expected WholeTopic for the returned whole-topic run, got \(precondition)")
            }
        } else {
            XCTFail("precondition: preview_carve on the returned whole-topic run must refuse")
        }

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "Dissolve Undo must restore a topic whose returned run is the whole destination")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(
            topicsAfter.contains { $0.topicId == carved && $0.slug == "carved" },
            "exact TopicId and slug restored"
        )
        XCTAssertEqual(
            model.rows.first { $0.id == alphaRoot.nodeId }?.home, carved,
            "the returned run is back in the restored topic"
        )
    }

    /// #134-10 provenance: in G with g -> x1 -> r1, Name X from x1, Name A from
    /// r1, empty top-level B, then Move all of A into B. Undo must restore A
    /// with its real provenance (X -> A) so a later Dissolve sends r1 back to
    /// X, not to the lowest-id topic G.
    func testStagedUndoRestoresOriginalProvenanceSoLaterDissolveReturnsHome() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" }?.topicId)
        let raw = try client(of: model)

        // A new top-level B that we will empty.
        let b = TopicID.make()
        let bHub = DemoHub()
        let bRoot = try await raw.enqueueText(
            space: room, parents: [], body: "b root",
            targetTopic: .newTopic(topic: b, slug: "b")
        )
        _ = try await raw.flush(via: bHub, expecting: [bRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: b, root: bRoot.nodeId, slug: "b")
        )
        // A fresh top-level G with g -> x1 -> r1 so X and A carve from it.
        let g = TopicID.make()
        let gHub = DemoHub()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "g root",
            targetTopic: .newTopic(topic: g, slug: "g")
        )
        _ = try await raw.flush(via: gHub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "g")
        )
        let x1 = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "x1", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: gHub, expecting: [x1.nodeId])
        let r1 = try await raw.enqueueText(
            space: room, parents: [x1.nodeId], body: "r1", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: gHub, expecting: [r1.nodeId])
        await model.reloadAll()

        // Name X from x1 (which includes r1), then Name A from r1.
        let x = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: x, tops: [x1.nodeId], slug: "x")
        )
        await model.reloadAll()
        // Move X's r1 out into A by naming A from r1 within X.
        model.toggleSelectionMode()
        let r1Row = try XCTUnwrap(model.rows.first { $0.id == r1.nodeId })
        let selectedR1 = await model.select(r1Row)
        XCTAssertTrue(selectedR1)
        model.carveFlow.verb = .name
        model.carveFlow.slug = "a"
        _ = await model.previewCarve()
        guard case let .applied(aOpt, _)? = await model.apply(.name, slug: "a") else {
            return XCTFail("carve #a from r1 must land")
        }
        _ = aOpt
        // Empty B into #general so moving all of A into B makes A's run whole B.
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [bRoot.nodeId], destination: general)
        )
        await model.reloadAll()
        let carriedA = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "a" }?.topicId)

        // Move all of A into the empty top-level B -> A is consumed.
        model.toggleSelectionMode()
        let carriedRow = try XCTUnwrap(model.rows.first { $0.id == r1.nodeId })
        let selectedCarried = await model.select(carriedRow)
        XCTAssertTrue(selectedCarried)
        model.carveFlow.verb = .move
        model.carveFlow.destination = b
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.move, destination: b) else {
            return XCTFail("moving whole A into B must land")
        }
        XCTAssertFalse((model.topicsByRoom[room] ?? []).contains { $0.topicId == carriedA })

        // Undo restores A with its real provenance X -> A (not G -> A).
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .moved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "consumed-topic Undo must restore #a")
        XCTAssertEqual(model.rows.first { $0.id == r1.nodeId }?.home, carriedA)

        // A later Dissolve of A must send r1 back to X, not to G.
        model.toggleSelectionMode()
        model.carveFlow.verb = .unname
        model.carveFlow.topic = carriedA
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving restored A must land")
        }
        await model.reloadAll()
        XCTAssertEqual(
            model.rows.first { $0.id == r1.nodeId }?.home, x,
            "a later Dissolve must return r1 to its real source X, not to G"
        )
        let xMembers = Set(model.rows.filter { $0.home == x }.map(\.id))
        XCTAssertTrue(xMembers.contains(x1.nodeId), "x1 is still in X")
        XCTAssertTrue(xMembers.contains(r1.nodeId), "r1 returned to X")
    }

    /// #134-5 (Dissolve destinations): a Dissolve preview binds every leaving
    /// node's exact home. A second-handle dissolve of an intermediate topic
    /// changes where Dissolve T would land its run; the commit expectation must
    /// refuse it as Stale and leave the run in T.
    func testStaleDissolveDestinationIsRefusedByTheCommitExpectation() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let general = try XCTUnwrap(model.topicsByRoom[room]?.first { $0.slug == "general" }?.topicId)
        let raw = try client(of: model)
        let hub = DemoHub()

        // #general root -> h -> t; Name H from h, Name T from t (T's run came
        // out of H, so Dissolve T returns it to H).
        let gRoot = try XCTUnwrap(model.rows.first { $0.parents.isEmpty && $0.home == general })
        let hRoot = try await raw.enqueueText(
            space: room, parents: [gRoot.id], body: "h root", targetTopic: .topic(topic: general)
        )
        _ = try await raw.flush(via: hub, expecting: [hRoot.nodeId])
        let tRoot = try await raw.enqueueText(
            space: room, parents: [hRoot.nodeId], body: "t root",
            targetTopic: .topic(topic: general)
        )
        _ = try await raw.flush(via: hub, expecting: [tRoot.nodeId])
        let h = TopicID.make()
        let t = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: h, tops: [hRoot.nodeId], slug: "h")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [tRoot.nodeId], slug: "t")
        )
        await model.reloadAll()

        // Preview Dissolve T: its run should return to H.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        let dissolve = try XCTUnwrap(model.carveFlow.dissolve)
        XCTAssertEqual(dissolve.homes[tRoot.nodeId], h, "preview promises t's run returns to H")
        XCTAssertTrue(model.canCommitCarve)

        // Before the commit lands, another handle dissolves H (no model reload).
        var hookFired = 0
        model.coreAwaitHook = { event in
            guard event == "apply-before", hookFired == 0 else { return }
            hookFired += 1
            let second = try! CoreClient(databaseURL: self.database, signer: DemoSigner(name: "You"))
            _ = try! await second.applyNamingOp(space: room, op: .unname(topic: h))
        }
        let outcome = await model.apply(.unname)
        model.coreAwaitHook = nil
        XCTAssertEqual(hookFired, 1, "the apply-window race actually happened")
        XCTAssertNil(outcome, "a dissolve whose destination changed must be refused as Stale")
        await model.reloadAll()
        XCTAssertEqual(
            model.rows.first { $0.id == tRoot.nodeId }?.home, t,
            "the run never left T"
        )
        XCTAssertFalse(
            model.rows.contains { $0.id == tRoot.nodeId && $0.home == general },
            "no fallback destination was applied"
        )
    }

    /// #134-10 three nested legal origins: G holds g -> a -> b -> c plus a side
    /// reply s under a. Name T from c, Move b into T, Move a into T, then
    /// Dissolve T. Immediate Undo (no intervening edit) must restore T with
    /// exact topic rows, membership and partition — the planner must order the
    /// runs by closure topology, not run size.
    func testDissolveUndoRestoresThreeNestedOriginsImmediately() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        // A fresh top-level G: g -> a -> b -> c, plus side reply s under a.
        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "nested g root",
            targetTopic: .newTopic(topic: g, slug: "nested-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "nested-g")
        )
        let a = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "nested a", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [a.nodeId])
        let b = try await raw.enqueueText(
            space: room, parents: [a.nodeId], body: "nested b", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [b.nodeId])
        let c = try await raw.enqueueText(
            space: room, parents: [b.nodeId], body: "nested c", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [c.nodeId])
        let s = try await raw.enqueueText(
            space: room, parents: [a.nodeId], body: "nested s", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [s.nodeId])

        let t = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [c.nodeId], slug: "nested-t")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [b.nodeId], destination: t)
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [a.nodeId], destination: t)
        )
        await model.reloadAll()
        let expectedMembers = Set(model.rows.filter { $0.home == t }.map(\.id))
        XCTAssertEqual(
            expectedMembers, Set([a.nodeId, b.nodeId, c.nodeId, s.nodeId]),
            "T owns the nested run and the side reply"
        )

        // Dissolve T, then immediately Undo with no intervening edit.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving the three-origin topic must land")
        }
        XCTAssertEqual(model.rows.first { $0.id == c.nodeId }?.home, g)
        XCTAssertEqual(model.rows.first { $0.id == s.nodeId }?.home, g)

        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "immediate Undo must restore a three-origin dissolved topic")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(
            topicsAfter.contains { $0.topicId == t && $0.slug == "nested-t" },
            "exact TopicId and slug restored"
        )
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t }.map(\.id)), expectedMembers,
            "exact membership restored"
        )
    }

    /// #134-10 (review round 5 item 2): immediate Dissolve Undo when the
    /// dissolved topic has a carved child X that owns only the moved run.
    /// G holds 1 -> 2 -> 3; Name T [2]; Name X [3]; Unname T; immediately Undo.
    /// The exact inverse (Name T [2], Move [3] -> T consuming X, Name X [3])
    /// must restore T and X with exact rows, members and partition.
    func testDissolveUndoRestoresWhenACarvedChildIsConsumed() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "child-consumed g root",
            targetTopic: .newTopic(topic: g, slug: "cc-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "cc-g")
        )
        let r2 = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "cc two", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [r2.nodeId])
        let r3 = try await raw.enqueueText(
            space: room, parents: [r2.nodeId], body: "cc three", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [r3.nodeId])

        let t = TopicID.make()
        let x = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [r2.nodeId], slug: "cc-t")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: x, tops: [r3.nodeId], slug: "cc-x")
        )
        await model.reloadAll()
        let membersBefore = Set(model.rows.filter { $0.home == t || $0.home == x }.map(\.id))

        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving T must land")
        }
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(undone, "immediate Undo must restore T with its carved child X consumed")
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(
            topicsAfter.contains { $0.topicId == t && $0.slug == "cc-t" },
            "T restored with exact id and slug"
        )
        XCTAssertTrue(
            topicsAfter.contains { $0.topicId == x && $0.slug == "cc-x" },
            "X recreated with exact id and slug"
        )
        XCTAssertEqual(model.rows.first { $0.id == r2.nodeId }?.home, t)
        XCTAssertEqual(model.rows.first { $0.id == r3.nodeId }?.home, x)
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t || $0.home == x }.map(\.id)),
            membersBefore,
            "exact membership restored"
        )
    }

    /// #134-10 (review round 6 item 3): immediate Dissolve Undo when the
    /// carved child X that the inverse consumes itself owns a carved child Z.
    /// G holds 1 -> 2 -> 3 -> 4; Name T [2]; Name X [3]; Name Z [4]; Unname T;
    /// immediately Undo.  Consuming X deletes the X -> Z ledger row for 4 as
    /// collateral; the inverse must recreate X and Z and restore all three
    /// provenance rows (`MoveEntry`), not return Unsupported.
    func testDissolveUndoRestoresTwoLevelConsumedCarvedChild() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "two-level g root",
            targetTopic: .newTopic(topic: g, slug: "tl-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "tl-g")
        )
        let r2 = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "tl two", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [r2.nodeId])
        let r3 = try await raw.enqueueText(
            space: room, parents: [r2.nodeId], body: "tl three", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [r3.nodeId])
        let r4 = try await raw.enqueueText(
            space: room, parents: [r3.nodeId], body: "tl four", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [r4.nodeId])

        let t = TopicID.make()
        let x = TopicID.make()
        let z = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [r2.nodeId], slug: "tl-t")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: x, tops: [r3.nodeId], slug: "tl-x")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: z, tops: [r4.nodeId], slug: "tl-z")
        )
        await model.reloadAll()
        let membersBefore = Set(model.rows.filter { $0.home == t || $0.home == x || $0.home == z }.map(\.id))

        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving T must land")
        }
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(
            undone,
            "immediate Undo must restore T through a two-level consumed carved child"
        )
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(topicsAfter.contains { $0.topicId == t && $0.slug == "tl-t" }, "T restored")
        XCTAssertTrue(topicsAfter.contains { $0.topicId == x && $0.slug == "tl-x" }, "X recreated")
        XCTAssertTrue(topicsAfter.contains { $0.topicId == z && $0.slug == "tl-z" }, "Z recreated")
        XCTAssertEqual(model.rows.first { $0.id == r2.nodeId }?.home, t)
        XCTAssertEqual(model.rows.first { $0.id == r3.nodeId }?.home, x)
        XCTAssertEqual(model.rows.first { $0.id == r4.nodeId }?.home, z)
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t || $0.home == x || $0.home == z }.map(\.id)),
            membersBefore,
            "exact membership restored"
        )
    }

    /// #134-10 (review round 8 item 2): a legal 12-level consumed-child chain
    /// through the app's Undo path.  G holds `gRoot -> r0 -> ... -> r11`;
    /// Name T0 [r0], T1 [r1], ..., T11 [r11]; Unname T0; immediately Undo.  The
    /// capture only carries the two T0-touching ledger rows, but the exact
    /// inverse cascades through 11 collateral repairs — the planner's depth
    /// bound must cover the full expected state, not the captured row count.
    func testDissolveUndoRestoresTwelveLevelConsumedChildChain() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "chain g root",
            targetTopic: .newTopic(topic: g, slug: "ch-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "ch-g")
        )

        var parent = gRoot.nodeId
        var nodes: [Data] = []
        for index in 0..<12 {
            let node = try await raw.enqueueText(
                space: room, parents: [parent], body: "chain level \(index)",
                targetTopic: .topic(topic: g)
            )
            _ = try await raw.flush(via: hub, expecting: [node.nodeId])
            parent = node.nodeId
            nodes.append(node.nodeId)
        }
        var topics: [Data] = []
        for index in 0..<12 {
            let topic = TopicID.make()
            _ = try await raw.applyNamingOp(
                space: room, op: .name(topic: topic, tops: [nodes[index]], slug: "ch-t\(index)")
            )
            topics.append(topic)
        }
        await model.reloadAll()
        let membersBefore = Set(model.rows.filter { row in row.home.map(topics.contains) ?? false }.map(\.id))

        model.carveFlow.verb = .unname
        model.carveFlow.topic = topics[0]
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving T0 must land")
        }
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(
            undone,
            "immediate Undo must restore T0 through the 12-level consumed-child chain"
        )
        let topicsAfter = try await client(of: model).topics(space: room)
        for (index, topic) in topics.enumerated() {
            XCTAssertTrue(
                topicsAfter.contains { $0.topicId == topic && $0.slug == "ch-t\(index)" },
                "T\(index) restored with exact id and slug"
            )
            XCTAssertEqual(
                model.rows.first { $0.id == nodes[index] }?.home, topic,
                "level \(index) sits in its restored topic"
            )
        }
        XCTAssertEqual(
            Set(model.rows.filter { row in row.home.map(topics.contains) ?? false }.map(\.id)),
            membersBefore,
            "exact membership restored"
        )
    }

    /// #134-10 (review round 9 item 2): immediate Dissolve Undo when the
    /// carved child X the inverse consumes itself owns an outgoing row into an
    /// independent top-level topic D.  G holds `g -> a -> b -> c`; D is an
    /// independent top-level topic; Name T [a]; Name X [b]; Move c -> D;
    /// Unname T; immediately Undo.  Recreating X deletes the collateral
    /// `X -> D` row, so the inverse has to route c back through the recorded
    /// sources (G, T, X, D) to restore the exact provenance.
    func testDissolveUndoRestoresConsumedChildWithOutgoingRowIntoTopLevelTopic() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let raw = try client(of: model)
        let hub = DemoHub()

        let g = TopicID.make()
        let gRoot = try await raw.enqueueText(
            space: room, parents: [], body: "outgoing g root",
            targetTopic: .newTopic(topic: g, slug: "out-g")
        )
        _ = try await raw.flush(via: hub, expecting: [gRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: g, root: gRoot.nodeId, slug: "out-g")
        )
        let d = TopicID.make()
        let dRoot = try await raw.enqueueText(
            space: room, parents: [], body: "outgoing d root",
            targetTopic: .newTopic(topic: d, slug: "out-d")
        )
        _ = try await raw.flush(via: hub, expecting: [dRoot.nodeId])
        _ = try await raw.applyNamingOp(
            space: room, op: .createTopic(topic: d, root: dRoot.nodeId, slug: "out-d")
        )
        let a = try await raw.enqueueText(
            space: room, parents: [gRoot.nodeId], body: "outgoing a", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [a.nodeId])
        let b = try await raw.enqueueText(
            space: room, parents: [a.nodeId], body: "outgoing b", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [b.nodeId])
        let c = try await raw.enqueueText(
            space: room, parents: [b.nodeId], body: "outgoing c", targetTopic: .topic(topic: g)
        )
        _ = try await raw.flush(via: hub, expecting: [c.nodeId])

        let t = TopicID.make()
        let x = TopicID.make()
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: t, tops: [a.nodeId], slug: "out-t")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .name(topic: x, tops: [b.nodeId], slug: "out-x")
        )
        _ = try await raw.applyNamingOp(
            space: room, op: .move(tops: [c.nodeId], destination: d)
        )
        await model.reloadAll()
        let membersBefore = Set(model.rows.filter { $0.home == t || $0.home == x || $0.home == d }.map(\.id))

        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        _ = await model.previewCarve()
        guard case .applied? = await model.apply(.unname) else {
            return XCTFail("dissolving T must land")
        }
        XCTAssertEqual(model.rows.first { $0.id == c.nodeId }?.home, d)
        let stub = try XCTUnwrap(model.departureStubs(for: room).first { $0.kind == .dissolved })
        let undone = await model.undo(stub)
        XCTAssertTrue(
            undone,
            "immediate Undo must restore T and X and the X -> D provenance row"
        )
        let topicsAfter = try await client(of: model).topics(space: room)
        XCTAssertTrue(topicsAfter.contains { $0.topicId == t && $0.slug == "out-t" }, "T restored")
        XCTAssertTrue(topicsAfter.contains { $0.topicId == x && $0.slug == "out-x" }, "X recreated")
        XCTAssertTrue(topicsAfter.contains { $0.topicId == d && $0.slug == "out-d" }, "D kept")
        XCTAssertEqual(model.rows.first { $0.id == a.nodeId }?.home, t)
        XCTAssertEqual(model.rows.first { $0.id == b.nodeId }?.home, x)
        XCTAssertEqual(model.rows.first { $0.id == c.nodeId }?.home, d)
        XCTAssertEqual(
            Set(model.rows.filter { $0.home == t || $0.home == x || $0.home == d }.map(\.id)),
            membersBefore,
            "exact membership restored"
        )
    }

    /// #134-4 (review round 5 item 3): Dissolve Preview is single-flight and
    /// bound to its verb. Switching to Rename while `preview_unname` is
    /// suspended must discard the Dissolve answer rather than record a
    /// `previewedVerb = .unname` into a Rename flow, and an overlapping
    /// Dissolve preview while one is in flight must be ignored.
    func testDissolvePreviewIsSingleFlightAndBoundToItsVerb() async throws {
        let model = try await modelWithTopics()
        let room = try roomID(of: model)
        let origin = try XCTUnwrap(try XCTUnwrap(model.rows.first { $0.parents.isEmpty }).home)

        // Carve #t out of rows[1] so there is something dissolvable.
        model.toggleSelectionMode()
        let tip = model.rows[1]
        _ = await model.select(tip)
        model.carveFlow.slug = "tangent"
        _ = await model.previewCarve()
        guard case let .applied(minted, _)? = await model.apply(.name, slug: "tangent") else {
            return XCTFail("carve must land")
        }
        let t = try XCTUnwrap(minted)

        // Start Dissolve Preview, then switch to Rename while preview_unname is
        // suspended. The Dissolve answer must be discarded.
        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        var verbHook = 0
        model.coreAwaitHook = { event in
            guard event == "dissolve", verbHook == 0 else { return }
            verbHook += 1
            model.carveFlow.verb = .rename
        }
        let stale = await model.previewCarve()
        model.coreAwaitHook = nil
        XCTAssertEqual(verbHook, 1, "the verb switch happened during the dissolve await")
        XCTAssertNil(stale, "a dissolve answer must be discarded after switching to Rename")
        XCTAssertNil(model.carveFlow.dissolve, "no dissolve preview may land in a Rename flow")
        XCTAssertNotEqual(
            model.carveFlow.previewedVerb, .unname,
            "Rename flow must not carry .unname as its previewed verb"
        )
        XCTAssertFalse(model.canCommitCarve)

        // A rename with a valid slug must still be usable (not blocked by a
        // stray .unname previewedVerb).
        model.carveFlow.slug = "tangent-renamed"
        let renameCheck = await model.slugCheck(room)
        XCTAssertTrue(
            model.carveFlow.canRename(renameCheck),
            "Rename must stay possible after a discarded Dissolve preview"
        )

        // Overlapping Dissolve previews: the second call while the first is in
        // flight must be ignored (isCarveInFlight stays true for the first).
        model.carveFlow.verb = .unname
        model.carveFlow.topic = t
        XCTAssertFalse(model.isCarveInFlight)
        var overlapHook = 0
        model.coreAwaitHook = { event in
            guard event == "dissolve", overlapHook == 0 else { return }
            overlapHook += 1
            XCTAssertTrue(model.isCarveInFlight, "in-flight Dissolve must gate the UI")
            let second = await model.previewCarve()
            XCTAssertNil(second, "a second Dissolve preview during an in-flight one is refused")
        }
        guard case .plan? = await model.previewCarve() else {
            model.coreAwaitHook = nil
            return XCTFail("the first Dissolve preview must still land")
        }
        model.coreAwaitHook = nil
        XCTAssertEqual(overlapHook, 1)
        let dissolve = try XCTUnwrap(model.carveFlow.dissolve)
        XCTAssertEqual(dissolve.destinations, [origin])
    }

}
