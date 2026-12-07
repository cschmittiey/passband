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
    /// answered with a Plan for exactly the current selection and slug.
    func testCommitIsUnreachableUntilAPreviewRenders() {
        let tops = [Data(repeating: 1, count: 32), Data(repeating: 2, count: 32)]
        var flow = CarveFlow()
        flow.slug = "tangent"

        XCTAssertFalse(flow.canCommit(for: tops), "no preview yet")
        XCTAssertNil(flow.plan)

        flow.record(.plan(home: Data(repeating: 9, count: 16), runRoot: tops[0], nodes: tops), tops: tops)
        XCTAssertTrue(flow.canCommit(for: tops), "a plan for these tops and slug may be committed")

        // A refusal is not a plan, so it can never unlock Approve.
        flow.record(
            .refused(refusal: .wholeTopic(topic: Data(repeating: 9, count: 16))), tops: tops
        )
        XCTAssertFalse(flow.canCommit(for: tops), "a refused preview must not offer Approve")
        XCTAssertNotNil(flow.refusal)
        XCTAssertNil(flow.plan)
    }

    /// Changing an input the plan described makes it stale, and stale means no
    /// commit — the "plan_digest staleness" rule in ui-direction §3.
    func testAPlanGoesStaleWhenTheSelectionOrSlugChanges() {
        let tops = [Data(repeating: 1, count: 32)]
        var flow = CarveFlow()
        flow.slug = "tangent"
        flow.record(.plan(home: Data(repeating: 9, count: 16), runRoot: tops[0], nodes: tops), tops: tops)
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
        XCTAssertNil(flow.preview, "typing a new slug drops the plan outright")
        XCTAssertFalse(flow.canCommit(for: tops))
    }

    /// `move` needs a destination and `rename` needs a slug; a verb missing its
    /// input cannot become an operation at all.
    func testNamingVerbsNeedTheirInputBeforeTheyBecomeAnOperation() {
        let topic = Data(repeating: 9, count: 16)
        let tops = [Data(repeating: 1, count: 32)]
        XCTAssertNil(NamingVerb.name.op(topic: topic, tops: tops, slug: "", destination: nil))
        XCTAssertNotNil(NamingVerb.name.op(topic: topic, tops: tops, slug: "tangent", destination: nil))
        XCTAssertNil(NamingVerb.move.op(topic: topic, tops: tops, slug: "", destination: nil))
        XCTAssertNotNil(
            NamingVerb.move.op(topic: topic, tops: tops, slug: "", destination: topic)
        )
        XCTAssertNotNil(NamingVerb.unname.op(topic: topic, tops: [], slug: "", destination: nil))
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

    // MARK: The real blocker, asserted

    /// A client store genuinely has no topics, so the carve flow cannot preview.
    /// This app has not wired the calls that would change that (core exposes
    /// `CreateTopic`, `carveClosure` and `nodeHomes`); the test fails the day it
    /// does, which is the signal to delete the availability gate.
    func testAClientStoreHasNoTopicsSoTheCarveFlowIsUnavailable() async throws {
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let general = try XCTUnwrap(world.rooms.first)

        let topics = try await client.topics(space: general.id)
        XCTAssertEqual(topics.count, 0, "nothing in this build can open a topic")
        XCTAssertFalse(CarveFlowAvailability.isAvailable)

        let model = try await makeModel(world: world, hub: hub)
        let row = model.rows[0]
        let selected = await model.select(row)
        XCTAssertFalse(selected, "a selection cannot be resolved without a closure from core")
        XCTAssertEqual(model.selection.ids, [row.id], "the click is still recorded")
        XCTAssertFalse(model.canCommitCarve)

        // Preview on a selection with no home topic cannot reach a Plan.
        let preview = await model.previewCarve()
        if case let .refused(refusal) = preview {
            XCTAssertEqual(refusal, .unknownNode(node: row.id))
        } else {
            XCTFail("a carve with no topic must be refused, not planned")
        }
        XCTAssertFalse(model.canCommitCarve, "a refusal never unlocks Approve")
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
