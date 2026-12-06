// SPDX-License-Identifier: AGPL-3.0-only
import XCTest
@testable import Passband

final class CoreFlowTests: XCTestCase {
    func testSystemEventReplyIsStillQueuedWhenStoreReopens() async throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try AppleDemoCore(directory: dir, seed: bundledSeed())
        let room = DemoRoom.fieldNotes
        let initial = try await client.read(room)
        let event = try XCTUnwrap(initial.rows.first(where: \.isSystemEvent))
        XCTAssertTrue(event.body.contains("joined"))
        let entry = try await client.queue(room: room, body: "Welcome, Ren", reply: event.id, quote: nil)
        XCTAssertEqual(entry.parents, [event.id])
        XCTAssertEqual(entry.delivery, .queued)
        let reopened = try AppleDemoCore(directory: dir, seed: bundledSeed())
        let after = try await reopened.read(room)
        XCTAssertEqual(after.rows.first(where: { $0.id == entry.id })?.delivery, .queued)
        XCTAssertEqual(Set(after.rows.map(\.id)), Set(initial.rows.map(\.id) + [entry.id]))
        XCTAssertEqual(try dir.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
    }

    func testUnicodeQuoteUsesExactSourceBytesThroughFFI() async throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try AppleDemoCore(directory: dir, seed: bundledSeed())
        let room = DemoRoom.fieldNotes
        let initial = try await client.read(room)
        let source = try XCTUnwrap(initial.rows.first(where: { $0.body.contains("café") }))
        let range = try XCTUnwrap(source.body.range(of: "café"))
        let quote = try XCTUnwrap(QuoteSelection(row: source, range: NSRange(range, in: source.body)))
        XCTAssertEqual(quote.text, "café")
        // "Yes. Keep the " is 14 bytes; the four-character word is five.
        XCTAssertEqual(quote.span.start, 14)
        XCTAssertEqual(quote.span.end, 19)
        let reply = try await client.queue(room: room, body: "Good point", reply: source.id, quote: quote)
        XCTAssertEqual(reply.quotes.map(\.node), [source.id])
        XCTAssertEqual(reply.quotes.map(\.start), [14])
        XCTAssertEqual(reply.quotes.map(\.end), [19])
    }

    func testSolverPreviewIncludesEventAndReturnsWholeTopicWithoutMutation() async throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try AppleDemoCore(directory: dir, seed: bundledSeed())
        let room = DemoRoom.fieldNotes
        let initial = try await client.read(room)
        let event = try XCTUnwrap(initial.rows.first(where: \.isSystemEvent))
        let root = try XCTUnwrap(initial.rows.first)
        let plan = try await client.preview(room: room, tops: [event.id])
        guard case let .plan(home, runRoot, nodes) = plan else { return XCTFail("Expected exact core plan, got \(plan)") }
        XCTAssertEqual(home, initial.topic)
        XCTAssertEqual(runRoot, event.id)
        XCTAssertEqual(Set(nodes), Set(initial.rows.suffix(3).map(\.id)))
        let refused = try await client.preview(room: room, tops: [root.id])
        XCTAssertEqual(refused, .refused(refusal: .wholeTopic(topic: initial.topic)))
        let after = try await client.read(room)
        XCTAssertEqual(after, initial)
    }

    func testGuestCatalogIsPublicPostsOnly() async throws {
        let dir = try temporaryDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let client = try AppleDemoCore(directory: dir, seed: bundledSeed())
        let reader = try await client.guestPosts()
        XCTAssertEqual(reader.count, 1)
        XCTAssertTrue(reader[0].isPost)
        XCTAssertTrue(reader[0].body.contains("A quieter way to keep field notes"))
    }

    private func bundledSeed() throws -> URL {
        try XCTUnwrap(Bundle.main.url(forResource: "demo", withExtension: "sqlite"))
    }

    private func temporaryDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
}
