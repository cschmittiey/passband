// SPDX-License-Identifier: AGPL-3.0-only
import CryptoKit
import Foundation

enum DemoRoom: UInt8, CaseIterable, Identifiable, Sendable {
    // Matches the generated, offline fixture in passband-core/examples/native_demo.rs.
    case fieldNotes = 0x31, workbench = 0x32, readingRoom = 0x33

    var id: Self { self }
    var space: Data { Data(repeating: rawValue, count: 32) }
    var title: String {
        switch self {
        case .fieldNotes: "Field Notes"
        case .workbench: "Workbench"
        case .readingRoom: "Reading Room"
        }
    }
    var symbol: String { self == .readingRoom ? "book.closed" : "number" }
    var visibility: FfiVisibility { self == .workbench ? .unlistedAuthGated : .publicSigned }
}

enum RowDelivery: Equatable {
    case sample, queued, retrying, refused(FfiRefusal)

    init(_ status: FfiStatus) {
        switch status {
        case .confirmed: self = .sample
        case .pending(let attempts): self = attempts == 0 ? .queued : .retrying
        case .refused(let refusal): self = .refused(refusal)
        }
    }
}

struct RoomRow: Identifiable, Equatable {
    private let entry: FfiEntry

    init(_ entry: FfiEntry) { self.entry = entry }
    var id: Data { entry.nodeId }
    var author: Data { entry.author }
    var parents: [Data] { entry.parents }
    var quotes: [FfiPartialQuote] { entry.quotes }
    var time: Date { Date(timeIntervalSince1970: Double(entry.authoredAtMs) / 1_000) }
    var delivery: RowDelivery { RowDelivery(entry.status) }
    // RFC 001 section 2.3 discriminants are exposed as UInt16 by UniFFI.
    var isSystemEvent: Bool { entry.kind == 10 }
    var isPost: Bool { entry.kind == 1 }
    var isAnnotation: Bool { [2, 3, 4, 9].contains(entry.kind) }
    var canReply: Bool { !isAnnotation && delivery == .sample }
    // Only Message text is the exact stored text. A Post's text includes its
    // title, and a SystemEvent is a derived display line, not a UTF-8 body.
    var quoteSource: String? { entry.kind == 0 && canReply ? entry.text : nil }
    var body: String {
        guard entry.payloadPresent else { return "Payload purged" }
        return entry.text ?? "This preview cannot display this payload."
    }
}

struct RoomSnapshot: Equatable {
    let topic: Data
    let rows: [RoomRow]
}

struct QuoteSelection: Equatable {
    let span: FfiPartialQuote
    let text: String

    init?(row: RoomRow, range: NSRange) {
        guard let source = row.quoteSource, range.length > 0,
              let selected = Range(range, in: source),
              let start = UInt32(exactly: source[..<selected.lowerBound].utf8.count),
              let end = UInt32(exactly: source[..<selected.upperBound].utf8.count) else { return nil }
        text = String(source[selected])
        span = FfiPartialQuote(node: row.id, start: start, end: end)
    }
}

extension RoomRow {
    func text(for span: FfiPartialQuote) -> String? {
        guard span.node == id, let source = quoteSource,
              span.start < span.end, span.end <= source.utf8.count else { return nil }
        let lower = source.utf8.index(source.utf8.startIndex, offsetBy: Int(span.start))
        let upper = source.utf8.index(source.utf8.startIndex, offsetBy: Int(span.end))
        return String(bytes: source.utf8[lower..<upper], encoding: .utf8)
    }
}

struct DemoPerson: Identifiable, Equatable {
    let id: Data
    let name: String
    let isSampleAgent: Bool
}

/// Known sample cast only. Never an identity provider or an attestation verifier.
struct DemoPeople {
    private let people: [DemoPerson]
    let me: Data

    init() throws {
        people = try ["You", "Mina", "Ren", "Atlas"].enumerated().map { index, name in
            let signer = try OfflineSigner(seed: UInt8(index + 1))
            return DemoPerson(id: signer.author(), name: name, isSampleAgent: name == "Atlas")
        }
        me = people[0].id
    }

    func person(_ id: Data) -> DemoPerson {
        people.first(where: { $0.id == id }) ?? DemoPerson(id: id, name: id.shortFingerprint, isSampleAgent: false)
    }
}

extension Data {
    var shortFingerprint: String { prefix(4).map { String(format: "%02x", $0) }.joined() }
}

private final class OfflineSigner: FfiSigner {
    private let key: Curve25519.Signing.PrivateKey

    // Public fixture seeds. These cannot represent a live Passband identity.
    init(seed: UInt8) throws {
        key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: seed, count: 32))
    }

    func author() -> Data { key.publicKey.rawRepresentation }
    func deviceSeq() -> UInt32 { 1 }
    func sign(message: Data) throws -> Data { try key.signature(for: message) }
}

enum DemoCoreError: LocalizedError {
    case missingSeed, roomUnavailable, replyUnavailable, invalidQuote, emptyDraft, frontierTooWide

    var errorDescription: String? {
        switch self {
        case .missingSeed: "The app could not find its bundled sample database."
        case .roomUnavailable: "This room is unavailable for that action."
        case .replyUnavailable: "The message you selected is no longer available to reply to."
        case .invalidQuote: "The selected quote no longer matches its original message."
        case .emptyDraft: "Write something before queuing a reply."
        case .frontierTooWide: "This room has too many open branches. Reply to a specific message instead."
        }
    }
}

/// Only the offline sample uses this adapter. FFI and SQLite work stays
/// off the main actor; there is no transport or synthetic acknowledgment.
actor AppleDemoCore {
    private let core: PassbandCore

    init(directory: URL, seed: URL) throws {
        let files = FileManager.default
        try files.createDirectory(at: directory, withIntermediateDirectories: true)
        var localDirectory = directory
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try localDirectory.setResourceValues(resourceValues)
        let database = directory.appendingPathComponent("core.sqlite")
        if !files.fileExists(atPath: database.path) {
            let staging = directory.appendingPathComponent(UUID().uuidString)
            defer { try? files.removeItem(at: staging) }
            try files.copyItem(at: seed, to: staging)
            do {
                try files.moveItem(at: staging, to: database)
            } catch {
                // Another opener may have installed the seed first. Never
                // replace a file which could already contain a draft.
                guard (error as NSError).domain == NSCocoaErrorDomain,
                      (error as NSError).code == NSFileWriteFileExistsError else { throw error }
            }
        }
        core = try PassbandCore.open(path: database.path, signer: OfflineSigner(seed: 1))
    }

    static func make(directory: URL, seed: URL) async throws -> AppleDemoCore {
        try await Task.detached { try AppleDemoCore(directory: directory, seed: seed) }.value
    }

    private func topic(_ room: DemoRoom) throws -> Data {
        // The bundled demo has one fixed topic per Space. It does not write
        // naming ops, so pending rows for this Space cannot be misrouted.
        let topics = try core.topics(space: room.space)
        guard topics.count == 1, let topic = topics.first else { throw DemoCoreError.roomUnavailable }
        return topic.topicId
    }

    func read(_ room: DemoRoom) throws -> RoomSnapshot {
        let topicID = try topic(room)
        let homes = Set(try core.linearStream(space: room.space, topic: topicID))
        let rows = try core.timeline(space: room.space).map(RoomRow.init).filter { row in
            !row.isAnnotation && (row.delivery != .sample || homes.contains(row.id))
        }
        return RoomSnapshot(topic: topicID, rows: rows)
    }

    // r[related req-eco-04] Local public-only catalog, not anonymous Hub sync.
    func guestPosts() throws -> [RoomRow] {
        try read(.readingRoom).rows.filter { $0.isPost && $0.delivery == .sample }
    }

    // r[related req-dag-14] The shell uses real SystemEvent IDs as parents.
    // r[related req-syn-03] Optimistic Core outbox; no mobile link budget claim.
    func queue(room: DemoRoom, body: String, reply: Data?, quote: QuoteSelection?) throws -> RoomRow {
        guard room != .readingRoom else { throw DemoCoreError.roomUnavailable }
        guard !body.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw DemoCoreError.emptyDraft }
        let topicID = try topic(room)
        let parents: [Data]
        if let reply {
            let source = try read(room).rows.first { $0.id == reply && $0.canReply }
            guard let source else { throw DemoCoreError.replyUnavailable }
            if let quote, source.text(for: quote.span) != quote.text { throw DemoCoreError.invalidQuote }
            parents = [source.id]
        } else {
            guard quote == nil else { throw DemoCoreError.invalidQuote }
            parents = try core.topicLeaves(space: room.space, topic: topicID)
        }
        let limit = try core.maxParents()
        guard parents.count <= limit else { throw DemoCoreError.frontierTooWide }
        let entry = try core.enqueueText(space: room.space, parents: parents, body: body,
                                         targetTopic: .topic(topic: topicID), quotes: quote.map { [$0.span] } ?? [])
        return RoomRow(entry)
    }

    // r[related req-dag-07] The UI displays the solver result; it does not implement Name.
    func preview(room: DemoRoom, tops: [Data]) throws -> FfiCarvePreview {
        try core.previewCarve(space: room.space, tops: tops)
    }
}
