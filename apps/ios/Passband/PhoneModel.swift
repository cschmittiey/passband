// SPDX-License-Identifier: AGPL-3.0-only
import Foundation
import Observation

enum UnreadMode: String, CaseIterable, Identifiable {
    case counts = "Counts", dots = "Dots", rhythm = "Rhythm", off = "Off"
    var id: Self { self }
}

/// Attention state stays on this device. No Vault sync is implied.
@MainActor @Observable
final class AttentionPreferences {
    @ObservationIgnored private let defaults: UserDefaults?
    private(set) var global: UnreadMode
    private(set) var inlineAgents: Bool
    private var bookmarks: Set<Data>
    private var overrides: [DemoRoom: UnreadMode]
    private var read: [DemoRoom: Set<Data>]

    init(defaults: UserDefaults?) {
        self.defaults = defaults
        global = defaults?.string(forKey: "attention.global").flatMap(UnreadMode.init(rawValue:)) ?? .counts
        inlineAgents = defaults?.bool(forKey: "attention.inlineAgent") ?? false
        bookmarks = Set(defaults?.array(forKey: "reader.bookmarks") as? [Data] ?? [])
        overrides = [:]
        read = [:]
        for room in DemoRoom.allCases {
            if let mode = defaults?.string(forKey: "attention.room.\(room.rawValue)").flatMap(UnreadMode.init(rawValue:)) {
                overrides[room] = mode
            }
            read[room] = Set(defaults?.array(forKey: "read.room.\(room.rawValue)") as? [Data] ?? [])
        }
    }

    func mode(for room: DemoRoom) -> UnreadMode { override(for: room) ?? global }
    func override(for room: DemoRoom) -> UnreadMode? { overrides[room] }
    func hasRead(_ id: Data, in room: DemoRoom) -> Bool { read[room]?.contains(id) ?? false }

    func setGlobal(_ mode: UnreadMode) {
        global = mode
        defaults?.set(mode.rawValue, forKey: "attention.global")
    }

    func setOverride(_ mode: UnreadMode?, for room: DemoRoom) {
        overrides[room] = mode
        defaults?.set(mode?.rawValue, forKey: "attention.room.\(room.rawValue)")
    }

    func setInlineAgents(_ show: Bool) {
        inlineAgents = show
        defaults?.set(show, forKey: "attention.inlineAgent")
    }

    func isBookmarked(_ id: Data) -> Bool { bookmarks.contains(id) }

    func toggleBookmark(_ id: Data) {
        if !bookmarks.insert(id).inserted { bookmarks.remove(id) }
        defaults?.set(Array(bookmarks), forKey: "reader.bookmarks")
    }

    func markRead(_ ids: [Data], in room: DemoRoom) {
        read[room, default: []].formUnion(ids)
        defaults?.set(Array(read[room, default: []]), forKey: "read.room.\(room.rawValue)")
    }
}

@MainActor @Observable
final class PhoneModel {
    let preferences: AttentionPreferences
    private(set) var rooms: [DemoRoom: RoomSnapshot] = [:]
    private(set) var guestPosts: [RoomRow] = []
    private(set) var bootError: String?
    private(set) var people: DemoPeople?
    private var client: AppleDemoCore?
    private var starting = false

    init(defaults: UserDefaults?) {
        preferences = AttentionPreferences(defaults: defaults)
    }

    var ready: Bool { client != nil }

    func start(directory: URL, seed: URL?) async {
        guard !starting && client == nil else { return }
        starting = true
        defer { starting = false }
        bootError = nil
        do {
            guard let seed else { throw DemoCoreError.missingSeed }
            let opened = try await AppleDemoCore.make(directory: directory, seed: seed)
            let cast = try DemoPeople()
            var snapshots: [DemoRoom: RoomSnapshot] = [:]
            for room in DemoRoom.allCases where room != .readingRoom {
                snapshots[room] = try await opened.read(room)
            }
            guestPosts = try await opened.guestPosts()
            rooms = snapshots
            people = cast
            client = opened
        } catch let error as DemoCoreError {
            bootError = error.errorDescription
        } catch {
            bootError = "Passband couldn't open the local sample data."
        }
    }

    func rows(_ room: DemoRoom) -> [RoomRow] { rooms[room]?.rows ?? [] }
    func person(_ id: Data) -> DemoPerson {
        people?.person(id) ?? DemoPerson(id: id, name: id.shortFingerprint, isSampleAgent: false)
    }

    func unread(_ room: DemoRoom) -> [RoomRow] {
        rows(room).filter { $0.delivery == .sample && $0.author != people?.me && !preferences.hasRead($0.id, in: room) }
    }

    // Core exposes DAG parents, not a separate signal of reply intent. A
    // regular post can also link to your message as part of the frontier.
    func repliesLinkedToYou(_ room: DemoRoom) -> [RoomRow] {
        guard let me = people?.me else { return [] }
        let authored = Set(rows(room).filter { $0.author == me }.map(\.id))
        return unread(room).filter { $0.parents.contains { authored.contains($0) } }
    }

    func markRead(_ room: DemoRoom) {
        preferences.markRead(unread(room).map(\.id), in: room)
    }

    func send(_ body: String, into room: DemoRoom, reply: RoomRow?, quote: QuoteSelection?) async throws -> RoomRow {
        guard let client, let snapshot = rooms[room] else { throw DemoCoreError.roomUnavailable }
        let row = try await client.queue(room: room, body: body, reply: reply?.id, quote: quote)
        // Read current observable state after the await so simultaneous scenes
        // do not overwrite a row another scene just queued.
        let current = rows(room)
        rooms[room] = RoomSnapshot(topic: snapshot.topic, rows: current + [row])
        return row
    }

    func preview(_ room: DemoRoom, tops: [Data]) async throws -> FfiCarvePreview {
        guard let client else { throw DemoCoreError.roomUnavailable }
        return try await client.preview(room: room, tops: tops)
    }
}
