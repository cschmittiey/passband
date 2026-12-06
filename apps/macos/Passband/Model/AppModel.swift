import Foundation
import Observation

/// The three jobs of the right inspector (ui-direction §2). One at a time.
enum InspectorMode: String, CaseIterable, Identifiable {
    case structure = "Structure"
    case context = "Context"
    case attention = "Attention"

    var id: String { rawValue }
}

/// State for one window. Every dependency arrives through `init`.
@MainActor
@Observable
final class AppModel {
    let rooms: [Room]
    let people: PeopleDirectory
    private let client: CoreClient
    private let hub: DemoHub

    var selectedRoomID: Data?
    private(set) var rowsByRoom: [Data: [StreamRow]] = [:]
    var selectedRowID: Data?
    var draft = ""
    private(set) var replies = ReplySet()

    /// Closed on first launch (ui-direction §2, issue #13 acceptance).
    var inspectorPresented = false
    var inspectorMode: InspectorMode = .context

    private(set) var hubOnline: Bool
    private(set) var lastError: String?
    private var sendingIDs: Set<Data> = []
    private var entriesByRoom: [Data: [FfiEntry]] = [:]
    /// Set before the first `await` of a send, so a second Return press
    /// while core is still queuing cannot post the same draft twice.
    private var enqueueInFlight = false
    private var flushInFlight = false
    private var flushRequested = false

    init(client: CoreClient, hub: DemoHub, people: PeopleDirectory, rooms: [Room]) {
        self.client = client
        self.hub = hub
        self.people = people
        self.rooms = rooms
        hubOnline = hub.isOnline
        selectedRoomID = rooms.first(where: \.hasStream)?.id
    }

    // MARK: Reading

    var selectedRoom: Room? { rooms.first { $0.id == selectedRoomID } }

    var rows: [StreamRow] {
        guard let id = selectedRoomID else { return [] }
        return rowsByRoom[id] ?? []
    }

    var selectedRow: StreamRow? { rows.first { $0.id == selectedRowID } }

    private var streamSpaces: [Data] { rooms.filter(\.hasStream).map(\.id) }

    /// Registers every Space with core and loads each timeline.
    func load() async {
        do {
            for room in rooms {
                if let visibility = room.visibility {
                    try await client.register(space: room.id, visibility: visibility)
                }
            }
        } catch {
            report(error)
        }
        await reloadAll()
        if hubOnline {
            await flush()
        }
    }

    func reloadAll() async {
        for space in streamSpaces {
            await reload(space)
        }
    }

    private func reload(_ space: Data) async {
        do {
            entriesByRoom[space] = try await client.timeline(space: space)
            rebuildRows(space)
        } catch {
            report(error)
        }
    }

    private func rebuildRows(_ space: Data) {
        rowsByRoom[space] = (entriesByRoom[space] ?? []).map {
            StreamRow(entry: $0, people: people, sending: sendingIDs.contains($0.nodeId))
        }
    }

    // MARK: Composing

    /// Signs and queues the draft, renders it at once, then offers the
    /// outbox to the hub. The draft text survives a failed enqueue.
    func send() async {
        let submittedDraft = draft
        let submittedReplies = replies
        let body = submittedDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !enqueueInFlight, !body.isEmpty, let room = selectedRoom, room.hasStream else { return }
        enqueueInFlight = true
        do {
            let parents = Self.parents(replyingTo: submittedReplies, after: entriesByRoom[room.id] ?? [])
            let entry = try await client.enqueueText(space: room.id, parents: parents, body: body)
            enqueueInFlight = false
            // Optimistic render: the row core returned is already durable
            // in the outbox, so it is shown before any network work.
            entriesByRoom[room.id, default: []].append(entry)
            rebuildRows(room.id)
            // Only clear what was sent; anything typed meanwhile stays.
            if draft == submittedDraft { draft = "" }
            if replies == submittedReplies { replies.clear() }
            lastError = nil
        } catch {
            enqueueInFlight = false
            report(error)
            return
        }
        if hubOnline {
            await flush()
        }
    }

    /// The parents of the next message.
    ///
    /// A reply names its targets. A plain message continues the stream: RFC
    /// 001 §2.5 refuses empty parents once a topic has a frontier
    /// (`EmptyParentsOnNonEmptyTopic`), so it attaches to the newest row core
    /// will accept as a parent (mirrored or queued, never refused). Only the
    /// first message in an empty room is a root. Frontier-exact tips need
    /// core's topic leaves over the FFI (#92); until then this names one tip.
    static func parents(replyingTo replies: ReplySet, after timeline: [FfiEntry]) -> [Data] {
        if !replies.isEmpty {
            return replies.parentIDs
        }
        let tip = timeline.last { entry in
            if case .refused = entry.status { return false }
            return true
        }
        return tip.map { [$0.nodeId] } ?? []
    }

    func reply(to row: StreamRow, adding: Bool) {
        guard row.isReplyable else { return }
        replies.reply(to: row, adding: adding)
    }

    /// Whether Option-Reply can add another parent.
    var canAddReplyParent: Bool { !replies.isFull }

    func removeReplyTarget(_ id: Data) {
        replies.remove(id)
    }

    // MARK: Hub

    func setHubOnline(_ online: Bool) async {
        hub.setOnline(online)
        hubOnline = online
        if online {
            await flush()
        }
    }

    /// Offers every queued draft to the hub and reloads what changed.
    ///
    /// Calls coalesce: a flush requested while one runs makes that one go
    /// round again, so rows queued meanwhile are picked up and there is only
    /// ever one set of "Sending…" rows.
    func flush() async {
        flushRequested = true
        guard !flushInFlight else { return }
        flushInFlight = true
        while flushRequested {
            flushRequested = false
            await flushOnce()
        }
        flushInFlight = false
    }

    private func flushOnce() async {
        let spaces = streamSpaces
        let pending = Set(entriesByRoom.values.joined().filter {
            if case .pending = $0.status { return true }
            return false
        }.map(\.nodeId))
        guard !pending.isEmpty else { return }
        sendingIDs = pending
        for space in spaces {
            rebuildRows(space)
        }
        do {
            _ = try await client.flush(via: hub, spaces: spaces)
            lastError = nil
        } catch {
            report(error)
        }
        sendingIDs = []
        await reloadAll()
    }

    // MARK: Navigation

    /// Esc pops the innermost transient layer (ui-direction §4):
    /// reply targets, then the inspector, then the row selection.
    @discardableResult
    func popTransientLayer() -> Bool {
        if !replies.isEmpty {
            replies.clear()
        } else if inspectorPresented {
            inspectorPresented = false
        } else if selectedRowID != nil {
            selectedRowID = nil
        } else {
            return false
        }
        return true
    }

    /// `⌥↑` / `⌥↓`: cycle through the rail.
    func cycleRoom(by offset: Int) {
        guard !rooms.isEmpty else { return }
        let current = rooms.firstIndex { $0.id == selectedRoomID } ?? 0
        let next = (current + offset % rooms.count + rooms.count) % rooms.count
        selectRoom(rooms[next].id)
    }

    func selectRoom(_ id: Data?) {
        guard id != selectedRoomID else { return }
        selectedRoomID = id
        roomSelectionDidChange()
    }

    /// A reply never spans rooms, and a row selection belongs to its room.
    func roomSelectionDidChange() {
        selectedRowID = nil
        replies.clear()
    }

    /// `j` / `k`: move the row selection.
    func moveSelection(by offset: Int) {
        let rows = rows
        guard !rows.isEmpty else { return }
        guard let current = rows.firstIndex(where: { $0.id == selectedRowID }) else {
            selectedRowID = offset > 0 ? rows.first?.id : rows.last?.id
            return
        }
        let next = min(max(current + offset, 0), rows.count - 1)
        selectedRowID = rows[next].id
    }

    func inspect(_ row: StreamRow, mode: InspectorMode = .context) {
        selectedRowID = row.id
        inspectorMode = mode
        inspectorPresented = true
    }

    private func report(_ error: Error) {
        if let ffi = error as? FfiError {
            switch ffi {
            case let .Core(message), let .Transport(message), let .InvalidInput(message):
                lastError = message
            }
        } else {
            lastError = error.localizedDescription
        }
    }
}
