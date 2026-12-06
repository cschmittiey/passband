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
    private let readStore: ReadStateStore

    var selectedRoomID: Data?
    private(set) var rowsByRoom: [Data: [StreamRow]] = [:]
    var selectedRowID: Data?
    var draft = ""
    private(set) var replies = ReplySet()

    /// Closed on first launch (ui-direction §2, issue #13 acceptance).
    var inspectorPresented = false
    var inspectorMode: InspectorMode = .context

    /// The `⌘K` Command Deck (ui-direction §2).
    var deck = CommandDeck()
    var deckPresented = false

    private(set) var hubOnline: Bool
    private(set) var lastError: String?
    private var sendingIDs: Set<Data> = []
    private var entriesByRoom: [Data: [FfiEntry]] = [:]
    /// Set before the first `await` of a send, so a second Return press
    /// while core is still queuing cannot post the same draft twice.
    private var enqueueInFlight = false
    private var flushInFlight = false
    private var flushRequested = false

    /// The device-local read cursor and display policy (ui-direction §3.6).
    private(set) var readState: ReadState
    private var unreadByRoom: [Data: UnreadSummary] = [:]
    private var isLoading = false

    init(client: CoreClient, hub: DemoHub, people: PeopleDirectory, rooms: [Room], readStore: ReadStateStore) {
        self.client = client
        self.hub = hub
        self.people = people
        self.rooms = rooms
        self.readStore = readStore
        readState = readStore.state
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
        isLoading = true
        defer { isLoading = false }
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
        adoptFirstCursors()
        // Opening the app lands in a room, so that is a visit too.
        roomSelectionDidChange()
        if hubOnline {
            await flush()
        }
    }

    /// A fresh install has no cursor at all. Everything already in the store is
    /// history, not news, so each room starts read at its newest row. Rooms
    /// that arrive later get no cursor and count from their first message.
    private func adoptFirstCursors() {
        guard !readState.didSeedCursors else { return }
        for space in countableRooms {
            guard readState.cursor(for: space) == nil,
                  let newest = rowsByRoom[space]?.last?.id else { continue }
            readState.setCursor(newest, for: space)
            recomputeUnread(space)
        }
        readState.didSeedCursors = true
        persistReadState()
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

    /// Rebuilds one room's rows and its unread summary.
    ///
    /// The summary is always computed against the *cursor*, which
    /// `arriveIn`/`markRead` move to the newest row. That is why a room being
    /// watched does not keep a count: arriving marks read, so anything that
    /// lands afterwards is read a moment later, and the `New · N` divider and
    /// the Catch-up card come from the boundary captured on arrival.
    private func rebuildRows(_ space: Data) {
        rowsByRoom[space] = (entriesByRoom[space] ?? []).map {
            StreamRow(entry: $0, people: people, sending: sendingIDs.contains($0.nodeId))
        }
        recomputeUnread(space)
        if space == selectedRoomID, !isLoading {
            markRead(space)
        }
    }

    // MARK: Unread (ui-direction §1.2, §3.6)

    /// Rows seen when this room was opened, so the `New · N` divider and the
    /// Catch-up card stay on screen for the visit that had something new.
    /// Dropped when the selection moves elsewhere: it describes arrival, not
    /// a permanent bookmark. The read cursor itself is persisted.
    private struct Arrival: Equatable {
        let summary: UnreadSummary
    }

    private var arrivals: [Data: Arrival] = [:]
    /// The room the current visit belongs to, so one visit is one arrival.
    private var arrivedRoom: Data?

    /// What the rail shows for a room.
    func unread(_ room: Data) -> UnreadSummary {
        unreadByRoom[room] ?? .empty
    }

    func presentation(for room: Room) -> UnreadPresentation {
        readState.policy.presentation(for: unread(room.id), mode: readState.policy.mode(for: room.id))
    }

    /// Rooms the rail can count; a surface with no stream never has unread.
    private var countableRooms: [Data] { rooms.filter(\.hasStream).map(\.id) }

    var totalUnread: Int {
        countableRooms.reduce(0) { $0 + unread($1).unread }
    }

    var totalMentions: Int {
        countableRooms.reduce(0) { $0 + unread($1).mentions }
    }

    /// Dock badge text, or `nil` when nothing should be badged.
    var dockBadge: String? {
        readState.policy.dockBadge(unread: totalUnread, mentions: totalMentions)
    }

    private func recomputeUnread(_ space: Data) {
        let room = rooms.first { $0.id == space }
        unreadByRoom[space] = UnreadSummary.compute(
            rows: rowsByRoom[space] ?? [],
            lastRead: readState.cursor(for: space),
            isDirect: room?.section == .direct
        )
    }

    /// Records the boundary the visit started at and marks the room read.
    ///
    /// Only a room with something new gets a boundary: arriving somewhere
    /// already read must not draw a divider. ui-direction §3.6 requires the
    /// boundary be labelled device-local, which the divider and the Catch-up
    /// card both do.
    private func arriveIn(_ room: Data) {
        let summary = unread(room)
        if summary.unread > 0 {
            arrivals[room] = Arrival(summary: summary)
        } else {
            arrivals.removeValue(forKey: room)
        }
        markRead(room)
    }

    /// Moves this device's cursor to the newest row of a room.
    ///
    /// The newest row of any author is the boundary: rows after it cannot
    /// exist, and the rows this device authored are read by definition, so a
    /// later message from someone else is the first new one.
    func markRead(_ room: Data) {
        guard let newest = rowsByRoom[room]?.last?.id else { return }
        guard readState.cursor(for: room) != newest else { return }
        readState.setCursor(newest, for: room)
        recomputeUnread(room)
        persistReadState()
    }

    /// The Catch-up card's "Mark read": dismisses the card and the divider
    /// without leaving the room.
    func dismissArrival(_ room: Data) {
        arrivals.removeValue(forKey: room)
        markRead(room)
    }

    /// Cursor for the divider, or `nil` when this visit started at the newest
    /// row. The persisted cursor is used when there is no live arrival, so a
    /// relaunch keeps the boundary it last recorded.
    func dividerBoundary(for room: Data) -> (firstUnread: Data?, count: Int, boundaryLost: Bool)? {
        if let arrival = arrivals[room], arrival.summary.unread > 0 {
            return (arrival.summary.firstUnreadID, arrival.summary.unread, arrival.summary.boundaryLost)
        }
        let persisted = unread(room)
        guard persisted.unread > 0 else { return nil }
        return (persisted.firstUnreadID, persisted.unread, persisted.boundaryLost)
    }

    /// The Stream lens's items: an optional Catch-up card, the `New · N`
    /// divider between the rows already read and the first new one, then rows
    /// in core's order.
    var streamItems: [StreamItem] {
        let rows = self.rows
        guard let room = selectedRoomID else { return [] }
        var out: [StreamItem] = []
        let arrival = arrivals[room]
        if let arrival, arrival.summary.unread >= UnreadPolicy.catchUpThreshold {
            out.append(.catchUp(CatchUpSummary(summary: arrival.summary)))
        }
        guard let boundary = dividerBoundary(for: room),
              let split = splitIndex(for: boundary, in: rows)
        else {
            out.append(contentsOf: rows.map(StreamItem.row))
            return out
        }
        let divider = StreamItem.newDivider(count: boundary.count, boundaryLost: boundary.boundaryLost)
        out.append(contentsOf: rows[..<split].map(StreamItem.row))
        out.append(divider)
        out.append(contentsOf: rows[split...].map(StreamItem.row))
        return out
    }

    /// Where the first new row sits. `nil` when the boundary cannot be placed,
    /// which the divider says out loud rather than guessing.
    ///
    /// The boundary node itself is the last row read, so the divider goes after
    /// it. When the cursor names a node this device no longer holds, everything
    /// not mine is new and the divider goes before the first row that is.
    private func splitIndex(
        for boundary: (firstUnread: Data?, count: Int, boundaryLost: Bool), in rows: [StreamRow]
    ) -> Int? {
        if let first = boundary.firstUnread {
            return rows.firstIndex { $0.id == first }
        }
        if boundary.boundaryLost {
            return rows.firstIndex { !$0.isMine } ?? 0
        }
        return nil
    }

    /// Index of the first row at or after the divider, for the Catch-up card's
    /// "Jump to the new messages".
    func jumpTarget(for room: Data) -> Data? {
        dividerBoundary(for: room)?.firstUnread ?? rowsByRoom[room]?.last?.id
    }

    // MARK: Display policy

    func setGlobalMode(_ mode: UnreadMode) {
        guard readState.mode != mode else { return }
        readState.mode = mode
        persistReadState()
    }

    func setAlwaysCountMentions(_ on: Bool) {
        guard readState.alwaysCountMentions != on else { return }
        readState.alwaysCountMentions = on
        persistReadState()
    }

    /// Per-room override; `nil` clears it back to the global mode.
    func setMode(_ mode: UnreadMode?, for room: Data) {
        guard readState.overrideMode(for: room) != mode else { return }
        readState.setOverrideMode(mode, for: room)
        persistReadState()
    }

    /// The live-mode change is a pure state write, so switching is immediate;
    /// only a failure to write the file reaches the error strip.
    private func persistReadState() {
        if let failure = readStore.save(readState) {
            lastError = failure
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

    /// Esc pops the innermost transient layer (ui-direction §4): the Command
    /// Deck, reply targets, then the inspector, then the row selection.
    @discardableResult
    func popTransientLayer() -> Bool {
        if deckPresented {
            closeDeck()
        } else if !replies.isEmpty {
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

    // MARK: Command Deck (⌘K, ui-direction §2)

    var deckItems: [CommandItem] {
        deck.items(rooms: rooms) { [unowned self] room in self.unread(room).unread }
    }

    func openDeck() {
        deck.reset()
        deckPresented = true
    }

    func closeDeck() {
        deckPresented = false
        deck.reset()
    }

    func moveDeckHighlight(by offset: Int) {
        deck.move(by: offset, count: deckItems.count)
    }

    /// Runs the highlighted item. A room navigates; an unavailable verb is
    /// inert here and the deck keeps showing its reason (never a fake action).
    @discardableResult
    func runHighlightedDeckItem() -> Bool {
        let items = deckItems
        guard items.indices.contains(deck.highlighted) else { return false }
        switch items[deck.highlighted].kind {
        case let .room(id):
            selectRoom(id)
            closeDeck()
            return true
        case let .verb(verb):
            guard verb.isAvailable else { return false }
            closeDeck()
            return true
        }
    }

    /// `⌥↑` / `⌥↓`: cycle through the rail.
    func cycleRoom(by offset: Int) {
        guard !rooms.isEmpty else { return }
        let current = rooms.firstIndex { $0.id == selectedRoomID } ?? 0
        let next = (current + offset % rooms.count + rooms.count) % rooms.count
        selectRoom(rooms[next].id)
    }

    func selectRoom(_ id: Data?) {
        selectedRoomID = id
        roomSelectionDidChange()
    }

    /// A reply never spans rooms, and a row selection belongs to its room.
    func roomSelectionDidChange() {
        selectedRowID = nil
        replies.clear()
        // A room is "arrived in" once per visit. The rail's selection binding
        // and `selectRoom` both land here, so without this the second call
        // would mark the room read again and drop the boundary it just drew.
        guard selectedRoomID != arrivedRoom else { return }
        rooms
            .filter(\.hasStream)
            .map(\.id)
            .filter { $0 != selectedRoomID }
            .forEach { arrivals.removeValue(forKey: $0) }
        arrivedRoom = selectedRoomID
        if let id = selectedRoomID {
            arriveIn(id)
        }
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
