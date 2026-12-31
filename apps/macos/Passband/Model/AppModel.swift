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
    /// The in-process demo stand-in when this is a demo window; `nil` on a live
    /// profile. Demo and live are deliberately exclusive: no window mixes them.
    private let hub: DemoHub?
    /// The real Hub session when this is a live profile, over the shared Rust
    /// transport (`HubConnection`); `nil` for the demo.
    private let liveHub: HubConnection?
    private let liveOriginLabel: String?
    private var liveWatcher: Task<Void, Never>?
    private let readStore: ReadStateStore
    private let pendingTopicStore: PendingTopicStore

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
    /// A partial quote being composed (RFC 001 §2.2). One at a time: the wire
    /// allows several and core accepts a `Vec`, but there is no UI for a second.
    private(set) var quote: DraftQuote?
    private var sendingIDs: Set<Data> = []
    private var entriesByRoom: [Data: [FfiEntry]] = [:]
    /// Which topic owns each node, from core's one ownership pass (`nodeHomes`).
    /// Never derived in Swift (AGENTS.md rule 2).
    private var homesByRoom: [Data: [Data: Data]] = [:]
    /// Every named topic of a Space, as core lists it (RFC 001 §3.1).
    private(set) var topicsByRoom: [Data: [FfiTopic]] = [:]
    /// Roots queued to open a topic, waiting for the hub to mirror them: a
    /// `CreateTopic` op can only name a root core already holds, so the op is
    /// applied on the flush that delivers it.
    private var pendingTopics: [Data: PendingTopic] = [:]
    private struct PendingTopic {
        let space: Data
        let topic: Data
        let root: Data
        let slug: String
    }
    /// Set before the first `await` of a send, so a second Return press
    /// while core is still queuing cannot post the same draft twice.
    private var enqueueInFlight = false
    private var flushInFlight = false
    private var flushRequested = false

    /// The device-local read cursor and display policy (ui-direction §3.6).
    private(set) var readState: ReadState
    private var unreadByRoom: [Data: UnreadSummary] = [:]
    private var isLoading = false
    /// Rooms whose timeline could not be read during `load`. A non-zero count
    /// stops the first-launch cursor seeding from claiming the store is read.
    private var loadFailures = 0

    init(
        client: CoreClient, hub: DemoHub?, liveHub: HubConnection?, liveOrigin: String?,
        people: PeopleDirectory, rooms: [Room], readStore: ReadStateStore
    ) {
        self.client = client
        self.hub = hub
        self.liveHub = liveHub
        self.liveOriginLabel = liveOrigin
        self.people = people
        self.rooms = rooms
        self.readStore = readStore
        pendingTopicStore = PendingTopicStore(
            url: readStore.url.deletingLastPathComponent().appendingPathComponent("pending-topics.json")
        )
        readState = readStore.state
        hubOnline = hub?.isOnline ?? true
        selectedRoomID = rooms.first(where: \.hasStream)?.id
        // Restore any offline first-root CreateTopic intents so a root queued
        // before a relaunch still creates its topic on flush (#134 finding 9).
        // A live Hub sequences `CreateTopic` itself, so live profiles never keep
        // a local intent.
        if hub != nil {
            for record in pendingTopicStore.load() {
                if let space = record.space, let topic = record.topic, let root = record.root {
                    pendingTopics[topic] = PendingTopic(
                        space: space, topic: topic, root: root, slug: record.slug
                    )
                }
            }
        }
    }

    /// A demo window: `DemoHub`, no real session.
    convenience init(
        client: CoreClient, hub: DemoHub, people: PeopleDirectory, rooms: [Room],
        readStore: ReadStateStore
    ) {
        self.init(
            client: client, hub: hub, liveHub: nil, liveOrigin: nil,
            people: people, rooms: rooms, readStore: readStore
        )
    }

    /// A live profile window: a real Hub session and no `DemoHub`.
    convenience init(
        client: CoreClient, liveHub: HubConnection, origin: String, people: PeopleDirectory,
        rooms: [Room], readStore: ReadStateStore
    ) {
        self.init(
            client: client, hub: nil, liveHub: liveHub, liveOrigin: origin,
            people: people, rooms: rooms, readStore: readStore
        )
    }

    /// Whether this window is on a real Hub (no DemoHub anywhere).
    var isLiveHub: Bool { liveHub != nil }

    /// What the Context inspector calls the session.
    var hubTitle: String {
        liveHub != nil ? "Live Hub · \(liveOriginLabel ?? "")" : "Demo hub · on this device"
    }

    /// What the inspector says the session is doing.
    var hubDetail: String {
        if liveHub != nil {
            return hubOnline
                ? "Connected through the shared session. Posts are signed by this profile's device key and verified against the Hub's stream."
                : "Unreachable. New messages wait in the signed outbox and go out when the Hub returns."
        }
        return hubOnline
            ? "Accepting writes. It runs inside the app and verifies nothing; a window with profile.json connects to a real Hub instead."
            : "Offline. New messages wait in the outbox, signed, and go out when the hub returns."
    }

    private func persistPendingTopics() {
        let records = pendingTopics.values
            .sorted { $0.topic.hex < $1.topic.hex }
            .map { PendingTopicRecord(space: $0.space, topic: $0.topic, root: $0.root, slug: $0.slug) }
        if let failure = pendingTopicStore.save(records) {
            lastError = failure
        }
    }

    // MARK: Reading

    var selectedRoom: Room? { rooms.first { $0.id == selectedRoomID } }

    var rows: [StreamRow] {
        guard let id = selectedRoomID else { return [] }
        return rowsByRoom[id] ?? []
    }

    var selectedRow: StreamRow? { rows.first { $0.id == selectedRowID } }

    /// What a row answers, resolved against this room's rows (RFC 001 §2.4).
    func replyContext(for row: StreamRow) -> ReplyContext? {
        ReplyContext(row: row, in: rows)
    }

    /// The origin sentence for a row, when it has one: a reply or merge says
    /// who it answers, on the row, instead of leaving that to a graph.
    func replyLine(for row: StreamRow) -> String? {
        replyContext(for: row)?.label
    }

    /// Every refusal this device is holding, in the room on screen, attached to
    /// the node it is about. A hub-refused draft keeps its typed reason
    /// (RFC 001 §3.5) and a person can read it without a toast.
    var refusedRows: [(row: StreamRow, explanation: RefusalExplanation)] {
        rows.compactMap { row in
            guard case let .refused(refusal) = row.delivery else { return nil }
            return (row, refusal.explanation)
        }
    }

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
        loadFailures = 0
        if let liveHub {
            do {
                _ = try await client.sync(via: liveHub)
                hubOnline = true
                lastError = nil
            } catch {
                hubOnline = false
                report(error)
            }
        }
        await reloadAll()
        adoptFirstCursors()
        // Opening the app lands in a room, so that is a visit too.
        roomSelectionDidChange()
        if hubOnline || liveHub != nil {
            await flush()
        }
        if liveHub != nil {
            startLiveWatcher()
        }
    }

    /// A fresh install has no cursor at all. Everything already in the store is
    /// history, not news, so each room starts read at its newest row. Rooms
    /// that arrive later get no cursor and count from their first message.
    private func adoptFirstCursors() {
        guard !readState.didSeedCursors else { return }
        // Claiming the install is seeded is a promise that everything already
        // in the store has been marked read. A load that failed halfway (an
        // unreadable room) must not persist that promise, or the next launch
        // would badge the seeded history as new.
        guard loadFailures == 0 else { return }
        for space in countableRooms where readState.cursor(for: space) == nil {
            guard let newest = rowsByRoom[space]?.last?.id else { continue }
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
            await reloadPartition(space)
            rebuildRows(space)
            // A preview describes a run; if the room has moved since, the card
            // must say so rather than keep drawing a plan that no longer applies
            // (ui-direction §3, plan_digest staleness). A plan belongs to the room
            // it was previewed in, so a reload of room B never re-asks room A's
            // question — that would answer with unknown nodes and shut a card in a
            // room nobody touched.
            await refreshProposalBases(in: space)
        } catch {
            if isLoading { loadFailures += 1 }
            report(error)
        }
    }

    /// Refreshes the two derived views of core's partition this app holds: which
    /// topic owns each node, and every topic's slug. Both come from core
    /// (`nodeHomes`, `topics`), never from a walk here (AGENTS.md rule 2).
    ///
    /// A read failure leaves the previous answer in place rather than wiping it:
    /// an empty home map would look like "nothing belongs to any topic", which is
    /// a different (and much worse) claim than "this read failed".
    private func reloadPartition(_ space: Data) async {
        do {
            let homes = try await client.nodeHomes(space: space)
            homesByRoom[space] = Dictionary(
                homes.filter { !$0.annotation }.map { ($0.node, $0.topic) },
                uniquingKeysWith: { first, _ in first }
            )
            topicsByRoom[space] = try await client.topics(space: space)
        } catch {
            report(error)
        }
    }

    /// Rebuilds one room's rows and its unread summary.
    ///
    /// A room on screen is being read, so rows that land while it is open are
    /// marked read — but their boundary is recorded first, exactly as on
    /// arrival, so nothing is silently swallowed: the `New · N` divider (and
    /// the Catch-up card, past the threshold) still appears where they landed.
    /// A reload with nothing new leaves the visit's existing boundary alone
    /// instead of clearing it.
    private func rebuildRows(_ space: Data) {
        let homes = homesByRoom[space] ?? [:]
        rowsByRoom[space] = (entriesByRoom[space] ?? []).map {
            StreamRow(
                entry: $0, people: people, sending: sendingIDs.contains($0.nodeId),
                home: homes[$0.nodeId]
            )
        }
        recomputeUnread(space)
        let waiting = unread(space)
        if space == selectedRoomID, !isLoading, waiting.unread > 0 {
            arrivals[space] = waiting
            markRead(space)
        }
    }

    // MARK: Unread (ui-direction §1.2, §3.6)

    /// What this visit found, so the `New · N` divider and the Catch-up card
    /// stay on screen for the visit that had something new. Dropped when the
    /// selection moves elsewhere: it describes arrival, not a permanent
    /// bookmark. The read cursor itself is persisted.
    private var arrivals: [Data: UnreadSummary] = [:]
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
            arrivals[room] = summary
        } else {
            arrivals.removeValue(forKey: room)
        }
        markRead(room)
    }

    /// Moves this device's cursor to the newest row of a room.
    ///
    /// It is the last *confirmed* row, not simply the last row. Core's
    /// `timeline` returns mirrored nodes in causal order and then appends the
    /// outbox's queued and refused rows, so the final row can be this device's
    /// own pending draft — pointing the cursor there would make everything
    /// sorted before it (including a peer's message) look already read. A
    /// message authored later still sorts after it, so "everything after the
    /// cursor is new" holds. An empty room with only a queued draft has no
    /// confirmed row to point at, so it keeps the cursor it had.
    func markRead(_ room: Data) {
        guard let newest = Self.lastConfirmed(in: entriesByRoom[room] ?? []) else { return }
        guard readState.cursor(for: room) != newest else { return }
        readState.setCursor(newest, for: room)
        recomputeUnread(room)
        persistReadState()
    }

    /// The newest row core has actually mirrored. `nil` until something is
    /// confirmed, in which case there is nothing to have read.
    static func lastConfirmed(in entries: [FfiEntry]) -> Data? {
        entries.last { entry in
            if case .confirmed = entry.status { return true }
            return false
        }?.nodeId
    }

    /// The Catch-up card's "Mark read": dismisses the card and the divider
    /// without leaving the room.
    func dismissArrival(_ room: Data) {
        arrivals.removeValue(forKey: room)
        markRead(room)
    }

    /// The boundary this visit found, or `nil` when it found nothing new.
    ///
    /// Only the live arrival counts: `markRead` moves the cursor to the
    /// boundary as it is captured, so a room that has been visited reads as
    /// zero and a persisted cursor can never describe a gap that was already
    /// read. A relaunch draws the boundary it *finds*, not the one it left.
    func dividerBoundary(for room: Data) -> (firstUnread: Data?, count: Int, boundaryLost: Bool)? {
        guard let arrival = arrivals[room], arrival.unread > 0 else { return nil }
        return (arrival.firstUnreadID, arrival.unread, arrival.boundaryLost)
    }

    /// The Stream lens's items: an optional Catch-up card, any departure stubs for
    /// this room, the `New · N` divider between the rows already read and the first
    /// new one, then rows in core's order.
    ///
    /// This is the only place anything is spliced into the row list (13b's
    /// handoff note), so a stub can never appear in another room's stream and the
    /// divider's position stays one calculation.
    var streamItems: [StreamItem] {
        let rows = self.rows
        guard let room = selectedRoomID else { return [] }
        var out: [StreamItem] = []
        let arrival = arrivals[room]
        if let arrival, arrival.unread >= UnreadPolicy.catchUpThreshold {
            out.append(.catchUp(CatchUpSummary(summary: arrival), room: room))
        }
        if let boundary = dividerBoundary(for: room),
           let split = splitIndex(for: boundary, in: rows) {
            let divider = StreamItem.newDivider(count: boundary.count, boundaryLost: boundary.boundaryLost)
            out.append(contentsOf: rows[..<split].map(StreamItem.row))
            out.append(divider)
            out.append(contentsOf: rows[split...].map(StreamItem.row))
        } else {
            out.append(contentsOf: rows.map(StreamItem.row))
        }
        // Departure stubs sit at the bottom of the stream, right beside the
        // composer where the scroll position lives, so Undo is visible right
        // after commit (#134 minor finding 2).
        out.append(contentsOf: departureStubs(for: room).reversed().map(StreamItem.departure))
        return out
    }

    /// Stable item id of the newest departure stub in the active room, so
    /// `StreamView` scrolls directly to it after a commit.
    var latestDepartureItemID: String? {
        guard let room = selectedRoomID, let newest = departureStubs(for: room).first else { return nil }
        return StreamItem.departure(newest).id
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
    ///
    /// A partial quote rides the draft as a UTF-8 byte span of the quoted body
    /// (RFC 001 §2.2). If the quoted row is gone by the time the draft is sent,
    /// the quote is dropped and said out loud rather than sent pointing at
    /// nothing — a dangling span is refused by a real hub, and silently
    /// rewriting the offset would quote the wrong words.
    func send() async {
        let submittedDraft = draft
        let submittedReplies = replies
        let submittedQuote = quote
        let body = submittedDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !enqueueInFlight, !body.isEmpty, let room = selectedRoom, room.hasStream else { return }
        var quotes: [FfiPartialQuote] = []
        if let submittedQuote, quoteTargetIsStillPresent(submittedQuote.span) {
            quotes = [submittedQuote.span.ffi]
        }
        enqueueInFlight = true
        do {
            let composed = await composeTarget(replyingTo: submittedReplies)
            let entry = try await client.enqueueText(
                space: room.id, parents: composed.parents, body: body,
                targetTopic: composed.target, quotes: quotes
            )
            enqueueInFlight = false
            // Optimistic render: the row core returned is already durable
            // in the outbox, so it is shown before any network work.
            entriesByRoom[room.id, default: []].append(entry)
            rebuildRows(room.id)
            // A root that opens a topic only becomes a *topic* once core holds it
            // and the `CreateTopic` op names it as the origin. Remember the pair
            // now; `flushOnce` applies the op as soon as the hub mirrors the root.
            if let opening = composed.opening, liveHub == nil {
                let pending = PendingTopic(
                    space: room.id, topic: opening.topic, root: entry.nodeId, slug: opening.slug
                )
                pendingTopics[pending.topic] = pending
                persistPendingTopics()
            }
            // Only clear what was sent; anything typed meanwhile stays.
            if draft == submittedDraft { draft = "" }
            if replies == submittedReplies { replies.clear() }
            if quote == submittedQuote { quote = nil }
            lastError = nil
        } catch {
            enqueueInFlight = false
            report(error)
            return
        }
        if hubOnline || liveHub != nil {
            await flush()
        }
    }

    /// Whether the quoted node is still in this room's timeline. A quote is only
    /// meaningful against a body this device can still name.
    private func quoteTargetIsStillPresent(_ span: QuoteSpan) -> Bool {
        entriesByRoom.values.joined().contains { $0.nodeId == span.node }
    }

    /// The parents of the next message.
    ///
    /// A reply names its targets. A plain message continues the stream: RFC
    /// 001 §2.5 refuses empty parents once a topic has a frontier
    /// (`EmptyParentsOnNonEmptyTopic`), so it attaches to the topic's exact
    /// frontier. Only the first message in an empty room is a root.
    ///
    /// The frontier is `topicLeaves` — derived by core from the one ownership pass
    /// (`REQ-DAG-03`) — not "the newest row I can see": the newest row this device
    /// holds may be a queued draft, or a row in a *different* topic of the same
    /// Space, and naming it would put the message somewhere the person did not
    /// mean. `fallback` is the newest acceptable row, used only when core cannot
    /// name a frontier yet (no topic exists, or the read failed).
    static func parents(
        replyingTo replies: ReplySet, frontier: [Data], fallback: [FfiEntry]
    ) -> [Data] {
        if !replies.isEmpty {
            return replies.parentIDs
        }
        if !frontier.isEmpty {
            return frontier
        }
        let tip = fallback.last { entry in
            if case .refused = entry.status { return false }
            return true
        }
        return tip.map { [$0.nodeId] } ?? []
    }

    /// The topic a message answers belongs to, and the `targetTopic` to send.
    ///
    /// RFC 001 §2.4 is explicit: a reply must name a topic that owns one of its
    /// parents, or a real Hub refuses it as `UnattachedReply`. So this resolves the
    /// home from core's ownership pass and asks for that topic's frontier itself —
    /// never "the room's only topic", which was a guess that only worked while a
    /// room had exactly one.
    ///
    /// A room with no topic at all yet gets a `NewTopic` target: the flow queues the
    /// root, and the `CreateTopic` op that makes the topic replayable is applied on
    /// the flush that mirrors it (see `flushOnce`).
    func composeTarget(
        replyingTo replies: ReplySet
    ) async -> (parents: [Data], target: FfiPostTarget?, opening: (topic: Data, slug: String)?) {
        guard let room = selectedRoomID else { return ([], nil, nil) }
        let timeline = entriesByRoom[room] ?? []
        // A reply's topic is the home of its first parent; a plain message's is the
        // topic the stream is already in.
        let anchor = replies.parentIDs.first ?? timeline.last(where: { entry in
            if case .refused = entry.status { return false }
            return true
        })?.nodeId
        let homes = homesByRoom[room] ?? [:]
        if let anchor, let home = homes[anchor] {
            let frontier = (try? await client.topicLeaves(space: room, topic: home)) ?? []
            let parents = Self.parents(replyingTo: replies, frontier: frontier, fallback: timeline)
            return (parents, .topic(topic: home), nil)
        }
        // No home: either a brand-new room, or a message whose parents span topics
        // this device cannot place. Only the first may open a topic.
        guard replies.isEmpty, timeline.isEmpty, self.roomIsUnopened(room) else {
            let parents = Self.parents(replyingTo: replies, frontier: [], fallback: timeline)
            return (parents, nil, nil)
        }
        let topic = TopicID.make()
        let slug = selectedRoom?.name ?? "topic"
        return ([], .newTopic(topic: topic, slug: slug), (topic: topic, slug: slug))
    }

    /// Whether a Space has no topics at all, which is the only state in which a
    /// message may open one (RFC 001 §2.4: only a root opens a topic, and only into
    /// an empty one).
    private func roomIsUnopened(_ room: Data) -> Bool {
        (topicsByRoom[room] ?? []).isEmpty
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

    // MARK: Partial quotes (RFC 001 §2.2, ui-direction §4)

    /// Quotes `text` out of `row` — a span the person selected in the stream.
    ///
    /// The span is UTF-8 bytes of the row's body, found from the exact substring
    /// rather than by trusting a view's index (see `QuoteSpan`). A selection
    /// that cannot be located in the body is refused, not approximated.
    @discardableResult
    func quote(_ selection: String, from row: StreamRow) -> Bool {
        guard let body = row.text, !selection.isEmpty else { return false }
        guard let byteRange = body.utf8Range(of: selection) else { return false }
        let span = QuoteSpan(node: row.id, start: byteRange.lowerBound, end: byteRange.upperBound)
        // Quoting implies answering the quoted message, which is what makes the
        // span's parent set legal on a real hub (RFC 001 §2.4: a reply names the
        // topic its parents live in).
        reply(to: row, adding: false)
        quote = DraftQuote(span: span, authorName: row.authorName, text: selection)
        return true
    }

    /// Quotes a `String.Index` range, for a view that has a real text selection.
    @discardableResult
    func quote(range: Range<String.Index>, from row: StreamRow) -> Bool {
        guard let body = row.text else { return false }
        guard let span = QuoteSpan.between(node: row.id, range: range, in: body) else { return false }
        guard let text = span.text(in: body) else { return false }
        reply(to: row, adding: false)
        quote = DraftQuote(span: span, authorName: row.authorName, text: text)
        return true
    }

    func clearQuote() {
        quote = nil
    }

    // MARK: Carve selection (ui-direction §4, RFC 001 §3.3)

    /// Whether selection mode (`S`) is on. Row clicks then select instead of
    /// opening the inspector.
    var selectionMode = false
    private(set) var selection = CarveSelection()
    /// The Preview → Approve state machine for the Structure pane.
    var carveFlow = CarveFlow()
    /// The proposal reviews this session has opened, keyed by proposal id. A
    /// review is bound to the proposal it describes (see `ProposalReview`), so a
    /// card can never borrow another proposal's preview.
    private(set) var proposalReviews: [Data: ProposalReview] = [:]
    /// The decision selected on the proposal card on screen.
    var proposalDecision: ProposalReview.Decision = .approve
    /// A refusal from a proposal decision, attached to the card that caused it
    /// (the `undoRefusal(for:)` pattern — never the page-wide read strip).
    private(set) var proposalRefusal: (proposal: Data, reason: FfiRefusal)?
    /// Inline agent badges are opt-in and off by default (ui-direction §1.4).
    /// Session state, like every other display toggle here: the read-state file
    /// is about unread, and inventing a second persisted schema for one switch
    /// would be more moving parts than the switch is worth.
    var inlineAgentBadges: InlineAgentBadges = .off
    /// The transient Duplex split (ui-direction §2). `.closed` until invoked,
    /// and never a `StreamItem`, so closing it restores the stream exactly.
    private(set) var duplex: DuplexState = .closed
    /// The departure stubs this session has stubs for, newest last, so a person
    /// can see where a run went and undo it (ui-direction §4).
    private(set) var departures: [DepartureStub] = []
    /// Why an Undo was refused, keyed to the stub that offered it. A refusal
    /// belongs beside the button that caused it, not in the page-wide error strip.
    private var undoRefusal: [String: RefusalExplanation] = [:]
    /// The row the last ⇧-click ranged from, per visit. Cleared with the mode.
    private var rangeAnchor: Data?
    /// One Preview at a time (#134-4): a second request while one is awaiting
    /// core would otherwise race it and record whichever answer landed last.
    private var previewInFlight = false
    /// One commit at a time, so a double-click on Approve cannot race itself.
    private var applyInFlight = false
    /// Test seam, never set in the app: awaited right after an async core call
    /// returns and before the model checks whether its captured inputs still
    /// match. Lets a regression interleave an input change at the exact window.
    var coreAwaitHook: (@MainActor (String) async -> Void)?

    /// Whether a Preview or Approve is awaiting core right now, so the pane
    /// can disable both controls instead of launching a racing call (#134-4).
    var isCarveInFlight: Bool { previewInFlight || applyInFlight }

    /// `S`: turn selection mode on or off. Leaving it drops the selection, so a
    /// stale run cannot be committed from a mode the person has left.
    func toggleSelectionMode() {
        selectionMode.toggle()
        rangeAnchor = nil
        if !selectionMode {
            selection.clear()
            carveFlow.invalidate()
        }
    }

    func clearSelection() {
        selection.clear()
        rangeAnchor = nil
        carveFlow.invalidate()
    }

    /// Selects one row as the carve's starting point.
    ///
    /// Core resolves the run — this row *and everything below it in its topic*
    /// (RFC 001 §3.4 containment plus descendant-closure) — so the outline the
    /// stream draws is the solver's answer, never a walk here. Returns `false`
    /// when core refused the selection (`StrandedReply`, `TopsSpanTopics`, …) and
    /// keeps the reason so the pane can attach it inline.
    @discardableResult
    func select(_ row: StreamRow) async -> Bool {
        rangeAnchor = row.id
        selection.replace(tops: [row.id], members: [], home: nil)
        return await resolveSelection()
    }

    /// `⇧`-click: add or remove one row as a *top*, then re-resolve the closure
    /// over the whole set. The rows in between are not added as members — they
    /// are tips core answers about.
    @discardableResult
    func extendSelection(to row: StreamRow) async -> Bool {
        selection.toggle(row.id)
        rangeAnchor = row.id
        return await resolveSelection()
    }

    /// Removes a row from the carve selection (#134 finding 8).
    ///
    /// - If the row is a selected **top**, removes it from `tops` and re-solves.
    /// - If the row is a closure-included **descendant** (a member that is not a
    ///   top), descendant-closure (RFC 001 §3.4) forbids leaving an in-topic
    ///   descendant behind: this NEVER adds the row as a top; it excludes it from
    ///   the outline, invalidates any preview, and attaches a typed
    ///   `StrandedReply` refusal directly to that row with its one-click
    ///   "Include it" recovery.
    @discardableResult
    func removeFromSelection(_ row: StreamRow) async -> Bool {
        rangeAnchor = row.id
        if selection.isTop(row.id) {
            selection.removeTop(row.id)
            return await resolveSelection()
        }
        if selection.contains(row.id) {
            let home = selection.home ?? row.home ?? Data()
            selection.excludeMember(row.id, home: home)
            carveFlow.invalidate()
            return false
        }
        return true
    }

    /// The room's current graph + partition snapshot, bound to carve and
    /// dissolve previews so any send, reload, or naming op makes an old preview
    /// stale (#134 finding 4).
    func graphBasis(for room: Data) -> RoomGraphBasis {
        let entryIDs = (entriesByRoom[room] ?? []).map(\.nodeId)
        let homes = homesByRoom[room] ?? [:]
        let topicSlugs = Dictionary(
            (topicsByRoom[room] ?? []).map { ($0.topicId, $0.slug) },
            uniquingKeysWith: { first, _ in first }
        )
        return RoomGraphBasis(room: room, entryIDs: entryIDs, homes: homes, topicSlugs: topicSlugs)
    }

    /// Active carve refusal in the room on screen, or `nil`.
    ///
    /// A flow refusal is always bound to the flow's current inputs — every
    /// verb/slug/destination/topic change invalidates it — so when one exists
    /// for this room it is the answer for the verb on screen. An older
    /// selection refusal (e.g. a `StrandedReply` from a lingering selection in
    /// another topic) must not mask a fresh whole-topic Dissolve refusal
    /// (#134-1, #160): `previewCarve(.unname)` reads the topic picked in the
    /// flow, not `selection.tops`.
    var activeCarveRefusal: FfiRefusal? {
        if let flowRefusal = carveFlow.refusal {
            if let room = carveFlow.previewedRoom, room != selectedRoomID { return nil }
            return flowRefusal
        }
        return selection.refusal
    }

    /// Inline carve refusal attached directly to `row` (ui-direction §3.5,
    /// #134 finding 1). Reads `RefusalExplanation.offendingNode` first; for
    /// refusals without a single offending node (`WholeTopic`, `DisconnectedRun`,
    /// `TopsSpanTopics`, `TopLevelTopic`), attaches to the clicked anchor row (or
    /// the top-level topic's first row) so the explanation and recovery stay
    /// visible in the stream even when the inspector is closed.
    func carveRefusal(for row: StreamRow) -> RefusalExplanation? {
        guard let refusal = activeCarveRefusal else { return nil }
        let explanation = refusal.explanation
        if let offending = explanation.offendingNode {
            return offending == row.id ? explanation : nil
        }
        if case let .topLevelTopic(topic) = refusal {
            // #134-1: the refusal is about the topic, not about any lingering
            // selection. Attach it to that topic's own first row, never to a
            // selected row in another topic.
            return rows.first { $0.home == topic }?.id == row.id ? explanation : nil
        }
        guard let anchor = rangeAnchor ?? selection.tops.last else { return nil }
        return anchor == row.id ? explanation : nil
    }

    /// Whether a recorded carve or dissolve preview for the active room has gone
    /// stale because the conversation or partition changed (#134 finding 4).
    var isCarvePreviewStale: Bool {
        guard let room = selectedRoomID else { return false }
        let basis = graphBasis(for: room)
        switch carveFlow.verb {
        case .name, .move:
            return carveFlow.plan != nil && carveFlow.isStale(for: selection.tops, room: room, basis: basis)
        case .unname:
            guard let topic = carveFlow.topic else { return false }
            return carveFlow.dissolve != nil && carveFlow.isDissolveStale(for: topic, room: room, basis: basis)
        case .rename:
            return false
        }
    }

    /// `⇧`-click on a row: select the whole run of rows between the anchor and
    /// this one, as tips.
    ///
    /// A range is a set of *rows*, not a set of runs: every row in between
    /// becomes a tip, and core decides what they carve (the closure may be the
    /// same set, or a refusal, and either answer is core's).

    @discardableResult
    func extendSelectionRange(to row: StreamRow) async -> Bool {
        let rows = self.rows
        guard let anchor = rangeAnchor ?? selection.tops.last,
              let from = rows.firstIndex(where: { $0.id == anchor }),
              let to = rows.firstIndex(where: { $0.id == row.id })
        else {
            return await extendSelection(to: row)
        }
        let bounds = min(from, to) ... max(from, to)
        selection.setTops(rows[bounds].map(\.id))
        return await resolveSelection()
    }

    /// Asks core for the run the current tops would carve.
    ///
    /// The answer is the solver's, never the app's: `carve_closure` is the same
    /// containment + descendant-closure walk `Preview` and `Name` run, minus the
    /// two refusals that only concern committing (`WholeTopic`, `ParentlessRoot`).
    /// Those two arrive later, from `previewCarve`, bound to the preview — which is
    /// why the outline can exist while the commit is still refused.
    @discardableResult
    private func resolveSelection(space: Data? = nil) async -> Bool {
        guard let room = space ?? selectedRoomID else { return false }
        guard !selection.isEmpty else {
            selection.clear()
            carveFlow.invalidate()
            return true
        }
        do {
            switch try await client.carveClosure(space: room, tops: selection.tops) {
            case let .run(closure):
                selection.replace(tops: selection.tops, members: closure.nodes, home: closure.home)
                // The run's home is the topic a rename or dissolve would act on,
                // so bind the flow to it as soon as it is known.
                carveFlow.topic = closure.home
                carveFlow.invalidate()
                return true
            case let .refused(refusal):
                selection.note(refusal)
                carveFlow.invalidate()
                return false
            }
        } catch {
            report(error)
            return false
        }
    }

    /// Records a refusal so the pane can attach it inline (ui-direction §3.5 —
    /// never a toast).
    private func record(_ refusal: FfiRefusal) {
        selection.note(refusal)
    }

    /// Runs Preview for the current verb and inputs (RFC 001 §3.3).
    ///
    /// Preview is the only way to reach a commit: `canCommitCarve` is false until
    /// this has answered with a plan for exactly these inputs (ui-direction §3,
    /// issue #13 acceptance). It is read-only and the same solver `Name` runs, so
    /// the preview and the commit cannot disagree (`REQ-DAG-07`).
    ///
    /// `Name` and `Move` preview through `preview_carve`. `Name` refuses a
    /// whole-topic carve there (`WholeTopic`); `Move` is allowed to take a whole
    /// topic, so a `WholeTopic` answer for a `Move` is turned into a plan from the
    /// closure instead — the one case where the two verbs legitimately differ.
    /// `Unname` previews from core's ownership pass (`nodeHomes`), because
    /// `preview_carve` answers about a carve and not about a dissolve.
    ///
    /// #134-4/#134-5: the request inputs are captured *before* the first await
    /// and the answer is discarded unless those exact inputs are still current
    /// when it lands. Only one Preview runs at a time.
    @discardableResult
    func previewCarve(space: Data? = nil) async -> CarvePreviewAnswer? {
        guard let room = space ?? selectedRoomID else { return nil }
        // #134-4: every Preview verb is single-flight. A Dissolve preview that
        // ran alongside a Name/Move preview (or another Dissolve) would race it
        // and record whichever answer landed last.
        guard !previewInFlight else { return nil }
        switch carveFlow.verb {
        case .name, .move:
            let request = carveRequest(room: room)
            guard !request.tops.isEmpty else { return nil }
            if request.verb == .move, request.destination == nil { return nil }
            previewInFlight = true
            defer { previewInFlight = false }
            do {
                let answer: CarvePreviewAnswer
                switch request.verb {
                case .move:
                    let preview = try await client.previewMove(
                        space: room, tops: request.tops, destination: request.destination!
                    )
                    await coreAwaitHook?("preview")
                    answer = try await plan(fromMove: preview, space: room)
                default:
                    let preview = try await client.previewCarve(space: room, tops: request.tops)
                    await coreAwaitHook?("preview")
                    answer = try await plan(from: preview, space: room)
                }
                await coreAwaitHook?("plan")
                // Discard a response whose inputs no longer match the flow.
                guard carveRequest(room: room) == request else { return nil }
                carveFlow.record(answer, request: request)
                // Preview refusals stay on `carveFlow` without wiping
                // `selection.members` so the run outline stays visible (M1).
                return answer
            } catch {
                report(error)
                return nil
            }
        case .unname:
            previewInFlight = true
            defer { previewInFlight = false }
            return await previewDissolve(space: room)
        case .rename:
            // RFC 001 §3.3: a rename is structurally unable to alter a topic's
            // extent, so there is nothing to preview. The live slug check is the
            // only thing that can refuse it, and the field already shows that.
            return nil
        }
    }

    /// The flow's current inputs for a room, as one comparable value.
    private func carveRequest(room: Data) -> CarveRequest {
        CarveRequest(
            room: room, verb: carveFlow.verb, tops: selection.tops,
            slug: carveFlow.slug, destination: carveFlow.destination,
            basis: graphBasis(for: room)
        )
    }

    /// Turns core's `Name` preview into the app's plan.
    private func plan(
        from preview: FfiCarvePreview, space: Data
    ) async throws -> CarvePreviewAnswer {
        switch preview {
        case let .plan(home, runRoot, nodes):
            let whole = try await isWholeTopic(space: space, home: home, nodes: nodes)
            return .plan(CarvePlan(home: home, nodes: nodes, runRoot: runRoot, wholeTopic: whole))
        case let .refused(refusal):
            return .refused(refusal)
        }
    }

    /// Turns core's read-only `Move` preview into the app's plan (#134 finding 3,
    /// #151): never inherits `Name`'s `WholeTopic` or `ParentlessRoot` refusals.
    private func plan(
        fromMove preview: FfiMovePreview, space: Data
    ) async throws -> CarvePreviewAnswer {
        switch preview {
        case let .plan(home, runRoot, destination, nodes, sourceConsumed):
            let whole: Bool
            if sourceConsumed {
                whole = true
            } else {
                whole = try await isWholeTopic(space: space, home: home, nodes: nodes)
            }
            return .plan(
                CarvePlan(
                    home: home, nodes: nodes, runRoot: runRoot, wholeTopic: whole,
                    destination: destination, sourceConsumed: sourceConsumed
                )
            )
        case let .refused(refusal):
            return .refused(refusal)
        }
    }

    /// Whether `nodes` is everything `home` owns. Core's ownership pass is the
    /// only thing that answers this (AGENTS.md rule 2).
    private func isWholeTopic(space: Data, home: Data, nodes: [Data]) async throws -> Bool {
        let homes = try await client.nodeHomes(space: space)
        let members = homes.filter { !$0.annotation && $0.topic == home }.map(\.node)
        return !members.isEmpty && Set(members) == Set(nodes)
    }

    /// Preview for `Unname`, driven by core's read-only `preview_unname` so
    /// top-level topics are refused at preview time with `TopLevelTopic` instead
    /// of showing a false dissolve plan (#134 finding 2).
    ///
    /// #134-4: the complete request (room, verb, topic, graph basis) is
    /// captured before the await and revalidated after it. Switching to Rename
    /// or another verb leaves `carveFlow.topic` intact, so the verb is compared
    /// explicitly — an answer for a Dissolve must never be recorded into a
    /// Rename flow or write `.unname` refusals into the wrong verb.
    private func previewDissolve(space: Data) async -> CarvePreviewAnswer? {
        guard carveFlow.verb == .unname else { return nil }
        guard let topic = carveFlow.topic ?? selection.home else { return nil }
        let basis = graphBasis(for: space)
        func stillCurrent() -> Bool {
            carveFlow.verb == .unname
                && (carveFlow.topic ?? selection.home) == topic
                && selectedRoomID == space
                && graphBasis(for: space) == basis
        }
        do {
            switch try await client.previewUnname(space: space, topic: topic) {
            case let .refused(refusal):
                await coreAwaitHook?("dissolve")
                guard stillCurrent() else { return nil }
                carveFlow.recordDissolveRefusal(refusal, topic: topic, room: space, basis: basis)
                return .refused(refusal)
            case let .plan(_, nodes, destinations, homes):
                await coreAwaitHook?("dissolve")
                guard stillCurrent() else { return nil }
                let topics = topicsByRoom[space] ?? []
                let slugMap = Dictionary(
                    topics.map { ($0.topicId, $0.slug) },
                    uniquingKeysWith: { first, _ in first }
                )
                let slug = slugMap[topic] ?? topic.shortHex
                let destSlugs = destinations.compactMap { slugMap[$0] }.sorted()
                let homesByNode = Dictionary(
                    homes.map { ($0.node, $0.topic) },
                    uniquingKeysWith: { first, _ in first }
                )
                let dissolve = DissolvePreview(
                    topic: topic, slug: slug, members: nodes,
                    destinations: destinations, destinationSlugs: destSlugs,
                    homes: homesByNode
                )
                carveFlow.record(dissolve, room: space, basis: basis)
                return .plan(
                    CarvePlan(
                        home: topic, nodes: nodes.sorted(by: { $0.hex < $1.hex }),
                        runRoot: nil, wholeTopic: true
                    )
                )
            }
        } catch {
            report(error)
            return nil
        }
    }

    /// Synchronous slug verdict computed from the room's loaded topic list, so
    /// `canCommitCarve` and the inspector field agree on one rule (#134 finding 5).
    func currentSlugCheck(in space: Data? = nil) -> SlugCheck {
        guard let room = space ?? selectedRoomID else { return .empty }
        let topics = topicsByRoom[room] ?? []
        let own = carveFlow.verb == .rename
            ? carveFlow.topic.flatMap { id in topics.first { $0.topicId == id }?.slug }
            : nil
        return SlugCheck.check(carveFlow.slug, existing: topics.map(\.slug), ignoring: own)
    }

    /// Valid destination topic ids for a `Move` in `space`.
    private func availableMoveDestinations(in space: Data) -> Set<Data> {
        Set((topicsByRoom[space] ?? []).map(\.topicId))
    }

    /// Whether Approve / commit is reachable right now.
    ///
    /// A view reads this and nothing else. It is false before a Preview, after a
    /// refusal, when the room or graph moved since Preview, or when the verb's
    /// required inputs (usable slug / valid destination) are missing (#134 #4, #5).
    var canCommitCarve: Bool {
        guard let room = selectedRoomID else { return false }
        let basis = graphBasis(for: room)
        switch carveFlow.verb {
        case .name:
            return carveFlow.canCommit(
                for: selection.tops, room: room, basis: basis,
                slugCheck: currentSlugCheck(in: room)
            )
        case .move:
            return carveFlow.canCommit(
                for: selection.tops, room: room, basis: basis,
                availableDestinations: availableMoveDestinations(in: room)
            )
        case .rename:
            return false
        case .unname:
            guard let topic = carveFlow.topic else { return false }
            return carveFlow.canDissolve(topic, room: room, basis: basis)
        }
    }

    /// The slug field's live verdict, checked against the Space's real slugs.
    ///
    /// A rename excludes the topic being renamed, because keeping your own slug is
    /// not a collision — and core agrees (`ensure_slug_free` exempts the subject).
    func slugCheck(_ space: Data? = nil) async -> SlugCheck {
        guard let room = space ?? selectedRoomID else { return .empty }
        do {
            let topics = try await client.topics(space: room)
            topicsByRoom[room] = topics
            let own = carveFlow.verb == .rename
                ? carveFlow.topic.flatMap { id in topics.first { $0.topicId == id }?.slug }
                : nil
            return SlugCheck.check(carveFlow.slug, existing: topics.map(\.slug), ignoring: own)
        } catch {
            return .empty
        }
    }

    /// Applies one naming verb after a Preview has rendered (ui-direction §3,
    /// "Preview before Approve, never backwards").
    ///
    /// The commit path is unreachable before a preview for the verbs that change
    /// the graph: `canCommitCarve` must already be true, and this refuses
    /// otherwise rather than relying on a disabled button. Returns `nil` when it
    /// did nothing, so a caller cannot mistake an inert click for a success.
    ///
    /// A successful commit records a departure stub — count and destinations
    /// measured from core's partition before and after, never repeated from the
    /// preview — and leaves the selection.
    @discardableResult
    func apply(_ verb: NamingVerb, slug: String = "", destination: Data? = nil) async -> FfiNamingOutcome? {
        guard !applyInFlight else { return nil }
        applyInFlight = true
        defer { applyInFlight = false }
        guard let room = selectedRoomID else { return nil }
        switch verb {
        case .name:
            guard canCommitCarve, carveFlow.verb == .name,
                  carveFlow.previewedRoom == room,
                  let plan = carveFlow.plan
            else { return nil }
            // #134-4/#134-5: capture the exact request inputs before any await,
            // and build the op from the *captured* inputs — never from live
            // `selection.tops` after a suspension point.
            let request = carveRequest(room: room)
            guard request.basis == carveFlow.previewedBasis else { return nil }
            let effectiveSlug = slug.isEmpty ? request.slug : slug
            guard effectiveSlug == request.slug, !request.tops.isEmpty else { return nil }
            let check = await slugCheck(room)
            await coreAwaitHook?("apply-slug")
            guard check.isUsable else { return nil }
            // The slug check awaits core; discard if the request moved.
            guard carveRequest(room: room) == request else { return nil }
            // Origin always comes from `plan.home`, never from the shared
            // Rename/Dissolve picker `carveFlow.topic` (#134 finding 6).
            let home = plan.home
            let tips = plan.runRoot.map { [$0] } ?? request.tops
            let before = await homeSnapshot(room)
            await coreAwaitHook?("apply-before")
            // Commit-boundary revalidation: the graph/inputs must be exactly
            // what was previewed, now that the `homeSnapshot` await is done.
            guard carveRequest(room: room) == request else { return nil }
            let minted = TopicID.make()
            guard let op = verb.op(
                topic: home, tops: request.tops, slug: effectiveSlug, destination: nil,
                minted: minted
            ), let expected = plan.expectation(verb: .name, topic: minted, destination: nil)
            else { return nil }
            guard let outcome = await commit(op, expecting: expected, in: room) else { return nil }
            if case let .applied(topic, _) = outcome {
                recordDeparture(
                    verb: .name, room: room, before: before, after: await homeSnapshot(room),
                    topic: topic ?? home, slug: effectiveSlug, destination: nil,
                    tips: tips, origin: home
                )
            }
            return outcome
        case .move:
            guard canCommitCarve, carveFlow.verb == .move,
                  carveFlow.previewedRoom == room,
                  let plan = carveFlow.plan
            else { return nil }
            let request = carveRequest(room: room)
            guard request.basis == carveFlow.previewedBasis else { return nil }
            let effectiveDest = destination ?? request.destination
            guard let effectiveDest, effectiveDest == request.destination,
                  request.tops.isEmpty == false
            else { return nil }
            // Origin always comes from `plan.home`, never `carveFlow.topic` (#134 #6).
            let home = plan.home
            let tips = plan.runRoot.map { [$0] } ?? request.tops
            let before = await homeSnapshot(room)
            await coreAwaitHook?("apply-before")
            // Commit-boundary revalidation: nothing may have changed since
            // Preview, including a reply arriving below the run.
            guard carveRequest(room: room) == request else { return nil }
            let topicsBefore = topicsByRoom[room] ?? []
            let originSlug = topicsBefore.first { $0.topicId == home }?.slug
            let originAnchor = topicsBefore.first { $0.topicId == home }?.originalOrigin
            guard let op = verb.op(
                topic: home, tops: request.tops, slug: "", destination: effectiveDest,
                minted: nil
            ), let expected = plan.expectation(
                verb: .move, topic: home, destination: effectiveDest
            ) else { return nil }
            guard let outcome = await commit(op, expecting: expected, in: room) else { return nil }
            if case let .applied(topic, removed) = outcome {
                let after = await homeSnapshot(room)
                let topicsAfter = topicsByRoom[room] ?? []
                let sourceConsumed = topicsBefore.contains { $0.topicId == home }
                    && !topicsAfter.contains { $0.topicId == home }
                recordDeparture(
                    verb: .move, room: room, before: before, after: after,
                    topic: topic ?? effectiveDest, slug: nil, destination: effectiveDest,
                    tips: tips, origin: home,
                    originSlug: originSlug, sourceConsumed: sourceConsumed,
                    originOriginalOrigin: originAnchor,
                    removed: removed
                )
            }
            return outcome
        case .rename:
            guard let home = carveFlow.topic ?? selection.home else { return nil }
            let effectiveSlug = slug.isEmpty ? carveFlow.slug : slug
            let check = await slugCheck(room)
            await coreAwaitHook?("apply-slug")
            guard carveFlow.canRename(check), check.isUsable else { return nil }
            // Re-check after the await so a refusal cannot race the rename.
            guard (carveFlow.topic ?? selection.home) == home else { return nil }
            let oldSlug = topicsByRoom[room]?.first { $0.topicId == home }?.slug
            guard let op = verb.op(
                topic: home, tops: [], slug: effectiveSlug, destination: nil, minted: nil
            ) else { return nil }
            guard let outcome = await commit(
                op, expecting: .rename(topic: home), in: room
            ) else { return nil }
            if case .applied = outcome {
                recordDeparture(
                    verb: .rename, room: room, before: [:], after: nil,
                    topic: home, slug: effectiveSlug, destination: nil, tips: [],
                    origin: home, previousSlug: oldSlug
                )
            }
            return outcome
        case .unname:
            guard let home = carveFlow.topic ?? selection.home,
                  canCommitCarve,
                  carveFlow.previewedRoom == room,
                  carveFlow.previewedBasis == graphBasis(for: room)
            else { return nil }
            let before = await homeSnapshot(room)
            await coreAwaitHook?("apply-before")
            // Commit-boundary revalidation after the snapshot read.
            guard carveFlow.topic == home, carveFlow.previewedRoom == room,
                  carveFlow.previewedBasis == graphBasis(for: room)
            else { return nil }
            let oldSlug = topicsByRoom[room]?.first { $0.topicId == home }?.slug
            let oldAnchor = topicsByRoom[room]?.first { $0.topicId == home }?.originalOrigin
            let entriesBefore = entriesByRoom[room] ?? []
            guard let op = verb.op(
                topic: home, tops: [], slug: "", destination: nil, minted: nil
            ) else { return nil }
            // The expectation carries every previewed node's exact destination
            // (#134-5), so a dissolve that would redirect any node is refused.
            guard let dissolve = carveFlow.dissolve, !dissolve.homes.isEmpty else { return nil }
            let expected = CarvePlan.dissolveExpectation(
                topic: home, homes: dissolve.homes
            )
            guard let outcome = await commit(
                op,
                expecting: expected,
                in: room
            ) else { return nil }
            if case let .applied(_, removed) = outcome {
                let after = await homeSnapshot(room)
                recordDeparture(
                    verb: .unname, room: room, before: before, after: after,
                    topic: home, slug: oldSlug, destination: nil, tips: [], origin: home,
                    entriesBefore: entriesBefore, originOriginalOrigin: oldAnchor,
                    removed: removed
                )
            }
            return outcome
        }
    }

    /// Applies a naming op and refreshes everything derived from the partition.
    ///
    /// Re-enters through `reload` so `markRead`'s "last confirmed row" invariant
    /// stays in one place (13b's handoff note), and so `nodeHomes` is re-read
    /// rather than patched locally.
    private func commit(
        _ op: FfiNamingOp, expecting expected: FfiApplyExpectation, in room: Data
    ) async -> FfiNamingOutcome? {
        do {
            let outcome: FfiNamingOutcome
            if let liveHub {
                outcome = try await client.applyNamingOpOnHub(
                    space: room, op: op, expecting: expected, hub: liveHub
                )
            } else {
                outcome = try await client.applyNamingOp(
                    space: room, op: op, expecting: expected
                )
            }
            if case let .refused(refusal) = outcome {
                record(refusal)
                // A refusal is a preview that failed at commit time: keep it on
                // screen attached to the rows, and drop the now-wrong plan.
                carveFlow.invalidate()
                return outcome
            }
            selection.clear()
            selectionMode = false
            rangeAnchor = nil
            carveFlow = CarveFlow()
            await reload(room)
            return outcome
        } catch let error as FfiError {
            // #134-5: core refused the commit because the live graph no longer
            // matched the previewed effect (`Stale`). Nothing moved; drop the
            // stale plan so Approve stays unreachable until Preview again.
            if case let .Stale(message) = error {
                carveFlow.invalidate()
                await reload(room)
                lastError = message
                return nil
            }
            report(error)
            return nil
        } catch {
            report(error)
            return nil
        }
    }

    /// Every node's home in a Space, or an empty map when the read fails. An empty
    /// map means "no home changed", which is the honest reading of a failed read
    /// here: the departure count would be `0`, not a guess.
    private func homeSnapshot(_ space: Data) async -> [Data: Data] {
        guard let homes = try? await client.nodeHomes(space: space) else { return [:] }
        return Dictionary(
            homes.filter { !$0.annotation }.map { ($0.node, $0.topic) },
            uniquingKeysWith: { first, _ in first }
        )
    }

    /// Builds the departure stub for a committed verb, from measured state.
    ///
    /// The count is the number of nodes whose home actually changed. That is the
    /// honest number: a `Move` of a run whose nodes all already sat in the
    /// destination moves nothing, and a stub that said "3 messages moved" would be
    /// wrong.
    private func recordDeparture(
        verb: NamingVerb, room: Data, before: [Data: Data], after: [Data: Data]?,
        topic: Data, slug: String?, destination: Data?, tips: [Data], origin: Data,
        previousSlug: String? = nil, originSlug: String? = nil,
        sourceConsumed: Bool = false, entriesBefore: [FfiEntry] = [],
        originOriginalOrigin: Data? = nil, removed: FfiRestoreRequest? = nil
    ) {
        let slugs = Dictionary(
            (topicsByRoom[room] ?? []).map { ($0.topicId, $0.slug) },
            uniquingKeysWith: { first, _ in first }
        )
        switch verb {
        case .name, .move:
            let moved = moved(from: before, to: after ?? [:] )
            let kind: DepartureStub.Kind = verb == .name ? .named : .moved
            let undo: UndoPlan?
            switch verb {
            case .name:
                undo = .unname(topic: topic)
            default:
                if sourceConsumed, let removed {
                    // Moving a whole carved topic deleted `origin`; the restore
                    // request core captured at the consuming commit carries its
                    // exact id, slug, lens, anchor and provenance (#134 #7).
                    undo = .restore(removed: removed, slug: removed.slug)
                } else {
                    undo = .move(tops: tips, destination: origin)
                }
            }
            departures.append(
                DepartureStub(
                    room: room, id: topic, kind: kind, count: moved.count,
                    slug: verb == .name ? slug : destination.flatMap { slugs[$0] } ?? slug,
                    destinations: [], undo: undo
                )
            )
        case .rename:
            departures.append(
                DepartureStub(
                    room: room, id: topic, kind: .renamed, count: 0, slug: slug,
                    destinations: [], undo: previousSlug.map { .rename(topic: topic, slug: $0) }
                )
            )
        case .unname:
            let moved = moved(from: before, to: after ?? [:])
            let destinations = Array(Set(moved.values)).compactMap { slugs[$0] }.sorted()
            let undo: UndoPlan? = removed.map { .restore(removed: $0, slug: $0.slug) }
            departures.append(
                DepartureStub(
                    room: room, id: topic, kind: .dissolved, count: moved.count, slug: slug,
                    destinations: destinations, undo: undo
                )
            )
        }
    }

    /// Nodes whose home changed between two snapshots, with their new home.
    private func moved(from before: [Data: Data], to after: [Data: Data]) -> [Data: Data] {
        after.filter { node, home in before[node] != home }
    }

    /// The departure stubs for a room, newest first, for the stream to draw.
    func departureStubs(for room: Data) -> [DepartureStub] {
        departures.filter { $0.room == room }.reversed()
    }

    /// A stub's identity for the undo-refusal map. A `Name` and a `Move` can land
    /// on the same topic id, so the kind is part of the key.
    private func stubKey(_ stub: DepartureStub) -> String {
        "\(stub.room.hex):\(stub.id.hex):\(stub.kind.rawValue)"
    }

    /// Why the last Undo attempt on this stub was refused, or `nil`.
    func undoRefusal(for stub: DepartureStub) -> RefusalExplanation? {
        undoRefusal[stubKey(stub)]
    }

    /// Dismisses a stub. It stays dismissed for the session; the change it
    /// describes is already permanent. Any undo refusal it was carrying goes with it.
    func dismissDeparture(_ stub: DepartureStub) {
        undoRefusal.removeValue(forKey: stubKey(stub))
        departures.removeAll { $0 == stub }
    }

    /// Reverses a committed verb, when this build has a real inverse (ui-
    /// direction §4, "Reversible provenance").
    ///
    /// It applies the inverse as a *naming op*, exactly like the forward action, so
    /// core remains the only thing that changes the partition and the inverse can
    /// be refused on its own terms. Returns `false` when there is nothing to undo
    /// or core refused, and in the latter case the reason lands on the stub's own
    /// card (ui-direction §3.5 — never a toast, never the page-wide error strip
    /// that belongs to a failed read).
    @discardableResult
    func undo(_ stub: DepartureStub) async -> Bool {
        guard let plan = stub.undo else { return false }
        switch plan {
        case let .unname(topic):
            return await applySimpleUndo(stub, op: .unname(topic: topic))
        case let .move(tops, destination):
            return await applySimpleUndo(stub, op: .move(tops: tops, destination: destination))
        case let .rename(topic, slug):
            return await applySimpleUndo(stub, op: .rename(topic: topic, slug: slug))
        case let .restore(removed, slug):
            return await undoRestore(stub, removed: removed, slug: slug)
        }
    }

    private func applySimpleUndo(_ stub: DepartureStub, op: FfiNamingOp) async -> Bool {
        do {
            let outcome: FfiNamingOutcome
            if let liveHub {
                outcome = try await client.applyNamingOpOnHub(
                    space: stub.room, op: op, expecting: nil, hub: liveHub
                )
            } else {
                outcome = try await client.applyNamingOp(space: stub.room, op: op)
            }
            switch outcome {
            case let .refused(refusal):
                undoRefusal[stubKey(stub)] = refusal.explanation
                return false
            case .applied:
                undoRefusal.removeValue(forKey: stubKey(stub))
                dismissDeparture(stub)
                await reload(stub.room)
                return true
            }
        } catch {
            report(error)
            return false
        }
    }

    /// Reverses a `Move` that emptied and deleted a carved source topic, or an
    /// `Unname` that dissolved one, from the `FfiRestoreRequest` core captured
    /// at the commit that removed the topic (#134 #7, #10).
    ///
    /// Core plans only sequences of legal `Name`/`Move` ops whose simulated end
    /// state is the exact requested partition, provenance and lens, and applies
    /// them in one savepoint — a refusal, drift or failed postcondition leaves
    /// the store untouched.
    private func undoRestore(
        _ stub: DepartureStub, removed: FfiRestoreRequest, slug: String
    ) async -> Bool {
        if liveHub != nil {
            undoRefusal[stubKey(stub)] = RefusalExplanation(
                summary: "Restore undo is not wired to a live Hub in this build",
                detail: "Restoring a dissolved or consumed topic is a planned sequence of ops, "
                    + "and this build only runs that plan locally. Use Rename or Move to put "
                    + "the messages back on the live Hub.",
                recovery: nil,
                offendingNode: nil
            )
            return false
        }
        let driftNote = RefusalExplanation(
            summary: "Topic changed since it was removed",
            detail: "Messages or topics changed after #\(slug) was removed, so Undo "
                + "cannot restore it without changing what it held.",
            recovery: nil, offendingNode: nil
        )
        return await applyRestoreUndo(stub, request: removed, driftNote: driftNote)
    }

    /// Runs a verified restoration through core and lands any refusal on the
    /// stub. Only `.restored` dismisses the stub; every other outcome leaves the
    /// store byte-identical and the stub in place with its reason.
    private func applyRestoreUndo(
        _ stub: DepartureStub, request: FfiRestoreRequest, driftNote: RefusalExplanation
    ) async -> Bool {
        do {
            let outcome = try await client.restoreTopic(space: stub.room, request: request)
            switch outcome {
            case .restored:
                undoRefusal.removeValue(forKey: stubKey(stub))
                dismissDeparture(stub)
                await reload(stub.room)
                return true
            case let .refused(refusal):
                undoRefusal[stubKey(stub)] = refusal.explanation
                await reload(stub.room)
                return false
            case .changed:
                undoRefusal[stubKey(stub)] = driftNote
                await reload(stub.room)
                return false
            case .unsupported:
                undoRefusal[stubKey(stub)] = driftNote
                await reload(stub.room)
                return false
            }
        } catch {
            report(error)
            return false
        }
    }

    /// Scroll target for a stub's "Show here": the topic's newest row, from the
    /// rows this device holds. `nil` when nothing in the stream is homed there.
    func showTarget(for stub: DepartureStub) -> Data? {
        rows.last { $0.home == stub.id }?.id
    }

    // MARK: Refusal recovery (ui-direction §3.5)

    /// Runs a refusal's one-click recovery, inside the flow.
    ///
    /// This is what makes the inline recovery a real action instead of a disabled
    /// button: `StrandedReply`'s "Include it" adds the offending reply to the tops
    /// and re-resolves the closure, so the carve becomes possible without the person
    /// leaving the pane. Returns `false` when the recovery could not be applied (the
    /// row is not in this room, or the closure still refuses).
    @discardableResult
    func recover(from recovery: RefusalRecovery) async -> Bool {
        switch recovery {
        case let .includeNode(node):
            // First try re-resolving existing tops: if `node` was an excluded
            // in-topic descendant (#134 finding 8), re-resolving puts it right
            // back in `members` without polluting `tops`. If core still refuses
            // (a real tunnel `StrandedReply`), add `node` as a top and re-resolve.
            if !selection.tops.isEmpty, !selection.tops.contains(node) {
                if await resolveSelection(), selection.contains(node) {
                    return true
                }
            }
            if !selection.tops.contains(node) {
                selection.toggle(node)
            }
            return await resolveSelection()
        case let .renameTopic(topic):
            // Leave carving behind: this is a rename of that topic, and RFC 001 §3.3
            // says a rename cannot alter extent. Clear old refusals (M1).
            selection.clearRefusal()
            carveFlow.clearRefusal()
            carveFlow.verb = .rename
            carveFlow.topic = topic
            carveFlow.slug = topicsByRoom[selectedRoomID ?? Data()]?
                .first { $0.topicId == topic }?.slug ?? ""
            carveFlow.invalidate()
            return true
        case .changeSlug:
            // The field is the fix: drop the taken name and clear the refusal (M1).
            selection.clearRefusal()
            carveFlow.clearRefusal()
            carveFlow.slug = ""
            return true
        case let .retargetTopic(topic):
            guard let topic else { return false }
            selection.clearRefusal()
            carveFlow.clearRefusal()
            carveFlow.destination = topic
            return true
        }
    }


    // MARK: Governance — proposals, Duplex (RFC 005 §4, ui-direction §1.4, §2)

    /// What a card may draw for a poll's results.
    ///
    /// Deliberately not "call `TallyDisplay.display` with the ballots I have":
    /// this device holds no ballot whose target it can read, and `display` with an
    /// empty list answers `.masked(count: 0)` — which the card would print as "0
    /// people have voted", a claim about votes it cannot see. The model is the
    /// only thing that knows whether ballots are readable, so it owns the answer,
    /// and a test can hold it to it.
    var pollTally: TallyDisplay {
        .unavailable(reason: GovernanceAvailability.tallyReason)
    }

    /// The proposal cards in the room on screen, newest last, in the stream's
    /// own order.
    ///
    /// A projection over rows core already returned: no extra FFI call and no
    /// graph walk. Each card carries what the node already says (signer, time,
    /// identity) and `.unreadable` for what a shell cannot decode, which is what
    /// keeps this build from drawing an empty proposal.
    var proposalCards: [ProposalCard] {
        ProposalProjection.cards(
            rows: rows, people: people, agents: agentIdentities, now: Date()
        )
    }

    /// Agent identities this device holds, keyed by principal. Empty in this
    /// build — `PeopleDirectory` owns them, and it can only hold ones whose
    /// attestation someone verified (`REQ-AGT-06`).
    var agentIdentities: [Data: AgentIdentity] {
        var out: [Data: AgentIdentity] = [:]
        for principal in rows.map(\.author) where out[principal] == nil {
            if let identity = people.identity(of: principal) { out[principal] = identity }
        }
        return out
    }

    /// Whether a row's name should wear an inline agent badge.
    ///
    /// Two independent conditions, both required: the setting is on (opt-in,
    /// default off — ui-direction §1.4) *and* the principal really is an agent
    /// this device knows. The profile badge is not gated on the setting.
    func showsInlineAgentBadge(for row: StreamRow) -> Bool {
        inlineAgentBadges.isEnabled && people.isAgent(row.author)
    }

    /// The identity a profile card shows for a principal, agent or not.
    func agentIdentity(for principal: Data) -> AgentIdentity? {
        people.identity(of: principal)
    }

    /// The authority this device can honestly report for the reader in a room.
    func authority(in room: Data, action: GovernanceCapability?) -> ProposalAuthority {
        people.authority(in: room, action: action)
    }

    /// The gate for one card, read by the buttons and by the tests.
    ///
    /// It supplies the two walls this build really has — an unpinned approval
    /// digest and nowhere to record a decision — so a card that is otherwise
    /// ready still says why Approve is closed. Those two are properties of the
    /// build, not of the proposal, which is why they are not on the card.
    func gate(
        for card: ProposalCard,
        decision: ProposalReview.Decision? = nil,
        now: Date = Date()
    ) -> ApprovalGate {
        ProposalGate.gate(
            card: card,
            review: review(for: card),
            viewer: people.me,
            now: now,
            decision: decision ?? proposalDecision,
            trust: GovernanceAvailability.digestTrust,
            endpoint: GovernanceAvailability.endpoint,
            isStewardOrAssignee: isStewardOrAssignee(of: card)
        )
    }

    /// The decisions a card draws, each with its own gate — the model's answer, so
    /// the buttons, the panels and a test read one list.
    func offeredDecisions(for card: ProposalCard, now: Date = Date()) -> [OfferedDecision] {
        ProposalGate.offered(
            card: card,
            review: review(for: card),
            viewer: people.me,
            now: now,
            trust: GovernanceAvailability.digestTrust,
            endpoint: GovernanceAvailability.endpoint,
            isStewardOrAssignee: isStewardOrAssignee(of: card)
        )
    }

    /// Whether the reader is one of an advisory's assignees (RFC 005 §4.3: an
    /// advisory is closed by a steward or an assignee).
    ///
    /// The gate reads the assignee list from the card itself, so this only carries
    /// the *steward* half — a fact this build has no source for, and therefore
    /// does not claim. An assignee is recognised either way, which is why an
    /// advisory assigned to the reader is closeable here.
    func isStewardOrAssignee(of card: ProposalCard) -> Bool {
        false
    }

    /// Records a preview for a proposal.
    ///
    /// Preview-before-Approve, as a state transition rather than view order: the
    /// plan is bound to the basis (`PlanBasis`) it was computed against, and
    /// `gate(for:)` refuses Approve when that basis no longer describes the
    /// room. Called by `previewProposal` from the solver's own answer; there is
    /// no path that unlocks a decision without it.
    func recordProposalPreview(
        _ card: ProposalCard, basis: PlanBasis, summary: String,
        tops: [Data]? = nil, verb: NamingVerb? = nil, slug: String? = nil,
        room: Data? = nil, at now: Date = Date()
    ) {
        var review = proposalReviews[card.id] ?? ProposalReview(proposal: card.id)
        review.record(
            ReviewedPlan(basis: basis, summary: summary, computedAt: now),
            tops: tops, verb: verb, slug: slug, room: room
        )
        proposalReviews[card.id] = review
        proposalRefusal = nil
    }

    /// Drops a proposal's plan, so a preview that can no longer describe the
    /// room cannot be the one an approval refers to.
    ///
    /// Used when a fresh Preview answers with a refusal: leaving the old plan in
    /// place would draw "Previewed: 3 messages" beside a refusal and let the
    /// gate pass on a plan nobody just saw.
    private func invalidateProposalPreview(_ card: ProposalCard) {
        proposalReviews[card.id]?.invalidate()
    }

    /// Runs Preview for a proposal, from the rows the proposal names.
    ///
    /// This is the card's Preview control, and it is the only writer of
    /// `proposalReviews` besides the identity path — so "Preview first" can only
    /// change because a person ran a preview. There is no second solver here:
    /// a carve proposal's plan is core's containment + descendant-closure answer
    /// over the rows it names, which is exactly what M1-13c's pane asks for, so
    /// this drives `selection` + `carveFlow` and records the answer onto the
    /// card. A build that computed a plan locally would be the second
    /// implementation `AGENTS.md` rule 2 forbids.
    ///
    /// It does not open the Structure pane: the card is where the person is, and
    /// the result (`Previewed`, the plan digest) is drawn there.
    ///
    /// Only actions this build can really check are previewable (see
    /// `ProposalAction.previewableTops`). `Move` is not one of them: asking
    /// `preview_carve` about a move answers where the messages would go but not
    /// whether the destination exists or the source would be consumed, which is
    /// half a plan — and half a plan is what an approval must never refer to.
    @discardableResult
    func previewProposal(_ card: ProposalCard) async -> Bool {
        guard case let .action(action) = card.content,
              let tops = action.previewableTops, !tops.isEmpty,
              let verb = action.carveVerb,
              let room = selectedRoomID
        else { return false }
        let held = Set(rows.map(\.id))
        guard tops.allSatisfy(held.contains) else { return false }

        // The pane's own selection and flow belong to the person using it, so a
        // preview run from a card borrows them and puts them back. Nothing of
        // the preview lives there: the plan is recorded on the card's review.
        let savedSelection = selection
        let savedFlow = carveFlow
        defer {
            selection = savedSelection
            carveFlow = savedFlow
        }

        selection.setTops(tops)
        carveFlow.verb = verb
        carveFlow.destination = nil
        if case let .nameTopic(slug, _) = action { carveFlow.slug = slug }

        guard await resolveSelection(space: room) else {
            // Core refused the run itself (`StrandedReply`, `TopsSpanTopics`).
            // That is a preview that answered, so the card says why and keeps no
            // plan it can no longer stand behind.
            invalidateProposalPreview(card)
            if let refusal = selection.refusal { noteProposalRefusal(refusal, on: card) }
            return false
        }
        await previewCarve(space: room)
        switch carveFlow.answer {
        case let .plan(plan):
            let basis = PlanBasis(nodes: plan.nodes)
            recordProposalPreview(
                card, basis: basis, summary: basis.summary, tops: tops,
                verb: verb, slug: carveFlow.slug, room: room
            )
            return true
        case let .refused(refusal):
            invalidateProposalPreview(card)
            noteProposalRefusal(refusal, on: card)
            return false
        case nil:
            return false
        }
    }

    /// The review for a card, when it still describes *this* card.
    ///
    /// Two things have to hold, and both are checked here rather than trusted
    /// from a caller: the review is for this proposal id, and it was computed for
    /// the run this card names. A proposal whose action changed under a recorded
    /// plan is the same defect as one whose room changed — an approval that
    /// refers to a plan nobody is looking at — so it reports no review and the
    /// card asks for a Preview again.
    func review(for card: ProposalCard) -> ProposalReview? {
        guard let review = proposalReviews[card.id], review.proposal == card.id else { return nil }
        guard let previewed = review.previewedTops,
              case let .action(action) = card.content,
              let tops = action.previewableTops, tops == previewed
        else { return nil }
        return review
    }

    /// Re-checks the open previews that belong to `room`.
    ///
    /// Staleness has to be observed, not assumed: the model cannot tell from
    /// rows whether a new message joined the run a preview described (that walk
    /// is core's, `AGENTS.md` rule 2). So the same *question* the preview asked
    /// is asked again — the same rows, the same verb, the same slug, in the same
    /// room — through `previewCarve`, which is the solver call a commit would
    /// make. Comparing only the closure's members would miss the case that
    /// matters most: a `Name` previewed over a run that later became its whole
    /// carved topic keeps every member the same while ceasing to be previewable
    /// at all (`WholeTopic`).
    ///
    /// Scoped by room on purpose. A plan describes a run in *one* room, and
    /// asking that question in another room answers with unknown nodes — a
    /// refusal that never happened, drawn on a card in a room nobody reloaded.
    ///
    /// It walks the *reviews*, not the projected cards: a review is the state a
    /// preview created, and the projection is only what this device can read
    /// today. Walking the cards would leave every plan unrefreshed the moment a
    /// proposal's payload stopped being decodable.
    func refreshProposalBases(in room: Data) async {
        let ids = proposalReviews
            .filter { $0.value.room == room }
            .map(\.key)
        for id in ids {
            await refreshProposalBasis(forProposal: id)
        }
    }

    /// Re-checks one proposal's preview. A proposal with no plan has nothing to
    /// compare, so this is a no-op for it.
    func refreshProposalBasis(_ card: ProposalCard) async {
        await refreshProposalBasis(forProposal: card.id)
    }

    private func refreshProposalBasis(forProposal id: Data) async {
        guard let review = proposalReviews[id], review.plan != nil,
              let tops = review.previewedTops, !tops.isEmpty,
              let verb = review.previewedVerb,
              let room = review.room
        else { return }

        // The pane's selection and flow are the person's, so the re-check borrows
        // them and puts them back — the same rule the card's Preview follows. A
        // fresh flow, not the pane's: any answer already in it belongs to a
        // question the person asked, and reusing it would let a failed re-check
        // read as an answer.
        let savedSelection = selection
        let savedFlow = carveFlow
        defer {
            selection = savedSelection
            carveFlow = savedFlow
        }
        selection.setTops(tops)
        carveFlow = CarveFlow()
        carveFlow.verb = verb
        carveFlow.slug = review.previewedSlug ?? ""
        guard await resolveSelection(space: room) else {
            // Core refused the run itself, so no plan refers to it any more. If it
            // refused by failing rather than answering, nothing vouches for the
            // plan either — both close the card, with different words.
            if let refusal = selection.refusal {
                noteCurrency(.refused(refusal), forProposal: id)
            } else {
                noteCurrency(.unknown, forProposal: id)
            }
            return
        }
        await previewCarve(space: room)
        switch carveFlow.answer {
        case let .plan(plan):
            noteCurrency(.solved(PlanBasis(nodes: plan.nodes)), forProposal: id)
        case let .refused(refusal):
            noteCurrency(.refused(refusal), forProposal: id)
        case nil:
            // The re-check answered nothing at all. Fail closed: an unverified
            // plan is not a current one.
            noteCurrency(.unknown, forProposal: id)
        }
    }

    /// Records what re-solving a proposal's preview answered.
    ///
    /// `ProposalGate` reads it: a different basis is `planStale` with both counts,
    /// a refusal is `planNoLongerApplies` in the solver's own words, and an
    /// answer that never came is `planUnchecked`. Approve never gets to be open
    /// on a plan nobody re-checked.
    func noteCurrency(_ currency: PlanCurrency, forProposal id: Data) {
        guard var review = proposalReviews[id] else { return }
        review.current = currency
        proposalReviews[id] = review
    }

    /// Attaches a proposal refusal to the card that caused it.
    ///
    /// A proposal refusal (`AlreadyApproved`, `GraphStale`, `SelfApproval`, …)
    /// belongs on the proposal, beside the control that was pressed — the same
    /// rule that moved a refused Undo onto its departure stub, and the reason
    /// `lastError` is not used here (that strip is for reads that failed).
    func noteProposalRefusal(_ refusal: FfiRefusal, on card: ProposalCard) {
        noteProposalRefusal(refusal, onProposal: card.id)
    }

    func noteProposalRefusal(_ refusal: FfiRefusal, onProposal id: Data) {
        proposalRefusal = (id, refusal)
    }

    /// The refusal to draw on one card, when it has one.
    func refusalToShow(for card: ProposalCard) -> ProposalRefusalExplanation? {
        guard let refusal = proposalRefusal, refusal.proposal == card.id else { return nil }
        return refusal.reason.proposalExplanation
    }

    /// A *carve* refusal raised by this card's own Preview.
    ///
    /// Preview runs the solver a commit would, so it can answer with a refusal
    /// that is not a proposal code at all — `WholeTopic` for a `Name` over an
    /// entire topic, `StrandedReply` for a run that would leave a reply behind.
    /// Those come from `Refusal.swift` (the one place a wire code becomes prose,
    /// with its recovery), so the card shows that explanation rather than
    /// inventing a proposal-flavoured one for it.
    func previewRefusal(for card: ProposalCard) -> RefusalExplanation? {
        guard let refusal = proposalRefusal, refusal.proposal == card.id,
              !refusal.reason.isProposalRefusal
        else { return nil }
        return refusal.reason.explanation
    }

    /// Dismisses a card's refusal without changing anything else.
    func dismissProposalRefusal() {
        proposalRefusal = nil
    }

    // MARK: Duplex (ui-direction §2, §3)

    /// Opens the split pane for a crystallization, from the resolved selection.
    ///
    /// The only entry point on purpose: a room shows no pane until this runs, and
    /// it runs only with a non-empty run, so "opens only when invoked" is a
    /// property of the model rather than a hidden condition in a view. The
    /// session holds the run's *members* — what a carve would take — not the
    /// clicked tops, because those are the messages the post cites.
    @discardableResult
    func beginDuplex() -> Bool {
        guard let room = selectedRoomID else { return false }
        let sources = selection.isResolved ? selection.members : selection.tops
        guard !sources.isEmpty else { return false }
        duplex = .split(DuplexSession(room: room, sources: sources))
        return true
    }

    /// Closes the pane. The stream is untouched: the session was never a row, so
    /// dropping it restores exactly what was on screen (`StreamLayout`).
    func closeDuplex() {
        duplex = .closed
    }

    /// The open session, when it belongs to the room on screen.
    var duplexSession: DuplexSession? {
        guard let room = selectedRoomID else { return nil }
        return duplex.session(for: room)
    }

    /// Writes into the open draft. A no-op with no session, so a view cannot
    /// edit a post that is not there.
    func updateDuplex(title: String? = nil, body: String? = nil) {
        guard var session = duplex.session else { return }
        if let title { session.draft.title = title }
        if let body { session.draft.body = body }
        duplex = .split(session)
    }

    /// Cites a span of one of the draft's sources.
    @discardableResult
    func citeInDuplex(_ span: QuoteSpan) -> Bool {
        guard var session = duplex.session else { return false }
        let cited = session.draft.cite(span)
        duplex = .split(session)
        return cited
    }

    /// Why the draft is not a post, or `nil` if it somehow were complete. In this
    /// build it always ends at `publishingUnavailable`, which is the truth.
    func duplexGap() -> CrystallizationGap? {
        guard let session = duplex.session else { return nil }
        return session.draft.gap(rows: rows)
    }

    /// The stream's rows plus whatever sits beside them.
    ///
    /// The one place a view asks what to draw. `items` is `streamItems`
    /// unchanged — the single splice point 13b/13c established — and `duplex` is
    /// separate state, so toggling it cannot reorder a row.
    var streamLayout: StreamLayout {
        StreamLayout(items: streamItems, duplex: duplexSession)
    }

    // MARK: Hub

    func setHubOnline(_ online: Bool) async {
        guard let hub else { return }
        hub.setOnline(online)
        hubOnline = online
        if online {
            await flush()
        }
    }

    /// Runs one live sync and refreshes the screens; the Context inspector's
    /// "Sync now" and the watcher both land here. Returns whether the Hub
    /// answered.
    @discardableResult
    func syncNow() async -> Bool {
        guard let liveHub else { return false }
        let wasOnline = hubOnline
        do {
            _ = try await client.sync(via: liveHub)
            hubOnline = true
            lastError = nil
            await reloadAll()
            if hasPendingOutbox {
                await flush()
            }
            return true
        } catch {
            hubOnline = false
            if wasOnline {
                report(error)
            }
            return false
        }
    }

    /// Whether core still holds a queued draft for any room.
    private var hasPendingOutbox: Bool {
        entriesByRoom.values.joined().contains { entry in
            if case .pending = entry.status { return true }
            return false
        }
    }

    /// Waits for the Hub to push a change (or the connection to drop) off the
    /// main actor, then syncs. While the Hub is unreachable the timeout is the
    /// retry interval, so a restarted Hub is picked up without a relaunch.
    private func startLiveWatcher() {
        liveWatcher?.cancel()
        guard let liveHub else { return }
        liveWatcher = Task { [weak self] in
            while !Task.isCancelled {
                let changed = await Task.detached(priority: .utility) {
                    liveHub.waitForChange(timeoutMs: 1500)
                }.value
                if Task.isCancelled { break }
                guard let self, self.liveHub === liveHub else { break }
                if changed || !self.hubOnline {
                    await self.syncNow()
                }
            }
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
        guard !pending.isEmpty || !pendingTopics.isEmpty else { return }
        if let liveHub {
            guard !pending.isEmpty else { return }
            sendingIDs = pending
            for space in spaces {
                rebuildRows(space)
            }
            do {
                _ = try await client.flush(via: liveHub)
                _ = try await client.sync(via: liveHub)
                hubOnline = true
                lastError = nil
            } catch {
                hubOnline = false
                report(error)
            }
            sendingIDs = []
            await reloadAll()
            return
        }
        sendingIDs = pending
        for space in spaces {
            rebuildRows(space)
        }
        if !pending.isEmpty {
            guard let hub else { return }
            do {
                _ = try await client.flush(via: hub, spaces: spaces)
                lastError = nil
            } catch {
                report(error)
            }
        }
        sendingIDs = []
        await reloadAll()
        // A topic only exists once (a) core holds its root and (b) the signed
        // `CreateTopic` op names that root as the origin: the op is what a
        // replayer derives Layer 2 from (RFC 001 §3.6), so it can only be applied
        // after the hub mirrored the root. Doing it here, rather than at enqueue
        // time, is what makes the two halves of opening a topic one transaction
        // in the order core requires.
        await applyPendingTopics()
    }

    /// Applies the `CreateTopic` op for every root the hub has now mirrored.
    ///
    /// A root still queued stays pending; one the hub refused (or that never
    /// arrived) keeps its entry too, so a later successful flush tries again. The
    /// op itself is idempotent from this side: `apply_naming_op` refuses a taken
    /// topic id with `DuplicateSlug`, which this treats as "already opened".
    private func applyPendingTopics() async {
        for (topic, opening) in pendingTopics {
            guard (entriesByRoom[opening.space] ?? []).contains(where: { entry in
                entry.nodeId == opening.root && {
                    if case .confirmed = entry.status { return true }
                    return false
                }()
            }) else { continue }
            do {
                let outcome = try await client.applyNamingOp(
                    space: opening.space,
                    op: .createTopic(topic: topic, root: opening.root, slug: opening.slug)
                )
                switch outcome {
                case .applied:
                    pendingTopics.removeValue(forKey: topic)
                    persistPendingTopics()
                    await reloadPartition(opening.space)
                    rebuildRows(opening.space)
                case let .refused(refusal):
                    pendingTopics.removeValue(forKey: topic)
                    persistPendingTopics()
                    // `DuplicateSlug` here means the topic (or its slug) is already
                    // there, which is the outcome this wanted. Anything else is a
                    // real refusal and is shown on the row that caused it, never as
                    // a toast.
                    if case .duplicateSlug = refusal {} else {
                        lastError = refusal.explanation.detail
                    }
                }
            } catch {
                // A malformed id or a signer failure: drop it rather than retrying
                // forever, and say why.
                pendingTopics.removeValue(forKey: topic)
                persistPendingTopics()
                report(error)
            }
        }
    }

    // MARK: Navigation

    /// Esc pops the innermost transient layer (ui-direction §4): the Command
    /// Deck, the Duplex split, reply targets, then the inspector, then the row
    /// selection.
    ///
    /// The split is in the ladder because it is a transient layer by
    /// definition — "opens only when invoked, and restores the stream unchanged
    /// on close" — so Esc is the expected way out of it.
    @discardableResult
    func popTransientLayer() -> Bool {
        if deckPresented {
            closeDeck()
        } else if duplex.isOpen {
            closeDuplex()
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
        // Only look through loaded streams, never fetch a pasted ID or infer a home.
        if let node = Data(idHex: deck.query.trimmingCharacters(in: .whitespacesAndNewlines)) {
            return rooms.compactMap { room in
                guard room.hasStream,
                      let row = rowsByRoom[room.id]?.first(where: { $0.id == node }) else { return nil }
                let topic = topicsByRoom[room.id]?.first { $0.topicId == row.home }
                return CommandItem(
                    kind: .message(room: room.id, node: node), title: "Go to message in \(room.name)",
                    detail: topic.map { "Current topic: #\($0.slug)" } ?? "Topic unavailable",
                    isAvailable: true
                )
            }
        }
        let unreadByRoom = self.unreadByRoom
        return deck.items(rooms: rooms) { unreadByRoom[$0]?.unread ?? 0 }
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

    /// Runs the highlighted item. A room navigates; `carve`/`move` open the
    /// Structure pane in selection mode, which is where they actually run. An
    /// unavailable verb is inert here and the deck keeps showing its reason (never
    /// a fake action).
    @discardableResult
    func runHighlightedDeckItem() -> Bool {
        let items = deckItems
        let index = deck.clampedHighlight(count: items.count)
        guard items.indices.contains(index) else { return false }
        switch items[index].kind {
        case let .message(room, node):
            if selectedRoomID != room { selectRoom(room) }
            selectedRowID = node
            closeDeck()
            return true
        case let .room(id):
            selectRoom(id)
            closeDeck()
            return true
        case let .verb(verb):
            guard verb.isAvailable else { return false }
            closeDeck()
            switch verb {
            case .carve, .move:
                // The verb is a shortcut into the flow, not a commit: selection,
                // Preview and Approve all live in the Structure pane.
                inspectorMode = .structure
                inspectorPresented = true
                if !selectionMode {
                    toggleSelectionMode()
                }
                carveFlow.verb = verb == .carve ? .name : .move
            case .crystallize:
                // Opens the Duplex split from the run already selected, and says
                // so when there is nothing selected instead of opening an empty
                // pane. The pane is the draft; publishing is not built, and the
                // pane's own gap line says that.
                if beginDuplex() {
                    inspectorMode = .structure
                    inspectorPresented = true
                } else {
                    inspectorMode = .structure
                    inspectorPresented = true
                    if !selectionMode {
                        toggleSelectionMode()
                    }
                }
            case .propose:
                break
            }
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
    ///
    /// The Duplex split belongs to a room too. It cannot simply be closed on a
    /// room change (its session is keyed by room and `duplexSession` only draws
    /// in its own room), but leaving it open would keep a draft alive behind a
    /// different room's stream, which reads as a bug. Closing it here is the one
    /// place that decides.
    func roomSelectionDidChange() {
        // A room is "arrived in" once per visit. The rail's selection binding
        // and `selectRoom` both land here, so without this the second call
        // would mark the room read again and drop the boundary it just drew.
        guard selectedRoomID != arrivedRoom else { return }
        closeDuplex()
        selectedRowID = nil
        replies.clear()
        // Carve selections and previews belong strictly to one room: switching
        // rooms drops selection mode, selection tops, and any bound preview
        // (#134 finding 4).
        selectionMode = false
        selection.clear()
        rangeAnchor = nil
        carveFlow.invalidate()
        carveFlow.topic = nil
        carveFlow.destination = nil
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
            case let .Core(message), let .Transport(message), let .InvalidInput(message),
                 let .Stale(message):
                lastError = message
            }
        } else {
            lastError = error.localizedDescription
        }
    }
}
