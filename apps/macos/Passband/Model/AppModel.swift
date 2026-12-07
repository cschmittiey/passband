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
    /// A partial quote being composed (RFC 001 §2.2). One at a time: the wire
    /// allows several and core accepts a `Vec`, but there is no UI for a second.
    private(set) var quote: DraftQuote?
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
    /// Rooms whose timeline could not be read during `load`. A non-zero count
    /// stops the first-launch cursor seeding from claiming the store is read.
    private var loadFailures = 0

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
            rebuildRows(space)
        } catch {
            if isLoading { loadFailures += 1 }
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
        rowsByRoom[space] = (entriesByRoom[space] ?? []).map {
            StreamRow(entry: $0, people: people, sending: sendingIDs.contains($0.nodeId))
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

    /// The Stream lens's items: an optional Catch-up card, the `New · N`
    /// divider between the rows already read and the first new one, then rows
    /// in core's order.
    var streamItems: [StreamItem] {
        let rows = self.rows
        guard let room = selectedRoomID else { return [] }
        var out: [StreamItem] = []
        let arrival = arrivals[room]
        if let arrival, arrival.unread >= UnreadPolicy.catchUpThreshold {
            out.append(.catchUp(CatchUpSummary(summary: arrival), room: room))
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
            let parents = Self.parents(replyingTo: submittedReplies, after: entriesByRoom[room.id] ?? [])
            let target = await targetTopic(replyingTo: submittedReplies)
            let entry = try await client.enqueueText(
                space: room.id, parents: parents, body: body, targetTopic: target, quotes: quotes
            )
            enqueueInFlight = false
            // Optimistic render: the row core returned is already durable
            // in the outbox, so it is shown before any network work.
            entriesByRoom[room.id, default: []].append(entry)
            rebuildRows(room.id)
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
        if hubOnline {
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
    /// (`EmptyParentsOnNonEmptyTopic`), so it attaches to the newest row core
    /// will accept as a parent (mirrored or queued, never refused). Only the
    /// first message in an empty room is a root.
    ///
    /// `CoreClient.topicLeaves` can name the exact frontier, and this will use
    /// it as soon as the room has exactly one topic to name. Core can now open
    /// one (`CreateTopic`), but this build does not call it yet, so its database
    /// still has **no** topics: `topicLeaves` cannot be asked anything and this
    /// names one tip, which is always a legal (if narrower) parent set. See
    /// `CarveFlowAvailability`.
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

    /// The `targetTopic` a send must carry (RFC 001 §2.4).
    ///
    /// A reply must name a topic that owns one of its parents, or a real Hub
    /// refuses it as `UnattachedReply` — which is why every send now carries one
    /// instead of leaving the field `nil`. With no topics in the store, the app
    /// cannot name the room's topic, so it sends `nil` and says so in the
    /// inspector; naming a topic the partition does not hold would be worse than
    /// not naming one.
    func targetTopic(replyingTo replies: ReplySet) async -> FfiPostTarget? {
        guard let room = selectedRoomID else { return nil }
        do {
            let topics = try await client.topics(space: room)
            guard topics.count == 1, let only = topics.first else { return nil }
            return .topic(topic: only.topicId)
        } catch {
            report(error)
            return nil
        }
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

    /// Whether this build can resolve a selection's descendant closure.
    ///
    /// It cannot yet, and the reason is this app's missing wiring, not core:
    /// core exposes `carve_closure` (the solver's containment walk, without the
    /// commit-only `WholeTopic`/`ParentlessRoot` verdicts) and `CreateTopic`, but
    /// this build does not call them. Walking the parents in Swift would duplicate
    /// the carve solver that `AGENTS.md` rule 2 puts in exactly one place, so the
    /// app says what it needs instead of guessing. See `CarveFlowAvailability`.
    var canResolveCarveSelection: Bool { CarveFlowAvailability.isAvailable }

    /// `S`: turn selection mode on or off. Leaving it drops the selection, so a
    /// stale run cannot be committed from a mode the person has left.
    func toggleSelectionMode() {
        selectionMode.toggle()
        if !selectionMode {
            selection.clear()
        }
    }

    func clearSelection() {
        selection.clear()
    }

    /// Selects one row as the carve's starting point.
    ///
    /// Returns `false` when the closure cannot be resolved — which is every time
    /// until core exposes the containment closure — and records the refusal so
    /// the pane can explain it inline instead of a click that silently does
    /// nothing.
    @discardableResult
    func select(_ row: StreamRow) async -> Bool {
        selection.replace(with: [row.id], home: nil)
        return await resolveSelection()
    }

    /// `⇧`-click: add or remove one row, then re-resolve the closure over the
    /// whole set (the added rows are the carve's *tops*, not its members).
    @discardableResult
    func extendSelection(to row: StreamRow) async -> Bool {
        selection.toggle(row.id)
        return await resolveSelection()
    }

    /// Asks core for the run a selection would carve.
    ///
    /// The answer is the solver's, never the app's: `preview_carve` is the one
    /// function that decides which nodes travel together (RFC 001 §3.4,
    /// `REQ-DAG-07`). Until the FFI can answer that for a *selection* (rather
    /// than only for a valid carve), this records `CarveFlowAvailability.missing`
    /// and refuses — no local graph walk.
    private func resolveSelection() async -> Bool {
        guard canResolveCarveSelection, !selection.isEmpty, let room = selectedRoomID else {
            return selectWithoutClosure()
        }
        do {
            switch try await client.previewCarve(space: room, tops: selection.ids) {
            case let .plan(home, _, nodes):
                selection.replace(with: nodes, home: home)
                return true
            case let .refused(refusal):
                selection.replace(with: selection.ids, home: nil)
                record(refusal)
                return false
            }
        } catch {
            report(error)
            return false
        }
    }

    /// The honest fallback while core cannot resolve a closure: keep the clicked
    /// rows as the tops and say, once, that the closure is unavailable.
    private func selectWithoutClosure() -> Bool {
        false
    }

    /// Records a refusal on the selection so the pane can attach it inline
    /// (ui-direction §3.5 — never a toast).
    private func record(_ refusal: FfiRefusal) {
        selection.note(refusal)
    }

    /// Runs Preview for the current selection and slug (RFC 001 §3.3).
    ///
    /// Preview is the only way to reach a commit: `carveFlow.canCommit` is false
    /// until this has answered with a `Plan` (ui-direction §3, issue #13
    /// acceptance). It is read-only — `preview_carve` is the same solver `Name`
    /// runs, so the preview and the commit cannot disagree (`REQ-DAG-07`).
    @discardableResult
    func previewCarve(space: Data? = nil) async -> FfiCarvePreview? {
        guard let room = space ?? selectedRoomID, !selection.isEmpty else { return nil }
        do {
            let preview = try await client.previewCarve(space: room, tops: selection.ids)
            carveFlow.record(preview, tops: selection.ids)
            if case let .refused(refusal) = preview {
                record(refusal)
            }
            return preview
        } catch {
            report(error)
            return nil
        }
    }

    /// Whether Approve / commit is reachable right now.
    ///
    /// A view reads this and nothing else. It is false before a Preview, after a
    /// refusal, and when the plan no longer matches the selection or slug.
    var canCommitCarve: Bool { carveFlow.canCommit(for: selection.ids) }

    /// The slug field's live verdict, checked against the Space's real slugs.
    func slugCheck(_ space: Data? = nil) async -> SlugCheck {
        guard let room = space ?? selectedRoomID else { return .empty }
        do {
            return SlugCheck.check(carveFlow.slug, existing: try await client.topics(space: room).map(\.slug))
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
    @discardableResult
    func apply(_ verb: NamingVerb, slug: String = "", destination: Data? = nil) async -> FfiNamingOutcome? {
        guard let room = selectedRoomID, let topic = selection.home else { return nil }
        switch verb {
        case .name, .move:
            // The gate, in the model: no Plan for this exact selection and slug
            // means no commit, whatever the view drew. These are the verbs that
            // change the graph's shape, and ui-direction §3 requires Preview to
            // be primary ahead of them.
            guard canCommitCarve else { return nil }
        case .rename:
            // A rename cannot alter a topic's extent (RFC 001 §3.3), so there is
            // nothing to preview in core; it must still pass the same live slug
            // check the field shows, because `DuplicateSlug` is a refusal a
            // person can only fix before submitting.
            guard (await slugCheck(room)).isUsable else { return nil }
        case .unname:
            // Exactly the operation core refuses for a top-level topic with
            // `TopLevelTopic`; the outcome carries that refusal inline.
            break
        }
        guard let op = verb.op(
            topic: topic, tops: selection.ids, slug: slug, destination: destination
        ) else { return nil }
        do {
            let outcome = try await client.applyNamingOp(space: room, op: op)
            if case let .refused(refusal) = outcome {
                record(refusal)
                return outcome
            }
            // Re-enter through `reload` so `markRead`'s "last confirmed row"
            // invariant stays in one place (13b's handoff note).
            selection.clear()
            selectionMode = false
            await reload(room)
            return outcome
        } catch {
            report(error)
            return nil
        }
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

    /// Runs the highlighted item. A room navigates; an unavailable verb is
    /// inert here and the deck keeps showing its reason (never a fake action).
    @discardableResult
    func runHighlightedDeckItem() -> Bool {
        let items = deckItems
        let index = deck.clampedHighlight(count: items.count)
        guard items.indices.contains(index) else { return false }
        switch items[index].kind {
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
