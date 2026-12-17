import Foundation

/// One carve selection, as selection mode (`S`) builds it.
///
/// RFC 001 §3.4 carves a *run*: a person says "this message and everything below
/// it in this topic", and the solver decides what that is. So a selection holds
/// two different things and never conflates them:
///
/// - `tops` — the rows a person actually clicked. These are the carve's starting
///   points, and they are what every solver call is asked about.
/// - `members` — the closure `passband-core` returned for those tops. That is
///   what gets outlined in the stream and counted. It is *never* fed back in as
///   tops: a closure re-solved as a set of tips asks a different (stricter)
///   question, because every member would then be a top that must not strand.
///
/// Nothing here walks the graph. `CarveSelection` is a record of what core said.
struct CarveSelection: Equatable {
    /// The clicked rows, in click order, so a range reads naturally and the
    /// first one is the run's starting point.
    private(set) var tops: [Data] = []
    /// The run core resolved for those tops, in stable id order. Empty until a
    /// closure has been asked for.
    private(set) var members: [Data] = []
    /// The topic the run lives in, as core reported it.
    private(set) var home: Data?
    /// Set when the last closure request came back refused (or when a person
    /// tried to exclude an in-topic descendant that descendant-closure requires),
    /// so the stream and pane can attach the reason to the offending node
    /// (ui-direction §3.5: a typed refusal, never a toast).
    private(set) var refusal: FfiRefusal?

    var isEmpty: Bool { tops.isEmpty }
    /// What the pane counts: the whole run once core has resolved one, else the
    /// rows a person has named so far.
    var count: Int { members.isEmpty ? tops.count : members.count }
    var isResolved: Bool { !members.isEmpty }

    /// Whether a row is inside the run. Selection mode outlines the descendants
    /// core included, not only the row that was clicked — that *is* "clicking a
    /// row auto-includes its in-topic descendants".
    func contains(_ id: Data) -> Bool { members.contains(id) || tops.contains(id) }

    func isTop(_ id: Data) -> Bool { tops.contains(id) }

    /// Replaces the tops with an already-resolved closure.
    mutating func replace(tops: [Data], members: [Data], home: Data?) {
        self.tops = tops
        self.members = members
        self.home = home
        refusal = nil
    }

    /// Adds or removes one row as a *top* without touching the closure: the
    /// caller re-solves afterwards, over the whole resulting set.
    mutating func toggle(_ id: Data) {
        if let index = tops.firstIndex(where: { $0 == id }) {
            tops.remove(at: index)
        } else {
            tops.append(id)
        }
    }

    /// Removes one row from `tops` if present, without ever adding it.
    mutating func removeTop(_ id: Data) {
        tops.removeAll { $0 == id }
    }

    /// Records that the person asked to remove a closure-included descendant
    /// (a member that is not a top). Under RFC 001 §3.4 descendant-closure, an
    /// in-topic descendant cannot be left behind, so this removes it from the
    /// visual member set without adding it to `tops` and surfaces a typed
    /// `StrandedReply` refusal on that exact row (#134 finding 8).
    mutating func excludeMember(_ id: Data, home: Data) {
        members.removeAll { $0 == id }
        refusal = .strandedReply(topic: home, node: id)
    }

    /// Replaces the tops with a range (a `⇧`-click). The rows in between are the
    /// new set of tips and core decides what they carve, so the stale closure is
    /// dropped here rather than left looking like it still describes them.
    mutating func setTops(_ ids: [Data]) {
        tops = ids
        members = []
        home = nil
        refusal = nil
    }

    mutating func clear() {
        tops = []
        members = []
        home = nil
        refusal = nil
    }

    /// Clears a refusal without disturbing the selected tops or outline (M1).
    mutating func clearRefusal() {
        refusal = nil
    }

    /// Remembers a closure refusal without dropping the tops, so the stream and
    /// pane can attach the reason to the rows the person is still looking at.
    mutating func note(_ refusal: FfiRefusal) {
        self.refusal = refusal
        members = []
        home = nil
    }
}

/// A snapshot of a room's graph and topic partition, bound to a preview so any
/// send, arrival, room switch or naming op invalidates it (#134 finding 4).
struct RoomGraphBasis: Equatable {
    let room: Data
    let entryIDs: [Data]
    let homes: [Data: Data]
    let topicSlugs: [Data: String]
}

/// A carve preview, in the app's own terms.
///
/// Deliberately not `FfiCarvePreview`: `Move` is allowed to relocate a whole topic
/// or a parentless-root run where `Name` is refused (`WholeTopic`,
/// `ParentlessRoot`), and `Move` comes from core's read-only `preview_move`.
struct CarvePlan: Equatable {
    /// The topic the run lives in, as core reported it.
    let home: Data
    /// Every node that travels, in core's stable id order.
    let nodes: [Data]
    /// The run's root, when core named one.
    let runRoot: Data?
    /// Whether the run is everything the topic owns. RFC 001 §3.3 refuses that for
    /// `Name` (`WholeTopic`, so the client offers `Rename`); `Move` may take it,
    /// because relocating a whole carved topic is legal.
    let wholeTopic: Bool
    /// The destination topic for a `Move` plan, or `nil` for `Name`.
    let destination: Data?
    /// Whether a `Move` consumes (deletes) an emptied carved source topic.
    let sourceConsumed: Bool

    init(
        home: Data, nodes: [Data], runRoot: Data?, wholeTopic: Bool,
        destination: Data? = nil, sourceConsumed: Bool = false
    ) {
        self.home = home
        self.nodes = nodes
        self.runRoot = runRoot
        self.wholeTopic = wholeTopic
        self.destination = destination
        self.sourceConsumed = sourceConsumed
    }

    /// Whether this plan may be committed as `verb`.
    func permits(_ verb: NamingVerb) -> Bool {
        switch verb {
        case .name:
            // RFC 001 §3.3: `Name` never consumes an entire topic.
            return !wholeTopic
        case .move:
            return true
        case .rename, .unname:
            return false
        }
    }

    /// The exact effect this plan promises, for core's commit-boundary check
    /// (#134-5). Built from the previewed plan only; core compares it against
    /// the live graph in the same locked step as the apply, so a node the
    /// Preview never showed cannot be swept along.
    func expectation(
        verb: NamingVerb, topic: Data, destination: Data?
    ) -> FfiApplyExpectation? {
        switch verb {
        case .name:
            guard !wholeTopic else { return nil }
            return .name(topic: topic, source: home, nodes: nodes)
        case .move:
            guard let destination else { return nil }
            return .move(
                destination: destination, source: home, nodes: nodes,
                sourceConsumed: sourceConsumed
            )
        case .rename:
            return .rename(topic: topic)
        case .unname:
            return nil
        }
    }

    /// The commit expectation for a dissolve whose `DissolvePreview` showed
    /// each leaving node's exact destination (#134-5).
    static func dissolveExpectation(
        topic: Data, homes: [Data: Data]
    ) -> FfiApplyExpectation {
        .unname(
            topic: topic,
            homes: homes.map { FfiNodeHomeTarget(node: $0.key, topic: $0.value) }
        )
    }
}

/// What a Preview answered, bound to the inputs it described.
///
/// Three states, kept apart on purpose: "not previewed" is `nil`, a refusal is a
/// preview that answered with a typed reason, and a plan is the node set `Name`
/// or `Move` would apply. Neither of the last two may unlock Approve
/// (ui-direction §3).
enum CarvePreviewAnswer: Equatable {
    case plan(CarvePlan)
    case refused(FfiRefusal)
}

/// The four naming operations ui-direction §3.5 / RFC 001 §3.3 put behind
/// Preview, as the pane offers them.
enum NamingVerb: String, CaseIterable, Identifiable {
    case name = "New topic"
    case move = "Move to…"
    case rename = "Rename"
    case unname = "Dissolve"

    var id: String { rawValue }

    /// What the verb does, in plain language.
    var detail: String {
        switch self {
        case .name: "Carve the selected run into a brand-new topic."
        case .move: "Relocate the selected run into an existing topic."
        case .rename: "Change a topic's name. Cannot change what it contains."
        case .unname: "Dissolve a carved topic back into the topics its runs came from."
        }
    }

    /// Whether committing it can change which topic a node calls home, and so
    /// whether Approve must wait for a Preview (ui-direction §3).
    ///
    /// `Rename` is the one verb structurally unable to alter a topic's extent
    /// (RFC 001 §3.3), so there is nothing for core to preview: the live slug
    /// check is its whole gate. `Unname` moves nodes (each run returns to its home)
    /// and is previewed by core's read-only `preview_unname`.
    var changesExtent: Bool { self != .rename }

    /// How this verb's Preview is produced, which is what the pane's Preview button
    /// is gated on.
    enum PreviewSource: Equatable {
        /// `preview_carve` (for `Name`) or `preview_move` (for `Move`).
        case carve
        /// `preview_unname` for the topic being dissolved.
        case ownership
        /// Nothing to preview: RFC 001 §3.3 says a rename cannot alter extent.
        case none
    }

    var previewSource: PreviewSource {
        switch self {
        case .name, .move: .carve
        case .unname: .ownership
        case .rename: .none
        }
    }

    /// The `FfiNamingOp` this verb becomes, or `nil` when the pane has not got
    /// enough input yet (no slug typed, no destination chosen, no topic id).
    ///
    /// `minted` is the UUIDv7 id for `Name`: RFC 001 §3.6 says the actor chooses
    /// it, and core refuses anything that is not v7 as an input error.
    func op(topic: Data, tops: [Data], slug: String, destination: Data?, minted: Data?) -> FfiNamingOp? {
        switch self {
        case .name:
            guard !slug.isEmpty, !tops.isEmpty, let minted else { return nil }
            return .name(topic: minted, tops: tops, slug: slug)
        case .move:
            guard let destination, !tops.isEmpty else { return nil }
            return .move(tops: tops, destination: destination)
        case .rename:
            guard !slug.isEmpty else { return nil }
            return .rename(topic: topic, slug: slug)
        case .unname:
            return .unname(topic: topic)
        }
    }
}

/// Live slug validation, before the round trip.
///
/// RFC 001 §3.5's `DuplicateSlug` must be caught while the field is still being
/// typed (ui-direction §4, "New topic (live slug validation)"), not after a
/// commit attempt. Core compares slugs byte-exactly (§3.5; OQ-DAG-6 stays open),
/// so this compares exactly that way too: normalising here would let a slug
/// through that core then refuses.
enum SlugCheck: Equatable {
    case empty
    case ok
    case duplicate(String)

    /// `existing` is every topic slug in the Space, as core reported them.
    ///
    /// `ignoring` is the topic being renamed: a rename that keeps its own slug
    /// is not a duplicate of itself, and core agrees — its check excludes the
    /// subject.
    static func check(_ slug: String, existing: [String], ignoring own: String? = nil) -> SlugCheck {
        if slug.isEmpty { return .empty }
        let others = own.map { current in existing.filter { $0 != current } } ?? existing
        if others.contains(slug) { return .duplicate(slug) }
        return .ok
    }

    /// The sentence beside the field, or `nil` when there is nothing to say.
    var message: String? {
        switch self {
        case .empty, .ok: nil
        case let .duplicate(slug):
            "Another topic already uses “\(slug)”. Names have to match exactly."
        }
    }

    /// Whether the field may be sent.
    var isUsable: Bool { self == .ok }
}

/// A dissolve (RFC 001 §3.3 `Unname`) preview, directly from core's read-only
/// `preview_unname` evaluation: which nodes leave the topic and which topics
/// core's move ledger returns them to (#134 finding 2).
struct DissolvePreview: Equatable {
    let topic: Data
    let slug: String
    /// The nodes that leave, from core's `preview_unname`.
    let members: [Data]
    /// Destination topic ids receiving those nodes.
    let destinations: [Data]
    /// Destination topic slugs, sorted, for human-readable display.
    let destinationSlugs: [String]
    /// Exact destination Preview promised for every leaving node (#134-5), so
    /// the commit expectation requires the live dissolve to land each node
    /// where Preview showed.
    let homes: [Data: Data]

    init(
        topic: Data, slug: String, members: [Data],
        destinations: [Data] = [], destinationSlugs: [String] = [],
        homes: [Data: Data] = [:]
    ) {
        self.topic = topic
        self.slug = slug
        self.members = members
        self.destinations = destinations
        self.destinationSlugs = destinationSlugs
        self.homes = homes
    }
}

/// The exact inputs a Preview was requested for (#134-4/#134-5).
///
/// Captured before the first `await`, compared after every await, and recorded
/// onto the flow together — so a response for inputs the person has since
/// changed is discarded instead of being recorded as though it described the
/// new state.
struct CarveRequest: Equatable {
    let room: Data
    let verb: NamingVerb
    let tops: [Data]
    let slug: String
    let destination: Data?
    let basis: RoomGraphBasis
}

/// Preview-before-Approve, as state rather than as view order.
///
/// ui-direction §3 is unambiguous: "Preview must be equal or primary ahead of
/// Approve", and issue #13's acceptance criterion is that the Approve control is
/// **unreachable** before a Preview has rendered. Making it a rule of the model —
/// `canCommit` is false unless an answer exists for exactly the current
/// selection, slug, destination, verb, room, and graph revision — means a view
/// cannot accidentally offer it, and a sabotage that removes the gate fails a
/// test rather than shipping (#134 findings 4 & 5).
struct CarveFlow: Equatable {
    var verb: NamingVerb = .name {
        didSet { if verb != oldValue { invalidate() } }
    }
    /// The slug being typed for `Name` / `Rename`.
    var slug = "" {
        didSet { if slug != oldValue { invalidate() } }
    }
    /// The destination for `Move`.
    var destination: Data? {
        didSet { if destination != oldValue { invalidate() } }
    }
    /// The topic `Rename` / `Unname` acts on, filled from the run's home or from
    /// a `WholeTopic` / `TopLevelTopic` refusal's topic. Never used as the origin
    /// of a `Name` or `Move` (#134 finding 6).
    var topic: Data? {
        didSet { if topic != oldValue { invalidate() } }
    }

    /// The last answer core gave for a preview, or `nil` before one.
    private(set) var answer: CarvePreviewAnswer?
    /// The exact tops the answer described.
    private(set) var previewedTops: [Data]?
    /// The slug the answer described, so a previewed carve cannot be committed
    /// under a different name.
    private(set) var previewedSlug: String?
    private(set) var previewedDestination: Data?
    /// The verb the answer described: a preview of `Name` must not unlock
    /// `Move`.
    private(set) var previewedVerb: NamingVerb?
    /// The room the preview was computed in (#134 finding 4).
    private(set) var previewedRoom: Data?
    /// The room graph + partition snapshot the preview was computed against
    /// (#134 finding 4).
    private(set) var previewedBasis: RoomGraphBasis?
    /// The dissolve preview, for `Unname`, bound to its topic, room and basis.
    private(set) var dissolve: DissolvePreview?

    /// Records a carve or move preview, binding it to the inputs, room, and
    /// graph revision it was computed for.
    ///
    /// The request is passed in whole (`CarveRequest`) rather than read from
    /// `self`: the answer must describe the inputs the async call *started*
    /// with, not whatever the person has since typed (#134-4).
    mutating func record(
        _ answer: CarvePreviewAnswer, request: CarveRequest
    ) {
        self.answer = answer
        previewedTops = request.tops
        previewedSlug = request.slug
        previewedDestination = request.destination
        previewedVerb = request.verb
        previewedRoom = request.room
        previewedBasis = request.basis
        dissolve = nil
    }

    /// Records a carve or move preview for the flow's current state. Kept for
    /// the pure-value tests that have no async request to race.
    mutating func record(
        _ answer: CarvePreviewAnswer, tops: [Data],
        room: Data? = nil, basis: RoomGraphBasis? = nil
    ) {
        self.answer = answer
        previewedTops = tops
        previewedSlug = slug
        previewedDestination = destination
        previewedVerb = verb
        previewedRoom = room
        previewedBasis = basis
        dissolve = nil
    }

    /// Records a dissolve preview. It sets `topic` itself, so binding it cannot
    /// go stale on the assignment that made it true.
    mutating func record(
        _ dissolve: DissolvePreview, room: Data? = nil, basis: RoomGraphBasis? = nil
    ) {
        topic = dissolve.topic
        self.dissolve = dissolve
        answer = nil
        previewedTops = nil
        previewedSlug = nil
        previewedDestination = nil
        previewedVerb = .unname
        previewedRoom = room
        previewedBasis = basis
    }

    /// Records a dissolve refusal (such as `TopLevelTopic` from core's
    /// `preview_unname`) without fabricating a `DissolvePreview` (#134 finding 2).
    mutating func recordDissolveRefusal(
        _ refusal: FfiRefusal, topic: Data, room: Data? = nil, basis: RoomGraphBasis? = nil
    ) {
        self.topic = topic
        dissolve = nil
        answer = .refused(refusal)
        previewedTops = nil
        previewedSlug = nil
        previewedDestination = nil
        previewedVerb = .unname
        previewedRoom = room
        previewedBasis = basis
    }

    /// Drops only a refusal answer, leaving non-refusal state intact (M1).
    mutating func clearRefusal() {
        if case .refused = answer {
            answer = nil
        }
    }

    /// Drops the answer. Called whenever an input it described changes.
    mutating func invalidate() {
        answer = nil
        previewedTops = nil
        previewedSlug = nil
        previewedDestination = nil
        previewedVerb = nil
        previewedRoom = nil
        previewedBasis = nil
        dissolve = nil
    }

    /// The plan core would apply, or `nil` when the preview refused or has not
    /// run. Commit reads *this*, never a re-derived node set.
    var plan: CarvePlan? {
        guard case let .plan(plan) = answer else { return nil }
        return plan
    }

    /// A refusal to show inline, when the preview answered with one.
    var refusal: FfiRefusal? {
        guard case let .refused(refusal) = answer else { return nil }
        return refusal
    }

    /// Whether the answer still describes the current inputs, room, and graph
    /// revision (#134 finding 4).
    func isStale(
        for tops: [Data], room: Data? = nil, basis: RoomGraphBasis? = nil
    ) -> Bool {
        guard answer != nil else { return false }
        if previewedTops != tops || previewedSlug != slug
            || previewedDestination != destination || previewedVerb != verb {
            return true
        }
        if let previewedRoom, previewedRoom != room { return true }
        if let previewedBasis, previewedBasis != basis { return true }
        return false
    }

    /// Whether a recorded dissolve preview has gone stale (#134 finding 4).
    func isDissolveStale(
        for topic: Data, room: Data? = nil, basis: RoomGraphBasis? = nil
    ) -> Bool {
        guard let dissolve else { return false }
        if dissolve.topic != topic || previewedVerb != .unname { return true }
        if let previewedRoom, previewedRoom != room { return true }
        if let previewedBasis, previewedBasis != basis { return true }
        return false
    }

    /// The one gate for `Name` / `Move`: a commit is reachable only with a `Plan`
    /// that matches the current selection, slug, destination, room, and graph
    /// revision, that the current verb permits, and whose required verb inputs
    /// are present and valid (#134 findings 4 & 5).
    func canCommit(
        for tops: [Data], room: Data? = nil, basis: RoomGraphBasis? = nil,
        slugCheck: SlugCheck? = nil, availableDestinations: Set<Data>? = nil
    ) -> Bool {
        guard let plan, !isStale(for: tops, room: room, basis: basis) else { return false }
        guard plan.permits(verb) else { return false }
        switch verb {
        case .name:
            guard !slug.isEmpty else { return false }
            if let slugCheck { return slugCheck.isUsable }
            return true
        case .move:
            guard let dest = destination, dest != plan.home else { return false }
            // #134-4/#134-5: the plan must be for *this* destination, not just
            // any destination — a response for X must never unlock a commit to Y.
            guard plan.destination == dest else { return false }
            if let availableDestinations { return availableDestinations.contains(dest) }
            return true
        case .rename, .unname:
            return false
        }
    }

    /// The gate for `Unname`: a non-stale dissolve preview for exactly this
    /// topic, room, and graph revision (#134 findings 2 & 4).
    func canDissolve(
        _ topic: Data, room: Data? = nil, basis: RoomGraphBasis? = nil
    ) -> Bool {
        previewedVerb == .unname
            && dissolve?.topic == topic
            && !isDissolveStale(for: topic, room: room, basis: basis)
            && !(dissolve?.members.isEmpty ?? true)
    }

    /// The gate for `Rename`: no preview (RFC 001 §3.3 — a rename cannot alter
    /// extent), only a usable slug. The caller checks it against the Space's
    /// real slugs, excluding the topic being renamed.
    func canRename(_ check: SlugCheck) -> Bool {
        check.isUsable && (previewedVerb == nil || previewedVerb == .rename)
    }
}

/// What a committed naming operation changed, as a departure the stream can
/// point at (ui-direction §4: "N messages moved to #slug · Show here · Undo").
///
/// Everything here is measured, not assumed: the count comes from comparing
/// core's `nodeHomes` before and after, and the slugs from core's topic list. A
/// stub that repeated the preview's node count would lie the moment the run
/// changed between preview and commit.
struct DepartureStub: Identifiable, Equatable {
    enum Kind: String, Equatable {
        /// `Name`: a run left this topic for a new one.
        case named
        /// `Move`: a run left this topic for an existing one.
        case moved
        /// `Rename`: nothing moved; the topic's name did.
        case renamed
        /// `Unname`: a topic's runs went back where they came from.
        case dissolved
    }

    /// The Space this stub belongs to, so it is never drawn in another room.
    let room: Data
    /// The topic the action concerned.
    let id: Data
    let kind: Kind
    /// Nodes whose home changed. `0` for a rename, which moves nothing.
    let count: Int
    /// The slug the action produced, when it has one.
    let slug: String?
    /// Where nodes went, by slug, from core's topic list.
    let destinations: [String]
    /// The inverse operation, when this build can really perform one.
    let undo: UndoPlan?

    /// `3 messages moved to #tangent`, `#tangent renamed`,
    /// `2 messages returned to #general`.
    var summary: String {
        switch kind {
        case .renamed:
            return "#\(slug ?? "topic") renamed"
        case .named, .moved:
            let what = count == 1 ? "1 message" : "\(count) messages"
            guard let slug else { return what + " moved" }
            return "\(what) moved to #\(slug)"
        case .dissolved:
            let what = count == 1 ? "1 message" : "\(count) messages"
            guard !destinations.isEmpty else { return "\(what) went back to their topics" }
            let where_ = destinations.map { "#\($0)" }.joined(separator: ", ")
            return "\(what) returned to \(where_)"
        }
    }

    /// The second line: what Undo would do, or `nil` when no Undo is offered.
    var undoNote: String? {
        undo?.title
    }
}

/// One run that left a dissolved topic, captured so Undo can verify each run's
/// home and exact membership before restoring the topic (#134 finding 10).
///
/// The restoration request itself is no longer assembled in Swift: core
/// captures it from the live state at the commit that removes the topic
/// (`FfiNamingOutcome.applied.removedTopic`), so slug, lens, `original_origin`,
/// `origins`, `merge_homes` and `move_ledger` provenance all come from the
/// engine rather than a reconstruction here.
struct DissolveRunPlan: Equatable {
    /// Topic this run returned to when the carved topic was dissolved.
    let destination: Data
    /// Minimal run root(s) in `destination` that re-carve this run.
    let tops: [Data]
    /// Exact topology nodes that belonged to this run before dissolve.
    let expectedNodes: [Data]
}

/// How to reverse a committed naming operation (ui-direction §4, "Reversible
/// provenance").
///
/// Every verb carries a verified inverse:
/// - `Name` → `Unname` of the created topic.
/// - `Move` (source survived) → `Move` back to the source topic.
/// - `Move` (emptied carved source deleted) → verified restoration of that
///   exact topic, using the `FfiRestoreRequest` core captured when the
///   consuming op ran (#134 #7).
/// - `Rename` → `Rename` back to the previous slug.
/// - `Unname` → verified restoration from the `FfiRestoreRequest` core
///   captured when the dissolve ran (#134 #10).
enum UndoPlan: Equatable {
    case unname(topic: Data)
    case move(tops: [Data], destination: Data)
    case restore(removed: FfiRestoreRequest, slug: String)
    case rename(topic: Data, slug: String)

    var title: String {
        switch self {
        case .unname: "Undo dissolves the new topic"
        case .move: "Undo moves the run back"
        case let .restore(_, slug): "Undo restores #\(slug)"
        case .rename: "Undo restores the old name"
        }
    }
}
