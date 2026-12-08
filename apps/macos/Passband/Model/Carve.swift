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
    /// Set when the last closure request came back refused, so the pane can
    /// attach the reason to the rows instead of ignoring the click (ui-direction
    /// §3.5: a typed refusal, never a toast).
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

    /// Remembers a refusal without dropping the tops, so the pane can attach the
    /// reason to the rows the person is still looking at.
    mutating func note(_ refusal: FfiRefusal) {
        self.refusal = refusal
        members = []
        home = nil
    }
}

/// A carve preview, in the app's own terms.
///
/// Deliberately not `FfiCarvePreview`: `Move` is allowed to relocate a whole topic
/// where `Name` is refused (`WholeTopic`), so the plan carries the two facts the
/// pane needs — the node set and whether it is the entire topic — instead of a
/// wire enum whose variants mean different things per verb.
struct CarvePlan: Equatable {
    /// The topic the run lives in, as core reported it.
    let home: Data
    /// Every node that travels, in core's stable id order.
    let nodes: [Data]
    /// The run's root, when core named one. `nil` for a `Move` preview built from
    /// the containment closure, which names the set but not a single root.
    let runRoot: Data?
    /// Whether the run is everything the topic owns. RFC 001 §3.3 refuses that for
    /// `Name` (`WholeTopic`, so the client offers `Rename`); `Move` may take it,
    /// because relocating a whole carved topic is legal.
    let wholeTopic: Bool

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

    /// What the verb does, in RFC 001 §3.3's terms.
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
    /// but cannot be previewed by `preview_carve`, so its preview comes from core's
    /// ownership pass — see `DissolvePreview`.
    var changesExtent: Bool { self != .rename }

    /// How this verb's Preview is produced, which is what the pane's Preview button
    /// is gated on.
    enum PreviewSource: Equatable {
        /// `preview_carve` over the selected run.
        case carve
        /// `nodeHomes` for the topic being dissolved.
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
            "Another topic already uses “\(slug)”. RFC 001 §3.5 compares slugs exactly."
        }
    }

    /// Whether the field may be sent.
    var isUsable: Bool { self == .ok }
}

/// A dissolve (RFC 001 §3.3 `Unname`) preview: which nodes leave the topic.
///
/// `preview_carve` cannot describe an `Unname` — it takes tops and answers about
/// a carve — and core has no separate preview for one. What core *can* answer is
/// which nodes a topic owns (`nodeHomes`), so the pane shows exactly that and
/// says in words that the destinations are core's decision: each run goes back
/// where it came from, from the signed move ledger. Naming a destination here
/// would be inventing Layer 2 semantics, which the app is not allowed to do
/// (AGENTS.md rule 1).
struct DissolvePreview: Equatable {
    let topic: Data
    let slug: String
    /// The nodes that leave, from core's ownership pass.
    let members: [Data]
}

/// Preview-before-Approve, as state rather than as view order.
///
/// ui-direction §3 is unambiguous: "Preview must be equal or primary ahead of
/// Approve", and issue #13's acceptance criterion is that the Approve control is
/// **unreachable** before a Preview has rendered. Making it a rule of the model —
/// `canCommit` is false unless an answer exists for exactly the current
/// selection, slug, destination and verb — means a view cannot accidentally
/// offer it, and a sabotage that removes the gate fails a test rather than
/// shipping.
///
/// An answer also goes **stale**: if any input changes after the preview, it no
/// longer describes what would be committed (ui-direction §3 "plan_digest
/// staleness"), so `canCommit` goes false.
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
    /// a `WholeTopic` / `TopLevelTopic` refusal's topic.
    var topic: Data? {
        didSet { if topic != oldValue { invalidate() } }
    }

    /// The last answer core gave for a carve preview, or `nil` before one.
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
    /// The dissolve preview, for `Unname`, bound to its topic.
    private(set) var dissolve: DissolvePreview?

    /// Records a carve preview, binding it to the inputs it was computed for.
    mutating func record(_ answer: CarvePreviewAnswer, tops: [Data]) {
        self.answer = answer
        previewedTops = tops
        previewedSlug = slug
        previewedDestination = destination
        previewedVerb = verb
        dissolve = nil
    }

    /// Records a dissolve preview. It sets `topic` itself, so binding it cannot
    /// go stale on the assignment that made it true.
    mutating func record(_ dissolve: DissolvePreview) {
        topic = dissolve.topic
        self.dissolve = dissolve
        answer = nil
        previewedTops = nil
        previewedSlug = nil
        previewedDestination = nil
        previewedVerb = .unname
    }

    /// Drops the answer. Called whenever an input it described changes.
    mutating func invalidate() {
        answer = nil
        previewedTops = nil
        previewedSlug = nil
        previewedDestination = nil
        previewedVerb = nil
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

    /// Whether the answer still describes the current inputs.
    ///
    /// This is the single definition of "the preview matches what would be
    /// committed": a different selection, slug, destination or verb.
    func isStale(for tops: [Data]) -> Bool {
        guard answer != nil else { return false }
        return previewedTops != tops || previewedSlug != slug
            || previewedDestination != destination || previewedVerb != verb
    }

    /// The one gate for `Name` / `Move`: a commit is reachable only with a `Plan`
    /// that matches the current selection, slug and destination, and that the
    /// current verb may apply (a `Name` cannot take a whole topic). No preview, a
    /// refusal and a stale plan are all unreachable — exactly what the acceptance
    /// criterion asks for.
    ///
    /// It reads `isStale` rather than repeating the comparisons, so the rule
    /// that a plan must describe its inputs has one definition.
    func canCommit(for tops: [Data]) -> Bool {
        guard let plan, !isStale(for: tops) else { return false }
        return plan.permits(verb)
    }

    /// The gate for `Unname`: a dissolve preview for exactly this topic. A
    /// dissolve cannot be previewed by `preview_carve`, so its preview is the
    /// member list core's ownership pass reports.
    func canDissolve(_ topic: Data) -> Bool {
        previewedVerb == .unname && dissolve?.topic == topic && !(dissolve?.members.isEmpty ?? true)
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

    /// The second line: what Undo would do, or why it cannot be reversed.
    var undoNote: String? {
        guard let undo else {
            return kind == .dissolved
                ? "A dissolve cannot be undone: its runs went to different topics, and rebuilding it "
                    + "would make a new topic rather than restore this one."
                : nil
        }
        return undo.title
    }
}

/// How to reverse a committed naming operation (ui-direction §4, "Reversible
/// provenance").
///
/// Only inverses that exist are offered. RFC 001 §3.3 makes `Name` reversible by
/// `Unname` and `Move` reversible by a `Move` back (it rejoins by inheritance, so
/// the pair is lossless); `Rename` by a `Rename` back. A dissolved topic has **no**
/// inverse: its runs fanned out to several homes and rebuilding it would need a
/// fresh topic id and one `Name` per run, so the stub says so instead of offering
/// a button that would quietly make a different topic.
enum UndoPlan: Equatable {
    case unname(topic: Data)
    case move(tops: [Data], destination: Data)
    case rename(topic: Data, slug: String)

    var title: String {
        switch self {
        case .unname: "Undo dissolves the new topic"
        case .move: "Undo moves the run back"
        case .rename: "Undo restores the old name"
        }
    }
}
