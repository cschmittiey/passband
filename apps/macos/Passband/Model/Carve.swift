import Foundation

/// One selectable run of messages, as the carve flow's selection mode (`S`)
/// builds it.
///
/// A selection is a list of row ids, but it is not a set of arbitrary rows:
/// RFC 001 §3.4 carves a *run*, so the app's job is to let a person say "this
/// message and everything below it in this topic" and never to decide the
/// closure itself. The closure comes from `passband-core`'s carve solver
/// (AGENTS.md rule 2 — the app owns no DAG logic), which is why
/// `AppModel.select` is `async` and can refuse.
struct CarveSelection: Equatable {
    /// The ids in the order they were selected, so `⇧`-click ranges read
    /// naturally and the first one is the run's starting point.
    private(set) var ids: [Data] = []
    /// The topic the run lives in, as core reported it. `nil` until a closure
    /// has been resolved, because a bare row id does not say where it lives.
    private(set) var home: Data?
    /// Set when the last closure request came back refused. The refusal is kept
    /// so the inspector can attach it inline instead of silently ignoring the
    /// click (ui-direction §3.5).
    private(set) var refusal: FfiRefusal?

    var isEmpty: Bool { ids.isEmpty }
    var count: Int { ids.count }

    func contains(_ id: Data) -> Bool { ids.contains(id) }

    /// Replaces the selection with an already-resolved closure.
    mutating func replace(with ids: [Data], home: Data?) {
        self.ids = ids
        self.home = home
        refusal = nil
    }
    /// Adds or removes one row without recomputing a closure: used by `⇧`-click
    /// ranges, where the added rows are the *tops* and core resolves the closure
    /// over the whole resulting set afterwards.
    mutating func toggle(_ id: Data) {
        if let index = ids.firstIndex(where: { $0 == id }) {
            ids.remove(at: index)
        } else {
            ids.append(id)
        }
    }

    mutating func clear() {
        ids = []
        home = nil
        refusal = nil
    }

    /// Remembers a refusal without dropping the selection, so the pane can
    /// attach the reason to the rows the person is still looking at.
    mutating func note(_ refusal: FfiRefusal) {
        self.refusal = refusal
    }
}

/// Whether the carve flow can run at all in this build, and if not, why.
///
/// This is the honest half of a missing capability. `FfiNamingOp` has no
/// `CreateTopic` variant, and a client derives Layer 2 exclusively from replayed
/// naming ops, so a fresh store has **no topics whatsoever**: `preview_carve`
/// answers `UnknownNode` for every top, and no carve can ever produce a plan.
/// Measured, not assumed — see the note on `StructurePane`.
///
/// The app therefore offers the verbs with the reason rather than a button that
/// does nothing (the same rule the Command Deck already follows), and flips to
/// available the day core exposes `CreateTopic`.
enum CarveFlowAvailability {
    /// One sentence naming the system that actually lacks the piece.
    static let missing =
        "A carve needs a named topic to start from, and a client database has none: the FFI "
        + "exposes Name/Move/Rename/Unname but no CreateTopic, and Layer 2 is derived only from "
        + "replayed naming ops. Until core exposes it, preview_carve answers UnknownNode for every "
        + "selection, so this pane cannot preview or commit a carve."

    /// Whether core's FFI can open a topic. Hard-coded until the variant exists;
    /// keeping it a named constant means the pane, the deck and the tests all
    /// flip together.
    static let canOpenTopic = false

    static var isAvailable: Bool { canOpenTopic }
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

    /// Whether this verb needs a selection (`Name`, `Move`) or acts on a topic
    /// (`Rename`, `Unname`).
    var needsSelection: Bool {
        switch self {
        case .name, .move: true
        case .rename, .unname: false
        }
    }

    /// The `FfiNamingOp` this verb becomes, or `nil` when the pane has not got
    /// enough input yet (no slug typed, no destination chosen).
    func op(topic: Data, tops: [Data], slug: String, destination: Data?) -> FfiNamingOp? {
        switch self {
        case .name:
            guard !slug.isEmpty else { return nil }
            return .name(topic: topic, tops: tops, slug: slug)
        case .move:
            guard let destination else { return nil }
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
    static func check(_ slug: String, existing: [String]) -> SlugCheck {
        if slug.isEmpty { return .empty }
        if existing.contains(slug) { return .duplicate(slug) }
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

/// Preview-before-Approve, as state rather than as view order.
///
/// ui-direction §3 is unambiguous: "Preview must be equal or primary ahead of
/// Approve", and issue #13's acceptance criterion is that the Approve control is
/// **unreachable** before a Preview has rendered. Making that a rule of the
/// model — `canCommit` is false unless a `Plan` exists for exactly the current
/// selection and slug — means a view cannot accidentally offer it, and a
/// sabotage that removes the gate fails a test rather than shipping.
///
/// A plan also goes **stale**: if the selection or slug changes after the
/// preview, it no longer describes what would be committed (ui-direction §3
/// "plan_digest staleness"), so `canCommit` goes false and `isStale` says why.
struct CarveFlow: Equatable {
    var verb: NamingVerb = .name
    /// The slug being typed for `Name` / `Rename`.
    var slug = "" {
        didSet { if slug != oldValue { invalidate() } }
    }
    /// The destination for `Move`.
    var destination: Data? {
        didSet { if destination != oldValue { invalidate() } }
    }
    /// The preview core returned, or `nil` before any.
    private(set) var preview: FfiCarvePreview?
    /// The exact tops the preview described.
    private(set) var previewedTops: [Data]?
    /// The slug the preview described, so a previewed rename cannot be committed
    /// under a different name.
    private(set) var previewedSlug: String?

    /// Records a preview, binding it to the inputs it was computed for.
    mutating func record(_ preview: FfiCarvePreview, tops: [Data]) {
        self.preview = preview
        previewedTops = tops
        previewedSlug = slug
    }

    /// Drops the plan. Called whenever an input it described changes.
    mutating func invalidate() {
        preview = nil
        previewedTops = nil
        previewedSlug = nil
    }

    /// The plan core would apply, or `nil` when the preview refused or has not
    /// run. Commit reads *this*, never a re-derived node set.
    var plan: FfiCarvePreview? {
        guard case .plan = preview else { return nil }
        return preview
    }

    /// A refusal to show inline, when the preview answered with one.
    var refusal: FfiRefusal? {
        guard case let .refused(refusal) = preview else { return nil }
        return refusal
    }

    /// Whether the plan still describes the current inputs.
    ///
    /// This is the single definition of "the preview matches what would be
    /// committed": a different selection, a different slug, or no preview at all.
    func isStale(for tops: [Data]) -> Bool {
        guard preview != nil else { return false }
        return previewedTops != tops || previewedSlug != slug
    }

    /// The one gate: a commit is reachable only with a `Plan` that matches the
    /// current selection and slug. No preview, a refusal and a stale plan are
    /// all unreachable — exactly what the acceptance criterion asks for.
    ///
    /// It reads `isStale` rather than repeating the top comparison, so the rule
    /// that a plan must describe its inputs has one definition.
    func canCommit(for tops: [Data]) -> Bool {
        plan != nil && !isStale(for: tops)
    }
}
