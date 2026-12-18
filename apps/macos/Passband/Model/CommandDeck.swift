import Foundation

/// A verb in the Command Deck.
///
/// ui-direction §2 fixes these four names and asks that they line up with what
/// an agent can do, so a person and an agent share a vocabulary. How close that
/// is today, per RFC 005 §5's MCP tool list: `carve` is `preview_carve`,
/// `propose` is `submit_proposal`, and `move`/`crystallize` have no MCP tool
/// yet — that gap belongs to `passband-mcp`, not this deck. Each verb is a DAG
/// transformation `passband-core` owns; the app never solves one itself
/// (AGENTS.md rule 2).
enum DeckVerb: String, CaseIterable, Identifiable {
    case carve
    case move
    case crystallize
    case propose

    var id: String { rawValue }

    /// What the verb does, in the words the rest of the app uses.
    var summary: String {
        switch self {
        case .carve: "Start a new topic from a run of messages, after Preview."
        case .move: "Move a run of messages into an existing topic."
        case .crystallize: "Turn a run into an immutable Board post with citations."
        case .propose: "Ask for a change instead of making it, when you lack the capability."
        }
    }

    /// What is still missing, or `nil` when the deck can really run the verb.
    ///
    /// Never a fake action: a verb with a reason here does nothing when chosen.
    /// Each reason has to name the system that actually lacks the piece, not
    /// whichever gap is convenient — claiming core cannot carve would be as
    /// dishonest as offering a carve that does nothing.
    ///
    /// `carve` and `move` are available now. They were blocked first on this app's
    /// missing Structure pane, then on core's missing `CreateTopic`; both exist, and
    /// the Structure inspector runs the flow, so the verbs point at it instead of
    /// naming a gap that is closed.
    ///
    /// `crystallize` is available as of M1-13d: it opens the Duplex split from the
    /// selected run. The pane is the draft; publishing a board post is still not
    /// possible, and the pane says so rather than this verb pretending otherwise —
    /// a verb's availability is about whether choosing it does something real.
    ///
    /// `propose` stays unavailable: authoring a proposal needs a `Proposal`
    /// enqueue the app does not have, so choosing it could not do anything.
    /// Every remaining reason is written for a person — the call names and issue
    /// numbers live in `apps/macos/README.md` (ui-review-checklist rule 6).
    var missing: String? {
        switch self {
        case .carve, .move, .crystallize:
            nil
        case .propose:
            GovernanceGap.authoringUnavailable.message
        }
    }

    var isAvailable: Bool { missing == nil }
}

/// One selectable line in the deck.
struct CommandItem: Identifiable, Equatable {
    enum Kind: Equatable {
        case room(Data)
        case message(room: Data, node: Data)
        case verb(DeckVerb)
    }

    let kind: Kind
    let title: String
    let detail: String
    /// `false` for a verb the app cannot run; `detail` then holds the reason.
    let isAvailable: Bool

    var id: String {
        switch kind {
        case let .room(id): "room:\(id.hex)"
        case let .message(room, node): "message:\(room.hex):\(node.hex)"
        case let .verb(verb): "verb:\(verb.rawValue)"
        }
    }
}

/// The `⌘K` Command Deck's state: a query, the items it matches, and which one
/// is highlighted. Pure and testable; the view only draws it.
struct CommandDeck: Equatable {
    /// Typing narrows the list, so the highlight returns to the top; otherwise
    /// it can point past the end and Return would silently do nothing.
    var query = "" {
        didSet { if query != oldValue { highlighted = 0 } }
    }

    var highlighted = 0

    /// Rooms matching the query, then verbs matching it. A query that starts
    /// with a verb name narrows to the verb's own arguments, which are not
    /// accepted yet, so the verb shows as unavailable with its reason.
    func items(rooms: [Room], unread: (Data) -> Int) -> [CommandItem] {
        let needle = query.trimmingCharacters(in: .whitespaces).lowercased()
        var out: [CommandItem] = []
        for room in rooms where matches(needle, room.name) {
            let new = unread(room.id)
            out.append(
                CommandItem(
                    kind: .room(room.id),
                    title: room.name,
                    detail: new > 0 ? "\(new) new" : room.section.rawValue,
                    isAvailable: true
                )
            )
        }
        for verb in DeckVerb.allCases where matches(needle, verb.rawValue) {
            out.append(
                CommandItem(
                    kind: .verb(verb),
                    title: verb.rawValue,
                    detail: verb.missing ?? verb.summary,
                    isAvailable: verb.isAvailable
                )
            )
        }
        return out
    }

    /// Prefix match on the name, so typing `des` finds design-review and `car`
    /// finds carve; an empty query matches everything.
    private func matches(_ needle: String, _ haystack: String) -> Bool {
        needle.isEmpty || haystack.lowercased().hasPrefix(needle)
    }

    mutating func move(by offset: Int, count: Int) {
        guard count > 0 else {
            highlighted = 0
            return
        }
        highlighted = min(max(highlighted + offset, 0), count - 1)
    }

    /// What the deck should highlight for a list of `count` items, clamped so
    /// a stale index can never swallow Return.
    func clampedHighlight(count: Int) -> Int {
        guard count > 0 else { return 0 }
        return min(max(highlighted, 0), count - 1)
    }

    mutating func reset() {
        query = ""
        highlighted = 0
    }
}
