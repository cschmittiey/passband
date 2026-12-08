import Foundation

// MARK: - Agent badges in the stream (ui-direction §1.4)

/// Whether a name in the stream wears its agent badge inline.
///
/// ui-direction §1.4 splits the rule in two and is explicit about the default:
/// the badge **always** appears on the profile/identity card, and inline badges
/// next to names are opt-in and **off** by default. So this is a display setting,
/// never a property of the row.
enum InlineAgentBadges: String, Codable, CaseIterable, Identifiable {
    case off
    case on

    var id: String { rawValue }

    var title: String {
        switch self {
        case .off: "Off"
        case .on: "On"
        }
    }

    /// What the switch does, including where the badge shows either way.
    var explanation: String {
        switch self {
        case .off:
            "Agent badges appear on a profile, not beside every name in the stream."
        case .on:
            "An agent's name in the stream also carries its badge. Profiles always do."
        }
    }

    var isEnabled: Bool { self == .on }
}

// MARK: - Is a governance action available at all?

/// Why a governance surface cannot run in this build, one state per reason.
///
/// The same shape `DeckVerb.missing` and `RhythmAvailability.reason` already use
/// (ui-review-checklist "reference components"): offer the surface, and name
/// what is missing in a person's words. Three different facts keep proposal
/// authoring, ballots and board publishing closed here, and they are not
/// interchangeable, so they are separate cases rather than one "unavailable".
enum GovernanceGap: Equatable {
    /// Authoring a proposal needs a `Proposal` enqueue, which the core FFI does
    /// not expose at all (RFC 005 §4's payload is out of a shell's reach).
    case authoringUnavailable
    /// Casting a ballot needs a `Vote` enqueue carrying its target, which the
    /// FFI cannot express for a proposal.
    case ballotUnavailable
    /// Publishing a crystallized post needs a `Crystallize` enqueue.
    case crystallizeUnavailable

    /// The person-facing sentence.
    var message: String {
        switch self {
        case .authoringUnavailable: GovernanceAvailability.contentsReason
        case .ballotUnavailable: GovernanceAvailability.ballotReason
        case .crystallizeUnavailable:
            "This build cannot publish a board post yet: there is no way to submit one from here."
        }
    }
}

/// What the app can do with governance right now, in one place.
///
/// Reading, identity and the review surface are real: a proposal row exists, its
/// signer and time are in the envelope, and the card can say exactly why a
/// decision is not open. Authoring is not, and this says so once so the deck, the
/// pane and the README cannot drift.
enum GovernanceSurface {
    /// The gap that stops authoring, ballots and publishing, or `nil` when all
    /// three run. They are all closed in this build.
    static let authoring = GovernanceGap.authoringUnavailable
    static let balloting = GovernanceGap.ballotUnavailable
    static let crystallizingForReal = GovernanceGap.crystallizeUnavailable

    /// The proposal card is built: it renders, explains and gates. This is the
    /// one sentence the Structure pane shows above the first card.
    static let readingIsLive =
        "Proposal cards read what the node already says: who signed it, when, and whether you "
        + "could decide it."
}

// MARK: - The Duplex split (ui-direction §2, §3)

/// The transient split pane a crystallization opens into.
///
/// Two acceptance rules are encoded here rather than in the view:
///
/// 1. **Opens only when invoked.** The only way to get a `.split` is
///    `AppModel.beginDuplex`, which needs a resolved selection; a room never
///    shows one on its own.
/// 2. **Restores the stream unchanged on close.** The session is *separate
///    state*: it is not a `StreamItem`, so it cannot splice, reorder or re-key a
///    row. `closeDuplex` drops it, and `AppModel.streamItems` is the only thing
///    that draws rows — so what was on screen is what comes back. A test proves
///    the row list is identical around a session.
enum DuplexState: Equatable {
    /// Nothing open: the stream occupies the room.
    case closed
    /// A split pane beside the stream. The stream keeps drawing all of its rows.
    case split(DuplexSession)

    /// The session, when one is open *for this room*. A session opened in
    /// another room never draws here.
    func session(for room: Data) -> DuplexSession? {
        guard case let .split(session) = self, session.room == room else { return nil }
        return session
    }

    var isOpen: Bool {
        if case .split = self { return true }
        return false
    }

    /// The session regardless of room, for a caller that has already checked.
    var session: DuplexSession? {
        if case let .split(session) = self { return session }
        return nil
    }
}

/// What the Stream lens draws: its items, plus an optional split pane beside
/// them.
///
/// Deliberately a pair rather than a fifth `StreamItem` case. `streamItems` is
/// the one place rows are spliced (M1-13b/13c's invariant), and a split pane is
/// not part of the row list — it sits beside the stream, so closing it cannot
/// change what the stream held.
struct StreamLayout: Equatable {
    let items: [StreamItem]
    let duplex: DuplexSession?

    init(items: [StreamItem], duplex: DuplexSession?) {
        self.items = items
        self.duplex = duplex
    }

    /// The row ids in order, for the invariant test and for a view that needs to
    /// scroll to one.
    var rowIDs: [Data] {
        items.compactMap { item in
            if case let .row(row) = item { return row.id }
            return nil
        }
    }
}
