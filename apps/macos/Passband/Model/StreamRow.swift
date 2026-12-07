import Foundation

/// Where a room sits in the left rail (DESIGN.md "Layout" 1).
enum RailSection: String, CaseIterable {
    case pinned = "Pinned"
    case direct = "Direct messages"
    case personal = "Personal"
    case discover = "Discover"
}

/// One entry in the user's tuned working set.
struct Room: Identifiable, Hashable {
    let id: Data
    let name: String
    let section: RailSection
    /// `nil` for surfaces that are not a Space (Reader / Discover).
    let visibility: FfiVisibility?
    let symbol: String

    /// Whether this build can open the room's stream. E2EE Spaces need the
    /// MLS path in core, which the FFI does not expose yet (M1-13e).
    var hasStream: Bool {
        guard let visibility else { return false }
        return visibility != .e2eePrivate
    }
}

/// Honest delivery states (ui-direction §3.2, DESIGN.md "Do's").
///
/// `Mirrored` (seen again through a Hub read) needs a field `FfiEntry` still
/// does not carry (#92 item 10), so the ladder here stops at "hub accepted".
enum DeliveryState: Equatable {
    /// The app is handing this row to the hub right now.
    case sending
    /// Signed and queued on this device; not yet offered to a hub.
    case inOutbox
    /// A submission failed; core keeps the signed bytes and retries them.
    case retrying(attempts: UInt32)
    /// The hub refused it. #97 made `FfiStatus::Refused` carry a decoded
    /// `FfiRefusal`, so the reason can be shown inline; this build still
    /// renders it as a plain refused row until the carve flow (M1-13c) needs
    /// the per-code recovery.
    case refused
    /// Stored by the hub.
    case hubAccepted

    init(status: FfiStatus, sending: Bool) {
        switch status {
        case .confirmed:
            self = .hubAccepted
        case let .pending(attempts):
            if sending {
                self = .sending
            } else if attempts == 0 {
                self = .inOutbox
            } else {
                self = .retrying(attempts: attempts)
            }
        case .refused:
            self = .refused
        }
    }

    var label: String {
        switch self {
        case .sending: "Sending…"
        case .inOutbox: "In outbox"
        case let .retrying(attempts): attempts == 1 ? "Failed · retrying" : "Failed · retrying (\(attempts))"
        case .refused: "Refused by hub"
        case .hubAccepted: "Hub accepted"
        }
    }

    /// Calm by default: a settled row shows no delivery chrome.
    var isSettled: Bool { self == .hubAccepted }
}

/// One renderable row of a stream, derived from core's `FfiEntry`.
struct StreamRow: Identifiable, Equatable {
    enum Presentation: Equatable {
        /// A message or post with a readable body.
        case message
        /// A room lifecycle event, compacted but never inert (REQ-DAG-14,
        /// RFC 001 §2.3). Kind-agnostic: anything with `kind == 10`.
        case systemEvent
        /// The node is here (id, author, signature) but core returned no
        /// text. `FfiEntry.payloadPresent` reports whether a body is stored,
        /// so this build no longer confuses a purged payload (`REQ-DAG-12`)
        /// with an empty or unrenderable one — it just does not render the
        /// difference yet, which is M1-13c.
        case bodyUnavailable
    }

    let id: Data
    let author: Data
    let authorName: String
    let isMine: Bool
    let authoredAt: Date
    let kind: UInt16
    let text: String?
    let presentation: Presentation
    let delivery: DeliveryState

    /// `NodeKind::SystemEvent` (RFC 001 §2.3, REQ-DAG-14).
    static let systemEventKind: UInt16 = 10

    init(entry: FfiEntry, people: PeopleDirectory, sending: Bool) {
        id = entry.nodeId
        author = entry.author
        authorName = people.name(of: entry.author)
        isMine = entry.author == people.me
        authoredAt = Date(timeIntervalSince1970: TimeInterval(entry.authoredAtMs) / 1000)
        kind = entry.kind
        text = entry.text
        if entry.kind == Self.systemEventKind {
            presentation = .systemEvent
        } else if entry.text == nil {
            presentation = .bodyUnavailable
        } else {
            presentation = .message
        }
        delivery = DeliveryState(status: entry.status, sending: sending)
    }

    /// Every node in a room can be replied to. System events included:
    /// they are ordinary Layer 1 nodes with a `NodeId` (ui-direction §1.1).
    var isReplyable: Bool { true }

    /// A short excerpt for reply chips and accessibility.
    var excerpt: String {
        switch presentation {
        case .message:
            let flat = (text ?? "").replacingOccurrences(of: "\n", with: " ")
            return flat.count > 80 ? String(flat.prefix(79)) + "…" : flat
        case .systemEvent:
            return text ?? "System event"
        case .bodyUnavailable:
            return "Body unavailable"
        }
    }

    /// Display name of a `NodeKind` discriminant (RFC 001 §2.2).
    var kindName: String {
        switch kind {
        case 0: "Message"
        case 1: "Post"
        case 2: "Edit"
        case 3: "Redact"
        case 4: "Reaction"
        case 5: "Proposal"
        case 6: "Governance"
        case 7: "Crystallize"
        case 8: "Proposal decision"
        case 9: "Vote"
        case Self.systemEventKind: "System event"
        default: "Kind \(kind)"
        }
    }
}

/// A parent the next message will reply to.
struct ReplyTarget: Identifiable, Equatable {
    let id: Data
    let authorName: String
    let excerpt: String

    init(row: StreamRow) {
        id = row.id
        authorName = row.authorName
        excerpt = row.excerpt
    }
}

/// The parents of the message being composed.
///
/// A plain Reply replaces the set; an Option-click Reply adds or removes one
/// parent, building a multi-parent (merge) reply (ui-direction §4).
struct ReplySet: Equatable {
    /// `passband_proto::MAX_PARENTS` (RFC 001 §2.5 rule 1), and core now
    /// exports it as `max_parents()` — the composer still holds its own copy so
    /// a keypress cannot depend on a blocking FFI call. Core also refuses an
    /// over-limit draft before it is signed (#94), so this is the first of two
    /// guards, not the only one.
    static let maxParents = 16

    private(set) var targets: [ReplyTarget] = []

    var isEmpty: Bool { targets.isEmpty }
    var parentIDs: [Data] { targets.map(\.id) }
    var isMerge: Bool { targets.count > 1 }
    var isFull: Bool { targets.count >= Self.maxParents }

    mutating func reply(to row: StreamRow, adding: Bool) {
        let target = ReplyTarget(row: row)
        guard adding else {
            targets = [target]
            return
        }
        if let index = targets.firstIndex(where: { $0.id == row.id }) {
            targets.remove(at: index)
        } else if !isFull {
            targets.append(target)
        }
    }

    mutating func remove(_ id: Data) {
        targets.removeAll { $0.id == id }
    }

    mutating func clear() {
        targets = []
    }
}
