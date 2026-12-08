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
    /// The hub refused it, with the reason core decoded (#97).
    ///
    /// The reason is part of the state, not a side channel, so a row cannot be
    /// "refused" without the app knowing why: `FfiStatus::Refused` carries a
    /// typed `FfiRefusal` (RFC 001 §3.5) and a shell has no CBOR codec to
    /// re-derive it from bytes (AGENTS.md rule 2).
    case refused(refusal: FfiRefusal)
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
        case let .refused(refusal):
            self = .refused(refusal: refusal)
        }
    }

    var label: String {
        switch self {
        case .sending: "Sending…"
        case .inOutbox: "In outbox"
        case let .retrying(attempts): attempts == 1 ? "Failed · retrying" : "Failed · retrying (\(attempts))"
        case let .refused(refusal): refusal.shortLabel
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
        /// The envelope is here (id, author, signature) but core holds no body.
        ///
        /// `FfiEntry.payloadPresent` separates the two reasons, and they are not
        /// the same thing to a person: a purged payload (`REQ-DAG-12`) is a
        /// legal takedown with the envelope intact, while a body this build
        /// cannot decode is a compatibility gap. Saying "Payload purged" for both
        /// would accuse someone of a takedown that never happened.
        case bodyUnavailable(reason: BodyLoss)
    }

    /// Why a row has no body to draw.
    enum BodyLoss: Equatable {
        /// Core has no payload for it: purged, or sent header-only.
        case purged
        /// Core holds a payload but it is not text this build renders.
        case unreadable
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
    /// The nodes this one replies to, in the signer's order (RFC 001 §2.4).
    /// Empty for a root and for a detached annotation.
    let parents: [Data]
    /// Partial quotes this body carries, as UTF-8 spans of their targets.
    let quotes: [FfiPartialQuote]
    /// The topic that owns this node, from core's one ownership pass
    /// (`nodeHomes`, RFC 001 §3.2). `nil` when the partition cannot place it —
    /// a node whose topic was never opened on this device. Never derived here:
    /// a second ownership pass is what `AGENTS.md` rule 2 forbids.
    let home: Data?

    /// `NodeKind::SystemEvent` (RFC 001 §2.3, REQ-DAG-14).
    static let systemEventKind: UInt16 = 10

    init(entry: FfiEntry, people: PeopleDirectory, sending: Bool, home: Data? = nil) {
        id = entry.nodeId
        author = entry.author
        authorName = people.name(of: entry.author)
        isMine = entry.author == people.me
        authoredAt = Date(timeIntervalSince1970: TimeInterval(entry.authoredAtMs) / 1000)
        kind = entry.kind
        text = entry.text
        parents = entry.parents
        quotes = entry.quotes
        self.home = home
        if entry.kind == Self.systemEventKind {
            presentation = .systemEvent
        } else if entry.text == nil {
            presentation = .bodyUnavailable(reason: entry.payloadPresent ? .unreadable : .purged)
        } else {
            presentation = .message
        }
        delivery = DeliveryState(status: entry.status, sending: sending)
    }

    /// Every node in a room can be replied to. System events included:
    /// they are ordinary Layer 1 nodes with a `NodeId` (ui-direction §1.1).
    var isReplyable: Bool { true }

    /// Whether this node is a merge: one message answering several parents
    /// (RFC 001 §2.1). A merge reply is legal, so a row has to be able to say
    /// it is one instead of looking like a plain reply.
    var isMerge: Bool { parents.count > 1 }

    /// A short excerpt for reply chips and accessibility.
    var excerpt: String {
        switch presentation {
        case .message:
            let flat = (text ?? "").replacingOccurrences(of: "\n", with: " ")
            return flat.count > 80 ? String(flat.prefix(79)) + "…" : flat
        case .systemEvent:
            return text ?? "System event"
        case let .bodyUnavailable(reason):
            return reason == .purged ? "Payload purged" : "Body unavailable"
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

/// What one row answers, resolved from the rows this device holds.
///
/// RFC 001 §2.4: a node's `parents` are part of its signed envelope, so this is
/// read off the row rather than inferred from position — a reply drawn after the
/// message it answers is a lie the timeline can easily tell once a branch reply
/// lands. The app resolves parent ids against the room it already has; it never
/// walks the graph to guess (AGENTS.md rule 2).
struct ReplyContext: Equatable {
    /// One parent, as a row can name it.
    struct Parent: Equatable {
        let id: Data
        /// `nil` when this device does not hold the parent — a header-only sync,
        /// or a parent from a run that has since been carved elsewhere.
        let authorName: String?
    }

    let parents: [Parent]

    /// `nil` for a root: a message that answers nothing says nothing extra.
    init?(row: StreamRow, in rows: [StreamRow]) {
        guard !row.parents.isEmpty else { return nil }
        let byID = Dictionary(rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        parents = row.parents.map { parent in
            Parent(id: parent, authorName: byID[parent]?.authorName)
        }
    }

    var isMerge: Bool { parents.count > 1 }

    /// "Replying to Ada", "Merge reply · Ada (2)", or "Replying to 2 messages
    /// this device does not hold". Never merely "1 parent": ids are not what a
    /// person reads, and never the same name twice.
    var label: String {
        var counts: [String: Int] = [:]
        var order: [String] = []
        var missing = 0
        for parent in parents {
            guard let name = parent.authorName else {
                missing += 1
                continue
            }
            if counts[name] == nil { order.append(name) }
            counts[name, default: 0] += 1
        }
        var parts = order.map { name in
            let count = counts[name] ?? 1
            return count == 1 ? name : "\(name) (\(count))"
        }
        if missing == 1 {
            parts.append("1 message this device does not hold")
        } else if missing > 1 {
            parts.append("\(missing) messages this device does not hold")
        }
        let who = parts.joined(separator: " and ")
        return isMerge ? "Merge reply · \(who)" : "Replying to \(who)"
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
