import Foundation

/// How a room shows what arrived since this device last read it.
///
/// ui-direction §1.2: unread counts are shown by default, calm is a setting,
/// and the mode is global with a per-room override.
enum UnreadMode: String, Codable, CaseIterable, Identifiable {
    case counts
    case dots
    case rhythm
    case off

    var id: String { rawValue }

    var title: String {
        switch self {
        case .counts: "Counts"
        case .dots: "Dots"
        case .rhythm: "Rhythm"
        case .off: "Off"
        }
    }

    var explanation: String {
        switch self {
        case .counts: "A number for each room with something new."
        case .dots: "One dot, no number."
        case .rhythm: "An activity sparkline instead of a number — when core can supply the inputs."
        case .off: "Nothing in the rail. The read boundary and Catch up stay in this pane."
        }
    }
}

/// Why Rhythm cannot draw yet, in one place so the rail, the inspector and the
/// tests say the same thing.
///
/// RFC 001 §4.1 lets a client render liveness only from a topic's raw rhythm
/// inputs (`TopicRhythm`: last authored time, median gap, gap count, optional
/// log histogram). `passband_core.topic_rhythm` returns exactly those, so the
/// numbers are reachable now; the sparkline that draws them is M1-13b's Rhythm
/// surface. ui-direction §3.6 forbids the app from inventing a decay score in
/// Swift — `authored_at_ms` is client-asserted, so a skewed clock would keep a
/// topic looking alive — so the mode is offered and explained rather than faked.
enum RhythmAvailability {
    static let reason =
        "Activity rhythm is not drawn yet. The app can ask core for a topic's pace, "
        + "but the sparkline itself is not built, and nothing here is guessed from "
        + "timestamps."
}

/// Who has something new in a room. Counted on this device from rows the app
/// already holds; no message text is summarised or sent anywhere.
struct AuthorCount: Equatable {
    let name: String
    let count: Int
}

/// What is new in one room, relative to this device's read cursor.
struct UnreadSummary: Equatable {
    /// Rows from other people after the cursor.
    var unread = 0
    /// A direct message counts as a mention (ui-direction §1.2). Nothing inside
    /// a room counts, because no field on the wire says which message mentions
    /// you (#92). The DM half needs E2EE rooms to open (M1-13e): every `.direct`
    /// room in this build is E2EE and has no stream, so the shipped app shows
    /// no mention numbers yet even though the rule is implemented here.
    var mentions = 0
    var firstUnreadID: Data?
    /// The cursor named a node this room no longer holds, so the boundary
    /// cannot be placed. Everything not mine reads as new and the divider
    /// says why, rather than hiding traffic behind a lost position.
    var boundaryLost = false
    var authors: [AuthorCount] = []
    var isDirect = false

    static let empty = UnreadSummary()

    /// `rows` arrive in core's timeline order, so "after the cursor" is a
    /// suffix. Rows this device authored are read by definition.
    static func compute(rows: [StreamRow], lastRead: Data?, isDirect: Bool) -> UnreadSummary {
        var summary = UnreadSummary()
        summary.isDirect = isDirect
        var start = 0
        if let lastRead {
            if let index = rows.firstIndex(where: { $0.id == lastRead }) {
                start = index + 1
            } else {
                summary.boundaryLost = !rows.isEmpty
            }
        }
        var counts: [String: Int] = [:]
        var order: [String] = []
        for row in rows.dropFirst(start) where !row.isMine {
            summary.unread += 1
            if summary.firstUnreadID == nil { summary.firstUnreadID = row.id }
            if counts[row.authorName] == nil { order.append(row.authorName) }
            counts[row.authorName, default: 0] += 1
        }
        if isDirect { summary.mentions = summary.unread }
        summary.authors = order.map { AuthorCount(name: $0, count: counts[$0] ?? 0) }
        return summary
    }
}

/// The read boundary and display policy in force.
struct UnreadPolicy: Equatable {
    var globalMode: UnreadMode = .counts
    var alwaysCountMentions = false
    var overrides: [Data: UnreadMode] = [:]

    /// The mode a room draws with: its own override, else the global one.
    func mode(for room: Data) -> UnreadMode {
        overrides[room] ?? globalMode
    }

    /// What a room row shows. "Always count mentions" keeps a number for a
    /// mention even when the room is on Dots, Rhythm or Off.
    func presentation(for summary: UnreadSummary, mode: UnreadMode) -> UnreadPresentation {
        guard summary.unread > 0 else { return .none }
        let mentions = alwaysCountMentions ? summary.mentions : 0
        switch mode {
        case .counts:
            return .count(summary.unread)
        case .dots:
            return mentions > 0 ? .count(mentions) : .dot
        case .off:
            return mentions > 0 ? .count(mentions) : .none
        case .rhythm:
            return mentions > 0 ? .count(mentions) : .rhythmUnavailable(reason: RhythmAvailability.reason)
        }
    }

    /// The Dock badge follows the global mode, never a room override.
    func dockBadge(unread: Int, mentions: Int) -> String? {
        guard unread > 0 else { return nil }
        switch globalMode {
        case .counts: return "\(unread)"
        case .dots, .rhythm: return "•"
        case .off: return alwaysCountMentions && mentions > 0 ? "\(mentions)" : nil
        }
    }

    /// Gaps at or above this show the Catch-up card; one or two messages are
    /// read in a glance and a card would be noise.
    static let catchUpThreshold = 3
}

/// What a rail row draws for unread (ui-direction §1.2).
enum UnreadPresentation: Equatable {
    case none
    case count(Int)
    case dot
    /// The mode is on but the inputs are missing; the reason says what from.
    case rhythmUnavailable(reason: String)
}

/// The device-local read state: the last node read in each room, plus the
/// display policy.
///
/// ui-direction §3.6: until multi-device Saved Vault read cursors (RFC 008 §5)
/// ship in M2, M1 keeps a local-only cursor and labels catch-up boundaries as
/// device-local. It lives beside the core database instead of in
/// `passband-core` because core's FFI has no read cursor yet (#92); the file is
/// documented in `apps/macos/README.md`.
struct ReadState: Equatable {
    var mode: UnreadMode = .counts
    var alwaysCountMentions = false
    var overrides: [Data: UnreadMode] = [:]
    var lastRead: [Data: Data] = [:]
    /// Set once the app has adopted an initial cursor for the rooms it found
    /// on first run. Without it, ignoring a room for a week would look like a
    /// brand-new install and silently swallow its unread count.
    var didSeedCursors = false

    var policy: UnreadPolicy {
        UnreadPolicy(globalMode: mode, alwaysCountMentions: alwaysCountMentions, overrides: overrides)
    }

    func overrideMode(for room: Data) -> UnreadMode? { overrides[room] }

    mutating func setOverrideMode(_ mode: UnreadMode?, for room: Data) {
        if let mode {
            overrides[room] = mode
        } else {
            overrides.removeValue(forKey: room)
        }
    }

    func cursor(for room: Data) -> Data? { lastRead[room] }

    mutating func setCursor(_ node: Data?, for room: Data) {
        if let node {
            lastRead[room] = node
        } else {
            lastRead.removeValue(forKey: room)
        }
    }
}

extension ReadState: Codable {
    private struct Raw: Decodable {
        var version: Int?
        var mode: String?
        var alwaysCountMentions: Bool?
        var overrides: [String: String]?
        var lastRead: [String: String]?
        var didSeedCursors: Bool?
    }

    private enum CodingKeys: String, CodingKey {
        case version
        case mode
        case alwaysCountMentions
        case overrides
        case lastRead
        case didSeedCursors
    }

    /// Lenient on purpose: an unknown mode or a malformed id falls back to the
    /// default entry instead of throwing the whole read state away, and a file
    /// that is not JSON at all leaves the defaults in place.
    init(from decoder: Decoder) throws {
        let raw = try Raw(from: decoder)
        // A version this build does not know is not parsed with these rules: a
        // newer file would be misread. Leaving the defaults is the lenient,
        // non-destructive answer (nothing is deleted; the next save rewrites).
        guard raw.version == nil || raw.version == Self.version else {
            self = ReadState()
            return
        }
        mode = raw.mode.flatMap(UnreadMode.init(rawValue:)) ?? .counts
        alwaysCountMentions = raw.alwaysCountMentions ?? false
        overrides = (raw.overrides ?? [:]).reduce(into: [:]) { out, entry in
            guard let space = Data(idHex: entry.key), let mode = UnreadMode(rawValue: entry.value) else { return }
            out[space] = mode
        }
        lastRead = (raw.lastRead ?? [:]).reduce(into: [:]) { out, entry in
            guard let space = Data(idHex: entry.key), let node = Data(idHex: entry.value) else { return }
            out[space] = node
        }
        // A cursor written by a build that had no seed flag is still a cursor.
        didSeedCursors = raw.didSeedCursors ?? !lastRead.isEmpty
    }

    /// The one schema this build reads and writes.
    static let version = 1

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(Self.version, forKey: .version)
        try container.encode(mode.rawValue, forKey: .mode)
        try container.encode(alwaysCountMentions, forKey: .alwaysCountMentions)
        try container.encode(didSeedCursors, forKey: .didSeedCursors)
        try container.encode(
            overrides.reduce(into: [String: String]()) { out, entry in out[entry.key.hex] = entry.value.rawValue },
            forKey: .overrides
        )
        try container.encode(
            lastRead.reduce(into: [String: String]()) { out, entry in out[entry.key.hex] = entry.value.hex },
            forKey: .lastRead
        )
    }
}

extension Data {
    /// Parses a 32-byte id written as 64 hex characters — a `NodeId` or a
    /// `SpaceId`. Anything else is `nil`, so a hand-edited read state cannot
    /// name half an id and lose a boundary to a typo.
    init?(idHex: String) {
        guard idHex.count == 64, let bytes = Data(hex: idHex), bytes.count == 32 else { return nil }
        self = bytes
    }

    /// Parses lowercase or uppercase hex. Returns `nil` for an odd length or a
    /// non-hex character, so a hand-edited read-state file degrades instead of
    /// crashing the app.
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index ..< next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

/// Loads and stores `ReadState` as one small JSON file in the data directory.
/// Writes are atomic, so an interrupted save cannot leave a half file behind.
final class ReadStateStore {
    let url: URL
    private(set) var state: ReadState

    init(url: URL) {
        self.url = url
        state = Self.load(from: url)
    }

    /// `nil` on success, otherwise a message for the app's error strip.
    @discardableResult
    func save(_ state: ReadState) -> String? {
        self.state = state
        do {
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try encoder.encode(state).write(to: url, options: .atomic)
            return nil
        } catch {
            return "Could not save the device-local read state: \(error.localizedDescription)"
        }
    }

    private static func load(from url: URL) -> ReadState {
        guard let data = try? Data(contentsOf: url) else { return ReadState() }
        return (try? JSONDecoder().decode(ReadState.self, from: data)) ?? ReadState()
    }
}

/// One queued root waiting to open its topic via `CreateTopic` once the hub
/// mirrors it (#134 finding 9). Persisted beside `read-state.json` so a first
/// root sent while offline still creates its topic after a relaunch.
struct PendingTopicRecord: Codable, Equatable {
    let spaceHex: String
    let topicHex: String
    let rootHex: String
    let slug: String

    init(space: Data, topic: Data, root: Data, slug: String) {
        spaceHex = space.hex
        topicHex = topic.hex
        rootHex = root.hex
        self.slug = slug
    }

    var space: Data? { Data(hex: spaceHex) }
    var topic: Data? { Data(hex: topicHex) }
    var root: Data? { Data(hex: rootHex) }
}

/// Atomic JSON store for pending first-root `CreateTopic` records so offline
/// room creation survives app relaunch.
final class PendingTopicStore {
    let url: URL

    init(url: URL) {
        self.url = url
    }

    func load() -> [PendingTopicRecord] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        return (try? JSONDecoder().decode([PendingTopicRecord].self, from: data)) ?? []
    }

    @discardableResult
    func save(_ records: [PendingTopicRecord]) -> String? {
        do {
            if records.isEmpty {
                try? FileManager.default.removeItem(at: url)
                return nil
            }
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            try encoder.encode(records).write(to: url, options: .atomic)
            return nil
        } catch {
            return "Could not save pending topic records: \(error.localizedDescription)"
        }
    }
}

/// What the Catch-up card says. On-device counts only: the app has no model
/// and never invents a summary of text.
struct CatchUpSummary: Equatable {
    let count: Int
    let authors: [AuthorCount]
    let boundaryLost: Bool

    init(summary: UnreadSummary) {
        count = summary.unread
        authors = summary.authors
        boundaryLost = summary.boundaryLost
    }

    /// "Ada 2 · Ines 1", at most three names.
    var authorLine: String {
        let shown = authors.prefix(3).map { $0.count == 1 ? $0.name : "\($0.name) \($0.count)" }
        let rest = authors.count - shown.count
        let line = shown.joined(separator: " · ")
        return rest > 0 ? "\(line) and \(rest) more" : line
    }
}

/// What the Stream lens draws, in order. Built here rather than in the view so
/// the read boundary is testable without rendering anything.
enum StreamItem: Identifiable, Equatable {
    /// The gap card, with the room it belongs to so its buttons act on that
    /// room rather than on whatever is selected when they are pressed.
    case catchUp(CatchUpSummary, room: Data)
    case newDivider(count: Int, boundaryLost: Bool)
    /// A committed naming operation's departure stub (ui-direction §4).
    case departure(DepartureStub)
    case row(StreamRow)

    var id: String {
        switch self {
        case .catchUp: "catch-up"
        case .newDivider: "new-divider"
        case let .departure(stub): "departure:\(stub.id.hex):\(stub.kind.rawValue)"
        case let .row(row): "row:\(row.id.hex)"
        }
    }
}
