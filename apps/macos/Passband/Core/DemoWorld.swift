import Foundation

/// The demo cast, rooms and opening conversation.
///
/// Everything here goes through core exactly like a real message: each
/// person signs with their own (demo) key, core queues the signed node, and
/// the demo hub acknowledges it. Nothing is written to the database by the
/// app directly.
struct DemoWorld {
    let me: DemoSigner
    let cast: [DemoSigner]
    let rooms: [Room]

    init() throws {
        me = try DemoSigner(name: "You")
        cast = try ["Ada", "Ines", "Rook"].map { try DemoSigner(name: $0) }
        rooms = [
            Room(id: .demoID("passband.demo.space.v1:general"), name: "general",
                 section: .pinned, visibility: .publicSigned, symbol: "number"),
            Room(id: .demoID("passband.demo.space.v1:design-review"), name: "design-review",
                 section: .pinned, visibility: .unlistedAuthGated, symbol: "number"),
            Room(id: .demoID("passband.demo.space.v1:release-notes"), name: "release-notes",
                 section: .pinned, visibility: .publicSigned, symbol: "newspaper"),
            Room(id: .demoID("passband.demo.space.v1:dm-ada"), name: "Ada",
                 section: .direct, visibility: .e2eePrivate, symbol: "person"),
            Room(id: .demoID("passband.demo.space.v1:vault"), name: "Saved Vault",
                 section: .personal, visibility: .e2eePrivate, symbol: "archivebox"),
            Room(id: .demoID("passband.demo.reader.v1"), name: "Reader",
                 section: .discover, visibility: nil, symbol: "book"),
        ]
    }

    var people: PeopleDirectory { PeopleDirectory(me: me, others: cast) }

    private struct Line {
        let room: String
        let who: String
        let text: String
        /// Indexes of earlier lines this one replies to; `nil` continues
        /// the room's stream from its newest line (RFC 001 §2.5).
        let parents: [Int]?
        /// Whether this line is the root that opens the room's topic.
        var opensTopic: Bool { parents == nil }
    }

    private static let script: [Line] = [
        Line(room: "general", who: "Ada",
             text: "Morning. The hub upgrade went out at 07:10; sessions should reconnect on their own.",
             parents: nil),
        Line(room: "general", who: "Ines", text: "Mine did. Took about four seconds.", parents: [0]),
        Line(room: "general", who: "Rook",
             text: "Does the new build still keep the outbox across a restart?", parents: nil),
        Line(room: "general", who: "Ada",
             text: "Yes. Drafts are signed when you queue them, so a retry sends the same node.",
             parents: [2]),
        Line(room: "general", who: "Ines",
             text: "Good, that answers both threads. Replying to the two of them at once.",
             parents: [1, 3]),
        Line(room: "design-review", who: "Ines",
             text: "The inspector stays closed until someone opens it. Structure, Context, Attention: one at a time.",
             parents: nil),
        Line(room: "design-review", who: "Ada",
             text: "And purple means end-to-end encryption, nothing else.", parents: [5]),
        Line(room: "release-notes", who: "Rook",
             text: "0.1.0 notes are drafted. Crystallizing them into a Board post comes with the Board lens.",
             parents: nil),
    ]

    /// Writes the opening conversation into a fresh database at `url`.
    ///
    /// Each line is queued by its author's own core handle and flushed through
    /// `hub` before the next, so the hub always knows the one id it should
    /// acknowledge. The first line in a room opens that room's topic: it is posted
    /// with a `NewTopic` target *and* the signed `CreateTopic` op is applied for the
    /// same id, exactly as the app does for a real first message (RFC 001 §2.4,
    /// §3.6 — a post's request field is not itself a naming op, and Layer 2 comes
    /// from replayed ops alone).
    func seed(databaseURL url: URL, hub: DemoHub) async throws {
        let roomsByName = Dictionary(uniqueKeysWithValues: rooms.map { ($0.name, $0) })
        var clients: [String: CoreClient] = [:]
        for person in cast {
            let client = try CoreClient(databaseURL: url, signer: person)
            for room in rooms {
                if let visibility = room.visibility {
                    try await client.register(space: room.id, visibility: visibility)
                }
            }
            clients[person.name] = client
        }
        var ids: [Data] = []
        var tips: [String: Data] = [:]
        var topicByRoom: [String: Data] = [:]
        for line in Self.script {
            guard let room = roomsByName[line.room], let client = clients[line.who] else {
                throw FfiError.InvalidInput(message: "demo script names an unknown room or person")
            }
            let parents = line.parents.map { $0.map { ids[$0] } } ?? tips[line.room].map { [$0] } ?? []
            let opening = topicByRoom[line.room] == nil
            let topic = opening ? TopicID.make() : topicByRoom[line.room]!
            let target: FfiPostTarget = opening
                ? .newTopic(topic: topic, slug: room.name)
                : .topic(topic: topic)
            let entry = try await client.enqueueText(
                space: room.id, parents: parents, body: line.text, targetTopic: target
            )
            ids.append(entry.nodeId)
            tips[line.room] = entry.nodeId
            _ = try await client.flush(via: hub, spaces: [room.id])
            if opening {
                topicByRoom[line.room] = topic
                let applied = try await client.applyNamingOp(
                    space: room.id, op: .createTopic(topic: topic, root: entry.nodeId, slug: room.name)
                )
                if case let .refused(refusal) = applied {
                    throw FfiError.Core(message: "demo topic refused: \(refusal)")
                }
            }
        }
    }
}

/// Opens the demo database (seeding it on first run) and builds the model.
@MainActor
@Observable
final class AppBootstrap {
    enum Phase {
        case starting
        case ready(AppModel)
        case failed(String)
    }

    private(set) var phase: Phase = .starting
    private var started = false

    var model: AppModel? {
        if case let .ready(model) = phase { return model }
        return nil
    }

    /// `PASSBAND_DATA_DIR` overrides the location (screenshots, tests).
    static func dataDirectory(environment: [String: String]) throws -> URL {
        if let override = environment["PASSBAND_DATA_DIR"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        return support.appendingPathComponent("Passband/Demo", isDirectory: true)
    }

    /// Runs once per process; later calls (another window, a reopened
    /// window) keep the model that is already there.
    func start(environment: [String: String] = ProcessInfo.processInfo.environment) async {
        guard !started else { return }
        started = true
        do {
            let directory = try Self.dataDirectory(environment: environment)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let database = directory.appendingPathComponent("core.sqlite")
            // A profile directory with `profile.json` is a real Hub window. It
            // never falls back to the demo: a broken profile fails visibly.
            if let profile = try LiveProfile.load(in: directory) {
                try await startLive(
                    profile: profile, directory: directory, database: database
                )
                return
            }
            let world = try DemoWorld()
            let hub = DemoHub(online: true)
            if !FileManager.default.fileExists(atPath: database.path) {
                try await Self.seedStaged(world: world, hub: hub, into: database)
            }
            let client = try CoreClient(databaseURL: database, signer: world.me)
            let readStore = ReadStateStore(url: directory.appendingPathComponent("read-state.json"))
            let model = AppModel(
                client: client, hub: hub, people: world.people, rooms: world.rooms, readStore: readStore
            )
            await model.load()
            phase = .ready(model)
        } catch {
            phase = .failed(String(describing: error))
        }
    }

    /// Opens a real-Hub profile: its identity, its device key, its own cache and
    /// a `HubConnection` over the shared Rust session. Nothing here touches
    /// `DemoWorld` or `DemoHub`.
    private func startLive(
        profile: LiveProfile, directory: URL, database: URL
    ) async throws {
        guard let space = profile.spaceID else {
            throw FfiError.InvalidInput(message: "profile.json: space must be 32 bytes of hex")
        }
        let caPath = profile.ca.map { profile.resolved($0, in: directory).path }
        let hub = try HubConnection.fromKeyFile(
            origin: profile.hub,
            identityPath: profile.resolved(profile.identity, in: directory).path,
            deviceKeyPath: profile.resolved(profile.deviceKey, in: directory).path,
            passphraseFile: profile.resolved(profile.passphraseFile, in: directory).path,
            spaces: [space],
            rootsPath: caPath
        )
        let me = hub.author()
        let client = try CoreClient(databaseURL: database, profile: profile, directory: directory)
        try await client.register(space: space, visibility: .publicSigned)
        let people = PeopleDirectory(
            me: me,
            name: profile.me ?? "You",
            others: (profile.peers ?? []).compactMap { peer in
                Data(hex: peer.principal).map { ($0, peer.name) }
            }
        )
        let room = Room(
            id: space, name: profile.room ?? "hub", section: .pinned,
            visibility: .publicSigned, symbol: "number"
        )
        let readStore = ReadStateStore(url: directory.appendingPathComponent("read-state.json"))
        let model = AppModel(
            client: client, liveHub: hub, origin: profile.hub,
            people: people, rooms: [room], readStore: readStore
        )
        await model.load()
        phase = .ready(model)
    }

    /// Seeds a fresh database beside the real one and moves it into place
    /// only once complete, so an interrupted seed leaves no half-written
    /// store behind and an existing store is never deleted.
    private static func seedStaged(world: DemoWorld, hub: DemoHub, into database: URL) async throws {
        let files = FileManager.default
        let staging = database.deletingLastPathComponent().appendingPathComponent("seeding", isDirectory: true)
        try? files.removeItem(at: staging)
        try files.createDirectory(at: staging, withIntermediateDirectories: true)
        let staged = staging.appendingPathComponent(database.lastPathComponent)
        // `seed` drops its core handles before returning, which closes them.
        try await world.seed(databaseURL: staged, hub: hub)
        for suffix in ["-wal", "-shm", ""] where files.fileExists(atPath: staged.path + suffix) {
            try files.moveItem(atPath: staged.path + suffix, toPath: database.path + suffix)
        }
        try files.removeItem(at: staging)
    }
}
