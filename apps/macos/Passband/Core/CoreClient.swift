import Foundation

/// The app's handle on `passband-core`.
///
/// Every FFI call blocks, so they all run here, off the main actor, one at a
/// time. The app owns no protocol logic: ids, signing, the outbox, ordering
/// and refusals all come from core through the generated bindings.
actor CoreClient {
    private let core: PassbandCore

    /// Ids this handle queued, in the order core stored them. Calls on this
    /// actor run one at a time, so this is exactly the outbox insertion
    /// order for this session's drafts.
    private var enqueuedThisSession: [Data] = []

    init(databaseURL: URL, signer: FfiSigner) throws {
        core = try PassbandCore.open(path: databaseURL.path, signer: signer)
    }

    /// Opens a real-Hub profile's cache signed by the device key in its identity
    /// directory: Rust decrypts the age file and keeps the key, so the shell
    /// passes file paths and never key material.
    init(databaseURL: URL, profile: LiveProfile, directory: URL) throws {
        let identity = profile.resolved(profile.identity, in: directory)
        let deviceKey = profile.resolved(profile.deviceKey, in: directory)
        let passphrase = profile.resolved(profile.passphraseFile, in: directory)
        core = try PassbandCore.openWithKeyFile(
            path: databaseURL.path,
            identityPath: identity.path,
            deviceKeyPath: deviceKey.path,
            passphraseFile: passphrase.path
        )
    }

    func register(space: Data, visibility: FfiVisibility) throws {
        try core.registerSpace(space: space, visibility: visibility)
    }

    /// Confirmed rows in causal order, then queued drafts (core's order).
    func timeline(space: Data) throws -> [FfiEntry] {
        try core.timeline(space: space)
    }

    /// Signs and queues a text message; the returned row renders at once.
    ///
    /// `targetTopic` is the Layer 2 request field of RFC 001 §2.4 and must
    /// travel with the submission, or a real Hub cannot place the reply. The
    /// demo hub ignores it, so this signature is the whole plumbing.
    func enqueueText(
        space: Data, parents: [Data], body: String,
        targetTopic: FfiPostTarget? = nil, quotes: [FfiPartialQuote] = []
    ) throws -> FfiEntry {
        let entry = try core.enqueueText(
            space: space, parents: parents, body: body, targetTopic: targetTopic, quotes: quotes
        )
        enqueuedThisSession.append(entry.nodeId)
        return entry
    }

    // MARK: Layer 2 (RFC 001 §3)

    /// The topics a Space has, by slug. A client derives these only by replaying
    /// signed naming ops, so this is the whole partition as this device knows it.
    func topics(space: Data) throws -> [FfiTopic] {
        try core.topics(space: space)
    }

    /// The exact frontier of one topic: the parents a next message must name
    /// (`REQ-DAG-03`, RFC 001 §2.5).
    func topicLeaves(space: Data, topic: Data) throws -> [Data] {
        try core.topicLeaves(space: space, topic: topic)
    }

    /// The carve plan `Name` would apply, or the refusal to show inline
    /// (RFC 001 §3.3, `REQ-DAG-07`).
    ///
    /// This is the same solver `Name` runs, so a preview cannot disagree with
    /// the commit that follows. It is deliberately **not** used as a containment
    /// primitive: it post-processes with `WholeTopic`/`ParentlessRoot`, so it
    /// answers with a refusal where a selection needs a node set — that is what
    /// `carveClosure` is for.
    func previewCarve(space: Data, tops: [Data]) throws -> FfiCarvePreview {
        try core.previewCarve(space: space, tops: tops)
    }

    /// Read-only `Move` preview from core's canonical `move_run` evaluation
    /// (RFC 001 §3.3, #151): checks destination existence, does not inherit
    /// `Name`'s `WholeTopic`/`ParentlessRoot` refusals, and reports whether a
    /// carved source topic would be consumed.
    func previewMove(space: Data, tops: [Data], destination: Data) throws -> FfiMovePreview {
        try core.previewMove(space: space, tops: tops, destination: destination)
    }

    /// Read-only `Unname` (dissolve) preview from core's canonical `unname`
    /// evaluation (RFC 001 §3.3): refuses top-level topics (`TopLevelTopic`)
    /// and reports the exact leaving nodes and move-ledger destinations.
    func previewUnname(space: Data, topic: Data) throws -> FfiDissolvePreview {
        try core.previewUnname(space: space, topic: topic)
    }

    /// The run a selection would carve, from the same solver `Preview` runs, but
    /// without the two refusals that only concern committing (`WholeTopic`,
    /// `ParentlessRoot`) — RFC 001 §3.4 containment plus descendant-closure.
    ///
    /// A click in selection mode needs the node set even when the carve would be
    /// refused, so it can outline the rows and attach the reason to them. It is
    /// core's walk, never a parent walk in Swift (AGENTS.md rule 2).
    func carveClosure(space: Data, tops: [Data]) throws -> FfiCarveSelection {
        try core.carveClosure(space: space, tops: tops)
    }

    /// Which topic owns every node in the Space, annotations flagged, from the
    /// one ownership resolver (RFC 001 §3.2, `REQ-DAG-01`).
    ///
    /// Deriving a row's home here would be a second ownership pass, which
    /// `AGENTS.md` rule 2 forbids.
    func nodeHomes(space: Data) throws -> [FfiNodeHome] {
        try core.nodeHomes(space: space)
    }

    /// Applies one naming operation to this device's derived partition.
    ///
    /// A local apply: the Hub has no live naming-op admission yet (#78), so the
    /// result is this device's partition until the signed op syncs.
    func applyNamingOp(space: Data, op: FfiNamingOp) throws -> FfiNamingOutcome {
        try core.applyNamingOp(space: space, op: op)
    }

    /// Applies one naming op only if its effect on the live graph is exactly
    /// `expected` (#134-5). Core checks the expectation against the state it
    /// holds in the same locked step as the apply, so a change that landed
    /// after the Preview refuses the commit (`FfiError.Stale`) instead of
    /// moving an unseen node.
    func applyNamingOp(
        space: Data, op: FfiNamingOp, expecting expected: FfiApplyExpectation
    ) throws -> FfiNamingOutcome {
        try core.applyNamingOpExpecting(space: space, op: op, expected: expected)
    }

    /// Applies one naming op through a live Hub: the Hub judges it and the
    /// identical signed op is applied locally only when accepted, so a refusal
    /// leaves this device's partition untouched.
    func applyNamingOpOnHub(
        space: Data, op: FfiNamingOp, expecting expected: FfiApplyExpectation?, hub: HubConnection
    ) throws -> FfiNamingOutcome {
        try core.applyNamingOpOnHub(space: space, op: op, expected: expected, hub: hub)
    }

    /// Restores a consumed or dissolved topic as an exact, verified inverse
    /// (#134-7, #134-10): exact `TopicId`, slug, `original_origin`, and every
    /// run's nodes, applied in one atomic savepoint inside core.
    func restoreTopic(space: Data, request: FfiRestoreRequest) throws -> FfiRestoreOutcome {
        try core.restoreTopic(space: space, request: request)
    }

    func outboxLength() throws -> UInt64 {
        try core.outboxLen()
    }

    /// Submits every queued draft through the demo hub.
    ///
    /// The demo hub cannot read what it is handed, so it is told which ids
    /// to acknowledge, in the order core's outbox submits them (insertion
    /// order): drafts left from earlier sessions first, by authoring time,
    /// then this session's drafts in the exact order they were queued. If
    /// that guess is ever wrong (an earlier session's drafts written in the
    /// same millisecond across rooms, or a clock that stepped back), core
    /// refuses the acknowledgement and the row shows "Failed · retrying"
    /// rather than a false success. A real Hub replaces all of this.
    func flush(via hub: DemoHub, spaces: [Data]) throws -> FfiFlushReport {
        var pending: [(at: Int64, index: Int, id: Data)] = []
        for space in spaces {
            for entry in try core.timeline(space: space) {
                if case .pending = entry.status {
                    pending.append((entry.authoredAtMs, pending.count, entry.nodeId))
                }
            }
        }
        let pendingIDs = Set(pending.map(\.id))
        enqueuedThisSession.removeAll { !pendingIDs.contains($0) }
        let thisSession = Set(enqueuedThisSession)
        let earlier = pending
            .filter { !thisSession.contains($0.id) }
            .sorted { ($0.at, $0.index) < ($1.at, $1.index) }
            .map(\.id)
        return try flush(via: hub, expecting: earlier + enqueuedThisSession)
    }

    /// Flushes with an explicit acknowledgement order. If it does not match
    /// what core submits, core refuses the acknowledgement and keeps the row.
    func flush(via hub: DemoHub, expecting ids: [Data]) throws -> FfiFlushReport {
        hub.expect(ids)
        return try core.flushOutbox(transport: hub)
    }

    func sync(via hub: DemoHub) throws -> FfiSyncReport {
        try core.sync(transport: hub)
    }

    /// Submits every queued draft to a real Hub through the shared Rust
    /// session. A Hub that refuses a draft records the typed refusal on the
    /// row; a failed request leaves it pending for the next attempt.
    func flush(via hub: HubConnection) throws -> FfiFlushReport {
        try core.flushOutboxToHub(hub: hub)
    }

    /// Synchronises every registered Space from a real Hub (frontier or exact
    /// deltas, verified intake, `REQ-SYN-02`).
    func sync(via hub: HubConnection) throws -> FfiSyncReport {
        try core.syncWithHub(hub: hub)
    }
}
