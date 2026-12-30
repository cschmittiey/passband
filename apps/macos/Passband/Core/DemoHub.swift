import Foundation

/// An in-process stand-in for a Hub, so the app runs with no server.
///
/// It is honest about what it is: every row it accepts is labelled
/// "Demo hub · on this device" in the Context inspector, and it verifies
/// nothing. It never decodes the frame batches core hands it (the app has
/// no protocol codec, by design); instead the app tells it which node ids to
/// expect, in outbox order, before each flush. If that order is wrong, core
/// sees a mismatched acknowledgement and reports it — the row shows
/// "Failed · retrying" rather than a false success.
///
/// A real Hub connection (WebSocket/WebTransport frame sessions, PR #82)
/// replaces this in M1-13e.
final class DemoHub: FfiTransport, @unchecked Sendable {
    func authorKeyLog(principal _: Data) throws -> [Data]? { nil }
    // Mutable state is only touched with `lock` held; core calls the
    // transport from whatever thread runs the flush.
    private let lock = NSLock()
    private var online: Bool
    private var expected: [Data] = []
    private var sequence: UInt64 = 0
    private var acceptedCount = 0

    init(online: Bool = true) {
        self.online = online
    }

    var isOnline: Bool {
        lock.withLock { online }
    }

    /// Total nodes accepted since launch.
    var accepted: Int {
        lock.withLock { acceptedCount }
    }

    func setOnline(_ value: Bool) {
        lock.withLock { online = value }
    }

    /// The node ids the next flush will submit, in submission order.
    func expect(_ ids: [Data]) {
        lock.withLock { expected = ids }
    }

    func planSync(space _: Data, cursor _: FfiCursor?) throws -> FfiSyncReply {
        try lock.withLock {
            guard online else { throw FfiError.Transport(message: "demo hub is offline") }
            return .upToDate
        }
    }

    func frontier(space _: Data, clientLeaves _: [FfiLeaf]) throws -> FfiFrontierReply {
        throw FfiError.Transport(message: "the demo hub never asks for a frontier exchange")
    }

    /// The demo hub cannot read the batch, so it ignores the Layer 2 request
    /// field too. The field is real and travels here (#97): a hub that can
    /// decode it places the post in `targetTopic`. This one only acknowledges
    /// the ids it was told to expect.
    func submit(batch _: Data, targetTopic _: FfiPostTarget?) throws -> FfiSubmitOutcome {
        try lock.withLock {
            guard online else { throw FfiError.Transport(message: "demo hub is offline") }
            guard !expected.isEmpty else {
                throw FfiError.Transport(message: "demo hub was not told which node to expect")
            }
            let id = expected.removeFirst()
            sequence += 1
            acceptedCount += 1
            // No governance head: this demo hub holds no verified chain, so the
            // client has nothing to fence the acknowledgement against.
            return .accepted(nodeId: id, seq: sequence, governanceHead: nil)
        }
    }
}
