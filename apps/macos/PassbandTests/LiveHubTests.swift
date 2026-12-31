@testable import Passband
import XCTest

/// Two fresh macOS profiles against a real, self-hosted Hub (issue #230).
///
/// Opt-in: skipped unless `PASSBAND_LIVE_PROFILES` names a directory prepared by
/// `apps/macos/scripts/live-two-profiles.sh`, holding `a/` and `b/` profile
/// directories. Each directory has a `profile.json`, a founder-style identity
/// (`identity.cbor` + `keys/device.age`), a passphrase file and its own empty
/// `core.sqlite`. The script has started a real `passband-hub serve` on a
/// loopback TLS listener, registered the Space, opened its `general` topic with
/// the founder CLI, and enrolled `b` with a scoped invitation.
///
/// What this proves is the shipped macOS path (AppModel + CoreClient + the FFI
/// `HubConnection`), not a test double: both windows load verified history from
/// the Hub, post through it, and each checks the other's remote node id, author
/// and parent link.
@MainActor
final class LiveHubTests: XCTestCase {
    private func profiles() throws -> (URL, URL) {
        guard
            let root = ProcessInfo.processInfo.environment["PASSBAND_LIVE_PROFILES"],
            !root.isEmpty
        else {
            throw XCTSkip("set PASSBAND_LIVE_PROFILES (see live-two-profiles.sh)")
        }
        let base = URL(fileURLWithPath: root, isDirectory: true)
        return (
            base.appendingPathComponent("a", isDirectory: true),
            base.appendingPathComponent("b", isDirectory: true)
        )
    }

    func testTwoFreshProfilesPostAndReplyOnARealHub() async throws {
        let (dirA, dirB) = try profiles()
        let bootA = AppBootstrap()
        await bootA.start(environment: ["PASSBAND_DATA_DIR": dirA.path])
        let a = try XCTUnwrap(bootA.model, "profile A opens: \(bootA.phase)")
        let bootB = AppBootstrap()
        await bootB.start(environment: ["PASSBAND_DATA_DIR": dirB.path])
        let b = try XCTUnwrap(bootB.model, "profile B opens: \(bootB.phase)")
        XCTAssertTrue(a.isLiveHub, "profile A is a real Hub window, not the demo")
        XCTAssertTrue(b.isLiveHub, "profile B is a real Hub window, not the demo")

        // Both windows loaded the founder's opening message from the Hub, with
        // its remote id and author; neither got it from their own outbox.
        let founderRow = try XCTUnwrap(a.rows.first { $0.text == "hello from the founder" })
        XCTAssertTrue(founderRow.isMine, "profile A is the founder")
        XCTAssertEqual(founderRow.authorName, "Ana")
        let remoteFounder = try XCTUnwrap(b.rows.first { $0.text == "hello from the founder" })
        XCTAssertEqual(remoteFounder.id, founderRow.id, "the same remote id")
        XCTAssertEqual(remoteFounder.author, founderRow.author, "the same remote author")
        XCTAssertEqual(remoteFounder.authorName, "Ana")
        XCTAssertFalse(remoteFounder.isMine)

        // Profile A posts; the Hub accepts it, and B syncs the remote row.
        a.draft = "hello from profile A"
        await a.send()
        await waitUntil("A's post is accepted by the Hub") {
            a.rows.contains { $0.text == "hello from profile A" && $0.delivery == .hubAccepted }
        }
        await b.syncNow()
        let fromA = try XCTUnwrap(b.rows.first { $0.text == "hello from profile A" })
        XCTAssertFalse(fromA.isMine)
        XCTAssertEqual(fromA.authorName, "Ana")
        XCTAssertEqual(fromA.parents, [founderRow.id], "the parent link, not an ack")

        // Profile B replies; A syncs and verifies B's remote id, author, parent.
        b.reply(to: fromA, adding: false)
        b.draft = "reply from profile B"
        await b.send()
        await waitUntil("B's reply is accepted by the Hub") {
            b.rows.contains { $0.text == "reply from profile B" && $0.delivery == .hubAccepted }
        }
        await a.syncNow()
        let fromB = try XCTUnwrap(a.rows.first { $0.text == "reply from profile B" })
        XCTAssertFalse(fromB.isMine)
        XCTAssertEqual(fromB.authorName, "Bob")
        XCTAssertEqual(fromB.parents, [fromA.id], "B's reply answers A's message")
        XCTAssertEqual(fromB.home, fromA.home, "both rows stay in general")
    }

    private func waitUntil(
        _ what: String, timeout: TimeInterval = 20, _ predicate: () -> Bool
    ) async {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if predicate() { return }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTFail("timeout waiting for \(what)")
    }
}
