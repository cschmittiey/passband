@testable import Passband
import XCTest

/// Row derivation and composer state: pure values, no core.
final class StreamRowTests: XCTestCase {
    private var people: PeopleDirectory!
    private var me: DemoSigner!
    private var ada: DemoSigner!

    override func setUpWithError() throws {
        me = try DemoSigner(name: "You")
        ada = try DemoSigner(name: "Ada")
        people = PeopleDirectory(me: me, others: [ada])
    }

    private func entry(
        kind: UInt16 = 0, text: String? = "hi", status: FfiStatus = .confirmed, author: Data? = nil, id: UInt8 = 1
    ) -> FfiEntry {
        FfiEntry(
            nodeId: Data(repeating: id, count: 32), author: author ?? ada.principal,
            authoredAtMs: 1_700_000_000_000, kind: kind, parents: [],
            text: text, payloadPresent: text != nil, quotes: [], status: status
        )
    }

    func testDeliveryStatesAreHonest() {
        XCTAssertEqual(DeliveryState(status: .confirmed, sending: false), .hubAccepted)
        XCTAssertEqual(DeliveryState(status: .pending(attempts: 0), sending: false), .inOutbox)
        XCTAssertEqual(DeliveryState(status: .pending(attempts: 0), sending: true), .sending)
        XCTAssertEqual(DeliveryState(status: .pending(attempts: 2), sending: false), .retrying(attempts: 2))
        XCTAssertEqual(
            DeliveryState(status: .refused(refusal: .disconnectedRun), sending: false),
            .refused(refusal: .disconnectedRun)
        )
        // A confirmed row never claims to be sending, even mid-flush.
        XCTAssertEqual(DeliveryState(status: .confirmed, sending: true), .hubAccepted)
        XCTAssertEqual(DeliveryState.inOutbox.label, "In outbox")
        XCTAssertEqual(DeliveryState.sending.label, "Sending…")
        XCTAssertEqual(DeliveryState.retrying(attempts: 1).label, "Failed · retrying")
        XCTAssertEqual(DeliveryState.hubAccepted.label, "Hub accepted")
        XCTAssertTrue(DeliveryState.hubAccepted.isSettled)
        XCTAssertFalse(DeliveryState.inOutbox.isSettled)
    }

    /// ui-direction §1.1 / REQ-DAG-14: a system event is compacted, never
    /// inert. It is replyable and builds a reply target like any message.
    func testSystemEventRowsAreReplyable() {
        let row = StreamRow(entry: entry(kind: 10, text: nil), people: people, sending: false)
        XCTAssertEqual(row.presentation, .systemEvent)
        XCTAssertEqual(row.kindName, "System event")
        XCTAssertTrue(row.isReplyable)

        var replies = ReplySet()
        replies.reply(to: row, adding: false)
        XCTAssertEqual(replies.parentIDs, [row.id])
    }

    /// A row with no text must not claim "Payload purged": a stored payload this
    /// build cannot decode is a different fact from a purged one.
    func testMissingBodySeparatesPurgedFromUnreadable() {
        let purged = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 1, count: 32), author: ada.principal,
                authoredAtMs: 1_700_000_000_000, kind: 0, parents: [], text: nil,
                payloadPresent: false, quotes: [], status: .confirmed
            ),
            people: people, sending: false
        )
        XCTAssertEqual(purged.presentation, .bodyUnavailable(reason: .purged))
        XCTAssertEqual(purged.excerpt, "Payload purged")

        let unreadable = StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: 2, count: 32), author: ada.principal,
                authoredAtMs: 1_700_000_000_000, kind: 1, parents: [], text: nil,
                payloadPresent: true, quotes: [], status: .confirmed
            ),
            people: people, sending: false
        )
        XCTAssertEqual(unreadable.presentation, .bodyUnavailable(reason: .unreadable))
        XCTAssertFalse(
            unreadable.excerpt.localizedCaseInsensitiveContains("purged"),
            "a body that is present but unrendered is not a takedown"
        )
    }

    func testAuthorshipAndNames() {
        let mine = StreamRow(entry: entry(author: me.principal), people: people, sending: false)
        let theirs = StreamRow(entry: entry(), people: people, sending: false)
        XCTAssertTrue(mine.isMine)
        XCTAssertEqual(mine.authorName, "You")
        XCTAssertFalse(theirs.isMine)
        XCTAssertEqual(theirs.authorName, "Ada")
        let stranger = StreamRow(entry: entry(author: Data(repeating: 0xEE, count: 32)), people: people, sending: false)
        XCTAssertEqual(stranger.authorName, "Unknown eeeeeeee")
    }

    /// Plain Reply replaces; Option-Reply adds or removes one parent.
    func testOptionReplyBuildsAMergeReply() {
        let first = StreamRow(entry: entry(id: 1), people: people, sending: false)
        let second = StreamRow(entry: entry(kind: 10, text: nil, id: 2), people: people, sending: false)
        var replies = ReplySet()

        replies.reply(to: first, adding: false)
        replies.reply(to: second, adding: true)
        XCTAssertEqual(replies.parentIDs, [first.id, second.id])
        XCTAssertTrue(replies.isMerge)

        replies.reply(to: second, adding: true)
        XCTAssertEqual(replies.parentIDs, [first.id], "option-click again removes the parent")

        replies.reply(to: second, adding: true)
        replies.reply(to: first, adding: false)
        XCTAssertEqual(replies.parentIDs, [first.id], "a plain reply replaces the set")
        XCTAssertFalse(replies.isMerge)
    }

    /// RFC 001 §2.5: only the first message in a room may be parentless, and a
    /// plain message continues the *topic's* frontier rather than the newest row
    /// this device happens to hold.
    @MainActor
    func testPlainMessagesContinueTheStreamAndRepliesNameTheirParents() {
        XCTAssertEqual(
            AppModel.parents(replyingTo: ReplySet(), frontier: [], fallback: []), [],
            "an empty room takes a root"
        )

        let older = entry(id: 1)
        let newest = entry(status: .pending(attempts: 0), id: 2)
        let refused = entry(status: .refused(refusal: .wholeTopic(topic: Data(repeating: 1, count: 16))), id: 3)
        XCTAssertEqual(
            AppModel.parents(replyingTo: ReplySet(), frontier: [], fallback: [older, newest]),
            [newest.nodeId],
            "a queued row is a valid fallback parent when core cannot name a frontier"
        )
        XCTAssertEqual(
            AppModel.parents(replyingTo: ReplySet(), frontier: [], fallback: [older, newest, refused]),
            [newest.nodeId],
            "a refused draft never becomes a parent"
        )
        // Core's frontier wins over the newest row: the newest row this device holds
        // can be a queued draft in a different topic, and naming it would place the
        // message where the person did not mean.
        XCTAssertEqual(
            AppModel.parents(replyingTo: ReplySet(), frontier: [older.nodeId], fallback: [older, newest]),
            [older.nodeId],
            "the topic's derived frontier is the parent set, not the newest visible row"
        )

        var replies = ReplySet()
        replies.reply(to: StreamRow(entry: older, people: people, sending: false), adding: false)
        XCTAssertEqual(
            AppModel.parents(replyingTo: replies, frontier: [newest.nodeId], fallback: [older, newest]),
            [older.nodeId],
            "a named reply's parents beat the frontier"
        )
    }

    /// ui-direction §1.3: the three short strings, exactly.
    func testShortEncryptionLabels() {
        XCTAssertEqual(EncryptionLabel.text(for: .publicSigned), "Public · unencrypted")
        XCTAssertEqual(EncryptionLabel.text(for: .e2eePrivate), "Encrypted")
        XCTAssertEqual(EncryptionLabel.text(for: .unlistedAuthGated), "Private · hub-hosted")
    }

    func testDemoSignerProducesVerifiableEd25519() throws {
        let message = Data("ctx || digest".utf8)
        let signature = try me.sign(message: message)
        XCTAssertEqual(signature.count, 64)
        XCTAssertEqual(me.author().count, 32)
        let key = try Curve25519PublicKey(rawRepresentation: me.principal)
        XCTAssertTrue(key.isValidSignature(signature, for: message))
        XCTAssertFalse(key.isValidSignature(signature, for: Data("tampered".utf8)))
    }
}

import CryptoKit

private typealias Curve25519PublicKey = Curve25519.Signing.PublicKey
