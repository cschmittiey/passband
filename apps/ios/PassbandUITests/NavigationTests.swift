// SPDX-License-Identifier: AGPL-3.0-only
import XCTest

@MainActor
final class NavigationTests: XCTestCase {
    func testResonanceIsHomeAndEveryTabIsReachable() {
        let app = launch()
        XCTAssertTrue(app.staticTexts["resonance-intro"].waitForExistence(timeout: 8))
        for (tab, marker) in [("Rooms", "rooms-list"), ("Reader", "guest-mode"), ("Private", "encrypted-unavailable"), ("Resonance", "resonance-intro")] {
            open(tab, in: app)
            XCTAssertTrue(app.staticTexts[marker].waitForExistence(timeout: 5), tab)
        }
    }

    func testDirectReplyOpensTheAddressedMessage() {
        let app = launch()
        let item = app.buttons["direct-reply"].firstMatch
        guard item.waitForExistence(timeout: 8) else { return XCTFail("Missing direct reply") }
        item.tap()
        XCTAssertTrue(app.staticTexts["opened-from-resonance"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "café timetable")).firstMatch.exists)
    }

    func testProposalShowsExactPreviewBeforeDisabledApproval() {
        let app = launch()
        let proposal = app.buttons["proposal-card"]
        guard proposal.waitForExistence(timeout: 8) else { return XCTFail("Missing sample proposal") }
        proposal.tap()
        let preview = app.buttons["proposal-preview"]
        XCTAssertTrue(preview.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Approve"].exists)
        preview.tap()
        XCTAssertTrue(app.staticTexts["3 nodes in the carve"].waitForExistence(timeout: 5))
        let approve = app.buttons["Approve"]
        XCTAssertTrue(approve.exists)
        XCTAssertFalse(approve.isEnabled)
    }

    func testGuestSavesLocallyAndHitsGateOnlyWhenReplying() {
        let app = launch()
        open("Reader", in: app)
        let save = app.buttons["reader-bookmark"]
        XCTAssertTrue(save.waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["passkey-unavailable"].exists)
        save.tap()
        XCTAssertTrue(save.label.contains("Saved on device"))
        app.buttons["guest-reply"].tap()
        XCTAssertTrue(app.staticTexts["passkey-unavailable"].waitForExistence(timeout: 5))
        app.buttons["Keep reading"].tap()
        XCTAssertTrue(save.waitForExistence(timeout: 5))
        XCTAssertTrue(save.label.contains("Saved on device"))
    }

    func testSystemEventReplyQueuesAndCanBeCarved() {
        let app = launch()
        openFieldNotes(in: app)
        let eventActions = app.buttons["event-actions"]
        reveal(eventActions, in: app)
        guard eventActions.isHittable else { return XCTFail("No reachable event actions") }
        eventActions.tap()
        app.buttons["Reply"].tap()
        let target = app.staticTexts["reply-target"]
        XCTAssertTrue(target.waitForExistence(timeout: 5))
        XCTAssertTrue(target.label.contains("system event"))
        let composer = app.descendants(matching: .any).matching(identifier: "room-composer").firstMatch
        composer.tap()
        composer.typeText("Welcome from the simulator")
        app.buttons["queue-draft"].tap()
        XCTAssertTrue(app.staticTexts["outbox-status"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["Welcome from the simulator"].exists)

        let selection = app.buttons["carve-selection"]
        guard selection.waitForExistence(timeout: 8), selection.isHittable else {
            return XCTFail("Select must be reachable after queueing a draft")
        }
        selection.tap()
        let event = app.buttons["select-system-event"]
        reveal(event, in: app, upward: false)
        guard event.isHittable else { return XCTFail("No reachable carve event") }
        event.tap()
        app.buttons["carve-preview"].tap()
        XCTAssertTrue(app.staticTexts["3 nodes in the carve"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["carve-outbox-exclusion"].waitForExistence(timeout: 5))
    }

    func testAgentBadgeIsOnProfileNotInline() {
        let app = launch()
        openFieldNotes(in: app)
        let atlas = app.buttons["profile-Atlas"]
        reveal(atlas, in: app)
        guard atlas.isHittable else { return XCTFail("Sample agent profile not reachable") }
        XCTAssertFalse(app.staticTexts["inline-agent"].exists)
        atlas.tap()
        XCTAssertTrue(app.descendants(matching: .any).matching(identifier: "profile-agent").firstMatch.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS %@", "No operator attestation")).firstMatch.exists)
    }

    func testQuoteSheetUsesNativeSelectionAndAppliesQuoteToComposer() {
        let app = launch()
        let item = app.buttons["direct-reply"].firstMatch
        guard item.waitForExistence(timeout: 8) else { return XCTFail("Missing direct reply") }
        item.tap()
        let cell = app.cells.containing(.staticText, identifier: "opened-from-resonance").firstMatch
        let menu = cell.buttons["message-actions"].firstMatch
        reveal(menu, in: app)
        guard menu.isHittable else { return XCTFail("No reachable quote action") }
        menu.tap()
        app.buttons["Quote in reply"].tap()
        let nativeText = app.textViews["quote-source-text"]
        XCTAssertTrue(nativeText.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["use-partial-quote"].isEnabled)
        app.buttons["use-entire-quote"].tap()
        let quote = app.staticTexts["selected-quote"]
        XCTAssertTrue(quote.waitForExistence(timeout: 5))
        XCTAssertTrue(quote.label.contains("café timetable"))
    }

    func testDefaultCountsAndMarkRead() {
        let app = launch()
        open("Rooms", in: app)
        let room = app.buttons["room-49"]
        XCTAssertTrue(room.waitForExistence(timeout: 5))
        // SwiftUI may merge a badge's accessibility label into its parent link.
        XCTAssertTrue(room.label.contains("5 unread") || room.descendants(matching: .any).matching(identifier: "unread-indicator").firstMatch.exists)
        room.tap()
        let mark = app.buttons["mark-room-read"]
        XCTAssertTrue(mark.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["New · 5"].exists)
        mark.tap()
        XCTAssertFalse(app.staticTexts["New · 5"].exists)
    }

    private func launch() -> XCUIApplication {
        let app = XCUIApplication()
        app.launchArguments = ["-ui-testing"]
        app.launch()
        return app
    }

    private func open(_ tab: String, in app: XCUIApplication) {
        let nativeTab = app.tabBars.buttons[tab].firstMatch
        let button = nativeTab.exists ? nativeTab : app.buttons[tab].firstMatch
        XCTAssertTrue(button.waitForExistence(timeout: 8), "Missing \(tab) tab")
        button.tap()
    }

    private func openFieldNotes(in app: XCUIApplication) {
        open("Rooms", in: app)
        let room = app.buttons["room-49"]
        XCTAssertTrue(room.waitForExistence(timeout: 5))
        room.tap()
    }

    private func reveal(_ element: XCUIElement, in app: XCUIApplication, upward: Bool = true) {
        // A full-window swipe can begin on the composer or outside the
        // centered stream on the Duo inner display or an iPad.
        let stream = app.collectionViews.firstMatch
        guard stream.waitForExistence(timeout: 5) else { return }
        let upper = stream.coordinate(withNormalizedOffset: CGVector(dx: 0.48, dy: 0.29))
        let lower = stream.coordinate(withNormalizedOffset: CGVector(dx: 0.48, dy: 0.66))
        for _ in 0..<5 where !element.isHittable {
            (upward ? lower : upper).press(forDuration: 0.05, thenDragTo: upward ? upper : lower)
        }
    }
}
