// SPDX-License-Identifier: AGPL-3.0-only
import XCTest
@testable import Passband

final class AttentionTests: XCTestCase {
    @MainActor
    func testUnreadDefaultsToCountsAndRoomOverridePersists() throws {
        let name = "PassbandTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let prefs = AttentionPreferences(defaults: defaults)
        XCTAssertEqual(prefs.mode(for: .fieldNotes), .counts)
        prefs.setGlobal(.rhythm)
        prefs.setOverride(.dots, for: .workbench)
        let reopened = AttentionPreferences(defaults: defaults)
        XCTAssertEqual(reopened.mode(for: .fieldNotes), .rhythm)
        XCTAssertEqual(reopened.mode(for: .workbench), .dots)
        reopened.setOverride(nil, for: .workbench)
        XCTAssertEqual(reopened.mode(for: .workbench), .rhythm)
    }

    @MainActor
    func testMarkReadPersistsExactIDsNotJustACount() throws {
        let name = "PassbandTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let prefs = AttentionPreferences(defaults: defaults)
        let id = Data(repeating: 25, count: 32)
        prefs.markRead([id], in: .fieldNotes)
        let reopened = AttentionPreferences(defaults: defaults)
        XCTAssertTrue(reopened.hasRead(id, in: .fieldNotes))
        XCTAssertFalse(reopened.hasRead(id, in: .workbench))
        XCTAssertFalse(reopened.hasRead(Data(repeating: 26, count: 32), in: .fieldNotes))
    }
}
