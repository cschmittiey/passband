// SPDX-License-Identifier: AGPL-3.0-only
import XCTest
@testable import Passband

final class PackagingTests: XCTestCase {
    func testBuiltAppSupportsBothPhoneAndPad() {
        XCTAssertEqual(Bundle.main.object(forInfoDictionaryKey: "UIDeviceFamily") as? [Int], [1, 2])
    }
}
