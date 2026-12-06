@testable import Passband
import AppKit
import SwiftUI
import XCTest

/// Regressions from the cross-family review of M1-13a.
@MainActor
final class HardeningTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-hardening-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func row(_ byte: UInt8, people: PeopleDirectory) -> StreamRow {
        StreamRow(
            entry: FfiEntry(
                nodeId: Data(repeating: byte, count: 32), author: people.me, authoredAtMs: 0,
                kind: 0, parents: [], text: "row \(byte)", payloadPresent: true, quotes: [],
                status: .confirmed
            ),
            people: people, sending: false
        )
    }

    /// RFC 001 §2.5 rule 1: at most 16 parents. Core now refuses an
    /// over-limit draft before it is signed (#94) and exports the cap, but the
    /// composer must still stop at 16 rather than let the user build a draft
    /// core will reject.
    func testAReplyNeverOffersASeventeenthParent() throws {
        let people = try DemoWorld().people
        var replies = ReplySet()
        for byte in UInt8(1) ... 17 {
            replies.reply(to: row(byte, people: people), adding: true)
        }
        XCTAssertEqual(replies.targets.count, ReplySet.maxParents)
        XCTAssertTrue(replies.isFull)
        XCTAssertFalse(replies.parentIDs.contains(Data(repeating: 17, count: 32)))
        // Removing one makes room again.
        replies.reply(to: row(1, people: people), adding: true)
        XCTAssertFalse(replies.isFull)
    }

    /// Two Return presses while core is still queuing post the draft once,
    /// and text typed meanwhile is not erased.
    func testDoubleSendPostsOnce() async throws {
        let world = try DemoWorld()
        let hub = DemoHub(online: false)
        let client = try CoreClient(databaseURL: directory.appendingPathComponent("core.sqlite"), signer: world.me)
        let model = AppModel(
            client: client, hub: hub, people: world.people, rooms: world.rooms,
            readStore: ReadStateStore(url: directory.appendingPathComponent("read-state.json"))
        )
        await model.load()

        model.draft = "only once"
        async let first: Void = model.send()
        async let second: Void = model.send()
        _ = await (first, second)

        XCTAssertEqual(model.rows.filter { $0.text == "only once" }.count, 1)
        let queued = try await client.outboxLength()
        XCTAssertEqual(queued, 1)
        XCTAssertEqual(model.draft, "")
    }

    /// Bootstrap runs once per instance, seeds into a staging folder, and a
    /// relaunch over an existing store never reseeds or deletes it.
    func testBootstrapSeedsOnceAndNeverReseeds() async throws {
        let environment = ["PASSBAND_DATA_DIR": directory.path]
        let bootstrap = AppBootstrap()
        async let first: Void = bootstrap.start(environment: environment)
        async let second: Void = bootstrap.start(environment: environment)
        _ = await (first, second)

        let model = try XCTUnwrap(bootstrap.model)
        XCTAssertEqual(model.rows.count, 5)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.appendingPathComponent("seeding").path))

        // Another window (or a reopened one) must not swap the model out from
        // under a half-written message.
        model.draft = "half written"
        await bootstrap.start(environment: environment)
        XCTAssertTrue(bootstrap.model === model)
        XCTAssertEqual(bootstrap.model?.draft, "half written")
        model.draft = ""

        model.draft = "kept across launches"
        await model.send()

        let relaunch = AppBootstrap()
        await relaunch.start(environment: environment)
        let again = try XCTUnwrap(relaunch.model)
        XCTAssertEqual(again.rows.count, 6, "the existing store is reopened, not reseeded")
        XCTAssertTrue(again.rows.contains { $0.text == "kept across launches" })
    }

    // MARK: Contrast

    private func resolved(_ color: Color, dark: Bool) -> NSColor {
        var out = NSColor.black
        let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)!
        appearance.performAsCurrentDrawingAppearance {
            out = NSColor(color).usingColorSpace(.sRGB) ?? .black
        }
        return out
    }

    private func luminance(_ color: NSColor) -> Double {
        func channel(_ value: CGFloat) -> Double {
            let c = Double(value)
            return c <= 0.03928 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * channel(color.redComponent) + 0.7152 * channel(color.greenComponent)
            + 0.0722 * channel(color.blueComponent)
    }

    private func contrast(_ foreground: Color, on background: Color, dark: Bool) -> Double {
        let a = luminance(resolved(foreground, dark: dark))
        let b = luminance(resolved(background, dark: dark))
        return (max(a, b) + 0.05) / (min(a, b) + 0.05)
    }

    /// Text/background pairs the views actually draw, in both appearances,
    /// at WCAG AA for body text.
    func testRolePairsMeetAAInBothAppearances() {
        let pairs: [(String, Color, Color)] = [
            ("ink on canvas", Roles.ink, Roles.canvas),
            ("secondary on canvas", Roles.inkSecondary, Roles.canvas),
            ("tertiary on card", Roles.inkTertiary, Roles.card),
            ("secondary on card", Roles.inkSecondary, Roles.card),
            ("ink on card", Roles.ink, Roles.card),
            ("ink on reply tint", Roles.ink, Roles.accentSoft),
            // Row metadata and reply-chip excerpts sit on the reply tint.
            ("tertiary on reply tint", Roles.inkTertiary, Roles.accentSoft),
            ("encrypted on its chip", Roles.encrypted, Roles.encryptedSoft),
            ("warning on its chip", Roles.warning, Roles.warningSoft),
            ("danger on warning chip", Roles.danger, Roles.warningSoft),
        ]
        for dark in [false, true] {
            for (name, foreground, background) in pairs {
                let ratio = contrast(foreground, on: background, dark: dark)
                XCTAssertGreaterThanOrEqual(
                    ratio, 4.5, "\(name) in \(dark ? "dark" : "light") is \(String(format: "%.2f", ratio)):1"
                )
            }
        }
    }

    /// The `New · N` divider and the Catch-up card border are rules drawn *on*
    /// the canvas, so they are judged against the canvas, not against a card.
    ///
    /// In light appearance the token separator is Apple's deliberately subtle
    /// rule (1.4:1 against white) and that is the design system's choice, not
    /// this build's to change. Dark appearance is the bug this guards: the
    /// elevated-surface gray that `Roles.separator` resolves to there lands at
    /// 1.19:1 on `surfaceDark`, so the boundary row — the entire point of the
    /// divider — disappeared. `Roles.hairline` uses the separator gray in both.
    func testHairlineIsVisibleOnTheCanvas() {
        // Dark is where the old token failed, so it carries the real threshold.
        let dark = contrast(Roles.hairline, on: Roles.canvas, dark: true)
        XCTAssertGreaterThanOrEqual(
            dark, 3, "the New · N divider in dark is \(String(format: "%.2f", dark)):1"
        )
        XCTAssertLessThan(
            contrast(Roles.separator, on: Roles.canvas, dark: true), 2,
            "Roles.separator is an elevated-surface gray; reusing it for a rule hides the divider"
        )
        // Light stays a subtle rule, but it must not vanish either.
        let light = contrast(Roles.hairline, on: Roles.canvas, dark: false)
        XCTAssertGreaterThanOrEqual(
            light, 1.4, "the New · N divider in light is \(String(format: "%.2f", light)):1"
        )
    }
}
