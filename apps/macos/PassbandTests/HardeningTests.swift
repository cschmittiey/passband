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
            // The rail draws its rows on its own surface, not on the canvas.
            ("ink on sidebar", Roles.ink, Roles.sidebar),
            ("secondary on canvas", Roles.inkSecondary, Roles.canvas),
            ("tertiary on card", Roles.inkTertiary, Roles.card),
            ("secondary on card", Roles.inkSecondary, Roles.card),
            ("ink on card", Roles.ink, Roles.card),
            ("ink on reply tint", Roles.ink, Roles.accentSoft),
            // Row metadata and reply-chip excerpts sit on the reply tint.
            ("tertiary on reply tint", Roles.inkTertiary, Roles.accentSoft),
            // Text that draws straight on a surface, not on a chip.
            ("accent on card", Roles.accent, Roles.card),
            ("warning on canvas", Roles.warning, Roles.canvas),
            ("warning on card", Roles.warning, Roles.card),
            // ...and the chips, which keep their light fill in both appearances.
            ("encrypted on its chip", Roles.encrypted, Roles.encryptedSoft),
            ("warning on its chip", Roles.warningOnChip, Roles.warningSoft),
            ("danger on warning chip", Roles.danger, Roles.warningSoft),
            // Copy inside a warning/refusal note. The cream fill is the *same*
            // token in both appearances, so ink that switches with appearance
            // fails here: `inkSecondary` is the light separator gray in dark mode,
            // which is 1.31:1 on this fill. Both a refusal note (13c) and a
            // proposal card's reasons (13d) draw this pair.
            ("ink on warning chip", Roles.inkOnWarning, Roles.warningSoft),
            // The warning chip's *heading* stays on the warning ink pair above;
            // the chip's body copy is what `inkOnWarning` is for.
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

    /// #93: the export carries DESIGN.md's dark accents, and the roles use them.
    ///
    /// The single light accent on a dark surface was the defect this closes:
    /// `primary` was 2.35:1 on the elevated card, `warning` 2.05:1. Asserting
    /// the resolved dark value *is* the exported dark token is what stops a
    /// future edit from quietly reverting to one value for both appearances.
    func testDarkAppearanceUsesTheExportedDarkAccents() {
        let expected: [(String, Color, TokenColor)] = [
            ("accent", Roles.accent, Theme.Palette.primaryDark),
            ("warning", Roles.warning, Theme.Palette.warningDark),
            ("healthy", Roles.healthy, Theme.Palette.signedOkDark),
            // The rail keeps its own dark surface: DESIGN.md's dark sidebar is
            // #2A2A2D, not the elevated card gray it used to borrow.
            ("sidebar", Roles.sidebar, Theme.Palette.surfaceSidebarDark),
        ]
        for (name, role, token) in expected {
            let dark = resolved(role, dark: true)
            XCTAssertEqual(dark.redComponent, CGFloat(token.red), accuracy: 0.0005, "\(name) red in dark")
            XCTAssertEqual(dark.greenComponent, CGFloat(token.green), accuracy: 0.0005, "\(name) green in dark")
            XCTAssertEqual(dark.blueComponent, CGFloat(token.blue), accuracy: 0.0005, "\(name) blue in dark")
        }
        // The light values are untouched: this issue adds dark variants, it does
        // not change what light appearance draws.
        let lightAccent = resolved(Roles.accent, dark: false)
        XCTAssertEqual(lightAccent.redComponent, CGFloat(Theme.Palette.primary.red), accuracy: 0.0005)
        XCTAssertEqual(lightAccent.greenComponent, CGFloat(Theme.Palette.primary.green), accuracy: 0.0005)
        XCTAssertEqual(lightAccent.blueComponent, CGFloat(Theme.Palette.primary.blue), accuracy: 0.0005)
    }

    /// #93: every type scale has a real `lineHeight` from DESIGN.md, and the
    /// *view modifier* lays text out at that line height.
    ///
    /// This measures rendered height through `themeFont`, not the helper's
    /// arithmetic, because the regression it guards is the modifier calling the
    /// wrong thing: with the old `(lineHeight - 1) * size` the helper could be
    /// right while every row on screen was spaced wrong. So the size the
    /// modifier actually resolved is what the line height is judged against —
    /// `@ScaledMetric` rounds up (body-sm's 12.5pt comes out at 13pt), and
    /// judging the nominal size instead would fail for a rounding the token
    /// never promised.
    func testEveryTypeScaleLaysOutAtItsDesignLineHeight() throws {
        let scales: [(String, TypeToken, Double)] = [
            ("h1", Theme.TypeScale.h1, 1.2),
            ("h2", Theme.TypeScale.h2, 1.3),
            ("title-bar", Theme.TypeScale.titleBar, 1.3),
            ("board-headline", Theme.TypeScale.boardHeadline, 1.25),
            ("body-md", Theme.TypeScale.bodyMd, 1.45),
            ("body-sm", Theme.TypeScale.bodySm, 1.4),
            ("caption", Theme.TypeScale.caption, 1.3),
            ("mono", Theme.TypeScale.mono, 1.5),
        ]
        for (name, token, declared) in scales {
            let lineHeight = try XCTUnwrap(token.lineHeight, "\(name) has no lineHeight")
            XCTAssertEqual(lineHeight, declared, accuracy: 0.0001, "\(name) lineHeight is DESIGN.md's")

            let measured = try rendered(layoutOf: token)
            let target = CGFloat(declared) * measured.size
            XCTAssertEqual(
                measured.advance, target, accuracy: 1.5,
                "\(name) lays out at \(String(format: "%.2f", measured.advance))pt per line, "
                    + "DESIGN.md's \(declared)x\(String(format: "%.2f", measured.size))pt is \(String(format: "%.2f", target))pt"
            )
        }
    }

    /// The resolved text size and per-line advance of a token rendered through
    /// `themeFont`, measured from the view layout rather than recomputed here.
    @MainActor
    private func rendered(layoutOf token: TypeToken) throws -> (size: CGFloat, advance: CGFloat) {
        let box = MeasuredText.Box()
        func measure(lines: Int) -> CGFloat {
            let text = String(repeating: "Ag\n", count: lines - 1) + "Ag"
            let host = NSHostingView(rootView: MeasuredText(text: text, token: token, size: box))
            host.layoutSubtreeIfNeeded()
            return host.fittingSize.height
        }
        let one = measure(lines: 1)
        let three = measure(lines: 3)
        return (box.size, (three - one) / 2)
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

/// `themeFont` plus the size it resolved, so a test can judge a line height
/// against the font that was really used.
@MainActor
private struct MeasuredText: View {
    let text: String
    let token: TypeToken
    let size: Box

    final class Box { var size: CGFloat = 0 }

    var body: some View {
        ThemeSizeReporter(token: token, box: size) {
            Text(text).themeFont(token).fixedSize()
        }
    }
}

/// Reports the `@ScaledMetric` size `themeFont` resolves for a token.
@MainActor
private struct ThemeSizeReporter<Content: View>: View {
    let token: TypeToken
    let box: MeasuredText.Box
    @ViewBuilder let content: () -> Content
    @ScaledMetric private var size: CGFloat

    init(token: TypeToken, box: MeasuredText.Box, @ViewBuilder content: @escaping () -> Content) {
        self.token = token
        self.box = box
        self.content = content
        _size = ScaledMetric(wrappedValue: token.size, relativeTo: token.relativeTo)
    }

    var body: some View {
        content().onAppear { box.size = size }
    }
}
