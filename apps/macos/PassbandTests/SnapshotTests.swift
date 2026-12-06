@testable import Passband
import AppKit
import SwiftUI
import XCTest

/// Renders the real window content offscreen into PNGs for review.
///
/// Skipped unless `PASSBAND_SNAPSHOT_DIR` is set (pass it to xcodebuild as
/// `TEST_RUNNER_PASSBAND_SNAPSHOT_DIR=<dir>`). These are pictures for a human,
/// not assertions; the behavior is covered by the other suites.
@MainActor
final class SnapshotTests: XCTestCase {
    private func outputDirectory() throws -> URL {
        guard let path = ProcessInfo.processInfo.environment["PASSBAND_SNAPSHOT_DIR"], !path.isEmpty else {
            throw XCTSkip("set PASSBAND_SNAPSHOT_DIR to render snapshots")
        }
        let url = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func seededModel(hubOnline: Bool = true) async throws -> AppModel {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("passband-snap-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let database = directory.appendingPathComponent("core.sqlite")
        let world = try DemoWorld()
        let hub = DemoHub()
        try await world.seed(databaseURL: database, hub: hub)
        hub.setOnline(hubOnline)
        let client = try CoreClient(databaseURL: database, signer: world.me)
        let model = AppModel(client: client, hub: hub, people: world.people, rooms: world.rooms)
        await model.load()
        return model
    }

    private func render(_ model: AppModel, named name: String, dark: Bool = false, into dir: URL) throws {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1180, height: 720),
            styleMask: [.titled, .closable, .resizable, .miniaturizable, .fullSizeContentView],
            backing: .buffered, defer: false
        )
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.title = "Passband"
        let host = NSHostingView(rootView: RootView(model: model))
        window.contentView = host
        window.orderFrontRegardless()
        for _ in 0 ..< 20 {
            RunLoop.main.run(until: Date().addingTimeInterval(0.05))
        }
        host.layoutSubtreeIfNeeded()
        let frame = window.contentView?.superview ?? host
        guard let rep = frame.bitmapImageRepForCachingDisplay(in: frame.bounds) else {
            return XCTFail("no bitmap for \(name)")
        }
        frame.cacheDisplay(in: frame.bounds, to: rep)
        let png = try XCTUnwrap(rep.representation(using: .png, properties: [:]))
        try png.write(to: dir.appendingPathComponent("\(name).png"))
        window.orderOut(nil)
    }

    func testRenderReviewSnapshots() async throws {
        let dir = try outputDirectory()

        let launch = try await seededModel()
        try render(launch, named: "1-launch-stream-inspector-closed", into: dir)
        try render(launch, named: "1b-launch-dark", dark: true, into: dir)

        let merge = try await seededModel()
        merge.reply(to: merge.rows[1], adding: false)
        merge.reply(to: merge.rows[3], adding: true)
        merge.draft = "Both answers, one reply."
        merge.inspectorMode = .structure
        merge.inspectorPresented = true
        try render(merge, named: "2-merge-reply-structure-inspector", into: dir)
        try render(merge, named: "2b-merge-reply-dark", dark: true, into: dir)

        let context = try await seededModel()
        context.inspect(context.rows[4])
        try render(context, named: "3-context-inspector-node-id", into: dir)

        let offline = try await seededModel(hubOnline: false)
        offline.draft = "Written while the hub is down."
        await offline.send()
        offline.inspect(try XCTUnwrap(offline.rows.last))
        try render(offline, named: "4-offline-in-outbox", into: dir)

        let encrypted = try await seededModel()
        encrypted.selectRoom(encrypted.rooms.first { $0.section == .direct }?.id)
        encrypted.inspectorPresented = true
        try render(encrypted, named: "5-e2ee-dm-label-not-yet", into: dir)
    }
}
