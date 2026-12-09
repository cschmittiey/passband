// Renders the design-token evidence pictures: every type scale as the app lays
// it out, and a warning chip, in both appearances.
//
// This exists because the #93 evidence has to be reproducible at a *review* head
// without a cargo or Xcode build (a worktree's `.target` must not be built, per
// AGENTS.md). It compiles the app's own theme sources, so the pictures come from
// the same tokens and the same `themeFont` modifier the app uses:
//
//   swiftc -o /tmp/render-theme-samples \
//     apps/macos/Passband/Theme/Theme.swift \
//     apps/macos/Passband/Theme/ThemeRoles.swift \
//     apps/macos/Passband/Theme/ThemeSupport.swift \
//     apps/macos/scripts/render-theme-samples.swift
//   /tmp/render-theme-samples <output-dir>
//
// The pictures are for a human, not assertions — behaviour is covered by
// HardeningTests. Nothing here is committed as an image; attach the output.
//
// This file lives outside `Passband/`, so check-theme.sh's literal-colour and
// font-size scans do not apply to it. It still uses only `Roles`/`Theme` values.

import AppKit
import SwiftUI

private struct SampleSheet: View {
    private let scales: [(String, TypeToken)] = [
        ("h1 · 24 / 1.2", Theme.TypeScale.h1),
        ("h2 · 17 / 1.3", Theme.TypeScale.h2),
        ("title-bar · 15 / 1.3", Theme.TypeScale.titleBar),
        ("board-headline · 22 / 1.25", Theme.TypeScale.boardHeadline),
        ("body-md · 14 / 1.45", Theme.TypeScale.bodyMd),
        ("body-sm · 12.5 / 1.4", Theme.TypeScale.bodySm),
        ("caption · 11.5 / 1.3", Theme.TypeScale.caption),
        ("mono · 12.5 / 1.5", Theme.TypeScale.mono),
    ]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
            Text("Type scales and a warning chip")
                .themeFont(Theme.TypeScale.titleBar)
                .foregroundStyle(Roles.ink)

            ForEach(Array(scales.enumerated()), id: \.offset) { _, entry in
                VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                    Text(entry.0)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                    // Two lines, so the line height a scale asks for is visible
                    // rather than collapsed into a single glyph run.
                    Text("Hub outage, queued outbox, and labeler blur chips sit on this line.\nSecond line: the spacing between these two is the exported lineHeight.")
                        .themeFont(entry.1)
                        .foregroundStyle(Roles.ink)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Text("Warning ink on a surface")
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(Roles.warning)
                HStack(spacing: Theme.Spacing.sm) {
                    // The chip keeps its light fill in both appearances, so its
                    // label stays the light warning ink (DESIGN.md).
                    Text("Warning")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.warningOnChip)
                        .padding(.horizontal, Theme.Spacing.xs)
                        .padding(.vertical, 2)
                        .background(
                            RoundedRectangle(cornerRadius: Theme.Radius.xs)
                                .fill(Roles.warningSoft)
                        )
                    Text("accent on card")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.accent)
                    Text("secondary")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkSecondary)
                }
            }
            .padding(Theme.Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: Theme.Radius.md).fill(Roles.card))
        }
        .padding(Theme.Spacing.xl)
        // Width fixed, height follows the content: a guessed height clipped the
        // last scales and the chip row.
        .frame(width: 720, alignment: .topLeading)
        .fixedSize(horizontal: false, vertical: true)
        .background(Roles.canvas)
    }
}

private func render(dark: Bool, to url: URL) throws {
    let host = NSHostingView(rootView: SampleSheet())
    let fitting = host.fittingSize
    let size = NSSize(width: max(720, fitting.width), height: max(200, fitting.height))
    let window = NSWindow(
        contentRect: NSRect(origin: .zero, size: size),
        // Borderless: no title bar, so the picture is only the design sheet.
        styleMask: [.borderless],
        backing: .buffered, defer: false
    )
    window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    window.contentView = host
    window.setContentSize(size)
    window.orderFrontRegardless()
    for _ in 0 ..< 20 {
        RunLoop.main.run(until: Date().addingTimeInterval(0.05))
    }
    host.layoutSubtreeIfNeeded()
    guard let rep = window.contentView?.bitmapImageRepForCachingDisplay(in: host.bounds) else {
        fatalError("no bitmap for \(dark ? "dark" : "light")")
    }
    host.cacheDisplay(in: host.bounds, to: rep)
    guard let png = rep.representation(using: .png, properties: [:]) else {
        fatalError("no png for \(dark ? "dark" : "light")")
    }
    try png.write(to: url)
    window.orderOut(nil)
}

@main
private struct Harness {
    static func main() throws {
        guard CommandLine.arguments.count >= 2 else {
            FileHandle.standardError.write(Data("usage: render-theme-samples <output-dir>\n".utf8))
            exit(2)
        }
        let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)

        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        try render(
            dark: false,
            to: directory.appendingPathComponent("typography-and-warning-chip-light.png")
        )
        try render(
            dark: true,
            to: directory.appendingPathComponent("typography-and-warning-chip-dark.png")
        )
        print("wrote 2 samples to \(directory.path)")
    }
}
