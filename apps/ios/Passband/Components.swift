// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI

struct PageColumn<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.xl) { content }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.top, Theme.Spacing.md)
                // Keep the last action clear of the floating tab bar.
                .padding(.bottom, Theme.Spacing.xl * 2)
                .frame(maxWidth: PhoneTheme.readableWidth, alignment: .leading)
                .frame(maxWidth: .infinity)
        }
    }
}

struct PageSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(title).font(.headline).accessibilityAddTraits(.isHeader)
            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct SampleCard: ViewModifier {
    func body(content: Content) -> some View {
        content
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.md)
            .background(PhoneTheme.card, in: RoundedRectangle(cornerRadius: Theme.Radius.md))
    }
}

extension View {
    func sampleCard() -> some View { modifier(SampleCard()) }
}

struct DemoTag: View {
    var body: some View {
        Label("Offline demo", systemImage: "iphone")
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
    }
}

struct UnreadIndicator: View {
    let rows: [RoomRow]
    let unreadCount: Int
    let mode: UnreadMode
    @ScaledMetric(relativeTo: .caption) private var unit: CGFloat = 5

    var body: some View {
        if unreadCount > 0 && mode != .off {
            Group {
                switch mode {
                case .counts:
                    Text(unreadCount, format: .number)
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .padding(.horizontal, Theme.Spacing.sm)
                        .padding(.vertical, Theme.Spacing.xs)
                        .background(PhoneTheme.card, in: Capsule())
                case .dots:
                    Circle().frame(width: unit * 1.5, height: unit * 1.5)
                case .rhythm:
                    HStack(alignment: .bottom, spacing: 2) {
                        ForEach(buckets.indices, id: \.self) { i in
                            Capsule().frame(width: unit * 0.65, height: unit * CGFloat(1 + min(4, buckets[i])))
                        }
                    }
                case .off: EmptyView()
                }
            }
            .foregroundStyle(PhoneTheme.accent)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("\(unreadCount) unread")
            .accessibilityIdentifier("unread-indicator")
        }
    }

    // Five local activity bins relative to the last sample message. These
    // are not server-provided liveness or chronological recency claims.
    private var buckets: [Int] {
        let times = rows.filter { $0.delivery == .sample }.map(\.time)
        guard let end = times.max() else { return [] }
        let start = max(times.min() ?? end, end.addingTimeInterval(-3_600))
        let width = max(1, end.timeIntervalSince(start) / 5)
        var bins = Array(repeating: 0, count: 5)
        for time in times where time >= start {
            bins[min(4, Int(time.timeIntervalSince(start) / width))] += 1
        }
        return bins
    }
}

struct AttentionSettings: View {
    let preferences: AttentionPreferences
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Section("Unread indicators") {
                    Picker("Default", selection: Binding(get: { preferences.global }, set: preferences.setGlobal)) {
                        ForEach(UnreadMode.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .accessibilityIdentifier("default-unread-mode")
                    forRoom(.fieldNotes)
                    forRoom(.workbench)
                }
                Section {
                    Toggle("Show Agent badges in messages", isOn: Binding(get: { preferences.inlineAgents }, set: preferences.setInlineAgents))
                } footer: {
                    Text("Profiles always show the sample Agent badge. Reading settings stay on this device.")
                }
            }
            .navigationTitle("Attention")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }

    private func forRoom(_ room: DemoRoom) -> some View {
        Picker(room.title, selection: Binding(get: { preferences.override(for: room) }, set: { preferences.setOverride($0, for: room) })) {
            Text("Use default").tag(nil as UnreadMode?)
            ForEach(UnreadMode.allCases) { Text($0.rawValue).tag(Optional($0)) }
        }
    }
}

struct ProfileSheet: View {
    let person: DemoPerson
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            PageColumn {
                DemoTag()
                Label(person.name, systemImage: person.isSampleAgent ? "person.crop.circle.badge.questionmark" : "person.crop.circle")
                    .font(.title2.weight(.semibold))
                if person.isSampleAgent {
                    Label("Agent", systemImage: "sparkle").font(.headline).accessibilityIdentifier("profile-agent")
                    // r[related req-agt-06] This sample never displays an operator claim.
                    Text("Sample profile. No operator attestation, capabilities, or signed prompt layers were supplied.")
                        .foregroundStyle(.secondary)
                }
                LabeledContent("Sample key", value: person.id.shortFingerprint).font(.footnote.monospaced())
            }
            .navigationTitle("Profile")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}
