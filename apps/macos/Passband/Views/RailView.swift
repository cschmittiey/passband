import SwiftUI

/// The left rail: only the user's tuned working set, never a channel tree.
///
/// Unread is shown here first (ui-direction §1.2): Counts, Dots, Rhythm or Off,
/// decided per room by the global setting plus any override from the Attention
/// inspector. It counts on this device, from rows the app already holds.
struct RailView: View {
    @Bindable var model: AppModel

    var body: some View {
        List(selection: $model.selectedRoomID) {
            ForEach(RailSection.allCases, id: \.self) { section in
                let rooms = model.rooms.filter { $0.section == section }
                if !rooms.isEmpty {
                    Section(section.rawValue) {
                        ForEach(rooms) { room in
                            RailRow(room: room, presentation: model.presentation(for: room))
                                .tag(Optional(room.id))
                        }
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .onChange(of: model.selectedRoomID) { _, _ in
            model.roomSelectionDidChange()
        }
        .accessibilityLabel("Rooms")
    }
}

private struct RailRow: View {
    let room: Room
    let presentation: UnreadPresentation

    var body: some View {
        Label {
            HStack(spacing: Theme.Spacing.sm) {
                Text(room.name).themeFont(Theme.TypeScale.bodyMd)
                Spacer(minLength: Theme.Spacing.sm)
                UnreadIndicator(presentation: presentation)
            }
        } icon: {
            Image(systemName: room.symbol)
        }
        .accessibilityLabel(accessibilityText)
    }

    private var accessibilityText: String {
        var parts = [room.name]
        if let visibility = room.visibility {
            parts.append(EncryptionLabel.text(for: visibility))
        }
        switch presentation {
        case .none:
            break
        case let .count(count):
            parts.append(count == 1 ? "1 new message" : "\(count) new messages")
        case .dot:
            parts.append("new messages")
        case .rhythmUnavailable:
            parts.append("activity rhythm is unavailable in this build")
        }
        return parts.joined(separator: ", ")
    }
}

/// One unread mark: a number, a dot, the Rhythm slot, or nothing.
///
/// Every form is plain ink. Purple stays reserved for the encryption lock
/// (ui-direction §1.3), so unread never borrows it.
struct UnreadIndicator: View {
    let presentation: UnreadPresentation

    var body: some View {
        switch presentation {
        case .none:
            EmptyView()
        case let .count(count):
            Text("\(count)")
                .themeFont(Theme.TypeScale.caption)
                .monospacedDigit()
                .foregroundStyle(Roles.ink)
                .accessibilityHidden(true)
        case .dot:
            Circle()
                .fill(Roles.inkSecondary)
                .frame(width: Layout.unreadDot, height: Layout.unreadDot)
                .accessibilityHidden(true)
        case let .rhythmUnavailable(reason):
            RhythmSlotUnavailable(reason: reason)
        }
    }
}

/// The Rhythm slot without its inputs: a flat baseline, so the row keeps its
/// width and the mode is visibly chosen rather than silently dropped.
///
/// A real sparkline needs `TopicRhythm` (RFC 001 §4.1) from core; drawing one
/// from raw timestamps in Swift would invent a liveness score the protocol
/// deliberately keeps on the server (ui-direction §3.6, #92).
private struct RhythmSlotUnavailable: View {
    let reason: String

    var body: some View {
        Path { path in
            path.move(to: CGPoint(x: 0, y: Layout.unreadDot / 2))
            path.addLine(to: CGPoint(x: Layout.rhythmSlotWidth, y: Layout.unreadDot / 2))
        }
        .stroke(Roles.inkTertiary, lineWidth: 1)
        .frame(width: Layout.rhythmSlotWidth, height: Layout.unreadDot)
        .help(reason)
        .accessibilityLabel("Activity rhythm unavailable")
    }
}
