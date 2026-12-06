import AppKit
import SwiftUI

/// One row. Messages and system events share every action; a system event
/// is only drawn more compactly (ui-direction §1.1, REQ-DAG-14).
struct StreamRowView: View {
    let row: StreamRow
    let model: AppModel
    @State private var hovering = false

    private var isReplyTarget: Bool {
        model.replies.parentIDs.contains(row.id)
    }

    var body: some View {
        Group {
            switch row.presentation {
            case .systemEvent:
                SystemEventBody(row: row)
            case .message, .bodyUnavailable:
                MessageBody(row: row)
            }
        }
        .padding(.vertical, row.presentation == .systemEvent ? Theme.Spacing.xs / 2 : Theme.Spacing.xs)
        .padding(.horizontal, Theme.Spacing.sm)
        .background {
            RoundedRectangle(cornerRadius: Theme.Radius.md)
                .fill(isReplyTarget ? Roles.accentSoft : Color.clear)
        }
        .overlay(alignment: .topTrailing) {
            if hovering {
                RowActions(row: row, model: model)
                    .padding(.trailing, Theme.Spacing.sm)
                    .offset(y: -Theme.Spacing.sm)
            }
        }
        .onHover { hovering = $0 }
        .contextMenu { RowMenu(row: row, model: model) }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
        .accessibilityActions {
            Button("Reply") { model.reply(to: row, adding: false) }
            Button("Add to reply") { model.reply(to: row, adding: true) }
            Button("Show info") { model.inspect(row) }
        }
    }

    private var accessibilityText: String {
        var parts = [row.authorName, row.authoredAt.formatted(date: .omitted, time: .shortened)]
        if row.presentation == .systemEvent {
            parts.insert("System event", at: 0)
        }
        // VoiceOver reads the whole body, not the truncated chip excerpt.
        parts.append(row.presentation == .message ? (row.text ?? "") : row.excerpt)
        if !row.delivery.isSettled {
            parts.append(row.delivery.label)
        }
        if isReplyTarget {
            parts.append("in your reply")
        }
        return parts.joined(separator: ", ")
    }
}

private struct MessageBody: View {
    let row: StreamRow

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Avatar(name: row.authorName)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                    Text(row.authorName)
                        .themeFont(Theme.TypeScale.titleBar)
                        .foregroundStyle(Roles.ink)
                    Text(row.authoredAt, format: .dateTime.hour().minute())
                        .themeFont(Theme.TypeScale.bodySm)
                        .monospacedDigit()
                        .foregroundStyle(Roles.inkTertiary)
                    if !row.delivery.isSettled {
                        DeliveryChip(state: row.delivery)
                    }
                }
                switch row.presentation {
                case .message:
                    Text(row.text ?? "")
                        .themeFont(Theme.TypeScale.bodyMd)
                        .foregroundStyle(Roles.ink)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                case .bodyUnavailable, .systemEvent:
                    Text("Body unavailable on this device")
                        .themeFont(Theme.TypeScale.bodySm)
                        .italic()
                        .foregroundStyle(Roles.inkTertiary)
                }
            }
            Spacer(minLength: 0)
        }
    }
}

/// Compact, never inert: the same hover actions, context menu, selection and
/// reply targeting as a message.
private struct SystemEventBody: View {
    let row: StreamRow

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "dot.radiowaves.left.and.right")
                .foregroundStyle(Roles.inkTertiary)
                .frame(width: Layout.avatarSize)
                .accessibilityHidden(true)
            Text(row.text ?? "\(row.authorName) · system event")
                .foregroundStyle(Roles.inkTertiary)
            Text(row.authoredAt, format: .dateTime.hour().minute())
                .monospacedDigit()
                .foregroundStyle(Roles.inkTertiary)
            if !row.delivery.isSettled {
                DeliveryChip(state: row.delivery)
            }
            Spacer(minLength: 0)
        }
        .themeFont(Theme.TypeScale.bodySm)
    }
}

private struct Avatar: View {
    let name: String

    var body: some View {
        Text(String(name.prefix(1)).uppercased())
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.ink)
            .frame(width: Layout.avatarSize, height: Layout.avatarSize)
            .background(Circle().fill(Roles.card))
            .overlay(Circle().strokeBorder(Roles.separator, lineWidth: 0.5))
            .accessibilityHidden(true)
    }
}

struct DeliveryChip: View {
    let state: DeliveryState

    var body: some View {
        HStack(spacing: Theme.Spacing.xs) {
            if state == .sending {
                ProgressView().controlSize(.mini)
            }
            Text(state.label)
        }
        .themeFont(Theme.TypeScale.caption)
        .foregroundStyle(foreground)
        .padding(.horizontal, Theme.Spacing.xs)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.xs).fill(background))
    }

    private var foreground: Color {
        switch state {
        case .refused: Roles.danger
        case .retrying, .inOutbox: Roles.warning
        case .sending, .hubAccepted: Roles.inkTertiary
        }
    }

    private var background: Color {
        switch state {
        case .retrying, .inOutbox, .refused: Roles.warningSoft
        case .sending, .hubAccepted: Color.clear
        }
    }
}

/// Floating hover toolbar. Option-click Reply adds a parent instead of
/// replacing the reply (ui-direction §4, multi-parent replies).
private struct RowActions: View {
    let row: StreamRow
    let model: AppModel

    var body: some View {
        HStack(spacing: 0) {
            Button {
                let adding = NSApp.currentEvent?.modifierFlags.contains(.option) ?? false
                model.reply(to: row, adding: adding)
            } label: {
                Label("Reply", systemImage: "arrowshape.turn.up.left")
            }
            .help("Reply (⌥-click to add as another parent)")
            Button {
                model.inspect(row)
            } label: {
                Label("Info", systemImage: "info.circle")
            }
            .help("Show this node in the Context inspector")
        }
        .labelStyle(.iconOnly)
        .buttonStyle(.borderless)
        .padding(.horizontal, Theme.Spacing.xs)
        .padding(.vertical, Theme.Spacing.xs / 2)
        .glassEffect(.regular, in: .capsule)
    }
}

private struct RowMenu: View {
    let row: StreamRow
    let model: AppModel

    var body: some View {
        Button("Reply") { model.reply(to: row, adding: false) }
        Button(model.replies.parentIDs.contains(row.id) ? "Remove from Reply" : "Add to Reply") {
            model.reply(to: row, adding: true)
        }
        Divider()
        Button("Show Info") { model.inspect(row) }
        Button("Copy Node ID") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(row.id.hex, forType: .string)
        }
    }
}
