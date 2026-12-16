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

    /// The row's tint: a selection mark wins over the reply tint, so the two
    /// states cannot be confused while both are on.
    ///
    /// In dark appearance `Roles.accentSoft` resolves to the card colour, so this
    /// fill carries no state there — the left edge bar and the VoiceOver
    /// `isSelected` trait are what survive. That is #93/#123's token gap, not a
    /// choice made here; the bar exists so the state is never colour-only.
    private var tint: Color {
        if isInSelection {
            return Roles.accentSoft
        }
        return isReplyTarget ? Roles.accentSoft : Color.clear
    }

    /// Whether this row is inside the carve run being built.
    private var isInSelection: Bool {
        model.selectionMode && model.selection.contains(row.id)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            switch row.presentation {
            case .systemEvent:
                SystemEventBody(row: row)
            case .message, .bodyUnavailable:
                MessageBody(row: row, model: model)
            }
            // Carve refusal attached directly to the offending row, with its
            // one-click recovery, so it stays visible even with the inspector
            // closed (ui-direction §3.5, #134 finding 1).
            if let carveRefusal = model.carveRefusal(for: row) {
                InlineRefusal(explanation: carveRefusal, model: model)
            }
        }
        .padding(.vertical, row.presentation == .systemEvent ? Theme.Spacing.xs / 2 : Theme.Spacing.xs)
        .padding(.horizontal, Theme.Spacing.sm)
        .background {
            RoundedRectangle(cornerRadius: Theme.Radius.md)
                .fill(tint)
        }
        .overlay(alignment: .leading) {
            // Selection mode's mark, on the edge, so a selected row is readable
            // as selected without repainting the body (which would collide with
            // the reply tint) — and so the state survives dark appearance, where
            // the fill and the card are the same token (#93).
            if isInSelection {
                RoundedRectangle(cornerRadius: Theme.Radius.xs)
                    .fill(Roles.accent)
                    .frame(width: Theme.Spacing.xs / 2)
                    .padding(.vertical, Theme.Spacing.xs)
                    .accessibilityHidden(true)
            }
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
        .contentShape(Rectangle())
        .onTapGesture {
            // In selection mode a click selects instead of opening the
            // inspector: plain selects this row, Shift-click extends the range from
            // the last row touched (ui-direction §4). The closure is core's; this
            // only names which rows the person meant.
            guard model.selectionMode else { return }
            let flags = NSApp.currentEvent?.modifierFlags ?? []
            let extending = flags.contains(.shift)
            Task {
                if extending {
                    await model.extendSelectionRange(to: row)
                } else {
                    await model.select(row)
                }
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
        // The run's members are announced as selected, because the tint alone is
        // not a cue a screen reader can read — and in dark appearance the tint is
        // the card colour until #93 exports dark accents. The left edge bar is the
        // cue that survives both appearances (ui-review-checklist rule 10).
        .accessibilityAddTraits(isInSelection ? .isSelected : [])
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
        if isInSelection {
            parts.append("selected to carve")
        }
        return parts.joined(separator: ", ")
    }
}

private struct MessageBody: View {
    let row: StreamRow
    let model: AppModel

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.sm) {
            Avatar(name: row.authorName)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                    Text(row.authorName)
                        .themeFont(Theme.TypeScale.titleBar)
                        .foregroundStyle(Roles.ink)
                    // Opt-in and off by default (ui-direction §1.4). The profile
                    // badge is unconditional; this one is not.
                    if model.showsInlineAgentBadge(for: row),
                       let identity = model.agentIdentity(for: row.author) {
                        AgentBadge(identity: identity)
                    }
                    Text(row.authoredAt, format: .dateTime.hour().minute())
                        .themeFont(Theme.TypeScale.bodySm)
                        .monospacedDigit()
                        .foregroundStyle(Roles.inkTertiary)
                    if !row.delivery.isSettled {
                        DeliveryChip(state: row.delivery)
                    }
                }
                // What this answers, on the row itself (RFC 001 §2.4): a branch
                // reply is drawn after the message it answers, so position is a
                // lie the timeline can tell — the signed `parents` are not.
                if let line = model.replyLine(for: row) {
                    Text(line)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                        .lineLimit(1)
                }
                switch row.presentation {
                case .message:
                    Text(row.text ?? "")
                        .themeFont(Theme.TypeScale.bodyMd)
                        .foregroundStyle(Roles.ink)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                case let .bodyUnavailable(reason):
                    // A governance node is not a broken message: it has a
                    // payload this build cannot decode, and saying which kind it
                    // is matters more than calling it unavailable. The *reason*
                    // still decides the sentence — a purged proposal is not a
                    // compatibility gap — so a governance row says it in its own
                    // words rather than borrowing the generic line.
                    if let line = row.governanceLine(for: reason) {
                        Text(line)
                            .themeFont(Theme.TypeScale.bodySm)
                            .foregroundStyle(Roles.inkSecondary)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(
                            reason == .purged
                                ? "Payload purged · the envelope and signatures are intact"
                                : "Body unavailable on this device"
                        )
                        .themeFont(Theme.TypeScale.bodySm)
                        .italic()
                        .foregroundStyle(Roles.inkTertiary)
                    }
                case .systemEvent:
                    EmptyView()
                }
                if case let .refused(refusal) = row.delivery {
                    RefusalNote(explanation: refusal.explanation)
                }
            }
            Spacer(minLength: 0)
        }
    }
}

/// A refused row's reason, attached to the row (ui-direction §3.5).
///
/// Never a toast: the sentence and the recovery sit under the node they are
/// about, so scrolling away from a refusal is the only way to lose it.
struct RefusalNote: View {
    let explanation: RefusalExplanation

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(explanation.summary)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.warningOnChip)
            Text(explanation.detail)
                .themeFont(Theme.TypeScale.caption)
                // On the warning panel's cream fill the ink must not switch
                // with appearance (HardeningTests pins it).
                .foregroundStyle(Roles.inkOnWarning)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(explanation.summary). \(explanation.detail)")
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
        case .retrying, .inOutbox: Roles.warningOnChip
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
        if let text = row.text, !text.isEmpty {
            // Selects the whole body. A partial span needs the stream's own text
            // selection, which the composer reads through `quote(range:from:)`.
            Button("Quote in reply") { model.quote(text, from: row) }
        }
        Divider()
        if model.selectionMode {
            if model.selection.contains(row.id) {
                Button("Remove from selection") {
                    Task { await model.removeFromSelection(row) }
                }
            } else {
                Button("Add to selection") {
                    Task { await model.extendSelection(to: row) }
                }
            }
        } else {
            Button("Select to carve (S)") { model.toggleSelectionMode() }
        }
        Divider()
        Button("Show Info") { model.inspect(row) }
        Button("Copy Node ID") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(row.id.hex, forType: .string)
        }
    }
}
