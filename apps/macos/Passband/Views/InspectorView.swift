import SwiftUI

/// One contextual pane, one job at a time (ui-direction §2).
struct InspectorView: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Picker("Inspector", selection: $model.inspectorMode) {
                ForEach(InspectorMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(Theme.Spacing.lg)

            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    switch model.inspectorMode {
                    case .structure: StructurePane(model: model)
                    case .context: ContextPane(model: model)
                    case .attention: AttentionPane(model: model)
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.bottom, Theme.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Roles.card)
    }
}

private struct InspectorSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(title.uppercased())
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            content
        }
    }
}

private struct Fact: View {
    let label: String
    let value: String
    var mono = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(label)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
            Text(value)
                .themeFont(mono ? Theme.TypeScale.mono : Theme.TypeScale.bodyMd)
                .foregroundStyle(Roles.ink)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct ContextPane: View {
    let model: AppModel

    var body: some View {
        if let row = model.selectedRow {
            InspectorSection(title: "Node") {
                Fact(label: "Node ID", value: row.id.hex, mono: true)
                Fact(label: "Kind", value: row.kindName)
                Fact(label: "Author", value: "\(row.authorName) · \(row.author.shortHex)")
                Fact(label: "Authored", value: row.authoredAt.formatted(date: .abbreviated, time: .standard))
                Fact(label: "Delivery", value: row.delivery.label)
            }
        } else {
            Text("Select a message to see its node.")
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
        }
        if let room = model.selectedRoom, let visibility = room.visibility {
            InspectorSection(title: "Room") {
                EncryptionLabel(visibility: visibility)
                Text(EncryptionLabel.custody(for: visibility))
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                Fact(label: "Space ID", value: room.id.hex, mono: true)
            }
        }
        InspectorSection(title: "Hub") {
            HubToggle(model: model)
        }
    }
}

private struct HubToggle: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Toggle(isOn: Binding(
                get: { model.hubOnline },
                set: { online in Task { await model.setHubOnline(online) } }
            )) {
                Text("Demo hub · on this device")
                    .themeFont(Theme.TypeScale.bodyMd)
            }
            .toggleStyle(.switch)
            Text(
                model.hubOnline
                    ? "Accepting writes. It runs inside the app and verifies nothing; a real hub connection comes later."
                    : "Offline. New messages wait in the outbox, signed, and go out when the hub returns."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(model.hubOnline ? Roles.inkSecondary : Roles.warning)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct StructurePane: View {
    let model: AppModel

    var body: some View {
        InspectorSection(title: "Reply") {
            if model.replies.isEmpty {
                Text("Not replying to anything. Option-click Reply on several messages to make one reply with several parents.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Fact(label: "Parents", value: "\(model.replies.targets.count)")
                ForEach(model.replies.targets) { target in
                    Fact(label: target.authorName, value: target.id.hex, mono: true)
                }
            }
        }
        InspectorSection(title: "Carve") {
            Text(
                "passband-core can preview and apply carves and naming ops now, but this app has no "
                    + "selection mode or Preview surface yet. That is the next build (M1-13c), and "
                    + "carve solving stays in core — the app never re-derives it."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct AttentionPane: View {
    let model: AppModel

    var body: some View {
        InspectorSection(title: "Unread") {
            Picker("Show", selection: Binding(
                get: { model.readState.mode },
                set: { model.setGlobalMode($0) }
            )) {
                ForEach(UnreadMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            Text(model.readState.mode == .rhythm ? RhythmAvailability.reason : model.readState.mode.explanation)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Toggle(isOn: Binding(
                get: { model.readState.alwaysCountMentions },
                set: { model.setAlwaysCountMentions($0) }
            )) {
                Text("Always count mentions")
                    .themeFont(Theme.TypeScale.bodyMd)
            }
            .toggleStyle(.switch)
            Text(
                "A mention keeps its number even when the room shows dots or nothing. "
                    + "Direct messages count as mentions."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
            Text(
                "Nothing on the wire says which message mentions you yet (#92), so inside a room the "
                    + "count is unread messages, not mentions. Direct messages are all encrypted and "
                    + "do not open in this build, so no mention number appears yet — the rule is in "
                    + "place for when they do (M1-13e)."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }

        InspectorSection(title: "This room") {
            if let room = model.selectedRoom {
                RoomOverridePicker(model: model, room: room)
            } else {
                Text("Select a room to give it its own setting.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
            }
        }

        InspectorSection(title: "Read position") {
            ReadPositionFacts(model: model)
        }
    }
}

/// The per-room override ui-direction §2 puts in the Attention pane.
private struct RoomOverridePicker: View {
    let model: AppModel
    let room: Room

    var body: some View {
        let override = model.readState.overrideMode(for: room.id)
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Picker("This room", selection: Binding(
                get: { override ?? model.readState.mode },
                set: { model.setMode($0, for: room.id) }
            )) {
                ForEach(UnreadMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.menu)
            Text(
                override == nil
                    ? "@\(room.name) follows the global setting (\(model.readState.mode.title))."
                    : "@\(room.name) is set to \(override?.title ?? "") instead of the global setting."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
            if override != nil {
                Button("Follow the global setting") {
                    model.setMode(nil, for: room.id)
                }
                .buttonStyle(.link)
                .themeFont(Theme.TypeScale.bodySm)
            }
        }
    }
}

private struct ReadPositionFacts: View {
    let model: AppModel

    var body: some View {
        if let room = model.selectedRoom {
            // Agree with the divider: a room read on arrival still has a
            // boundary for this visit, and saying "nothing new" beside a
            // "New · 4" divider would read as a broken count.
            let waiting = model.dividerBoundary(for: room.id)?.count ?? model.unread(room.id).unread
            Fact(
                label: "Waiting here",
                value: waiting == 0 ? "Nothing new" : "\(waiting) from other people"
            )
            Fact(
                label: "Last read",
                value: boundaryText(room: room)
            )
            Text("This position is kept on this device only. Shared multi-device read cursors arrive with the Saved Vault (RFC 008 §5).")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func boundaryText(room: Room) -> String {
        guard let cursor = model.readState.cursor(for: room.id),
              let row = model.rowsByRoom[room.id]?.first(where: { $0.id == cursor })
        else {
            return model.unread(room.id).unread > 0
                ? "Not placed: this device does not hold the last message read here"
                : "Nothing read here yet"
        }
        return "\(row.authorName) · \(row.authoredAt.formatted(date: .abbreviated, time: .shortened))"
    }
}
