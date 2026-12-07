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
        InspectorSection(title: "Quote") {
            QuoteFacts(model: model)
        }
        InspectorSection(title: "Selection") {
            SelectionFacts(model: model)
        }
        InspectorSection(title: "Carve") {
            CarveFacts(model: model)
        }
        if let row = model.selectedRow, let context = model.replyContext(for: row) {
            InspectorSection(title: "This message answers") {
                Text(context.label)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(Roles.ink)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(context.parents, id: \.id) { parent in
                    Fact(
                        label: parent.authorName ?? "Not on this device",
                        value: parent.id.hex, mono: true
                    )
                }
            }
        }
    }
}

/// The partial quote being composed, and how to make one.
private struct QuoteFacts: View {
    let model: AppModel

    var body: some View {
        if let quote = model.quote {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(quote.label)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.ink)
                    .fixedSize(horizontal: false, vertical: true)
                // The byte span is what travels into the signed payload
                // (RFC 001 §2.2), so it is shown rather than hidden: a wrong
                // offset here is an unfixable quote later.
                Fact(label: "UTF-8 span", value: "\(quote.span.start)..<\(quote.span.end)", mono: true)
                Button("Remove quote") { model.clearQuote() }
                    .buttonStyle(.link)
                    .themeFont(Theme.TypeScale.bodySm)
            }
        } else {
            Text(
                "Select text in a message, then Quote in reply. The span travels as UTF-8 bytes of "
                    + "that message (RFC 001 §2.2), so it stays exact through emoji and accents."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Which rows a carve would take, and why that cannot be resolved yet.
private struct SelectionFacts: View {
    let model: AppModel

    var body: some View {
        if model.selectionMode {
            Fact(label: "Selected", value: "\(model.selection.count)")
            if !model.canResolveCarveSelection {
                Text(
                    "Clicking a row should add it and everything below it in the same topic, and "
                        + "Shift-click should add a range. That closure is the carve solver's job "
                        + "(RFC 001 §3.4), not this app's, and core does not expose it — so a click "
                        + "records the row without guessing the run."
                )
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.warning)
                .fixedSize(horizontal: false, vertical: true)
            }
            Button("Done selecting") { model.toggleSelectionMode() }
                .buttonStyle(.link)
                .themeFont(Theme.TypeScale.bodySm)
        } else {
            Button("Select messages to carve (S)") { model.toggleSelectionMode() }
                .themeFont(Theme.TypeScale.bodyMd)
            Text("Selection mode: click a message, Shift-click to extend. System events select like any other row.")
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Preview → Approve, with each refusal's recovery inline.
private struct CarveFacts: View {
    let model: AppModel

    var body: some View {
        if !CarveFlowAvailability.isAvailable {
            // The honest reason: no topics exist in a client store, so no carve
            // can be previewed. Naming the missing FFI call is more useful than
            // a disabled button with no explanation.
            Text(CarveFlowAvailability.missing)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.warning)
                .fixedSize(horizontal: false, vertical: true)
        }
        if let refusal = model.selection.refusal ?? model.carveFlow.refusal {
            let explanation = refusal.explanation
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(explanation.summary)
                    .themeFont(Theme.TypeScale.titleBar)
                    .foregroundStyle(Roles.warning)
                Text(explanation.detail)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let recovery = explanation.recovery {
                    // The one-click fix, attached to the offending node rather
                    // than a toast (ui-direction §3.5). It is offered only where
                    // the app can really perform it.
                    Button(recovery.title) { }
                        .themeFont(Theme.TypeScale.bodySm)
                        .disabled(true)
                        .help("Recovery runs once the carve flow can preview a selection.")
                }
            }
        }
        if !model.selection.isEmpty, CarveFlowAvailability.isAvailable {
            TextField("New topic name", text: Bindable(model).carveFlow.slug)
                .textFieldStyle(.roundedBorder)
            HStack(spacing: Theme.Spacing.sm) {
                Button("Preview") {
                    Task { await model.previewCarve() }
                }
                Button("Approve") {
                    Task { await model.apply(model.carveFlow.verb) }
                }
                .disabled(!model.canCommitCarve)
            }
            .themeFont(Theme.TypeScale.bodySm)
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
