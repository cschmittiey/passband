import SwiftUI

/// The center stage: the active room through its lens.
struct RoomView: View {
    @Bindable var model: AppModel

    var body: some View {
        Group {
            if let room = model.selectedRoom {
                if room.hasStream {
                    VStack(spacing: 0) {
                        StreamView(model: model)
                        if let error = model.lastError {
                            ErrorStrip(message: error)
                        }
                        ComposerView(model: model, room: room)
                    }
                } else {
                    NotYetView(room: room)
                }
            } else {
                ContentUnavailableView("No room selected", systemImage: "rectangle.stack")
            }
        }
        .background(Roles.canvas)
        .navigationTitle(model.selectedRoom.map { $0.section == .pinned ? "#\($0.name)" : $0.name } ?? "Passband")
        .navigationSubtitle(model.selectedRoom?.visibility.map(EncryptionLabel.text(for:)) ?? "")
    }
}

/// E2EE rooms and Reader are real rail entries whose engine path is not in
/// `passband-core`'s FFI yet. Say so plainly instead of faking a stream.
private struct NotYetView: View {
    let room: Room

    var body: some View {
        ContentUnavailableView {
            Label(room.name, systemImage: room.symbol)
        } description: {
            VStack(spacing: Theme.Spacing.sm) {
                if let visibility = room.visibility {
                    EncryptionLabel(visibility: visibility)
                }
                Text(explanation)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(Roles.inkSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            }
        }
    }

    private var explanation: String {
        switch room.section {
        case .direct, .personal:
            "End-to-end encrypted rooms open in a later build. They need the MLS path in passband-core, "
                + "which the app cannot reach yet; nothing here is sent or stored in the clear meanwhile."
        case .discover:
            "Reader and Discover arrive with the Board lens and guest mode."
        case .pinned:
            "This room has no stream yet."
        }
    }
}

private struct ErrorStrip: View {
    let message: String

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "exclamationmark.triangle.fill").accessibilityHidden(true)
            Text(message).lineLimit(2)
            Spacer()
        }
        .themeFont(Theme.TypeScale.bodySm)
        .foregroundStyle(Roles.warning)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Roles.warningSoft)
        .accessibilityElement(children: .combine)
    }
}

/// The Stream lens (RFC 004 §2.2): rows in core's causal order.
struct StreamView: View {
    @Bindable var model: AppModel

    var body: some View {
        ScrollViewReader { proxy in
            List(selection: $model.selectedRowID) {
                ForEach(model.rows) { row in
                    StreamRowView(row: row, model: model)
                        .tag(Optional(row.id))
                        .id(row.id)
                        .listRowSeparator(.hidden)
                        .listRowBackground(Color.clear)
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .frame(maxWidth: Layout.readingMaxWidth)
            .frame(maxWidth: .infinity)
            .onKeyPress(characters: ["j", "k", "r"]) { press in
                switch press.characters {
                case "j": model.moveSelection(by: 1)
                case "k": model.moveSelection(by: -1)
                default:
                    guard let row = model.selectedRow else { return .ignored }
                    model.reply(to: row, adding: press.modifiers.contains(.option))
                }
                return .handled
            }
            .onChange(of: model.rows.last?.id) { _, last in
                guard let last else { return }
                proxy.scrollTo(last, anchor: .bottom)
            }
            .onChange(of: model.selectedRowID) { _, selected in
                guard let selected else { return }
                proxy.scrollTo(selected)
            }
            .onAppear {
                if let last = model.rows.last?.id {
                    proxy.scrollTo(last, anchor: .bottom)
                }
            }
        }
    }
}
