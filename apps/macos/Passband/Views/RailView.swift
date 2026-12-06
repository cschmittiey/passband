import SwiftUI

/// The left rail: only the user's tuned working set, never a channel tree.
struct RailView: View {
    @Bindable var model: AppModel

    var body: some View {
        List(selection: $model.selectedRoomID) {
            ForEach(RailSection.allCases, id: \.self) { section in
                let rooms = model.rooms.filter { $0.section == section }
                if !rooms.isEmpty {
                    Section(section.rawValue) {
                        ForEach(rooms) { room in
                            RailRow(room: room)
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
    }
}

private struct RailRow: View {
    let room: Room

    var body: some View {
        Label {
            Text(room.name).themeFont(Theme.TypeScale.bodyMd)
        } icon: {
            Image(systemName: room.symbol)
        }
        .accessibilityLabel(accessibilityText)
    }

    private var accessibilityText: String {
        guard let visibility = room.visibility else { return room.name }
        return "\(room.name), \(EncryptionLabel.text(for: visibility))"
    }
}
