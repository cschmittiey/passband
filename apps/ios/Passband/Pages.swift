// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI

struct RoomRoute: Hashable {
    let room: DemoRoom
    var anchor: Data? = nil
}

struct ResonancePage: View {
    let model: PhoneModel
    @State private var showProposal = false

    var body: some View {
        PageColumn {
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                DemoTag()
                Text("What needs you")
                    .font(.title2.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityIdentifier("resonance-intro")
                Text("Replies and decisions first. Room activity stays below.")
                    .foregroundStyle(.secondary)
            }
            PageSection(title: "Replies linked to you") {
                if model.repliesLinkedToYou(.fieldNotes).isEmpty && model.repliesLinkedToYou(.workbench).isEmpty {
                    Text("No unread replies are linked to your messages.").foregroundStyle(.secondary)
                }
                ForEach([DemoRoom.fieldNotes, .workbench]) { room in
                    ForEach(model.repliesLinkedToYou(room)) { row in
                        NavigationLink(value: RoomRoute(room: room, anchor: row.id)) {
                            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                                Label("\(model.person(row.author).name) · \(room.title)", systemImage: "arrowshape.turn.up.left")
                                    .font(.subheadline.weight(.semibold))
                                Text(row.body).font(.body).foregroundStyle(.primary)
                            }
                            .sampleCard()
                        }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("direct-reply")
                    }
                }
            }
            PageSection(title: "Proposals") {
                Button { showProposal = true } label: {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Label("Give the north route its own topic", systemImage: "point.3.connected.trianglepath.dotted")
                            .font(.subheadline.weight(.semibold))
                        Text("Sample proposal · Preview only").font(.subheadline).foregroundStyle(.secondary)
                    }
                    .sampleCard()
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("proposal-card")
            }
            PageSection(title: "History requests") {
                Label("History requests aren't available in this offline demo.", systemImage: "clock.arrow.circlepath")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            Divider().overlay(PhoneTheme.rule)
            PageSection(title: "Room rhythm") {
                Text("Activity from the sample rooms, not things you need to answer.")
                    .font(.subheadline).foregroundStyle(.secondary)
                ForEach([DemoRoom.fieldNotes, .workbench]) { room in
                    NavigationLink(value: RoomRoute(room: room)) { RoomsRow(model: model, room: room) }
                        .buttonStyle(.plain)
                }
            }
        }
        .navigationTitle("Resonance")
        .navigationDestination(for: RoomRoute.self) { RoomPage(model: model, route: $0) }
        .sheet(isPresented: $showProposal) { ProposalSheet(model: model) }
    }
}

struct RoomsPage: View {
    let model: PhoneModel

    var body: some View {
        PageColumn {
            DemoTag()
            PageSection(title: "Spaces") {
                Text("Two sample rooms. Drafts use a sample identity and stay on this device.")
                    .foregroundStyle(.secondary).accessibilityIdentifier("rooms-list")
                ForEach([DemoRoom.fieldNotes, .workbench]) { room in
                    NavigationLink(value: RoomRoute(room: room)) { RoomsRow(model: model, room: room) }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("room-\(room.rawValue)")
                }
            }
        }
        .navigationTitle("Rooms")
        .navigationDestination(for: RoomRoute.self) { RoomPage(model: model, route: $0) }
    }
}

private struct RoomsRow: View {
    let model: PhoneModel
    let room: DemoRoom

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline) {
                detail.fixedSize(horizontal: true, vertical: false)
                Spacer(minLength: Theme.Spacing.md)
                unread
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) { detail; unread }
        }
        .sampleCard()
    }

    private var detail: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Label(room.title, systemImage: room.symbol).font(.headline)
            EncryptionLabel(visibility: room.visibility).font(.subheadline)
        }
    }

    private var unread: some View {
        UnreadIndicator(unreadCount: model.unread(room).count, mode: model.preferences.mode(for: room))
    }
}

struct ReaderPage: View {
    let model: PhoneModel
    @State private var askToSignUp = false

    var body: some View {
        PageColumn {
            DemoTag()
            PageSection(title: "Discover") {
                Text("Guest mode").font(.subheadline.weight(.semibold)).accessibilityIdentifier("guest-mode")
                Text("Read the public sample board without an account. No Hub is connected.")
                    .foregroundStyle(.secondary)
            }
            PageSection(title: "Reading Room") {
                EncryptionLabel(visibility: .publicSigned).font(.subheadline)
                ForEach(model.guestPosts) { row in
                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        Text(row.body).font(.system(.title3, design: .serif))
                        ViewThatFits(in: .horizontal) {
                            HStack { bookmark(row.id).fixedSize(); reply.fixedSize() }
                            VStack(alignment: .leading) { bookmark(row.id); reply }
                        }
                        .buttonStyle(.bordered)
                    }
                    .sampleCard()
                }
            }
        }
        .navigationTitle("Reader")
        .sheet(isPresented: $askToSignUp) { PasskeyGate() }
    }

    private func bookmark(_ id: Data) -> some View {
        let saved = model.preferences.isBookmarked(id)
        return Button { model.preferences.toggleBookmark(id) } label: {
            Label(saved ? "Saved on device" : "Save on device", systemImage: saved ? "bookmark.fill" : "bookmark")
        }
        .accessibilityIdentifier("reader-bookmark")
    }

    private var reply: some View {
        Button { askToSignUp = true } label: { Label("Reply", systemImage: "arrowshape.turn.up.left") }
            .accessibilityIdentifier("guest-reply")
    }
}

private struct PasskeyGate: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            PageColumn {
                DemoTag()
                PageSection(title: "A passkey is needed to reply") {
                    Text("Passkey setup isn't connected in this demo. You can keep reading, and saved posts stay on this device.")
                        .accessibilityIdentifier("passkey-unavailable")
                }
                Button("Keep reading") { dismiss() }.buttonStyle(.bordered)
            }
            .navigationTitle("Guest mode")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

struct PrivatePage: View {
    var body: some View {
        PageColumn {
            DemoTag()
            PageSection(title: "End-to-end encrypted spaces") {
                Text("Encrypted spaces aren't connected in this build.")
                    .foregroundStyle(.secondary).accessibilityIdentifier("encrypted-unavailable")
                feature("Direct messages", icon: "bubble.left", detail: "Private conversations aren't available in this demo.")
                feature("Saved Vault", icon: "archivebox", detail: "You can save a post in Reader, but you can't sync it between devices in this demo.")
            }
            Text("No private contents are stored or shown by this demo.")
                .font(.subheadline).foregroundStyle(.secondary)
        }
        .navigationTitle("Private")
    }

    private func feature(_ title: String, icon: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Label(title, systemImage: icon).font(.headline)
            EncryptionLabel(visibility: .e2eePrivate).font(.subheadline)
            Text(detail).foregroundStyle(.secondary)
        }
        .sampleCard()
    }
}

struct ProposalSheet: View {
    let model: PhoneModel
    @State private var preview: FfiCarvePreview?
    @State private var error: String?
    @State private var loading = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            PageColumn {
                DemoTag()
                PageSection(title: "Give the north route its own topic") {
                    Text("A sample restructuring of Field Notes. This is not a signed Proposal or a pending decision.")
                }
                Button("Preview", action: previewProposal)
                    .buttonStyle(.bordered)
                    .disabled(loading)
                    .accessibilityIdentifier("proposal-preview")
                if let preview { CarveResult(result: preview, rows: model.rows(.fieldNotes), suggestedName: "north-route") }
                if let error { Text(error).foregroundStyle(.secondary) }
                if loading { ProgressView("Checking the sample graph") }
                if preview != nil {
                    // r[related req-agt-08] No unverified principal can approve here.
                    Button("Approve") {}.disabled(true)
                    Text("Approval is unavailable: no Hub or verified approval authority is connected.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Sample proposal")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }

    private func previewProposal() {
        guard !loading else { return }
        loading = true
        error = nil
        Task {
            defer { loading = false }
            do {
                let event = model.rows(.fieldNotes).first(where: \.isSystemEvent)
                guard let event else { throw DemoCoreError.roomUnavailable }
                preview = try await model.preview(.fieldNotes, tops: [event.id])
            } catch {
                self.error = "Passband couldn't preview the sample graph. Try again."
            }
        }
    }
}
