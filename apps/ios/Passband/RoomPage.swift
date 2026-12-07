// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import UIKit

struct RoomPage: View {
    let model: PhoneModel
    let route: RoomRoute
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var composerFocused: Bool
    @State private var draft = ""
    @State private var reply: RoomRow?
    @State private var quote: QuoteSelection?
    @State private var sending = false
    @State private var sendError: String?
    @State private var selecting = false
    @State private var tops: Set<Data> = []
    @State private var sheet: RoomSheet?
    @State private var scrollTarget: Data?

    private var room: DemoRoom { route.room }
    private var rows: [RoomRow] { model.rows(room) }
    private var unread: [RoomRow] { model.unread(room) }

    var body: some View {
        ScrollViewReader { proxy in
            List {
                roomHeader
                ForEach(rows) { row in
                    if row.id == unread.first?.id && model.preferences.mode(for: room) != .off {
                        Text("New · \(unread.count)")
                            .font(.caption.weight(.semibold)).foregroundStyle(PhoneTheme.accent)
                            .accessibilityAddTraits(.isHeader)
                    }
                    rowView(row).id(row.id)
                }
            }
            .listStyle(.plain)
            .frame(maxWidth: PhoneTheme.readableWidth)
            .frame(maxWidth: .infinity)
            .scrollDismissesKeyboard(.interactively)
            .onChange(of: scrollTarget) { _, id in
                guard let id else { return }
                if reduceMotion { proxy.scrollTo(id, anchor: .center) }
                else { withAnimation(.easeInOut(duration: 0.22)) { proxy.scrollTo(id, anchor: .center) } }
                scrollTarget = nil
            }
            .task {
                if let anchor = route.anchor {
                    proxy.scrollTo(anchor, anchor: .center)
                }
            }
        }
        .navigationTitle(room.title)
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            Group {
                if selecting { selectionBar } else { composer }
            }
            .frame(maxWidth: PhoneTheme.readableWidth)
            .frame(maxWidth: .infinity)
            .background(.regularMaterial)
        }
        .sheet(item: $sheet) { shown in
            switch shown {
            case .profile(let person): ProfileSheet(person: person)
            case .quote(let row): QuoteSheet(row: row) { beginReply(row, quote: $0) }
            case .carve(let request):
                RoomCarveSheet(model: model, room: room, request: request) { missing in
                    tops.insert(missing)
                    scrollTarget = missing
                }
            }
        }
    }

    private var roomHeader: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            DemoTag()
            EncryptionLabel(visibility: room.visibility).font(.subheadline)
            if !unread.isEmpty {
                Button("Mark read") { model.markRead(room) }.buttonStyle(.borderless)
                    .accessibilityIdentifier("mark-room-read")
            }
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    @ViewBuilder private func rowView(_ row: RoomRow) -> some View {
        if selecting && row.canReply {
            Button {
                if !tops.insert(row.id).inserted { tops.remove(row.id) }
            } label: {
                HStack(alignment: .top, spacing: Theme.Spacing.md) {
                    Image(systemName: tops.contains(row.id) ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(PhoneTheme.accent).accessibilityHidden(true)
                    Text(row.body).foregroundStyle(.primary)
                }
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(tops.contains(row.id) ? .isSelected : [])
            .accessibilityIdentifier(row.isSystemEvent ? "select-system-event" : "select-\(row.id.shortFingerprint)")
        } else {
            streamRow(row)
                .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                    if row.canReply && !selecting && !sending {
                        Button { beginReply(row) } label: { Label("Reply", systemImage: "arrowshape.turn.up.left") }
                    }
                }
        }
    }

    private func streamRow(_ row: RoomRow) -> some View {
        let person = model.person(row.author)
        return VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .firstTextBaseline) {
                Button { sheet = .profile(person) } label: {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(person.name).font(.subheadline.weight(.semibold))
                        if person.isSampleAgent && model.preferences.inlineAgents {
                            Text("Agent").font(.caption).accessibilityIdentifier("inline-agent")
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("profile-\(person.name)")
                Spacer(minLength: Theme.Spacing.sm)
                if row.canReply && !selecting { rowMenu(row) }
            }
            if row.isSystemEvent {
                Label("System event", systemImage: "info.circle").font(.caption).foregroundStyle(.secondary)
            }
            if row.id == route.anchor {
                Text("Opened from Resonance").font(.caption).foregroundStyle(PhoneTheme.accent)
                    .accessibilityIdentifier("opened-from-resonance")
            }
            if let parent = row.parents.first, let original = rows.first(where: { $0.id == parent }) {
                Button { scrollTarget = parent } label: {
                    Label(original.isSystemEvent ? "Linked to a system event" : "Linked to \(model.person(original.author).name)", systemImage: "arrowshape.turn.up.left")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
            }
            ForEach(Array(row.quotes.enumerated()), id: \.offset) { _, span in
                let source = rows.first { $0.id == span.node }
                Label(source?.text(for: span) ?? "Quoted text unavailable", systemImage: "quote.opening")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            Text(row.body)
                .font(row.isSystemEvent ? .subheadline : .body)
                .accessibilityIdentifier(row.isSystemEvent ? "system-event" : "message-body")
            switch row.delivery {
            case .sample: EmptyView()
            case .queued:
                Label("In outbox · Not sent", systemImage: "tray").font(.caption)
                    .accessibilityIdentifier("outbox-status")
            case .retrying:
                Label("In outbox · Not delivered", systemImage: "tray").font(.caption)
            case .refused:
                Label("Not sent · Refused", systemImage: "exclamationmark.circle").font(.caption)
            }
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    private func rowMenu(_ row: RoomRow) -> some View {
        Menu {
            Button("Reply", systemImage: "arrowshape.turn.up.left") { beginReply(row) }
            if row.quoteSource != nil {
                Button("Quote in reply", systemImage: "quote.opening") { sheet = .quote(row) }
            }
        } label: {
            Label("Message actions", systemImage: "ellipsis")
                .labelStyle(.iconOnly)
                .frame(minWidth: 44, minHeight: 44)
        }
        .buttonStyle(.borderless)
        .disabled(sending)
        .accessibilityIdentifier(row.isSystemEvent ? "event-actions" : "message-actions")
    }

    private var composer: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let reply {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text("Replying to \(reply.isSystemEvent ? "system event" : model.person(reply.author).name)")
                            .font(.footnote.weight(.semibold)).accessibilityIdentifier("reply-target")
                        if let quote {
                            Text(quote.text).font(.footnote).lineLimit(3).accessibilityIdentifier("selected-quote")
                        }
                    }
                    Spacer(minLength: Theme.Spacing.xs)
                    Button { self.reply = nil; quote = nil } label: {
                        Label("Remove reply", systemImage: "xmark.circle").labelStyle(.iconOnly)
                            .frame(minWidth: 44, minHeight: 44)
                    }
                    .disabled(sending)
                }
            }
            if let sendError { Text(sendError).font(.footnote) }
            HStack(alignment: .bottom, spacing: Theme.Spacing.xs) {
                // The Duo's side toolbar can disappear while the software keyboard is up.
                Button { setSelecting(true) } label: {
                    Label("Select messages for a carve", systemImage: "checklist")
                        .labelStyle(.iconOnly)
                        .frame(minWidth: 44, minHeight: 44)
                }
                .accessibilityIdentifier("carve-selection")
                .disabled(sending)
                TextField("Write an offline draft", text: $draft, axis: .vertical)
                    .lineLimit(1...3)
                    .focused($composerFocused)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityIdentifier("room-composer")
                    .disabled(sending)
                Button(action: send) {
                    Label("Queue draft", systemImage: "arrow.up.circle.fill")
                        .labelStyle(.iconOnly)
                        .font(.title2)
                        .frame(minWidth: 44, minHeight: 44)
                }
                .accessibilityIdentifier("queue-draft")
                .disabled(sending || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
    }

    private var selectionBar: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("\(tops.count) selected · Choose where the carve starts").font(.subheadline)
            ViewThatFits(in: .horizontal) {
                HStack { previewButton.fixedSize(); cancelSelectionButton.fixedSize() }
                VStack(alignment: .leading) { previewButton; cancelSelectionButton }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
    }

    private var previewButton: some View {
        Button("Preview") {
            let ordered = rows.map(\.id).filter { tops.contains($0) }
            sheet = .carve(CarveRequest(tops: ordered))
        }
        .accessibilityIdentifier("carve-preview")
        .buttonStyle(.bordered)
        .disabled(tops.isEmpty)
    }

    private var cancelSelectionButton: some View {
        Button("Cancel selection") { setSelecting(false) }
    }

    private func setSelecting(_ enabled: Bool) {
        composerFocused = false
        tops.removeAll()
        selecting = enabled
    }

    private func beginReply(_ row: RoomRow, quote: QuoteSelection? = nil) {
        guard !sending && !selecting else { return }
        reply = row
        self.quote = quote
        composerFocused = true
    }

    private func send() {
        guard !sending else { return }
        sending = true
        sendError = nil
        let body = draft
        Task {
            defer { sending = false }
            do {
                let queued = try await model.send(body, into: room, reply: reply, quote: quote)
                draft = ""
                reply = nil
                quote = nil
                composerFocused = false
                scrollTarget = queued.id
            } catch let error as DemoCoreError {
                sendError = error.errorDescription ?? "The draft could not be queued."
            } catch {
                sendError = "The draft could not be queued. Check the message length and try again."
            }
        }
    }
}

private struct CarveRequest: Identifiable {
    let id = UUID()
    let tops: [Data]
}

private enum RoomSheet: Identifiable {
    case profile(DemoPerson), quote(RoomRow), carve(CarveRequest)
    var id: String {
        switch self {
        case .profile(let person): "profile-\(person.id.base64EncodedString())"
        case .quote(let row): "quote-\(row.id.base64EncodedString())"
        case .carve(let request): request.id.uuidString
        }
    }
}

private struct RoomCarveSheet: View {
    let model: PhoneModel
    let room: DemoRoom
    let request: CarveRequest
    let include: (Data) -> Void
    @State private var result: FfiCarvePreview?
    @State private var failed = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            PageColumn {
                DemoTag()
                if let result {
                    CarveResult(result: result, rows: model.rows(room))
                    if case .refused(refusal: .strandedReply(_, let node)) = result,
                       model.rows(room).contains(where: { $0.id == node && $0.canReply }), !request.tops.contains(node) {
                        Button("Include stranded reply") { include(node); dismiss() }.buttonStyle(.bordered)
                    }
                    Text("Preview only. No messages or topics were changed.").font(.footnote).foregroundStyle(.secondary)
                } else if failed {
                    Text("Passband could not read this graph. Return to the room and try again.")
                } else {
                    ProgressView("Checking the graph")
                }
            }
            .navigationTitle("Carve preview")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
            .task {
                do { result = try await model.preview(room, tops: request.tops) }
                catch { failed = true }
            }
        }
    }
}

struct CarveResult: View {
    let result: FfiCarvePreview
    let rows: [RoomRow]
    var suggestedName: String? = nil

    var body: some View {
        switch result {
        case let .plan(_, root, ids):
            let selected = Set(ids)
            let members = rows.filter { selected.contains($0.id) }
            PageSection(title: "\(ids.count) nodes in the carve") {
                if let suggestedName { Text("New topic: #\(suggestedName)") }
                Text("The audience stays the same.").foregroundStyle(.secondary)
                if rows.contains(where: { $0.delivery == .queued || $0.delivery == .retrying }) {
                    Text("Local outbox drafts are not part of this preview.")
                        .font(.footnote).foregroundStyle(.secondary)
                        .accessibilityIdentifier("carve-outbox-exclusion")
                }
                ForEach(members) { row in
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text(row.id == root ? "Run root" : row.isSystemEvent ? "System event" : "Message")
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Text(row.body)
                        ForEach(row.parents.filter { !selected.contains($0) }, id: \.self) { parent in
                            Text("Keeps its link to \(parent.shortFingerprint)").font(.footnote.monospaced())
                        }
                    }
                }
            }
        case .refused(let refusal):
            PageSection(title: "Can't carve this selection") {
                Text(refusalText(refusal)).accessibilityIdentifier("carve-refusal")
            }
        }
    }

    private func refusalText(_ refusal: FfiRefusal) -> String {
        switch refusal {
        case .wholeTopic: "This would take the whole topic. Rename it instead."
        case .parentlessRoot(let node): "The room root (\(node.shortFingerprint)) can't be carved. Start after it."
        case .strandedReply(_, let node): "A reply (\(node.shortFingerprint)) would be stranded. Include it and preview again."
        case .disconnectedRun: "The selection doesn't form one run. Try selecting a single starting message."
        case .topsSpanTopics: "The selection spans topics. Select within one topic."
        case .unknownNode(let node): "Node \(node.shortFingerprint) isn't in the current graph."
        case .emptyTops: "Select a message to start the carve."
        default: "Core refused this selection. No changes were made."
        }
    }
}
