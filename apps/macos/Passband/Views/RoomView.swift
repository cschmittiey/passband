import SwiftUI

/// The center stage: the active room through its lens.
struct RoomView: View {
    @Bindable var model: AppModel

    var body: some View {
        Group {
            if let room = model.selectedRoom {
                if room.hasStream {
                    VStack(spacing: 0) {
                        // The Stream lens, plus the transient Duplex split when a
                        // crystallization is open. The pane sits *beside* the
                        // stream: `streamItems` still draws every row, so closing
                        // it restores exactly what was there (ui-direction §2).
                        // Widths are a budget, not two independent minimums, and
                        // `HSplitView` hands each pane its *ideal* width — which
                        // overflowed the pane's own text at a 1180pt window (the
                        // first render clipped the headline, the citation and the
                        // warning). This computes one width for the split and
                        // gives the stream the rest, so the two panes always sum
                        // to what the window has.
                        GeometryReader { proxy in
                            let splitWidth = proxy.size.width < Layout.streamMinWidth + Layout.duplexMinWidth
                                ? proxy.size.width * 0.5
                                : min(max(proxy.size.width * 0.5, Layout.duplexMinWidth),
                                      proxy.size.width - Layout.streamMinWidth)
                            HStack(spacing: 0) {
                                StreamView(model: model)
                                    .frame(width: max(0, proxy.size.width - (model.duplexSession == nil ? 0 : splitWidth + 1)))
                                if let session = model.duplexSession {
                                    Rectangle()
                                        .fill(Roles.hairline)
                                        .frame(width: 1)
                                    DuplexPane(session: session, model: model) {
                                        model.closeDuplex()
                                    }
                                    .frame(width: splitWidth)
                                }
                            }
                        }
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
            "End-to-end encrypted rooms open in a later build. The encryption the app needs is not "
                + "built yet; nothing here is sent or stored in the clear meanwhile."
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
        .foregroundStyle(Roles.warningOnChip)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Roles.warningSoft)
        .accessibilityElement(children: .combine)
    }
}

/// The Stream lens (RFC 004 §2.2): rows in core's causal order, with the
/// arrival boundary drawn where this device last stopped reading.
struct StreamView: View {
    @Bindable var model: AppModel

    var body: some View {
        ScrollViewReader { proxy in
            List(selection: $model.selectedRowID) {
                ForEach(model.streamItems) { item in
                    itemView(item, proxy: proxy)
                        .listRowSeparator(.hidden)
                        .listRowBackground(Color.clear)
                }
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            // Room for the last row to clear the composer edge when the list
            // is scrolled to the bottom, so a new arrival is never half cut.
            .contentMargins(.bottom, Theme.Spacing.xl, for: .scrollContent)
            .frame(maxWidth: Layout.readingMaxWidth)
            .frame(maxWidth: .infinity)
            .onKeyPress(characters: ["j", "k", "s", "r", "q"]) { press in
                switch press.characters {
                case "j": model.moveSelection(by: 1)
                case "k": model.moveSelection(by: -1)
                case "s": model.toggleSelectionMode()
                case "q":
                    // Quotes the whole selected row; a partial span comes from
                    // the stream's text selection (see `RowMenu`).
                    guard let row = model.selectedRow, let text = row.text else { return .ignored }
                    model.quote(text, from: row)
                default:
                    guard let row = model.selectedRow else { return .ignored }
                    // In selection mode `r` must not start a reply: the click
                    // vocabulary of the carve flow owns the keyboard while it is
                    // on, so `r` extends the selection instead.
                    if model.selectionMode {
                        Task {
                            if model.selection.contains(row.id) {
                                await model.removeFromSelection(row)
                            } else {
                                await model.extendSelection(to: row)
                            }
                        }
                        return .handled
                    }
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
            .onChange(of: model.latestDepartureItemID) { _, latest in
                guard let latest else { return }
                proxy.scrollTo(latest, anchor: .bottom)
            }
            .onAppear {
                if let selected = model.selectedRowID {
                    proxy.scrollTo(selected, anchor: .center)
                } else if let last = model.rows.last?.id {
                    proxy.scrollTo(last, anchor: .bottom)
                }
            }
        }
    }

    /// One list row: the Catch-up card, the `New · N` divider, or a message.
    ///
    /// The divider is not a `NodeId`, so it is never selectable and never takes
    /// part in `j`/`k`; the Catch-up card's jump link scrolls to the first new
    /// row instead (ui-direction §1.2).
    @ViewBuilder
    private func itemView(_ item: StreamItem, proxy: ScrollViewProxy) -> some View {
        switch item {
        case let .catchUp(summary, room):
            CatchUpCard(summary: summary, room: room, model: model) {
                if let target = model.jumpTarget(for: room) {
                    proxy.scrollTo(target, anchor: .top)
                }
            }
            .id(item.id)
        case let .newDivider(count, boundaryLost):
            NewDivider(count: count, boundaryLost: boundaryLost)
                .id(item.id)
        case let .departure(stub):
            DepartureNote(stub: stub, model: model) { target in
                proxy.scrollTo(target, anchor: .center)
            }
            .id(item.id)
        case let .row(row):
            StreamRowView(row: row, model: model)
                .tag(Optional(row.id))
                .id(row.id)
        }
    }
}

/// `N messages moved to #tangent · Show here · Undo` (ui-direction §4).
///
/// A departure is drawn where the change happened, in the stream, rather than as a
/// toast: it stays readable after the fact and carries its own inverse. What it says
/// is measured from core's partition before and after the commit (see
/// `AppModel.recordDeparture`), never repeated from the preview.
struct DepartureNote: View {
    let stub: DepartureStub
    let model: AppModel
    let show: (Data) -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Image(systemName: "arrow.turn.down.right")
                .foregroundStyle(Roles.inkTertiary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                Text(stub.summary)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.ink)
                if let note = stub.undoNote {
                    Text(note)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // A refused Undo says so here, on the stub that offered it — the
                // page-wide error strip belongs to failed reads, not to this
                // (ui-direction §3.5).
                if let refusal = model.undoRefusal(for: stub) {
                    Text(refusal.summary)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.warning)
                    Text(refusal.detail)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
            if let target = model.showTarget(for: stub) {
                Button("Show here") { show(target) }
            }
            if stub.undo != nil {
                Button("Undo") {
                    Task { await model.undo(stub) }
                }
            }
            Button {
                model.dismissDeparture(stub)
            } label: {
                Image(systemName: "xmark")
            }
            .help("Dismiss. The change it describes is already applied.")
        }
        .buttonStyle(.link)
        .themeFont(Theme.TypeScale.bodySm)
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, Theme.Spacing.xs)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.md).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md)
                .strokeBorder(Roles.hairline, lineWidth: 0.5)
        )
        .padding(.vertical, Theme.Spacing.xs)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(stub.summary)
    }
}

/// `New · N`, the arrival boundary (ui-direction §1.2).
///
/// ui-direction §3.6: the read cursor is device-local until multi-device Saved
/// Vault cursors ship (RFC 008 §5, M2), and the divider says so instead of
/// implying the position is shared.
struct NewDivider: View {
    let count: Int
    let boundaryLost: Bool

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            line
            VStack(spacing: 0) {
                Text("New · \(count)")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkSecondary)
                if boundaryLost {
                    Text("This device no longer holds the last message you read, so everything here counts as new.")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                        .multilineTextAlignment(.center)
                } else {
                    Text("Since you last read here · this device only")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                }
            }
            line
        }
        .padding(.vertical, Theme.Spacing.sm)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
    }

    private var line: some View {
        Rectangle()
            .fill(Roles.hairline)
            .frame(height: 1)
            .accessibilityHidden(true)
    }

    private var accessibilityText: String {
        let base = count == 1 ? "1 new message since you last read here" : "\(count) new messages since you last read here"
        return boundaryLost
            ? base + ", counted on this device because the last read message is no longer held here"
            : base + ", counted on this device"
    }
}

/// The optional Catch-up card for a large gap (ui-direction §1.2).
///
/// It summarises counts on this device only — who, how many — because the app
/// has no model and will not invent a summary of what was said.
struct CatchUpCard: View {
    let summary: CatchUpSummary
    /// The room the card was built for, so Mark read acts on it even if the
    /// selection moved between the draw and the click.
    let room: Data
    let model: AppModel
    let jump: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(
                summary.count == 1
                    ? "1 message while you were away"
                    : "\(summary.count) messages while you were away"
            )
            .themeFont(Theme.TypeScale.titleBar)
            .foregroundStyle(Roles.ink)
            if !summary.authorLine.isEmpty {
                Text(summary.authorLine)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
            }
            Text(
                summary.boundaryLost
                    ? "Counted on this device. It no longer holds the last message you read, so every message not yours counts as new."
                    : "Counted on this device, which is the only place this read position lives in this build."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: Theme.Spacing.sm) {
                Button("Jump to the new messages", action: jump)
                Button("Mark read") { model.dismissArrival(room) }
            }
            .buttonStyle(.link)
            .themeFont(Theme.TypeScale.bodySm)
        }
        .padding(Theme.Spacing.lg)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.md).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md).strokeBorder(Roles.hairline, lineWidth: 0.5)
        )
        .padding(.vertical, Theme.Spacing.sm)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Catch up: \(summary.count) new messages")
    }
}
