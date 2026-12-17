import SwiftUI

/// The `⌘K` Command Deck (ui-direction §2): one navigator over rooms plus the
/// typed verbs an agent reaches over MCP, so a person and an agent share a
/// vocabulary. A verb whose engine path is missing from core says so and stays
/// unselectable rather than doing something approximate.
struct CommandDeckView: View {
    @Bindable var model: AppModel
    @FocusState private var queryFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(Roles.inkTertiary)
                    .accessibilityHidden(true)
                TextField("Go to a room, paste a Node ID, or type a command", text: $model.deck.query)
                    .textFieldStyle(.plain)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .focused($queryFocused)
                    .onSubmit { model.runHighlightedDeckItem() }
                Button {
                    model.closeDeck()
                } label: {
                    Label("Close", systemImage: "xmark.circle.fill").labelStyle(.iconOnly)
                }
                .buttonStyle(.borderless)
                .foregroundStyle(Roles.inkTertiary)
                .help("Close the Command Deck (Esc)")
            }
            .padding(Theme.Spacing.md)

            Divider()

            if items.isEmpty {
                Text("Nothing matches “\(model.deck.query)”.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Theme.Spacing.md)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 0) {
                            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                                DeckRow(
                                    item: item,
                                    isHighlighted: index == model.deck.clampedHighlight(count: items.count)
                                )
                                    .id(item.id)
                                    .contentShape(Rectangle())
                                    .onTapGesture {
                                        model.deck.highlighted = index
                                        model.runHighlightedDeckItem()
                                    }
                            }
                        }
                        .padding(.vertical, Theme.Spacing.xs)
                    }
                    .onChange(of: model.deck.highlighted) { _, index in
                        guard items.indices.contains(index) else { return }
                        proxy.scrollTo(items[index].id)
                    }
                }
                .frame(maxHeight: Layout.deckMaxListHeight)
            }

            Divider()
            DeckFooter()
        }
        .frame(width: Layout.deckWidth)
        .background(Roles.card)
        .onAppear { queryFocused = true }
        // ↑/↓ move the highlight; the deck owns the keyboard while it is up.
        .onKeyPress(.downArrow) {
            model.moveDeckHighlight(by: 1)
            return .handled
        }
        .onKeyPress(.upArrow) {
            model.moveDeckHighlight(by: -1)
            return .handled
        }
        // The sheet is its own window, so the root view's Esc handler cannot
        // fire; the deck has to close (and reset) itself.
        .onKeyPress(.escape) {
            model.closeDeck()
            return .handled
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Command Deck")
    }

    private var items: [CommandItem] { model.deckItems }
}

private struct DeckRow: View {
    let item: CommandItem
    let isHighlighted: Bool

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Image(systemName: symbol)
                .foregroundStyle(item.isAvailable ? Roles.inkSecondary : Roles.inkTertiary)
                .frame(width: Layout.avatarSize / 2)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                Text(item.title)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(item.isAvailable ? Roles.ink : Roles.inkSecondary)
                Text(item.detail)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .lineLimit(isVerb ? 3 : 1)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            if !item.isAvailable {
                Text("Unavailable")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
            }
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .background(
            RoundedRectangle(cornerRadius: Theme.Radius.sm)
                .fill(isHighlighted ? Roles.accentSoft : Color.clear)
                .padding(.horizontal, Theme.Spacing.xs)
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
    }

    private var isVerb: Bool {
        if case .verb = item.kind { return true }
        return false
    }

    private var symbol: String {
        switch item.kind {
        case .room: "number"
        case .message: "text.bubble"
        case let .verb(verb):
            switch verb {
            case .carve: "scissors"
            case .move: "arrow.turn.down.right"
            case .crystallize: "sparkles"
            case .propose: "hand.raised"
            }
        }
    }

    private var accessibilityText: String {
        let availability = item.isAvailable ? "" : "unavailable, "
        return "\(item.title), \(availability)\(item.detail)"
    }
}

private struct DeckFooter: View {
    var body: some View {
        HStack(spacing: Theme.Spacing.md) {
            Text("↑↓ choose · Return open · Esc close")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Roles.canvas)
    }
}
