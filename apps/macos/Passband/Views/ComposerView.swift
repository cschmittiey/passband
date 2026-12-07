import SwiftUI

/// Enter sends, Shift-Enter inserts a newline (ui-direction §4).
struct ComposerView: View {
    @Bindable var model: AppModel
    let room: Room
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            if let quote = model.quote {
                QuoteChip(quote: quote, model: model)
            }
            if !model.replies.isEmpty {
                ReplyChips(model: model)
            }
            HStack(alignment: .bottom, spacing: Theme.Spacing.sm) {
                TextField(placeholder, text: $model.draft, axis: .vertical)
                    .textFieldStyle(.plain)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .lineLimit(1 ... 8)
                    .focused($focused)
                    .onKeyPress(.return, phases: .down) { press in
                        if press.modifiers.contains(.shift) {
                            model.draft.append("\n")
                        } else {
                            Task { await model.send() }
                        }
                        return .handled
                    }
                    .accessibilityLabel("Message")
                Button {
                    Task { await model.send() }
                } label: {
                    Label("Send", systemImage: "arrow.up.circle.fill")
                        .labelStyle(.iconOnly)
                        .themeFont(Theme.TypeScale.h1)
                }
                .buttonStyle(.borderless)
                .disabled(model.draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .help("Send (Return)")
            }
            .padding(Theme.Spacing.md)
            .background(RoundedRectangle(cornerRadius: Theme.Radius.lg).fill(Roles.card))
            .overlay(RoundedRectangle(cornerRadius: Theme.Radius.lg).strokeBorder(Roles.separator, lineWidth: 0.5))
        }
        .frame(maxWidth: Layout.readingMaxWidth)
        .padding(.horizontal, Theme.Spacing.lg)
        .padding(.bottom, Theme.Spacing.lg)
        .padding(.top, Theme.Spacing.sm)
        .frame(maxWidth: .infinity)
        .onChange(of: model.replies) { _, replies in
            if !replies.isEmpty { focused = true }
        }
    }

    private var placeholder: String {
        if model.replies.isMerge {
            return "Reply to \(model.replies.targets.count) messages"
        }
        if let target = model.replies.targets.first {
            return "Reply to \(target.authorName)"
        }
        return "Message #\(room.name)"
    }
}

/// The partial quote riding this draft (RFC 001 §2.2, ui-direction §4).
///
/// The exact bytes and the byte span are both shown: the span is what a hub and
/// every other client will read, so a person can see that "é" cost two bytes and
/// that the quote is not counting characters.
private struct QuoteChip: View {
    let quote: DraftQuote
    let model: AppModel

    var body: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Image(systemName: "text.quote")
                .foregroundStyle(Roles.accent)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                Text(quote.label)
                    .foregroundStyle(Roles.ink)
                    .lineLimit(2)
                Text("UTF-8 bytes \(quote.span.start)..<\(quote.span.end) of \(quote.span.node.shortHex)")
                    .foregroundStyle(Roles.inkTertiary)
            }
            .themeFont(Theme.TypeScale.bodySm)
            Spacer(minLength: Theme.Spacing.sm)
            Button {
                model.clearQuote()
            } label: {
                Label("Remove quote", systemImage: "xmark.circle.fill").labelStyle(.iconOnly)
            }
            .buttonStyle(.borderless)
            .help("Remove the quote")
        }
        .padding(.horizontal, Theme.Spacing.sm)
        .padding(.vertical, Theme.Spacing.xs)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.accentSoft))
        .accessibilityElement(children: .combine)
        .accessibilityLabel(quote.label)
    }
}

/// The parents of the message being written. More than one makes a merge
/// reply: one node with several parents (RFC 001 §2.1).
private struct ReplyChips: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.replies.isMerge {
                Text(
                    model.replies.isFull
                        ? "Merge reply · \(model.replies.targets.count) parents, the most one message can have"
                        : "Merge reply · \(model.replies.targets.count) parents"
                )
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            }
            ForEach(model.replies.targets) { target in
                HStack(spacing: Theme.Spacing.sm) {
                    Image(systemName: "arrowshape.turn.up.left")
                        .foregroundStyle(Roles.accent)
                        .accessibilityHidden(true)
                    Text(target.authorName).fontWeight(.semibold)
                    // Tertiary, not secondary: secondary is 4.48:1 on the tint.
                    Text(target.excerpt)
                        .foregroundStyle(Roles.inkTertiary)
                        .lineLimit(1)
                    Spacer(minLength: Theme.Spacing.sm)
                    Button {
                        model.removeReplyTarget(target.id)
                    } label: {
                        Label("Remove", systemImage: "xmark.circle.fill").labelStyle(.iconOnly)
                    }
                    .buttonStyle(.borderless)
                    .help("Stop replying to this message")
                }
                .themeFont(Theme.TypeScale.bodySm)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.xs)
                .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.accentSoft))
                .accessibilityElement(children: .combine)
                .accessibilityLabel("Replying to \(target.authorName): \(target.excerpt)")
            }
        }
    }
}
