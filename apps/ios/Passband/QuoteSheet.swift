// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import UIKit

struct QuoteSheet: View {
    let row: RoomRow
    let use: (QuoteSelection) -> Void
    @State private var range = NSRange(location: 0, length: 0)
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            PageColumn {
                Text("Select the words you want to quote. The reply keeps a link to this message.")
                    .foregroundStyle(.secondary)
                if let source = row.quoteSource {
                    QuoteText(text: source, selection: $range).sampleCard()
                    if let selected = QuoteSelection(row: row, range: range) {
                        Label(selected.text, systemImage: "quote.opening").font(.subheadline)
                            .accessibilityIdentifier("quote-preview-text")
                    }
                    Button("Quote in reply") { confirm(range) }
                        .buttonStyle(.bordered)
                        .disabled(QuoteSelection(row: row, range: range) == nil)
                        .accessibilityIdentifier("use-partial-quote")
                    Button("Quote entire message") {
                        confirm(NSRange(source.startIndex..<source.endIndex, in: source))
                    }
                    .accessibilityIdentifier("use-entire-quote")
                }
            }
            .navigationTitle("Quote text")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        }
    }

    private func confirm(_ range: NSRange) {
        guard let selection = QuoteSelection(row: row, range: range) else { return }
        dismiss()
        use(selection)
    }
}

/// UIKit owns the selection handles, platform edit menu, and UTF-16 range.
/// Swift only converts these offsets into the original Message's UTF-8 span.
private struct QuoteText: UIViewRepresentable {
    let text: String
    @Binding var selection: NSRange

    func makeUIView(context: Context) -> UITextView {
        let view = UITextView()
        view.isEditable = false
        view.isSelectable = true
        view.isScrollEnabled = false
        view.backgroundColor = .clear
        view.textContainerInset = .zero
        view.textContainer.lineFragmentPadding = 0
        view.font = UIFont.preferredFont(forTextStyle: .body, compatibleWith: view.traitCollection)
        view.adjustsFontForContentSizeCategory = true
        view.text = text
        view.accessibilityIdentifier = "quote-source-text"
        view.delegate = context.coordinator
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {
        context.coordinator.selection = $selection
        if view.text != text { view.text = text }
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UITextView, context: Context) -> CGSize? {
        guard let width = proposal.width, width > 0 else { return nil }
        let measured = uiView.sizeThatFits(CGSize(width: width, height: .greatestFiniteMagnitude))
        return CGSize(width: width, height: measured.height)
    }

    func makeCoordinator() -> Coordinator { Coordinator(selection: $selection) }

    final class Coordinator: NSObject, UITextViewDelegate {
        var selection: Binding<NSRange>
        init(selection: Binding<NSRange>) { self.selection = selection }
        func textViewDidChangeSelection(_ textView: UITextView) {
            if selection.wrappedValue != textView.selectedRange {
                selection.wrappedValue = textView.selectedRange
            }
        }
    }
}
