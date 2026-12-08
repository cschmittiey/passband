import AppKit
import SwiftUI

/// The transient Duplex split (ui-direction §2, "10 Duplex / Palimpsest").
///
/// Living chat stays full-width and fast; this pane opens only when someone
/// invokes crystallizing, and closes back to the stream it never touched.
///
/// - **Left: the immutable sources.** Exact rows, in the stream's order, drawn
///   read-only. They come from `DuplexSession.sources`, which is the resolved
///   run the session was opened with — not a live query, so a row arriving while
///   the pane is up cannot wander in and change what the post was written from.
/// - **Right: the living post with citations.** Title, body, tags, and the
///   citations back into those sources. Every citation is a `QuoteSpan`, so the
///   words it shows are the words it points at.
///
/// The publish control is absent rather than disabled-with-no-reason: there is
/// nothing this build could call, and the pane says so above the gap the writer
/// can still fix (`CrystallizationGap`).
struct DuplexPane: View {
    let session: DuplexSession
    let model: AppModel
    let close: () -> Void

    /// Select which source is expanded for citing, so a citation is a click and
    /// not a guess about which row a span came from.
    @State private var citing: Data?

    private var sources: [StreamRow] {
        let held = Dictionary(model.rows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return session.sources.compactMap { held[$0] }
    }

    var body: some View {
        VStack(spacing: 0) {
            header
            InspectorRowDivider()
            // Two explicit columns, sized from the space the split actually got.
            // `HSplitView` hands each child its *ideal* width, which overflowed the
            // pane and clipped the post's own text; a computed pair always sums to
            // what is available, and the columns scroll instead of widening.
            GeometryReader { proxy in
                let sourcesWidth = max(Layout.duplexSourcesMinWidth, proxy.size.width * 0.42)
                HStack(spacing: 0) {
                    sourcesColumn
                        .frame(width: min(sourcesWidth, proxy.size.width - Layout.duplexPostMinWidth))
                        .clipped()
                    Rectangle()
                        .fill(Roles.hairline)
                        .frame(width: 1)
                    postColumn
                        .frame(maxWidth: .infinity)
                        .clipped()
                }
            }
            .frame(maxHeight: .infinity)
            InspectorRowDivider()
            footer
        }
        .background(Roles.canvas)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(DuplexSession.headline)
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Image(systemName: "rectangle.split.2x1")
                .foregroundStyle(Roles.inkSecondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
                Text(DuplexSession.headline)
                    .themeFont(Theme.TypeScale.titleBar)
                    .foregroundStyle(Roles.ink)
                Text(DuplexSession.honesty)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Button("Close") { close() }
                .help("Close the split and go back to the stream (Esc)")
                .themeFont(Theme.TypeScale.bodySm)
        }
        .padding(Theme.Spacing.md)
    }

    // MARK: Left — immutable sources

    private var sourcesColumn: some View {
        VStack(alignment: .leading, spacing: 0) {
            columnHeader("Sources", note: "\(session.sources.count) · read-only")
            ScrollView {
                LazyVStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                    ForEach(sources) { row in
                        SourceCard(
                            row: row,
                            cited: session.draft.citations(of: row.id),
                            isCiting: citing == row.id,
                            model: model,
                            cite: { span in
                                _ = model.citeInDuplex(span)
                                citing = nil
                            },
                            beginCiting: { citing = row.id }
                        )
                        .id(row.id)
                    }
                    // A source this device no longer holds is named, not hidden:
                    // the post's citations would point into a body nobody has.
                    ForEach(unheld, id: \.self) { id in
                        Text("Source \(id.shortHex) is not on this device.")
                            .themeFont(Theme.TypeScale.caption)
                            .foregroundStyle(Roles.warning)
                    }
                }
                .padding(Theme.Spacing.md)
            }
        }
        .frame(minWidth: 180)
    }

    private var unheld: [Data] {
        let held = Set(sources.map(\.id))
        return session.sources.filter { !held.contains($0) }
    }

    // MARK: Right — the living post

    private var postColumn: some View {
        VStack(alignment: .leading, spacing: 0) {
            columnHeader("Board post", note: "draft")
            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text("Headline")
                            .themeFont(Theme.TypeScale.caption)
                            .foregroundStyle(Roles.inkTertiary)
                        // A vertical-axis field wraps. A one-line `TextField` at
                        // the board headline's size could not, so a long headline
                        // ran past the pane's right edge instead of growing down
                        // (ui-review-checklist rule 9: text survives).
                        TextField(
                            "A headline for the post",
                            text: Binding(
                                get: { session.draft.title },
                                set: { model.updateDuplex(title: $0) }
                            ),
                            axis: .vertical
                        )
                        .textFieldStyle(.roundedBorder)
                        .lineLimit(1 ... 4)
                        .themeFont(Theme.TypeScale.boardHeadline)
                    }
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        Text("Post")
                            .themeFont(Theme.TypeScale.caption)
                            .foregroundStyle(Roles.inkTertiary)
                        TextEditor(
                            text: Binding(
                                get: { session.draft.body },
                                set: { model.updateDuplex(body: $0) }
                            )
                        )
                        .themeFont(Theme.TypeScale.bodyMd)
                        .frame(minHeight: 220)
                        .scrollContentBackground(.hidden)
                        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.card))
                    }
                    citationsSection
                    progress
                }
                .padding(Theme.Spacing.md)
            }
        }
        .frame(minWidth: 220)
    }

    private var citationsSection: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text("Citations")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            if session.draft.citations.isEmpty {
                Text(
                    "Cite a passage from a source on the left, so the post says where each claim "
                        + "came from. A citation is exact to the byte."
                )
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                ForEach(Array(session.draft.citations.enumerated()), id: \.offset) { _, citation in
                    CitationChip(citation: citation, sources: sources)
                }
            }
        }
    }

    /// The gap between this draft and a post. `publishingUnavailable` is stated
    /// separately because it is not the writer's to fix.
    @ViewBuilder
    private var progress: some View {
        if let gap = session.draft.gap(rows: model.rows) {
            Text(gap.message)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(gap.isWritersToFix ? Roles.warning : Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(Theme.Spacing.sm)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: Theme.Radius.sm)
                        .fill(gap.isWritersToFix ? Roles.warningSoft : Roles.card)
                )
        }
    }

    private var footer: some View {
        HStack(spacing: Theme.Spacing.sm) {
            Text("Copy what you need. This draft is not saved anywhere.")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Spacer(minLength: 0)
            Button("Close", action: close)
                .themeFont(Theme.TypeScale.bodySm)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
    }

    private func columnHeader(_ title: String, note: String) -> some View {
        HStack(spacing: Theme.Spacing.sm) {
            Text(title.uppercased())
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Text(note)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, Theme.Spacing.md)
        .padding(.vertical, Theme.Spacing.sm)
        .background(Roles.card)
    }
}

/// One source message: its text, what is cited from it, and how to cite more.
///
/// Read-only on purpose. The text is selectable so a citation can be a real
/// selection (`Cite selection`), which is the only way a `QuoteSpan` gets built
/// from a `String.Index` range — the app never counts characters here.
private struct SourceCard: View {
    let row: StreamRow
    let cited: [CrystalCitation]
    let isCiting: Bool
    let model: AppModel
    let cite: (QuoteSpan) -> Void
    let beginCiting: () -> Void

    @State private var selection = ""
    @State private var failure: String?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                Text(row.authorName)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.ink)
                Text(row.authoredAt, format: .dateTime.hour().minute())
                    .themeFont(Theme.TypeScale.caption)
                    .monospacedDigit()
                    .foregroundStyle(Roles.inkTertiary)
                Spacer(minLength: 0)
                Button(isCiting ? "Done" : "Cite from this") {
                    if isCiting { selection = "" }
                    beginCiting()
                }
                .buttonStyle(.link)
                .themeFont(Theme.TypeScale.caption)
            }
            Text(row.text ?? "No body on this device.")
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.ink)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if isCiting {
                citeControls
            }
            ForEach(Array(cited.enumerated()), id: \.offset) { _, citation in
                CitedSpan(span: citation.span, sourceText: row.text ?? "")
            }
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm)
                .strokeBorder(isCiting ? Roles.accent : Roles.hairline, lineWidth: isCiting ? 1 : 0.5)
        )
    }

    /// A passage typed or pasted in, located in the body byte-exactly. Typing an
    /// exact substring is the one path that needs no `String.Index` from the
    /// view's text selection machinery, and a span that is not in the body is
    /// refused rather than approximated (`QuoteSpan`).
    private var citeControls: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            TextField("Passage to cite", text: $selection)
                .textFieldStyle(.roundedBorder)
                .themeFont(Theme.TypeScale.bodySm)
            HStack(spacing: Theme.Spacing.sm) {
                Button("Cite passage") {
                    guard let body = row.text, !selection.isEmpty,
                          let range = body.utf8Range(of: selection)
                    else {
                        failure = "That passage is not in this message, so it cannot be cited."
                        return
                    }
                    failure = nil
                    cite(QuoteSpan(node: row.id, start: range.lowerBound, end: range.upperBound))
                }
                .themeFont(Theme.TypeScale.caption)
                .disabled(selection.isEmpty)
                Spacer(minLength: 0)
            }
            if let failure {
                Text(failure)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// A cited span, shown as the words it points at. `nil` text is a citation whose
/// source is gone, which reads as such rather than as empty quotes.
private struct CitedSpan: View {
    let span: QuoteSpan
    /// The source row's body the span points into.
    let sourceText: String

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.xs) {
            Rectangle()
                .fill(Roles.accent)
                .frame(width: Theme.Spacing.xs / 2)
                .accessibilityHidden(true)
            Text(span.text(in: sourceText) ?? "A cited passage this device no longer holds")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Cited: \(span.text(in: sourceText) ?? "unavailable")")
    }
}

/// A citation in the post's list: its source and its words.
private struct CitationChip: View {
    let citation: CrystalCitation
    let sources: [StreamRow]

    var body: some View {
        let source = sources.first { $0.id == citation.span.node }
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(source.map { "\($0.authorName) · \($0.authoredAt.formatted(date: .omitted, time: .shortened))" } ?? "A source this device no longer holds")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Text(citation.span.text(in: source?.text ?? "") ?? "The cited words are not on this device")
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.ink)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.sm).strokeBorder(Roles.hairline, lineWidth: 0.5)
        )
    }
}
