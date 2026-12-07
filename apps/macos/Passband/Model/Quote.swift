import Foundation

/// A partial quote being composed: RFC 001 §2.2's
/// `PartialQuote { target, start_utf8, end_utf8 }`, before it is a draft.
///
/// The span is **UTF-8 bytes**, not characters and not UTF-16 units. That
/// distinction is the whole point of this type: a naive `String.count` selection
/// silently mis-quotes every message with an emoji, an accent or CJK text, and
/// the span travels into a signed payload where nobody can fix it later. Every
/// conversion between a selection and a span goes through here so there is one
/// definition, tested against multi-byte text.
struct QuoteSpan: Equatable {
    /// 32-byte id of the quoted node.
    let node: Data
    /// Start, in UTF-8 bytes of the quoted body.
    let start: UInt32
    /// End (exclusive), in UTF-8 bytes.
    let end: UInt32

    /// The quoted text itself, cut out of `body` by byte span.
    ///
    /// `nil` when the span does not land on character boundaries in `body` — a
    /// hand-edited or foreign span — rather than returning a mangled string.
    func text(in body: String) -> String? {
        guard let range = QuoteSpan.stringRange(start: start, end: end, in: body) else { return nil }
        return String(body[range])
    }

    /// The FFI record core's `enqueue_text` wants.
    var ffi: FfiPartialQuote {
        FfiPartialQuote(node: node, start: start, end: end)
    }

    /// Builds a span from a `String.Index` range, which is what SwiftUI's text
    /// selection hands back.
    static func between(node: Data, range: Range<String.Index>, in body: String) -> QuoteSpan? {
        let start = body.utf8.distance(from: body.startIndex, to: range.lowerBound)
        let end = body.utf8.distance(from: body.startIndex, to: range.upperBound)
        guard start < end else { return nil }
        return QuoteSpan(node: node, start: UInt32(start), end: UInt32(end))
    }

    /// A `Range<String.Index>` for a byte span, or `nil` when the span splits a
    /// character or falls outside the body.
    static func stringRange(start: UInt32, end: UInt32, in body: String) -> Range<String.Index>? {
        let utf8 = body.utf8
        guard start < end, end <= utf8.count else { return nil }
        // `utf8.index(_, offsetBy:)` walks bytes, so it produces an index only
        // when the byte boundary really is a character boundary; a mismatch is
        // exactly what this must refuse.
        let lower = utf8.index(utf8.startIndex, offsetBy: Int(start), limitedBy: utf8.endIndex)
        let upper = utf8.index(utf8.startIndex, offsetBy: Int(end), limitedBy: utf8.endIndex)
        guard let lower, let upper else { return nil }
        // A UTF-8 index inside a multi-byte scalar cannot be used as a String
        // index; converting through `String.Index(utf8Index, within:)` is the
        // check that the span ends where a character does.
        guard let lowerString = String.Index(lower, within: body),
              let upperString = String.Index(upper, within: body)
        else { return nil }
        return lowerString ..< upperString
    }
}

/// The quote being built in the composer, and the body it came from.
///
/// One quote at a time in this build: the payload allows several and core
/// accepts a `Vec`, but there is no UI for a second one yet, and inventing a
/// list would promise a feature that does not exist.
struct DraftQuote: Equatable {
    let span: QuoteSpan
    /// The quoted node's author, for the chip. `nil` when this device does not
    /// hold the row (it was quoted from a row we can no longer see).
    let authorName: String?
    /// The exact quoted text, so the chip can show what will travel.
    let text: String

    /// The quote chip's sentence.
    var label: String {
        let who = authorName ?? "an unknown message"
        return "Quoting \(who): “\(text)”"
    }
}
