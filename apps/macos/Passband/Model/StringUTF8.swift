import Foundation

extension String {
    /// Locates `substring` and returns its span in **UTF-8 bytes**.
    ///
    /// RFC 001 §2.2's `PartialQuote` is a byte span of the quoted body, so this
    /// deliberately goes through `utf8` and never `count`/`utf16`: a selection
    /// containing an emoji, an accent or CJK text has a different character,
    /// UTF-16 and UTF-8 length, and only the byte span is what travels into the
    /// signed payload. A substring this body does not contain is `nil` — the
    /// quote is refused rather than pointed at the wrong words.
    func utf8Range(of substring: String) -> Range<UInt32>? {
        guard !substring.isEmpty,
              let range = range(of: substring)
        else { return nil }
        let start = utf8.distance(from: startIndex, to: range.lowerBound)
        let end = utf8.distance(from: startIndex, to: range.upperBound)
        guard start < end else { return nil }
        return UInt32(start) ..< UInt32(end)
    }
}
