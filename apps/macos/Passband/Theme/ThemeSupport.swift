import AppKit
import SwiftUI

/// One sRGB color token from `docs/design-tokens.json`.
///
/// Only `Theme.swift` (generated) constructs these. Views never build colors
/// from numbers; they read `Roles` or `Theme.Palette`.
struct TokenColor: Equatable {
    let red: Double
    let green: Double
    let blue: Double
    let alpha: Double

    var color: Color { Color(.sRGB, red: red, green: green, blue: blue, opacity: alpha) }
    var nsColor: NSColor { NSColor(srgbRed: red, green: green, blue: blue, alpha: alpha) }
}

/// One type scale from `docs/design-tokens.json`.
struct TypeToken {
    /// Point size at the default text size.
    let size: CGFloat
    let weight: Font.Weight
    let design: Font.Design
    /// Line height as a multiple of the size, when the export provides one.
    let lineHeight: Double?
    /// Letter spacing in em.
    let trackingEm: Double
    /// The system text style this scale grows with.
    let relativeTo: Font.TextStyle
}

extension Color {
    /// A color that resolves per appearance. Both values must be tokens.
    static func appearance(light: TokenColor, dark: TokenColor) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let darkNames: [NSAppearance.Name] = [
                .darkAqua, .vibrantDark,
                .accessibilityHighContrastDarkAqua, .accessibilityHighContrastVibrantDark,
            ]
            return appearance.bestMatch(from: darkNames) != nil ? dark.nsColor : light.nsColor
        })
    }
}

/// The line height a system font needs before any extra spacing, in points.
///
/// `lineSpacing` *adds* to a font's own line height; it does not set the total.
/// DESIGN.md's `lineHeight` is a multiple of the size, so the extra spacing is
/// the difference between that target and the font's natural line — measured on
/// the same font the text uses, because design and weight both move it (serif is
/// 1.19x the size, the sans designs 1.18x). The natural line is rounded to a
/// whole point, which is the grain the text system lays out on; measured against
/// the exported scales that lands within 1.5pt of the declared line height at
/// 1x and stays within it at larger text sizes.
enum TextMetrics {
    private static let weights: [Font.Weight: NSFont.Weight] = [
        .ultraLight: .ultraLight, .thin: .thin, .light: .light, .regular: .regular,
        .medium: .medium, .semibold: .semibold, .bold: .bold, .heavy: .heavy, .black: .black,
    ]

    static func systemFont(size: CGFloat, weight: Font.Weight, design: Font.Design) -> NSFont {
        let base = NSFont.systemFont(ofSize: size, weight: weights[weight] ?? .regular)
        let named: NSFontDescriptor.SystemDesign
        switch design {
        case .serif: named = .serif
        case .monospaced: named = .monospaced
        case .rounded: named = .rounded
        default: named = .default
        }
        if let descriptor = base.fontDescriptor.withDesign(named), let font = NSFont(descriptor: descriptor, size: size) {
            return font
        }
        return base
    }

    /// The extra spacing that turns a font's natural line into the token's
    /// `lineHeight`. Never negative: a scale declared below its font's natural
    /// line keeps the natural line rather than clipping the glyphs.
    static func extraSpacing(for token: TypeToken, size: CGFloat) -> CGFloat {
        guard let lineHeight = token.lineHeight else { return 0 }
        let font = systemFont(size: size, weight: token.weight, design: token.design)
        let natural = (font.ascender - font.descender + font.leading).rounded()
        return max(0, CGFloat(lineHeight) * size - natural)
    }
}

private struct ThemeFont: ViewModifier {
    let token: TypeToken
    @ScaledMetric private var size: CGFloat

    init(_ token: TypeToken) {
        self.token = token
        _size = ScaledMetric(wrappedValue: token.size, relativeTo: token.relativeTo)
    }

    func body(content: Content) -> some View {
        content
            .font(.system(size: size, weight: token.weight, design: token.design))
            .tracking(CGFloat(token.trackingEm) * size)
            .lineSpacing(TextMetrics.extraSpacing(for: token, size: size))
    }
}

extension View {
    /// Applies a design-token type scale that grows with the user's text size.
    func themeFont(_ token: TypeToken) -> some View {
        modifier(ThemeFont(token))
    }
}
