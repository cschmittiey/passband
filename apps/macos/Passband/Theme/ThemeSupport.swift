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
            .lineSpacing(token.lineHeight.map { CGFloat($0 - 1) * size } ?? 0)
    }
}

extension View {
    /// Applies a design-token type scale that grows with the user's text size.
    func themeFont(_ token: TypeToken) -> some View {
        modifier(ThemeFont(token))
    }
}
