// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI
import UIKit

// Theme.swift is the same generated file that the macOS target compiles.
struct TokenColor: Equatable {
    let red: Double
    let green: Double
    let blue: Double
    let alpha: Double

    var color: Color { Color(uiColor: uiColor) }
    var uiColor: UIColor { UIColor(red: red, green: green, blue: blue, alpha: alpha) }
}

struct TypeToken {
    let size: CGFloat
    let weight: Font.Weight
    let design: Font.Design
    let lineHeight: Double?
    let trackingEm: Double
    let relativeTo: Font.TextStyle
}

extension Color {
    static func demoAppearance(light: TokenColor, dark: TokenColor) -> Color {
        Color(uiColor: UIColor { trait in
            trait.userInterfaceStyle == .dark ? dark.uiColor : light.uiColor
        })
    }
}

enum PhoneTheme {
    static let card = Color.demoAppearance(light: Theme.Palette.surfaceGrouped, dark: Theme.Palette.surfaceDarkElevated)
    static let accent = Color.demoAppearance(light: Theme.Palette.primary, dark: Theme.Palette.primarySoft)
    static let rule = Color.demoAppearance(light: Theme.Palette.separator, dark: Theme.Palette.tertiary)
    static let readableWidth: CGFloat = 680
}
