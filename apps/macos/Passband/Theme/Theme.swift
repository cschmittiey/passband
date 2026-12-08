// GENERATED FILE. DO NOT EDIT.
//
// Source:    docs/design-tokens.json (DTCG export of DESIGN.md)
// Generator: apps/macos/scripts/generate-theme.py
// Check:     apps/macos/scripts/check-theme.sh (CI fails on drift)
//
// Raw design tokens only. Semantic roles (canvas, ink, encrypted, ...)
// live in ThemeRoles.swift and are built from these values.

import SwiftUI

enum Theme {
    /// `color.*`: sRGB components exactly as exported.
    enum Palette {
        static let primary = TokenColor(red: 0.0, green: 0.384, blue: 0.769, alpha: 1.0)
        static let primaryFill = TokenColor(red: 0.0, green: 0.443, blue: 0.89, alpha: 1.0)
        static let primarySoft = TokenColor(red: 0.91, green: 0.949, blue: 0.988, alpha: 1.0)
        static let primaryDark = TokenColor(red: 0.369, green: 0.694, blue: 1.0, alpha: 1.0)
        static let primaryFillDark = TokenColor(red: 0.039, green: 0.518, blue: 1.0, alpha: 1.0)
        static let secondary = TokenColor(red: 0.431, green: 0.431, blue: 0.451, alpha: 1.0)
        static let tertiary = TokenColor(red: 0.388, green: 0.388, blue: 0.408, alpha: 1.0)
        static let neutral = TokenColor(red: 1.0, green: 1.0, blue: 1.0, alpha: 1.0)
        static let surfaceGrouped = TokenColor(red: 0.961, green: 0.961, blue: 0.969, alpha: 1.0)
        static let surfaceSidebar = TokenColor(red: 0.941, green: 0.941, blue: 0.949, alpha: 1.0)
        static let surfaceGroupedDark = TokenColor(red: 0.149, green: 0.149, blue: 0.157, alpha: 1.0)
        static let surfaceSidebarDark = TokenColor(red: 0.165, green: 0.165, blue: 0.176, alpha: 1.0)
        static let surfaceDark = TokenColor(red: 0.118, green: 0.118, blue: 0.125, alpha: 1.0)
        static let surfaceDarkElevated = TokenColor(red: 0.173, green: 0.173, blue: 0.184, alpha: 1.0)
        static let ink = TokenColor(red: 0.114, green: 0.114, blue: 0.122, alpha: 1.0)
        static let inkInverse = TokenColor(red: 0.961, green: 0.961, blue: 0.969, alpha: 1.0)
        static let `private` = TokenColor(red: 0.537, green: 0.267, blue: 0.671, alpha: 1.0)
        static let privateFill = TokenColor(red: 0.49, green: 0.224, blue: 0.627, alpha: 1.0)
        static let privateSoft = TokenColor(red: 0.965, green: 0.937, blue: 0.984, alpha: 1.0)
        static let privateDark = TokenColor(red: 0.851, green: 0.651, blue: 0.961, alpha: 1.0)
        static let privateFillDark = TokenColor(red: 0.749, green: 0.353, blue: 0.949, alpha: 1.0)
        static let signedOk = TokenColor(red: 0.122, green: 0.478, blue: 0.212, alpha: 1.0)
        static let signedOkSoft = TokenColor(red: 0.91, green: 0.969, blue: 0.925, alpha: 1.0)
        static let signedOkDark = TokenColor(red: 0.188, green: 0.82, blue: 0.345, alpha: 1.0)
        static let warning = TokenColor(red: 0.541, green: 0.294, blue: 0.0, alpha: 1.0)
        static let warningSoft = TokenColor(red: 1.0, green: 0.957, blue: 0.898, alpha: 1.0)
        static let warningDark = TokenColor(red: 1.0, green: 0.8, blue: 0.502, alpha: 1.0)
        static let danger = TokenColor(red: 0.843, green: 0.0, blue: 0.082, alpha: 1.0)
        static let dangerDark = TokenColor(red: 1.0, green: 0.231, blue: 0.188, alpha: 1.0)
        static let highlight = TokenColor(red: 1.0, green: 0.898, blue: 0.561, alpha: 1.0)
        static let separator = TokenColor(red: 0.847, green: 0.847, blue: 0.863, alpha: 1.0)
    }

    /// `spacing.*` in points.
    enum Spacing {
        static let xs: CGFloat = 4.0
        static let sm: CGFloat = 8.0
        static let md: CGFloat = 12.0
        static let lg: CGFloat = 16.0
        static let xl: CGFloat = 22.0
    }

    /// `rounded.*` corner radii in points.
    enum Radius {
        static let xs: CGFloat = 5.0
        static let sm: CGFloat = 8.0
        static let md: CGFloat = 12.0
        static let lg: CGFloat = 16.0
        static let xl: CGFloat = 20.0
        static let pill: CGFloat = 999.0
    }

    /// `typography.*` scales.
    enum TypeScale {
        static let h1 = TypeToken(size: 24.0, weight: .bold, design: .default, lineHeight: 1.2, trackingEm: -0.02, relativeTo: .title)
        static let h2 = TypeToken(size: 17.0, weight: .bold, design: .default, lineHeight: 1.3, trackingEm: -0.01, relativeTo: .title3)
        static let titleBar = TypeToken(size: 15.0, weight: .bold, design: .default, lineHeight: 1.3, trackingEm: 0.0, relativeTo: .headline)
        static let boardHeadline = TypeToken(size: 22.0, weight: .semibold, design: .serif, lineHeight: 1.25, trackingEm: -0.01, relativeTo: .title2)
        static let bodyMd = TypeToken(size: 14.0, weight: .regular, design: .default, lineHeight: 1.45, trackingEm: 0.0, relativeTo: .body)
        static let bodySm = TypeToken(size: 12.5, weight: .regular, design: .default, lineHeight: 1.4, trackingEm: 0.0, relativeTo: .callout)
        static let caption = TypeToken(size: 11.5, weight: .semibold, design: .default, lineHeight: 1.3, trackingEm: 0.0, relativeTo: .caption)
        static let mono = TypeToken(size: 12.5, weight: .regular, design: .monospaced, lineHeight: 1.5, trackingEm: 0.0, relativeTo: .body)
    }
}
