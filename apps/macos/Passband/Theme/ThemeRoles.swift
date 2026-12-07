import SwiftUI

/// Semantic roles built only from `Theme.Palette` tokens.
///
/// The token export has no dark-mode accent values yet (DESIGN.md lists them
/// in prose only, #93), so in dark appearance the surfaces and ink switch to the
/// exported dark tokens and the accents keep their single exported value.
enum Roles {
    private typealias P = Theme.Palette

    static let canvas = Color.appearance(light: P.neutral, dark: P.surfaceDark)
    static let card = Color.appearance(light: P.surfaceGrouped, dark: P.surfaceDarkElevated)
    static let sidebar = Color.appearance(light: P.surfaceSidebar, dark: P.surfaceDarkElevated)
    static let ink = Color.appearance(light: P.ink, dark: P.inkInverse)
    /// The exported secondary/tertiary grays are 2.3-3.3:1 on the dark
    /// surfaces, so dark appearance uses the light separator gray (about
    /// 12:1) until the export carries real dark values (#93).
    static let inkSecondary = Color.appearance(light: P.secondary, dark: P.separator)
    static let inkTertiary = Color.appearance(light: P.tertiary, dark: P.separator)
    static let separator = Color.appearance(light: P.separator, dark: P.surfaceDarkElevated)
    /// A rule drawn *on* the canvas (the `New · N` divider, card borders).
    /// `separator` is an elevated-surface gray, so on the dark canvas it is
    /// nearly invisible; this uses the light separator gray there instead
    /// (about 12:1 against `surfaceDark`).
    static let hairline = Color.appearance(light: P.separator, dark: P.separator)

    /// Standard interaction accent. Applied as the window tint so a user's
    /// purple system accent never paints ordinary controls purple.
    static let accent = P.primary.color
    /// Selection / reply-target tint. Dark appearance uses the elevated dark
    /// surface: the light tint under inverse ink would be about 1:1.
    static let accentSoft = Color.appearance(light: P.primarySoft, dark: P.surfaceDarkElevated)

    static let healthy = P.signedOk.color
    static let healthySoft = P.signedOkSoft.color
    static let warning = P.warning.color
    static let warningSoft = P.warningSoft.color
    static let danger = P.danger.color
    static let quoteHighlight = P.highlight.color

    /// End-to-end encryption, and nothing else (DESIGN.md "Colors",
    /// ui-direction §1.3). `check-theme.sh` fails if these, or the purple
    /// palette tokens, are read anywhere except `EncryptionLabel.swift`.
    static let encrypted = P.`private`.color
    static let encryptedSoft = P.privateSoft.color
}

/// Layout constants from DESIGN.md "Layout" (widths are not tokens yet).
enum Layout {
    static let railIdealWidth: CGFloat = 248
    static let inspectorIdealWidth: CGFloat = 320
    static let readingMaxWidth: CGFloat = 900
    static let avatarSize: CGFloat = 28

    /// The `⌘K` Command Deck's sheet, and how tall its list may grow before it
    /// scrolls (a sheet wants a fixed frame; `.fixedSize` would follow content).
    static let deckWidth: CGFloat = 560
    static let deckMaxListHeight: CGFloat = 420

    /// Component dimensions that are not spacing: an unread dot, and the slot
    /// the Rhythm mark reserves so the rail does not reflow between modes.
    static let unreadDot: CGFloat = 8
    static let rhythmSlotWidth: CGFloat = 22
}
