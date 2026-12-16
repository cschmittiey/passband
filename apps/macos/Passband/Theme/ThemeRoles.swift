import SwiftUI

/// Semantic roles built only from `Theme.Palette` tokens.
///
/// Each role pairs the exported light token with the dark token DESIGN.md names
/// for it, so no role invents a colour the design system does not state. Two
/// kinds of role stay single-valued on purpose, and say why below: text that
/// always sits on a *soft chip* (DESIGN.md pairs those soft chips with the light
/// ink only), and the grays DESIGN.md has not given dark values yet.
enum Roles {
    private typealias P = Theme.Palette

    // MARK: Surfaces

    static let canvas = Color.appearance(light: P.neutral, dark: P.surfaceDark)
    /// The floating left rail. Dark uses `surface-sidebar-dark`, the value
    /// DESIGN.md's "Surfaces & Ink" states for the dark sidebar; the elevated
    /// card gray it pointed at before was the closest old token, not the
    /// documented one.
    static let sidebar = Color.appearance(light: P.surfaceSidebar, dark: P.surfaceSidebarDark)
    /// Raised cards and stubs: DESIGN.md's `surface-dark-elevated`.
    static let card = Color.appearance(light: P.surfaceGrouped, dark: P.surfaceDarkElevated)

    // MARK: Ink

    static let ink = Color.appearance(light: P.ink, dark: P.inkInverse)
    /// DESIGN.md still gives no dark secondary/tertiary grays, and the exported
    /// light grays are 2.3-3.3:1 on the dark surfaces. Until it does, dark
    /// appearance uses the light separator gray, which is what the app measured
    /// against each surface it paints on: 11.7:1 on `surface-dark`, 9.8:1 on the
    /// elevated card, 10.1:1 on the dark sidebar.
    static let inkSecondary = Color.appearance(light: P.secondary, dark: P.separator)
    static let inkTertiary = Color.appearance(light: P.tertiary, dark: P.separator)

    // MARK: Rules

    /// A rule on an elevated surface (card borders, the composer outline). Dark
    /// keeps the elevated gray it had: at 1.19:1 against the canvas this role is
    /// deliberately subtle, and which fill fixes that is #123's decision, not
    /// this export's.
    static let separator = Color.appearance(light: P.separator, dark: P.surfaceDarkElevated)
    /// A rule drawn *on* the canvas (the `New · N` divider). It is its own role
    /// because it is judged against `canvas`, not against a raised surface.
    static let hairline = Color.appearance(light: P.separator, dark: P.separator)

    // MARK: Accents

    /// Standard interaction accent, also the window tint so a user's purple
    /// system accent cannot paint ordinary controls purple. Dark uses
    /// `primary-dark` (6.1:1 on the elevated card, 7.3:1 on the canvas); the
    /// single light value it used before was 2.35:1 there.
    static let accent = Color.appearance(light: P.primary, dark: P.primaryDark)
    /// Selection / reply-target tint. Dark keeps the elevated surface it used
    /// before: `primary-fill-dark` is the documented dark accent fill, but it is
    /// a *bright* fill, so a row of body ink on it is 3.4:1 and would need its
    /// text to flip to dark ink. Choosing that pair is the visible-selection
    /// work in #123, and it can now be done from the exported token; #93 does
    /// not redesign it. `accentSoft` is therefore unchanged in dark.
    static let accentSoft = Color.appearance(light: P.primarySoft, dark: P.surfaceDarkElevated)

    /// Copy on a warning/refusal panel. That panel is the cream
    /// `warningSoft` in **both** appearances, so its ink is the light `ink`
    /// token in both as well: `ink`/`inkSecondary` each switch to a near-white or
    /// separator gray in dark appearance and land at ~1:1 on the cream.
    static let inkOnWarning = P.ink.color

    /// Healthy / signed state, e.g. the toolbar's hub dot. Dark uses
    /// `signed-ok-dark` (8.2:1 on the canvas; the light green was 3.1:1).
    static let healthy = Color.appearance(light: P.signedOk, dark: P.signedOkDark)
    static let healthySoft = P.signedOkSoft.color

    /// Warning text drawn straight on a surface (the offline toolbar label, a
    /// validation message in the carve form). Dark uses `warning-dark`, which is
    /// 9.4:1 on the elevated card; the light brown was 2.1:1 there.
    static let warning = Color.appearance(light: P.warning, dark: P.warningDark)
    /// Warning text on its own soft chip, which is `warning-soft` in *both*
    /// appearances. DESIGN.md pairs that light chip with the light warning ink
    /// and gives no dark soft, so switching to `warning-dark` here would land
    /// at 1.4:1 on a near-white chip.
    static let warningOnChip = P.warning.color
    static let warningSoft = P.warningSoft.color

    /// Danger on its warning chip (a refused row's delivery state). Same
    /// reasoning as `warningOnChip`: the chip stays light in both appearances,
    /// so the light danger ink does too. `danger-dark` is exported for a future
    /// danger surface that this build does not draw.
    static let danger = P.danger.color
    static let quoteHighlight = P.highlight.color

    /// End-to-end encryption, and nothing else (DESIGN.md "Colors",
    /// ui-direction §1.3). `check-theme.sh` fails if these, or the purple
    /// palette tokens, are read anywhere except `EncryptionLabel.swift`.
    ///
    /// The light purple is 2.8:1 on the dark canvas, so the label only ever
    /// draws on its `private-soft` chip, in both appearances (#93). The
    /// exported `private-dark` / `private-fill-dark` are what a dark chip would
    /// use when DESIGN.md also gives a dark soft.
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

    /// The Stream lens's floor, and the Duplex split's: a pane narrower than
    /// this clips its own content, so the two together are the smallest window
    /// that can show a split (`streamMinWidth + duplexMinWidth`).
    static let streamMinWidth: CGFloat = 360
    static let duplexMinWidth: CGFloat = 460
    /// The Duplex split's two columns inside its own width.
    static let duplexSourcesMinWidth: CGFloat = 200
    static let duplexPostMinWidth: CGFloat = 240

    /// Component dimensions that are not spacing: an unread dot, and the slot
    /// the Rhythm mark reserves so the rail does not reflow between modes.
    static let unreadDot: CGFloat = 8
    static let rhythmSlotWidth: CGFloat = 22
}
