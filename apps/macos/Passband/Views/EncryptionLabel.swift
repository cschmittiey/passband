import SwiftUI

/// The short, plain encryption label (ui-direction §1.3, RFC 008 §2).
///
/// This is the only view allowed to use the encryption purple
/// (`check-theme.sh` enforces it): purple means end-to-end encryption and
/// nothing else, and it always comes with the lock and the word.
struct EncryptionLabel: View {
    let visibility: FfiVisibility

    static func text(for visibility: FfiVisibility) -> String {
        switch visibility {
        case .publicSigned: "Public · unencrypted"
        case .e2eePrivate: "Encrypted"
        case .unlistedAuthGated: "Private · hub-hosted"
        }
    }

    /// The longer custody explanation of the tier (RFC 008 §2), for the
    /// Context inspector only. It describes what the tier means on a real
    /// Hub; the Hub section beside it says what this build is talking to.
    static func custody(for visibility: FfiVisibility) -> String {
        switch visibility {
        case .publicSigned:
            "Public rooms are signed but not encrypted. A hub stores and indexes every message, and anyone can read them."
        case .unlistedAuthGated:
            "Private rooms are not end-to-end encrypted. A hub stores readable copies and shows them only to signed-in members."
        case .e2eePrivate:
            "Encrypted rooms use MLS end to end. A hub stores only ciphertext; only members' devices hold the keys."
        }
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.xs) {
            if visibility == .e2eePrivate {
                Image(systemName: "lock.fill")
                    .accessibilityHidden(true)
            }
            Text(Self.text(for: visibility))
        }
        .themeFont(Theme.TypeScale.caption)
        .foregroundStyle(visibility == .e2eePrivate ? Roles.encrypted : Roles.inkSecondary)
        .padding(.horizontal, visibility == .e2eePrivate ? Theme.Spacing.xs : 0)
        .padding(.vertical, visibility == .e2eePrivate ? Theme.Spacing.xs / 2 : 0)
        .background {
            if visibility == .e2eePrivate {
                RoundedRectangle(cornerRadius: Theme.Radius.xs).fill(Roles.encryptedSoft)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Self.text(for: visibility))
    }
}
