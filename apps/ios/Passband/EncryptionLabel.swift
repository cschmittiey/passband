// SPDX-License-Identifier: AGPL-3.0-only
import SwiftUI

struct EncryptionLabel: View {
    let visibility: FfiVisibility

    var body: some View {
        switch visibility {
        case .publicSigned:
            Label("Public · unencrypted", systemImage: "globe").foregroundStyle(.secondary)
        case .unlistedAuthGated:
            Label("Private · hub-hosted", systemImage: "person.2").foregroundStyle(.secondary)
        case .e2eePrivate:
            Label("Encrypted", systemImage: "lock.fill")
                .foregroundStyle(Theme.Palette.`private`.color)
                .padding(.horizontal, Theme.Spacing.sm)
                .padding(.vertical, Theme.Spacing.xs)
                .background(Theme.Palette.privateSoft.color, in: RoundedRectangle(cornerRadius: Theme.Radius.xs))
        }
    }
}