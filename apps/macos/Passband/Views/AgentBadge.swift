import SwiftUI

/// The Agent badge (ui-direction §1.4, RFC 005 §2).
///
/// One component with two homes, and the rule about *where* it appears lives in
/// the model, not here:
///
/// - A profile/identity card always draws it for an agent (`AgentCard`).
/// - A name in the stream draws it only when `AppModel.showsInlineAgentBadge`
///   says so — opt-in, off by default.
///
/// It carries the badge's declared label (`AgentBadge.label`, 1...32 bytes on
/// the wire) and, when the identity has one, its model hint. It never carries the
/// operator: that is `AgentCard`'s line, and only when an attestation verified it
/// (`REQ-AGT-06`).
struct AgentBadge: View {
    let identity: AgentIdentity
    /// `inline` is the compact form beside a name; the card form adds the
    /// runtime kind.
    var inline = true

    var body: some View {
        HStack(spacing: Theme.Spacing.xs) {
            Image(systemName: "cpu")
                .accessibilityHidden(true)
            Text(inline ? identity.badgeText : identity.badge.label)
            if !inline {
                Text(identity.runtime.title)
                    .foregroundStyle(Roles.inkTertiary)
            }
        }
        .themeFont(Theme.TypeScale.caption)
        .foregroundStyle(Roles.inkSecondary)
        .padding(.horizontal, Theme.Spacing.xs)
        .padding(.vertical, Theme.Spacing.xs / 2)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.xs).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.xs)
                .strokeBorder(Roles.hairline, lineWidth: 0.5)
        )
        // The label alone is not enough for a screen reader: "Agent" beside a
        // name could be a person's role. The trait says what it is.
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(accessibilityText)
    }

    private var accessibilityText: String {
        var parts = ["Agent", identity.badge.label]
        if let hint = identity.badge.modelHint, !hint.isEmpty {
            parts.append(hint)
        }
        if !inline {
            parts.append(identity.runtime.title)
        }
        return parts.joined(separator: ", ")
    }
}

/// The profile/identity card's agent section.
///
/// ui-direction §1.4: the badge **always** appears on an agent's profile. So this
/// is not gated on the inline setting, and it is the only place an operator is
/// named — and then only when an `OperatorAttestation` verified (`REQ-AGT-06`),
/// which `OperatorDisclosure` makes structurally true. With nothing to verify
/// this build shows the badge (if the principal is a known agent) and says why no
/// operator is named.
struct AgentCard: View {
    /// `nil` for a human, or for an agent this device has no verified identity
    /// for. Either way nothing here is invented.
    let identity: AgentIdentity?
    let name: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text("Identity".uppercased())
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            if let identity {
                HStack(spacing: Theme.Spacing.sm) {
                    AgentBadge(identity: identity, inline: false)
                    Spacer(minLength: 0)
                }
                if let runBy = identity.operatorLine {
                    Text(runBy)
                        .themeFont(Theme.TypeScale.bodySm)
                        .foregroundStyle(Roles.ink)
                } else {
                    Text(AgentIdentity.operatorWithheldNote)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(
                    identity.requested.isEmpty
                        ? "This agent asked for no capabilities."
                        : "Asks for \(identity.requested.map(\.title).joined(separator: ", "))."
                )
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("\(name) is a person here, as far as this device knows.")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}
