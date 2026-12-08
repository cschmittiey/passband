import Foundation

// MARK: - What a proposal refusal says (RFC 005 §6, RFC 002 §2.1)

/// `ProposalRefusal` (RFC 005 §6), as the card names it.
///
/// Core crosses this refusal as a bare discriminant (`FfiRefusal.proposal(reason:)`),
/// so the app maps the number to a case. An unknown number gets `nil` and is
/// described honestly rather than silently treated as one of the five known
/// ones.
enum ProposalRefusalReason: UInt8, CaseIterable {
    case alreadyApproved = 0
    case alreadyDismissed = 1
    case expired = 2
    case graphStale = 3
    case selfApproval = 4

    init?(wire: UInt8) { self.init(rawValue: wire) }

    /// The phase a refusal leaves the proposal in, or `nil` for the two that are
    /// about the approver and the plan rather than the proposal's own state.
    var closesAs: ProposalCard.Phase? {
        switch self {
        case .alreadyApproved: .approved(by: nil, at: nil)
        case .alreadyDismissed: .dismissed(by: nil, at: nil)
        case .expired: .expired
        case .graphStale, .selfApproval: nil
        }
    }
}

/// A proposal-specific refusal, said plainly, with what to do about it.
///
/// The proposal counterpart of `RefusalExplanation`, for the same reason: one
/// place on the app side maps a wire code to a sentence, so a card, a test and
/// the README cannot disagree. It is deliberately a separate type rather than
/// more `RefusalRecovery` cases — a proposal refusal's fix is a proposal action
/// (reload, preview again), not a carve-flow recovery.
struct ProposalRefusalExplanation: Equatable {
    /// One short line, for the card's chip.
    let summary: String
    /// The sentence: what happened, and the rule.
    let detail: String
    /// The recovery the card can really run, or `nil`.
    let recovery: ProposalRecovery?
    /// The phase the refusal tells us the proposal is in.
    let phase: ProposalCard.Phase?

    /// `nil` for a discriminant this build does not know, which the caller then
    /// presents as an unknown refusal instead of inventing meaning for it.
    init?(refusal: FfiRefusal) {
        guard case let .proposal(reason) = refusal, let known = ProposalRefusalReason(wire: reason)
        else { return nil }
        phase = known.closesAs
        switch known {
        case .alreadyApproved:
            summary = "Already approved"
            detail = "This proposal was approved before, and a decision is final (RFC 005 §6)."
            recovery = .refresh
        case .alreadyDismissed:
            summary = "Already dismissed"
            detail = "This proposal was dismissed before, so it cannot be approved now."
            recovery = .refresh
        case .expired:
            summary = "Expired"
            detail = "Its expiry passed before this decision, so nothing changed (RFC 005 §6)."
            recovery = .refresh
        case .graphStale:
            summary = "The plan changed"
            detail = "The room changed since the preview, so the plan you saw is not the plan this "
                + "decision would apply. Preview again."
            recovery = .previewAgain
        case .selfApproval:
            summary = "You can't approve your own proposal"
            detail = "A proposal needs a second person (RFC 005 §4), so nothing changed."
            recovery = nil
        }
    }
}

/// What a person can do about a refused proposal decision.
enum ProposalRecovery: Equatable {
    /// The card's state was out of date: reload the room so it shows the truth.
    case refresh
    /// The plan is stale: run Preview again before deciding.
    case previewAgain

    var title: String {
        switch self {
        case .refresh: "Reload the room"
        case .previewAgain: "Preview again"
        }
    }
}

extension FfiRefusal {
    /// The proposal explanation, when this is a proposal refusal this build
    /// knows. `nil` for every other code and for an unknown discriminant.
    var proposalExplanation: ProposalRefusalExplanation? {
        ProposalRefusalExplanation(refusal: self)
    }

    /// Whether this refusal belongs on a proposal's card rather than on a row.
    var isProposalRefusal: Bool {
        if case .proposal = self { return true }
        return false
    }
}
