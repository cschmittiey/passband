import Foundation

// MARK: - Recognising a governance row

/// Which `NodeKind` a governance row is, by wire discriminant (RFC 001 §2.3).
///
/// A separate type rather than four `== 5`/`== 8` comparisons, because the
/// stream, the inspector and the proposal projection all have to agree about
/// which rows are governance and which are ordinary messages.
enum GovernanceNodeKind: UInt16, CaseIterable {
    case proposal = 5
    case governance = 6
    case crystallize = 7
    case proposalDecision = 8
    case vote = 9

    init?(rowKind: UInt16) { self.init(rawValue: rowKind) }

    /// The kind as a noun a person reads ("a proposal", "a ballot"). Kept here so
    /// a purged row and an unreadable one name the same thing.
    var noun: String {
        switch self {
        case .proposal: "proposal"
        case .governance: "room settings change"
        case .crystallize: "board post link"
        case .proposalDecision: "proposal decision"
        case .vote: "ballot"
        }
    }
}

// MARK: - Governance rows in the stream

extension StreamRow {
    /// The governance kind of this row, when it is one.
    var governanceKind: GovernanceNodeKind? { GovernanceNodeKind(rowKind: kind) }

    /// Whether this row is a proposal a card describes.
    var isProposal: Bool { governanceKind == .proposal }
    var isProposalDecision: Bool { governanceKind == .proposalDecision }
    var isVote: Bool { governanceKind == .vote }
    var isCrystallize: Bool { governanceKind == .crystallize }
    var isGovernanceEvent: Bool { governanceKind == .governance }

    /// A governance row's own words, or the honest reason it has none.
    ///
    /// `FfiEntry.text` decodes messages, posts and system events. Everything
    /// else arrives with `text == nil` *and* `payloadPresent == true`, which the
    /// generic row renders as "Body unavailable on this device" — true, but
    /// useless. A governance row is not a broken message, so it says what it is.
    ///
    /// `payloadPresent` still decides *which* sentence, though, and that is the
    /// point of taking the reason: a proposal whose payload was purged
    /// (`REQ-DAG-12`, a legal takedown with the envelope intact) is not a
    /// compatibility gap, and saying "does not reach this device yet" would
    /// conflate the two — the same distinction `StreamRow.BodyLoss` exists for.
    /// The kind is kept either way: a person still needs to know a purged node was
    /// a proposal rather than a message.
    func governanceLine(for loss: BodyLoss) -> String? {
        guard let kind = governanceKind else { return nil }
        let what = kind.noun
        switch loss {
        case .purged:
            return "A \(what) whose content was purged. Its envelope, signer and time are "
                + "intact, which is all a takedown removes."
        case .unreadable:
            switch kind {
            case .proposal:
                return "A proposal. Its details do not reach this device yet, so the card shows "
                    + "the signer, the time and whether you could decide it."
            case .proposalDecision:
                return "A decision on a proposal."
            case .vote:
                return "A ballot."
            case .crystallize:
                return "A link from a board post to the messages it was written from."
            case .governance:
                return "A change to this room's settings."
            }
        }
    }

    /// The row's own governance line, when it is one and the reason is known.
    ///
    /// Kept as a property so callers that only have the row can still ask; the
    /// view passes `presentation`'s reason in, because that is where core's
    /// `payloadPresent` was read.
    var governanceLine: String? {
        switch presentation {
        case let .bodyUnavailable(reason): governanceLine(for: reason)
        case .message, .systemEvent: nil
        }
    }
}

// MARK: - Projection

/// Builds the proposal cards a room holds, from rows core already returned.
///
/// This is a projection, not a decoder: it reads `kind`, `author`,
/// `authoredAtMs`, `parents` and `id`, all of which `FfiEntry` carries. It
/// deliberately does **not** read `text`, because `FfiEntry.text` is empty for
/// every proposal — so the card's `content` is `.unreadable` and the card says
/// so. When a proposal payload reaches the app, this is the one place that
/// changes; the gate, the views and the tests all read `ProposalCard`.
///
/// No decision is attributed to a proposal: `ProposalDecision.proposal` is
/// payload data, out of reach here, so inventing a "pending"/"approved" state
/// from row order would be exactly the kind of guess RFC 005 §4 rules out.
enum ProposalProjection {
    /// The cards for a room, in the stream's order.
    static func cards(
        rows: [StreamRow],
        people: PeopleDirectory,
        agents: [Data: AgentIdentity] = [:],
        now: Date
    ) -> [ProposalCard] {
        rows.compactMap { row in
            guard row.isProposal else { return nil }
            return card(row: row, people: people, agents: agents, now: now)
        }
    }

    static func card(
        row: StreamRow,
        people: PeopleDirectory,
        agents: [Data: AgentIdentity] = [:],
        now: Date
    ) -> ProposalCard? {
        guard row.isProposal else { return nil }
        // Payload presence is the one thing this build can tell apart, and it is
        // not a detail: a purged proposal was taken down on purpose, while a
        // proposal this build cannot decode is waiting on a decoder. Both render
        // no contents, and each says which it is.
        let content: ProposalCard.Content = {
            if case let .bodyUnavailable(reason) = row.presentation, reason == .purged {
                return .purged
            }
            return .unreadable
        }()
        // The authority this device can honestly claim for the reader: no grant
        // has reached it (`PeopleDirectory` knows of none), so nothing is held.
        return ProposalCard(
            id: row.id,
            author: authorship(signer: row.author, people: people),
            authored: row.authoredAt,
            content: content,
            // A proposal's expiry is part of its payload (RFC 005 §4), which is
            // not readable here. `nil` means "not known", never "never expires".
            expiresAt: nil,
            // A decision on a proposal is a separate `ProposalDecision` node whose
            // `proposal` field is payload data — unreadable here — so this device
            // cannot attribute any decision to any proposal. "Open for
            // discussion" would therefore be a guess on a card that may already
            // have been closed; the phase says the state is unreadable instead.
            // The gate refuses every decision for the same reason, so the card
            // and the gate agree.
            phase: .decisionUnreadable,
            authority: .none,
            agent: agents[row.author]
        )
    }

    /// Who signed it.
    ///
    /// A delegation is payload data (`on_behalf_of`, RFC 005 §4.2) and this build
    /// cannot decode a proposal's payload, so it never *knows* a proposal does not
    /// delegate. It says `.unreadable` rather than passing an empty optional to a
    /// view that would print "no delegation" — a categorical claim about data
    /// nothing here read, which hid the represented principal on exactly the
    /// delegated proposals provenance is for.
    ///
    /// A principal this device cannot name is reported as such here rather than as
    /// `people.name(of:)`'s fallback: the card is about provenance, and
    /// "Unknown 00d3dd5d" on a proposal's signer reads like a broken id instead of
    /// like a person this device has no name for.
    static func authorship(signer: Data, people: PeopleDirectory) -> ProposalAuthorship {
        ProposalAuthorship(
            signer: signer,
            signerName: people.hasName(for: signer) ? people.name(of: signer) : "Someone not in this device's people",
            delegation: .unreadable
        )
    }
}

// MARK: - Advisory and poll cards

extension ProposalCard {
    /// What the card leads with when it has contents to describe, else what this
    /// build can say about a proposal it cannot read.
    var cardTitle: String {
        switch content {
        case .unreadable: return "A proposal this build cannot read"
        case .purged: return "A proposal whose content was purged"
        case .action, .advisory, .poll: return title
        }
    }

    /// What the provenance block says about when this closes, or `nil` when it
    /// says nothing because another part of the card already does.
    ///
    /// A proposal's expiry is payload data this build cannot read, and "not
    /// readable" is the honest thing to say about it. A poll's closing time is
    /// not payload trivia — it *is* the poll — and `PollPanel` prints it, so the
    /// card used to print "Expiry not readable on this device" directly above a
    /// concrete closing date. One place decides, so the two cannot contradict.
    /// Takes the clock rather than reading it, so this and the header chip are
    /// answering at the same instant.
    func closingLine(now: Date) -> (text: String, isWarning: Bool)? {
        if let expiresAt {
            let expired = now >= expiresAt
            let stamp = expiresAt.formatted(date: .abbreviated, time: .shortened)
            return (expired ? "Expired \(stamp)" : "Closes \(stamp)", expired)
        }
        // A poll is closed by its own clock, which `PollPanel` shows.
        if isPoll { return nil }
        // Not "never expires": a proposal's expiry is payload data this build
        // cannot read, and the two are different promises.
        return ("Expiry not readable on this device", false)
    }

    /// The same answer at the current instant, for a caller without a clock in
    /// hand. One implementation, so the two forms cannot disagree.
    var closingLine: (text: String, isWarning: Bool)? { closingLine(now: Date()) }

    /// Why this card has no Preview section at all, or `nil` when it has one.
    ///
    /// A Preview describes a *plan*: the rows an approval would move. An advisory
    /// and a poll have no such plan — an advisory changes nothing, a poll counts
    /// ballots — so those cards omit Preview and say the true reason. Only a card
    /// whose contents this build cannot read may say so; saying it while the
    /// mirror rationale is printed right above is the contradiction this
    /// separation removes.
    var previewOmittedReason: String? {
        switch content {
        case let .action(action):
            // An action with no plan this build can compute draws no Preview
            // section at all, for the same reason an advisory does: a disabled
            // button plus a paragraph about it is worse than the reasons panel,
            // which already explains why Approve is shut. Its reason is the
            // action's own, so a Move and a Rename say different things.
            return action.planOmissionReason
        case .advisory:
            return Self.advisoryNoPlanReason
        case .poll:
            return Self.pollNoPlanReason
        case .unreadable:
            return GovernanceAvailability.contentsReason
        case .purged:
            return Self.purgedNoPlanReason
        }
    }

    /// A purged proposal has nothing left to preview, and the reason is a
    /// takedown rather than a decoder this build lacks.
    static let purgedNoPlanReason =
        "Its content was removed from the Hub, so there is no plan left to preview. The signer, "
        + "the time and the signatures are still here, which is what a takedown leaves behind."

    /// An advisory has no plan to preview: it changes nothing. Said once, so the
    /// card, the test and the README cannot disagree.
    static let advisoryNoPlanReason =
        "An advisory changes nothing on the Hub, so there is no plan to preview. A steward or an "
        + "assignee closes it by marking it enacted or dismissed."

    /// A poll has no plan either: it counts ballots.
    ///
    /// It must not promise results "once you have voted": this build cannot cast
    /// a ballot, so that reveal would never come. Nor may it restate the closing
    /// time — `PollPanel` prints that a few lines below, and "Closes …" twice reads
    /// as a rendering bug rather than emphasis.
    static let pollNoPlanReason =
        "A poll counts ballots and applies nothing, so there is no plan to preview."

    /// Why a Preview cannot run for this card's *action*, or `nil` when the
    /// action is one this build previews at all. Whether its rows are held here
    /// is a question about this device's store, so the caller asks the model.
    var previewUnavailableReason: String? {
        guard case let .action(action) = content else { return nil }
        return action.planOmissionReason
    }

    /// The gate for this card, in this build's honest state.
    ///
    /// A thin convenience over `ProposalGate.gate` that supplies the two walls
    /// the app really has (`GovernanceAvailability`) and no reviewer state, so a
    /// card with no preview reports `previewRequired` rather than a claim.
    func defaultGate(viewer: Data, now: Date, decision: ProposalReview.Decision) -> ApprovalGate {
        ProposalGate.gate(
            card: self,
            review: nil,
            viewer: viewer,
            now: now,
            decision: decision,
            trust: GovernanceAvailability.digestTrust,
            endpoint: GovernanceAvailability.endpoint
        )
    }
}
