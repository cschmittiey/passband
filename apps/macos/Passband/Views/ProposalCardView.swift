import SwiftUI

/// A proposal card (ui-direction §3, "Preview before Approve — never backwards").
///
/// The order on screen is the rule: what it proposes, who signed it and for whom,
/// the preview, **then** the decisions. A decision is drawn disabled whenever
/// `ProposalGate` blocks it, with the gate's own sentence beside it — never a
/// bright control that fails on press, and never a disabled control with no
/// reason.
struct ProposalCardView: View {
    let card: ProposalCard
    let model: AppModel

    /// Recomputed on each draw so an expiry crossing a minute does not need a
    /// timer to be honest. This is the Approve gate — the card's leading
    /// decision — and its reasons are what the explanation block shows.
    private var gate: ApprovalGate {
        model.gate(for: card, decision: .approve)
    }

    /// The Dismiss gate. Separate because dismissal needs no preview, so it can
    /// be open while Approve is not — and closed while Approve's reasons do not
    /// apply to it.
    private var dismissGate: ApprovalGate {
        model.gate(for: card, decision: .dismiss)
    }

    /// The advisory's "Mark enacted". An enactment applies no plan either, so it
    /// is gated like a dismissal rather than like an approval.
    private var enactGate: ApprovalGate {
        model.gate(for: card, decision: .enacted(note: ""))
    }

    /// The decisions this card draws, each with its own gate — read from the model
    /// so a view cannot offer a control the gate would refuse, and so the reasons
    /// panel explains exactly these.
    private var offeredDecisions: [OfferedDecision] {
        model.offeredDecisions(for: card)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            header
            InspectorRowDivider()
            provenance
            contents
            if let refusal = model.refusalToShow(for: card) {
                ProposalRefusalNote(explanation: refusal)
            }
            if let refusal = model.previewRefusal(for: card) {
                PreviewRefusalNote(explanation: refusal)
            }
            if showsPreviewSection {
                preview
            }
            decisions
        }
        .padding(Theme.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.md).fill(Roles.card))
        .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md)
                .strokeBorder(Roles.hairline, lineWidth: 0.5)
        )
        .accessibilityElement(children: .contain)
        .accessibilityLabel(accessibilityLabel)
    }

    // MARK: Header

    private var header: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
            Image(systemName: "hand.raised.square")
                .foregroundStyle(Roles.inkSecondary)
                .accessibilityHidden(true)
            Text(card.cardTitle)
                .themeFont(Theme.TypeScale.titleBar)
                .foregroundStyle(Roles.ink)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            // From the clock, not from the stored phase: a card whose expiry has
            // passed must not say "Open for discussion" above a gate saying it is
            // closed. One instant, one answer.
            PhaseChip(phase: card.effectivePhase(now: Date()))
        }
    }

    // MARK: Provenance (RFC 005 §4.2, REQ-AGT-04, REQ-AGT-06)

    private var provenance: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                Text(card.author.line)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(Roles.ink)
                // The profile badge is never gated on the inline setting.
                if let identity = card.agent {
                    AgentBadge(identity: identity)
                }
                Spacer(minLength: 0)
                Text(card.authored, format: .dateTime.hour().minute())
                    .themeFont(Theme.TypeScale.caption)
                    .monospacedDigit()
                    .foregroundStyle(Roles.inkTertiary)
            }
            if let claimed = card.author.unverifiedClaim {
                Text("Claims to act for \(claimed.name), which this device cannot verify.")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(signerFacts)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            operatorLine
            expiryLine
        }
    }

    /// The `Node.author` behind the name, and the delegation state, said exactly.
    ///
    /// The delegation clause comes from `ProposalAuthorship.delegationFact`, not
    /// from testing an optional here: an empty optional is three different facts
    /// (no delegation, an unverifiable claim, and a payload this device never
    /// read) and only the first may be printed as "no delegation". On a projected
    /// proposal — every proposal in this build — the payload holding
    /// `on_behalf_of` is unreadable, so this line said "no delegation" on cards
    /// that could be delegated.
    private var signerFacts: String {
        "Signed by \(card.author.signer.shortHex) · \(card.author.delegationFact)"
    }

    /// The verified operator, when this device holds an attestation for it.
    ///
    /// RFC 005 §2 / `REQ-AGT-06`: an operator is named only when an
    /// `OperatorAttestation` verified, which `OperatorDisclosure` makes structural
    /// — there is no way to build one from an unverified claim. The profile card
    /// always shows this; the proposal card shows it too, because "who is really
    /// behind this agent" is part of a proposal's provenance.
    @ViewBuilder
    private var operatorLine: some View {
        if let runBy = card.agent?.operatorLine {
            Text(runBy)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var expiryLine: some View {
        // The card decides (see `ProposalCard.closingLine`), so a poll can never
        // say its closing time is unreadable while `PollPanel` prints it.
        if let line = card.closingLine {
            Text(line.text)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(line.isWarning ? Roles.warning : Roles.inkTertiary)
        }
    }

    // MARK: Contents

    @ViewBuilder
    private var contents: some View {
        switch card.content {
        case let .action(action):
            Fact(label: "Would do", value: action.summary)
            // `REQ-AGT-08`: an approval carries the action out, so it needs the
            // action's capability *as well as* `DecideProposals`. Said as two
            // rights rather than as "also needs …", so it cannot read as a
            // second, different permission that the proposal itself lacks.
            Fact(
                label: "Approving needs",
                value: "the right to decide proposals, and the right to "
                    + action.capability.title.lowercased()
            )
        case let .advisory(advisory):
            if !advisory.details.isEmpty {
                Text(advisory.details)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.ink)
                    .fixedSize(horizontal: false, vertical: true)
            }
            AdvisoryPanel(advisory: advisory, model: model, card: card)
        case let .poll(poll):
            PollPanel(poll: poll, model: model, card: card)
        case .unreadable:
            Text(GovernanceAvailability.contentsReason)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        case .purged:
            Text(ProposalCard.purgedNoPlanReason)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Preview before Approve

    @ViewBuilder
    private var preview: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            // In this build Preview runs against core's own carve solver, over
            // the rows the proposal names — so it is offered only when the action
            // is a carve and those rows are held here. What it records is bound
            // to the plan it computed (`PlanBasis`), which is what makes the
            // approval refer to the plan the person saw.
            //
            // An action this build has no plan for at all draws no button, only
            // its reason: offering a Preview that cannot answer is the dead
            // control ui-direction §3 forbids.
            if offersPreviewControl {
                HStack(spacing: Theme.Spacing.sm) {
                    Button(previewTitle) {
                        Task { await model.previewProposal(card) }
                    }
                    .disabled(!canPreview)
                    Spacer(minLength: 0)
                }
                .themeFont(Theme.TypeScale.bodySm)
            }
            if let plan = model.review(for: card)?.plan {
                // "would move" is the plan's own claim, and it is the thing an
                // approval refers to. It can be more messages than "Would do"
                // names, because a proposal names starting points and core's carve
                // takes each whole run below them (RFC 001 §3.4) — so the caption
                // says which is which rather than leaving two counts to argue.
                Fact(label: "Previewed", value: "\(plan.summary) would move")
                Text(
                    "That is the whole run below the "
                        + (namedStartingPoints == 1 ? "starting message" : "starting messages")
                        + " this proposal names."
                )
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
                Text(
                    "Plan digest on this device \(plan.digest.shortHex) · "
                        + plan.computedAt.formatted(date: .omitted, time: .shortened)
                )
                .themeFont(Theme.TypeScale.caption)
                .monospaced()
                .foregroundStyle(Roles.inkTertiary)
                if let state = previewStateLine {
                    Text(state)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if !canPreview {
                Text(unavailablePreviewReason)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// Whether this card draws a Preview control at all. A Move has no plan this
    /// build can compute, so it shows the reason and no button.
    private var offersPreviewControl: Bool {
        if case let .action(action) = card.content {
            return action.planOmissionReason == nil
        }
        return false
    }

    /// "Preview" before a plan exists, "Preview again" once it has: the second
    /// press is what clears a stale plan, so the control says what it will do.
    private var previewTitle: String {
        model.review(for: card)?.plan == nil ? "Preview" : "Preview again"
    }

    /// How many starting points the proposal itself names. The preview's count can
    /// be larger, and both are correct: the proposal names tops, the plan is the
    /// whole run below them.
    private var namedStartingPoints: Int {
        if case let .action(action) = card.content, let tops = action.previewableTops {
            return tops.count
        }
        return 0
    }

    /// The preview's own state beside the control. The sentence lives on
    /// `ApprovalGate` so the model and the view cannot disagree about it.
    private var previewStateLine: String? {
        gate.previewStateLine
    }


    /// Why Preview is not available, when it is not. Each fact has its own home
    /// on `ProposalCard`, so a card and a test read the same sentence: contents
    /// this build cannot read, an action it has no plan for, and rows the device
    /// does not hold.
    private var unavailablePreviewReason: String {
        if let reason = card.previewOmittedReason { return reason }
        if let reason = card.previewUnavailableReason { return reason }
        return "The messages this would act on are not all on this device, so a preview would be "
            + "half a picture. Nothing here is guessed."
    }

    /// Whether this card has a Preview section at all. A non-action card has
    /// nothing to preview, so it draws no Preview row rather than a disabled
    /// button and a paragraph about it.
    private var showsPreviewSection: Bool {
        card.previewOmittedReason == nil
    }

    /// Preview is offered exactly when this build could compute a plan: the
    /// proposal's action is a carve over rows it names, and those rows are here.
    private var canPreview: Bool {
        guard case let .action(action) = card.content,
              let tops = action.previewableTops, !tops.isEmpty
        else { return false }
        let held = Set(model.rows.map(\.id))
        return tops.allSatisfy(held.contains)
    }

    // MARK: Decisions

    @ViewBuilder
    private var decisions: some View {
        if card.isPoll {
            // A poll has no Approve or Dismiss: ballots are its decisions, and its
            // own closing time ends it. Offering a decision pair here would be two
            // controls that could never mean anything.
            //
            // Once its clock has passed, the chip, the closing line and the panel
            // have already said the poll is closed, so this rule sentence has
            // nothing left to add — printing it again was a fourth "closed" on one
            // card, and its "the result is whatever the ballots said" claimed a
            // result the panel above says this device cannot read.
            if card.effectivePhase(now: Date()) != .pollClosed {
                Text("A poll closes on its own; the result is whatever the ballots say then.")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            decisionButtons
            approvalReasons
        }
    }

    private var decisionButtons: some View {
        HStack(spacing: Theme.Spacing.sm) {
            if card.isAdvisory {
                // Enacting or dismissing an advisory is still a decision, so it
                // goes through the same gate: an advisory offering two live
                // buttons beside "decisions can't be recorded yet" is the defect
                // this closes.
                Button("Mark enacted") {
                    model.proposalDecision = .enacted(note: "")
                }
                .disabled(!enactGate.isOpen)
            } else {
                // Choosing is not approving: these record which decision the
                // person is looking at, and the gate says whether *either* can be
                // recorded anywhere. Dismiss is gated by the same rule — a
                // dismissal is a decision too, so a card that says "decisions
                // can't be recorded yet" must not offer one enabled.
                Button("Approve") {
                    model.proposalDecision = .approve
                }
                .disabled(!gate.isOpen)
            }
            Button("Dismiss") {
                model.proposalDecision = .dismiss
            }
            .disabled(!dismissGate.isOpen)
            Spacer(minLength: 0)
        }
        .themeFont(Theme.TypeScale.bodySm)
    }

    /// The panels under the buttons: one per closed decision, in the card's own
    /// reading order.
    ///
    /// `ProposalGate.reasonPanels` decides the grouping, so the panel and the
    /// controls cannot disagree about what is on screen — the round-3 defect was an
    /// advisory explaining the approval's wall next to Mark enacted and Dismiss.
    @ViewBuilder
    private var approvalReasons: some View {
        let panels = ProposalGate.reasonPanels(offeredDecisions)
        ForEach(Array(panels.enumerated()), id: \.offset) { _, panel in
            VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
                Text(panel.heading)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.warning)
                ForEach(Array(panel.gate.blocks.enumerated()), id: \.offset) { _, block in
                    ReasonLine(block: block, decision: panel.decision)
                }
            }
            .padding(Theme.Spacing.sm)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
        }
    }

    private var accessibilityLabel: String {
        var parts = ["Proposal", card.cardTitle, "signed by \(card.author.line)"]
        if let primary = gate.primary { parts.append(primary.summary) }
        return parts.joined(separator: ", ")
    }
}

// MARK: - Pieces

/// The lifecycle state, never colour-only: the words are the cue.
struct PhaseChip: View {
    let phase: ProposalCard.Phase

    var body: some View {
        Text(label)
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(isOpen ? Roles.inkSecondary : Roles.inkTertiary)
            .padding(.horizontal, Theme.Spacing.xs)
            .padding(.vertical, Theme.Spacing.xs / 2)
            .background(RoundedRectangle(cornerRadius: Theme.Radius.xs).fill(Roles.canvas))
            .accessibilityLabel(label)
    }

    private var label: String {
        switch phase {
        // "Open" alone read as "ready to approve"; the lifecycle word is about
        // the proposal's state, not this build's ability to record a decision.
        case .proposed: "Open for discussion"
        case .approved: "Approved"
        case .dismissed: "Dismissed"
        case .enacted: "Enacted"
        case .expired: "Expired"
        case .pollClosed: "Voting closed"
        // Not "Open": a proposal whose decision this device cannot read may have
        // been closed already, and saying it is open for discussion would invite
        // a decision that could only fail on the Hub.
        case .decisionUnreadable: "Decision state unreadable"
        }
    }

    private var isOpen: Bool { phase == .proposed }

    /// The chip's words, for a test that has to hold the header to the gate.
    /// Internal rather than private so the label is asserted directly instead of
    /// by rendering a view and reading pixels.
    var labelForTest: String { label }
}

/// An advisory's assignees, and the two ways it can close (RFC 005 §4.3).
private struct AdvisoryPanel: View {
    let advisory: AdvisoryContent
    let model: AppModel
    let card: ProposalCard

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Fact(
                label: "Assignees",
                value: advisory.assignees.isEmpty
                    ? "Nobody assigned"
                    : advisory.assignees.map(\.name).joined(separator: ", ")
            )
            Text(
                "An advisory changes nothing on its own. A steward or an assignee closes it by "
                    + "marking it enacted or dismissed."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// A poll: options, the mask rules, and the honest note about signed ballots.
private struct PollPanel: View {
    let poll: PollContent
    let model: AppModel
    let card: ProposalCard

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            ForEach(Array(poll.options.enumerated()), id: \.offset) { index, option in
                HStack(spacing: Theme.Spacing.sm) {
                    Text(option)
                        .themeFont(Theme.TypeScale.bodySm)
                        .foregroundStyle(Roles.ink)
                    Spacer(minLength: 0)
                    // Only a tally this device can stand behind draws a number.
                    // A blank count is not "zero": the sentence under the options
                    // says the count is unavailable, so a missing number cannot
                    // be read as nobody voting.
                    if case let .shown(tally) = display, tally.counts.indices.contains(index) {
                        Text("\(tally.counts[index])")
                            .themeFont(Theme.TypeScale.bodySm)
                            .monospacedDigit()
                            .foregroundStyle(Roles.inkSecondary)
                    }
                }
            }
            if let line = display.maskLine(canVote: canVote, pollClosed: pollClosed) {
                Text(line)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if case let .shown(tally) = display {
                Text(tallySummary(tally))
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(pollClosingLine)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(pollClosed ? Roles.warning : Roles.inkTertiary)
            // Voting itself is closed in this build, and the reason is the one in
            // `GovernanceAvailability`, not a fresh promise. Once the poll's own
            // clock has passed that sentence would blame this build for a window
            // that no longer exists, so it is only drawn while a window exists.
            if !pollClosed {
                Text(GovernanceAvailability.ballotReason)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            // "Hiding it until you vote" is a rule about a poll still taking
            // ballots; once its clock has passed there is no "until" left, so
            // the note says what is actually true of a closed poll instead.
            Text(pollClosed ? TallyReveal.closedPrivacyNote : TallyReveal.privacyNote)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Whether a ballot can be cast here at all. False means the mask must not
    /// promise a reveal.
    private var canVote: Bool { GovernanceAvailability.ballotEndpoint.isLive }

    /// Whether the poll's own clock has closed it. The same boundary the Hub
    /// uses (`now_ms > closes_at_ms`), read through the card so the chip, this
    /// line and the gate cannot disagree.
    private var pollClosed: Bool { card.effectivePhase(now: Date()) == .pollClosed }

    /// The closing time, said as the fact it currently is. Printing "Closes
    /// <a past time>" was true when the card was built and false on screen: a
    /// person read a future tense above a poll that had already stopped counting.
    private var pollClosingLine: String {
        let stamp = poll.closesAt.formatted(date: .abbreviated, time: .shortened)
        return pollClosed ? "Closed \(stamp)" : "Closes \(stamp)"
    }

    /// What can honestly be drawn of this poll's results — the model's answer, so
    /// the view cannot substitute an empty ballot list (which would read as "0
    /// people have voted") for a read it cannot do. The option rows draw no
    /// numbers unless the tally is `shown`.
    private var display: TallyDisplay { model.pollTally }

    private func tallySummary(_ tally: PollTally) -> String {
        var parts: [String] = []
        if tally.closed {
            parts.append("Closed")
        }
        parts.append(tally.ballotsCounted == 1 ? "1 ballot" : "\(tally.ballotsCounted) ballots")
        if tally.abstained > 0 {
            parts.append("\(tally.abstained) abstained")
        }
        if tally.ballotsAfterClose > 0 {
            parts.append("\(tally.ballotsAfterClose) arrived after close and did not count")
        }
        if tally.ballotsMalformed > 0 {
            parts.append("\(tally.ballotsMalformed) could not be counted")
        }
        if tally.isTie {
            parts.append("tied")
        }
        return parts.joined(separator: " · ")
    }
}

/// A proposal refusal on the card that caused it.
private struct ProposalRefusalNote: View {
    let explanation: ProposalRefusalExplanation

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(explanation.summary)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.warning)
            Text(explanation.detail)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkOnWarning)
                .fixedSize(horizontal: false, vertical: true)
            if let recovery = explanation.recovery {
                Text(recovery.title)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
            }
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
        .accessibilityElement(children: .combine)
    }
}

/// A carve refusal raised by a card's own Preview (`WholeTopic`,
/// `StrandedReply`, …).
///
/// Preview runs the solver a commit would run, so its answer can be one of
/// `Refusal.swift`'s codes rather than a proposal code. It is drawn with that
/// explanation — the same words the Structure pane uses, with the same recovery —
/// so a person reading the card and a person reading the pane are told one thing.
private struct PreviewRefusalNote: View {
    let explanation: RefusalExplanation

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(explanation.summary)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.warning)
            Text(explanation.detail)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkOnWarning)
                .fixedSize(horizontal: false, vertical: true)
            if let recovery = explanation.recovery {
                Text("What would clear it: \(recovery.title.lowercased()).")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkOnWarning)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
        .accessibilityElement(children: .combine)
    }
}

/// A label/value pair, the inspector's own `Fact` shape so the card reads as part
/// of the app rather than a second design.
private struct Fact: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(label)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            Text(value)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.ink)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

/// The hairline the inspector draws between sections, reused so the card's
/// divider is the same rule (and the same token) as everywhere else.
struct InspectorRowDivider: View {
    var body: some View {
        Rectangle()
            .fill(Roles.hairline)
            .frame(height: 0.5)
            .accessibilityHidden(true)
    }
}


/// One block's reason: the short line, then the sentence. Used for every blocker
/// so the panel reads as a list of causes rather than a paragraph.
private struct ReasonLine: View {
    let block: ApprovalBlock
    /// The decision this line explains, or `nil` when the panel speaks for both —
    /// its heading then covers both controls, so the sentence must name neither.
    let decision: ProposalReview.Decision?

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(decision.map { block.summary(for: $0) } ?? block.summary)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkOnWarning)
            Text(block.detail(for: decision))
                .themeFont(Theme.TypeScale.caption)
                // On the warning panel the fill is the same cream in both
                // appearances, so the ink must be too (HardeningTests pins it).
                .foregroundStyle(Roles.inkOnWarning)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}
