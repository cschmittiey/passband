import SwiftUI

/// One contextual pane, one job at a time (ui-direction §2).
struct InspectorView: View {
    @Bindable var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Picker("Inspector", selection: $model.inspectorMode) {
                ForEach(InspectorMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(Theme.Spacing.lg)

            ScrollView {
                VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                    switch model.inspectorMode {
                    case .structure: StructurePane(model: model)
                    case .context: ContextPane(model: model)
                    case .attention: AttentionPane(model: model)
                    }
                }
                .padding(.horizontal, Theme.Spacing.lg)
                .padding(.bottom, Theme.Spacing.lg)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .background(Roles.card)
    }
}

private struct InspectorSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(title.uppercased())
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
            content
        }
    }
}

private struct Fact: View {
    let label: String
    let value: String
    var mono = false

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs / 2) {
            Text(label)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
            Text(value)
                .themeFont(mono ? Theme.TypeScale.mono : Theme.TypeScale.bodyMd)
                .foregroundStyle(Roles.ink)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

private struct ContextPane: View {
    let model: AppModel

    var body: some View {
        if let row = model.selectedRow {
            InspectorSection(title: "Node") {
                Fact(label: "Node ID", value: row.id.hex, mono: true)
                Fact(label: "Kind", value: row.kindName)
                Fact(label: "Author", value: "\(row.authorName) · \(row.author.shortHex)")
                Fact(label: "Authored", value: row.authoredAt.formatted(date: .abbreviated, time: .standard))
                Fact(label: "Delivery", value: row.delivery.label)
            }
            AgentCard(identity: model.agentIdentity(for: row.author), name: row.authorName)
        } else {
            Text("Select a message to see its node.")
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
        }
        if let room = model.selectedRoom, let visibility = room.visibility {
            InspectorSection(title: "Room") {
                EncryptionLabel(visibility: visibility)
                Text(EncryptionLabel.custody(for: visibility))
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
                Fact(label: "Space ID", value: room.id.hex, mono: true)
            }
        }
        InspectorSection(title: "Hub") {
            HubToggle(model: model)
        }
    }
}

private struct HubToggle: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.isLiveHub {
                Text(model.hubTitle)
                    .themeFont(Theme.TypeScale.bodyMd)
            } else {
                Toggle(isOn: Binding(
                    get: { model.hubOnline },
                    set: { online in Task { await model.setHubOnline(online) } }
                )) {
                    Text(model.hubTitle)
                        .themeFont(Theme.TypeScale.bodyMd)
                }
                .toggleStyle(.switch)
            }
            Text(model.hubDetail)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(model.hubOnline ? Roles.inkSecondary : Roles.warning)
                .fixedSize(horizontal: false, vertical: true)
            if model.isLiveHub {
                Button("Sync now") { Task { await model.syncNow() } }
            }
        }
    }
}

private struct StructurePane: View {
    let model: AppModel

    var body: some View {
        InspectorSection(title: "Reply") {
            if model.replies.isEmpty {
                Text("Not replying to anything. Option-click Reply on several messages to make one reply with several parents.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Fact(label: "Parents", value: "\(model.replies.targets.count)")
                ForEach(model.replies.targets) { target in
                    Fact(label: target.authorName, value: target.id.hex, mono: true)
                }
            }
        }
        InspectorSection(title: "Quote") {
            QuoteFacts(model: model)
        }
        InspectorSection(title: "Selection") {
            SelectionFacts(model: model)
        }
        InspectorSection(title: "Carve") {
            CarveFacts(model: model)
        }
        InspectorSection(title: "Crystallize") {
            CrystallizeFacts(model: model)
        }
        InspectorSection(title: "Proposals") {
            ProposalSection(model: model)
        }
        if let row = model.selectedRow, let context = model.replyContext(for: row) {
            InspectorSection(title: "This message answers") {
                Text(context.label)
                    .themeFont(Theme.TypeScale.bodyMd)
                    .foregroundStyle(Roles.ink)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(context.parents, id: \.id) { parent in
                    Fact(
                        label: parent.authorName ?? "Not on this device",
                        value: parent.id.hex, mono: true
                    )
                }
            }
        }
    }
}

/// The partial quote being composed, and how to make one.
private struct QuoteFacts: View {
    let model: AppModel

    var body: some View {
        if let quote = model.quote {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(quote.label)
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.ink)
                    .fixedSize(horizontal: false, vertical: true)
                // The byte span is what travels into the signed payload
                // (RFC 001 §2.2), so it is shown rather than hidden: a wrong
                // offset here is an unfixable quote later.
                Fact(label: "UTF-8 span", value: "\(quote.span.start)..<\(quote.span.end)", mono: true)
                Button("Remove quote") { model.clearQuote() }
                    .buttonStyle(.link)
                    .themeFont(Theme.TypeScale.bodySm)
            }
        } else {
            Text(
                "Select text in a message, then Quote in reply. The quote records exactly the "
                    + "characters you picked, counted by bytes, so it stays exact through emoji "
                    + "and accents."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Which rows a carve would take, and what core said about them.
private struct SelectionFacts: View {
    let model: AppModel

    var body: some View {
        if model.selectionMode {
            Fact(
                label: "Selected",
                value: model.selection.isResolved
                    ? "\(model.selection.count) in the run"
                    : "\(model.selection.count) starting \(model.selection.count == 1 ? "row" : "rows")"
            )
            if model.selection.isResolved {
                Text(
                    "Clicking a row selects it and everything below it in the same topic; Shift-click "
                        + "extends the range. The run is read from the topic itself, not guessed by this "
                        + "app, so a branch that passes through another topic is left out rather than "
                        + "made up."
                )
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
            }
            Button("Done selecting") { model.toggleSelectionMode() }
                .buttonStyle(.link)
                .themeFont(Theme.TypeScale.bodySm)
        } else {
            Button("Select messages to carve (S)") { model.toggleSelectionMode() }
                .themeFont(Theme.TypeScale.bodyMd)
            Text(
                "Selection mode: click a message, Shift-click to extend the range. System events select "
                    + "like any other row."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Preview → Approve, with each refusal's recovery inline and clickable.
private struct CarveFacts: View {
    let model: AppModel

    var body: some View {
        // The verb picker is the flow's own switch: it decides what Preview will
        // answer and what a commit would do.
        Picker("Verb", selection: Bindable(model).carveFlow.verb) {
            ForEach(NamingVerb.allCases) { verb in
                Text(verb.rawValue).tag(verb)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        Text(model.carveFlow.verb.detail)
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)

        switch model.carveFlow.verb {
        case .name, .move:
            SlugOrDestination(model: model)
        case .rename:
            RenameFields(model: model)
        case .unname:
            DissolveFields(model: model)
        }

        // The refusal, attached to the offending node: summary, sentence, and the
        // one click that resolves it (ui-direction §3.5 — never a toast).
        if let refusal = model.activeCarveRefusal {
            InlineRefusal(explanation: refusal.explanation, model: model)
        }

        if model.isCarvePreviewStale {
            Text("The conversation changed since this preview. Preview again before approving.")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.warning)
                .fixedSize(horizontal: false, vertical: true)
        }

        // Preview is primary ahead of Approve: Preview can be pressed whenever the
        // verb has its inputs, Approve only once a Preview has answered with a plan
        // for exactly those inputs. `Rename` and `Dissolve` carry their own commit
        // button in their own section, so this pair is the carve verbs' alone.
        if model.carveFlow.verb.previewSource == .carve {
            HStack(spacing: Theme.Spacing.sm) {
                Button("Preview") {
                    Task { await model.previewCarve() }
                }
                .disabled(!canPreview || model.isCarveInFlight)
                Button("Approve") {
                    Task {
                        await model.apply(
                            model.carveFlow.verb, slug: model.carveFlow.slug,
                            destination: model.carveFlow.destination
                        )
                    }
                }
                .disabled(!model.canCommitCarve || model.isCarveInFlight)
            }
            .themeFont(Theme.TypeScale.bodySm)

            if let plan = model.carveFlow.plan, model.canCommitCarve {
                Fact(
                    label: "Would move",
                    value: "\(plan.nodes.count) \(plan.nodes.count == 1 ? "message" : "messages")"
                )
                if plan.sourceConsumed {
                    Text("Moving this run empties its carved source topic and removes that topic.")
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.inkSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if model.selection.isEmpty {
                Text("Select the run to carve first (S).")
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
            }
        }
        if model.carveFlow.verb == .rename || model.carveFlow.verb == .unname {
            Text(
                "Rename and Dissolve act on a whole topic, so they need no selection — pick the topic "
                    + "from a row's home in the stream, or from the run you were looking at."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var canPreview: Bool {
        switch model.carveFlow.verb {
        case .name: !model.selection.isEmpty
        case .move: !model.selection.isEmpty && model.carveFlow.destination != nil
        case .unname: model.carveFlow.topic != nil
        case .rename: false
        }
    }
}

/// The `Name` slug field and the `Move` destination picker, each with the live
/// check ui-direction §4 asks for.
private struct SlugOrDestination: View {
    let model: AppModel
    @State private var check: SlugCheck = .empty
    @State private var topics: [FfiTopic] = []

    /// A binding into the flow, so picking a destination invalidates any preview
    /// it made stale — the same rule every other input follows.
    private var destination: Binding<Data?> {
        Binding(
            get: { model.carveFlow.destination },
            set: { model.carveFlow.destination = $0 }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.carveFlow.verb == .name {
                TextField("New topic name", text: Bindable(model).carveFlow.slug)
                    .textFieldStyle(.roundedBorder)
                if let message = model.currentSlugCheck().message ?? check.message {
                    Text(message)
                        .themeFont(Theme.TypeScale.caption)
                        .foregroundStyle(Roles.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else {
                Picker("Destination", selection: destination) {
                    Text("Choose a topic").tag(Data?.none)
                    ForEach(topics, id: \.topicId) { topic in
                        Text("#\(topic.slug)").tag(Data?.some(topic.topicId))
                    }
                }
                .pickerStyle(.menu)
                if topics.isEmpty {
                    Text(
                        "This Space has no other topic to move into yet. Name one first — a move "
                            + "relocates a run into a topic that already exists."
                    )
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.inkTertiary)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        // The live check, re-run as the field changes: a `DuplicateSlug` must be
        // visible before submit, not after (RFC 001 §3.5).
        .task(id: model.carveFlow.slug) {
            check = await model.slugCheck()
            topics = (model.topicsByRoom[model.selectedRoomID ?? Data()] ?? [])
                .filter { $0.topicId != model.selection.home }
        }
        .onAppear {
            topics = (model.topicsByRoom[model.selectedRoomID ?? Data()] ?? [])
                .filter { $0.topicId != model.selection.home }
        }
    }
}

/// `Rename`: a topic, and a new name checked against the Space's real slugs.
private struct RenameFields: View {
    let model: AppModel
    @State private var check: SlugCheck = .empty
    @State private var topics: [FfiTopic] = []

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Picker("Topic", selection: Bindable(model).carveFlow.topic) {
                Text("Choose a topic").tag(Data?.none)
                ForEach(topics, id: \.topicId) { topic in
                    Text("#\(topic.slug)").tag(Data?.some(topic.topicId))
                }
            }
            .pickerStyle(.menu)
            TextField("New name", text: Bindable(model).carveFlow.slug)
                .textFieldStyle(.roundedBorder)
            if let message = check.message {
                Text(message)
                    .themeFont(Theme.TypeScale.caption)
                    .foregroundStyle(Roles.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(
                "A rename changes a topic's name and nothing else, so it needs no Preview. "
                    + "Keeping the topic's own name is not a collision."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: Theme.Spacing.sm) {
                Button("Rename") {
                    Task { await model.apply(.rename, slug: model.carveFlow.slug) }
                }
                .disabled(model.carveFlow.topic == nil || !check.isUsable)
            }
            .themeFont(Theme.TypeScale.bodySm)
        }
        .task(id: Pair(model.carveFlow.slug, model.carveFlow.topic)) {
            topics = model.topicsByRoom[model.selectedRoomID ?? Data()] ?? []
            check = await model.slugCheck()
        }
    }

    /// `.task(id:)` needs an `Equatable` id; two optionals of the same shape are not
    /// one value without a wrapper.
    private struct Pair: Equatable {
        let slug: String
        let topic: Data?
        init(_ slug: String, _ topic: Data?) {
            self.slug = slug
            self.topic = topic
        }
    }
}

/// `Dissolve`: which topic goes, and what core says leaves it.
private struct DissolveFields: View {
    let model: AppModel
    @State private var topics: [FfiTopic] = []

    var body: some View {
        Picker("Topic", selection: Bindable(model).carveFlow.topic) {
            Text("Choose a topic").tag(Data?.none)
            ForEach(topics, id: \.topicId) { topic in
                Text("#\(topic.slug)").tag(Data?.some(topic.topicId))
            }
        }
        .pickerStyle(.menu)
        if let dissolve = model.carveFlow.dissolve {
            Fact(
                label: "#\(dissolve.slug)",
                value: dissolveSummary(for: dissolve)
            )
            Text(
                "Each run goes back to the topic it was carved out of, which is recorded in the signed "
                    + "history. A top-level topic has no such home and cannot be dissolved."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }
        HStack(spacing: Theme.Spacing.sm) {
            Button("Preview") {
                Task { await model.previewCarve() }
            }
            .disabled(model.carveFlow.topic == nil || model.isCarveInFlight)
            Button("Dissolve") {
                Task { await model.apply(.unname) }
            }
            .disabled(!model.canCommitCarve || model.isCarveInFlight)
        }
        .themeFont(Theme.TypeScale.bodySm)
        .task(id: model.carveFlow.topic) {
            topics = model.topicsByRoom[model.selectedRoomID ?? Data()] ?? []
        }
    }

    private func dissolveSummary(for dissolve: DissolvePreview) -> String {
        let count = dissolve.members.count == 1 ? "1 message" : "\(dissolve.members.count) messages"
        if dissolve.destinationSlugs.isEmpty {
            return dissolve.members.count == 1
                ? "1 message goes back to its topic"
                : "\(dissolve.members.count) messages go back to their topics"
        }
        let targets = dissolve.destinationSlugs.map { "#\($0)" }.joined(separator: ", ")
        return "\(count) return to \(targets)"
    }
}

/// A refusal, inline, with its one click.
///
/// The recovery is a real action (`AppModel.recover(from:)`), not a disabled
/// button: `StrandedReply`'s "Include it" adds the offending reply to the selection
/// and re-solves, so the flow continues where it was.
struct InlineRefusal: View {
    let explanation: RefusalExplanation
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Text(explanation.summary)
                .themeFont(Theme.TypeScale.titleBar)
                .foregroundStyle(Roles.warningOnChip)
            Text(explanation.detail)
                .themeFont(Theme.TypeScale.bodySm)
                // The panel is the same cream in both appearances, so its body
                // copy uses the fixed dark ink (HardeningTests pins it).
                .foregroundStyle(Roles.inkOnWarning)
                .fixedSize(horizontal: false, vertical: true)
            if let recovery = explanation.recovery {
                Button(recovery.title) {
                    Task { await model.recover(from: recovery) }
                }
                .themeFont(Theme.TypeScale.bodySm)
            }
        }
        .padding(Theme.Spacing.sm)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Theme.Radius.sm).fill(Roles.warningSoft))
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(explanation.summary). \(explanation.detail)")
    }
}

private struct AttentionPane: View {
    let model: AppModel

    var body: some View {
        InspectorSection(title: "Unread") {
            Picker("Show", selection: Binding(
                get: { model.readState.mode },
                set: { model.setGlobalMode($0) }
            )) {
                ForEach(UnreadMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            Text(model.readState.mode == .rhythm ? RhythmAvailability.reason : model.readState.mode.explanation)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Toggle(isOn: Binding(
                get: { model.readState.alwaysCountMentions },
                set: { model.setAlwaysCountMentions($0) }
            )) {
                Text("Always count mentions")
                    .themeFont(Theme.TypeScale.bodyMd)
            }
            .toggleStyle(.switch)
            Text(
                "A mention keeps its number even when the room shows dots or nothing. "
                    + "Direct messages count as mentions."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
            Text(
                "Nothing on the wire says which message mentions you yet, so inside a room the "
                    + "count is unread messages, not mentions. Direct messages are all encrypted and "
                    + "do not open in this build, so no mention number appears yet — the rule is in "
                    + "place for when they do."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }

        InspectorSection(title: "This room") {
            if let room = model.selectedRoom {
                RoomOverridePicker(model: model, room: room)
            } else {
                Text("Select a room to give it its own setting.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
            }
        }

        InspectorSection(title: "Read position") {
            ReadPositionFacts(model: model)
        }

        InspectorSection(title: "People") {
            InlineBadgeSetting(model: model)
        }
    }
}

/// The inline agent badge switch (ui-direction §1.4).
///
/// One sentence says where the badge always appears (the profile) and what this
/// switch adds (a badge beside a name in the stream). The default is Off, and
/// the setting lives on the model so the stream cannot read a different value.
private struct InlineBadgeSetting: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            Picker(
                "Agent badges in the stream",
                selection: Bindable(model).inlineAgentBadges
            ) {
                ForEach(InlineAgentBadges.allCases) { option in
                    Text(option.title).tag(option)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            Text(model.inlineAgentBadges.explanation)
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(
                "A profile always shows the badge, and an operator only when this device can "
                    + "verify one."
            )
            .themeFont(Theme.TypeScale.caption)
            .foregroundStyle(Roles.inkTertiary)
            .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// The per-room override ui-direction §2 puts in the Attention pane.
private struct RoomOverridePicker: View {
    let model: AppModel
    let room: Room

    var body: some View {
        let override = model.readState.overrideMode(for: room.id)
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Picker("This room", selection: Binding(
                get: { override ?? model.readState.mode },
                set: { model.setMode($0, for: room.id) }
            )) {
                ForEach(UnreadMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            .pickerStyle(.menu)
            Text(
                override == nil
                    ? "@\(room.name) follows the global setting (\(model.readState.mode.title))."
                    : "@\(room.name) is set to \(override?.title ?? "") instead of the global setting."
            )
            .themeFont(Theme.TypeScale.bodySm)
            .foregroundStyle(Roles.inkSecondary)
            .fixedSize(horizontal: false, vertical: true)
            if override != nil {
                Button("Follow the global setting") {
                    model.setMode(nil, for: room.id)
                }
                .buttonStyle(.link)
                .themeFont(Theme.TypeScale.bodySm)
            }
        }
    }
}

private struct ReadPositionFacts: View {
    let model: AppModel

    var body: some View {
        if let room = model.selectedRoom {
            // Agree with the divider: a room read on arrival still has a
            // boundary for this visit, and saying "nothing new" beside a
            // "New · 4" divider would read as a broken count.
            let waiting = model.dividerBoundary(for: room.id)?.count ?? model.unread(room.id).unread
            Fact(
                label: "Waiting here",
                value: waiting == 0 ? "Nothing new" : "\(waiting) from other people"
            )
            Fact(
                label: "Last read",
                value: boundaryText(room: room)
            )
            Text("This position is kept on this device only. Shared, multi-device read positions arrive with the Saved Vault.")
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func boundaryText(room: Room) -> String {
        guard let cursor = model.readState.cursor(for: room.id),
              let row = model.rowsByRoom[room.id]?.first(where: { $0.id == cursor })
        else {
            return model.unread(room.id).unread > 0
                ? "Not placed: this device does not hold the last message read here"
                : "Nothing read here yet"
        }
        return "\(row.authorName) · \(row.authoredAt.formatted(date: .abbreviated, time: .shortened))"
    }
}

/// The Crystallize verb's home: the one entry point to the Duplex split.
///
/// ui-direction §2 makes crystallization a transient split opened from a run, so
/// this offers it exactly when a resolved selection exists — the same gate
/// `AppModel.beginDuplex` enforces, drawn where the person already is.
private struct CrystallizeFacts: View {
    let model: AppModel

    private var canOpen: Bool {
        model.selection.isResolved ? !model.selection.members.isEmpty : !model.selection.tops.isEmpty
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.duplexSession != nil {
                Text("The split is open in the room.")
                    .themeFont(Theme.TypeScale.bodySm)
                    .foregroundStyle(Roles.inkSecondary)
                Button("Close the split") { model.closeDuplex() }
                    .themeFont(Theme.TypeScale.bodySm)
            } else {
                Button("Crystallize this run") {
                    model.beginDuplex()
                }
                .disabled(!canOpen)
                .themeFont(Theme.TypeScale.bodySm)
                Text(
                    canOpen
                        ? "Opens the sources and a board post side by side. The messages stay "
                            + "immutable; the post cites them."
                        : "Select the run to crystallize first (S), then open the split."
                )
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
            }
            // Publishing is the one gap that does not clear by writing more.
            Text(GovernanceSurface.crystallizingForReal.message)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Every proposal in the room, with its gate explained on the card.
private struct ProposalSection: View {
    let model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            Text(GovernanceSurface.readingIsLive)
                .themeFont(Theme.TypeScale.caption)
                .foregroundStyle(Roles.inkTertiary)
                .fixedSize(horizontal: false, vertical: true)
            if model.proposalCards.isEmpty {
                Text(
                    "No proposals in this room. Proposing a change is not built yet, so nothing "
                        + "here can create one from this app."
                )
                .themeFont(Theme.TypeScale.bodySm)
                .foregroundStyle(Roles.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                ForEach(model.proposalCards) { card in
                    ProposalCardView(card: card, model: model)
                }
            }
        }
    }
}
