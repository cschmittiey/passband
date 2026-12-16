import Foundation

/// What a person can do about one refusal, as a verb the app really runs.
///
/// ui-direction §3.5 and DESIGN.md "Do's" are explicit: a typed refusal gets an
/// inline, one-click recovery attached to the offending node — never a toast.
/// `RefusalRecovery` is that click. It is data, not a closure, so the inspector
/// and the tests can agree on which recovery a code offers without rendering
/// anything (and so a recovery the app cannot actually perform has no case).
///
/// Every case is run by `AppModel.recover(from:)`; a case this app could not
/// perform would be a button that lies, so there are none.
enum RefusalRecovery: Equatable {
    /// `StrandedReply`: include the named reply in the selection so the carve's
    /// descendant-closure holds again. Resolves inside the flow, without leaving
    /// it (RFC 001 §3.4).
    case includeNode(Data)
    /// `WholeTopic` / `TopLevelTopic`: the selection is the whole topic (or the
    /// topic cannot be dissolved), so offer a rename of that topic instead of a
    /// carve.
    case renameTopic(Data)
    /// `DuplicateSlug`: the slug is taken; the live validator says so while the
    /// field is still being typed.
    case changeSlug(String)
    /// `UnattachedReply` / `EmptyParentsOnNonEmptyTopic`: the parents live in
    /// `suggested`, so re-target there.
    case retargetTopic(Data?)

    /// The button's words. Short, and the same words the inspector uses.
    var title: String {
        switch self {
        case .includeNode: "Include it"
        case .renameTopic: "Rename topic instead"
        case let .changeSlug(slug): "Pick another name than “\(slug)”"
        case .retargetTopic: "Send to its home topic"
        }
    }
}

/// One decoded refusal, said plainly, with what to do about it.
///
/// `FfiRefusal` (RFC 001 §3.5) is a wire code; this is the sentence a person
/// reads and the one action that resolves it. Every message names the rule it
/// comes from, because a refusal that cannot be traced to a rule is one the app
/// is not allowed to invent (issue #13, "no semantics the RFCs do not define").
struct RefusalExplanation: Equatable {
    /// One short line, for a row chip or an inspector heading.
    let summary: String
    /// The full sentence: what happened, and which rule refused it.
    let detail: String
    /// The recovery, when this app can really perform one.
    let recovery: RefusalRecovery?
    /// The node the refusal is *about*, so a view can attach it to that row
    /// instead of floating it somewhere global.
    let offendingNode: Data?

    init(summary: String, detail: String, recovery: RefusalRecovery?, offendingNode: Data?) {
        self.summary = summary
        self.detail = detail
        self.recovery = recovery
        self.offendingNode = offendingNode
    }

    /// `nil` only for a code this build has no words for, which is impossible:
    /// `FfiRefusal`'s Rust `From<RefusalCode>` match is exhaustive on purpose,
    /// so a new protocol code fails the core build rather than arriving here
    /// unnamed. The initializer is total over the enum for that reason.
    init(_ refusal: FfiRefusal) {
        switch refusal {
        case let .wholeTopic(topic):
            summary = "That is the whole topic"
            detail = "A new topic cannot take every message this one owns, because it would "
                + "just be the old topic with a different name."
            recovery = .renameTopic(topic)
            offendingNode = nil
        case let .strandedReply(_, node):
            summary = "A reply would be left behind"
            detail = "Carving these would leave a reply behind in this topic, so nothing moves. "
                + "Include that reply and try again."
            recovery = .includeNode(node)
            offendingNode = node
        case .disconnectedRun:
            summary = "That is not one run"
            detail = "These messages do not form one run from a single starting point, so there "
                + "is nothing with one top to carve."
            recovery = nil
            offendingNode = nil
        case let .unattachedReply(suggested):
            summary = "Wrong topic for this reply"
            detail = "A reply has to name the topic its parents live in."
            recovery = .retargetTopic(suggested)
            offendingNode = nil
        case let .emptyParentsOnNonEmptyTopic(topic):
            summary = "Name the messages it continues"
            detail = "This topic already has messages, so a new one has to name what it "
                + "continues."
            recovery = .retargetTopic(topic)
            offendingNode = nil
        case let .topLevelTopic(topic):
            summary = "A top-level topic stays"
            detail = "A carved topic dissolves back into wherever its messages came from. A "
                + "topic a root post opened has no such home, so it cannot be dissolved."
            recovery = .renameTopic(topic)
            offendingNode = nil
        case let .duplicateSlug(slug):
            summary = "That name is taken"
            detail = "Another topic in this Space already uses “\(slug)”."
            recovery = .changeSlug(slug)
            offendingNode = nil
        case let .unknownNode(node):
            summary = "Unknown message"
            detail = "That message is not in this Space's graph, so it cannot be carved."
            recovery = nil
            offendingNode = node
        case let .unknownTopic(topic):
            summary = "Unknown topic"
            detail = "The topic \(topic.shortHex) does not exist in this Space."
            recovery = nil
            offendingNode = nil
        case .topsSpanTopics:
            summary = "More than one topic"
            detail = "A new topic has to come from a single existing topic, and these messages "
                + "do not."
            recovery = nil
            offendingNode = nil
        case .emptyTops:
            summary = "Nothing selected"
            detail = "A carve needs at least one message to start from."
            recovery = nil
            offendingNode = nil
        case let .parentlessRoot(node):
            summary = "That start has no parent"
            detail = "Starting a run at a root message would create a topic that can never be "
                + "dissolved. Open a topic with a root post instead."
            recovery = nil
            offendingNode = node
        case let .clockSkew(hubNowMs):
            summary = "This device's clock is off"
            detail = "The Hub's clock reads \(hubNowMs) ms, which is outside the window this "
                + "client accepts. Check this device's clock."
            recovery = nil
            offendingNode = nil
        case let .nonceReuse(existing):
            summary = "Already sent"
            detail = "This message was already stored as a different one, so it was not "
                + "stored again."
            recovery = nil
            offendingNode = existing
        case let .permissionDenied(capability):
            summary = "Not allowed here"
            detail = "This Space requires a permission you do not have; "
                + "permission \(capability) is the one that would allow it."
            recovery = nil
            offendingNode = nil
        case let .proposal(reason):
            summary = "Proposal refused"
            detail = "The Hub refused this proposal decision, reason \(reason)."
            recovery = nil
            offendingNode = nil
        }
    }
}

extension FfiRefusal {
    /// The three-word chip on a refused row.
    ///
    /// A chip has room for a label, not a sentence: the full explanation is the
    /// inspector's, and the recovery sits beside the offending node in the carve
    /// flow. Keeping the short form here means the chip and the inspector cannot
    /// disagree about what a code means.
    var shortLabel: String {
        switch self {
        case .wholeTopic: "Whole topic"
        case .strandedReply: "Strands a reply"
        case .disconnectedRun: "Not one run"
        case .unattachedReply: "Wrong topic"
        case .emptyParentsOnNonEmptyTopic: "Needs parents"
        case .topLevelTopic: "Top-level topic"
        case .duplicateSlug: "Name taken"
        case .unknownNode: "Unknown message"
        case .unknownTopic: "Unknown topic"
        case .topsSpanTopics: "Two topics"
        case .emptyTops: "Nothing selected"
        case .parentlessRoot: "Root with no parent"
        case .clockSkew: "Clock off"
        case .nonceReuse: "Already sent"
        case .permissionDenied: "Not allowed"
        case .proposal: "Proposal refused"
        }
    }

    /// The refusal said in full, with its recovery. The one place a code becomes
    /// prose, so a row, the inspector and the carve flow all agree.
    var explanation: RefusalExplanation { RefusalExplanation(self) }
}
