//! Sandboxed Lens and Labeler SDK (RFC 004 §2–§3).
//!
//! A Lens is a pure, deterministic WASM component that turns DAG state into a
//! [`LensNode`] tree which native shells render as real `SwiftUI` / Compose
//! controls. The sandbox contract starts here: every action a Lens can emit is
//! one of the host-mediated verbs in [`LensAction`], so a Lens can never write
//! to the protocol directly.
//!
//! The `wasm32-wasip2` runner and the `SignedLabel` wire object arrive with
//! M1-11 and RFC 004 §3.1.

use std::fmt;

use passband_proto::{NodeId, PrincipalId};

/// Presentational axis for a [`LensNode::Stack`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Axis {
    /// Children laid out top to bottom.
    #[default]
    Vertical,
    /// Children laid out left to right.
    Horizontal,
}

/// The only verbs a Lens may ask the host to perform (RFC 004 §2.1).
///
/// Each maps to an explicit host capability; there is deliberately no variant
/// that authors, edits, or deletes content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LensAction {
    /// Open a topic in the native shell.
    OpenTopic { topic_id: passband_proto::TopicId },
    /// Begin a reply to an existing node.
    ReplyTo { node_id: NodeId },
    /// Filter the surrounding view by a tag or author facet.
    FilterBy { facet: String },
    /// Submit a protocol-native `Proposal` (RFC 005) for human review.
    Propose { summary: String },
}

impl LensAction {
    /// Stable verb name used by the host bridge.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::OpenTopic { .. } => "open_topic",
            Self::ReplyTo { .. } => "reply_to",
            Self::FilterBy { .. } => "filter_by",
            Self::Propose { .. } => "propose",
        }
    }
}

impl fmt::Display for LensAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.verb())
    }
}

/// Declarative native UI tree a Lens hands back to the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LensNode {
    /// Stacked container.
    Stack {
        axis: Axis,
        spacing: u16,
        children: Vec<LensNode>,
    },
    /// Card surface with markdown body and optional badges.
    Card {
        header: String,
        body_markdown: String,
        badges: Vec<String>,
        actions: Vec<LensAction>,
    },
    /// One row of a `Board` lens feed.
    BoardRow {
        title: String,
        author: PrincipalId,
        reply_count: u32,
    },
    /// Timestamped one-liner for dense `Stream` modes.
    DenseMessageRow {
        timestamp_ms: i64,
        author: PrincipalId,
        inline_body: String,
    },
    /// Filter chip row with sort options.
    FilterBar {
        chips: Vec<String>,
        sort_options: Vec<String>,
    },
}

impl LensNode {
    /// Total node count of this subtree; the host uses it to bound render work.
    #[must_use]
    pub fn node_count(&self) -> usize {
        match self {
            Self::Stack { children, .. } => {
                1 + children.iter().map(Self::node_count).sum::<usize>()
            },
            Self::Card { .. }
            | Self::BoardRow { .. }
            | Self::DenseMessageRow { .. }
            | Self::FilterBar { .. } => 1,
        }
    }

    /// Every action reachable in this subtree, in tree order.
    #[must_use]
    pub fn actions(&self) -> Vec<&LensAction> {
        let mut found = Vec::new();
        self.collect_actions(&mut found);
        found
    }

    fn collect_actions<'a>(&'a self, found: &mut Vec<&'a LensAction>) {
        match self {
            Self::Stack { children, .. } => {
                for child in children {
                    child.collect_actions(found);
                }
            },
            Self::Card { actions, .. } => found.extend(actions.iter()),
            Self::BoardRow { .. } | Self::DenseMessageRow { .. } | Self::FilterBar { .. } => {},
        }
    }

    /// Rejects trees that exceed the host's render budget.
    ///
    /// A fragment of REQ-EXT-01: node count is bounded, but fuel and
    /// wall-clock termination belong to the `wasm32-wasip2` runner (M1-11).
    ///
    /// # Errors
    ///
    /// Returns [`LensError::TooManyNodes`] when the subtree is larger than `budget`.
    // r[related req-ext-01]
    pub fn validate(&self, budget: usize) -> Result<(), LensError> {
        let count = self.node_count();
        if count > budget {
            return Err(LensError::TooManyNodes { count, budget });
        }
        Ok(())
    }
}

/// Reasons a Lens output is refused by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LensError {
    /// The tree exceeded the host render budget.
    TooManyNodes { count: usize, budget: usize },
    /// A Lens tried to emit a capability outside [`LensAction`].
    ActionNotPermitted,
}

impl fmt::Display for LensError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyNodes { count, budget } => {
                write!(f, "lens tree has {count} nodes, budget is {budget}")
            },
            Self::ActionNotPermitted => {
                f.write_str("lens requested a host verb outside the allowed set")
            },
        }
    }
}

impl std::error::Error for LensError {}

/// The three first-party lenses every client ships (RFC 004 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LensKind {
    /// Telegram/Discord-fast linear chat.
    #[default]
    Stream,
    /// Zulip-inspired grouped topics.
    TopicStream,
    /// Reddit/Usenet-style asymmetric board feed.
    Board,
}

impl LensKind {
    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::TopicStream => "topic_stream",
            Self::Board => "board",
        }
    }
}

impl fmt::Display for LensKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn author() -> PrincipalId {
        PrincipalId::from_bytes([4; 32])
    }

    fn sample_tree() -> LensNode {
        LensNode::Stack {
            axis: Axis::Vertical,
            spacing: 12,
            children: vec![
                LensNode::FilterBar {
                    chips: vec!["all".into(), "unanswered".into()],
                    sort_options: vec!["hot".into(), "new".into()],
                },
                LensNode::BoardRow {
                    title: "Carving threads after the fact".into(),
                    author: author(),
                    reply_count: 7,
                },
                LensNode::Card {
                    header: "Pinned".into(),
                    body_markdown: "Read `rfcs/001` first.".into(),
                    badges: vec!["pinned".into()],
                    actions: vec![LensAction::OpenTopic {
                        topic_id: passband_proto::TopicId::default(),
                    }],
                },
            ],
        }
    }

    #[test]
    fn tree_counts_include_containers() {
        assert_eq!(sample_tree().node_count(), 4);
        assert_eq!(
            LensNode::FilterBar {
                chips: vec![],
                sort_options: vec![]
            }
            .node_count(),
            1
        );
    }

    #[test]
    fn actions_are_only_host_mediated_verbs() {
        let tree = sample_tree();
        let actions = tree.actions();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].verb(), "open_topic");

        assert_eq!(
            LensAction::Propose {
                summary: "crystallize".into()
            }
            .to_string(),
            "propose"
        );
        assert_eq!(
            LensAction::ReplyTo {
                node_id: NodeId::from_bytes([1; 32])
            }
            .verb(),
            "reply_to"
        );
        assert_eq!(
            LensAction::FilterBy {
                facet: "author".into()
            }
            .verb(),
            "filter_by"
        );
    }

    #[test]
    fn render_budget_is_enforced() {
        assert!(sample_tree().validate(4).is_ok());

        let error = sample_tree()
            .validate(3)
            .expect_err("four nodes exceed a budget of three");
        assert_eq!(
            error,
            LensError::TooManyNodes {
                count: 4,
                budget: 3
            }
        );
        assert_eq!(error.to_string(), "lens tree has 4 nodes, budget is 3");
    }

    #[test]
    fn built_in_lens_kinds_have_stable_names() {
        assert_eq!(LensKind::default(), LensKind::Stream);
        assert_eq!(LensKind::TopicStream.to_string(), "topic_stream");
        assert_eq!(LensKind::Board.as_str(), "board");
    }
}
