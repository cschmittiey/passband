//! Raw rhythm inputs for liveness (RFC 001 §4.1).
//!
//! Hubs transmit these numbers, never a pre-baked decay score, and clients
//! decide what "quiet" means relative to the topic's own pace. `now_ms` is a
//! parameter: this crate never reads a clock.
//!
//! # One clock, honestly named
//!
//! RFC 001 §4.1 requires all four numbers to be computed on **one** basis, and
//! defines the basis it recommends as `min(authored_at_ms, receipt)`: the client
//! asserts `authored_at_ms` and cannot be trusted with it, while receipt time
//! alone turns an imported archive into a burst of activity at import. So every
//! value here is clamped, and the served block says `AuthorClamped` because it
//! really is.
//!
//! A node's receipt time is [`NodeHeader::received_at_ms`] when the holder of the
//! state knows it (the Hub stores the instant it committed the row). When it does
//! not — a pure header replay with no clock — the clamp falls back to `now_ms`,
//! which is the observation instant and therefore a genuine upper bound on
//! receipt. The block still describes clamped numbers; only the tightness of the
//! upper bound differs, and `now_ms` is never folded into history.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NodeId, RhythmBasis, RhythmWindow, TopicId, TopicRhythm, log_gap_bucket};

use crate::ownership;
use crate::state::SpaceState;

/// The topic's clamped times in causal order (parents before children, ties by
/// id).
///
/// `now_ms` bounds the receipt of a node whose header carries none, so this stays
/// a pure function of its arguments and never reads a clock.
fn timeline(space: &SpaceState, topic: TopicId, now_ms: i64) -> Vec<i64> {
    let ownership = ownership::resolve(space);
    let mut remaining: BTreeSet<NodeId> = ownership.members(topic);
    let mut emitted: BTreeSet<NodeId> = BTreeSet::new();
    let mut ordered: Vec<NodeId> = Vec::with_capacity(remaining.len());

    while let Some(node) = remaining.iter().copied().find(|candidate| {
        space.nodes.get(candidate).is_some_and(|header| {
            header
                .parents
                .iter()
                .all(|parent| emitted.contains(parent) || !remaining.contains(parent))
        })
    }) {
        remaining.remove(&node);
        emitted.insert(node);
        ordered.push(node);
    }
    // A cycle is impossible in a verified DAG; anything left is appended
    // deterministically rather than dropped.
    ordered.extend(remaining);

    ordered
        .into_iter()
        .filter_map(|node| space.nodes.get(&node).map(|header| clamped(header, now_ms)))
        .collect()
}

/// `min(authored_at_ms, receipt)` for one header (RFC 001 §4.1).
///
/// The receipt is the stored one when the state knows it, otherwise `now_ms`:
/// the observation instant is an upper bound on when the node could have
/// arrived, so clamping to it cannot make a value larger than the truth.
fn clamped(header: &crate::state::NodeHeader, now_ms: i64) -> i64 {
    let receipt = header.received_at_ms.unwrap_or(now_ms);
    header.authored_at_ms.min(receipt)
}

/// Computes the raw liveness inputs a client needs (RFC 001 §4.1).
///
/// Gaps are differences between consecutive clamped times in causal order;
/// `median_gap_ms` is their median (`0` when there is no evidence yet), and
/// `log_gap_histogram` is the sparse 60-bucket histogram that
/// `passband_proto::log_gap_bucket` pins. `now_ms` is the caller's observation
/// instant: it is the clamp ceiling for any node whose receipt the state does not
/// never changes history for a node that does.
#[must_use]
pub fn rhythm(space: &SpaceState, topic: TopicId, now_ms: i64) -> TopicRhythm {
    let timeline = timeline(space, topic, now_ms);
    let Some(&last) = timeline.last() else {
        return TopicRhythm {
            last_authored_ms: 0,
            median_gap_ms: 0,
            gap_count: 0,
            log_gap_histogram: None,
            window: RhythmWindow::AllGaps,
            basis: RhythmBasis::AuthorClamped,
        };
    };

    let mut gaps: Vec<u64> = timeline
        .windows(2)
        .map(|pair| u64::try_from(pair[1].saturating_sub(pair[0])).unwrap_or(0))
        .collect();
    let gap_count = u32::try_from(gaps.len()).unwrap_or(u32::MAX);
    let median_gap_ms = if gaps.is_empty() {
        0
    } else {
        gaps.sort_unstable();
        let middle = gaps.len() / 2;
        let median = if gaps.len() % 2 == 0 {
            (gaps[middle - 1] + gaps[middle]) / 2
        } else {
            gaps[middle]
        };
        i64::try_from(median).unwrap_or(i64::MAX)
    };

    let mut histogram: BTreeMap<u8, u32> = BTreeMap::new();
    for gap in &gaps {
        *histogram.entry(log_gap_bucket(*gap)).or_insert(0) += 1;
    }

    TopicRhythm {
        last_authored_ms: last,
        median_gap_ms,
        gap_count,
        log_gap_histogram: Some(histogram.into_iter().collect()),
        window: RhythmWindow::AllGaps,
        // Every number above came from `clamped`, so the basis is the truth.
        basis: RhythmBasis::AuthorClamped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::{PostTarget, post};
    use crate::state::{NodeHeader, SpaceState};
    use passband_proto::{LensKind, NodeKind};

    fn topic_state(topic: TopicId) -> (SpaceState, NodeId) {
        let mut space = SpaceState::new();
        let root = NodeId([1; 32]);
        let header = NodeHeader::topology(root, Vec::new(), NodeKind::Post, 1_000);
        post(
            &mut space,
            header,
            PostTarget::NewTopic {
                topic_id: topic,
                slug: "t".to_owned(),
                default_lens: LensKind::Board,
            },
        )
        .expect("a root opens a topic");
        (space, root)
    }

    fn append(space: &mut SpaceState, root: NodeId, node: NodeId, authored: i64, receipt: i64) {
        let header =
            NodeHeader::topology(node, vec![root], NodeKind::Post, authored).with_receipt(receipt);
        let topic = *space.topics.keys().next().expect("a topic exists");
        post(space, header, PostTarget::Topic(topic)).expect("a reply is admitted");
    }

    /// A skewed client clock cannot inflate the served rhythm: the value is the
    /// minimum of the assertion and the real receipt (RFC 001 §4.1).
    #[test]
    fn a_future_clock_is_clamped_to_the_receipt() {
        let topic = TopicId::from_bytes([7; 16]);
        let (mut space, root) = topic_state(topic);
        // A node claiming to be authored a day ahead, received now.
        append(&mut space, root, NodeId([2; 32]), 86_400_000, 2_000);
        let rhythm = rhythm(&space, topic, 3_000);
        assert_eq!(
            rhythm.last_authored_ms, 2_000,
            "the clamped value is the receipt, not the assertion"
        );
        assert_eq!(rhythm.basis, RhythmBasis::AuthorClamped);
        assert_eq!(rhythm.gap_count, 1);
        assert_eq!(rhythm.median_gap_ms, 1_000);
    }

    /// A past timestamp is kept: the clamp only lowers a future value.
    #[test]
    fn a_past_timestamp_survives_the_clamp() {
        let topic = TopicId::from_bytes([8; 16]);
        let (mut space, root) = topic_state(topic);
        append(&mut space, root, NodeId([2; 32]), 1_500, 9_000);
        let rhythm = rhythm(&space, topic, 10_000);
        assert_eq!(rhythm.last_authored_ms, 1_500);
        assert_eq!(rhythm.basis, RhythmBasis::AuthorClamped);
    }

    /// Without a stored receipt the observation instant is the ceiling, so the
    /// block is still clamped rather than merely echoed.
    #[test]
    fn an_unknown_receipt_is_bounded_by_the_observation_instant() {
        let topic = TopicId::from_bytes([9; 16]);
        let mut space = SpaceState::new();
        let root = NodeId([1; 32]);
        post(
            &mut space,
            NodeHeader::topology(root, Vec::new(), NodeKind::Post, 1_000),
            PostTarget::NewTopic {
                topic_id: topic,
                slug: "t".to_owned(),
                default_lens: LensKind::Board,
            },
        )
        .expect("root");
        // No receipt recorded, and an assertion past the observation instant.
        post(
            &mut space,
            NodeHeader::topology(NodeId([3; 32]), vec![root], NodeKind::Post, 50_000),
            PostTarget::Topic(topic),
        )
        .expect("reply");
        let rhythm = rhythm(&space, topic, 4_000);
        assert_eq!(
            rhythm.last_authored_ms, 4_000,
            "now_ms bounds a node with no recorded receipt"
        );
    }
}
