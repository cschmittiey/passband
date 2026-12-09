//! Raw rhythm inputs for liveness (RFC 001 §4.1).
//!
//! Hubs transmit these numbers, never a pre-baked decay score, and clients
//! decide what "quiet" means relative to the topic's own pace. `now_ms` is a
//! parameter: this crate never reads a clock.

use std::collections::{BTreeMap, BTreeSet};

use passband_proto::{NodeId, RhythmBasis, RhythmWindow, TopicId, TopicRhythm, log_gap_bucket};

use crate::ownership;
use crate::state::SpaceState;

/// The topic's authoring times in causal order (parents before children, ties
/// by id).
fn timeline(space: &SpaceState, topic: TopicId) -> Vec<i64> {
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
        .filter_map(|node| space.nodes.get(&node).map(|header| header.authored_at_ms))
        .collect()
}

/// Computes the raw liveness inputs a client needs (RFC 001 §4.1).
///
/// Gaps are differences between consecutive authoring times in causal order;
/// `median_gap_ms` is their median (`0` when there is no evidence yet), and
/// `log_gap_histogram` is the sparse 60-bucket histogram that
/// `passband_proto::log_gap_bucket` pins. `now_ms` is accepted so callers can
/// record the observation instant alongside; it never changes history.
#[must_use]
pub fn rhythm(space: &SpaceState, topic: TopicId, _now_ms: i64) -> TopicRhythm {
    let timeline = timeline(space, topic);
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
        basis: RhythmBasis::AuthorClamped,
    }
}
