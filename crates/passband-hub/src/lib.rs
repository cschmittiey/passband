// SPDX-License-Identifier: AGPL-3.0-only

//! Authoritative Hub server (RFC 003).
//!
//! The Hub is the write authority for a space: it sequences events, stores the
//! signed DAG in PostgreSQL, and serves compact delta frames to clients and
//! Mirror Hubs. This crate is `AGPL-3.0-only` and must never be linked into the
//! `Apache-2.0 OR MIT` crates (see AGENTS.md §7).
//!
//! The skeleton models the stream cursor and gap-recovery decision from
//! RFC 003 §2.2–2.3. PostgreSQL storage, QUIC/WebTransport transport, and MLS
//! delivery land with M1-06 through M1-09.

use std::fmt;

use passband_proto::SpaceId;

/// Events a Hub will replay as a delta before demanding a frontier diff
/// (RFC 003 §2.3 `DELTA_WINDOW`).
pub const DEFAULT_DELTA_WINDOW: u64 = 5_000;

/// Epoch-and-sequence cursor for one space's event stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct StreamCursor {
    /// Random 64-bit identifier minted on Hub stream reset or failover.
    pub epoch: u64,
    /// Strictly monotonic per-space event sequence number.
    pub seq: u64,
}

impl StreamCursor {
    /// Creates a cursor at the given epoch and sequence.
    #[must_use]
    pub const fn new(epoch: u64, seq: u64) -> Self {
        Self { epoch, seq }
    }
}

impl fmt::Display for StreamCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.epoch, self.seq)
    }
}

/// How the Hub must bring a client up to date (RFC 003 §2.3 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncPlan {
    /// The client is current; nothing to send.
    UpToDate,
    /// Same epoch and the gap fits the window: stream exactly these events.
    Delta {
        from_exclusive: u64,
        to_inclusive: u64,
    },
    /// Epoch changed or the gap is too large: reconcile frontier leaves instead.
    FrontierDiff,
}

/// Chooses the recovery strategy for a client cursor against the Hub cursor.
///
/// This picks the branch REQ-SYN-02 describes (delta versus frontier diff);
/// the reconstruction that proves byte-identical state lands with M1-08.
// r[related req-syn-02]
#[must_use]
pub fn plan_sync(client: StreamCursor, hub: StreamCursor, delta_window: u64) -> SyncPlan {
    if client.epoch != hub.epoch {
        return SyncPlan::FrontierDiff;
    }
    if client.seq >= hub.seq {
        return SyncPlan::UpToDate;
    }

    let missing = hub.seq - client.seq;
    if missing > delta_window {
        SyncPlan::FrontierDiff
    } else {
        SyncPlan::Delta {
            from_exclusive: client.seq,
            to_inclusive: hub.seq,
        }
    }
}

/// Hub identity as advertised in its signed governance document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceStatus {
    /// Space this status describes.
    pub space_id: SpaceId,
    /// Current Hub cursor for the space.
    pub cursor: StreamCursor,
    /// Number of distinct authors with a node on the space.
    pub author_count: usize,
}

impl SpaceStatus {
    /// Creates a status record.
    #[must_use]
    pub const fn new(space_id: SpaceId, cursor: StreamCursor, author_count: usize) -> Self {
        Self {
            space_id,
            cursor,
            author_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_epoch_within_window_streams_a_delta() {
        let client = StreamCursor::new(7, 100);
        let hub = StreamCursor::new(7, 150);

        assert_eq!(
            plan_sync(client, hub, DEFAULT_DELTA_WINDOW),
            SyncPlan::Delta {
                from_exclusive: 100,
                to_inclusive: 150
            }
        );
    }

    #[test]
    fn gap_beyond_window_requires_a_frontier_diff() {
        let client = StreamCursor::new(7, 0);
        let hub = StreamCursor::new(7, DEFAULT_DELTA_WINDOW + 1);

        assert_eq!(
            plan_sync(client, hub, DEFAULT_DELTA_WINDOW),
            SyncPlan::FrontierDiff
        );
        assert_eq!(
            plan_sync(StreamCursor::new(7, 0), StreamCursor::new(7, 1), 1),
            SyncPlan::Delta {
                from_exclusive: 0,
                to_inclusive: 1
            }
        );
    }

    #[test]
    fn epoch_change_forces_a_frontier_diff() {
        let client = StreamCursor::new(7, 900);
        let hub = StreamCursor::new(8, 901);

        assert_eq!(
            plan_sync(client, hub, DEFAULT_DELTA_WINDOW),
            SyncPlan::FrontierDiff
        );
    }

    #[test]
    fn caught_up_and_ahead_clients_are_up_to_date() {
        assert_eq!(
            plan_sync(
                StreamCursor::new(3, 42),
                StreamCursor::new(3, 42),
                DEFAULT_DELTA_WINDOW
            ),
            SyncPlan::UpToDate
        );
        assert_eq!(
            plan_sync(
                StreamCursor::new(3, 43),
                StreamCursor::new(3, 42),
                DEFAULT_DELTA_WINDOW
            ),
            SyncPlan::UpToDate
        );
        assert_eq!(StreamCursor::new(3, 42).to_string(), "3:42");
    }
}
