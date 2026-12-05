//! Shared client engine used by every native shell through UniFFI and by the
//! web viewer through `wasm-bindgen` (RFC 000 §3).
//!
//! The skeleton implements one piece of genuinely offline logic: the optimistic
//! outbox defined in RFC 003 §2.3. A message is rendered the instant the user
//! presses send, then retried idempotently until the Hub acknowledges its
//! `client_nonce`. SQLite + FTS5 storage, delta sync, media, and the UniFFI
//! bridge land with M1-10.

use std::collections::BTreeMap;

use passband_proto::{NodeId, PrincipalId, SpaceId};

/// A message committed locally but not yet acknowledged by the Hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWrite {
    /// Space the write targets.
    pub space_id: SpaceId,
    /// Author of the write.
    pub author: PrincipalId,
    /// Idempotency key the Hub deduplicates on.
    pub client_nonce: [u8; 16],
    /// Node the write is attached to, as the client asserted it.
    pub parents: Vec<NodeId>,
    /// Number of delivery attempts made so far.
    pub attempts: u32,
}

impl PendingWrite {
    /// Creates an outbox entry that has not been attempted yet.
    #[must_use]
    pub fn new(
        space_id: SpaceId,
        author: PrincipalId,
        client_nonce: [u8; 16],
        parents: Vec<NodeId>,
    ) -> Self {
        Self {
            space_id,
            author,
            client_nonce,
            parents,
            attempts: 0,
        }
    }

    /// Dedupe key: `(space_id, author, client_nonce)` (RFC 003 §2.3).
    #[must_use]
    fn key(&self) -> OutboxKey {
        (self.space_id, self.author, self.client_nonce)
    }
}

type OutboxKey = (SpaceId, PrincipalId, [u8; 16]);

/// Insertion-ordered optimistic write queue.
///
/// Ordering is stable: entries drain in the order the user authored them,
/// regardless of how often they are retried, so a reconnect never reshuffles
/// the reader's own messages.
#[derive(Debug, Clone, Default)]
pub struct Outbox {
    entries: BTreeMap<OutboxKey, (u64, PendingWrite)>,
    next_seq: u64,
}

impl Outbox {
    /// Creates an empty outbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of unacknowledged writes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when nothing is waiting for the Hub.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Queues a write. Re-queueing the same `(space, author, nonce)` is a no-op,
    /// which makes retries after a dropped connection safe.
    ///
    /// Client-side half of REQ-SYN-01: the Hub-side dedupe that makes ten
    /// submissions resolve to one `Node` lands with M1-06.
    ///
    /// Returns `true` when the write was newly queued.
    // r[related req-syn-01]
    pub fn enqueue(&mut self, write: PendingWrite) -> bool {
        if self.entries.contains_key(&write.key()) {
            return false;
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.entries.insert(write.key(), (seq, write));
        true
    }

    /// Pending writes in authoring order.
    #[must_use]
    pub fn pending(&self) -> Vec<&PendingWrite> {
        let mut ordered: Vec<&(u64, PendingWrite)> = self.entries.values().collect();
        ordered.sort_by_key(|(seq, _)| *seq);
        ordered.into_iter().map(|(_, write)| write).collect()
    }

    /// Records a failed delivery attempt, returning the new attempt count.
    pub fn record_attempt(
        &mut self,
        space: SpaceId,
        author: PrincipalId,
        nonce: [u8; 16],
    ) -> Option<u32> {
        let (_, write) = self.entries.get_mut(&(space, author, nonce))?;
        write.attempts += 1;
        Some(write.attempts)
    }

    /// Drops an acknowledged write.
    ///
    /// Returns `true` when an entry was actually removed.
    pub fn acknowledge(&mut self, space: SpaceId, author: PrincipalId, nonce: [u8; 16]) -> bool {
        self.entries.remove(&(space, author, nonce)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn space(byte: u8) -> SpaceId {
        SpaceId::from_bytes([byte; 32])
    }

    fn author(byte: u8) -> PrincipalId {
        PrincipalId::from_bytes([byte; 32])
    }

    fn write(nonce: u8, parent: u8) -> PendingWrite {
        PendingWrite::new(
            space(1),
            author(2),
            [nonce; 16],
            vec![NodeId::from_bytes([parent; 32])],
        )
    }

    #[test]
    fn duplicate_nonces_are_deduplicated() {
        let mut outbox = Outbox::new();
        assert!(outbox.enqueue(write(7, 1)));
        assert!(
            !outbox.enqueue(write(7, 1)),
            "same nonce must not queue twice"
        );
        assert!(outbox.enqueue(write(8, 1)));
        assert_eq!(outbox.len(), 2);
    }

    #[test]
    fn writes_drain_in_authoring_order() {
        let mut outbox = Outbox::new();
        for nonce in [5u8, 1, 9] {
            outbox.enqueue(write(nonce, 1));
        }

        let order: Vec<u8> = outbox
            .pending()
            .iter()
            .map(|write| write.client_nonce[0])
            .collect();
        assert_eq!(order, vec![5, 1, 9]);
    }

    #[test]
    fn acknowledgement_is_idempotent_and_tracks_attempts() {
        let mut outbox = Outbox::new();
        outbox.enqueue(write(3, 1));

        assert_eq!(outbox.record_attempt(space(1), author(2), [3; 16]), Some(1));
        assert_eq!(outbox.record_attempt(space(1), author(2), [3; 16]), Some(2));
        assert_eq!(outbox.pending()[0].attempts, 2);

        assert!(outbox.acknowledge(space(1), author(2), [3; 16]));
        assert!(
            !outbox.acknowledge(space(1), author(2), [3; 16]),
            "second ack is a no-op"
        );
        assert!(outbox.is_empty());
        assert_eq!(outbox.record_attempt(space(1), author(2), [3; 16]), None);
    }
}
