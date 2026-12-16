// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted signed labels (RFC 004 §3.3, RFC 008 §4.1.1).
//!
//! A label is a detached signed record, never a DAG node: labeling a node must
//! not change its `NodeId`, its ownership, or a topic's `leaves`. So it rides in
//! `space_events` as kind 5 with its own **Space** `seq`, which is exactly the
//! counter `BoardPage.seq` and `/labels?after=` are drawn from (RFC 008 §4.1.1).
//! One counter means a reader can resume a label feed with the `seq` it last saw
//! from either a page or a previous poll, and a label issued between two page
//! reads is not skipped.
//!
//! # What this module does not do
//!
//! It does not resolve severities. RFC 008 `REQ-RDR-06` forbids a Hub from
//! serving a pre-resolved severity in place of the signed record, because the
//! reader's own layering (newest `issued_at_ms` per `(labeler, target, code)`,
//! `neg` withdrawal, expiry) is the thing the reader can check. What is stored
//! and served is the signed bytes.
//!
//! # Verification boundary
//!
//! [`HubStore::append_label`] verifies the label before it stores it: a served
//! label is a record a reader checks against the labeler's key log, so storing an
//! unverifiable one would put a record in the feed that no reader could accept
//! (`REQ-RDR-06`). It reads the device table and runs
//! [`crate::labels::admit_label`], so the Hub's own admission rule and the reader's
//! verification rule are the same function. The store makes that unskippable: the
//! insert takes an [`AdmittedLabel`] witness that only the admission function can
//! build, so every write path — including one added later — verifies by
//! construction rather than by remembering to. [`crate::labels::admit_label`] stays
//! public because a seed import and a reader each need to call it on records they
//! already hold.

use std::collections::BTreeMap;

use passband_proto::{
    LabelTarget, NodeId, PrincipalId, SequencedLabel, SignedLabel, SpaceId, canonical_cbor,
};

use super::{EventKind, HubStore, LockedSpace, SpaceWrite, StoreError, id_from_row, read_seq};

/// A label that has passed admission, and the only thing a write path will store.
///
/// Constructing one is impossible outside [`SpaceWrite::admit_label`], which runs
/// [`crate::labels::admit_label`] first, so the "verify before storing" rule is a
/// type invariant rather than something each new caller has to remember
/// (`REQ-RDR-06`). It borrows the record it attests to, so it cannot outlive it or
/// be replayed for a different one.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AdmittedLabel<'a>(&'a SignedLabel);

/// One label as stored: the signed record and the Space `seq` it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredLabel {
    /// The Space stream position, the resume key for `/labels?after=`.
    pub seq: u64,
    /// The signed record, verbatim.
    pub label: SignedLabel,
}

impl StoredLabel {
    /// The wire form a reader receives.
    #[must_use]
    pub fn sequenced(&self) -> SequencedLabel {
        SequencedLabel {
            seq: self.seq,
            label: self.label.clone(),
        }
    }
}

/// One post entry as the reader query returns it, before labels are attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryBytes {
    /// The node.
    pub node: NodeId,
    /// Canonical `WireNode` CBOR: the stored envelope and payload, re-wrapped.
    pub wire_node: Vec<u8>,
    /// Whether the payload was purged.
    pub purged: bool,
    /// The author.
    pub author: PrincipalId,
    /// The device sequence the author signed with.
    pub device_seq: u32,
    /// The Space `seq` the entry sits at.
    pub seq: u64,
    /// Direct non-annotation children, **advisory**: a Hub aggregate a reader
    /// cannot recompute from what the response contains, so it must never carry a
    /// verification mark (`REQ-RDR-03`).
    pub advisory_reply_count: Option<u32>,
}

/// Every label the Hub holds for `space` against `targets`, grouped by target.
///
/// Read in one statement rather than one per target: a page of 50 entries by
/// several authors must not fan out into a label query per entry (`REQ-RDR-01`
/// forbids a request budget that scales with posts, and the same reasoning
/// applies inside the Hub).
///
/// # Errors
/// A stored atom that will not decode, or a database failure.
pub async fn labels_for(
    store: &HubStore,
    space: SpaceId,
    targets: &[NodeId],
) -> Result<BTreeMap<NodeId, Vec<SignedLabel>>, StoreError> {
    let mut by_target: BTreeMap<NodeId, Vec<SignedLabel>> = BTreeMap::new();
    if targets.is_empty() {
        return Ok(by_target);
    }
    let ids: Vec<Vec<u8>> = targets.iter().map(|id| id.0.to_vec()).collect();
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT label_target_node, payload_cbor FROM space_events
         WHERE space_id = $1 AND event_kind = $2 AND label_target_node = ANY($3::bytea[])
         ORDER BY seq",
    )
    .bind(space.0.as_slice())
    .bind(EventKind::Label as i16)
    .bind(&ids)
    .fetch_all(store.pool())
    .await?;
    for (target, bytes) in rows {
        let target = id_from_row(target)?;
        let label: SignedLabel = passband_proto::canonical_decode(&bytes)?;
        by_target.entry(target).or_default().push(label);
    }
    Ok(by_target)
}

impl HubStore {
    /// Appends one label, **after verifying it**, idempotently.
    ///
    /// Idempotency is on the label's own signing digest, so re-uploading the
    /// same label appends nothing — the same rule naming ops follow for `op_id`
    /// and authority records for `record_digest`.
    ///
    /// Verification is not the caller's option here. `REQ-RDR-06` makes a served
    /// label a thing a reader checks against the labeler's key log, so a Hub that
    /// stored an unverifiable one would be serving a record no reader could
    /// accept — and a `Hide` a guest discarded would look like moderation that
    /// silently did nothing. The device table is read once for the whole call and
    /// the record is admitted by the same
    /// [`crate::labels::admit_label`] the live path uses, so there is one rule
    /// and no test-only shortcut.
    ///
    /// # Errors
    /// [`StoreError::LabelRejected`] when the label does not verify, unknown
    /// Space, an E2EE Space, a deposed Hub, or a database failure.
    pub async fn append_label(
        &self,
        space: SpaceId,
        label: &SignedLabel,
    ) -> Result<u64, StoreError> {
        self.append_verified_label(space, label).await
    }

    /// The verified form of [`Self::append_label`].
    ///
    /// Named separately so a caller that already built a device table (a seed
    /// import, a batch) can reuse it; both entry points run the same admission.
    ///
    /// # Errors
    /// As [`Self::append_label`].
    pub async fn append_verified_label(
        &self,
        space: SpaceId,
        label: &SignedLabel,
    ) -> Result<u64, StoreError> {
        let devices = self.device_table().await?;
        let admitted = SpaceWrite::admit_label(label, &devices)?;
        let mut write = self.write_space(space).await?;
        // r[impl req-cry-06]
        write.require_visibility(false)?;
        // r[impl req-syn-09]
        write.require_active().await?;
        let seq = write.label_event(&admitted).await?;
        write.tx.commit().await?;
        read_seq(seq)
    }

    /// Appends one label inside an already-locked write, if `base` is still the
    /// Space cursor.
    ///
    /// # Errors
    /// [`StoreError::LabelRejected`] when the label does not verify,
    /// [`StoreError::StalePlan`] when the Space moved since `base` was read, plus
    /// every error [`Self::append_label`] returns.
    pub async fn append_label_at(
        &self,
        space: SpaceId,
        label: &SignedLabel,
        base: crate::StreamCursor,
    ) -> Result<u64, StoreError> {
        let devices = self.device_table().await?;
        let admitted = SpaceWrite::admit_label(label, &devices)?;
        let mut write = self.write_space(space).await?;
        write.require_visibility(false)?;
        write.require_active().await?;
        let seq = Self::commit_label(&mut write, &admitted, base).await?;
        write.tx.commit().await?;
        Ok(seq)
    }

    /// Commits one admitted label inside an already-locked Space write.
    ///
    /// # Errors
    /// [`StoreError::StalePlan`] when the Space moved since `base` was read, plus
    /// every error [`Self::append_label`] returns.
    pub(crate) async fn commit_label(
        write: &mut SpaceWrite,
        label: &AdmittedLabel<'_>,
        base: crate::StreamCursor,
    ) -> Result<u64, StoreError> {
        write.require_cursor(base)?;
        let seq = write.label_event(label).await?;
        read_seq(seq)
    }

    /// The label feed for a Space, for Space `seq > after` (RFC 008 §4.1.1).
    ///
    /// `after = 0` is the whole feed. `entries` is ascending by `seq` (the query
    /// orders by it), so a reader can advance its resume point with the last one
    /// it saw.
    ///
    /// # Errors
    /// Unknown Space, a stored atom that will not decode, or a database failure.
    pub async fn label_feed(
        &self,
        space: SpaceId,
        after: u64,
    ) -> Result<(u64, Vec<SequencedLabel>), StoreError> {
        let current = self.space_cursor(space).await?;
        let Ok(after) = i64::try_from(after) else {
            return Ok((current.seq, Vec::new()));
        };
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, payload_cbor FROM space_events
             WHERE space_id = $1 AND event_kind = $2 AND seq > $3
             ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(EventKind::Label as i16)
        .bind(after)
        .fetch_all(self.pool())
        .await?;
        let entries = rows
            .into_iter()
            .map(|(seq, bytes)| {
                Ok(SequencedLabel {
                    seq: read_seq(seq)?,
                    label: passband_proto::canonical_decode::<SignedLabel>(&bytes)?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        Ok((current.seq, entries))
    }

    /// Every label of a Space, oldest first, with its stream position.
    ///
    /// The rebuild view for tests and tooling: a Hub answers `/labels` from
    /// [`Self::label_feed`], which is the same rows filtered by `seq`.
    ///
    /// # Errors
    /// A stored atom that will not decode, or a database failure.
    pub async fn labels(&self, space: SpaceId) -> Result<Vec<StoredLabel>, StoreError> {
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, payload_cbor FROM space_events
             WHERE space_id = $1 AND event_kind = $2 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(EventKind::Label as i16)
        .fetch_all(self.pool())
        .await?;
        rows.into_iter()
            .map(|(seq, bytes)| {
                Ok(StoredLabel {
                    seq: read_seq(seq)?,
                    label: passband_proto::canonical_decode(&bytes)?,
                })
            })
            .collect()
    }

    /// Labels of one Space that target `node`, oldest first.
    ///
    /// # Errors
    /// A stored atom that will not decode, or a database failure.
    pub async fn labels_of(
        &self,
        space: SpaceId,
        node: NodeId,
    ) -> Result<Vec<SignedLabel>, StoreError> {
        let rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT payload_cbor FROM space_events
             WHERE space_id = $1 AND event_kind = $2 AND label_target_node = $3
             ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(EventKind::Label as i16)
        .bind(node.0.as_slice())
        .fetch_all(self.pool())
        .await?;
        rows.iter()
            .map(|bytes| passband_proto::canonical_decode(bytes).map_err(StoreError::from))
            .collect()
    }
}

impl LockedSpace {
    /// Appends one label inside this lock, **after verifying it**.
    ///
    /// The multi-Space governance paths already hold the lock and have their own
    /// base check; a label is not part of their verdict, so they only need the
    /// append. Holding the lock is *not* a reason to skip admission, though: a
    /// stored label is a record every reader will check against the labeler's key
    /// log (`REQ-RDR-06`), so a label that does not verify would be a `Hide` no
    /// guest could ever apply. Both doors into `label_event` therefore run the
    /// same [`crate::labels::admit_label`], which is what makes forged-label
    /// protection a property of the store rather than of one call site.
    ///
    /// `devices` is the table the caller already holds from
    /// [`HubStore::device_table`]; passing it in keeps this method from opening a
    /// second connection while a write transaction is open.
    ///
    /// # Errors
    /// [`StoreError::LabelRejected`] when the label does not verify, or a
    /// database failure.
    pub async fn append_label(
        &mut self,
        devices: &dyn passband_crypto::DeviceResolver,
        label: &SignedLabel,
    ) -> Result<u64, StoreError> {
        let admitted = SpaceWrite::admit_label(label, devices)?;
        let seq = self.write.label_event(&admitted).await?;
        read_seq(seq)
    }
}

impl SpaceWrite {
    /// Verifies `label` against `devices`, returning the only value
    /// [`Self::label_event`] will accept.
    ///
    /// This is the single admission gate for a stored label, and it is expressed
    /// in the type rather than in a comment: `label_event` takes an
    /// [`AdmittedLabel`], which only this function can construct, so a new write
    /// path cannot append an unverified record by forgetting to check. That is
    /// what makes forged-label protection a property of the store instead of a
    /// property of every caller (`REQ-RDR-06`).
    ///
    /// # Errors
    /// [`StoreError::LabelRejected`] naming the rule that failed.
    pub(crate) fn admit_label<'a>(
        label: &'a SignedLabel,
        devices: &dyn passband_crypto::DeviceResolver,
    ) -> Result<AdmittedLabel<'a>, StoreError> {
        crate::labels::admit_label(label, devices, &passband_crypto::NoAdmissionEvidence)
            .map_err(StoreError::LabelRejected)?;
        Ok(AdmittedLabel(label))
    }

    /// Appends an admitted `label` unless its signing digest is already in this
    /// Space's stream.
    ///
    /// Runs inside the caller's Space lock, so the "is it already here" check and
    /// the append cannot interleave with a second writer.
    pub(super) async fn label_event(
        &mut self,
        label: &AdmittedLabel<'_>,
    ) -> Result<i64, StoreError> {
        let label = label.0;
        let digest = label.label_digest();
        if let Some(seq) = self.label_seq(&digest).await? {
            return Ok(seq);
        }
        let target = label_target_node(&label.target);
        let cbor = canonical_cbor(label);
        let seq = self.next_seq().await?;
        sqlx::query(
            "INSERT INTO space_events
                (space_id, seq, event_kind, payload_cbor, label_digest, label_target_node, admitted_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(EventKind::Label as i16)
        .bind(&cbor)
        .bind(digest.as_slice())
        .bind(target.as_ref().map(|id| id.0.to_vec()))
        .bind(self.admitted_at_ms)
        .execute(&mut *self.tx)
        .await?;
        Ok(seq)
    }

    /// The stream position a label digest already holds, if any.
    async fn label_seq(&mut self, digest: &[u8; 32]) -> Result<Option<i64>, StoreError> {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT seq FROM space_events
             WHERE space_id = $1 AND event_kind = $2 AND label_digest = $3",
        )
        .bind(self.id.0.as_slice())
        .bind(EventKind::Label as i16)
        .bind(digest.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(found)
    }
}

/// The node a label targets, when it targets one.
///
/// A `Principal`, `Space` or `Domain` target is legal (RFC 004 §3.3) but is not a
/// board entry's labels, so it projects to `NULL`: it is stored and served by
/// `/labels`, and never joined onto a post.
fn label_target_node(target: &LabelTarget) -> Option<NodeId> {
    match target {
        LabelTarget::Node { id } => Some(*id),
        LabelTarget::Principal { .. } | LabelTarget::Space { .. } | LabelTarget::Domain { .. } => {
            None
        },
    }
}

/// Distinct authors of a page, with their heads: the `d` in
/// `ceil(n / limit) + 2 + d` (RFC 008 `REQ-RDR-01`).
///
/// Distinct by principal, not by post: one key-log fetch per author, shared across
/// every page and every reader behind a cache.
#[must_use]
pub fn distinct_authors(pairs: &[(PrincipalId, u64)]) -> Vec<(PrincipalId, u64)> {
    let mut seen: BTreeMap<PrincipalId, u64> = BTreeMap::new();
    for (principal, head) in pairs {
        seen.entry(*principal).or_insert(*head);
    }
    seen.into_iter().collect()
}

/// Rebuilds the canonical `WireNode` CBOR from the stored envelope and payload.
///
/// The stored envelope is already the canonical signed map, so splicing it into
/// the two-element `WireNode` array is what preserves the exact signed bytes: a
/// decode-then-re-encode would hand out something no reader could verify
/// (`REQ-WIRE-02`).
#[must_use]
pub fn wire_node_cbor(envelope_cbor: &[u8], payload: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(envelope_cbor.len() + payload.map_or(1, |p| p.len() + 5) + 2);
    // `array(2)` for two elements.
    out.push(0x82);
    out.extend_from_slice(envelope_cbor);
    match payload {
        Some(bytes) => {
            encode_bytes_header(bytes.len(), &mut out);
            out.extend_from_slice(bytes);
        },
        None => out.push(0xf6),
    }
    out
}

/// Writes the shortest CBOR byte-string header for `len`.
fn encode_bytes_header(len: usize, out: &mut Vec<u8>) {
    let len = u64::try_from(len).expect("a payload shorter than u64::MAX");
    if len < 24 {
        out.push(0x40 | u8::try_from(len).expect("len < 24"));
    } else if len <= u64::from(u8::MAX) {
        out.push(0x58);
        out.push(u8::try_from(len).expect("len <= u8::MAX"));
    } else if len <= u64::from(u16::MAX) {
        out.push(0x59);
        out.extend_from_slice(&u16::try_from(len).expect("len <= u16::MAX").to_be_bytes());
    } else if len <= u64::from(u32::MAX) {
        out.push(0x5a);
        out.extend_from_slice(&u32::try_from(len).expect("len <= u32::MAX").to_be_bytes());
    } else {
        out.push(0x5b);
        out.extend_from_slice(&len.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A short payload keeps the one-byte header, and the bytes round-trip as a
    /// `WireNode` with the envelope untouched.
    #[test]
    fn a_rebuilt_wire_node_keeps_the_stored_envelope() {
        let envelope = passband_proto::canonical_cbor(&"example-envelope");
        let payload = b"body";
        let cbor = wire_node_cbor(&envelope, Some(payload));
        assert_eq!(cbor[0], 0x82, "two-element array");
        assert_eq!(&cbor[1..1 + envelope.len()], &envelope);
        // A 4-byte payload needs a one-byte header, so it starts one byte after
        // the envelope.
        assert_eq!(&cbor[1 + envelope.len() + 1..], payload);
    }

    #[test]
    fn a_purged_wire_node_encodes_null() {
        let envelope = passband_proto::canonical_cbor(&"e");
        let cbor = wire_node_cbor(&envelope, None);
        assert_eq!(*cbor.last().expect("non-empty"), 0xf6);
    }

    #[test]
    fn header_widths_are_shortest_form() {
        for (len, header) in [(0usize, 1usize), (23, 1), (24, 2), (255, 2), (256, 3)] {
            let mut out = Vec::new();
            encode_bytes_header(len, &mut out);
            assert_eq!(out.len(), header, "len {len}");
        }
    }

    #[test]
    fn a_page_of_authors_is_distinct_by_principal() {
        let authors = distinct_authors(&[(PrincipalId([1; 32]), 2), (PrincipalId([1; 32]), 2)]);
        assert_eq!(authors.len(), 1);
    }
}
