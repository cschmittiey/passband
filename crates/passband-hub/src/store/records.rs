// SPDX-License-Identifier: AGPL-3.0-only

//! Signed authority records in the Space stream (RFC 002 §2.5.4, §2.5.8).
//!
//! `space_events` already carries Layer 1 nodes (kind 0), naming ops (kind 1)
//! and MLS ciphertext (kinds 2–3). This module adds kind 4: a `SignedRecord` —
//! a `CapabilityGrant`, a `DelegationCert`, a `DelegationRevoke` — stored as the
//! bytes its signer produced.
//!
//! # Why the stream, and not a table
//!
//! Two reasons, both from RFC 002 §2.5.4:
//!
//! * An Active Hub that admits a revocation **MUST** append it to the ordered
//!   stream of every Space it hosts "before it admits any further record from
//!   that principal in that Space", because a record counts as previously
//!   admitted exactly when it sits earlier than the revocation in the same
//!   `(space_id, epoch)` stream. That only holds if the revocation itself has a
//!   stream position.
//! * The authority a Hub serves is then a function of the signed log it holds,
//!   the same way Layer 2 is ([`crate::store::HubStore::seed_naming`]). A
//!   projected `grants` table could drift from the bytes that justify it; a
//!   stream row cannot, because the bytes *are* the row.
//!
//! Idempotency is on `record_digest = BLAKE3(canonical_cbor(record))`, so
//! uploading the same grant twice appends nothing — the same rule naming ops
//! follow for `op_id`.

use passband_proto::{SignedRecord, SpaceId, canonical_cbor};

use super::{EventKind, HubStore, SpaceWrite, StoreError, read_seq};

impl HubStore {
    /// Appends one verified authority record, idempotently.
    ///
    /// The caller owns verification. On the live path the check is
    /// [`crate::authority::SpaceAuthority::admit_record`], reached through
    /// `LiveHub::verdict_in_space` before this is called: it verifies the record's
    /// shape, the signing device, the signature and the issuer's authority. Until
    /// #78's review, a `DelegationRevoke` for a certificate the Hub did not hold
    /// reached this function with **no** signature check at all, because the
    /// certificate lookup skipped it — that is the defect this sentence used to
    /// promise against under a type that did not exist. This function itself is
    /// storage plus the Space fence, nothing more.
    ///
    /// # Errors
    /// Unknown Space, an E2EE Space (whose authority records are not plaintext),
    /// a deposed Hub, or a database failure.
    ///
    /// Returns the stream position the record holds, which for a re-upload is
    /// the position it already had.
    pub async fn append_record(
        &self,
        space: SpaceId,
        record: &SignedRecord,
    ) -> Result<u64, StoreError> {
        let mut write = self.write_space(space).await?;
        // r[impl req-cry-06]
        write.require_visibility(false)?;
        // r[impl req-syn-09]
        write.require_active().await?;
        let seq = write.record_event(record).await?;
        write.tx.commit().await?;
        read_seq(seq)
    }

    /// Every authority record of the Space, oldest first.
    ///
    /// This is the log a Hub replays to rebuild grants, delegations and their
    /// revocations after a restart ([`crate::authority::SpaceAuthority`]).
    pub async fn records(&self, space: SpaceId) -> Result<Vec<(u64, SignedRecord)>, StoreError> {
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, payload_cbor FROM space_events
             WHERE space_id = $1 AND event_kind = $2 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(EventKind::Record as i16)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, bytes)| {
                Ok((
                    read_seq(seq)?,
                    passband_proto::canonical_decode::<SignedRecord>(&bytes)?,
                ))
            })
            .collect()
    }
}

impl SpaceWrite {
    /// Appends `record` unless its digest is already in this Space's stream.
    ///
    /// Runs inside the caller's Space lock, so the "is it already here" check
    /// and the append cannot interleave with a second writer.
    pub(super) async fn record_event(&mut self, record: &SignedRecord) -> Result<i64, StoreError> {
        let cbor = canonical_cbor(record);
        // r[impl req-cry-08] The digest is over the record's canonical bytes,
        // including the signature: two different signatures over the same
        // content are two records, and the second is refused by the authority
        // layer's supersede rule rather than by this index.
        let digest = blake3::hash(&cbor);
        if let Some(seq) = self.record_seq(digest.as_bytes()).await? {
            return Ok(seq);
        }
        let seq = self.next_seq().await?;
        sqlx::query(
            "INSERT INTO space_events (space_id, seq, event_kind, payload_cbor, record_digest)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(self.id.0.as_slice())
        .bind(seq)
        .bind(EventKind::Record as i16)
        .bind(&cbor)
        .bind(digest.as_bytes().as_slice())
        .execute(&mut *self.tx)
        .await?;
        Ok(seq)
    }

    /// The stream position a record digest already holds, if any.
    async fn record_seq(&mut self, digest: &[u8; 32]) -> Result<Option<i64>, StoreError> {
        Ok(sqlx::query_scalar(
            "SELECT seq FROM space_events
             WHERE space_id = $1 AND event_kind = $2 AND record_digest = $3",
        )
        .bind(self.id.0.as_slice())
        .bind(EventKind::Record as i16)
        .bind(digest.as_slice())
        .fetch_optional(&mut *self.tx)
        .await?)
    }
}
