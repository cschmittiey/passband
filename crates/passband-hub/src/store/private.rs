// SPDX-License-Identifier: AGPL-3.0-only

use passband_proto::{SpaceId, encode_hex};

use super::{EventKind, HubStore, SpaceWrite, StoreError, read_seq};

/// Opaque application message from the authenticated MLS delivery boundary.
/// `submitter_device` is the authenticated transport's device identifier, not
/// an author or the inner node's `device_seq`. Topic routing stays private.
#[derive(Clone, Copy)]
pub struct MlsEnvelope<'a> {
    pub epoch: u64,
    pub submitter_device: &'a [u8],
    pub envelope_nonce: &'a [u8],
    pub ciphertext: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MlsAppendAck {
    pub seq: u64,
    pub deduplicated: bool,
}

/// Opaque MLS membership transition, already admitted by the delivery service.
#[derive(Clone, Copy)]
pub struct MlsCommit<'a> {
    /// Epoch *after* applying this commit; the first transition ends epoch 0.
    pub epoch: u64,
    pub commit: &'a [u8],
    pub welcome: Option<&'a [u8]>,
}

/// Metadata from the ciphertext object writer. Never pass an inner NodeId or
/// a digest/length of the plaintext; the reference is an opaque delivery key.
#[derive(Clone, Copy)]
pub struct EncryptedBlob {
    pub ciphertext_hash: [u8; 32],
    pub ciphertext_len: u64,
    pub envelope_ref: [u8; 32],
}

impl HubStore {
    /// Stores an opaque message for the current MLS epoch. A retry for a
    /// previously accepted message is resolved before the current-epoch gate.
    // r[impl req-cry-06]
    pub async fn append_mls_message(
        &self,
        space: SpaceId,
        envelope: MlsEnvelope<'_>,
    ) -> Result<MlsAppendAck, StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let epoch = i64::try_from(envelope.epoch).map_err(|_| StoreError::MlsEpochRange)?;
        let existing: Option<(i64, bool)> = sqlx::query_as(
            "SELECT seq, (epoch = $4 AND ciphertext = $5) FROM mls_messages
             WHERE space_id = $1 AND submitter_device = $2 AND envelope_nonce = $3",
        )
        .bind(space.0.as_slice())
        .bind(envelope.submitter_device)
        .bind(envelope.envelope_nonce)
        .bind(epoch)
        .bind(envelope.ciphertext)
        .fetch_optional(&mut *write.tx)
        .await?;
        if let Some((seq, same)) = existing {
            let seq = read_seq(seq)?;
            if !same {
                return Err(StoreError::MlsNonceReuse { existing_seq: seq });
            }
            write.tx.commit().await?;
            return Ok(MlsAppendAck {
                seq,
                deduplicated: true,
            });
        }
        let current = write.mls_epoch().await?;
        if current != envelope.epoch {
            return Err(StoreError::MlsEpoch {
                expected: current,
                got: envelope.epoch,
            });
        }
        let seq = write.next_seq().await?;
        sqlx::query(
            "INSERT INTO mls_messages (space_id, seq, epoch, topic_id, submitter_device, envelope_nonce, ciphertext)
             VALUES ($1, $2, $3, NULL, $4, $5, $6)",
        )
        .bind(space.0.as_slice())
        .bind(seq)
        .bind(epoch)
        .bind(envelope.submitter_device)
        .bind(envelope.envelope_nonce)
        .bind(envelope.ciphertext)
        .execute(&mut *write.tx)
        .await?;
        write.event(seq, EventKind::MlsMessage, &[0xf6]).await?;
        write.tx.commit().await?;
        Ok(MlsAppendAck {
            seq: read_seq(seq)?,
            deduplicated: false,
        })
    }

    /// Orders Commit + Welcome as one atomic event. `spaces.current_epoch`
    /// belongs to the delta cursor, not to the MLS group.
    pub async fn append_mls_commit(
        &self,
        space: SpaceId,
        commit: MlsCommit<'_>,
    ) -> Result<u64, StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let epoch = i64::try_from(commit.epoch).map_err(|_| StoreError::MlsEpochRange)?;
        let next_epoch = write.mls_epoch().await? + 1;
        if commit.epoch != next_epoch {
            return Err(StoreError::MlsEpoch {
                expected: next_epoch,
                got: commit.epoch,
            });
        }
        let seq = write.next_seq().await?;
        sqlx::query(
            "INSERT INTO mls_commits (space_id, seq, epoch, commit_bytes, welcome_bytes)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(space.0.as_slice())
        .bind(seq)
        .bind(epoch)
        .bind(commit.commit)
        .bind(commit.welcome)
        .execute(&mut *write.tx)
        .await?;
        write.event(seq, EventKind::MlsCommit, &[0xf6]).await?;
        write.tx.commit().await?;
        read_seq(seq)
    }

    /// Registers an already persisted ciphertext object and a Space reference
    /// atomically. The object adapter must compute the hash from ciphertext
    /// it actually received; a client-claimed hash must not grant a Space
    /// access to another Space's object. This method has no file/S3 I/O.
    // r[impl req-cry-06]
    pub async fn register_encrypted_blob(
        &self,
        space: SpaceId,
        blob: EncryptedBlob,
    ) -> Result<(), StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let size = i64::try_from(blob.ciphertext_len).map_err(|_| StoreError::BlobSizeRange)?;
        let inserted = sqlx::query(
            "INSERT INTO blobs (blob_hash, size_bytes, encrypted, mime_type, thumbhash, storage_key)
             VALUES ($1, $2, TRUE, NULL, NULL, $3) ON CONFLICT (blob_hash) DO NOTHING",
        )
        .bind(blob.ciphertext_hash.as_slice())
        .bind(size)
        .bind(encode_hex(&blob.ciphertext_hash))
        .execute(&mut *write.tx)
        .await?;
        if inserted.rows_affected() == 0 {
            // Different Spaces may register the same object concurrently. Do
            // not rewrite a public object's metadata under the private path.
            let same: bool = sqlx::query_scalar(
                "SELECT encrypted AND size_bytes = $2 FROM blobs WHERE blob_hash = $1",
            )
            .bind(blob.ciphertext_hash.as_slice())
            .bind(size)
            .fetch_one(&mut *write.tx)
            .await?;
            if !same {
                return Err(StoreError::BlobConflict);
            }
        }
        sqlx::query("INSERT INTO blob_refs (space_id, blob_hash, node_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(space.0.as_slice())
            .bind(blob.ciphertext_hash.as_slice())
            .bind(blob.envelope_ref.as_slice())
            .execute(&mut *write.tx)
            .await?;
        write.tx.commit().await?;
        Ok(())
    }
}

impl SpaceWrite {
    async fn mls_epoch(&mut self) -> Result<u64, StoreError> {
        let epoch: i64 = sqlx::query_scalar(
            "SELECT COALESCE(max(epoch), 0) FROM mls_commits WHERE space_id = $1",
        )
        .bind(self.id.0.as_slice())
        .fetch_one(&mut *self.tx)
        .await?;
        u64::try_from(epoch).map_err(|_| StoreError::InvalidRow("MLS epoch"))
    }
}
