// SPDX-License-Identifier: AGPL-3.0-only

use chrono::{DateTime, Utc};
use passband_crypto::{CiphertextEnvelope, Commit, KeyPackageBytes, Welcome};
use passband_proto::{SpaceId, SpaceVisibility, encode_hex};
use sqlx::{Postgres, Transaction};

use crate::mls::{EncodedKeyPackage, KeyPackageRef, StoredCommit};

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

#[derive(sqlx::FromRow)]
struct KeyPackageRow {
    package_ref: Vec<u8>,
    device_id: Vec<u8>,
    key_package: Vec<u8>,
    last_resort: bool,
    expires_at: DateTime<Utc>,
}

type CommitRow = (i64, i64, Vec<u8>, Option<Vec<u8>>);

impl HubStore {
    pub(crate) async fn publish_key_package(
        &self,
        space: SpaceId,
        package: &EncodedKeyPackage,
    ) -> Result<(), StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let inserted = sqlx::query(
            "INSERT INTO mls_key_packages
                 (package_ref, space_id, device_id, key_package, last_resort, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (package_ref) DO NOTHING",
        )
        .bind(package.reference.0.as_slice())
        .bind(space.as_bytes().as_slice())
        .bind(package.device_id.as_slice())
        .bind(&package.bytes.0)
        .bind(package.last_resort)
        .bind(package.expires_at)
        .execute(&mut *write.tx)
        .await?;
        if inserted.rows_affected() == 0 {
            let same: bool = sqlx::query_scalar(
                "SELECT (space_id IS NOT DISTINCT FROM $2) AND device_id = $3
                 FROM mls_key_packages WHERE package_ref = $1",
            )
            .bind(package.reference.0.as_slice())
            .bind(space.as_bytes().as_slice())
            .bind(package.device_id.as_slice())
            .fetch_one(&mut *write.tx)
            .await?;
            if !same {
                return Err(StoreError::KeyPackageScopeConflict);
            }
        }
        write.tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn take_key_packages(
        &self,
        space: SpaceId,
        target: &[u8; 36],
        limit: u32,
    ) -> Result<Vec<EncodedKeyPackage>, StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let mut rows: Vec<KeyPackageRow> = sqlx::query_as(
            "SELECT package_ref, device_id, key_package, last_resort, expires_at FROM mls_key_packages
             WHERE space_id = $1 AND device_id = $2 AND NOT last_resort
               AND key_package IS NOT NULL AND expires_at > statement_timestamp()
             ORDER BY created_at, package_ref LIMIT $3",
        )
        .bind(space.as_bytes().as_slice())
        .bind(target.as_slice())
        .bind(i64::from(limit))
        .fetch_all(&mut *write.tx)
        .await?;
        if rows.is_empty() && limit > 0 {
            rows = sqlx::query_as(
                "SELECT package_ref, device_id, key_package, last_resort, expires_at FROM mls_key_packages
                 WHERE space_id = $1 AND device_id = $2 AND last_resort
                   AND key_package IS NOT NULL AND expires_at > statement_timestamp()
                 ORDER BY created_at DESC, package_ref DESC LIMIT 1",
            )
            .bind(space.as_bytes().as_slice())
            .bind(target.as_slice())
            .fetch_all(&mut *write.tx)
            .await?;
        }

        let refs: Vec<&[u8]> = rows
            .iter()
            .filter(|r| !r.last_resort)
            .map(|r| r.package_ref.as_slice())
            .collect();
        if !refs.is_empty() {
            // Keep a tombstone keyed by the global protocol reference. An
            // identical retry (even in a second space) cannot rearm a package.
            sqlx::query(
                "UPDATE mls_key_packages SET key_package = NULL WHERE package_ref = ANY($1)",
            )
            .bind(&refs)
            .execute(&mut *write.tx)
            .await?;
        }
        let packages = rows
            .into_iter()
            .map(|r| {
                Ok(EncodedKeyPackage {
                    bytes: KeyPackageBytes(r.key_package),
                    reference: KeyPackageRef(
                        r.package_ref
                            .try_into()
                            .map_err(|_| StoreError::InvalidRow("KeyPackage reference"))?,
                    ),
                    device_id: r
                        .device_id
                        .try_into()
                        .map_err(|_| StoreError::InvalidRow("KeyPackage device"))?,
                    last_resort: r.last_resort,
                    expires_at: r.expires_at,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        write.tx.commit().await?;
        Ok(packages)
    }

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
    /// belongs to the delta cursor, not to the MLS group. An exact retry
    /// recovers the original ack even after the group moves on.
    pub async fn append_mls_commit(
        &self,
        space: SpaceId,
        commit: MlsCommit<'_>,
    ) -> Result<u64, StoreError> {
        let mut write = self.write_space(space).await?;
        write.require_visibility(true)?;
        let epoch = i64::try_from(commit.epoch).map_err(|_| StoreError::MlsEpochRange)?;
        let next_epoch = write.mls_epoch().await? + 1;
        if commit.epoch < next_epoch {
            let seq: Option<i64> = sqlx::query_scalar(
                "SELECT seq FROM mls_commits WHERE space_id = $1 AND epoch = $2
                 AND commit_bytes = $3 AND welcome_bytes IS NOT DISTINCT FROM $4",
            )
            .bind(space.0.as_slice())
            .bind(epoch)
            .bind(commit.commit)
            .bind(commit.welcome)
            .fetch_optional(&mut *write.tx)
            .await?;
            if let Some(seq) = seq {
                write.tx.commit().await?;
                return read_seq(seq);
            }
        }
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

    pub(crate) async fn fetch_mls_commits(
        &self,
        space: SpaceId,
        after_seq: u64,
    ) -> Result<Vec<StoredCommit>, StoreError> {
        self.require_private_space(space).await?;
        let Ok(after) = i64::try_from(after_seq) else {
            return Ok(Vec::new());
        };
        let rows: Vec<CommitRow> = sqlx::query_as(
            "SELECT seq, epoch, commit_bytes, welcome_bytes FROM mls_commits
             WHERE space_id = $1 AND seq > $2 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(after)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, epoch, bytes, welcome)| {
                let epoch = u64::try_from(epoch)
                    .ok()
                    .and_then(|e| e.checked_sub(1))
                    .ok_or(StoreError::InvalidRow("MLS epoch"))?;
                Ok(StoredCommit {
                    seq: read_seq(seq)?,
                    commit: Commit {
                        space_id: space,
                        epoch,
                        bytes,
                    },
                    welcome: welcome.map(|bytes| Welcome {
                        space_id: space,
                        bytes,
                    }),
                })
            })
            .collect()
    }

    pub(crate) async fn fetch_mls_messages(
        &self,
        space: SpaceId,
        after_seq: u64,
    ) -> Result<Vec<CiphertextEnvelope>, StoreError> {
        self.require_private_space(space).await?;
        let Ok(after) = i64::try_from(after_seq) else {
            return Ok(Vec::new());
        };
        let rows: Vec<(i64, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT seq, epoch, ciphertext FROM mls_messages
             WHERE space_id = $1 AND seq > $2 ORDER BY seq",
        )
        .bind(space.0.as_slice())
        .bind(after)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|(seq, epoch, ciphertext_bytes)| {
                Ok(CiphertextEnvelope {
                    space_id: space,
                    sequence_no: Some(read_seq(seq)?),
                    epoch: u64::try_from(epoch).map_err(|_| StoreError::InvalidRow("MLS epoch"))?,
                    topic_id: None,
                    ciphertext_bytes,
                })
            })
            .collect()
    }

    pub(crate) async fn require_private_space(&self, space: SpaceId) -> Result<(), StoreError> {
        if self.space_visibility(space).await? != SpaceVisibility::E2eePrivate {
            return Err(StoreError::WrongVisibility);
        }
        Ok(())
    }

    pub(crate) async fn reserve_history_blob(
        &self,
        space: SpaceId,
        hash: [u8; 32],
        size: i64,
        ttl_secs: u32,
    ) -> Result<(), StoreError> {
        // The trigger independently prevents registration in signed spaces.
        // A duplicate is never allowed to extend the original TTL.
        sqlx::query(
            "INSERT INTO mls_history_blobs (blob_hash, space_id, size_bytes, expires_at)
             VALUES ($1, $2, $3, statement_timestamp() + make_interval(secs => $4))
             ON CONFLICT (blob_hash) DO NOTHING",
        )
        .bind(hash.as_slice())
        .bind(space.0.as_slice())
        .bind(size)
        .bind(f64::from(ttl_secs))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn lock_live_history_blob(
        &self,
        space: SpaceId,
        hash: [u8; 32],
    ) -> Result<Option<Transaction<'static, Postgres>>, StoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let live: Option<bool> = sqlx::query_scalar(
            "WITH locked AS MATERIALIZED (
                 SELECT expires_at FROM mls_history_blobs WHERE space_id = $1 AND blob_hash = $2 FOR UPDATE
             ) SELECT expires_at > clock_timestamp() FROM locked",
        )
        .bind(space.0.as_slice())
        .bind(hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        if live == Some(true) {
            Ok(Some(tx))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }

    pub(crate) async fn take_expired_history_blob(
        &self,
    ) -> Result<Option<(Transaction<'static, Postgres>, [u8; 32])>, StoreError> {
        let mut tx = self
            .pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await?;
        let hash: Option<Vec<u8>> = sqlx::query_scalar(
            "DELETE FROM mls_history_blobs WHERE blob_hash = (
                 SELECT blob_hash FROM mls_history_blobs WHERE expires_at <= statement_timestamp()
                 ORDER BY expires_at, blob_hash LIMIT 1 FOR UPDATE SKIP LOCKED
             ) RETURNING blob_hash",
        )
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(hash) = hash {
            let hash = hash
                .try_into()
                .map_err(|_| StoreError::InvalidRow("history blob hash"))?;
            Ok(Some((tx, hash)))
        } else {
            tx.rollback().await?;
            Ok(None)
        }
    }

    pub(crate) async fn has_encrypted_blob(
        &self,
        space: SpaceId,
        hash: [u8; 32],
    ) -> Result<bool, StoreError> {
        self.require_private_space(space).await?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM blob_refs r JOIN blobs b USING (blob_hash)
             WHERE r.space_id = $1 AND r.blob_hash = $2 AND b.encrypted)",
        )
        .bind(space.0.as_slice())
        .bind(hash.as_slice())
        .fetch_one(&self.pool)
        .await?)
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
