// SPDX-License-Identifier: AGPL-3.0-only

use std::num::NonZeroU32;

use bytes::Bytes;
use object_store::{ObjectStore, ObjectStoreExt, path::Path};
use passband_proto::SpaceId;

use super::{BlobError, BlobHash, get_at, put_at};
use crate::store::{HubStore, StoreError};

/// RFC 002 §3.2: short-lived, sealed history, separate from permanent media.
/// Its caller authenticates and authorizes the upload and recipient, and runs
/// [`Self::purge_expired`] periodically. The Hub never receives a history key.
/// Use an unversioned bucket or apply a lifecycle for old S3 history versions;
/// deleting the current key does not erase versions on a versioned bucket.
pub struct HistoryBlobs<S> {
    store: HubStore,
    objects: S,
    max_bytes: usize,
    ttl_secs: NonZeroU32,
}

impl<S: ObjectStore> HistoryBlobs<S> {
    pub(super) const fn new(
        store: HubStore,
        objects: S,
        max_bytes: usize,
        ttl_secs: NonZeroU32,
    ) -> Self {
        Self {
            store,
            objects,
            max_bytes,
            ttl_secs,
        }
    }

    // r[impl req-cry-06]
    pub async fn put(&self, space: SpaceId, ciphertext: Bytes) -> Result<BlobHash, BlobError> {
        self.store.require_private_space(space).await?;
        if ciphertext.len() > self.max_bytes {
            return Err(BlobError::TooLarge);
        }
        let size = i64::try_from(ciphertext.len()).map_err(|_| BlobError::TooLarge)?;
        let hash = BlobHash::of(&ciphertext);
        // Reserve expiry before object I/O so a failed upload still leaves a
        // sweepable record. The row lock keeps normal uploads and deletion
        // from racing; an exact retry does not extend the deadline.
        self.store
            .reserve_history_blob(space, hash.0, size, self.ttl_secs.get())
            .await?;
        let lock = self
            .store
            .lock_live_history_blob(space, hash.0)
            .await?
            .ok_or(BlobError::NotFound)?;
        put_at(&self.objects, &object_path(hash), hash, ciphertext).await?;
        lock.commit().await.map_err(StoreError::from)?;
        Ok(hash)
    }

    pub async fn get(&self, space: SpaceId, hash: BlobHash) -> Result<Bytes, BlobError> {
        self.store.require_private_space(space).await?;
        let lock = self
            .store
            .lock_live_history_blob(space, hash.0)
            .await?
            .ok_or(BlobError::NotFound)?;
        let bytes = get_at(&self.objects, &object_path(hash), hash).await?;
        lock.commit().await.map_err(StoreError::from)?;
        Ok(bytes)
    }

    /// Delete up to `limit` expired objects. Failed deletions leave the DB
    /// record for retry. Missing objects (including failed uploads) are OK.
    pub async fn purge_expired(&self, limit: u32) -> Result<u32, BlobError> {
        for count in 0..limit {
            let Some((lock, bytes)) = self.store.take_expired_history_blob().await? else {
                return Ok(count);
            };
            match self.objects.delete(&object_path(BlobHash(bytes))).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => {},
                Err(error) => return Err(error.into()),
            }
            lock.commit().await.map_err(StoreError::from)?;
        }
        Ok(limit)
    }
}

fn object_path(hash: BlobHash) -> Path {
    Path::from(format!("history/{hash}"))
}
