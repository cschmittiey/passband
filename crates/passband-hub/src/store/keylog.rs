// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted principal key logs (RFC 002 §2.5.3).
//!
//! A Hub that resurrects a Space from client caches also has to recover the
//! identity chain behind it: without key logs there is no way to resolve an
//! author signature to a certified device, and every recovered node would be
//! unverifiable. The log is stored as the original signed bytes, one row per
//! `(principal, log_seq)`, and a `replay_key_log` result is *derived* on read
//! rather than kept beside it.
//!
//! # Forks
//!
//! Two chains can share a prefix and then diverge — a resurrection seeded from a
//! device that forked its own log, or two clients that each had a different
//! entry at the same `log_seq`. Arrival order is not evidence about which is
//! real, so a fork is surfaced ([`StoreError::KeyLogFork`]) and never resolved by
//! "first one wins": silently choosing would let whoever uploaded first decide
//! which devices an identity has.

use std::collections::BTreeMap;

use passband_crypto::{IdentityState, replay_key_log_entries};
use passband_proto::{KeyLogEntry, PrincipalId, PrincipalKeyLog, canonical_cbor};

use super::{HubStore, StoreError};

impl HubStore {
    /// Appends a verified key log, idempotently.
    ///
    /// Only entries the caller has already replayed
    /// ([`passband_crypto::replay_key_log`]) are accepted; this function is
    /// storage, not authentication. An entry that already exists at its
    /// `(principal, log_seq)` with the same bytes is skipped; one with different
    /// bytes is a fork and refuses the whole log, without writing any of it.
    ///
    /// # Errors
    /// [`StoreError::KeyLogFork`] when the stored chain diverges,
    /// [`StoreError::InvalidRow`] for an entry whose principal does not match,
    /// or a database failure.
    ///
    /// Returns the number of entries newly stored.
    pub async fn store_key_log(
        &self,
        state: &IdentityState,
        log: &PrincipalKeyLog,
    ) -> Result<usize, StoreError> {
        let mut tx = self.pool.begin().await?;
        let added = Self::store_key_log_in(&mut tx, state, log).await?;
        tx.commit().await?;
        Ok(added)
    }

    pub(super) async fn store_key_log_in(
        conn: &mut sqlx::PgConnection,
        state: &IdentityState,
        log: &PrincipalKeyLog,
    ) -> Result<usize, StoreError> {
        let principal = state.principal_id();
        // Serialise per principal: two seeders racing the same chain must
        // produce one chain, not a fork that only a read would discover.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea, 'hex'), 1))")
            .bind(principal.0.as_slice())
            .execute(&mut *conn)
            .await?;
        let existing: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT log_seq, entry_digest FROM principal_key_log WHERE principal_id = $1",
        )
        .bind(principal.0.as_slice())
        .fetch_all(&mut *conn)
        .await?;
        let stored: BTreeMap<i64, Vec<u8>> = existing.into_iter().collect();

        let mut added = 0;
        for entry in log.entries() {
            let seq = i64::try_from(entry.log_seq)
                .map_err(|_| StoreError::InvalidRow("key-log sequence"))?;
            let digest = entry.entry_digest().to_vec();
            match stored.get(&seq) {
                Some(existing) if *existing == digest => continue,
                Some(_) => {
                    return Err(StoreError::KeyLogFork {
                        principal,
                        log_seq: entry.log_seq,
                    });
                },
                None => {},
            }
            let prev = entry
                .prev_entry_hash
                .as_ref()
                .map(|hash| hash.as_slice().to_vec());
            sqlx::query(
                "INSERT INTO principal_key_log
                    (principal_id, log_seq, entry_cbor, entry_digest, prev_entry_hash)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(principal.0.as_slice())
            .bind(seq)
            .bind(canonical_cbor(entry))
            .bind(&digest)
            .bind(prev)
            .execute(&mut *conn)
            .await?;
            added += 1;
        }
        Ok(added)
    }

    /// Every key log this Hub holds, replayed into identities.
    ///
    /// Ordered by principal so the result is stable; a chain that does not
    /// replay (a fork written by an older Hub, or corruption) is an error rather
    /// than a partial identity, because "trust the prefix" is how a forged device
    /// certificate gets in.
    ///
    /// # Errors
    /// [`StoreError::InvalidRow`] for a stored atom that will not decode,
    /// [`StoreError::KeyLogFork`] when a chain's links do not line up.
    pub async fn key_log_states(&self) -> Result<Vec<IdentityState>, StoreError> {
        self.key_log_entries()
            .await?
            .into_iter()
            .map(|(principal, entries)| replay(principal, &entries))
            .collect()
    }

    /// Read just this principal, including any revocations committed since the
    /// previous Hello. A single statement sees one snapshot of the whole log.
    pub(crate) async fn key_log_state(
        &self,
        principal: PrincipalId,
    ) -> Result<Option<IdentityState>, StoreError> {
        let mut conn = self.pool.acquire().await?;
        Self::key_log_state_in(&mut conn, principal).await
    }

    async fn key_log_state_in(
        conn: &mut sqlx::PgConnection,
        principal: PrincipalId,
    ) -> Result<Option<IdentityState>, StoreError> {
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT log_seq, entry_cbor FROM principal_key_log
             WHERE principal_id = $1 ORDER BY log_seq",
        )
        .bind(principal.0.as_slice())
        .fetch_all(conn)
        .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let entries = rows
            .into_iter()
            .map(|(seq, bytes)| decode_entry(seq, &bytes))
            .collect::<Result<Vec<_>, _>>()?;
        replay(principal, &entries).map(Some)
    }

    /// The certified device table, as a `DeviceResolver`.
    ///
    /// A replayed [`IdentityState`] already implements
    /// [`passband_crypto::DeviceResolver`], so this is the bridge a live write
    /// path needs and nothing else.
    ///
    /// # Errors
    /// See [`Self::key_log_states`].
    pub async fn device_table(&self) -> Result<KeyLogDevices, StoreError> {
        Ok(KeyLogDevices(self.key_log_states().await?))
    }

    /// Every stored key log as its own [`PrincipalKeyLog`], ordered by principal.
    ///
    /// The whole-log form a transport serves to a client that has never synced
    /// this Space (#191): `key_log_at` needs a head, and a cold client does not
    /// know one yet.
    ///
    /// # Errors
    /// [`StoreError::InvalidRow`] for a stored atom that will not decode, or a
    /// database failure. A chain that does not replay is *not* checked here —
    /// the client replays it and refuses a fork itself.
    pub async fn key_logs(&self) -> Result<Vec<(PrincipalId, PrincipalKeyLog)>, StoreError> {
        let mut out = Vec::new();
        for (principal, entries) in self.key_log_entries().await? {
            let log = PrincipalKeyLog::new(entries)
                .map_err(|_| StoreError::InvalidRow("key-log chain"))?;
            out.push((principal, log));
        }
        Ok(out)
    }

    /// Stored entries per principal, in chain order.
    async fn key_log_entries(&self) -> Result<Vec<(PrincipalId, Vec<KeyLogEntry>)>, StoreError> {
        let rows: Vec<(Vec<u8>, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT principal_id, log_seq, entry_cbor FROM principal_key_log
             ORDER BY principal_id, log_seq",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut grouped: BTreeMap<PrincipalId, Vec<KeyLogEntry>> = BTreeMap::new();
        for (principal, log_seq, bytes) in rows {
            let principal = PrincipalId(
                principal
                    .try_into()
                    .map_err(|_| StoreError::InvalidRow("key-log principal"))?,
            );
            let entry = decode_entry(log_seq, &bytes)?;
            grouped.entry(principal).or_default().push(entry);
        }
        Ok(grouped.into_iter().collect())
    }
}

fn decode_entry(seq: i64, bytes: &[u8]) -> Result<KeyLogEntry, StoreError> {
    let entry: KeyLogEntry = passband_proto::canonical_decode(bytes)?;
    if u64::try_from(seq).ok() != Some(entry.log_seq) {
        return Err(StoreError::InvalidRow("key-log sequence"));
    }
    Ok(entry)
}

/// Never trust a prefix or let the database key override the signed genesis.
fn replay(principal: PrincipalId, entries: &[KeyLogEntry]) -> Result<IdentityState, StoreError> {
    let state = replay_key_log_entries(entries).map_err(|_| StoreError::KeyLogFork {
        principal,
        log_seq: u64::try_from(entries.len()).unwrap_or(u64::MAX),
    })?;
    if state.principal_id() != principal {
        return Err(StoreError::InvalidRow("key-log principal"));
    }
    Ok(state)
}

/// The device table a persisted key log produces.
///
/// A plain wrapper, so the live path can hold one value instead of a slice it
/// has to keep alive, and so `IdentityState`'s own `DeviceResolver` impl stays
/// the only definition of "does this device authorize this author".
#[derive(Debug, Default)]
pub struct KeyLogDevices(Vec<IdentityState>);

impl KeyLogDevices {
    /// Wraps already-replayed identities.
    #[must_use]
    pub fn new(states: Vec<IdentityState>) -> Self {
        Self(states)
    }

    /// Whether no identity is known at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The identities, for a governance check.
    #[must_use]
    pub fn states(&self) -> &[IdentityState] {
        &self.0
    }
}

impl passband_crypto::DeviceResolver for KeyLogDevices {
    fn device(
        &self,
        principal: &PrincipalId,
        device_seq: u32,
    ) -> Option<passband_crypto::DeviceRecord> {
        self.0
            .iter()
            .find(|state| state.principal_id() == *principal)
            .and_then(|state| passband_crypto::DeviceResolver::device(state, principal, device_seq))
    }
}

impl passband_crypto::IdentityLookup for KeyLogDevices {
    fn identity(&self, principal: &PrincipalId) -> Option<&IdentityState> {
        self.0
            .iter()
            .find(|state| state.principal_id() == *principal)
    }
}
