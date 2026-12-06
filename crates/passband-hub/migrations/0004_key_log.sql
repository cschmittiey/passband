-- SPDX-License-Identifier: AGPL-3.0-only
-- RFC 002 §2.5.3: the principal key log, as a Hub persists what a seeder
-- uploads. Entries are append-only and hash-linked; the table stores one row per
-- (principal, log_seq) so uploading the same log twice is idempotent.
--
-- `entry_cbor` is the original signed bytes. A replayed `IdentityState` is
-- derived from them, never stored: keeping a denormalised copy of "who may sign"
-- next to the signed chain is how the two drift apart.

CREATE TABLE principal_key_log (
    principal_id BYTEA NOT NULL CHECK (octet_length(principal_id) = 32),
    log_seq BIGINT NOT NULL CHECK (log_seq >= 0),
    entry_cbor BYTEA NOT NULL,
    -- The entry's own hash link, so a chain can be re-checked without re-hashing
    -- every predecessor on each read.
    entry_digest BYTEA NOT NULL CHECK (octet_length(entry_digest) = 32),
    prev_entry_hash BYTEA CHECK (prev_entry_hash IS NULL OR octet_length(prev_entry_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, log_seq),
    -- Genesis is the only entry with no predecessor (RFC 002 §2.5.3).
    CHECK ((log_seq = 0) = (prev_entry_hash IS NULL))
);

-- A key log is a single chain, so one entry per link and no forking.
CREATE UNIQUE INDEX principal_key_log_link ON principal_key_log (principal_id, entry_digest);
