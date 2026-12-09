-- SPDX-License-Identifier: AGPL-3.0-only
-- Signed records in the Space stream (RFC 002 §2.5.4, §2.5.8).
--
-- `space_events` holds four kinds today: node (0), naming (1), and the two MLS
-- kinds (2, 3). A `SignedRecord` that carries authority — a `CapabilityGrant`,
-- a `DelegationCert`, a `DelegationRevoke` — has no Layer 1 node to point at,
-- yet RFC 002 §2.5.4 requires an admitted revocation to be appended to the
-- ordered stream of the Space *before* any further record from that principal
-- is admitted, "so every verifier of that stream agrees".
--
-- Kind 4 is that row: the original signed record bytes, in stream order. Storing
-- it rather than a projected table is what makes grants and delegations
-- reconstructible on restart the same way Layer 2 is — the state a Hub serves is
-- a function of the signed log it holds, never a denormalised copy that can
-- drift from it. `record_digest` is `BLAKE3(canonical_cbor(record))`: uploading
-- the same grant twice appends nothing.
--
-- The two unnamed CHECKs below were written inline in 0001, so PostgreSQL named
-- them `space_events_check` and `space_events_check1`. They are dropped and
-- re-added under explicit names here, because this migration has to widen one of
-- them and a stable name is what makes the next migration readable.

ALTER TABLE space_events DROP CONSTRAINT space_events_check;
ALTER TABLE space_events DROP CONSTRAINT space_events_check1;
ALTER TABLE space_events DROP CONSTRAINT space_events_event_kind_check;

ALTER TABLE space_events
    ADD CONSTRAINT space_events_event_kind_check CHECK (event_kind BETWEEN 0 AND 4),
    -- Only the naming kind carries an `op_id`.
    ADD CONSTRAINT space_events_naming_op_id_presence
        CHECK ((event_kind = 1) = (naming_op_id IS NOT NULL)),
    -- MLS events point to their ciphertext table rows by (space_id, seq).
    ADD CONSTRAINT space_events_mls_payload
        CHECK (event_kind NOT IN (2, 3) OR payload_cbor = '\xf6'::bytea);

ALTER TABLE space_events
    ADD COLUMN record_digest BYTEA CHECK (octet_length(record_digest) = 32);
ALTER TABLE space_events
    ADD CONSTRAINT space_events_record_digest_presence
        CHECK ((event_kind = 4) = (record_digest IS NOT NULL));

CREATE UNIQUE INDEX space_events_record_idem ON space_events (space_id, record_digest)
    WHERE record_digest IS NOT NULL;
