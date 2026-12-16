-- SPDX-License-Identifier: AGPL-3.0-only
-- Signed labels in the Space stream (RFC 004 §3.3).
--
-- A label is never a DAG node (RFC 004 §3.3): labeling a node must not change
-- its `NodeId`, its ownership, or a topic's `leaves`. It is a detached signed
-- record about a target, so it needs its own stream position.
--
-- It needs a *Space* sequence position specifically, because RFC 008 §4.1.1's
-- `/labels?after={seq}` filters on the Space's own global `seq` — the same
-- counter `BoardPage.seq` and `Cursor.seq` are drawn from. One counter means a
-- reader can resume a label feed with the `seq` it last saw from either a page or
-- a previous label poll, and a label issued between two page reads is not skipped
-- because its `seq` was never compared against a different sequence space.
--
-- Kind 5 is that row: the original signed label bytes, in stream order. Storing
-- the signed record rather than a resolved severity is what lets a reader do its
-- own layering (newest `issued_at_ms` per `(labeler, target, code)`, `neg`
-- withdraws, expiry drops) — a Hub MUST NOT serve a pre-resolved severity in
-- place of the signed record (RFC 008 `REQ-RDR-06`).
--
-- `label_digest` is `BLAKE3(canonical_cbor(unsigned(label)))`, i.e. the label's
-- own signing digest: uploading the same label twice appends nothing.
--
-- The reader's label feed and its per-entry label lookup both scan by target, so
-- the target is projected out of the signed bytes once at write time. A partial
-- index over kind 5 keeps this off node and record rows.

ALTER TABLE space_events
    ADD COLUMN label_digest BYTEA CHECK (octet_length(label_digest) = 32),
    ADD COLUMN label_target_node BYTEA CHECK (octet_length(label_target_node) = 32);

-- The CHECKs below are re-added under their stable names because this migration
-- widens the range the first of them covers.
ALTER TABLE space_events DROP CONSTRAINT space_events_event_kind_check;
ALTER TABLE space_events DROP CONSTRAINT space_events_naming_op_id_presence;
ALTER TABLE space_events DROP CONSTRAINT space_events_mls_payload;
ALTER TABLE space_events DROP CONSTRAINT space_events_record_digest_presence;

ALTER TABLE space_events
    ADD CONSTRAINT space_events_event_kind_check CHECK (event_kind BETWEEN 0 AND 5),
    -- Only the naming kind carries an `op_id`.
    ADD CONSTRAINT space_events_naming_op_id_presence
        CHECK ((event_kind = 1) = (naming_op_id IS NOT NULL)),
    ADD CONSTRAINT space_events_mls_payload
        CHECK (event_kind NOT IN (2, 3) OR payload_cbor = '\xf6'::bytea),
    ADD CONSTRAINT space_events_record_digest_presence
        CHECK ((event_kind = 4) = (record_digest IS NOT NULL)),
    -- Only the label kind carries a label digest and a projected target.
    ADD CONSTRAINT space_events_label_digest_presence
        CHECK ((event_kind = 5) = (label_digest IS NOT NULL)),
    ADD CONSTRAINT space_events_label_target_presence
        CHECK (event_kind = 5 OR label_target_node IS NULL);

CREATE UNIQUE INDEX space_events_label_idem ON space_events (space_id, label_digest)
    WHERE label_digest IS NOT NULL;

CREATE INDEX space_events_label_target ON space_events (space_id, label_target_node)
    WHERE event_kind = 5 AND label_target_node IS NOT NULL;
