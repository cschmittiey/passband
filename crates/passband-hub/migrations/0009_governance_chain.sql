-- SPDX-License-Identifier: AGPL-3.0-only
-- Governance chain storage (RFC 002 §4; RFC 008 §4.1.1 `/policy`, REQ-RDR-06).
--
-- A Space's governance chain is anchored on its genesis governance node, which
-- lives in the all-zero sentinel Space (RFC 002 §4, REQ-CRY-12): its `space_id`
-- is the sentinel and its `NodeId` *is* the Space's permanent identifier. A
-- `dag_nodes` row cannot hold it — that column is the derived SpaceId, and a DAG
-- edge cannot join two Spaces — so the chain `/policy` has to verify from genesis
-- forward is stored here as the exact signed `WireNode` bytes.
--
-- `space_id` is the Space the chain governs (the derived identifier, for every
-- node including the genesis anchor). `seq` is the chain position, 0 for the
-- genesis. `wire_cbor` is the verbatim signed `WireNode`; re-encoding it would
-- hand out bytes nobody signed (REQ-WIRE-02). `approvals_cbor` is the canonical
-- CBOR of a `[* SignedRecord]` holding the detached `GovernanceApproval` records
-- for that node (RFC 002 §4), so a verifier can count them itself.
CREATE TABLE governance_nodes (
    space_id BYTEA NOT NULL CHECK (octet_length(space_id) = 32),
    node_id BYTEA NOT NULL CHECK (octet_length(node_id) = 32),
    seq BIGINT NOT NULL CHECK (seq >= 0),
    wire_cbor BYTEA NOT NULL,
    approvals_cbor BYTEA NOT NULL,
    PRIMARY KEY (space_id, node_id),
    UNIQUE (space_id, seq)
);
