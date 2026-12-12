-- SPDX-License-Identifier: AGPL-3.0-only
-- The instant the Hub itself received (committed) a node, so RFC 001 §4.1's
-- `min(authored_at_ms, receipt)` clamp is computable rather than pretended.
--
-- `authored_at` is client-asserted: a skewed or malicious clock can claim any
-- time, and a topic built only from assertions can be made to look permanently
-- alive. `received_at` is the Hub's own clock at the moment the row was written,
-- which is the `receipt` term the rhythm basis names. It is a storage fact, never
-- signed, and it never influences ownership, `NodeId`, or `leaves`.
--
-- `now()` is PostgreSQL's transaction-start instant, so every node committed in
-- one transaction shares a receipt — which is exactly what "arrived together"
-- means, and it costs no application clock to produce.
ALTER TABLE dag_nodes
    ADD COLUMN received_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- A rhythm read walks one Space's nodes in stream order, so the scan is served by
-- the existing `dag_nodes_sync` index on `(space_id, seq)`.
CREATE INDEX dag_nodes_receipt ON dag_nodes (space_id, received_at);
