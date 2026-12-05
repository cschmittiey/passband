-- SPDX-License-Identifier: AGPL-3.0-only
-- Append-only moderation log (RFC 005 §4, REQ-AGT-04).
--
-- One row per decided Proposal, keyed on the stream position of its
-- ProposalDecision node. The writer checks every column against the stored,
-- signed nodes (authors and payloads); the foreign keys pin both nodes to the
-- row's own space; the triggers make the table append-only.

-- node_id is already unique; this lets modlog pin both nodes to its own space.
CREATE UNIQUE INDEX dag_nodes_space_node ON dag_nodes (space_id, node_id);

CREATE TABLE modlog (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    applied_seq BIGINT NOT NULL CHECK (applied_seq > 0),
    decision_node BYTEA NOT NULL UNIQUE,
    proposal_id BYTEA NOT NULL,
    signer_id BYTEA NOT NULL CHECK (octet_length(signer_id) = 32),
    on_behalf_of_id BYTEA CHECK (octet_length(on_behalf_of_id) = 32),
    on_behalf_of_cert BYTEA CHECK (octet_length(on_behalf_of_cert) = 32),
    approver_id BYTEA NOT NULL CHECK (octet_length(approver_id) = 32),
    -- 0 = Approve, 1 = Dismiss, 2 = Enacted (RFC 005 §4 Decision tags).
    decision SMALLINT NOT NULL CHECK (decision BETWEEN 0 AND 2),
    decision_note TEXT,
    plan_digest BYTEA NOT NULL CHECK (octet_length(plan_digest) = 32),
    PRIMARY KEY (space_id, applied_seq),
    FOREIGN KEY (space_id, decision_node) REFERENCES dag_nodes (space_id, node_id),
    FOREIGN KEY (space_id, proposal_id) REFERENCES dag_nodes (space_id, node_id),
    CHECK ((on_behalf_of_id IS NULL) = (on_behalf_of_cert IS NULL)),
    CHECK (decision = 2 OR decision_note IS NULL)
);
CREATE INDEX modlog_proposal ON modlog (space_id, proposal_id);

CREATE FUNCTION modlog_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'modlog is append-only' USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER modlog_no_rewrite BEFORE UPDATE OR DELETE ON modlog
    FOR EACH ROW EXECUTE FUNCTION modlog_append_only();
CREATE TRIGGER modlog_no_truncate BEFORE TRUNCATE ON modlog
    FOR EACH STATEMENT EXECUTE FUNCTION modlog_append_only();
