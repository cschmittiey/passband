-- SPDX-License-Identifier: AGPL-3.0-only
-- Append-only moderation log (RFC 005 §4, REQ-AGT-04).
--
-- One row per decided Proposal, keyed on the stream position of its
-- ProposalDecision node. signer/approver are checked against the stored node
-- authors by the writer; the trigger makes the table append-only.

CREATE TABLE modlog (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    applied_seq BIGINT NOT NULL CHECK (applied_seq > 0),
    decision_node BYTEA NOT NULL UNIQUE REFERENCES dag_nodes (node_id),
    proposal_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    signer_id BYTEA NOT NULL CHECK (octet_length(signer_id) = 32),
    on_behalf_of_id BYTEA CHECK (octet_length(on_behalf_of_id) = 32),
    on_behalf_of_cert BYTEA CHECK (octet_length(on_behalf_of_cert) = 32),
    approver_id BYTEA NOT NULL CHECK (octet_length(approver_id) = 32),
    -- 0 = Approve, 1 = Dismiss, 2 = Enacted (RFC 005 §4 Decision tags).
    decision SMALLINT NOT NULL CHECK (decision BETWEEN 0 AND 2),
    decision_note TEXT,
    plan_digest BYTEA NOT NULL CHECK (octet_length(plan_digest) = 32),
    PRIMARY KEY (space_id, applied_seq),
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
