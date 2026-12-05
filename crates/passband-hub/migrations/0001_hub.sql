-- SPDX-License-Identifier: AGPL-3.0-only
-- RFC 003 §3.1. Space kind uses the existing SpaceVisibility discriminants.
CREATE TABLE spaces (
    space_id BYTEA PRIMARY KEY CHECK (octet_length(space_id) = 32),
    kind SMALLINT NOT NULL CHECK (kind IN (0, 1, 2)),
    steward_threshold SMALLINT CHECK (steward_threshold BETWEEN 1 AND 255),
    active_hub_url TEXT,
    governance_head BYTEA CHECK (octet_length(governance_head) = 32),
    current_epoch BIGINT NOT NULL,
    current_seq BIGINT NOT NULL DEFAULT 0 CHECK (current_seq >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE principals (
    principal_id BYTEA PRIMARY KEY CHECK (octet_length(principal_id) = 32),
    kind SMALLINT,
    root_pubkeys BYTEA,
    handle TEXT UNIQUE,
    profile_cbor BYTEA,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE dag_nodes (
    node_id BYTEA PRIMARY KEY CHECK (octet_length(node_id) = 32),
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    author_id BYTEA NOT NULL CHECK (octet_length(author_id) = 32),
    -- All 32 bits of the wire u32, interpreted as a two's-complement INTEGER.
    device_seq INTEGER NOT NULL,
    kind SMALLINT NOT NULL CHECK (kind BETWEEN 0 AND 10),
    target_id BYTEA CHECK (octet_length(target_id) = 32),
    authored_at TIMESTAMPTZ NOT NULL,
    seq BIGINT NOT NULL CHECK (seq > 0),
    client_nonce BYTEA NOT NULL CHECK (octet_length(client_nonce) = 16),
    envelope_cbor BYTEA NOT NULL,
    payload_cbor BYTEA,
    payload_purged BOOLEAN NOT NULL DEFAULT FALSE,
    search_tsv TSVECTOR,
    CHECK ((target_id IS NOT NULL) = (kind IN (2, 3, 4, 9))),
    CHECK (NOT payload_purged OR payload_cbor IS NULL),
    CHECK (payload_cbor IS NOT NULL OR search_tsv IS NULL)
);
CREATE UNIQUE INDEX dag_nodes_idem ON dag_nodes (space_id, author_id, client_nonce);
CREATE UNIQUE INDEX dag_nodes_sync ON dag_nodes (space_id, seq);
CREATE INDEX dag_nodes_annot ON dag_nodes (space_id, target_id) WHERE target_id IS NOT NULL;
CREATE INDEX dag_nodes_search ON dag_nodes USING GIN (search_tsv);

CREATE TABLE dag_edges (
    child_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    parent_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    ord SMALLINT NOT NULL CHECK (ord >= 0),
    PRIMARY KEY (child_id, ord),
    UNIQUE (child_id, parent_id)
);
CREATE INDEX dag_edges_reverse ON dag_edges (parent_id, child_id);

CREATE TABLE topics (
    topic_id UUID PRIMARY KEY,
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    slug TEXT COLLATE "C" NOT NULL,
    default_lens TEXT NOT NULL,
    original_origin BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (space_id, slug) DEFERRABLE INITIALLY IMMEDIATE
);
CREATE TABLE topic_origins (
    topic_id UUID NOT NULL REFERENCES topics (topic_id) ON DELETE CASCADE,
    node_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    PRIMARY KEY (topic_id, node_id)
);
CREATE TABLE topic_leaves (
    topic_id UUID NOT NULL REFERENCES topics (topic_id) ON DELETE CASCADE,
    node_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    PRIMARY KEY (topic_id, node_id)
);
CREATE TABLE merge_homes (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    node_id BYTEA NOT NULL,
    continued_parent BYTEA NOT NULL,
    PRIMARY KEY (space_id, node_id),
    FOREIGN KEY (node_id, continued_parent) REFERENCES dag_edges (child_id, parent_id)
);
CREATE TABLE move_ledger (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    run_root BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    -- Historical topic IDs can survive deletion of a carved topic.
    from_topic UUID NOT NULL,
    to_topic UUID NOT NULL,
    from_seat BYTEA REFERENCES dag_nodes (node_id),
    to_seat BYTEA REFERENCES dag_nodes (node_id),
    node_ids BYTEA[] NOT NULL,
    actor_id BYTEA NOT NULL CHECK (octet_length(actor_id) = 32),
    moved_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (space_id, run_root)
);

CREATE TABLE space_events (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    seq BIGINT NOT NULL CHECK (seq > 0),
    event_kind SMALLINT NOT NULL CHECK (event_kind BETWEEN 0 AND 3),
    naming_op_id BYTEA CHECK (octet_length(naming_op_id) = 32),
    payload_cbor BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq),
    CHECK ((event_kind = 1) = (naming_op_id IS NOT NULL)),
    -- MLS events point to their ciphertext table rows by (space_id, seq).
    CHECK (event_kind NOT IN (2, 3) OR payload_cbor = '\xf6'::bytea)
);
CREATE UNIQUE INDEX space_events_naming_idem ON space_events (space_id, naming_op_id)
    WHERE naming_op_id IS NOT NULL;

CREATE TABLE mls_messages (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    seq BIGINT NOT NULL CHECK (seq > 0),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    topic_id UUID,
    submitter_device BYTEA NOT NULL CHECK (octet_length(submitter_device) > 0),
    envelope_nonce BYTEA NOT NULL CHECK (octet_length(envelope_nonce) > 0),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) > 0),
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq)
);
CREATE UNIQUE INDEX mls_messages_idem ON mls_messages (space_id, submitter_device, envelope_nonce);

-- Delivery Service storage only. The service owns KeyPackage issuance and routing.
CREATE TABLE mls_key_packages (
    package_ref BYTEA PRIMARY KEY,
    device_id BYTEA NOT NULL,
    key_package BYTEA NOT NULL,
    last_resort BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX mls_key_packages_device ON mls_key_packages (device_id, created_at);

CREATE TABLE mls_commits (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    seq BIGINT NOT NULL CHECK (seq > 0),
    epoch BIGINT NOT NULL CHECK (epoch > 0),
    commit_bytes BYTEA NOT NULL CHECK (octet_length(commit_bytes) > 0),
    welcome_bytes BYTEA,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (space_id, seq),
    UNIQUE (space_id, epoch)
);

CREATE TABLE blobs (
    blob_hash BYTEA PRIMARY KEY CHECK (octet_length(blob_hash) = 32),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    mime_type TEXT,
    encrypted BOOLEAN NOT NULL,
    thumbhash BYTEA,
    storage_key TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- r[impl req-cry-06]
    CONSTRAINT blobs_encrypted_no_metadata
        CHECK (NOT encrypted OR (thumbhash IS NULL AND mime_type IS NULL)),
    CHECK (NOT encrypted OR storage_key = encode(blob_hash, 'hex'))
);
CREATE TABLE blob_refs (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    blob_hash BYTEA NOT NULL REFERENCES blobs (blob_hash),
    node_id BYTEA NOT NULL CHECK (octet_length(node_id) = 32),
    PRIMARY KEY (space_id, blob_hash, node_id)
);
CREATE INDEX blob_refs_gc ON blob_refs (blob_hash);

-- Keep plaintext-bearing tables and ciphertext tables disjoint even if a
-- future store writer forgets its visibility check. Space visibility is fixed
-- for this schema: migration between security modes is not an in-place toggle.
CREATE FUNCTION hub_check_space_kind() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    private_space BOOLEAN;
    private_record BOOLEAN;
BEGIN
    SELECT kind = 0 INTO STRICT private_space FROM spaces WHERE space_id = NEW.space_id;
    IF TG_ARGV[0] = 'event' THEN
        private_record := NEW.event_kind IN (2, 3);
    ELSIF TG_ARGV[0] = 'blob' THEN
        SELECT encrypted INTO STRICT private_record FROM blobs WHERE blob_hash = NEW.blob_hash;
    ELSE
        private_record := TG_ARGV[0] = 'private';
    END IF;
    IF private_space <> private_record THEN
        RAISE EXCEPTION 'record not allowed for space visibility'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'hub_space_storage_kind';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER dag_nodes_space_kind BEFORE INSERT OR UPDATE OF space_id ON dag_nodes
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('signed');
CREATE TRIGGER topics_space_kind BEFORE INSERT OR UPDATE OF space_id ON topics
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('signed');
CREATE TRIGGER merge_homes_space_kind BEFORE INSERT OR UPDATE OF space_id ON merge_homes
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('signed');
CREATE TRIGGER move_ledger_space_kind BEFORE INSERT OR UPDATE OF space_id ON move_ledger
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('signed');
CREATE TRIGGER mls_messages_space_kind BEFORE INSERT OR UPDATE OF space_id ON mls_messages
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('private');
CREATE TRIGGER mls_commits_space_kind BEFORE INSERT OR UPDATE OF space_id ON mls_commits
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('private');
CREATE TRIGGER space_events_space_kind BEFORE INSERT OR UPDATE OF space_id, event_kind ON space_events
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('event');
CREATE TRIGGER blob_refs_space_kind BEFORE INSERT OR UPDATE OF space_id, blob_hash ON blob_refs
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('blob');

CREATE FUNCTION hub_reject_security_mode_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'storage security mode cannot change in place' USING ERRCODE = 'check_violation';
END;
$$;
CREATE TRIGGER spaces_immutable_kind BEFORE UPDATE OF kind ON spaces
    FOR EACH ROW WHEN (OLD.kind IS DISTINCT FROM NEW.kind)
    EXECUTE FUNCTION hub_reject_security_mode_change();
CREATE TRIGGER blobs_immutable_encryption BEFORE UPDATE OF encrypted ON blobs
    FOR EACH ROW WHEN (OLD.encrypted IS DISTINCT FROM NEW.encrypted)
    EXECUTE FUNCTION hub_reject_security_mode_change();
