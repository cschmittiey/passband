-- SPDX-License-Identifier: AGPL-3.0-only
-- RFC 002 §3.1: issuance consumes a one-use package, not its identity.
-- Existing unscoped rows (no previous publisher) are not eligible to fetch.
ALTER TABLE mls_key_packages
    ADD COLUMN space_id BYTEA REFERENCES spaces (space_id),
    ADD COLUMN expires_at TIMESTAMPTZ,
    ALTER COLUMN key_package DROP NOT NULL,
    ADD CONSTRAINT mls_key_packages_scoped_shape CHECK (
        space_id IS NULL OR (
            octet_length(package_ref) = 32 AND octet_length(device_id) = 36
            AND expires_at IS NOT NULL
            AND (key_package IS NULL OR octet_length(key_package) > 0)
            AND (NOT last_resort OR key_package IS NOT NULL)
        )
    );

CREATE INDEX mls_key_packages_available
    ON mls_key_packages (space_id, device_id, last_resort, created_at, package_ref)
    WHERE key_package IS NOT NULL;

CREATE TRIGGER mls_key_packages_space_kind BEFORE INSERT OR UPDATE OF space_id ON mls_key_packages
    FOR EACH ROW WHEN (NEW.space_id IS NOT NULL) EXECUTE FUNCTION hub_check_space_kind('private');

-- RFC 002 §3.2 sealed bundles are not permanent attachment references.
-- The object key is history/<hex(blob_hash)>, in a disjoint CAS namespace.
CREATE TABLE mls_history_blobs (
    blob_hash BYTEA PRIMARY KEY CHECK (octet_length(blob_hash) = 32),
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    size_bytes BIGINT NOT NULL CHECK (size_bytes >= 0),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX mls_history_expiry ON mls_history_blobs (expires_at, blob_hash);
CREATE TRIGGER mls_history_space_kind BEFORE INSERT OR UPDATE OF space_id ON mls_history_blobs
    FOR EACH ROW EXECUTE FUNCTION hub_check_space_kind('private');