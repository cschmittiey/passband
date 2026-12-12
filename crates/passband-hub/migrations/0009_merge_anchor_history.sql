-- The continuing side a multi-parent merge was **admitted** with, kept as
-- history rather than as a projection.
--
-- (Version 0009: `0007`/`0008` belong to PR #144's public-reader work. `sqlx`
-- keys migrations by the integer prefix, so claiming a version another open PR
-- also ships is a version/checksum conflict on any database that applied it,
-- not a merge warning. This change is independent and lands after them.)
--
-- `merge_homes` is Layer 2: it holds exactly the split records the *current*
-- partition needs, and `prune_merge_homes` deletes a row the moment the node's
-- parents are back in one topic (RFC 001 §3.4, `REQ-DAG-04`). That is right for
-- a live read — a stale anchor is a lie about where a node sits — but it makes
-- `merge_homes` unusable as replay input. A later carve or unname can remove an
-- anchor that the node's *own* earlier stream position still needs, so a rebuild
-- from the stream reads no anchor at that `seq`, defers the merge, and then skips
-- the dependent carve that follows it (#131).
--
-- A multi-parent merge's continuing side is a client choice no signature carries
-- (the reason `Frame` has no field for it, #69), so it cannot be recovered from
-- the stream either: it has to be recorded when it is admitted. This table is
-- that record — append-only, one row per node, never pruned.
--
-- `continued_parent` is deliberately not a foreign key to `dag_edges`: the edge
-- is the admission evidence and is checked by the writer, but a replay only needs
-- to know which parent the merge continued through, and tying this row to the
-- live edge set would reintroduce the very projection dependence it exists to
-- avoid.
CREATE TABLE dag_node_merge_anchors (
    space_id BYTEA NOT NULL REFERENCES spaces (space_id),
    node_id BYTEA NOT NULL REFERENCES dag_nodes (node_id),
    continued_parent BYTEA NOT NULL,
    PRIMARY KEY (space_id, node_id)
);

-- Only backfill when no later naming event could have created or changed
-- the split. A current projection alone is not evidence of admission; older
-- ambiguous or pruned placements cannot be recovered from signed nodes (#69).
INSERT INTO dag_node_merge_anchors (space_id, node_id, continued_parent)
SELECT m.space_id, m.node_id, m.continued_parent
FROM merge_homes m JOIN dag_nodes n USING (space_id, node_id)
WHERE NOT EXISTS (
    SELECT 1 FROM space_events e
    WHERE e.space_id = m.space_id AND e.event_kind = 1 AND e.seq > n.seq
);
