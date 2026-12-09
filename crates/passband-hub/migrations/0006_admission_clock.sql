-- SPDX-License-Identifier: AGPL-3.0-only
-- The exact Hub clock a governance verdict ran on (RFC 005 §4, REQ-AGT-07/08).
--
-- `created_at` is PostgreSQL's transaction-start `now()`, which is *not* the
-- millisecond the live verdict was judged at: the Hub reads `clock_ms()` before
-- it opens the locked transaction, so the two clocks differ by the time it takes
-- to acquire the Space lock, and the database's clock need not agree with the
-- Hub host's. Replay used to judge every event at that rounded-down, possibly
-- later timestamp, so an event that was legal when the Hub admitted it (a
-- proposal arriving one millisecond before its author's grant expired) could
-- fail to re-admit and turn the Hub's own log into `InvalidRow` — poisoning
-- every later governance write, because each one rebuilds authority first.
--
-- `admitted_at_ms` is that verdict clock, written by the governance paths that
-- hold the Space lock while they decide and append. Replay judges an event at
-- this value when it is present and only falls back to `created_at` for rows
-- that predate this migration or were written by a path with no verdict to
-- record (a seed, an MLS append). NULL means "no verdict took this row".
ALTER TABLE space_events
    ADD COLUMN admitted_at_ms BIGINT;

ALTER TABLE space_events
    ADD CONSTRAINT space_events_admitted_at_ms_span
        CHECK (admitted_at_ms IS NULL OR admitted_at_ms >= 0);
