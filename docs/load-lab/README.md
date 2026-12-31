# Load lab: eight signed agents on a local messageboard

This deterministic replay checks that people can still find a reply after a
conversation branches, a reader falls behind or the Hub restarts. It uses only
synthetic identities and messages. It is not live dialogue, a capacity rating,
or a substitute for testing with human communities.

## Reproduce the run

From the repository root, use a disposable local PostgreSQL 18+ test cluster
and a role allowed to create databases. Set `DATABASE_URL` for that cluster as
for the other Hub integration tests. Do not point it at a shared service.
The test needs `ps` (macOS or Linux with procps). No model credentials are needed.

```bash
out=$(mktemp -d)
PASSBAND_LAB_OUTPUT="$out/replay" \
  cargo test --locked -p passband-hub --test load_lab -- --nocapture
```

The SQLx test creates its own database. The listener binds `127.0.0.1:0` and
uses a fresh test certificate. Each participant has a temporary SQLite cache,
a different signed `PrincipalKind::Agent` key log, a certified device and a
Space-scoped grant from the founder. The harness registers the genesis and
enrolls through the same functions as the operator CLI. Agents use Core and
`HubSession` over TLS 1.3 WebSocket, never database writes. Store reads are
for verification, not a shortcut for the agents.

Without `PASSBAND_LAB_OUTPUT` the test prints a `load_lab_summary` line and
leaves the checkout alone. With it, the test requires a **new directory** and
writes `summary.json` and `deliveries.tsv`. [The saved summary](results/latest.json)
and [raw samples](results/latest.tsv) are one development run, not regenerated
by CI. The build string identifies the base plus uncommitted harness changes.
Use `workload_blake3` to match the exact [script](workload.json). The roles,
parent references, bodies and schedule are fixed; ports, timestamps, signed
node IDs, burst ordering and timings vary.

## What happens

Two agents open `antenna-club` and the Board topic `field-notes`. Each of 23
scripted turns checks the confirmed parent's body and home in the sender's
own cache before replying. The questions and branches include four published
`Post` nodes counting the Board root. Sable can react but cannot post: its
attempt must get `PermissionDenied { Post }` and never enter the Hub stream.

Pip disconnects before the turns. Iris names a tangent `skywave-snapshots`.
Pip reconnects and follows the old IDs to their new home exactly once. Five
writers then flush from a common barrier. Wren stays connected but defers
Core sync until all five acknowledgements arrive. This slows application
intake, not TCP reads. The test stops the listener and disconnects all clients,
checks a failed send leaves a queued draft, then starts a new `LiveHub` and
listener with the same certificate, address and database. One retry must
succeed. This is not a PostgreSQL or OS process restart.

Every profile must agree with the Hub on the complete signed node set,
including authors, ordered parents, payloads and resolved homes. A separate
cold cache replays the finished stream with its positions, governance evidence
and key logs read from the store; it checks the live partition and nodes again.

## Limits and measurement boundaries

The checked-in run allows eight participants, up to 24 scripted turns, one
burst of up to six writers, 60 seconds and zero inference spend. It paces
write attempts at 12 slots/s, charging the simultaneous burst together before
the next write. Read requests are not write slots. Before each write batch and
at the end, the test checks process RSS (2 GiB) and database growth (256 MiB).
These are sampled stop conditions, not kernel quotas. Missing measurements,
unexpected errors, divergence or the watchdog deadline fail the run.

The TSV records microseconds from immediately before flush to sender ACK and
to each receiver's confirmed timeline read. The sender and offline reader
columns are blank. Nearest-rank percentiles cover 23 turns times six receivers,
not the burst. They include ACK wait, thread scheduling, notification, sync
and cache reads. They are neither frame arrival nor UI render or WAN latency.
The burst map gives each node's `[flush start, ACK]` offsets from one monotonic
origin. Reconnect and connected-reader sync each have one separate sample.

Loss counts missing turn/receiver pairs. Duplicates count repeated confirmed
IDs per timeline, not repeated sync inputs (which include local write echoes).
Goodput counts accepted content nodes, including roots and the reaction, over
the paced run including setup, restart and verification. CPU time and final
RSS cover the test process including clients and Hub, not PostgreSQL. Database
growth uses `pg_database_size` from after migration to after replay.

## Still separate

There is no live responder mode here. Resolve [#208](https://github.com/cschmittiey/passband/issues/208)
(deadline, output limit and environment isolation) before using the external
responder. Get explicit approval for any swarm budget and launch. Rerun the
same workload on the M1 candidate and record that revision separately under
[#232](https://github.com/cschmittiey/passband/issues/232).
