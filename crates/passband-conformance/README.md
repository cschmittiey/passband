# `passband-conformance`

The project oracle (RFC 007 §4). Every invariant the RFCs demand is checked here
against the real crates, so a green run is a claim about **behaviour**, not about
intent.

```
crates/passband-conformance
├── src/lib.rs            invariant checks shared by callers and tests
├── src/dag_sweep.rs      the sweep engine: op generator + per-step invariant checks
├── tests/dag_sweep.rs    the gate (REQ-DAG-05) + the mutant-resolver proofs
└── tests/ed25519_zip215.rs  shared ZIP 215 vectors against passband-crypto (REQ-CRY-07)
```

## `dag_sweep` — the DAG naming invariant sweep

`dag_sweep` enumerates bounded operation sequences over
`{Post, Name, Move, Rename, Unname}` and applies them to a real
`passband_dag::SpaceState`. After **every single step** it re-checks:

| Requirement | What the sweep asserts after each op |
| --- | --- |
| `REQ-DAG-01` | Exactly one home per reachable node. |
| `REQ-DAG-02` | Every non-origin node owned by `T` has ≥ 1 parent owned by `T`. |
| `REQ-DAG-03` | `T.leaves` equals the exact frontier owned by `T`. |
| `REQ-DAG-04` | Every multi-parent node spanning > 1 topic has a valid `merge_homes` entry pointing at one of its actual parents. |
| `REQ-DAG-06` | `Name`→`Unname` and `Move`→reverse `Move` restore the partition and leave zero stale ledger entries. |
| `REQ-DAG-07` | `Preview(tops)` agrees with `Name(tops)` on both carved node set and refusal code. |
| `REQ-DAG-08` | A refusal leaves state byte-identical. |
| `REQ-DAG-11` | No annotation appears in any topic's `origins`, and every annotation has a home — so it rides its `target`'s topic through `Name`, `Move` and `Unname`. |

Refusals are legitimate outcomes. The sweep asserts *invariants*, not that every
op succeeds — but a refused op must not mutate state.

"Exhaustive" means exhaustive over a **bounded parameter domain** the harness
documents (maximum graph size, candidate `tops` sets, destination topics, a small
slug alphabet). Anything larger is sampled with a seeded RNG, so every failure
replays.

## Running it

CI sets `PASSBAND_SWEEP_DEPTH` in the job env and then runs
`cargo test -p passband-conformance`; these one-liners are the same thing and
are the commands this README's numbers were measured with.

```shell
# Every PR: depth 5.
PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance
```

```shell
# Nightly: depth 6.
PASSBAND_SWEEP_DEPTH=6 cargo test -p passband-conformance
```

Locally, `./scripts/check-all.sh` runs the sweep at depth 5 when you opt in:

```shell
PASSBAND_CHECK_ALL_SWEEP=1 ./scripts/check-all.sh
```

`cargo test --workspace` also pulls the conformance crate in, so the sweep runs
there too — at the **default depth of 5**.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `PASSBAND_SWEEP_DEPTH` | `5` | Op-sequence depth. Every PR uses 5; nightly CI uses 6. |
| `PASSBAND_SWEEP_SEED` | unset → the four gate seeds | Set it to run **one** stream instead of the gate. Pin it to replay a failure deterministically. |
| `PASSBAND_CHECK_ALL_SWEEP` | `0` | Set to `1` to make `./scripts/check-all.sh` run the depth-5 sweep. |

The gate runs four fixed seeds — `0x5eed0001`, `0x5eed0002`, `0x5eed0003`,
`0x5eed0004` — so one lucky stream cannot carry the claim and one unlucky RNG
cannot make CI flaky. Setting `PASSBAND_SWEEP_SEED` replaces that set with the
single seed, which is why it is the replay knob: a failure report names the exact
seed that produced it.

### Replaying a failing sequence

A failing sequence prints the exact op sequence and the seed needed to reproduce
it. Copy the seed from the failure output into `PASSBAND_SWEEP_SEED` and re-run
at the same depth:

```shell
PASSBAND_SWEEP_DEPTH=5 PASSBAND_SWEEP_SEED=<seed from the failure> \
  cargo test -p passband-conformance --test dag_sweep -- --nocapture
```

The same seed and depth always reproduce the same sequence, so a reported
failure is a bug report and a regression test at the same time. A replay is a
single stream, not the gate: `PASSBAND_SWEEP_DEPTH=5 PASSBAND_SWEEP_SEED=2532067340`
ran one stream (`seed 0x96ec480c`, 229 operations) instead of the four gate
seeds, with the other tests still green.

## CI wiring

`.github/workflows/ci.yml` runs the sweep in its own `conformance` job. Depth is
selected from the event so PRs stay fast while nightly gets the wider search:

```yaml
env:
  PASSBAND_SWEEP_DEPTH: ${{ github.event_name == 'schedule' && '6' || '5' }}
```

The job carries an explicit `timeout-minutes: 10` so a runaway sweep fails fast
instead of occupying a runner for the six-hour default. The `cargo test` job
(`cargo test --workspace`, which also runs the sweep at the default depth) has
`timeout-minutes: 20` for the same reason. Neither budget is close to being
needed — see the measurements below — they exist so a *hang* is a fast red
check, not a silent runner-hour.

### Measured runtime

Wall time on a 12-core Apple silicon Mac (M3 Pro), Rust 1.100.1, measured on
`main` @ `31feb73` (sweep landed as `8bad822`, depth-6 harness fix as `71a0a1b`).
`time` is the shell builtin around the whole `cargo` invocation; "test" is the
`tests/dag_sweep.rs` binary's own reported time.

| Command | Cold (`CARGO_TARGET_DIR` empty) | Warm, `real` | Test binary |
| --- | --- | --- | --- |
| `PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance` | 11.39s | 0.51–0.52s | 0.34–0.37s |
| `PASSBAND_SWEEP_DEPTH=6 cargo test -p passband-conformance` | 15.44s | 0.54–0.56s | 0.36–0.43s |
| `cargo test -p passband-conformance` (default = depth 5) | 11.21s | 0.52s | 0.34–0.37s |
| `cargo test --workspace` (sweep included at depth 5) | 159.10s | 97.35s | — |

On a real `ubuntu-latest` runner (PR #87), the same work: `conformance sweep`
compiled in 39.15s and finished the job in 1m01s; `cargo test` compiled in 2m06s
and finished the job in 6m38s. So the runner is ~3.5× this machine on the
conformance compile, and the sweep itself is a rounding error in both CI jobs.

The sweep itself, `-- --nocapture` at depth 5 over the four gate seeds
(`0x5eed0001..=0x5eed0004`): 509/301/461/533 steps, **1804 operations inspected,
0 violations, 25.04/12.50/18.42/24.04 ms** of sweep wall time — 80.0 ms in
total. Depth 6 over the same seeds: 1989/1109/1685/1685 steps, **6468 operations,
0 violations, 113.34/60.10/93.64/92.27 ms** — 359.4 ms in total, i.e. 4.5× depth
5, well inside "well under a second" territory.

So the depth-5 PR gate costs **~0.5s of wall clock warm** and **~11s cold**,
comfortably under the ~60s target. Depth 6 adds 279.4 ms of sweep time over
depth 5 (359.4 ms vs 80.0 ms) — still a fraction of a second, so it shares the
same 10-minute job budget rather than needing a night-specific one.

#### Sizing the `timeout-minutes`

The `conformance` job's bound is dominated by the cold compile, not the sweep.
The crate's *library* closure is tiny — `passband-proto` + `passband-dag` and 8
third-party crates (`blake3`, `minicbor`, `uuid`, `arrayvec`,
`constant_time_eq`, `cfg-if`, `getrandom`, `libc`) — but the test target reaches
`passband-crypto` through a dev-dependency (for the ZIP 215 vectors), which drags
in OpenMLS + RustCrypto: a clean `CARGO_TARGET_DIR` emits **177 `Compiling`
lines for third-party crates (156 distinct, plus per-target and per-version
duplicates) in 11.3s** on 12 M3 Pro cores.

Measured on a real `ubuntu-latest` runner (PR #87, run 47619172176), so this is
not extrapolated:

| Job | Compile | Job total | Budget |
| --- | --- | --- | --- |
| `conformance sweep` | 39.15s | 1m01s | 10 min |
| `cargo test` (whole workspace) | 2m06s | 6m38s | 20 min |

The `conformance` job's 10 minutes is therefore ~10× its real total and ~15× its
compile. It is loose on purpose: it exists to kill a hang (the failure mode that
matters) without being a flaky wall-clock assertion on a slow runner. Depth 6
needs no extra budget — measured at 359.4 ms of sweep time, it is not the
variable; the sweep is under 1% of the job.

The `cargo test` job's 20 minutes is ~3× its real 6m38s. That job is a different
shape — 389 `Compiling` lines (381 third-party, 346 distinct) in 2m06s, then six
minutes of PostgreSQL-backed integration tests — so its budget is proportionally
tighter than the conformance job's and deliberately so: 20 minutes catches a hang
without letting a genuinely broken job sit for the six-hour default.

## Scope

The sweep writes only test-local state; it never touches PostgreSQL and never
runs Hub-side code. It is the Layer 2 gate that makes carving safe to ship.
