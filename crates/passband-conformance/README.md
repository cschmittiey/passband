# `passband-conformance`

The project oracle (RFC 007 §4). Every invariant the RFCs demand is checked here
against the real crates, so a green run is a claim about **behaviour**, not about
intent.

```
crates/passband-conformance
├── src/lib.rs          invariant checks shared by callers and tests
└── tests/dag_sweep.rs  the DAG naming invariant sweep (REQ-DAG-05) — lands with M1-03
```

> **Status:** the sweep harness is being built under M1-03 (#3); `tests/dag_sweep.rs`
> is not on `main` yet, so `PASSBAND_SWEEP_DEPTH` currently selects nothing. The
> CI wiring and the commands below are in place and correct, and start doing work
> the moment that file lands.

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

Refusals are legitimate outcomes. The sweep asserts *invariants*, not that every
op succeeds — but a refused op must not mutate state.

"Exhaustive" means exhaustive over a **bounded parameter domain** the harness
documents (maximum graph size, candidate `tops` sets, destination topics, a small
slug alphabet). Anything larger is sampled with a seeded RNG, so every failure
replays.

## Running it

These are the exact commands CI runs. Copy them verbatim.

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
| `PASSBAND_SWEEP_SEED` | derived per sequence | RNG seed for sampled sequences. Pin it to replay a failure deterministically. |
| `PASSBAND_CHECK_ALL_SWEEP` | `0` | Set to `1` to make `./scripts/check-all.sh` run the depth-5 sweep. |

### Replaying a failing sequence

A failing sequence prints the exact op sequence and the seed needed to reproduce
it. Copy the seed from the failure output into `PASSBAND_SWEEP_SEED` and re-run
at the same depth:

```shell
PASSBAND_SWEEP_DEPTH=5 PASSBAND_SWEEP_SEED=<seed from the failure> \
  cargo test -p passband-conformance --test dag_sweep -- --nocapture
```

The same seed and depth always reproduce the same sequence, so a reported
failure is a bug report and a regression test at the same time.

## CI wiring

`.github/workflows/ci.yml` runs the sweep in its own `conformance` job. Depth is
selected from the event so PRs stay fast while nightly gets the wider search:

```yaml
env:
  PASSBAND_SWEEP_DEPTH: ${{ github.event_name == 'schedule' && '6' || '5' }}
```

The job carries an explicit `timeout-minutes` so a runaway sweep fails fast
instead of occupying a runner. The `cargo test` job (`cargo test --workspace`,
which also runs the sweep at depth 5) is bounded for the same reason.

### Measured runtime

Wall time on a 12-core Apple silicon Mac (M3 Pro), Rust 1.97.1, measured on
`main` at `1663cfd`:

| Command | Cold (after `cargo clean`) | Warm |
| --- | --- | --- |
| `cargo test -p passband-conformance` | 3.16s | 2.62s |
| `PASSBAND_SWEEP_DEPTH=5 cargo test -p passband-conformance` | 9.83s (whole workspace) | 0.07s |
| `cargo test --workspace` | 9.83s | 9.79s |

> **These numbers describe the crate as it exists today, not a depth-5 sweep.**
> `tests/dag_sweep.rs` is not on `main` yet, so the depth-5 command currently
> runs only the six unit tests in `src/lib.rs` and finishes in 0.07s — the env
> var is inert until the sweep lands. The depth-5 sweep wall time gets recorded
> here once there is a harness to time; quoting 0.07s as "depth-5 runtime" would
> be measuring an empty test list.

The conformance crate's dependency closure is `passband-proto` + `passband-dag`
only — std-only, no third-party crates — so a cold CI build is small. That is what
the `conformance` job's `timeout-minutes: 10` is sized against: it covers a cold
compile plus the sweep with well over two orders of magnitude of headroom, while
still failing a runaway depth-5 or depth-6 run long before the runner's default
six-hour limit.

> **Revisit when the sweep lands:** depth 6 is not a small increment over depth 5 —
> the same branching factor applied one level deeper can be several times the work.
> The 10-minute budget was chosen against a *cold build of an empty test list*, so
> it is a bound on the build, not a measured bound on depth 6. Once
> `tests/dag_sweep.rs` exists, time both depths and re-tune this number (and split
> the nightly into its own job with a larger budget if depth 6 outstrips it). Until
> then the timeout is deliberately generous rather than tight — it still catches a
> hang, which is the failure mode that matters.

## Scope

The sweep writes only test-local state; it never touches PostgreSQL and never
runs Hub-side code. It is the Layer 2 gate that makes carving safe to ship.
