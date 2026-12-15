# Bug log

Bug-hunting sessions run the workspace's tear properties and model tests for a stated time each
release and record what they find here. The log is honest about the search: every session records
the seeds run and the cases exercised, including a session that finds nothing. Each bug found gets
its fix and a named regression test beside the fix.

## Datasheet

- **Engine:** `tear-pbt`, the Tear property and model engine, a workspace dev-dependency pinned in
  `Cargo.toml` (`docs/development.md#property-and-model-tests`). There is no `tear` binary to run;
  the session runs the `props`/`model` test modules through `cargo test`. Fuzzing and the formal
  checks are separate (`docs/verification.md`).
- **Stated time:** five minutes (300 seconds) per release. `SECONDS=300` is the default of
  `scripts/bughunt.sh`; a longer session overrides it, for example `SECONDS=900 make bughunt`.
- **Session protocol:** each iteration draws a fresh 64-bit `PBT_SEED` from `/dev/urandom` and runs
  one `cargo test --workspace --lib -- props model` at `PBT_MAX_RUNS` (default 50,000) cases per
  property. The next iteration starts only after the previous one finishes and only while less than
  the stated time has elapsed, so a session ends just after the stated time, never mid-seed. A
  failure stops the session immediately with a non-zero exit, prints the seed, the replay line and
  the full cargo output; failed seeds are never retried. `PBT_REPLAY` is cleared so a stray replay
  token cannot turn a session into single-case replays.
- **Command:** `SECONDS=300 scripts/bughunt.sh` (equivalently `make bughunt`). Options through the
  environment: `SECONDS` (session time; default 300), `PBT_MAX_RUNS` (cases per property per seed;
  default 50000), `PBT_FAILURE_DIR` (default `.tear-failures/`; `none` disables saving).
- **Replay:** a failure prints a `PBT_REPLAY=tpbt2_...` token. Replay it with the printed command,
  for example:

  ```bash
  PBT_REPLAY=tpbt2_... cargo test -p erk-core circuitbreaker::tests::model
  ```

  `PBT_SEED=<seed> cargo test --workspace --lib -- props model` reruns a whole seed.
- **Failure store:** tear saves local failures in `.tear-failures/` at the repository root (ignored
  by git) and replays them first on the next run. `PBT_FAILURE_DIR=none` disables saving.
- **Machine:** Apple M3 Max (arm64, 16 cores), macOS 26.6.2, Darwin 25.6.0; rustc 1.100.1, cargo
  1.100.1; GNU bash 5.3.20 (the script is also checked under macOS `/bin/bash` 3.2).

## How to run

```bash
cargo test --workspace --lib --no-run     # warm the test build on a cold checkout
SECONDS=300 scripts/bughunt.sh            # the release session (or: make bughunt)
SECONDS=900 make bughunt                  # a longer session
```

The script prints one line per seed (tests and cases run) and a summary with every seed, the
number of iterations and the estimated cases (`tests run x PBT_MAX_RUNS`). It writes a temporary
log outside the checkout, removed on exit, and nothing else except tear's failure store.

## Bugs found

| Date | Session | Bug | Fix | Regression test |
| --- | --- | --- | --- | --- |

No bugs found yet.

## Sessions

### 2026-12-15 — first session

- **Command:** `SECONDS=300 scripts/bughunt.sh` (on branch `work/22-bug-hunting` at `b14872a`,
  after `cargo test --workspace --lib --no-run` warmed the build).
- **Stated time:** 300 s. **Elapsed:** 326 s (seven complete seeds; the last seed started at 279 s
  and finished after the stated time, as the protocol allows).
- **Iterations:** 7. **Tests run:** 29 per seed, 203 test invocations total.
- **Property cases:** 10,150,000 (estimate: 29 tests x 50,000 `PBT_MAX_RUNS` x 7 seeds).
- **Seeds:**
  `4184281633283344904`, `954603924784242175`, `13314163053250238146`,
  `18093041456845500163`, `8336550946428670304`, `14220103337615104440`,
  `924208681631617204`.
- **Result:** exit 0, no failures; no `.tear-failures/` entries written. Each seed took 46-48 s.
