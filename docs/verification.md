# Verification

Which checker to aim at which kind of bug, and where it runs so that it costs no runner slot.
Formal tools pay for themselves in a Rust workspace only when they are aimed narrowly: one design,
one lock-free protocol, one piece of arithmetic on untrusted input. Aimed at a whole crate, they
either don't finish or need a proof project nobody maintains.

## The ladder

| Tool | Aim it at | Example here | Pull requests | Nightly |
| --- | --- | --- | --- | --- |
| Unit, property and model tests (tear) | every parser, codec and state machine | `props`/`model` modules ([development.md](development.md#property-and-model-tests)) | every Rust change, fixed seed | 50,000 cases, random seed |
| Fuzzing (`cargo fuzz`) | parsers of network input | `fuzz/` ([fuzzing.md](fuzzing.md)) | 30 s per target, when a fuzzed parser changes | 10 min per target <!-- strip:fuzz --> |
| TLA+ (TLC) | a design with several actors and crash exits, before its code | [`JobLease.tla`](verification/JobLease.tla): a job queue's claim, rescue and finish; [`StreamingCarry.tla`](verification/StreamingCarry.tla): a streaming scanner's chunk carry | safety config, when a spec changes | every config, liveness included |
| loom | a lock-free protocol's atomic steps, in one dependency-free module | `erk_core::quota`: a load generator's request budget | when that module changes | every loom test |

Climb only as far as the bug needs. Tests and fuzzing cover what can be run; TLC covers a design
that has no code yet; loom covers interleavings no test run will hit; Kani covers every value of a
few bytes where a test samples some.

### Measured elsewhere

The table that set this placement comes from a spike in another project, kaeawc/simee (#2792,
#2793 and a comment on #2285), on 2026-12-08, on an Apple M3 Max. These are that project's
results, not this repository's (their timings are in those issues):

| Tool | Target | Result |
| --- | --- | --- |
| TLA+ (TLC 1.8.0) | a lease/lock/release design, before its code existed | 2 design gaps found, 1 rule shown load-bearing |
| loom 0.7 | a shared-memory seqlock, its exact orderings | passes; both removed-fence regressions caught |
| Kani 0.68 | a targeted harness on a header decoder's arithmetic | a real u64 overflow found |
| Kani | a whole-decoder harness (32 symbolic bytes, `String` errors, `format!`) | did not finish |

Time the examples here and put the result in [benchmarks.md](benchmarks.md).

## Placement

No check gets a per-PR job of its own. Each is a step inside a job that already runs, gated on the
paths it checks (`scripts/ci/verdict.sh` plans `tla` and `loom` beside `rust`, and `kani` prints
the harness crates), and the
slow configurations run in the nightly `Properties` workflow's `formal` job:

| Check | Step in | Runs on a PR when | Pushes to main | Nightly (`properties.yml`) |
| --- | --- | --- | --- | --- |
| TLC, `<Spec>.cfg` | `ci.yml` `static` | `docs/verification/`, `scripts/verify.sh`, `ci.yml` or the tool pins change | yes | every `*.cfg` |
| loom | `ci.yml` `cross` | a file with `cfg(loom)` tests, its crate's manifest, the lockfile, `scripts/verify.sh` or `ci.yml` changes | yes | yes |
| Kani | `ci.yml` `lint` | never | a source file of a crate with `cfg(kani)` harnesses changes: that crate's harnesses | every harness |

The same commands run locally. A missing tool prints what was skipped (CI passes `--require`):

```bash
scripts/verify.sh tla                # TLC on each <Spec>.cfg (needs java; fetches the pinned jar)
scripts/verify.sh tla-all            # every config, liveness included
scripts/verify.sh loom               # each crate's loom_tests, under --cfg loom
scripts/verify.sh kani [crate...]    # Kani harnesses (default: every crate with one)
git diff --name-only --no-renames origin/main... | scripts/ci/verdict.sh plan --paths - --check rust --check tla --check loom   # which of them it touches
```

There is no pre-push hook in this repository yet; run the line for what you changed.

## TLA+: designs before code

A design with several actors that can crash, retry or time out has interleavings no test run
covers. Write a small spec of the design before the code, let TLC check every interleaving of a
small model in seconds, and settle the design while it is
still cheap to change.

[`docs/verification/JobLease.tla`](verification/JobLease.tla) models a job queue (the template's; erk has none): one job row,
competing workers that claim it (`fetch`), finish it (`complete`, `fail`, `snooze`) or crash, and
the rescuer that makes a running row available again. It models the code as it is; time is left
out, because without a heartbeat a live worker can always be slower than `rescue_after`. The specs
sit under `docs/` because they are design documents: a spec change runs TLC and none of the Rust
jobs.

| Config | Checks | Runs |
| --- | --- | --- |
| [`JobLease.cfg`](verification/JobLease.cfg) | a runnable row has an attempt left, a running row was claimed, `completed` and `discarded` are final | PRs |
| [`JobLease.liveness.cfg`](verification/JobLease.liveness.cfg) | every job finishes when handlers complete or fail (one that snoozes forever may) | nightly |
| [`JobLease.fenced.cfg`](verification/JobLease.fenced.cfg) | the fix for the known gap below | nightly |
| [`StreamingCarry.cfg`](verification/StreamingCarry.cfg) | no plain emitted byte is inside the secret (any placement, length and chunking), Finish detects and redacts it, scan before emit; no deadlock | PRs |

Conventions: `<Spec>.cfg` is the safety config PRs run and stays at seconds; `<Spec>.<name>.cfg`
runs nightly. Bound an unbounded model with a `CONSTRAINT`, and spell out the final state (`Quiet`
in `JobLease.tla`) so that TLC's deadlock check still flags any other stuck state. Check that a
property has teeth: drop the fairness it relies on, or the guard it protects, and watch it fail
(without `WF_vars(Rescue)`, a crashed worker's job never finishes).

TLC is pinned to the 1.7.4 release (`ci/tools.txt`, checksum in `ci/tools.sha256`): the TLA+
project's `v1.8.0` download is a pre-release rebuilt every day, so it can't be checksummed.

[tlala](https://github.com/tinkworks/tlala), a TLA+ checker that needs no Java, checks each config right after TLC in the
same step, from its pinned release. TLC decides: another exit status, another number of distinct states or a spec that
tlala refuses is a warning on the run, and the check still passes or fails as TLC does.

### The known gap

`complete`, `fail` and `snooze` update a row `WHERE id = $1 AND state = 'running'`. After a
rescue and a new claim, the row is running again, so a worker still holding the old run decides
the new one. TLC finds it in four steps: worker A claims the job, the rescuer makes it available,
worker B claims it, and A's `complete` marks it completed while B still runs it. A stale `fail`
can discard B's run or make the job available beside it, and a stale `snooze` refunds B's attempt.

`OnlyTheCurrentRunDecides` states the rule; uncomment it in `JobLease.cfg` to see the trace.
`JobLease.fenced.cfg` checks the fix before it is written: with the guard also matching the attempt
the worker was handed (`Fence = "attempt"`, `AND attempt = $2`), TLC finds no stale outcome in its
model (three workers, up to ten claims), though `snooze` makes attempt numbers repeat; no new
column would be needed. The template's queue did not have that fence; the spec records the gap rather than
failing a check on it.

### Streaming carry

[`docs/verification/StreamingCarry.tla`](verification/StreamingCarry.tla) models the streaming
scanner's chunk carry (#20, before the Rust implementation in #13 and #14): a secret of length
`1..MaxSecret` placed at any start in a stream of `N` abstract byte positions, delivered in chunks
of `1..MaxChunk` with every chunk boundary reachable. The scanner keeps an unflushed buffer of
arrived bytes (`emitted..fed-1`), scans it after each chunk and detects the secret only when its
whole interval is in that buffer, emits a prefix only while keeping `Carry` bytes, and on `Finish`
scans the final buffer and flushes the rest.

The safety config checks `TypeOK`, `OutputPositions`, `NoPlainSecretByte` (no plain emitted byte is
a secret position, for every placement and chunking), `ScannedBeforeEmit`,
`FinishedDetectsSecret` and `FinishedRedactsSecret` (after `Finish`, every secret byte is a redacted
placeholder), with TLC's deadlock check flagging any stuck state. Bounds: `N` is 5,
`MaxSecret` is 3, `MaxChunk` is 4, `Carry` is 2 (`MaxSecret - 1`). Keeping `MaxSecret - 1` unflushed
bytes is enough because an incomplete secret (end past `fed`) of length at most `MaxSecret` starts
at least `fed - MaxSecret + 1`, after every flushable position.

Real detectors have their own maximum single-pass match spans: context `MAX_QUOTED` 64 KiB,
formats `KEY_BODY_LIMIT` 64 KiB, known secrets `MAX_SECRET_LEN` 4096 bytes
([known-secrets.md](known-secrets.md)), plus whatever overlap a detector needs; that gives
`MAX_DETECTOR_SPAN` = 65,792 bytes. Fixed-point redaction can merge overlapping hits and map a
later-pass hit back over earlier placeholders, widening a finding past one detector's span; a
merged finding may join two maximum detector spans across a known-secret bridge, so
`MAX_MATCH_SPAN` = `2 * MAX_DETECTOR_SPAN + MAX_SECRET_LEN` = 135,680 bytes. `Scanner::scan` caps
merged findings at `MAX_MATCH_SPAN`: a wider merge or fixed-point widening fails closed with
`ScanError::MergedFindingTooLarge` and no output, not a partially widened report, and the stream
maps that to `ScanError::StreamCarryExceeded`. The Rust implementation is
`crates/erk-scan/src/stream.rs` (`Scanner::stream`, `StreamScanner`, `STREAM_CARRY_BYTES` = 768
KiB): it keeps a 64 KiB lookbehind lead and a trailing span plus lookahead margin, scans the
window with the whole-input fixed point and emits only at a finding boundary. Compile-time
assertions in `stream.rs` keep `MAX_DETECTOR_SPAN <= MAX_MATCH_SPAN <= WINDOW_TRAIL_BYTES <=
STREAM_CARRY_BYTES` and leave room to emit after the lead and trail. The span-proof tests in
`crates/erk-scan/src/stream/span.rs` cover every built-in detector kind with maximum-length
fixtures: every provider format at its longest body, a JWT with 4096-byte parts, a private key
block with a 64 KiB body and 40-byte label, both GitLab PAT shapes, every context kind at the
`MAX_QUOTED` boundary (and over-cap values are no hit), entropy tokens at 512 bytes and base64 PEM
near 64 KiB, and the known matcher at 16 and 4096 bytes. They also construct nested fixed-point
overlaps (two max secrets merge to 130,021 bytes; a known-secret bridge joins two 65,535-byte
context values to 131,080 bytes; three or up to `MAX_PASSES` overlapping siblings would exceed the
bound and fail closed): every finding in a successful scan is no wider than `MAX_MATCH_SPAN` and
`STREAM_CARRY_BYTES`, and nested streams split across chunks either equal the whole-input output
or fail closed with `StreamCarryExceeded` and no emitted bytes. A custom detector must keep its
hits and context within `MAX_MATCH_SPAN` and the carry or a full window fails closed with
`StreamCarryExceeded`. This model proves the carry protocol independently of those detector
details.

Teeth check: with `Carry = 1` (below `MaxSecret - 1`), TLC finds the bug immediately: a secret at
positions 0..2 and a first chunk of 2 lets `Emit` flush position 0 as plain while the secret is
incomplete. That deliberately failing config is not checked in (it would break `tla-all` and the
nightly glob); reproduce it locally with:

```bash
sed 's/^    Carry = 2$/    Carry = 1/' docs/verification/StreamingCarry.cfg > target/StreamingCarry.toosmall.cfg
jar=$(ls target/tools/tla2tools-*.jar | head -1)
java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -config target/StreamingCarry.toosmall.cfg docs/verification/StreamingCarry.tla
```

TLC reports `Invariant NoPlainSecretByte is violated`. `docs/verification/*` already maps to `tla`
in `ci-verdict.toml`, so the spec needs no extra path rule.

## loom: lock-free protocols

Code that shares state through atomics, not a lock or a channel, is correct only under every
interleaving and every reordering the memory model allows. loom runs a test under each of them.

The pattern avoids a workspace-wide shim:

- The protocol's few atomic steps live in one module with no other dependencies, in a crate with
  few dependencies. `erk_core::quota` holds a load generator's request budget: a stop flag and a ticket
  counter that hands out exactly `--requests` tickets across all workers.
- The module takes its atomics from `loom` under `cfg(all(loom, test))` and from `std` otherwise.
  loom is a `[target.'cfg(loom)'.dev-dependencies]` entry, so ordinary builds never compile it.
- Its tests sit in a `loom_tests` module under `#[cfg(all(test, loom))]`.
  `RUSTFLAGS="--cfg loom"` changes every unit's flags, so it rebuilds the whole dependency tree of
  the crate under test (`scripts/verify.sh loom` uses `target/loom`, so the main build is kept):
  in `erk-core` that is serde, base64 and loom's own tree.

`quota`'s loom tests check that workers share exactly the budget and that a stop racing them never
overspends. `a_check_then_act_quota_is_caught` runs loom on the broken version, a load and a store
in place of `fetch_add`, and expects the failure: proof that the model would catch that regression.

`cargo deny` does not see loom's dependencies: `cfg(loom)` is no target's cfg, so the policy's
target list prunes them. Its Windows-only subtree (`generator`) would bring a second `windows-link`;
loom only ever runs on Linux here.

## Kani: arithmetic on untrusted input

Sizes, offsets and values from the network, files or the CLI go through checked math
(AGENTS.md). Kani proves, for every value of the bytes under test, that the math neither overflows
nor refuses valid input. The harness rule: build a valid input, or call the small function that
does the arithmetic, and make only the fields under test symbolic. Never push a whole symbolic
buffer through a parser and its UTF-8 checks, allocations and `format!` paths: it does not finish.
Here, a harness with just two symbolic bytes inside a four-byte host, run through
`percent_decode`, did not finish here: the solver ran out of memory.


`cfg(kani)` and `cfg(loom)` are declared in the workspace's `unexpected_cfgs` check, so clippy
stays clean.

Install Kani at the pinned version; `cargo kani setup` downloads its own nightly toolchain and
solver bundle:

```bash
cargo install --locked "kani-verifier@$(scripts/ci/tools.sh version kani-verifier)" && cargo kani setup
```

## Not worth it here

- **Lean 4**: not adopted (owner decision on #21, 2026-12-15). A separate proof project in another
  language would not sit maintained beside the code; the core properties are covered by tear
  properties, fuzz targets, the TLA+ streaming-carry model and the unit/property tests, and no
  Lean toolchain or CI job is added. Revisit only if the owner asks.
- **Verus, Creusot, Prusti**: each needs its own toolchain or accepts only a subset of Rust, and
  Prusti has gone stale.
- **Miri where the `unsafe` is FFI or mmap**: it can't execute foreign calls. Miri stays on the
  boundary crates whose `unsafe` it can run ([unsafe-boundaries.md](unsafe-boundaries.md)).
