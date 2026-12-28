# erk

Finds and removes secrets from text before it leaves your machine: transcripts, diffs, logs.

A library and a CLI. waaagh (the agent orchestrator) and mek's clients and server link it. It must
work on a stream. Status: the scanner, redaction, CLI, known-secret matching, streaming, hook,
transcript/diff/log modes, eval corpus, property/fuzz/TLA+ verification and benchmarks are
implemented; waaagh/mek integrations (#30-#34) and the tot classifier evaluation (#28, opt-in
wiring merged, disabled by default) remain open in the issue tracker.

## Purpose

- Find secrets by provider key formats, entropy, context (`key=value`, headers, URLs, connection
  strings), later tot classifiers, and matching the user's own known secrets by keyed hashes
  (HMAC over windows of text), so erk never stores them in clear.
- On a hit: redact with a stable placeholder and report where, never the secret. Clients hold an
  upload for review; servers quarantine a reference to the source.
- erk is a best effort, not a guarantee. Say so in every user-facing text.

## Properties that must never break

These get property tests, fuzz targets and, where possible, a TLA+ or Lean proof:

- The output never contains a matched secret.
- A report never contains a secret, in whole or in part.
- Redaction is idempotent: redacting redacted text changes nothing.
- A placeholder for the same secret is the same every time.
- A known secret split across stream chunks is still caught, whatever the chunk boundaries.
- The store of known secrets holds only keyed hashes, never a secret in clear.
- Scanning never panics and never reads past its input, on any bytes.

## Next

- Integrate erk into waaagh and mek (#30-#32, report schema #34; comments with the API/report
  schema are posted, sibling changes are coordinated by the tinkworks session).
- Resolve the tot classifier evaluation/threshold (#28 with tot#13; classifier stays opt-in and
  disabled by default until the #23 corpus shows a justified operating point).

## Working rules

- Work on a branch and open a pull request: it squash-merges once the `ci` check is green and
  the review has no blocking finding. Never push to `main`.
- New dependencies go in root `[workspace.dependencies]` with `default-features = false` and only
  the features used; crates reference them with `{ workspace = true }`. Never add a crate that
  pulls `aws-lc-rs`/`aws-lc-sys` — TLS stays on `ring` (`cargo tree -i aws-lc-rs` must fail).
- One version of every crate (`deny.toml`, CI `static` job). If a bump would duplicate a crate a
  framework also uses, match the framework's version, bump both together, and add a Dependabot
  `ignore`. A `skip` in `deny.toml` only for duplicates we can't control, with a reason.
- User-visible changes add a fragment, `changelog.d/<slug>.<kind>.md` (kinds and format in
  `changelog.d/README.md`); never edit `CHANGELOG.md` directly. The `Changelog` check fails a PR
  that changes shipped code without one, unless labeled `no-changelog`. `make release
  VERSION=X.Y.Z` folds them in and opens the release PR; merging it publishes.
- Time goes through `erk_core::clock::Clock`, sleeps in retry through `Sleeper`: tests use fakes,
  never real waits. Clippy checks it (`clippy.toml`).
- Tests that need real threads, sockets or processes follow `docs/timing-tests.md`: wait on the
  event (`erk_core::wait::until`) with wall time only as a generous cap, never assert absolute
  wall time unless timing is the feature. A failure only under load: first ask whether the code
  assumes prompt scheduling. Retries stay off; `make stress` reproduces load flakes.
- Keep integration tests in `apps/erk/tests/e2e.rs` (one binary). Prefer unit tests in-module.
- Parsers, codecs and state machines get tear property or model tests (`props`/`model` modules,
  fake clock only); a bug they find gets a named regression test (docs/development.md).
  TLA+, loom, Kani: docs/verification.md.
- Doctests are disabled.
- Tests leave nothing behind and read nothing from the host. Files go in an
  `erk_testkit::Scratch` (removed on drop, on panic too; `Scratch::short` for Unix sockets), never
  a hand-made temp dir (clippy disallows `std::env::temp_dir`) or a trailing `remove_dir_all`.
  A stand-in script ends in `exec`; a child that may start its own uses
  `erk_testkit::spawn_group` (group killed on drop). CI runs tests under `scripts/leak-check.sh`,
  which fails on a leftover `erk-test-*` dir or process.
- Platform code: gate the glue, never the logic. Logic builds on every host so Linux CI tests
  it; only thin FFI/OS glue sits behind `cfg`, with a stub elsewhere that returns a typed
  `Unavailable` error. A platform-only crate gates itself with
  `#![cfg(target_os = "…")]`; callers depend on it under `[target.'cfg(…)'.dependencies]`. Run
  `scripts/cross-clippy.sh <target>` when you touch `cfg`-gated code.
- Sizes from outside (network, files, CLI) use checked math (`usize` is 32 bits on some
  targets): a module that parses them sets `#![deny(clippy::arithmetic_side_effects)]` and
  uses `checked_*`/`try_from`; the `i686` workflow tests on 32 bits.
- Line coverage has a floor (`COVERAGE_FLOOR`, `make coverage`): raise it, never lower it.
- No `unsafe` outside the boundary crates ("Unsafe boundaries" below); the workspace forbids it.

## Layout

Parallel PRs conflict on shared append points and long lines, not on code. Shape files so two
changes touch different lines:

- One item per line, sorted where order doesn't matter (dependency lists, `mod` lines, enum
  variants, table rows). Don't grow a line that lists many items; give each its own line.
- No length-typed arrays (`[T; N]`) for registries: adding an entry shouldn't edit the length.
- A new entry goes in its own file where the tool allows it: changelog fragments in `changelog.d/`,
  a subcommand in `apps/erk/src/cmd/`.
- Tables that mirror code are checked against it: the README's command table
  (e2e `readme_command_table_matches_the_cli`).
- `merge=union` (`.gitattributes`) only for files of independent bullets whose order doesn't
  matter (`docs/benchmarks-pending.md`); never for anything with structure.

## Benchmarks and public docs

- `docs/benchmarks.md` is the one source of numbers. Each row: our value, the comparison tool's
  value where one exists, the date, the machine and the command that reproduces it. The README
  and other docs only quote rows from it, linking the row id.
- Compare like with like: same host, same day, both cold or both warm, median of at least 3
  runs. Name the tool (`hyperfine`, a script). A number from a shared or CI machine
  is labeled so.
- A change that moves a published number updates its row in the same PR. A performance PR with no
  row adds one, or says why the win isn't user-visible.
- Never publish an estimate or a number from memory: an unmeasured claim is a bullet in
  `docs/benchmarks-pending.md` until it is.
- Lead with what a user feels and link to the mechanism; state limits plainly.
- `cargo t` checks that every measured row has a date, a machine and a command, and that the
  README's row links resolve.

## CI

PRs get fast, change-scoped feedback; main is checked after the merge, with coalesced runs.
Require only the `ci` job. Main red: read the run summary's merge range, then bisect with
`scripts/ci/dispatch.sh ci <job> <sha>` and fix forward (docs/ci.md).

## Build & validate

```bash
cargo c                      # check --all-targets
cargo t                      # nextest run (or: cargo test)
make coverage                # line coverage; fails below the floor
make eval                    # recall, precision, false positives; fails if worse than docs/evals-baseline.json
make eval-realtext           # false positives on 50 MB of public text it downloads; run it when a detector changes (docs/evals.md)
make eval-update             # record the numbers as the new baseline (docs/evals.md)
make stress                  # tests under a CPU/fork burner, oversubscribed (ARGS="-p crate")
cargo lint                   # clippy --all-targets -D warnings
cargo fmt --all
cargo deny check             # dependency policy (cargo binstall cargo-deny)
scripts/cross-clippy.sh x86_64-pc-windows-msvc   # lint another target's cfg arms (also aarch64-apple-darwin)
scripts/check-unsafe.sh      # unsafe only in listed boundary crates, with SAFETY lints
scripts/ci/repo-rules.sh origin/main   # repo-rules.toml
```

After any change: `cargo c && cargo lint && cargo t`. Before pushing: `scripts/prepush.sh`.

When Rust changed, a quicker check (`cargo install one-unit --version 0.2.0 --locked`): clippy on the
changed crates and the crates that use them, tests of the changed ones only (no quicker for `erk-scan`,
whose tests are the slow ones):
`one-unit affected origin/main --ignore docs --ignore CHANGELOG.md --ignore changelog.d`.
Exit 125 is "can't tell", never "passed". Tests read some of `docs/`: if it changed too, run `cargo t`.
Main is red: `one-unit test <crate>::<target> <test> --range <green>..<red>` finds the commit.

## Unsafe boundaries

The only crates allowed to use `unsafe` are the `allow` entries of the rule `unsafe` in
`repo-rules.toml`. Each must set the boundary lints (`// SAFETY:` on every block) and run its tests
under Miri. `scripts/check-unsafe.sh` checks the list and the lints.
Keep them thin: logic stays in safe crates. None yet; to add one, follow `docs/unsafe-boundaries.md`.

## Map

- `crates/erk-core` — clock, idgen, random, retry, circuitbreaker, ratelimit, kv, eventbus, paginator, stats, wait.
- `crates/erk-attest` — pre-push attestations: tree key, signed statement, signer allowlist, verify; the `erk-attest` binary (docs/attest.md).
- `crates/erk-testkit` — test support (dev-dependency only): `Scratch` directories removed on drop.
- `crates/erk-classify` — CI change classifier (the path rules of `ci-verdict.toml`, shared with `scripts/ci/verdict.sh` and `prepush.sh`; tests check strict coverage and the golden rows), per-job inputs, audit of files tests read (`ci/runtime-reads.txt`), and of an strace log of a test run (`trace.rs`, `reads.yml` on main).
- `crates/erk-scan` — the scanner and redaction core: `Scanner::scan` (bytes in, redacted bytes and a `Report` out), `Scanner::stream`/`StreamScanner` (bounded-carry streaming), `Detector`, `Limits`, `ScanError`; `formats.rs` holds the provider-key detectors and `context.rs` the context ones (key=value, headers, URLs, connection strings), both listed in the crate README; `anchors.rs` is the one search of a text for the literals they start from: prefixes come from `formats.rs`, a new secret or header word needs a hint there; `classifier.rs` is the optional tot classifier seam for entropy candidates (docs/tot-classifier.md). No I/O, no async.
- `crates/erk-tot` — optional adapter and loader (feature `model`, tot-model pinned in `Cargo.toml`) attaching tot's classifier behind the erk-scan seam; CLI env `ERK_CLASSIFIER_MODEL`/`ERK_CLASSIFIER_PIN` (docs/tot-classifier.md).
- `crates/erk-eval` — the eval: recall and precision per detector and false positives per MB over the corpus (`corpus/seed.jsonl`), compared with `docs/evals-baseline.json`; `make eval` (docs/evals.md). `candidates.rs` exports what the entropy detector flags in `corpus/` as a tot dataset. `realtext.rs` counts false positives on the public text `scripts/realtext.py` fetches (`corpus/realtext.json`), against `docs/evals-realtext-baseline.json`.
- `crates/erk-store` — known-secret store: add, remove and list labels; holds keyed hashes only, key in its own 0600 file (docs/known-secrets.md).
- `apps/erk` — CLI (`inspect`, `scan`, `redact`); one module per subcommand under `src/cmd/`.
- `scripts/template/strip.py` — drops optional components (`--list`); their lines carry `strip:<component>` markers or are edits in `strip.py`, and `strip-check.sh` fails on a leftover (docs/strip.md).
- `scripts/prepush.sh` — the pre-push gate: CI's commands for what changed (hook: `make hooks`).
- `fuzz/` — cargo-fuzz targets for the network parsers: own workspace, pinned nightly (docs/fuzzing.md).
