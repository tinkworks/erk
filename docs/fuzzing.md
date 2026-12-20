# Fuzzing

The parsers that read network input have coverage-guided fuzz targets (`cargo fuzz`, libFuzzer)
in `fuzz/`. A panic in one is a denial of service, and a fuzzer finds the inputs that hand-written
and property tests miss.

| Target          | Code                                            | Checks beyond "no panic"                                                          |
|-----------------|-------------------------------------------------|-----------------------------------------------------------------------------------|
| `cursor_decode` | `erk_core::paginator::decode`                    | a decoded cursor re-encodes to the same value                                     |
| `hook_json`     | `erk_scan::hook::process_hook_json`              | a decision is a JSON object with a decision field; errors start `erk: ` and are ASCII |
| `scan_bytes`    | `erk_scan::Scanner::scan`                        | findings are non-empty ranges in order; placeholders reconstruct the output; redacting twice finds nothing and changes nothing |
| `stream_chunks` | `erk_scan::StreamScanner` vs `Scanner::scan`     | arbitrary splits (including empty and oversized chunks) match the whole-input scan; buffered bytes stay within `STREAM_CARRY_BYTES` |

`fuzz/` is its own workspace with its own `Cargo.lock`, on the nightly pinned in
`fuzz/rust-toolchain.toml`; the main workspace and its CI never build it.

## Running

```bash
cargo install cargo-fuzz --locked --version "$(scripts/ci/tools.sh version cargo-fuzz)"
cd fuzz
cargo fuzz run cursor_decode -- -max_total_time=60
```

The first run installs the pinned nightly. A crash writes `fuzz/artifacts/<target>/crash-*` and
prints the panic; replay it with `cargo fuzz run <target> fuzz/artifacts/<target>/crash-…`.
For a longer local run, use the nightly duration and length limit, for example
`cargo fuzz run stream_chunks -- -max_total_time=600 -max_len=4096`.

The `Fuzz` workflow runs each target for 10 minutes every night on main, from the corpus the last
run left (cached), and opens an issue per failing target with the input in base64 and the replay
command. A PR that changes `fuzz/`, `.github/workflows/fuzz.yml`, `crates/erk-core/src/paginator.rs`
or `crates/erk-scan/` runs each target for 30 seconds. Run it by hand with another duration from the
Actions tab (`seconds`, default 600 = 10 minutes per target; for example `3600` for an hour).

## A crash

1. Replay it, find the cause, fix it.
2. Add the input as a named regression test in the crate (not only in the corpus): the test runs in
   every CI, the corpus only in the nightly fuzz job.
3. Add a changelog fragment for the fix if users could hit it.

## Adding a target

1. `fuzz/fuzz_targets/<name>.rs`: `fuzz_target!(|input: &str| { … })` (or `&[u8]` for binary
   formats). Call the parser, then assert what must hold for any input that parses (a round trip,
   a bound), not only that it returned.
2. A `[[bin]]` entry in `fuzz/Cargo.toml` and the target in `.github/workflows/fuzz.yml`'s matrix.
3. A row in the table above.

A parser that is pure and cheap is a good target. One that needs a socket or a runtime is better
served by a property test against a fake (`props`/`model` modules, docs/development.md).
