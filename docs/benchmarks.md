# Benchmarks

This file is the one source of every number erk publishes. Each row gives our value, the
date, the machine and the command that reproduces it. The README and other docs only quote rows
from here, by row id. The rules are in [AGENTS.md](../AGENTS.md#benchmarks-and-public-docs).

Values are medians. A row shows how many runs it took and their range. A number from a shared or
CI machine says so in its machine column.

## Format

- A row id is a capital letter and a number (`B1`), unique in the file. Group rows in sections
  by what they measure, one table per section.
- The columns are `Row`, `Measure`, `Value`, `Runs (range)`, `Date`, `Machine`, `Command`. A
  section may add columns (a second value, memory), but not drop these.
- `Date` is `YYYY-MM-DD`. `Machine` is an id from the Machines table, so add the machine first.
- `Command` reproduces the value.
- A doc cites a row as `[B1](benchmarks.md#section-heading)`; `cargo t` checks that the README's
  links resolve.

## Machines

| Id | Machine |
| --- | --- |
| m3-max | Apple M3 Max (arm64), 16 cores, 128 GiB RAM, macOS 26.6.2, local machine (not CI) |

## Known-secret matcher

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| B1 | Known-secret matcher throughput, 1,000 entries, 16 MiB clean text (median of 5 timed scans in the example harness) | 162.1 MiB/s | 5 scans (156.8-162.4 MiB/s) | 2026-12-15 | m3-max | `cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |
| B2 | Known-secret matcher throughput, 1,000 entries, 16 MiB with 8 known secrets per MiB (median of 5 timed scans in the example harness) | 162.3 MiB/s | 5 scans (162.0-162.3 MiB/s) | 2026-12-15 | m3-max | `cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 8 --rounds 5` |

## Scanning

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| B3 | Whole-input scan throughput, default scanner, 16 MiB ordinary prose with 4 runtime-generated provider keys (median of 5 timed scans per run, 5 runs; output verified against findings and no-secret check) | 9.3 MiB/s | 5 runs x 5 scans (9.3-9.3 MiB/s) | 2026-12-20 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| B4 | Streaming scan throughput, default scanner, same 16 MiB input fed in 4 KiB chunks through `Scanner::stream` (median of 5 timed scans per run, 5 runs; output SHA-256 equals whole-input scan) | 5.7 MiB/s | 5 runs x 5 scans (4.5-5.9 MiB/s) | 2026-12-20 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |

### Many findings

`erk scan FILE` as a process, its report included, on a text with a made-up provider key on every line. The time
grows with the text and its findings. The machine ran other builds meanwhile (load average about 14 before and after, on 16 cores).

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| B5 | 1,000 findings, one per line (42,000 bytes) | 6.4 ms | 10 runs (6.3-6.6 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 1000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/findings'` |
| B6 | 8,000 findings, one per line (336,000 bytes) | 36.4 ms | 10 runs (36.3-36.7 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 8000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/findings'` |
| B7 | 32,000 findings, one per line (1,344,000 bytes) | 139.4 ms | 10 runs (139.0-139.7 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 32000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/findings'` |
| B8 | 64,000 findings, one per line (2,688,000 bytes) | 278.6 ms | 10 runs (277.0-283.1 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 64000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/findings'` |
| B9 | 8,000 findings, each after 900 bytes of words on its line (7,536,000 bytes) | 590.2 ms | 10 runs (587.9-595.4 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 8000 900 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/findings'` |
| B10 | 2 findings in 10,244 bytes: an ordinary small file, start-up included | 2.8 ms | 2 x 400 runs, medians 2.82 and 2.74 ms (2.5-7.6 ms) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 2 5080 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 400 'target/release/erk scan target/findings'` |
| B11 | `erk known add --from-file` of 4,000 values into a new store; 69.0 s (one run) when each value was saved on its own (#137) | 21.4 ms | 10 runs on a shared machine (20.5-22.7 ms) | 2026-12-22 | m3-max | `python3 -c 'print("\n".join("KEY_%d=value-%016d" % (i, i) for i in range(4000)))' > target/known.env && cargo build --release -p erk && hyperfine -N --runs 10 --prepare 'rm -rf target/known-store' 'target/release/erk known add --from-file target/known.env --state-dir target/known-store'` |
| B12 | 1,000,000 empty strings in one transcript line (3,000,002 bytes); 4,850.6 ms before detectors were left out for texts too short for them | 38.2 ms | 10 runs on a shared machine (34.5-43.4 ms) | 2026-12-22 | m3-max | `python3 -c 'print("[" + ",".join(["\"\""] * 1000000) + "]")' > target/tiny && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N --warmup 1 --runs 10 'target/release/erk scan --transcript target/tiny'` |

Before #117 `erk scan` read the text from its start for the line number of each finding. The same day and in the same
way, commit d76800a took 1.17 s for the text of B6, 18.3 s for B7's and 26.3 s for B9's, and 2.7 to 2.8 ms for B10's.

## Memory

Each value is the process peak RSS from macOS `/usr/bin/time -l` `maximum resident set size`, reported in bytes by the tool and shown here in MiB where 1 MiB is 1,048,576 bytes. M1 to M3 include the example harness and its buffers, not only the scanner; M4 and M5 are of the whole `erk` process.

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Peak RSS, whole-input scan, 16 MiB input with 4 provider keys; includes 16 MiB input buffer, redacted output and harness (median of 3 runs) | 33.91 MiB | 3 runs (33.91-33.92 MiB; 35,553,280-35,569,664 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| M2 | Peak RSS, streaming scan, 16 MiB input fed in 4 KiB chunks; includes 16 MiB input, the whole-input reference scan used to verify output equality, and harness; scanner carry is bounded at 512 KiB (median of 3 runs) | 36.23 MiB | 3 runs (36.19-36.67 MiB; 37,945,344-38,453,248 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |
| M3 | Peak RSS, known-secret matcher, 1,000 entries, 16 MiB clean text; includes 16 MiB input, matcher and harness (median of 3 runs) | 19.20 MiB | 3 runs (19.17-19.20 MiB; 20,103,168-20,135,936 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |
| M4 | Peak RSS, `erk scan` of the text of B6, 8,000 findings (median of 3 runs) | 6.02 MiB | 3 runs (5.63-6.03 MiB; 5,898,240-6,324,224 bytes) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 8000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan target/findings` |
| M5 | Peak RSS, `erk scan` of the text of B8, 64,000 findings (median of 3 runs) | 36.91 MiB | 3 runs (36.03-37.91 MiB; 37,781,504-39,747,584 bytes) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 64000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan target/findings` |
| M6 | Peak RSS, `erk scan --transcript` of 4,000 findings below one key of 10,000 bytes (182,007 bytes); 117.56 MiB before such a path was reported as not scanned (median of 3 runs) | 5.03 MiB | 3 runs on a shared machine (4.94-5.06 MiB; 5,177,344-5,308,416 bytes) | 2026-12-22 | m3-max | `python3 -c 'print("{\"" + "k " * 5000 + "\":[" + ",".join(["\"ghp_%036d\"" % i for i in range(4000)]) + "]}")' > target/longkey && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan --transcript target/longkey` |

## Not yet measured

Claims with no number yet are listed in [benchmarks-pending.md](benchmarks-pending.md), a file of
independent bullets that merges without conflicts.
