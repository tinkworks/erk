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
| B3 | Whole-input scan throughput, default scanner, 16 MiB ordinary prose with 4 runtime-generated provider keys (median of 5 timed scans per run, 5 runs; output verified against findings and no-secret check) | 191.6 MiB/s | 5 runs x 5 scans (186.3-192.5 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| B4 | Streaming scan throughput, default scanner, same 16 MiB input fed in 4 KiB chunks through `Scanner::stream` (median of 5 timed scans per run, 5 runs; output SHA-256 equals whole-input scan) | 118.6 MiB/s | 5 runs x 5 scans (117.6-119.5 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |
| B5 | As B3, on 16 MiB of log lines (timestamps, UUIDs, paths, fields) | 139.0 MiB/s | 5 runs x 5 scans (120.0-140.2 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text log --mode whole --mib 16 --rounds 5` |
| B6 | As B4, on the input of B5 | 84.8 MiB/s | 5 runs x 5 scans (83.9-85.2 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text log --mode stream --mib 16 --chunk 4096 --rounds 5` |
| B7 | As B3, on 16 MiB of JSON Lines holding escaped code | 87.1 MiB/s | 5 runs x 5 scans (81.3-87.8 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text transcript --mode whole --mib 16 --rounds 5` |
| B8 | As B4, on the input of B7 | 53.7 MiB/s | 5 runs x 5 scans (53.2-53.8 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text transcript --mode stream --mib 16 --chunk 4096 --rounds 5` |
| B9 | As B3, on 16 MiB of diff hunks of code | 171.1 MiB/s | 5 runs x 5 scans (166.3-172.9 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text diff --mode whole --mib 16 --rounds 5` |
| B10 | As B4, on the input of B9 | 102.7 MiB/s | 5 runs x 5 scans (102.3-103.7 MiB/s) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text diff --mode stream --mib 16 --chunk 4096 --rounds 5` |
| B11 | `erk scan` of 8,000 findings, one per line (376,000 bytes), its report included | 23.1 ms | 10 runs (22.7-23.6 ms) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text keys --keys 8000 --write target/keys8000 && cargo build --release -p erk && hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/keys8000'` |
| B12 | `erk scan` of 32,000 findings, one per line (1,504,000 bytes), its report included | 86.2 ms | 10 runs (84.9-88.3 ms) | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --text keys --keys 32000 --write target/keys32000 && cargo build --release -p erk && hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan target/keys32000'` |

Until 2026-12-21 the numbers were 9.3 (B3) and 5.7 MiB/s (B4), and `erk scan` read the input from its start
for the line number of each finding, so B11's input took 1.3 s and B12's 20 s (#117). Streaming is slower than a
whole-input scan because each full window of the carry is read with the text around it, so most bytes are read more than once.

### Where the time goes

The time of a scan of B3's input with one detector alone; "Before" is the same benchmark on the scanner of commit
d76800a. Since #122 one walk of the text serves every detector, so a detector alone still pays for all of it (about
13 ms), and the numbers don't add up to a scan.

| Row | Measure | Before | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D1 | `high-entropy` alone | 183.4 ms | 58.2 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |
| D2 | `connection-string-password` alone | 92.1 ms | 13.2 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |
| D3 | `yaml-secret` (`env-secret`, `secret-assignment` and `json-secret` are within 1 ms of it) alone | 84.8 ms | 13.2 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |
| D4 | `api-key-header` (`authorization-header` and `session-cookie` are within 1 ms of it) alone | 74.5 ms | 13.1 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |
| D5 | `github-pat` (finds the 4 keys, so its text is scanned twice) alone | 24.3 ms | 26.2 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |
| D6 | `openai-api-key` alone | 19.8 ms | 13.2 ms | median of 3 scans | 2026-12-21 | m3-max | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 3` |

## Memory

Each value is the process peak RSS from macOS `/usr/bin/time -l` `maximum resident set size`, reported in bytes by the tool and shown here in MiB where 1 MiB is 1,048,576 bytes. It includes the example harness and its buffers, not only the scanner.

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Peak RSS, whole-input scan, 16 MiB input with 4 provider keys; includes 16 MiB input buffer, redacted output and harness (median of 3 runs) | 34.56 MiB | 3 runs (34.55-34.58 MiB; 36,225,024-36,257,792 bytes) | 2026-12-21 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| M2 | Peak RSS, streaming scan, 16 MiB input fed in 4 KiB chunks; includes 16 MiB input, the whole-input reference scan used to verify output equality, and harness; scanner carry is bounded at 512 KiB (median of 3 runs) | 36.83 MiB | 3 runs (36.81-36.83 MiB; 38,600,704-38,617,088 bytes) | 2026-12-21 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |
| M3 | Peak RSS, known-secret matcher, 1,000 entries, 16 MiB clean text; includes 16 MiB input, matcher and harness (median of 3 runs) | 19.20 MiB | 3 runs (19.17-19.20 MiB; 20,103,168-20,135,936 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |

## Not yet measured

Claims with no number yet are listed in [benchmarks-pending.md](benchmarks-pending.md), a file of
independent bullets that merges without conflicts.
