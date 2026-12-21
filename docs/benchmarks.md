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

## Memory

Each value is the process peak RSS from macOS `/usr/bin/time -l` `maximum resident set size`, reported in bytes by the tool and shown here in MiB where 1 MiB is 1,048,576 bytes. It includes the example harness and its buffers, not only the scanner.

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Peak RSS, whole-input scan, 16 MiB input with 4 provider keys; includes 16 MiB input buffer, redacted output and harness (median of 3 runs) | 33.91 MiB | 3 runs (33.91-33.92 MiB; 35,553,280-35,569,664 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| M2 | Peak RSS, streaming scan, 16 MiB input fed in 4 KiB chunks; includes 16 MiB input, the whole-input reference scan used to verify output equality, and harness; scanner carry is bounded at 512 KiB (median of 3 runs) | 36.23 MiB | 3 runs (36.19-36.67 MiB; 37,945,344-38,453,248 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |
| M3 | Peak RSS, known-secret matcher, 1,000 entries, 16 MiB clean text; includes 16 MiB input, matcher and harness (median of 3 runs) | 19.20 MiB | 3 runs (19.17-19.20 MiB; 20,103,168-20,135,936 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |

## Not yet measured

Claims with no number yet are listed in [benchmarks-pending.md](benchmarks-pending.md), a file of
independent bullets that merges without conflicts.
