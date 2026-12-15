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

## Not yet measured

Claims with no number yet are listed in [benchmarks-pending.md](benchmarks-pending.md), a file of
independent bullets that merges without conflicts.
