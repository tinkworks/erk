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
| xeon-vm4 | Intel Xeon @ 2.40 GHz (x86_64), 4 vCPUs, 3.8 GiB RAM, Ubuntu 22.04, Linux 6.1, shared cloud VM (not CI) |
| xeon-vm4b | Intel Xeon @ 2.10 GHz (x86_64), 4 vCPUs, 15.7 GiB RAM, Ubuntu 24.04, Linux 6.18, shared cloud VM (not CI) |
| xeon-vm4c | Intel Xeon @ 2.30 GHz (x86_64), 4 vCPUs, 15 GiB RAM, Ubuntu 24.04, Linux 6.18, shared cloud VM (not CI) |
| xeon-vm4d | Intel Xeon @ 2.60 GHz (x86_64), 4 vCPUs, 15 GiB RAM, Ubuntu 24.04, Linux 6.18, shared cloud VM (not CI) |

## Known-secret matcher

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| B1 | Known-secret matcher throughput, 1,000 entries, 16 MiB clean text (median of 5 timed scans in the example harness) | 162.1 MiB/s | 5 scans (156.8-162.4 MiB/s) | 2026-12-15 | m3-max | `cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |
| B2 | Known-secret matcher throughput, 1,000 entries, 16 MiB with 8 known secrets per MiB (median of 5 timed scans in the example harness) | 162.3 MiB/s | 5 scans (162.0-162.3 MiB/s) | 2026-12-15 | m3-max | `cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 8 --rounds 5` |

## Scanning

The `Before` column is commit d606f82, before the detectors shared one search of the text (#122), on the same
machine and day: B3 and B4 from 3 runs of 3 scans. The target set in #122 is 50 MiB/s for a whole input, and a
stream within 20% of it.

| Row | Measure | Value | Before | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B3 | Whole-input scan throughput, default scanner, 16 MiB ordinary prose with 4 runtime-generated provider keys (median of 5 timed scans per run, 5 runs; output verified against findings and no-secret check) | 189.9 MiB/s | 5.7 MiB/s (5.5-5.7 MiB/s) | 5 runs x 5 scans on a shared machine (167.3-198.4 MiB/s) | 2026-12-25 | xeon-vm4d | `cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| B4 | Streaming scan throughput, default scanner, same 16 MiB input fed in 4 KiB chunks through `Scanner::stream` (median of 5 timed scans per run, 5 runs; output SHA-256 equals whole-input scan) | 150.8 MiB/s | 3.4 MiB/s (2.8-3.6 MiB/s) | 5 runs x 5 scans on a shared machine (95.9-157.9 MiB/s) | 2026-12-25 | xeon-vm4d | `cargo run --release -p erk-scan --example scan_bench -- --mode stream --mib 16 --chunk 4096 --rounds 5` |

On an m3-max, B3 was 9.3 MiB/s and B4 5.7 MiB/s on 2026-12-20, before the change; they have not been redone there.

### Where a scan's time goes

The time each detector takes of the scan of B3, both of its passes (a text with a finding is read again once
redacted). Work that detectors share counts for the first that asks for it: the search for what they start
from (`age-secret-key`, the first of the key formats) and, before too, the walk of the assignments
(`connection-string-password`). A detector not named took under 0.05 ms after. The text is prose with few of
the words and prefixes the detectors look for; one full of them takes longer. D1 to D10 were measured before
#142 made what is outside the detectors (D9) faster; B3 is the whole scan after it.

| Row | Measure | Value | Before | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D1 | The 42 fixed key formats together (12.7 to 179.6 ms each before; after, all in the search the detectors share) | 48.2 ms | 1,365.6 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D2 | `high-entropy` | 41.3 ms | 404.7 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D3 | `connection-string-password`, with the walk that the `json-secret`, `yaml-secret`, `env-secret` and `secret-assignment` detectors share | under 0.05 ms | 298.8 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D4 | `api-key-header` | under 0.05 ms | 263.8 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D5 | `session-cookie` | under 0.05 ms | 261.8 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D6 | `authorization-header` | under 0.05 ms | 253.9 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D7 | `url-password` | under 0.05 ms | 33.8 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D8 | `jwt`, `gitlab-pat` and `private-key-block` together | under 0.05 ms each | 73.2 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D9 | Outside the detectors: merging, redaction, the search for placeholders | 34.9 ms | 22.5 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |
| D10 | The whole scan | 124.4 ms | 3,037.4 ms | median of 9 scans, before of 5, on a shared machine | 2026-12-25 | xeon-vm4b | `cargo run --release -p erk-scan --example scan_bench -- --mode detectors --mib 16 --rounds 9` |

### Many findings

B5 to B10, B12 and B18 were measured before #122 made the scan faster. None of them was slower after it in a
check of old against new on xeon-vm4b, but they have not been redone on their own machines.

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

## Nested JSON in transcripts

`erk scan --transcript` as a process, on transcripts that hold no secret, with up to 24 levels
below each string decoded and scanned (#141). `Before` is commit a44cd68, before a scan and the decoding
of a level cost less (#142): the same command, built from that commit. Both binaries ran in one `hyperfine` invocation per input, so on the
same host, the same day and both warm; the VM is shared, so a value can move by tens of
milliseconds between runs. Peak RSS is hyperfine's median `memory_peak_resident`, after then before.

| Row | Measure | Value | Before | Peak RSS (after, before) | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B13 | 1,000 lines of prose with quotes and no backslash in any string (3,798,000 bytes): no level below a string is decoded | 22.8 ms | 35.7 ms (34.9-38.8 ms) | 11.03 MiB, 11.15 MiB | 10 runs on a shared machine (22.3-23.7 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; t="The build finished and the \"report\" was written to the output directory, as the plan said. "*40; print("\n".join(json.dumps({"type":"assistant","message":{"content":[{"type":"text","text":t}]}}) for _ in range(1000)))' > target/prose.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/prose.jsonl'` |
| B14 | 1,000 lines of code whose strings hold `\n` escapes, no nested JSON (4,040,000 bytes): each string is scanned once more, one level below it | 47.8 ms | 73.2 ms (72.6-75.1 ms) | 11.41 MiB, 11.48 MiB | 10 runs on a shared machine (47.4-48.6 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; t="fn main() { let n = 3; println!(\"total: {}\\n\", n); }\n"*70; print("\n".join(json.dumps({"type":"user","toolUseResult":{"stdout":t}}) for _ in range(1000)))' > target/code.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/code.jsonl'` |
| B15 | One string of 1 MiB of backslashes (2,097,162 bytes): 20 levels decoded, each half the one above, then judged clean | 29.5 ms | 33.4 ms (32.9-34.4 ms) | 11.66 MiB, 11.73 MiB | 10 runs on a shared machine (29.3-29.7 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\\"*(1<<20)}))' > target/bs.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/bs.jsonl'` |
| B16 | One string of 1 MiB of quotes (2,097,162 bytes): no escape, no level below it | 20.8 ms | 21.1 ms (21.0-21.7 ms) | 10.69 MiB, 10.75 MiB | 10 runs on a shared machine (20.4-21.3 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\""*(1<<20)}))' > target/q.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/q.jsonl'` |
| B17 | One string of 1 MiB of escaped quotes, `\"` repeated (2,097,162 bytes): one level below it | 25.3 ms | 27.4 ms (27.0-31.5 ms) | 11.68 MiB, 11.76 MiB | 10 runs on a shared machine (24.9-25.7 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\\\""*(1<<19)}))' > target/bsq.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/bsq.jsonl'` |
| B19 | One string of 1 MiB of a backslash escaped again and again, `\u005cu005c...` (1,048,587 bytes): 24 levels decoded, then exit 2, too deep to judge | 572.9 ms | 648.2 ms (626.4-697.1 ms) | 10.67 MiB, 10.75 MiB | 10 runs on a shared machine (566.0-590.9 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\\"+"u005c"*((1<<20)//5)}))' > target/chain.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/chain.jsonl'` |
| B20 | One string of 2 MiB of a backslash escaped again and again, `\u005cu005c...` (2,097,162 bytes): twice the text of B19, ending in the same way | 1196.0 ms | 1324.0 ms (1293.0-1519.4 ms) | 17.66 MiB, 17.77 MiB | 10 runs on a shared machine (1159.2-1403.3 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\\"+"u005c"*((1<<21)//5)}))' > target/chain.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/chain.jsonl'` |
| B21 | One string of 16 MiB of a backslash escaped again and again, `\u005cu005c...` (16,777,227 bytes): exit 2 at the most bytes a run may decode, before the 24th level | 4401.8 ms | 4543.1 ms (4424.4-4752.8 ms) | 115.68 MiB, 115.74 MiB | 10 runs on a shared machine (4086.7-5477.3 ms) | 2026-12-25 | xeon-vm4d | `python3 -c 'import json; print(json.dumps({"t":"\\"+"u005c"*((1<<24)//5)}))' > target/chain.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/chain.jsonl'` |

## Field names in transcripts

`erk scan --transcript` as a process, after each value was scanned with the name of its field and
before, at commit 9f453a1 (the `Before` column), measured as in the section above. The input is many
small objects with a `name`, a `key` and a `value`, so that a name is looked up for every short value.

| Row | Measure | Value | Before | Peak RSS (after, before) | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B18 | 100,000 lines of one small object with short members, no secret (9,588,890 bytes) | 329.8 ms | 282.9 ms (279.8-284.3 ms) | 23.09 MiB, 23.03 MiB | 10 runs on a shared machine (325.9-387.3 ms) | 2026-12-22 | m3-max | `python3 -c 'import json; print("\n".join(json.dumps({"id":"a%d"%i,"name":"field","value":"text","key":"k","items":["a","b"],"count":3}) for i in range(100000)))' > target/members.jsonl && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent hyperfine -N -i --warmup 1 --runs 10 'target/release/erk scan --transcript target/members.jsonl'` |

## Memory

Each value is the process peak RSS, from macOS `/usr/bin/time -l` `maximum resident set size` unless its row says otherwise, reported in bytes by the tool and shown here in MiB where 1 MiB is 1,048,576 bytes. M1 to M3 include the example harness and its buffers, not only the scanner; M4 and M5 are of the whole `erk` process.

| Row | Measure | Value | Runs (range) | Date | Machine | Command |
| --- | --- | --- | --- | --- | --- | --- |
| M1 | Peak RSS, whole-input scan, 16 MiB input with 4 provider keys; includes 16 MiB input buffer, redacted output and harness (median of 3 runs) | 33.91 MiB | 3 runs (33.91-33.92 MiB; 35,553,280-35,569,664 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example scan_bench -- --mode whole --mib 16 --rounds 5` |
| M2 | Peak RSS, streaming scan, 16 MiB input fed in 4 KiB chunks; includes 16 MiB input, the whole-input reference scan used to verify output equality, and harness; scanner carry is bounded at 768 KiB (median of 3 runs, `ru_maxrss` on Linux) | 34.73 MiB | 3 runs (34.70-34.78 MiB; 36,384,768-36,466,688 bytes) | 2026-12-25 | xeon-vm4b | `cargo build --release -p erk-scan --example scan_bench && python3 -c 'import resource, subprocess, sys; subprocess.run(sys.argv[1:], check=True); print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, "KiB")' target/release/examples/scan_bench --mode stream --mib 16 --chunk 4096 --rounds 5` |
| M3 | Peak RSS, known-secret matcher, 1,000 entries, 16 MiB clean text; includes 16 MiB input, matcher and harness (median of 3 runs) | 19.20 MiB | 3 runs (19.17-19.20 MiB; 20,103,168-20,135,936 bytes) | 2026-12-15 | m3-max | `/usr/bin/time -l cargo run --release -p erk-scan --example known_matcher_bench -- --entries 1000 --mib 16 --secrets 0 --rounds 5` |
| M4 | Peak RSS, `erk scan` of the text of B6, 8,000 findings (median of 3 runs) | 6.02 MiB | 3 runs (5.63-6.03 MiB; 5,898,240-6,324,224 bytes) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 8000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan target/findings` |
| M5 | Peak RSS, `erk scan` of the text of B8, 64,000 findings (median of 3 runs) | 36.91 MiB | 3 runs (36.03-37.91 MiB; 37,781,504-39,747,584 bytes) | 2026-12-22 | m3-max | `cargo run --release -p erk-scan --example findings_input -- 64000 0 target/findings && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan target/findings` |
| M6 | Peak RSS, `erk scan --transcript` of 4,000 findings below one key of 10,000 bytes (182,007 bytes); 117.56 MiB before such a path was reported as not scanned (median of 3 runs) | 5.03 MiB | 3 runs on a shared machine (4.94-5.06 MiB; 5,177,344-5,308,416 bytes) | 2026-12-22 | m3-max | `python3 -c 'print("{\"" + "k " * 5000 + "\":[" + ",".join(["\"ghp_%036d\"" % i for i in range(4000)]) + "]}")' > target/longkey && cargo build --release -p erk && XDG_DATA_HOME=/nonexistent /usr/bin/time -l target/release/erk scan --transcript target/longkey` |

## Not yet measured

Claims with no number yet are listed in [benchmarks-pending.md](benchmarks-pending.md), a file of
independent bullets that merges without conflicts.
