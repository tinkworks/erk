# Evals: recall, precision and false positives

`make eval` runs erk's scanner over a corpus and prints, per detector and overall:

- **recall**: of the secrets labeled for a detector, the share that detector finds on its own (each is scanned with that detector alone, so another detector cannot hide a broken one); the `overall` row is the any-detector recall;
- **precision**: of the findings counted for a detector, the share that were on a labeled secret;
- **false positives per MB**: findings in ordinary text, per megabyte of it.

erk is a best effort, not a guarantee. These numbers describe a small synthetic corpus; they say
nothing about the secrets in your text.

## Numbers

The recorded numbers are in [`evals-baseline.json`](evals-baseline.json): counts, not rates, so a
comparison is exact. `make eval` prints the rates.

Recorded 2026-12-15 on `main` with the provider-key detectors (43 formats; the seed covers 22 of
them):

| | positives | found | recall | findings | precision |
|---|---:|---:|---:|---:|---:|
| overall | 660 | 660 | 100.0% | 660 | 100.0% |

False positives: 0 findings in 0.388 MB of ordinary text (52 documents), 0.00 per MB. The text
changes as the repository does, so the rate moves a little with it; the findings count is what is
compared. The seed is easy on purpose (see below), so 100% says the detectors match their own
formats, not that erk finds secrets in real text. For more text, and other kinds of it, see
[Real text](#real-text).

### Real text

What each detector finds in about 50 MB of public text of tinkworks/erk and tinkworks/waaagh, by
kind of source: findings, and findings per MB (2^20 bytes) in parentheses. A detector not listed
found nothing; `make eval-realtext` prints them all.

| Detector | Checksum files | Diffs | Docs | Lockfiles | CI logs | All |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| documents | 2 | 560 | 163 | 4 | 583 | 1,312 |
| MB | 0.004 | 23.665 | 1.328 | 0.111 | 27.582 | 52.690 |
| `api-key-header` | 0 | 2 (0.08) | 0 | 0 | 0 | 2 (0.04) |
| `authorization-header` | 0 | 18 (0.76) | 1 (0.75) | 0 | 0 | 19 (0.36) |
| `connection-string-password` | 0 | 40 (1.69) | 0 | 0 | 0 | 40 (0.76) |
| `env-secret` | 0 | 10 (0.42) | 0 | 0 | 0 | 10 (0.19) |
| `github-pat` | 0 | 2 (0.08) | 0 | 0 | 0 | 2 (0.04) |
| `high-entropy` | 0 | 7 (0.30) | 1 (0.75) | 0 | 2 (0.07) | 10 (0.19) |
| `json-secret` | 0 | 30 (1.27) | 5 (3.77) | 0 | 0 | 35 (0.66) |
| `secret-assignment` | 0 | 300 (12.68) | 14 (10.55) | 0 | 3 (0.11) | 317 (6.02) |
| `session-cookie` | 0 | 2 (0.08) | 0 | 0 | 0 | 2 (0.04) |
| `url-password` | 0 | 9 (0.38) | 0 | 0 | 0 | 9 (0.17) |
| `yaml-secret` | 0 | 21 (0.89) | 0 | 0 | 0 | 21 (0.40) |
| any detector | 0 | 441 (18.63) | 21 (15.82) | 0 | 5 (0.18) | 467 (8.86) |

Counted 2026-12-24 on a shared cloud VM (Intel Xeon @ 2.10 GHz, 4 vCPUs, 15 GiB RAM, Ubuntu
24.04), at the pinned text of [`corpus/realtext.json`](../corpus/realtext.json), with:

```sh
make eval-realtext   # scripts/realtext.py fetch target/realtext, then erk-eval realtext --dir target/realtext
```

- **Every finding was checked.** The 467 are 138 distinct values: references to a variable or a
  CI secret (`${{ github.token }}`), code (`token: Option<...>`), placeholders, and passwords
  and tokens made up for a test or a local database. None is a live credential. A made-up
  password in a test counts as a false positive here, though a scanner cannot know it is made up.
- **Read the small columns with care**: the checksum files are 4,675 bytes and the lockfiles
  116,343, so 0 there says little. Lockfile lines are also in the diffs.
- **The text is two projects' own**, much of it about tokens and locks. The same line counts once
  for every commit that shows it. The rates are not those of your text.

**The text** is pinned by commit or run number and SHA-256 and never committed: `fetch` needs `git`,
and `gh` signed in for the logs, and refuses a directory git would track. A diff is one document
per commit, a log one per job. Left out of the diffs and docs are `crates/erk-scan`,
`crates/erk-eval` and `corpus/`, which hold secret-shaped strings on purpose, as in `make eval`.

**The baseline** is [`evals-realtext-baseline.json`](evals-realtext-baseline.json): findings per
source and detector. `make eval-realtext` exits 1 when a detector finds more in any source, or when
the baseline is out of date. CI does not run it, because it downloads the text: run it when you
change a detector. Then:

1. `erk-eval realtext --dir target/realtext --places` lists the file, line and byte range of each
   finding, never its text. Check the new ones.
2. One that may be a live credential: write it down nowhere, no issue and no pull request, and
   tell the owner as [SECURITY.md](../SECURITY.md) says.
3. Record the rest with `--update`, and commit the baseline and this table with the change.

GitHub deletes a run's logs after a while (90 days unless set otherwise). `fetch` names such a run and the
eval compares the other sources. To replace it, put a newer run in the manifest, then
`scripts/realtext.py fetch target/realtext --pin` and `--update`.

## How it is measured

- **Positives** are generated at run time from the specs in
  [`crates/erk-eval/corpus/seed.jsonl`](../crates/erk-eval/corpus/seed.jsonl): a provider's prefix,
  random characters of the right alphabet and length, inside a line of context. They are
  synthetic, never a real key, and are not written anywhere: the repository holds prefixes and
  lengths only, so nothing in it looks like a leaked key to a secret scanner. The generator is
  seeded, so every run makes the same ones. A positive is *found* when a finding overlaps the
  secret's byte range: by the labeled detector alone for its own row, by any detector for `overall`.
  A finding that is not on a labeled secret counts against the detector that named it.
- **Negatives** are the repository's own prose and code: the top-level docs, `docs/`, crate
  READMEs, and the Rust sources, except `erk-scan` and `erk-eval`, whose tests and specs hold
  secret-shaped strings on purpose. Every finding in them is a false positive. Every finding in a
  positive's surroundings that is not on the secret is one too.
- **A seed, not the corpus.** Issue #23's realistic corpus now exists at
  [`corpus/`](../corpus/README.md): fake secrets in transcripts, diffs, logs and configs, with
  look-alikes that are not secrets, generated deterministically from a committed manifest and
  checked to hold no literal token. It is not wired into `make eval` here: the seed stays the
  harness's source for the baseline. `erk-eval corpus --corpus FILE` measures the materialized
  #23 corpus instead, optionally with the tot classifier when built with `--features
  tot-classifier` (see [tot-classifier.md](tot-classifier.md#evaluation-on-the-23-corpus)). The
  spec format is the extension point: add lines (a new kind, another context) or a new source of
  documents next to `corpus/seed.jsonl`. The harness counts whatever the corpus holds. The seed's
  positives are all easy (a fixed prefix and a clean alphabet) and its negatives hold few
  look-alikes, so recall here is an upper bound and false positives a lower one
  ([Real text](#real-text) has the false positives of a larger, more varied text).

### #23 corpus with the tot classifier

Measured 2026-12-27 (shared cloud VM, Intel Xeon @ 2.60 GHz, 4 vCPUs, 15 GiB RAM, Ubuntu 24.04) on
the corpus materialized at run time: 1,489 items, 352 secret and 1,137 not-secret, 267,134 bytes of
negatives, not committed. 1,034 generated negatives and all 71 slices of real text are there for the
entropy detector to flag ([the entropy set](../corpus/README.md#the-entropy-set)).
The commands, the policies and what follows from the numbers are in
[tot-classifier.md](tot-classifier.md#evaluation-on-the-23-corpus).

| Model | Policy | Entropy secrets kept | Entropy precision | Overall recall | Overall precision | Entropy findings on negatives | Of them, real text |
| --- | --- | --- | --- | --- | --- | --- | --- |
| none | none | 317 of 323 | 22.3% | 98.3% | 23.8% | 1,105 | 71 |
| trees, the pin now | `DecisionPolicy::DEFAULT` (0.10 / 0.75) | 306 of 323 | 22.1% | 95.2% | 23.7% | 1,079 | 57 |
| trees, the pin now | margin threshold -1.0 | 287 of 323 | 21.7% | 89.8% | 23.4% | 1,034 | 57 |
| trees, the pin now | margin threshold 0.0 | 255 of 323 | 22.1% | 80.7% | 24.0% | 900 | 56 |

The model's cost, measured 2026-12-26 on an Apple M3 Max (128 GB, macOS 26.6.2) with a release build
(`cargo build --release -p erk --features tot-classifier`): `erk scan` of the texts of the corpus as
it was then (74 items) repeated 100 times (1,910,400 bytes, 13 entropy candidates in each 19 KB),
median of 9 runs taken in turn on a busy machine, took 44 ms without a model, 55 ms with the linear
one, 72 ms with the trees pinned before and 70 ms with the pinned trees. Loading the trees is about
5 ms of that, once per process, and a candidate about 16 µs. That is over the 10% budget of
[tot-classifier.md](tot-classifier.md#performance-budget) on this text, which has far more
candidates than [real text](#real-text): 10 findings in 52.7 MB there.

### Candidates for tot

`erk-eval candidates` writes every string the entropy detector flags in the #23 corpus, with the
context erk hands a classifier and its label, as a [tot dataset](https://github.com/tinkworks/tot/blob/main/docs/datasets.md)
(`manifest.json` and `examples.jsonl`):

```sh
cargo run -p erk-eval -- candidates --corpus FILE --out DIR   # DIR: new or empty
tot eval MODEL DIR --positive secret --allow-real             # --allow-real: when FILE has real text
```

- **Label**: `secret` when the string overlaps the secret of its item, else `not_secret`.
- **A string another detector also takes is not in it**: no classifier decides about that one.
- **`meta.source` is the family**, `meta.doc_kind` the kind of document, and `meta.repo` is there for
  real text only. `--slice doc_kind` splits tot's report by kind.
- **With real text in FILE**, the dataset is marked `synthetic: false`, and DIR must be outside every
  repository: tot reads such a dataset from nowhere else.

On the corpus of the table above it writes 1,422 candidates: 317 secret and 1,105 not.

A spec line is JSON: `kind` (the detector's kind name), `prefix`, `alphabet` (`alnum`, `hex`,
`upper-alnum`, `url-safe`), `len` (random characters after the prefix), `count`, and `context`
(text with one `{}` where the secret goes).

## The gate

CI (the `test` job) runs `cargo run -p erk-eval -- check`, which compares with the baseline:

- **Worse fails**: a lower recall or precision, overall or for a detector, or more findings in the
  ordinary text.
- **Better fails too, until the baseline is updated**: run `make eval-update` and commit
  `docs/evals-baseline.json` with the change that earned it, so the gain cannot slip back. The
  same goes for a changed corpus. A change that trades one number for another is reviewed in that
  diff.

The eval reads the corpus, the baseline, and every `docs/**/*.md`, `AGENTS.md`, README and crate
README as negatives. `ci-verdict.toml` marks all of them `rust`, so a pull request that changes any
of them runs the `ci` job's eval step: a doc that gets flagged fails the pull request, not `main`.
`scripts/prepush.sh` runs the same check for the same files, so it fails before the push.
Keep `ci-verdict.toml` in step with `NEGATIVE_FILES` and `NEGATIVE_DIRS` in `crates/erk-eval/src/corpus.rs`.
