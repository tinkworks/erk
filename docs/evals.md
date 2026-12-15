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
formats, not that erk finds secrets in real text.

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
  checked to hold no literal token. It is not wired into `make eval` here yet; the seed below
  stays the harness's source of positives. The spec format is the extension point: add lines (a
  new kind, another context) or a new source of documents next to `corpus/seed.jsonl`. The
  harness counts whatever the corpus holds. The seed's positives are all easy (a fixed prefix and
  a clean alphabet) and its negatives hold few look-alikes, so recall here is an upper bound and
  false positives a lower one.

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
README as negatives. `ci/paths.txt` marks all of them `rust`, so a pull request that changes any
of them runs the `ci` job's eval step: a doc that gets flagged fails the pull request, not `main`.
Keep `ci/paths.txt` in step with `NEGATIVE_FILES` and `NEGATIVE_DIRS` in `crates/erk-eval/src/corpus.rs`.
