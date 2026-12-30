# tot classifier interface

The tot classifier lets a local decision model look at a candidate that the entropy detector
flagged and answer one question: is this a secret or not? Issue #27 defined the interface; issue
#28 adds the public wiring, the optional `crates/erk-tot` adapter for tot's model and the CLI
configuration below. Issues #12 and #26 on tot's side measure and tune the model, and tot#13 owns
the operating point. The model runs on the user's machine: erk sends nothing out.

erk is a best effort, not a guarantee. A classifier can only make the entropy detector quieter: a
wrong confident "not a secret" suppresses a real finding, and with no model attached erk behaves
exactly as it does today.

## What is tot's and what is erk's

**tot builds and trains the model. erk runs it and tests it, and never trains one** (owner's decision,
tot#33). erk finds the candidates; the model only answers whether one is a secret.

| | tot | erk |
| --- | --- | --- |
| Finding strings that may be secrets | | the detectors |
| Training data | owns it and builds it | |
| Features, training, the model file | owns them | |
| Library that loads and runs a model | `tot-model` | calls it through `crates/erk-tot` |
| Which model version runs | releases them | pins one, by commit and id |
| What a score does: keep, suppress, redact | | `DecisionPolicy` |
| Test of a model by itself | `tot eval`, on tot's own sets | |
| Test of a model on what erk really flags | runs it with `tot eval` | owns the [held-out set](../corpus/README.md#held-out-set) |
| Default threshold | open, tot#13 | open, tot#13 |

Three rules keep the two apart:

1. **tot never trains or tunes on erk's held-out set**, and neither repository list may hold a repository
   of the other's: `scripts/heldout.py disjoint` fails on one. A test the model has seen measures nothing.
2. **A larger held-out set makes the measurement better, not the model.** To improve the model, tot needs more
   training data, from other repositories.
3. erk works in full without a model, and tot knows nothing of erk's detectors but the strings they flag.

## Why only entropy candidates

The entropy detector finds what format, context and known-secret detectors miss, at the price of
false positives (`crates/erk-scan/README.md`, "Entropy"). Provider key formats match a prefix and
length, context detectors match a key or header, and known-secret matchers verify two keyed hashes;
those are narrow on purpose. A classifier is a heuristic and must not gate them: a provider key or
an enrolled secret stays redacted even when a model would call it ordinary text.

The classifier is therefore attached to the `Entropy` detector only, through an optional field
that `Entropy::default()`, `builtin()` and `Scanner::default()` leave empty. The public
`Scanner::with_classifier(classifier, policy)` and `builtin_with_classifier(classifier, policy)`
attach it to the built-in entropy detector and no other detector; `Entropy::with_classifier` is
the private constructor they use. `src/entropy.rs` calls it in `Entropy::judge` before the
detector pushes a candidate hit. It applies to the tokens the detector calls secret, including a
token read in decoded base64 PEM text. If a classifier is not attached, `judge` returns
immediately: no call, no context allocation, no output or report change and no error.

## Types and contract

The types live in `crates/erk-scan/src/classifier.rs` and are re-exported from the crate root.

```rust
pub struct Context<'a> {
    pub before: &'a [u8],
    pub after: &'a [u8],
    pub kind: &'static str,
    pub truncated_before: bool,
    pub truncated_after: bool,
}

pub struct FeatureContribution {
    pub feature: &'static str,
    pub contribution: f32,
}

pub struct Decision {
    pub score: f32,
    pub confidence: f32,
    pub explanation: Vec<FeatureContribution>,
}

pub trait Classifier: Send + Sync {
    fn model_id(&self) -> &str;
    fn model_version(&self) -> &str;
    fn classify(&self, candidate: &[u8], context: &Context<'_>) -> Result<Decision, ClassifyError>;
}
```

Shape agreed with tinkworks/tot (#12): `classify(candidate, context) -> Decision`. A classifier is
pure, synchronous, deterministic for the same candidate and context, `Send + Sync`, and must not
panic on any bytes. It does no async work, no file or network I/O and no network calls at classify
time; model loading happens before the classifier is attached and is outside `erk-scan`.

`ClassifyError` holds only static variants or a static reason tag (`ModelUnavailable`,
`Failed { reason }`, and validation errors), never candidate or context bytes. It implements
`Display` and `std::error::Error`. A `Decision` explanation uses static feature names such as
`"entropy"` and `"context"` with finite contributions; it never echoes candidate or context bytes.
Those bytes are local input and may themselves contain other secrets, so a classifier must not log
or copy them into a decision or error.

### Candidate and context

The candidate is the exact byte range the entropy detector would redact: the token, including
any base64 padding, or the password run the detector named. `Context` carries the surrounding
bytes:

- `before` is up to the bound from the input ending at the candidate's start; `after` is up to the
  bound starting at its end. Both borrow the input, so building a context allocates nothing.
- `Context::around(input, range, kind, max_each)` clamps `range` to `input` (a reversed or
  out-of-range range never panics), keeps at most `max_each` bytes on each side, and sets
  `truncated_before` and `truncated_after` when bytes on that side were left out. It is the
  helper the entropy seam uses.
- `CONTEXT_BYTES` is the default bound, 256 bytes on each side (the agreed recommendation is 256
  to 512 bytes each side). The entropy seam uses it.
- `kind` is the detector's static kind name, `"high-entropy"`; it is never made from input bytes.

### Decision validation and explanation

`Decision::score` is a calibrated probability that the candidate is a secret, in `0.0..=1.0`.
`Decision::confidence` is confidence in that score, in `0.0..=1.0` (`0.0` no confidence, `1.0`
certain). `Decision::validate()` returns `ClassifyError::InvalidScore`,
`InvalidConfidence` or `NonFiniteContribution` unless both numbers are finite and in range and
every feature contribution is finite. `explanation` may be empty; it is model diagnostics and
tests only. The scanner does not put it in a report, so it cannot leak bytes into output and does
not change the redaction report shape.

`model_id()` and `model_version()` are stable, non-secret strings chosen by the classifier, for
example a model name and its version. Reporting them in a scan report is not part of #27; #28 may
decide how the CLI shows which model answered.

## Decision policy and abstention

`DecisionPolicy` decides what a classifier result means for the detector's hit:

```text
keep_at_or_above          default 0.10   score at or above keeps the hit (redact)
min_suppress_confidence   default 0.75   confidence needed to suppress a lower score
```

`DecisionPolicy::new(keep_at_or_above, min_suppress_confidence)` sets both; the fields are public
too. Both thresholds must be finite and in `0.0..=1.0` (`DecisionPolicy::validate`). The defaults
are provisional recommendations for the interface: the 0.10 score threshold follows the asymmetric
cost point for a 10:1 false-negative to false-positive ratio (keep unless the model says the
candidate is very unlikely a secret), and 0.75 is the confidence floor for acting on such a low
score. The operating point is decided with the owner in tot#13; #28 may update the defaults after
that decision. The override is part of the interface so callers and tests are not tied to one
threshold.

`classify_decision(outcome, &policy) -> Verdict` is total and deterministic; it never mutates
state:

1. A classifier error keeps the hit (`Verdict::Keep`).
2. An invalid `Decision` (non-finite or out-of-range score or confidence, non-finite contribution)
   or an invalid policy keeps the hit.
3. A valid `score >= keep_at_or_above` keeps the hit.
4. A lower score with `confidence >= min_suppress_confidence` suppresses the hit
   (`Verdict::Suppress`); a lower confidence abstains and keeps it.

`Keep` means keep the detector's result: the candidate is redacted and reported exactly as the
entropy detector does today. `Suppress` means the detector drops the candidate, so it is not
redacted or reported; what stands beside it is still read, a password included, as it is beside a
reported one. Errors, invalid values, low confidence and the gray band all fail safe
to keep. A panic from a classifier is caught in the entropy seam and treated the same way (keep),
though implementations must not panic and an abort-panic build cannot catch it.

A decision that sets the new policy/hook can also be tested directly with `classify_decision`,
without constructing a scanner. No global configuration or shared mutable state exists; one
`Scanner` carries its own detector and policy.

## Public wiring in erk-scan

```rust
let scanner = Scanner::with_classifier(classifier, DecisionPolicy::DEFAULT);
let scanner = scanner.with_limits(limits); // the classifier stays attached
```

- `Scanner::with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Scanner`
  builds the built-in detectors under default `Limits` with `classifier` attached to the entropy
  detector only. Chain `with_limits` to change limits. Provider-format, context and known-secret
  hits never reach the classifier.
- `builtin_with_classifier(classifier, policy) -> Vec<Box<dyn Detector>>` returns the same detector
  list for `Scanner::new`, for callers that add other detectors (for example a known-secret
  matcher) alongside the classifier.
- `Scanner::default()`, `builtin()`, `Scanner::new(detectors)` and `Entropy::default()` attach no
  classifier. Unit tests attach fake classifiers through the public API and verify that a
  confident low score suppresses an entropy candidate, a high score or low-confidence gray band
  keeps it, errors/invalid decisions/panics keep it, format/context/known hits are never gated,
  and no-classifier output and report shape match `Scanner::default()`.

## Real adapter, configuration and failure semantics (#28)

`crates/erk-tot` implements `erk_scan::Classifier` over `tot-model`, pinned in the root
`Cargo.toml` to tinkworks/tot commit `e499ee5b00ba79c4a4d2053f01359bb7ddbeb3fe` (tot#219, the
secret classifier as small trees, on version 3 of tot's string features) behind the optional `model` feature (`default = []`).
The default workspace and CLI builds compile no `tot-model` dependency and no model file ships in
erk. `erk`'s `tot-classifier` feature forwards to `erk-tot/model`; `erk-eval` has the same
optional feature for the corpus command below.

- **Environment.** `ERK_CLASSIFIER_MODEL` is the path to a tot model file; `ERK_CLASSIFIER_PIN` is
  its expected tot model id in `tot_model::id_of`/`ModelId::parse` format: `sha256:` followed by
  64 lowercase hex digits. It is the SHA-256 of tot's canonical model form under the
  `tot-model-v1` domain tag, not the raw file SHA-256. For `models/secret.json` at that tot
  commit, the raw file SHA-256 is `bd1b6a0e9bd887f44eb75ef2647bf8a80d37cbd5e578791c941ff0e453619cba`
  and the tot model id (pin) is
  `sha256:6c2de1857e1ef0b584c0cb0dd67fe88d498b127f8f4a04dd1bc6823693dc7363`. The models pinned
  before still load: the trees of tot#215 (`sha256:9c576f0897ff18009a3eafa01da1f9ff8f1bcfeed483a1fade73b6669808ceb9`)
  and the linear one (`sha256:5c3eb4ea3c12b416f595ef0ae622ee001265e330a52f8d1e01b1ed55e5139e5a`).
- **Absent both:** no classifier, unchanged scanning (`Scanner::default()`), no error.
- **Explicitly configured:** `erk scan`, `erk redact` (including `--transcript`, `--diff` and
  `--log`), `erk hook` and `erk harmless add` load the model before scanning and use it with the provisional
  `DecisionPolicy::DEFAULT` (`keep_at_or_above = 0.10`, `min_suppress_confidence = 0.75`). `erk
  known`, `erk harmless list` and `erk harmless remove` do not scan and do not load a classifier.
- **Fail closed:** a partial pair (only one variable set), an empty value, a malformed pin, an
  unreadable file, a model tot refuses, a pin mismatch, or either variable set in a build without
  the `tot-classifier` feature exits 2 with a static message on stderr and nothing on stdout.
  Errors never contain model bytes, candidate or context bytes, or environment values.
- **Adapter contract:** `TotClassifier::load` reads at most tot's `Limits::max_bytes` and checks
  `tot_model::id_of` against the pin before `tot_model::classify::Classifier::load`; it maps
  `Context` fields unchanged, forwards tot's static feature names, narrows `f64` score/confidence
  to `f32` rejecting non-finite or out-of-range values with `ClassifyError::InvalidScore` /
  `InvalidConfidence` / `NonFiniteContribution`, and passes static tot errors through. The model
  is loaded once; `classify` is pure, deterministic, synchronous and does no I/O. A classifier
  error, invalid value or panic keeps the hit.

## No model present

Without a classifier attached, erk does no classification at all:

- `Entropy::default()`, `Entropy::new(thresholds)`, `builtin()` and `Scanner::default()` have no
  classifier and no policy call.
- Output bytes, findings, kinds, placeholders and errors are unchanged from before this seam;
  `make eval` matches `docs/evals-baseline.json` exactly.
- There is no warning, error or fallback model; explicitly configured bad model settings are
  errors, not a silent fallback.

## Evaluation on the #23 corpus

Measured 2026-12-26 (Apple M3 Max, 128 GB, macOS 26.6.2) on the corpus materialized at run time with
`python3 scripts/corpus.py generate FILE`: 74 items, 32 secret and 42 not-secret, 10,351 bytes of
negatives, not committed; ten negatives are entropy false-positive slices from #98.

```sh
# before: no classifier
env -u ERK_CLASSIFIER_MODEL -u ERK_CLASSIFIER_PIN \
  cargo run --locked --quiet -p erk-eval --features tot-classifier -- corpus --corpus FILE
# after: the pinned tot model; add `--margin-threshold -1.0` for tot's operating margin thresholds
ERK_CLASSIFIER_MODEL=/path/to/tot/models/secret.json \
ERK_CLASSIFIER_PIN=sha256:6c2de1857e1ef0b584c0cb0dd67fe88d498b127f8f4a04dd1bc6823693dc7363 \
  cargo run --locked --quiet -p erk-eval --features tot-classifier -- corpus --corpus FILE
```

`--margin-threshold M` replaces `DecisionPolicy::DEFAULT` with the policy equivalent to tot's
operating margin threshold: keep a candidate when `score >= logistic(M)`, i.e.
`keep_at_or_above = logistic(M)` and `min_suppress_confidence = 0.0` (no confidence floor).

| Model | Policy | Entropy secrets kept | Entropy precision | Overall recall | Overall precision | Entropy findings on negatives |
| --- | --- | --- | --- | --- | --- | --- |
| none | none | 3 of 3 | 23.1% | 100.0% | 76.2% | 10 |
| linear, two pins before | `DecisionPolicy::DEFAULT` (0.10 / 0.75) | 2 of 3 | 16.7% | 96.9% | 75.6% | 10 |
| linear, two pins before | margin threshold -1.0 | 1 of 3 | 9.1% | 93.8% | 75.0% | 10 |
| linear, two pins before | margin threshold 0.0 | 0 of 3 | 0.0% | 90.6% | 76.3% | 9 |
| trees, the pin before | `DecisionPolicy::DEFAULT` (0.10 / 0.75) | 3 of 3 | 23.1% | 100.0% | 76.2% | 10 |
| trees, the pin before | margin threshold -1.0 | 3 of 3 | 23.1% | 100.0% | 76.2% | 10 |
| trees, the pin before | margin threshold 0.0 | 3 of 3 | 27.3% | 100.0% | 80.0% | 8 |
| **trees, the pin now** | `DecisionPolicy::DEFAULT` (0.10 / 0.75) | 3 of 3 | 23.1% | 100.0% | 76.2% | 10 |
| trees, the pin now | margin threshold -1.0 | 3 of 3 | 23.1% | 100.0% | 76.2% | 10 |
| trees, the pin now | margin threshold 0.0 | 3 of 3 | 25.0% | 100.0% | 78.0% | 9 |

With the trees no secret of the corpus is lost at any of the three policies; the linear model lost some
at all three. But at the provisional policy the trees suppress none of the ten false positives here
either, and at margin threshold 0.0 one of them (the trees before: 2). The other 16 detectors stay at 100%.

Three entropy secrets and ten false positives are too few to choose a default from: one item is 33
points of recall. So the default stays no model, and the wiring stays opt-in behind a feature build
and the environment; the [held-out set](#evaluation-on-the-held-out-set) has more to go by. On tot's own larger sets
the trees suppress, at the provisional policy, 32% of the harmless strings erk flags in 52 public
repositories (the trees before 15%, the linear model 3%) and lose fewer of the secrets planted there than
the linear model (2 of 1,457, not 22). A known case goes the other way: the short last line of an RSA key file without
a comment, alone in a diff, is lost 28 times of 30, and never by the linear model (tot's
`docs/recipes/secret.md` has both). The operating point is left to tot#13.

## Evaluation on the held-out set

The larger set of #120 ([corpus/README.md](../corpus/README.md#held-out-set)) shares no repository and no
generator family with tot's training data. Measured 2026-12-28 (Apple M3 Max, 128 GB, macOS 27.3) with the
pinned trees: 581 secrets and 2,182 harmless strings the entropy detector flags, 1,727 of those from 397
public repositories.

```sh
python3 scripts/heldout.py generate --work DIR ITEMS.jsonl       # outside every repository
cargo run --locked --quiet -p erk-eval -- candidates --corpus ITEMS.jsonl --out DATASET
tot eval PATH/TO/tot/models/secret.json DATASET --positive secret --allow-real --slice source --threshold -2.0
```

| Policy | Secrets kept | Harmless strings suppressed | of the real ones | of the made-up ones |
| --- | --- | --- | --- | --- |
| none | 581 of 581 | 0% | 0% | 0% |
| margin threshold -2.1972 (score 0.10) | 581 of 581 (100%) | 37.4% | 47.2% | 0.0% |
| margin threshold -2.0 | 581 of 581 (100%) | 39.1% | 49.4% | 0.0% |
| margin threshold -1.0 | 577 of 581 (99.3%) | 46.7% | 58.8% | 1.1% |
| margin threshold 0.0 | 544 of 581 (93.6%) | 57.2% | 68.9% | 12.7% |

- At the first three thresholds the model meets the target set in tot#126 for now: keep 99% of the secrets and
  suppress 30% of the harmless strings.
- **Read the two right columns, not the one before them.** The share over all harmless strings follows how many of them
  are real: the first version of the set had fewer (923 of 1,378), and there -2.0 suppressed 34.2%.
- -2.0 was chosen on that first version (#181). This one takes at most four slices
  of a repository and searched 1,000 more of them, and gives about the same result on real text: 51.0% then, 49.4% now.
- **The exclusions help the model a little on real strings.** With only #181's 47 slices out, and none of the later
  exclusions, it suppressed 46.9% of them at -2.0 (38.8% of all) and 57.3% at -1.0 (47.6% of all), and kept 639 of 639
  secrets and 634 of 639 (99.2%).
- -1.0 has almost no margin: with two more secrets lost it would keep less than 99%.
- `DecisionPolicy::DEFAULT` keeps at the same score as the second row and also wants a confidence of
  0.75. In erk itself it finds the same 581 secrets with the model as without. That is measured with `erk-eval
  corpus --corpus ITEMS.jsonl`, built and configured as [above](#evaluation-on-the-23-corpus); its recall
  also counts the 13 secrets the entropy detector never flags (581 of 594).
- **It can't tell the made-up look-alikes from secrets.** An ETag, a request id or a public key beside its
  plain name is kept as often as a secret is. What it suppresses is real text, mostly in diffs.
- The secrets are made up, so these rates are likely better than those on real secrets.

Of the older models only the pinned one is measured here. The default stays no model.

## Local-only and safety

Models run on the user's machine; nothing is sent out. `erk-scan` stays pure: no I/O, no async,
no network and no new dependencies. The classifier contract forbids I/O and network access too.
Context bytes are raw local text and may hold nearby secrets, so a model must treat them as
sensitive input: never log them, never copy them into explanations, errors or model metadata, and
never leave the machine. A test with a fake classifier checks the candidate equals the entropy
token bytes and the context slices and truncation flags are exact and bounded at 256 bytes.

## Performance budget

The classifier sits on the entropy detector's candidate path, so a model must stay cheap per
candidate:

- p99 at most 50 microseconds per candidate on the reference machine;
- model file at most 1 MiB;
- at most a 10% regression in scan throughput when a model is attached.

These are targets for the model and its measurement, not published results; tot#12 and tot#26 own
the benchmark and its numbers. With no model attached the seam adds no call and no allocation, so
scan throughput is unchanged. Measurement and published benchmark rows belong to those issues,
not this design.

## Mapping to tot's library API

The shape agreed with the main tinkworks session is `classify(candidate, context) -> Decision`,
pure and local. The adapter on erk's side implements `Classifier` by forwarding to tot's library:

| erk-scan type | tot side |
| --- | --- |
| `Classifier::classify(candidate, context)` | tot's `classify(candidate, context) -> Decision` |
| `Context { before, after, kind, truncated_before, truncated_after }` | same context fields, bounded to 256 bytes each side |
| `Decision { score, confidence, explanation }` | calibrated score in `0.0..=1.0`, confidence in `0.0..=1.0`, static feature contributions |
| `DecisionPolicy` | erk's mapping from a tot decision to keep or suppress; the operating point is tot#13's decision |
| `Classifier::model_id`, `model_version` | the loaded tot model's id and version |

Versioning, model files, loading and runtime selection live in tot (and later the CLI/integration
that loads the model), outside `erk-scan`. The `erk-scan` seam only carries bytes, static names
and numbers; it does not read a model file or know the model format. A tot decision with an
unavailable model, an error, a non-finite or out-of-range value, or a contribution that is not
finite maps to `ClassifyError` or an invalid `Decision`, which keeps the hit.

## Limits

- **Best effort, not a guarantee.** The classifier can only suppress entropy candidates; it never
  finds a secret. A badly trained or overconfident model can suppress a real token, which is why
  low-confidence, invalid, erroring and gray-band decisions keep the hit and the policy threshold
  is configurable.
- **Entropy only.** Provider-format, context and known-secret hits are never passed to a
  classifier and never suppressed by one.
- **Context is bounded raw text.** A model sees at most `CONTEXT_BYTES` on each side and the
  candidate; it cannot see earlier or later text, and context may hold other secrets. It must stay
  local and must not echo bytes in decisions or errors.
- **The throughput budget is not met on text full of candidates.** [evals.md](evals.md#23-corpus-with-the-tot-classifier)
  has the measurement. The p99 budget has none yet.

## Open questions for the owner

Recommendations are in bold; the interface can be adjusted once these are decided. Issue #28 kept
the provisional defaults and the report shape unchanged pending tot#13.

1. **Score threshold for a 10:1 false-negative to false-positive cost ratio: 0.10 (recommended
   provisional default).** tot#13 may want a different ratio or a two-threshold gray band; the
   policy is configurable and a later change can update the default.
2. **Suppression confidence floor: 0.75 (recommended provisional default).** Should confidence be
   calibrated separately, or is the score alone enough? Keep the floor explicit so a low-confidence
   model abstains.
3. **Context bound: 256 bytes per side (recommended default).** Could grow to 512 if tot#12's
   model benefits and still meets the per-candidate budget.
4. **Reporting model id/version and explanations: not in #27 (recommended).** The report shape
   stays unchanged; explanations stay local to tests and diagnostics. `erk-eval corpus` prints the
   loaded model id and version in its evaluation header; the CLI does not add them to scan reports.
