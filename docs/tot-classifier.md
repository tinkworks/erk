# tot classifier interface

The tot classifier lets a local decision model look at a candidate that the entropy detector
flagged and answer one question: is this a secret or not? The interface is for issue #27; issue
#28 attaches the first model (cutting `high-entropy` false positives), and issues #12 and #26 on
tot's side measure and tune it. The model runs on the user's machine: erk sends nothing out.

erk is a best effort, not a guarantee. A classifier can only make the entropy detector quieter: a
wrong confident "not a secret" suppresses a real finding, and with no model attached erk behaves
exactly as it does today.

## Why only entropy candidates

The entropy detector finds what format, context and known-secret detectors miss, at the price of
false positives (`crates/erk-scan/README.md`, "Entropy"). Provider key formats match a prefix and
length, context detectors match a key or header, and known-secret matchers verify two keyed hashes;
those are narrow on purpose. A classifier is a heuristic and must not gate them: a provider key or
an enrolled secret stays redacted even when a model would call it ordinary text.

The classifier is therefore attached to the `Entropy` detector only, through an optional field
that `Entropy::default()`, `builtin()` and `Scanner::default()` leave empty. `src/entropy.rs`
calls it in `Entropy::judge` before the detector pushes a candidate hit. It applies to the tokens
the detector calls secret, including a token read in decoded base64 PEM text. If a classifier is
not attached, `judge` returns immediately: no call, no context allocation, no output or report
change and no error.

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
redacted or reported; a suppressed base64-adjacent candidate also stops that stretch from being
read again as a password. Errors, invalid values, low confidence and the gray band all fail safe
to keep. A panic from a classifier is caught in the entropy seam and treated the same way (keep),
though implementations must not panic and an abort-panic build cannot catch it.

A decision that sets the new policy/hook can also be tested directly with `classify_decision`,
without constructing a scanner. No global configuration or shared mutable state exists; one
`Scanner` carries its own detector and policy.

## No model present

Without a classifier attached, erk does no classification at all:

- `Entropy::default()`, `Entropy::new(thresholds)`, `builtin()` and `Scanner::default()` have no
  classifier and no policy call.
- Output bytes, findings, kinds, placeholders and errors are unchanged from before this seam;
  `make eval` matches `docs/evals-baseline.json` exactly.
- There is no warning, error or fallback model.

A caller that wants the seam attaches a classifier and policy to the entropy detector
(`Entropy::with_classifier(classifier, policy)` inside `erk-scan`); #28 supplies the real model. A
fake classifier in the tests records the candidate and context it receives and returns high,
low, uncertain, error and invalid decisions, covering keep, suppress, abstain and panic.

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
- **No measurement yet.** The performance figures above are budgets to verify in tot#12/#26; no
  number is published here before it is measured.

## Open questions for the owner

Recommendations are in bold; the interface can be adjusted once these are decided.

1. **Score threshold for a 10:1 false-negative to false-positive cost ratio: 0.10 (recommended
   provisional default).** tot#13 may want a different ratio or a two-threshold gray band; the
   policy is configurable and #28 can update the default.
2. **Suppression confidence floor: 0.75 (recommended provisional default).** Should confidence be
   calibrated separately, or is the score alone enough? Keep the floor explicit so a low-confidence
   model abstains.
3. **Context bound: 256 bytes per side (recommended default).** Could grow to 512 if tot#12's
   model benefits and still meets the per-candidate budget.
4. **Reporting model id/version and explanations: not in #27 (recommended).** The report shape
   stays unchanged until #28 decides what users should see; explanations stay local to tests and
   diagnostics.
