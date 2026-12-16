# erk-tot

Optional adapter that attaches [tot](https://github.com/tinkworks/tot)'s secret classifier behind
[`erk-scan`](../erk-scan/README.md)'s classifier seam. Full design and configuration are in
[docs/tot-classifier.md](../../docs/tot-classifier.md).

The adapter is behind the `model` feature, off by default, and no model ships in erk:

```sh
cargo build -p erk --features tot-classifier
ERK_CLASSIFIER_MODEL=/path/to/secret.json \
ERK_CLASSIFIER_PIN=sha256:<64 lowercase hex digits of tot's canonical model id> \
erk scan input.txt
```

- `ERK_CLASSIFIER_MODEL` names the tot model file; `ERK_CLASSIFIER_PIN` is its tot model id
  (`sha256:` and 64 lowercase hex digits, as `tot_model::id_of` computes over the canonical model
  form, not the raw file hash). Both or neither are required.
- Neither variable: no classifier, unchanged scanning. One set, empty, malformed, unreadable,
  mismatched or built without the feature: a static error and exit 2 with no secret or model bytes.
- `TotClassifier` forwards to `tot_model::classify`, maps the bounded context fields unchanged,
  and narrows scores, confidence and static feature contributions; invalid values become static
  `ClassifyError` variants and the hit is kept. Only entropy candidates reach it.
- `DecisionPolicy::DEFAULT` (keep at score 0.10, suppress below 0.10 only with confidence at least
  0.75) is provisional pending tot#13.

erk is a best effort, not a guarantee.
