# Public API

This page is the public interface contract for consumers of erk, primarily
[waaagh](https://github.com/tinkworks/waaagh) and mek. It lists what they may depend on, what is
stable, and what may change between versions. Versioning, release and pinning rules are in
[versioning.md](versioning.md).

erk is a best effort, not a guarantee: a secret in a format no detector knows, a transformed or
unenrolled secret, and any secret no detector matches passes through unseen. A pattern can also
match text that is not a secret. Read what a report says before relying on it.

## What is public

| Surface | Stable contract |
| --- | --- |
| [`erk-scan`](../crates/erk-scan/README.md) crate root, and its `known` and `hook` modules | The scanner, redaction, report, detector, known-secret matcher, classifier seam and hook-JSON filter. Pure and synchronous: no file, network or thread I/O and no async runtime. |
| [`erk-store`](../crates/erk-store/README.md) crate root | The local known-secret store: add, remove, list, entries, matcher and the harmless set, plus its store and key file formats. Synchronous file I/O only, no async runtime. |
| Report JSON schema, [report.schema.json](report.schema.json) | The `--json` summary shape and `Report::to_json`, integer version 1. |
| CLI `erk` | Commands, flags, output and exit codes documented in the [README](../README.md), [claude-code-hook.md](claude-code-hook.md), [diffs-logs.md](diffs-logs.md), [harmless.md](harmless.md) and [known-secrets.md](known-secrets.md). |
| Detector kind names | The `kind` strings in reports and placeholders, listed in the [erk-scan README](../crates/erk-scan/README.md). |

Everything else in the repository is not part of the public contract and may change without a
major version change. That includes `erk-core`, `erk-attest`, `erk-classify`, `erk-eval`,
`erk-testkit`, `erk-tot` (the optional CLI classifier adapter, also not published to crates.io),
the fuzz workspace, examples, private modules, private fields, test helpers and scripts. Do not
depend on them from waaagh or mek. Consumers that need to match known secrets
should depend on `erk-scan` for the matcher types and on `erk-store` only if they manage the
known-secret store themselves.

## `erk-scan`

`erk-scan` turns bytes into redacted bytes and a `Report`. Input is `&[u8]`, so anything that is
not valid UTF-8 scans as well as text. The crate does no I/O, starts no threads and needs no async
runtime. Error types never carry input bytes, and reports never carry secret bytes.

### Entries and types

Re-exported from the crate root:

- **`Scanner`**: the configured set of detectors and limits.
  - `Scanner::default()` uses `builtin()` under `Limits::default()`, with no classifier.
  - `Scanner::new(Vec<Box<dyn Detector>>)` uses the detectors given, in order.
  - `Scanner::with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Scanner`
    builds the built-in detectors under default limits with `classifier` attached to the entropy
    detector only; chain `with_limits` to change limits (the classifier stays attached). A
    classifier error, invalid decision, low confidence, invalid policy or panic keeps the hit.
  - `my_scanner.with_limits(limits)` returns a `Scanner` with new `Limits`; `limits()` returns the
    current `Limits`.
  - `scan(input: &[u8]) -> Result<Scan, ScanError>` scans the whole input.
  - `stream() -> StreamScanner<'_>` creates a streaming scan borrowing this scanner.
  - `Scanner::STREAM_CARRY_BYTES` and the free `STREAM_CARRY_BYTES` are both 768 KiB.
  - One scanner is one run: it draws a random digest key when built, so the same secret gets the
    same placeholder in every scan of one scanner and a different one in another scanner. Anyone
    who can scan chosen text with the same scanner and see the output can confirm a guess; build a
    new scanner per run or per user, and do not share one long-lived scanner across users or trust
    boundaries. `scan` takes `&self`, so one scanner can serve many scans in a run.
- **`Scan`**: `redacted: Vec<u8>` and `report: Report`. `redacted` is the input with each finding's
  range replaced by its placeholder; when the input is valid UTF-8 the output is too.
- **`Report`**: `findings() -> &[Finding]` in input order, non-overlapping, and `is_empty()`.
  `Report::default()` is the empty report. `to_json(source: Option<&str>) -> String` renders the
  whole-input report as one line of versioned JSON with no trailing newline:
  `{"version":1,"source":...,"findings":[...],"count":N}`. `source` is the caller's string or
  `null`; keys are written in a fixed order; strings are JSON-escaped. No byte of a secret is
  ever in the report.
- **`REPORT_JSON_VERSION: u32`**: `1`, the version written by `to_json` and the CLI `--json`
  summaries.
- **`Finding`**: one redacted secret. `kind() -> Kind`, `range() -> Range<usize>` (byte offsets in
  the input, not the output), `placeholder() -> &Placeholder`, and `label() -> Option<&str>`. The
  label is present only for a known-secret hit that is the finding's representative; it is
  user-chosen text from enrollment, never read from the input, and never inside the placeholder.
  Fields are private; only the scanner constructs a `Finding`.
- **`Kind` and `KindName`**: `Kind::of::<K>()` makes a kind from a unit type `K` implementing
  `KindName`, whose associated `const NAME: &'static str` uses `a`-`z`, `0`-`9` and `-`. A bad name
  fails at compile time. `kind.name()` returns the static name; `Display` prints it. A `Kind` can
  only come from a compile-time constant, never from input bytes, so no part of a secret can reach
  a report, placeholder or error with a detector-supplied kind.
- **`Placeholder`**: `as_str() -> &str` and `Display`; the text is `[ERK:<kind>:<digest>]`, where
  the digest is eight lowercase hex digits of a keyed digest of the secret under this scanner's
  key. Every placeholder of a kind is the same length whatever the secret's length. Only this
  crate constructs one.
- **`Detector`, `Hits`, `builtin`, `builtin_with_classifier`, `builtin_with_harmless`**: a `Detector` is `Send + Sync`,
  with `kind() -> Kind` and `detect(&self, input: &[u8], hits: &mut Hits)`. It records each
  secret's non-empty, in-bounds byte range with `hits.push(range)` and must not panic on any
  input. The provided method `shortest_text() -> usize` is the length of the shortest text the
  detector can find something in; the scanner does not run it on a shorter one. Its default, `0`,
  runs the detector on every text, so a detector that does not know its shortest text leaves it out:
  a number one too high misses a secret. `Hits` is an append-only sink owned by the scan; a detector cannot remove another
  detector's hit or choose a kind at run time. `hits.overflowed()` reports whether a push was
  refused by the hit limit. A hit that lies inside one range an earlier detector reported takes no
  slot of the limit. `builtin()` returns the default detectors in order: provider key formats,
  context detectors, then the entropy detector. `builtin_with_classifier(classifier, policy)`
  returns the same list with `classifier` attached to the entropy detector only; pass it to
  `Scanner::new` to add other detectors (such as a known-secret matcher) alongside the classifier.
  No classifier is attached by default. `builtin_with_harmless(harmless, classifier)` returns the
  list with an entropy detector that drops the strings in `harmless` (a `Harmless`, below);
  `classifier` is an `Option<(Box<dyn Classifier>, DecisionPolicy)>` asked about the others. What a
  provider-format, context or known-secret detector finds is reported even if it is marked.
- **`Limits`**: `max_input_bytes` (default `Limits::DEFAULT_MAX_INPUT_BYTES`, 64 MiB) and
  `max_hits` (default `Limits::DEFAULT_MAX_HITS`, 100,000). `Default` gives those defaults.
- **`ScanError`** (`#[non_exhaustive]`; match with a wildcard arm):
  - `InputTooLarge { len, limit }`: input (or total bytes fed to a stream) is over the limit.
  - `TooManyHits { limit }`: detectors reported more hits than allowed.
  - `InvalidHit { kind, range, input_len }`: a detector returned an empty or out-of-bounds range.
  - `Unsettled { passes }`: the last pass over the redacted output still found a new secret.
  - `MergedFindingTooLarge { span, limit }`: fixed-point redaction merged or widened a finding past
    the bounded match span (two maximum single-pass detector spans plus a known-secret bridge), so
    the scan fails closed with no output instead of reporting a finding wider than the streaming
    trail margin covers.
  - `StreamCarryExceeded { limit }`: a streaming buffer could not emit safely because a hit,
    merged finding or context exceeded the carry window.
  No variant holds input bytes. `ScanError` implements `Display` and `std::error::Error`.
- **`MAX_PASSES`**: `8`, the most detector passes a scan runs.

- **`Field`**: what the name of a field says about its value, for a caller that parsed a document and
  scans its values one by one; it holds no byte of the name. `Scanner::scan_field(field, value) ->
  Result<Scan, ScanError>` scans as `scan` does and also finds what the name gives away: the whole
  value, or its credentials when the name is a header's. `Field::of(key, sibling)` is the field `key`
  of an object, where `sibling` gives the string of another member, for `name`/`value` pairs;
  `field.member(key, sibling)` is the same for an object that is itself the value of `field`, so the
  `value` in `"cookie": {"value": "…"}`, or any other member there, is read as a cookie; `Field::named(name)` knows the name only; `field.element()` is an element of the list the value is;
  `field.reads_number(text)` says whether a number is to be scanned as its text; `Field::NONE` is a
  value with no name, and `scan_field` with it is `scan`. Scanning parsed values with `scan` alone
  misses a secret that only its name gives away.

`Scanner::scan` fails closed: on any error it returns no output, never partly scanned text.
Redaction runs to a fixed point, so redacting already-redacted output changes nothing.
A placeholder (`[ERK:<kind>:<digest>]`, or `[ERK:<kind>]`) whose kind is one of the scanner's own
detectors' kinds, whether erk wrote it or the input held it, is one opaque piece to every pass: a
hit that lies inside it is dropped, and a hit that cuts into it covers it whole, so no detector can
read a piece of a marker as a new secret. Such a placeholder holds only a kind name and eight hex
digits, never a secret. A known-secret hit inside one is the exception: it is kept and covers the
placeholder. A placeholder-shaped string of any other kind is not one erk wrote, and a key can fit
in its kind (`[ERK:key-<hex>]`), so it is read like any other text and the key in it is redacted.
Overlapping hits merge into one finding covering their union, named by the hit that starts first
(the longest on a tie; the earlier detector on the same range), with one placeholder keyed on the
union. Touching hits stay separate. A known hit merged into an earlier or longer hit of another
kind takes that finding's kind and has no label; of the same secret under two labels, the first in
the matcher's sorted label order wins.

### Streaming

`StreamScanner<'a>` borrows a `Scanner` and emits the same redacted bytes as a whole-input scan,
using the same detectors, limits and digest key (so placeholders match byte for byte), while
keeping at most `STREAM_CARRY_BYTES` (768 KiB) input bytes:

- `StreamScanner::new(&scanner)` or `scanner.stream()`.
- `feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, ScanError>`: returns newly emitted redacted
  bytes, possibly empty. An empty chunk is a no-op; a chunk larger than the internal space is split
  internally.
- `finish(self) -> Result<Vec<u8>, ScanError>`: flushes the remaining bytes redacted.
- `buffered_bytes(&self) -> usize`: input bytes held internally, never above `STREAM_CARRY_BYTES`.
- `StreamScanner::STREAM_CARRY_BYTES`: 768 KiB.

Concatenating every `feed` output and `finish` output equals `Scanner::scan(whole).redacted` for
every chunk split, including secrets split across chunks. `max_input_bytes` applies to the total
bytes fed; the feed that would exceed it returns `InputTooLarge` and adds nothing. `max_hits`
counts across the stream. A custom detector must report hits and read context within the match
span and carry window; otherwise a full buffer or an over-cap merged finding fails closed with
`StreamCarryExceeded`. Unlike `Scanner::scan`,
a stream cannot retract bytes an earlier `feed` already returned when a later `feed` or `finish`
fails: stop on the first error and discard the output collected so far. Small inputs are scanned
on each feed so an error surfaces on the feed that carries it.

### Known secrets: `known` module (also re-exported at the crate root)

The pure keyed-hash types and the windowed matcher; the store lives in `erk-store`. The design,
parameters and limits are in [known-secrets.md](known-secrets.md).

- **`Key`**: a 32-byte store master key (`KEY_LEN`). `Key::generate()` draws 32 random bytes from
  the OS RNG; `Key::from_bytes([u8; KEY_LEN])` loads an existing key. `Key` has no `Debug`,
  `Display` or byte accessor, so it cannot be printed or logged by accident. `KeyError` is the
  generation error.
- **Constants**: `WINDOW_LEN` = 16, `MIN_SECRET_LEN` = 16, `MAX_SECRET_LEN` = 4096, `TAG_LEN` =
  16, `KEY_LEN` = 32.
- **`Entry`**: an in-memory enrolled secret with only keyed values: public fields `label`,
  `len`, `window_tag`, `secret_tag`, `filter`. It holds no secret bytes. `to_record(&key) ->
  Record` serializes it with a masked length; `from_record(&key, &record) -> Result<Entry,
  RecordError>` validates it.
- **`Record`**: the serializable JSON row (`label`, `len_mask`, `window_tag`, `secret_tag`,
  `filter` as hex strings), `Serialize` and `Deserialize`.
- **`enroll(&key, label, secret) -> Result<Entry, EnrollError>`**: validates the label (1 to 64
  printable UTF-8 bytes, no control characters) and secret length (16 to 4096 bytes), computes
  only keyed HMAC-SHA256 tags and the keyed rolling filter, and keeps no secret bytes.
  `EnrollError` is `TooShort`, `TooLong`, `EmptyLabel`, `LabelTooLong` or `LabelNotPrintable`.
  `RecordError` is `Label(EnrollError)`, `BadLengthMask`, `BadWindowTag`, `BadSecretTag`,
  `BadFilter` or `InvalidLength`. Neither error quotes input bytes or a record.
- **`Matcher`**: `Matcher::new(&key, &entries) -> Result<Matcher, MatcherError>` builds an
  immutable, reusable matcher (labels unique, lengths in range, valid filters). `is_empty()` and
  `find(input: &[u8]) -> Vec<KnownHit>` return every occurrence of an enrolled secret, sorted by
  `range.start` then label, overlapping hits included. `KnownHit` has public `label: String` and
  `range: Range<usize>`. `MatcherError` is `DuplicateLabel`, `InvalidLength` or `BadFilter`.
  `Matcher` implements `Detector` with kind `known` (`Kind::of::<Known>()`, type `Known`
  implementing `KindName` with name `known`). Add it with
  `Scanner::new(builtin() + Box::new(matcher))`; a hit gets placeholder `[ERK:known:<digest>]`
  and the entry's label in `Finding::label()`. Matching is byte-exact: a transformed, escaped,
  wrapped, encoded, unenrolled or out-of-range secret is missed unless another detector finds it.
- **`Harmless`**: the strings a person marked as harmless, by keyed hashes only
  ([harmless.md](harmless.md)), for `builtin_with_harmless`. `Harmless::new(&key, &entries)` takes
  entries that `enroll` made with the same key; with another key nothing matches. `is_empty()` is
  true if no string is marked, and `contains(text: &[u8]) -> bool` if `text`, whole, is a marked
  string. Its `Debug` prints only how many there are.

### Classifier seam (tot)

The types in `classifier` are re-exported at the crate root. They are the seam between the
entropy detector and a local tot decision model; the full design, public `Scanner::with_classifier`
/ `builtin_with_classifier` wiring, optional `crates/erk-tot` adapter and CLI environment
configuration are in [tot-classifier.md](tot-classifier.md). No classifier is attached by default
and no model ships in erk; without one scanning is unchanged. The CLI loads a model only when
built with the optional `tot-classifier` feature and explicitly configured with
`ERK_CLASSIFIER_MODEL` and `ERK_CLASSIFIER_PIN` (see the CLI contract below).

- **`CONTEXT_BYTES`**: 256, the default bound on context bytes kept on each side of a candidate.
- **`Context<'a>`**: `before: &'a [u8]`, `after: &'a [u8]`, `kind: &'static str` (the detector's
  static name, `"high-entropy"`), `truncated_before: bool`, `truncated_after: bool`.
  `Context::around(input, range, kind, max_each)` clamps the range and keeps at most `max_each`
  bytes on each side; it borrows the input and allocates nothing.
- **`FeatureContribution`**: `feature: &'static str`, finite `contribution: f32`. Static feature
  names, never input bytes.
- **`Decision`**: `score: f32` and `confidence: f32` (both in `0.0..=1.0`), and `explanation:
  Vec<FeatureContribution>`. `validate() -> Result<(), ClassifyError>` rejects non-finite or
  out-of-range numbers. The explanation is diagnostics only and does not enter a report.
- **`ClassifyError`** (`#[non_exhaustive]`): `InvalidScore`, `InvalidConfidence`,
  `NonFiniteContribution`, `InvalidThreshold`, `ModelUnavailable`, and `Failed { reason:
  &'static str }`. It holds only static values, never candidate or context bytes.
- **`Classifier`**: `Send + Sync`, with `model_id() -> &str`, `model_version() -> &str` (stable,
  non-secret identifiers) and `classify(&self, candidate: &[u8], context: &Context<'_>) ->
  Result<Decision, ClassifyError>`. Implementations must be pure, synchronous, deterministic, do
  no I/O or network work, not panic on any bytes and never copy candidate or context bytes into a
  decision or error.
- **`DecisionPolicy`**: public fields `keep_at_or_above` and `min_suppress_confidence`,
  `DecisionPolicy::DEFAULT` (0.10 and 0.75), `DecisionPolicy::new(keep_at_or_above,
  min_suppress_confidence)`, `validate()` and `Default`. Both thresholds are in `0.0..=1.0`; the
  defaults are provisional pending the owner's decision in tot#13.
- **`Verdict`**: `Keep` or `Suppress`.
- **`classify_decision(Result<Decision, ClassifyError>, &DecisionPolicy) -> Verdict`**: total and
  deterministic. An error, invalid decision, invalid policy, score at or above
  `keep_at_or_above`, or low confidence in the gray band gives `Keep`; only a valid, confident low
  score gives `Suppress`. Errors and invalid values always fail safe to keeping the hit.

Only entropy candidates reach a classifier; provider-format, context and known-secret hits are
never gated by a model. A panic from a classifier is caught and treated as `Keep`.

### Hook JSON: `hook` module

The pure hook filter shared with the `erk hook` CLI command; event behavior and tables are in
[claude-code-hook.md](claude-code-hook.md). It does no I/O, starts no threads and needs no async
runtime.

- **`HookInput`**: `HookInput::parse(input: &[u8]) -> Result<HookInput, HookJsonError>` parses one
  JSON object with a string `hook_event_name`; `process(&self, scanner: &Scanner, redact: bool) ->
  Result<Option<Vec<u8>>, HookJsonError>` scans every string value, with
  the name of its field, and every object key, and returns the
  decision JSON bytes (`Some`, one JSON object plus a newline) or `None` when no finding exists.
- **`process_hook_json(input, scanner, redact)`**: parses and processes in one call, returning the
  same `Result<Option<Vec<u8>>, HookJsonError>`. `redact` enables in-flight rewriting where Claude
  Code supports it and falls back to the block or warning answer otherwise. With no finding the
  result is `Ok(None)` and prints nothing; invalid JSON or an invalid event is an error.
- **`HookJsonError`** (`#[non_exhaustive]`): `InvalidJson(serde_json::Error)`, `InvalidEvent`,
  `Scan(ScanError)`, `InvalidUtf8`, `OutputJson(serde_json::Error)`. Every `Display` message starts
  with `erk: ` and never quotes input bytes or a secret.
- A redacted object key that would collide with another key gets a numeric suffix (`#2`, `#3`) so
  no field is lost; escaped JSON strings are decoded before scanning, so `\u` escapes cannot hide a
  secret.

### Report JSON schema v1

[report.schema.json](report.schema.json) (JSON Schema 2020-12) covers every report:

- Top level: `version` (integer, 1), `source` (string or null), `findings` (array), `count`
  (integer, at least 0). No additional top-level properties.
- Each finding has one position shape:
  - whole-input: `kind`, `placeholder`, optional `label`, `start`, `end` (byte offsets in the
    input, `end > start`);
  - transcript: `line`, `field`, `kind`, `placeholder`, optional `label`;
  - diff or log: `path` (string or null), `line`, `column`, `kind`, `placeholder`, optional
    `label`.
- `kind` is a detector kind name; `placeholder` is the replacement text; `label` appears only on
  known-secret findings (and is user-chosen data, not input bytes).
- `erk-scan`'s `Report::to_json` writes the whole-input shape; the CLI appends a newline and adds
  the transcript and diff/log summary shapes with the same `"version": 1`.
- Version 1 is additive: new optional finding fields may be added within it; a breaking change
  bumps `REPORT_JSON_VERSION` and the schema's version. Consumers must check `version` and should
  ignore unknown optional fields and treat unknown `kind` names generically. Details of the
  versioning rule are in [versioning.md](versioning.md).

## `erk-store`

`erk-store` is the local store of known secrets: `Store` adds a secret once, keeps only keyed
hashes, lists labels, removes entries by label and persists a JSON file. It is synchronous file
I/O only, with no async runtime. The design and threat model are in
[known-secrets.md](known-secrets.md); the file layout is also in the
[erk-store README](../crates/erk-store/README.md).

- **`Store::open(store_path, key_path) -> Result<Store, StoreError>`**: loads the key file if
  present, otherwise creates it with 32 random bytes from the OS RNG, whole or not at all, and never
  overwrites an existing key (Unix: key file mode 0600, an existing key with any group or
  other permission bit is refused; a parent directory erk creates is mode 0700; Windows changes no
  ACL, which is a known limitation). It then loads the store JSON if present: version 1, every
  record validated, labels unique and sorted. A missing store file is an empty store, written on
  the first `add` or `remove`.
- **`Store::add(&mut self, label, secret) -> Result<(), StoreError>`**: enrolls a secret under a
  unique label (1 to 64 printable UTF-8 bytes, no control characters) and a 16 to 4096 byte
  secret; a duplicate label fails. It replaces the file in one step and drops the secret bytes.
- **`Store::add_all(&mut self, secrets) -> Result<(), StoreError>`**: the same for many
  `(label, secret)` pairs with one save; if one is refused, none is added. Every change waits up to 30
  seconds for a lock (the empty file `.<store name>.lock` beside the store, which stays there) and
  starts from what the file holds then, so changes made at the same time are all kept.
- **`Store::saves(&self) -> u64`**: how many times this `Store` has written its file.
- **`Store::remove(&mut self, label) -> Result<bool, StoreError>`**: `true` if an entry was
  removed and persisted, `false` when the label was absent (file untouched).
- **`Store::list(&self) -> Vec<&str>`**: sorted labels only, never secrets or lengths.
- **`Store::entries(&self) -> &[Entry]`**: the in-memory entries sorted by label, with only
  labels, lengths, keyed tags and filter values.
- **`Store::matcher(&self) -> Result<Matcher, StoreError>`**: a matcher for this store's entries
  keyed with the store's key.
- **`Store::harmless(&self) -> Harmless`**: this store's entries as strings marked as harmless, for
  `erk_scan::builtin_with_harmless`. Use it on a store that holds those, in a file of its own
  (the CLI's is `harmless.json`), never on the one of known secrets.
- **`StoreError`**: `Io(io::Error)`, `RandomUnavailable`, `KeyWrongLength { len }`,
  `KeyPermissionsTooOpen { mode }`, `MalformedJson { line, column }`, `MalformedStore`,
  `UnsupportedVersion { version }`, `DuplicateLabel`, `InvalidRecord(RecordError)`,
  `Matcher(MatcherError)`, `Enroll(EnrollError)` and `Encode`. No variant holds a secret or quotes
  file content; it implements `Display` and `std::error::Error`.

The store file is JSON `{"version":1,"entries":[...]}` with entries sorted by label and no
timestamps; each entry has `label`, `len_mask`, `window_tag`, `secret_tag` and `filter`. The key
lives in its own file and is never exposed by the library API, logged, or written into the store.
Losing or rotating the key makes existing entries miss; re-enroll secrets from their sources.
Labels are clear text, so do not put a secret in a label.

## CLI contract

The `erk` binary is the command-line surface; its detailed contract is the
[README](../README.md):

- Commands and flags: the README command table and the `scan`, `redact`, `known`, `harmless`
  and `hook` sections. `scan` and `redact` accept a file, `-` or stdin, `--state-dir`, `--json`,
  `--transcript`, `--diff` and `--log`; `known` manages the store; `harmless` marks
  strings that are not to be flagged; `hook` filters Claude Code hook input.
- Optional classifier: when built with `--features tot-classifier`, `scan`, `redact` (all modes),
  `hook` and `harmless add` load a pinned tot model when both `ERK_CLASSIFIER_MODEL` (model path) and
  `ERK_CLASSIFIER_PIN` (tot model id, `sha256:` plus 64 lowercase hex digits) are set; neither set
  leaves scanning unchanged. A partial, empty, malformed, unreadable or mismatched pair, or either
  variable set in a build without the feature, exits `2` with a static message and nothing on
  stdout. Errors never quote model, candidate or context bytes. `known`, `harmless list` and
  `harmless remove` do not scan and ignore these variables. The provisional policy is
  `DecisionPolicy::DEFAULT` pending tot#13.
- Exit codes: `scan`, `redact`, `known` and `harmless` use `0` on success or no finding, `1` when a
  secret was found (or `known remove` or `harmless remove` names an absent label), and `2` on error with a safe message on
  stderr and nothing on stdout. `erk hook` prints nothing and exits `0` with no finding, prints
  one safe JSON decision and exits `0` with a finding, and exits `2` on invalid input or a
  malformed or keyless store.
- `--json` output is the [report JSON schema v1](report.schema.json) with the position shape for
  the input mode; plain output is one line per finding (`source:line:col kind placeholder`, plus
  `label <label>` for known hits), and hook output is documented in
  [claude-code-hook.md](claude-code-hook.md).
- Fail-closed behavior: invalid input, an over-limit input, or a store whose key is missing or
  malformed exits `2` with nothing written to stdout; no command prints a secret.
- Every user-facing text states that erk is a best effort, not a guarantee.

## Stability rules

- The contract is the items listed in this page plus the report schema, hook JSON behavior and
  CLI behavior. Public item signatures, error variants marked `#[non_exhaustive]` (matched with a
  wildcard), detector kind names and file formats follow the versioning policy in
  [versioning.md](versioning.md).
- Additive changes within the current version are allowed, such as a new optional report field,
  a new detector kind, a new additive method or a new `ScanError` variant behind its
  `#[non_exhaustive]` marker.
- Removing or renaming an item, changing a signature incompatibly, changing an existing kind
  name, or changing a file or JSON shape incompatibly follows the crate version and, for report
  JSON, bumps its integer schema version.
- No model file, classifier model or weight ships in erk; the classifier seam carries only bytes,
  static names and numbers, and model versioning belongs to tot.
