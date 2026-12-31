# erk

Finds and removes secrets from text before it leaves your machine: transcripts, diffs, logs.

## Status

The scanner, the `scan`, `redact` (including `--transcript` for Claude Code JSON Lines, `--diff`
for unified diffs and `--log` for line-oriented logs) and `hook` commands (including matching
enrolled known secrets), and the `known` store commands below work, and the library streams input
with a bounded carry buffer. **v0.1.0 is released** (see [CHANGELOG.md](CHANGELOG.md)); releases
are cut with `make release VERSION=X.Y.Z`. The public library crates `erk-scan` and `erk-store`
are published on crates.io at `0.1.0` (see [docs/versioning.md](docs/versioning.md)). The public
library contract is in [docs/api.md](docs/api.md); versioning, release and pinning rules are in
[docs/versioning.md](docs/versioning.md). A failure to scan
(an unreadable input, an input over the scanner's limit, or a known-secret store whose key is
missing or that is malformed) is reported on stderr with nothing written, so unscanned text never
passes through these commands by mistake.

erk will never be a guarantee. It is a best effort to find secrets, and a miss is possible.

## What it does

erk is a library and a command-line tool. It reads text, finds secrets in it, and writes the text
back with each secret replaced by a stable placeholder. It also writes a report of where each hit
was, and never the secret itself. It also works on a stream, so a long transcript does not have
to fit in memory.

It finds secrets by:

- Known provider key formats and patterns.
- Entropy: strings that look random.
- Context: `key=value`, headers, URLs and connection strings.
- Your own known secrets, matched by keyed hashes (HMAC over windows of text). erk keeps only the
  hashes, never the secrets in clear.
- Optional: a local tot classifier can gate `high-entropy` candidates when explicitly configured
  in a build with the `tot-classifier` feature; no model ships and scanning without one is
  unchanged (see [Optional tot classifier](#optional-tot-classifier)).

## Usage

### Optional tot classifier

No model ships and the default build has no classifier: without the variables below, `scan`,
`redact` and `hook` behave exactly as before. To let a local
[tot](https://github.com/tinkworks/tot) model gate only `high-entropy` candidates, build the CLI
with the optional feature and set both variables:

```console
cargo build -p erk --features tot-classifier
ERK_CLASSIFIER_MODEL=/path/to/tot/models/secret.json \
ERK_CLASSIFIER_PIN=sha256:<64 lowercase hex digits of tot's canonical model id> \
erk scan input.txt
```

`ERK_CLASSIFIER_MODEL` is the model file path and `ERK_CLASSIFIER_PIN` is its tot model id
(`sha256:` plus 64 lowercase hex digits from `tot_model::id_of`, not the raw file hash). Both or
neither are required; a partial, invalid, unreadable or mismatched pair, or either set in a build
without `tot-classifier`, exits 2 with a safe message and nothing on stdout. The model runs
locally, only entropy candidates are gated (provider-format, context and known-secret hits are
never), and `DecisionPolicy::DEFAULT` (keep at score 0.10, suppress below only with confidence at
least 0.75) is provisional pending tot#13. See
[docs/tot-classifier.md](docs/tot-classifier.md) for the API, failure semantics and #23 corpus
measurements.

### Commands

| Command | What it does |
| --- | --- |
| `erk harmless` | Mark a string as harmless once, so it is not flagged again; list and remove such marks. |
| `erk hook` | Filter a Claude Code hook's JSON input: block or redact secrets. |
| `erk inspect` | Event-bus demo: synthetic producers with a live counter report. |
| `erk known` | Enroll, list and remove your own known secrets, by keyed hashes only. |
| `erk redact` | Redact a file or stdin (or a transcript with `--transcript`, a unified diff with `--diff`, or a log with `--log`) and write the redacted text to stdout. |
| `erk scan` | Report each secret in a file or stdin (or a transcript with `--transcript`, a unified diff with `--diff`, or a log with `--log`), without printing the text. |

Both `scan` and `redact` take an optional file; omit it or pass `-` to read stdin, take
`--state-dir <DIR>` to choose the known-secret store directory described below, and take
`--transcript` to read JSON Lines as described under
[Claude Code transcripts](#claude-code-transcripts):

```console
erk scan transcript.txt
cat transcript.txt | erk redact -
erk scan --state-dir "$HOME/.local/share/erk" --json transcript.txt
erk redact --state-dir "$HOME/.local/share/erk" --json < transcript.txt
```

`scan` prints one line per finding, `source:line:col kind placeholder` (line and byte column),
and nothing when the input is clean. A known-secret finding has kind `known`, placeholder
`[ERK:known:<digest>]`, and appends ` label <label>` to its line (the label is printed as chosen
after the single marker, whitespace included; it never appears in the placeholder or in
`redact` output). `redact` writes the redacted bytes, so non-UTF-8 input passes through apart
from the redactions. With `--json`, both print one line of JSON instead:
`{"version": 1, "source": ..., "findings": [{"kind", "placeholder", "start", "end"}], "count": N}` (plus `"truncated": true` when the report was cut, see [docs/report.md](docs/report.md)),
where `start` and `end` are byte offsets in the input and `source` is `null` for stdin (with
`--transcript`, findings have `line` and `field` instead; see
[Claude Code transcripts](#claude-code-transcripts)). A known-secret finding adds
`"label": "<label>"` after `placeholder` (escaped like any JSON string); findings of other kinds
omit the field. No command ever prints a secret. The [Report JSON](#report-json) section covers the
schema and versioning.

Exit codes are the same for both: `0` when nothing was found, `1` when at least one secret was
found (for `redact` the redacted output is still written), and `2` on error, with the message
on stderr and nothing on stdout. When a store exists, `scan` and `redact` match its enrolled
secrets and leave out the [strings marked as harmless](#strings-that-are-harmless); if
`<state-dir>/known.json` or `<state-dir>/harmless.json` exists without the `key` file, or any of the
three is malformed, they exit `2` rather than silently skipping a list, and scanning never creates the
store directory, key or store files.

### Report JSON

Every `--json` summary starts with `"version": 1` and is described by
[docs/report.schema.json](docs/report.schema.json): the whole-input shape from `scan`/`redact`, the
transcript shape with `line` and `field`, and the diff/log shape with `path`, `line` and `column`.
`erk-scan`'s `Report::to_json` writes the same whole-input JSON for library callers (the CLI appends
a newline); see the [erk-scan README](crates/erk-scan/README.md). Version 1 is additive: new
optional finding fields may be added within it, and a breaking change bumps `version`. No report
ever includes a secret.

### Claude Code hook

`erk hook` reads the JSON that Claude Code command hooks receive on stdin (one JSON object with a
string `hook_event_name`) and scans every string value and object key, including enrolled known
secrets with `--state-dir <DIR>`:

```console
erk hook < hook-input.json
erk hook --redact --state-dir "$HOME/.local/share/erk" < hook-input.json
```

With no finding it prints nothing and exits `0`. With a finding it prints one valid JSON decision
on stdout and exits `0`, never the secret (the reason names only the finding count and kinds).
Without `--redact` it blocks: `permissionDecision: "deny"` for `PreToolUse`,
`decision.behavior: "deny"` for `PermissionRequest`, top-level `decision: "block"` for events that
support it (with `suppressOriginalPrompt: true` for `UserPromptSubmit`), and a `systemMessage`
warning for events with no decision control. `--redact` returns `updatedInput` with a `PreToolUse`
`ask` decision, or `updatedToolOutput` for `PostToolUse`, and falls back to the block or warning
where Claude Code cannot rewrite content in flight. Invalid input or a known-secret store whose key
is missing or malformed exits `2` with a safe message on stderr and nothing on stdout. The
per-event table and an example hook configuration are in [docs/claude-code-hook.md](docs/claude-code-hook.md);
the blockability rules come from the [Claude Code hooks reference](https://code.claude.com/docs/en/hooks).
erk is a best effort, not a guarantee.

### Claude Code transcripts

`scan` and `redact` accept `--transcript` to read a Claude Code transcript or any JSON Lines file,
one JSON value per line (blank lines are allowed):

```console
erk redact --transcript transcript.jsonl > out.jsonl
erk scan --transcript transcript.jsonl
erk scan --transcript --json transcript.jsonl
erk redact --transcript --state-dir "$HOME/.local/share/erk" transcript.jsonl > out.jsonl
```

With `--transcript`, each non-blank line must be one valid JSON value (any object, array or scalar
shape; no fixed schema is assumed). Every decoded string value and object key is scanned with the
same detectors as a plain `scan`/`redact`, including enrolled known secrets from `--state-dir`, so
`\u` escapes cannot hide a secret. A value is scanned together with the name of its field, so one that
only the name gives away (`password`, `api_key`, `Authorization`) is found as in plain text; lists
and `name`/`value` members count too
([which names and values](crates/erk-scan/README.md#names-and-values-apart)). A redacted
object key that would collide with another key gets a numeric suffix (`#2`, `#3`) so no field is
lost. Arrays and objects keep their structure, and booleans and nulls stay; so do numbers, except one
that is a secret by its field's name, which becomes its placeholder, a string.

A string often holds JSON of its own, such as a tool's result, and the text in that JSON is escaped
once more for each level it is nested at (`\n` for a line break, `\"` for a quote, `\u0061` for a
letter), which can hide a secret from the detectors. So below each string, erk also cuts the text at
every unescaped quote, decodes its escapes and scans the result, and repeats this until no
escape is left, for up to 24 levels; JSON cut short (a clipped tool output) is decoded as far as it
goes. A secret found below
that the scan of the string itself did not redact cannot be placed in the string, so the whole
string is replaced by the placeholders of what was found in it, and the hit is reported at the
string's field path. A string that still holds an escape after 24 levels cannot be judged: like an
invalid line, it fails the run with exit `2`, nothing on stdout and a message naming only the input
path and line number. JSON inside JSON does not get that deep, as its backslashes double at every
level; only text made for it does. To keep the time in proportion to the input, a run also fails in
this way when its strings decode to more than 64 MiB plus 16 times the input in all.

A string with no backslash is scanned once, as before; one with escapes is
scanned once more for each level below it, once more again for a level with `\u` escapes for ASCII
characters, and twice as often when the string itself had a hit (timings: [B13-B17 and B19-B21](docs/benchmarks.md#nested-json-in-transcripts)).

`redact` writes clean lines and blank lines back byte-for-byte, and
re-serializes a line with a hit as compact valid JSON with its original line ending (a trailing
newline is kept if the input had one).

Each hit is reported with its 1-based line number and field path: object keys joined by `.` and
array indexes as `[i]`, for example `message.content[0].text` or `toolUseResult.stdout`; `$` names
a root-level string, and a hit in an object key uses the redacted key name. A path over 8192 bytes is
shown as `[erk:unscanned]`; what was found there is reported and redacted all the same. `scan --transcript`
prints one line per hit on stdout, `source:line:field kind placeholder` (with ` label <label>` for
a known-secret hit, as in plain `scan`); the source is `-` for stdin. A field path is made of JSON
keys, so it may contain spaces or colons: the kind and placeholder are the last tokens on the
line. `redact --transcript` writes the redacted transcript to stdout and the same report lines to
stderr, so stdout stays usable as a transcript. A clean transcript prints nothing for `scan` and is
copied unchanged by `redact`.

With `--json`, both commands print on stdout instead
`{"version": 1, "source": ..., "findings": [{"line": N, "field": "...", "kind": "...", "placeholder": "...", "label": "..."}], "count": N}` (plus `"truncated": true` when the report was cut or a name was not scanned),
where `source` is `null` for stdin, `line` is the 1-based line number and `field` is the field
path; `label` is present only for a known-secret finding. For `redact --transcript --json`, stdout
is only the summary (no transcript output) and stderr is empty. Exit codes match plain
`scan`/`redact`: `0` when nothing was found, `1` when at least one secret was found, and `2` on
error. All lines are parsed and scanned before any output is written: an invalid JSON or invalid
UTF-8 line, a string escaped too deep (or too much escaped text) to judge, an unreadable input, or a known-secret store whose
key is missing or malformed exits `2` with nothing on stdout and a stderr message naming only the input path and line number, never
the line content or a secret. erk is a best effort, not a guarantee: a secret no detector knows
passes through unseen.

### Diffs and logs

`scan` and `redact` accept `--diff` for unified diffs and `--log` for line-oriented logs; the flags
are mutually exclusive (with each other and with `--transcript`):

```console
erk scan --diff changes.diff
erk redact --diff changes.diff > redacted.diff
erk scan --log build.log
erk redact --log --state-dir "$HOME/.local/share/erk" < build.log > redacted.log
```

Both modes split lines on `\n` keeping line endings (CRLF and a missing final newline are preserved)
and scan each line's content separately with the normal detectors and known-secret store, so a
secret other than a private key cannot cross lines and a very long line is scanned in linear time without being truncated.
Columns are 1-based byte columns within the line content (after the one-byte prefix for diff lines).
`--log` scans every line independently: `scan --log` prints `source:line:col kind placeholder`
(plus ` label <label>` for a known hit), clean input prints nothing, and `redact --log` writes only
the redacted bytes with the same lines and endings.

`--diff` parses `diff --git`, `---`/`+++` paths and `@@ -old +new @@` hunk headers (validating line
counts), scans only hunk content lines after their ` `, `+` or `-` prefix, and preserves headers,
paths, prefixes and endings byte-for-byte so the redacted diff still applies with `git apply
--check`. Context and `+` hits report the new-side path and line, `-` hits the old-side path and
line; a leading `a/`/`b/` is stripped only in the standard git-diff case where both are present, and
content on `/dev/null` is an error. A malformed diff or non-diff input fails closed with exit `2`,
nothing on stdout and only the input path and physical line number on stderr, never content or a
secret; all lines are parsed and scanned before any output.

With `--json`, both print on stdout instead
`{"version": 1, "source": ..., "findings": [{"path": ..., "line": N, "column": N, "kind": "...", "placeholder": "...", "label": "..."}], "count": N}` (plus `"truncated": true` when the report was cut or a name was not scanned),
where `source` is `null` for stdin, `path` is `null` for `--log` and the reported file path for
`--diff`, and `label` is present only for a known-secret finding. For `redact --diff/--log --json`,
stdout is only the summary. Exit codes are `0` (nothing found), `1` (at least one secret; redacted
output still written without `--json`) and `2` (error). Redacting an already-redacted diff or log
again changes nothing. Details and limits are in [docs/diffs-logs.md](docs/diffs-logs.md). erk is a
best effort, not a guarantee: a secret no detector knows passes through unseen.

### Known secrets

`erk known` enrolls your own secrets from the environment or a dotenv-style file and keeps only
keyed hashes in a store; it never prints or stores a value in clear:

```console
erk known add --from-env MY_SECRET API_TOKEN
erk known add --from-file secrets.env
erk known list
erk known remove MY_SECRET
```

`--from-env` takes one or more variable names; a missing variable is an error, and `--label`
overrides the label only when there is a single variable. `--from-file` parses a dotenv-style file:
blank lines and `#` comments are ignored, an optional `export ` prefix is allowed, values are split
on the first `=` and surrounding whitespace and matching surrounding quotes are stripped (no
interpolation; `\"` and `\\` are unescaped inside double quotes). A `--label` override needs
exactly one entry. Values shorter than 16 bytes or longer than 4096 bytes are skipped and counted,
never echoed. The others are all added in one save, or none is: a label that exists, a full disk or a
run stopped before its save leaves the store as it was. Runs at the same time wait for each other, up to 30 seconds.
Labels are clear text, so do not put a secret in a label.

The store is `<state-dir>/known.json` and its key is `<state-dir>/key`, created mode 0600 in a 0700
directory on Unix. `--state-dir <DIR>` (accepted before or after the subcommand, and by `scan`
and `redact`) selects the directory; without it erk uses `$XDG_DATA_HOME/erk` if `XDG_DATA_HOME`
is set and non-empty, else `$HOME/.local/share/erk` on Unix or `%APPDATA%\erk` on Windows. An empty
file, `.known.json.lock`, stays beside the store. The key is separate from the store and never leaves
its file; lose it and the store is useless: remove `known.json` and `harmless.json`, then
re-enroll from the sources.

`scan` and `redact` load the store when it exists and match each enrolled secret as kind
`known`, with placeholder `[ERK:known:<digest>]`; the label is in the report (`label <label>` in
plain `scan` lines, `"label"` in `--json` findings) and never in the placeholder. A store with no
entries leaves the built-in detectors as they are, and a missing store directory, store file or
key is not created by scanning.

`add` prints the labels it added (skipped counts go to stderr), `list` prints sorted labels one per
line, and `remove` prints the label it removed. `known` exits `0` on success, `1` when `remove`
names an absent label (message on stderr), and `2` on error, with the message on stderr and nothing
on stdout. No command prints or stores a secret in clear.

erk is a best effort, not a guarantee: matching is exact bytes only, and a transformed, unenrolled
or out-of-range secret is missed.

### Strings that are harmless

A `high-entropy` finding is a string that only looks random: a build ID or a test value looks the same
as a token. When you know one is harmless, mark it where `erk scan` reports it, and erk doesn't flag
it again:

```console
erk scan notes.txt                      # notes.txt:12:8 high-entropy [ERK:high-entropy:…]
erk harmless add notes.txt --at 12:8
erk harmless list
erk harmless remove item-1
```

The mark holds for `scan`, `redact` and `hook`, in every text, for that exact string only. It is a
keyed hash in `<state-dir>/harmless.json`; the string itself is never kept or printed. A provider key,
the value of a name like `password` and a known secret can't be marked. erk takes your word for it: a
real secret marked as harmless goes through. Details: [docs/harmless.md](docs/harmless.md).

## Where it sits in the platform

- [waaagh](https://github.com/tinkworks/waaagh), the agent orchestrator, will use erk to scrub what it sends.
- mek's clients will scrub before they upload. On a hit, the client holds the upload and shows you
  what erk found. mek's server will scan what it receives, quarantine a hit, and keep a reference to
  where it came from, never the secret.
- erk is open source so that anyone can check what it does.

## How well it works

[docs/evals.md](docs/evals.md) has recall and precision per detector and the false positive rate per
megabyte of ordinary text, measured by `make eval` on a small synthetic corpus. CI fails when one
gets worse.

## Plan

The milestones and issues are in the [issue tracker](https://github.com/tinkworks/erk/milestones).

## Development

See [AGENTS.md](AGENTS.md) for the rules and commands, [docs/api.md](docs/api.md) for the public
library contract, [docs/versioning.md](docs/versioning.md) for versioning, release and pinning,
and [docs/](docs/) for the build, CI, fuzzing and verification notes. The repository started from
[tinkworks/rust-build](https://github.com/tinkworks/rust-build).

## License

Licensed under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE-FSL.md)
(FSL-1.1-ALv2): the source is available, you may use it for anything except a competing service, and
each version becomes Apache-2.0 two years after its release. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this project by you is licensed the same way.
