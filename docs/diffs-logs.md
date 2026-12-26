# Diffs and logs

`erk scan` and `erk redact` accept `--diff` for unified diffs and `--log` for line-oriented logs.
The two flags are mutually exclusive with each other and with `--transcript`. Both take an optional
`FILE` (or `-`/stdin), `--state-dir <DIR>` for enrolled known secrets, and `--json` for a summary.

```console
erk scan --diff changes.diff
erk redact --diff --state-dir "$HOME/.local/share/erk" < changes.diff > redacted.diff
erk scan --log build.log
erk redact --log --json < build.log
```

erk is a best effort, not a guarantee: a secret no detector knows passes through unseen.

## Line-oriented input

Both modes split input on `\n` and keep each line's original ending (`\n`, `\r\n`, or no newline on
the last line). Redaction never adds or removes a newline, so line counts and endings stay the same.
Each line's content is scanned separately with the same scanner as plain `scan`/`redact` (built-in
detectors plus any known secrets from `--state-dir`), so a secret cannot match across two lines. The one
exception is a PEM block, which is found in the whole input first, whatever stands before its lines
(a diff's marker, an indent, a time stamp). Each line of a private key is a `private-key-block` hit. The
base64 of a certificate or a public key is not read by the entropy detector, if the block has both its
`-----BEGIN` and its `-----END` line on the same side of a diff, its lines are of one width but for the
last, and none of them holds a hit. The other detectors read it, and all of them read what stands before
it on a line, and the armor headers above it (`Comment: …`). A wrapped image, or a certificate with no
`-----BEGIN` line, is skipped under the same rules if it is whole (`crates/erk-scan/README.md`). A very
long line is scanned on its own in linear time; it is never truncated, and a secret near its end is still
found.

Columns are 1-based byte columns within the scanned line content (after the one-byte diff prefix for
diff content lines), matching plain `scan`'s byte column convention. A known-secret hit has kind
`known`, placeholder `[ERK:known:<digest>]`, and adds its label to reports; the label never appears
in the redacted output or the placeholder.

## Logs (`--log`)

Every physical line is scanned independently, but for those of a PEM block. With `scan --log`, each hit prints
`source:line:col kind placeholder`, plus ` label <label>` for a known-secret hit, where `source` is
`-` for stdin; clean input prints nothing. With `redact --log`, stdout is the redacted bytes with the
same lines and endings, and no report is printed to stderr. Exit status is `1` when at least one
secret was found and `0` otherwise.

## Unified diffs (`--diff`)

`--diff` parses standard git-style unified diffs:

- `diff --git a/X b/Y`, `--- a/path` and `+++ b/path` (`/dev/null` is allowed for a missing side);
- hunk headers `@@ -old_start[,old_count] +new_start[,new_count] @@` (a count defaults to `1`, and
  `,0` is handled; a trailing section heading after the closing `@@` is allowed);
- content lines starting with ` ` (context), `-` (deleted from the old side) or `+` (added to the
  new side); and
- `\ No newline at end of file` lines, which pass through.

Only the content after a content line's one-byte prefix is scanned. Diff headers, paths, patch
prefixes, metadata lines and line endings are preserved byte-for-byte, so a redacted diff still
applies with `git apply --check`; lines without a hit are byte-identical. Report positions are:

- context ` ` lines: new-side path and new-side line number;
- `+` lines: new-side path and new-side line number;
- `-` lines: old-side path and old-side line number.

A leading `b/` or `a/` is stripped only when both `a/` and `b/` prefixes are present (standard git
diff); otherwise the header path is used as-is. `/dev/null` never hosts a content line: content on a
missing side is an error.

Hunk line counts are checked against the header while parsing. A malformed hunk header, a line count
mismatch, content on `/dev/null`, a header without a file path or a non-diff input fails closed:
exit `2`, nothing on stdout, and a stderr message naming only the input path and physical line
number, never the line content or a secret. All lines are parsed and scanned before any output is
written. Empty input is clean.

With `scan --diff`, each hit prints `source:path:line:col kind placeholder` (plus ` label <label>`
for a known-secret hit), where `source` is `-` for stdin; clean input prints nothing. With
`redact --diff`, stdout is the redacted diff with the original structure preserved. Exit status is
`1` when at least one secret was found and `0` otherwise. Redacting an already-redacted diff or log
again changes nothing.

## JSON summary

With `--json`, `scan` and `redact` print a summary on stdout instead of the plain report or, for
`redact`, instead of the redacted bytes (stderr stays empty):

```json
{"version":1,"source":"changes.diff","findings":[{"path":"src/app.rs","line":12,"column":7,"kind":"github-pat","placeholder":"[ERK:github-pat:<digest>]"}],"count":1}
```

- `version` is `1`, the report JSON version documented by [report.schema.json](report.schema.json).
- `source` is the input path, or `null` for stdin.
- Each finding has `path` (`null` for `--log`, the reported file path for `--diff`), 1-based `line`,
  1-based `column`, `kind`, and `placeholder`.
- A known-secret finding adds `"label": "<label>"` after `placeholder`; other kinds omit it.
- `count` is the number of findings. All strings are JSON-escaped.
- `source` and `path` are names from the input, so a name that holds a secret is scanned and redacted
  in the report before it is cut to 4096 bytes (a cut name ends with `[erk:cut]` and the report adds
  `"truncated":true`). A `path` over 8192 bytes is `[erk:unscanned]`, in the plain hit lines too, and
  the report adds `"truncated":true`. The redacted diff itself keeps its headers and paths byte for byte, and the
  plain-text hit lines print any other path as is: only the JSON report scans names. A name no detector
  knows is not redacted.

Exit codes for both commands and modes are `0` when nothing was found, `1` when at least one secret
was found (for `redact`, the redacted output is still written unless `--json`), and `2` on error,
with the message on stderr and nothing on stdout. When a known-secret store exists it is matched; a
store whose key is missing or that is malformed exits `2` without silently skipping known secrets,
and scanning never creates the store directory, key or store file.
