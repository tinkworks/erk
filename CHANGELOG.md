# Changelog

User-visible changes, in the [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.
Don't edit this file: add a fragment in [changelog.d/](changelog.d/README.md).
`scripts/release/release.sh X.Y.Z` folds the fragments and anything still under `## [Unreleased]`
into the release's heading.

## [Unreleased]

## [0.1.0] - 2026-12-16

### Added

- Adds the optional tot classifier interface for `high-entropy` candidates, with bounded context,
  a decision policy and abstention on errors, invalid decisions or low confidence. Models run
  locally; no model ships by default and scanning without one is unchanged.
- `erk hook` reads the JSON that Claude Code hooks pass on stdin, keeps it valid, and answers a
  finding with a block decision (or with `--redact`, redacted `updatedInput` / `updatedToolOutput`
  where Claude Code supports rewriting) without ever printing the secret; it shares the
  `--state-dir` known-secret store with `scan` and `redact` and is a best effort, not a guarantee.
- Finds secrets by where they sit, not only by their format: values of secret-like keys
  (`password=…`, `"token": "…"`, `api_key: …`, `.env` lines, YAML block scalars), `Authorization` and
  API key headers, session cookies, and the password in URLs and database connection strings. The
  key, the header's scheme and the URL's user and host are kept; only the value is redacted.
  Placeholders such as `${PASSWORD}` and `<password>` are left alone. The list is in
  `crates/erk-scan/README.md`; erk is a best effort, not a guarantee.
- `erk scan` and `erk redact` take `--diff` and `--log`: redacted unified diffs still apply and hits report file and line, while logs keep line endings and scan very long lines without truncation.
- Flags random-looking tokens that no format or key gives away, as `[ERK:high-entropy:3f9a0c21]`: base64,
  hex, and passwords with symbols (`=`, `.`, `:`, `/` and the rest included), each with its own
  minimum length and entropy threshold. Query values in URLs (an Azure SAS `sig=`, a `key=`) and
  Telegram bot tokens in a URL path are read; base64 of PEM text with a private key anywhere in it
  (a kubeconfig `client-key-data:`, a `tls.pem` bundle with the certificate first) is flagged
  whatever its length. A key that its format and the entropy detector both find takes one slot of
  the hit limit. Hashes of digest length and after a hash
  label (lockfile checksums, git SHAs), UUIDs, base64 images and data URIs, certificates and public
  keys, URL hosts and paths, and names made of words are left alone, and JSON stays valid after
  redaction. A hex key of a digest's length (`openssl rand -hex 32`) is found only by its key name.
  Expect some false positives; the rules are in `crates/erk-scan/README.md`. erk is a best effort,
  not a guarantee.
- `erk scan` and `erk redact`: scan a file or stdin and report secrets, or write the text back
  with each secret replaced by a stable placeholder, in plain text or JSON; exit codes say
  whether anything was found, and an unscannable input fails with nothing on stdout.
- Add erk's synthetic end-to-end eval corpus: [`corpus/spec.jsonl`](corpus/spec.jsonl) and its datasheet ([`corpus/README.md`](corpus/README.md)) define fake secrets and look-alikes in realistic transcripts, diffs, logs and configs, and `scripts/corpus.py` generates, checks and sizes it without committing secret-shaped values. erk is a best effort, not a guarantee.
- Finds GitLab routable personal access tokens (`glpat-` with a 27–300 character payload and
  dot-separated lowercase suffix segments), as well as the classic 20-character form, and
  redacts them whole. erk is a best effort, not a guarantee.
- `erk_scan::hook` exposes the pure hook-JSON filter that `erk hook` uses (`HookInput::parse`,
  `HookInput::process`, `process_hook_json` and `HookJsonError`) so embedders and the `hook_json`
  fuzz target can run its redaction and decision path without I/O; errors never quote the input.
  erk is a best effort, not a guarantee.
- `erk known add` enrolls your own secrets from environment variables (`--from-env`) or dotenv-style
  files (`--from-file`) as keyed hashes only; `list` and `remove` manage the labels. Nothing prints
  or stores a secret in clear, the key lives in a separate private file, and erk is a best effort,
  not a guarantee.
- A known-secret matcher finds the user's enrolled secrets in bytes at any offset, in any
  surrounding text, using only keyed hashes: a keyed rolling 16-byte filter prefilters bytes, and
  the middle-window tag and whole-secret tag are both verified in constant time before a hit. A
  filter or single-window match never redacts anything; secrets shorter than 16 or longer than
  4096 bytes, or changed bytes, are skipped, and erk is a best effort, not a guarantee.
- `erk scan` and `erk redact` now match your enrolled known secrets: a hit uses kind `known` and
  placeholder `[ERK:known:<digest>]`, and `erk scan` reports the entry's label (plain `label
  <label>`, or a `label` field in `--json`), never the secret. Both commands take `--state-dir`
  and fail closed if the store's key is missing or the store is malformed.
- A local store of known secrets (`erk-store`): add a secret once, list and remove labels, and
  keep only keyed hashes — never a secret in clear. The key lives in a separate private file, and
  erk is a best effort, not a guarantee.
- Finds provider keys with a fixed format and redacts them: cloud, source host, payment,
  chat and AI provider keys (`ghp_`, `AKIA`, `sk_live_`, `xoxb-`, `sk-ant-` and more), JWTs and PEM
  private key blocks. The list is in `crates/erk-scan/README.md`. A key in a format erk does not
  know passes through; erk is a best effort, not a guarantee.
- `erk-scan` reports serialize as versioned JSON through `Report::to_json` and
  `REPORT_JSON_VERSION`; every `erk scan`/`erk redact --json` summary now starts with
  `"version": 1` and follows the schema in `docs/report.schema.json`.
- The `erk-scan` library: one call takes text and returns it with each secret replaced by a
  placeholder such as `[ERK:github-token:3f9a0c21]`, plus a report of each secret's kind and position that
  never holds the secret itself. Input over 64 MiB is refused rather than partly scanned. erk is a
  best effort, not a guarantee.
- `Scanner::stream()` redacts input in chunks with a bounded `StreamScanner` carry buffer: the output equals a whole-input scan's redacted bytes for every chunk split, including multi-pass redaction and known-secret hits, and memory stays bounded on large inputs. erk is a best effort, not a guarantee.
- Detection spans are capped so streaming stays bounded: context values and other line/template/URL/header/block values over 64 KiB, and base64 PEM tokens over 64 KiB, are no hit (like entropy tokens over 512 bytes). A custom detector used with streaming must report hits and context within `STREAM_CARRY_BYTES`; a hit wider than the carry fails closed with `ScanError::StreamCarryExceeded` instead of dropping input.
- `erk-eval corpus --margin-threshold M` evaluates the #23 corpus at a tot operating margin
  threshold (keep when `score >= logistic(M)`, no confidence floor), so threshold sweeps are
  reproducible; default seed eval is unchanged and no model ships.
- Adds public `Scanner::with_classifier` and `builtin_with_classifier` wiring for the tot classifier
  seam, attached to `high-entropy` candidates only, and an optional `tot-classifier` build feature
  that loads a pinned tot model from `ERK_CLASSIFIER_MODEL`/`ERK_CLASSIFIER_PIN` for `scan`,
  `redact` and `hook`. No model ships and scanning without one is unchanged.
- `erk scan --transcript` and `erk redact --transcript` read Claude Code transcript JSON Lines,
  scan every string value and object key, keep the JSON structure (clean lines byte-for-byte),
  report each hit's line and field path without ever printing the secret, and share the
  `--state-dir` known-secret store; erk is a best effort, not a guarantee.

### Changed

- FSL-1.1-ALv2 replaces the MIT OR Apache-2.0 dual license: the source is available, a competing commercial service is not allowed, and each release becomes Apache-2.0 two years after it ships.
- A placeholder now names the secret it replaced without revealing it: `[ERK:github-pat:3f9a0c21]`
  rather than `[ERK:github-pat]`. The same secret gets the same placeholder everywhere one scanner
  redacts it, and different secrets almost never share one, so a redacted transcript still shows
  which values were the same. The 8 hex digits are a digest under a random key that is never shown;
  they reveal neither the secret nor its length. Text redacted before this change still redacts to
  itself.
- A quoted value that is only a placeholder with blanks around it (`"token": "[ERK:…] "`) is no
  longer redacted a second time.

### Removed

- The template's `erk serve`, `get`, `ws`, `loadgen`, `cert`, `token`, `env`, `migrate`, `jobs`,
  `admin`, `call`, `mcp`, `devup` and `scaffold` commands, with the server, database, jobs,
  telemetry, token, TLS and client crates behind them. erk is a library and a CLI that scans and
  redacts; none of them were part of that.

### Fixed

- Base64 of a PEM block that is neither a certificate, a public key nor a private key (an
  `API KEY`, `OPENSSH KEY` or `PGP MESSAGE` block, as kubeconfig or a Kubernetes secret may hold
  it) is read decoded, as the same block is in plain text, and redacted whole when it holds a
  random token. Base64 of certificates and public keys is still left alone.
- A secret that two touching findings cover only together joins them into one finding again,
  rather than leaving two side by side.
- Redacting erk's output again changes nothing, also where a redaction shows another secret: in
  `token: ghp_… password=hunter2x`, `password=…` used to be redacted only on a second run, and so
  were a token in a URL that a redacted password had joined to the next word, and a JSON value
  after a redacted token. A scan now reads its own output again until nothing new turns up, which
  takes a second pass over text with secrets, and returns that. A scan that still finds something
  new after 8 passes fails with no output (`ScanError::Unsettled`), as one over the hit limit
  does. erk is a best effort, not a guarantee.
- Scanning now fails closed when fixed-point redaction would merge or widen a finding beyond the
  bounded match span, instead of reporting a finding wider than the streaming carry can trail.
- Context values over the 64 KiB cap (block scalars, quoted or properties values and header
  values) are left unchanged instead of being partly redacted in a truncated hit.

### Security

- Redacts more of the secrets that sit in a template, a `.properties` or INI line, or a `.env`
  value. A Helm-style `password: {{ .Values.pw | default "…" }}` and `"password": {{ … }}` are now
  redacted, a `{% if %}…{% endif %}` statement and the rest of its line are redacted whole, and so
  are templates back to back (`{{ a }}{{ b }}`). The value of a lowercase or dotted key at the start
  of a line (`password=abc #c`, `spring.datasource.password=abc #c`) runs to the line end, as Java
  reads it, continued after a `\` at the line end; only `DB_PASSWORD=abc #c`, YAML and a quoted key
  (`"password": abc #c`) keep a trailing ` #` comment visible. `$NAME` is left alone only after an
  uppercase key (`PASSWORD=$PROD_DB`), `#{x}` is a secret in `.env` and shell values, and
  `password2=` is a secret key. `{{- x -}}`, `<%= x -%>` and `<%== x %>` are
  placeholders again. erk is a best effort, not a guarantee.

