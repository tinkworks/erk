# erk-scan

Finds secrets in bytes and redacts them: one call takes text and returns it with each secret
replaced by a placeholder such as `[ERK:github-pat:3f9a0c21]`, plus a report of each secret's kind and
position that never holds the secret itself. See the crate docs (`src/lib.rs`) for the API, and
[docs/api.md](../../docs/api.md) for the public contract and versioning and pinning rules in
[docs/versioning.md](../../docs/versioning.md).

erk is a best effort, not a guarantee: a secret in a format no detector knows passes through
unchanged, and a pattern can match text that is not a secret. Read what it reports before relying on it.

## Placeholders

A placeholder is `[ERK:<kind>:<digest>]`: the kind of secret, then 8 lowercase hex digits that name
the secret without revealing it.

- **The same secret, the same placeholder, in one run.** A run is one `Scanner`: one per run, or
  per user, not one for the life of a process. The digest is keyed with a random 128-bit key the
  scanner draws when it is built and never shows (SipHash, through std's `RandomState`), cut to 32
  bits. Another scanner draws another key, so the same secret gets another placeholder there.
- **Without the key, it reveals nothing but the kind.** A digest says nothing of the secret's
  bytes, and every placeholder of a kind is as long as any other, so it does not tell the secret's
  length either.
- **Within one scanner, it links equal secrets and confirms a guess.** The digest depends only on
  the secret's bytes, so anyone who can scan text of their choice with the same `Scanner` and see
  the output can check a guess: scan the guess and compare digests. Do not share one long-lived
  `Scanner` across users or trust boundaries; use a new one per run or per user.
- **Different secrets almost never share one.** Two different secrets get the same digest with
  odds of 1 in 2^32. Among `n` different secrets in one run, some two share one with odds of about
  `n² / 2^33`: 1 in 8,600 for 1,000 secrets, 1 in 86 for 10,000. A shared digest only makes two
  secrets read alike; both are still redacted.
- **Overlapping hits become one placeholder.** The finding covers their union and is named by the
  hit that starts first; its digest is of the whole union. Touching hits stay two.
- **Redacting twice changes nothing.** No detector reads a placeholder as a secret, alone or as the
  value of a key, a header or a URL; nor `[ERK:<kind>]`, the shape before digests. A redaction
  changes the text around it, though, and can show a detector a secret it missed: in
  `token: ghp_… password=hunter2x`, `password=…` reads as a value only once the key is a
  placeholder. So a scan reads its own output again, and again, until a pass finds nothing new, and
  returns that output. A hit that covers part of a placeholder covers its whole secret. Text with
  no secret is read once and text with secrets twice; a third pass is rare. Each pass is linear,
  and a scan whose eighth pass (`MAX_PASSES`) still finds something new fails with
  `ScanError::Unsettled` and no output.

The digest is made in one function (`digest` in `src/digest.rs`). Matching known secrets by keyed
hashes (issue #8) will replace it with its own documented scheme.

The examples below leave the digest out: `[ERK:github-pat]` stands for `[ERK:github-pat:<digest>]`.

## Report JSON

`Report::to_json(source: Option<&str>) -> String` renders the whole scan report as one line of
versioned JSON with no trailing newline, and `REPORT_JSON_VERSION` is the current version (`1`):

```text
{"version":1,"source":"file.txt","findings":[{"kind":"github-pat","placeholder":"[ERK:github-pat:<digest>]","start":6,"end":46}],"count":1}
```

A report that was cut, or from which findings were left out, ends `...,"count":N,"truncated":true}`.

- Keys are written in a fixed order: top-level `version`, `source`, `findings`, `count` and, only when set, `truncated`; each
  finding has `kind`, `placeholder`, `label` (only when `Finding::label()` is `Some`, which is a
  known-secret hit), `start` and `end`.
- `source` is the string passed by the caller, or `null` for `None`; `start` and `end` are byte
  offsets in the input and `end` is greater than `start`.
- `source` is scanned and redacted, then cut to 4096 bytes (`[erk:cut]` ends a cut string).
- Strings are JSON-escaped, and a label is user-chosen data. A report never holds a byte of a
  secret, so none can appear in the JSON.
- [docs/report.md](../../docs/report.md) describes the format and its reader, `ReportDoc`.
- [docs/report.schema.json](../../docs/report.schema.json) is the schema (JSON Schema 2020-12).
  `erk scan --json` and `erk redact --json` print this string plus a newline; their `--transcript`,
  `--diff` and `--log` summaries also carry `"version": 1` with their own position fields
  (`line`/`field`, or `path`/`line`/`column`), all covered by the same schema.
- Version 1 is additive: new optional fields may be added within it, and a breaking change bumps
  `REPORT_JSON_VERSION` and `version`.

## Provider key formats

`Scanner::default()` runs a detector for each format below. A key is found when:

- its prefix does not directly follow a letter, a digit or `_`;
- its body is a whole run of the class, with a length in the range shown (a shorter or a longer run
  is no hit); and
- the next byte is not a letter, a digit or `_`.

Keys glued to text are found for a format with one body length, a body class with no separator and a
distinctive prefix (four bytes or more with a `_`, such as `ghp_`, or five or more with a byte that is
no letter or digit, such as `glptt-`): a run longer than the body is cut after a full body when such
a prefix starts right there (`ghp_<36>ghp_<36>` is two keys), and the prefix may follow a letter, a
digit or `_` (`xghp_<36>`) when the body holds both a letter and a digit, which an identifier that
happens to contain the prefix rarely does. Short or all-alphanumeric prefixes (`sk-`, `hf_`, `key-`,
`AKIA`) and bodies with a length range keep the rules above.

The kind is the name in the placeholder (`[ERK:<kind>:<digest>]`). Examples in the tests are made at run
time from a prefix and a body that has the shape of a key and is no real one.

| Kind | Secret | Prefix | Body | Body length |
| --- | --- | --- | --- | --- |
| `age-secret-key` | age | `AGE-SECRET-KEY-1` | `A-Z0-9` | 58 |
| `anthropic-admin-key` | Anthropic admin | `sk-ant-admin01-` | `A-Za-z0-9_-` | 80–120 |
| `anthropic-api-key` | Anthropic API | `sk-ant-api03-` | `A-Za-z0-9_-` | 80–120 |
| `aws-access-key-id` | AWS access key ID (IAM user, STS, role) | `AKIA`, `ASIA`, `ABIA`, `ACCA` | `A-Z0-9` | 16 |
| `databricks-token` | Databricks personal access | `dapi` | `0-9a-f` | 32 |
| `digitalocean-token` | DigitalOcean personal access | `dop_v1_` | `0-9a-f` | 64 |
| `discord-webhook` | Discord webhook URL | `https://discord.com/api/webhooks/` | `A-Za-z0-9_-/` | 80–100 |
| `doppler-token` | Doppler personal | `dp.pt.` | `A-Za-z0-9` | 43 |
| `github-fine-grained-pat` | GitHub fine-grained personal access | `github_pat_` | `A-Za-z0-9_-` | 82 |
| `github-oauth-token` | GitHub OAuth access | `gho_` | `A-Za-z0-9` | 36 |
| `github-pat` | GitHub personal access (classic) | `ghp_` | `A-Za-z0-9` | 36 |
| `github-refresh-token` | GitHub refresh | `ghr_` | `A-Za-z0-9` | 36 |
| `github-server-token` | GitHub server-to-server | `ghs_` | `A-Za-z0-9` | 36 |
| `github-user-token` | GitHub user-to-server | `ghu_` | `A-Za-z0-9` | 36 |
| `gitlab-pat` | GitLab personal access | `glpat-` | `A-Za-z0-9_-` (classic), or `A-Za-z0-9_-` then `.<2 [0-9a-z]>.<9 [0-9a-z]>` or `.<9 [0-9a-z]>` (routable) | 20, or 27–300 |
| `gitlab-runner-token` | GitLab runner | `glrt-` | `A-Za-z0-9_-` | 20 |
| `gitlab-trigger-token` | GitLab pipeline trigger | `glptt-` | `0-9a-f` | 40 |
| `google-api-key` | Google API key | `AIza` | `A-Za-z0-9_-` | 35 |
| `google-oauth-access-token` | Google OAuth access | `ya29.` | `A-Za-z0-9_-` | 20–300 |
| `google-oauth-client-secret` | Google OAuth client secret | `GOCSPX-` | `A-Za-z0-9_-` | 28 |
| `groq-api-key` | Groq API | `gsk_` | `A-Za-z0-9` | 52 |
| `hashicorp-vault-token` | HashiCorp Vault service | `hvs.` | `A-Za-z0-9_-` | 90–120 |
| `huggingface-token` | Hugging Face access | `hf_` | `A-Za-z0-9` | 34 |
| `jwt` | JSON Web Token | `eyJ` | three dot-separated base64url parts, the first two starting `eyJ` | 8–4096, 8–4096, 10–4096 |
| `linear-api-key` | Linear API | `lin_api_` | `A-Za-z0-9` | 40 |
| `mailgun-api-key` | Mailgun API | `key-` | `0-9a-f` | 32 |
| `npm-token` | npm access | `npm_` | `A-Za-z0-9` | 36 |
| `openai-api-key` | OpenAI API (legacy) | `sk-` | `A-Za-z0-9` | 48 |
| `openai-project-key` | OpenAI project API | `sk-proj-` | `A-Za-z0-9_-` | 40–200 |
| `postman-api-key` | Postman API | `PMAK-` | `0-9a-f-` | 59 |
| `private-key-block` | PEM private key (`PRIVATE KEY`, `RSA`, `EC`, `OPENSSH`, `ENCRYPTED` …) | `-----BEGIN … PRIVATE KEY-----` | the block through its `-----END` line | body of at least 16 characters, up to 64 KiB |
| `pulumi-token` | Pulumi access | `pul-` | `0-9a-f` | 40 |
| `pypi-token` | PyPI API | `pypi-AgEIcHlwaS5vcmc` | `A-Za-z0-9_-` | 50–200 |
| `replicate-token` | Replicate API | `r8_` | `A-Za-z0-9` | 37 |
| `sendgrid-api-key` | SendGrid API | `SG.` | `A-Za-z0-9_-.` | 66 |
| `shopify-token` | Shopify access (admin, custom, private, shared secret) | `shpat_`, `shpca_`, `shppa_`, `shpss_` | `0-9a-f` | 32 |
| `slack-app-token` | Slack app-level | `xapp-` | `A-Za-z0-9-` | 24–100 |
| `slack-bot-token` | Slack bot | `xoxb-` | `A-Za-z0-9-` | 24–100 |
| `slack-user-token` | Slack user | `xoxp-` | `A-Za-z0-9-` | 24–100 |
| `slack-webhook` | Slack incoming webhook URL | `https://hooks.slack.com/services/` | `A-Za-z0-9/` | 24–80 |
| `square-access-token` | Square access | `sq0atp-` | `A-Za-z0-9_-` | 22 |
| `stripe-restricted-key` | Stripe restricted live | `rk_live_` | `A-Za-z0-9` | 24–99 |
| `stripe-secret-key` | Stripe secret live | `sk_live_` | `A-Za-z0-9` | 24–99 |
| `stripe-webhook-secret` | Stripe webhook signing secret | `whsec_` | `A-Za-z0-9` | 32–64 |
| `twilio-api-key` | Twilio API key SID | `SK` | `0-9a-f` | 32 |

Adding a format is one line of `formats!` in `src/formats.rs` and one row here; a test fails if the
two disagree, and every format gets a positive and a negative test from the table.

## Context detectors

Many secrets have no fixed format but a telling place: the value of a `password` key, the
credentials of an `Authorization` header, the password in a URL. `Scanner::default()` also runs a
detector for each context below. The hit covers the value only, so the key, the scheme or the user
and host stay readable: `password=[ERK:secret-assignment]`, `Authorization: Bearer
[ERK:authorization-header]`, `postgres://app:[ERK:connection-string-password]@db/app`. Where hits
overlap, the finding covers their union and is named by the hit that starts first (of two that
start at the same byte, the longer; of two with the same range, the format's). So
`GITHUB_TOKEN=ghp_…` is a `github-pat`, but `"token": "Bearer ghp_…"` is one `json-secret`.

| Context | Kind | Example | Where a value may span a line end |
| --- | --- | --- | --- |
| HTTP `Authorization`, `Proxy-Authorization` | `authorization-header` | `Authorization: Bearer <credentials>` (the scheme is kept) | never: a header ends at its line end, or at a `\` escape inside a quoted string |
| API key headers (`X-Api-Key`, `X-Auth-Token`, `Private-Token`, `X-Vault-Token` …) | `api-key-header` | `X-Api-Key: <key>` | never |
| Session cookies in `Cookie` and `Set-Cookie` (a name with `sess` in it, or ending in `sid`, `token`, `auth`, `jwt`) | `session-cookie` | `Cookie: theme=dark; sessionid=<value>` | never |
| URL with a password in its user info (non-database schemes) | `url-password` | `https://user:<password>@host/` | never: a URL ends at a blank, a line end, a quote, `<`, `>` or `\`; the user info runs from `://` to the last `@` before the first `/`, `?` or `#` that follows an `@`, and the password from its first `:` to that `@`, so `/`, `?`, `#`, `@` and `:` in it are covered, after digits too (`app:1234#abcd@db`) |
| Database and broker URLs (`postgres`, `mysql`, `mongodb`, `redis`, `amqp` …) and key=value connection strings (`host=… password=…`, `Server=…;Password=…;`) | `connection-string-password` | `postgres://app:<password>@db/app` | never; URLs end as for `url-password`; libpq quoting and backslashes (`'…\'…'`, `ab\cd`), ADO.NET doubled quotes (`"a""b"`) and ODBC braces (`{…}}…}`) are read, and a value cut off inside them is redacted to its line end |
| Quoted key: JSON, and JS or Python literals | `json-secret` | `"password": "<value>"` | a JSON string holds `\n` escapes, not raw line ends: the value is the whole string, and a cut-off one is redacted to its line end; JSON inside a JSON string (`{\"password\":\"…\"}`) is read too, cut off or not. An unquoted value (a number, YAML `"password": x`) is the rest of its line at the start of a line, else it ends as a generic value |
| YAML key at the start of a line or list item | `yaml-secret` | `api_key: <value>` | block scalars (`\|`, `>`, with indicators) through the last line indented more than the key; quoted scalars across lines, and a cut-off one to the end of the input; a plain scalar ends at its line end, or at a blank followed by `#`. A tag or anchor (`!!str`, `&x`) is skipped when a value follows it on its line. One that ends its line is the value (`password: &hunter2`), as is one over 128 bytes, unless the next line is indented deeper or is a `- ` item at the key's column, it is a `!!` or word-only tag (`!Ref`), or it is a Rust type (`token: &str,`, `&'a str`). A dotted key (`spring.datasource.password: …`) may be a `.properties` line: its value runs to the line end, `#` included |
| Shell or `.env` assignment at the start of a line (or after `export `) | `env-secret` | `DB_PASSWORD=<value>` | inside `"…"` or `'…'` (a cut-off one to the end of the input), and after a `\` at a line end. An unquoted value runs to its line end; only for an environment-style key (`DB_PASSWORD`, `[A-Z_][A-Z0-9_]*`) does a blank followed by `#` after the value start a dotenv comment. Any other key (`password=`, `db_password=`) may be a `.properties` or INI line, so its value runs to the line end, `#` and all, and so does a quoted one with more after its closing quote (`password="abc" #x`). `;`, `&`, `\|`, `<`, `>` and blanks are part of it, so `PGPASSWORD=x psql -h db` redacts the command too |
| Any other `key=value`, `key: value`, `key := value`, `key => value` | `secret-assignment` | `--password=<value>`, `?access_token=<value>&` | only inside backticks (a JS template literal); a cut-off quoted value is redacted to its line end. A key at the start of a line before a bare `=` (`db.password = …`, INI) is a `.properties` or INI line: its value runs to the line end, as for `env-secret`. Elsewhere an unquoted value ends at a blank, `,`, `;`, `&` or a quote; brackets opened in it are part of it (`hunter(2)`, `p@ss[w0rd]`), and a closer with none open ends it only where the value could end (`f(password=x)`) |

A key is secret-like when its last word (split at `_`, `-`, `.` and camel case) is `password`,
`passwd`, `passphrase`, `secret` or `token`; `pass` or `pwd` after another word (`DB_PASS`,
`MYSQL_PWD`; `PWD` alone is the working directory); `key` after `api`, `access`, `secret`, `private`,
`client`, `signing` and a few others; or one word ending in one of those (`PGPASSWORD`,
`clientsecret`, `apikey`). Values are read in quotes (`"…"`, `'…'`, and backticks where the syntax
has them) with their escapes (`\"`, `\\`; `''` in YAML single quotes; none in shell single quotes).
A number at the end of a key does not change it: `password2` and `DB_PASSWORD_2` are secret keys.
Blanks after the separator are skipped, after a bare `=` too: `.properties`, INI, dotenv and libpq
trim them, so `db.password= hunter2` holds `hunter2`. A `#` after those blanks is part of the value,
not a comment (`password= #hunter2` holds `#hunter2`, as python-dotenv and Java `.properties` read
it). `KEY=` with nothing after it is empty.

**Where a value ends when a `#` follows it.** Java `.properties` and Python's configparser have no
trailing comments: `password=abc #c` holds `abc #c`. dotenv and YAML do: after a value, a blank
followed by `#` starts a comment. erk reads the comment only where the syntax is clearly dotenv or
YAML: after an environment-style key and `=` (`DB_PASSWORD=abc #c`), an undotted YAML key
(`password: abc #c`) or a quoted key (`"password": abc #c`), ` #c` stays visible. Any other key at
the start of a line before `=`, and a dotted key before `: `, is read as `.properties` or INI: its
value runs to the line end, so `password=abc #c`, `db.password = abc #c`,
`spring.datasource.password: abc #c` and `password="abc" #c` are redacted whole, and so is the
comment of a Python `token = None  # later`. A `\` at the line end continues such a value on the
next line, after a quoted value or in an unclosed template too (`password="abc" \`). A flag
(`--password=x`) is no such line. Code at the start of a line is still no hit when nothing but `;`
follows it (`password = os.environ["X"]`), and neither is a placeholder before a `;` that ends the
line (`this.token = null;`).

**Templates.** A template in a value is read through its closer, blanks, quotes and `#` included,
and values made of several (`{{ a }}{{ b }}`, `{{ a }} {% if p %}…`) are read whole. A statement
(`{% … %}`, `<% … %>` without `=`) may wrap a literal (`{% if prod %}hunter2{% endif %}`), so a
value with one in it runs to the line end, as does a template with no closer on its line. This
holds for `key=value`, `.env`, YAML and quoted-key values, also where the value starts with `{`
(`password: {{ .Values.pw | default "hunter2" }}`, `"password": {{ x | to_json }}`).

When in doubt a value is redacted: a leaked secret is worse than an over-redacted value. False
positives are held down only by these rules, each with a negative test, and each kept narrow
enough that it cannot hide a real secret:

- **The last word decides.** `password_hint`, `passwordless`, `token_count`, `secret_name`,
  `max_tokens`, `next_page_token` and tokenizer settings (`eos_token`, `pad_token`) are not secret
  keys. Case does not matter: `PassWord`, `userPassWord` and `PassPhrase` are secret keys.
- **Placeholders are no hit, as the whole value only.** References and templates are skipped by
  convention, not by proof: a reference names a secret kept elsewhere, and a literal password
  shaped exactly like one is implausible. `NAME` below is an environment variable name,
  `[A-Z_][A-Z0-9_]*`. An empty value; `${NAME}`, `${NAME:-}` anywhere (with a default after `:-` it
  is a hit: the default may be the secret; `${db.password}` is a hit too); `$NAME` only in a `.env`
  or shell value of an environment-style key (`PASSWORD=$PROD_DB`), unquoted or in double quotes.
  Anywhere else `$NAME` is a secret: `password=$HUNTER2X` may be a `.properties` or INI line, which
  reads `$` literally, and in JSON, YAML, a header or a generic `key=value`, `$PASSWORD` is a
  secret. `$ecretP4ss`, `$Ecret99` and `$hunter` are always secrets. A command substitution (`$(…)`,
  a backtick command) is a hit: it may hold the secret (`$(echo -n 'hunter2' | base64)`). The one
  exception is `gh auth token` with nothing added. It is no hit as the whole value
  (`GH_TOKEN="$(gh auth token)"`), as a word after `=` (`--token=$(gh auth token)`), and as the value
  of an environment-style key at the start of a line before a command of plain words
  (`GH_TOKEN=$(gh auth token) gh pr list`). Plain words are letters or digits joined by `-_./,=` and
  quotes, `&&` and `|`; with letters and digits side by side (`hunter2x`), a word that names a secret
  (`--password`), or any other symbol, the whole line is a hit. A literal of letters only, of digits
  only, or of both kept apart by one of those joiners (`hunter`, `12345678`, `hunter-2024`) reads as
  part of a command and is missed. What the shell joins to the command is a hit
  (`$(gh auth token)hunter2x`), but not after a `,`, `]` or `}` that a quote or another of these
  follows (`$(gh auth token),"hunter2x"`), nor in a quote that closes on a later line. Also a hit is the command before a quote more than 1 KiB into its
  line, which can't be told from one that opens there, and what the shell joins to any quoted one-line value of an
  environment-style key (`GH_TOKEN="${X}"hunter2x`), even when the joined text is only a reference
  or a suffix (`TOKEN="$A""$B"`, `SECRET="${APP}"-secret`). A template
  only in its simplest form, at most 256 bytes: `{{ x }}`, `{{ a.b }}`, `{{ .Values.pw }}`, with
  filters that take no arguments (`{{ .Values.pw | b64enc }}`), whitespace control and raw output
  markers (`{{- x -}}`, `<%= x -%>`, `<%== x %>`), the same in `<%= x %>`, `#{x}` (except in shell
  and `.env` values, which read `#{x}` literally), and `%(x)s`. A template with anything more
  (quotes, commas, `=`, parentheses, a literal: `{{ x | default('hunter2') }}`), a statement, and a
  long or unclosed one are hits. A value in angle brackets (`<password>`); `YOUR_API_KEY`-style values; masks
  (`****`, `xxxx`, `...`); `null`, `none`, `true`, `false`, `~`; and well-known defaults such as
  `changeme`, `password` and `secret`, and the type `string` (`"password": "string"` in an API
  example, `token: string` in code). On a `key = value` line they stay placeholders before a `;`
  and blanks that end it (`this.token = null;`, `this.password = password;`); any other value before
  that `;` (`hunter2;`, `accessToken;`, `1234;`) and a quoted string are hits. A known default
  reveals nothing, and redacting every example in the docs would hide what they teach. erk's own
  placeholders are placeholders too, one or more with blanks around them, so redacting twice changes
  nothing; `[ERK:x]hunter2` is a hit. Only a placeholder of a kind the scanner's detectors have counts:
  `password=[ERK:hunter2]` is a hit, as the kind could be the secret.
- **Code is no hit, when it is only names, dots and brackets.** An unquoted value that is a call
  with no arguments (`getpass()`), a call or index with a string argument (`os.environ["X"]`,
  `os.getenv('X')`), or a field of the key's own name on an object whose name starts in lower case
  (`password = args.password`, `"password": process.env.PASSWORD`). Anything else is redacted:
  `hunter(2)`, `p@ss[w0rd]`, `password = new_password`, `secret=top_secret`,
  `password=My.Password`. A comparison (`password == x`) is no assignment.
- **A type in a Rust declaration is no hit** (`struct Frame { node: u32, token: TokenIndex }`,
  `fn new(token: Option<Secret>)`). By convention, not by proof. On one line, the line must start with
  the `struct` or `fn` (after `pub`, `const` or `async`), at most 256 bytes before the key. Over several
  lines, only a field of a `struct` counts: on its own line, at most 8 KiB below a line that starts with
  `struct` and ends in `{`, with only blank lines, `//` comments, one-line attributes and fields that
  read like Rust between them. The type must be a primitive, `String`, `Uuid`, `Arc`, `Box`, `Option`,
  `Rc`, `Vec`, or a name in camel case of up to four words, letters only, with `key` or a secret word
  among them; up to three modules in lower case may come before it (`auth::Token`). Any other value
  there is a hit (`token: hunter2`, `token: Hunter`). On a line that holds only the field, with no
  declaration above it, as in an edit of that line alone or in a `fn` written over several lines, only a
  type that can't pass for a password is no hit: a primitive (`token: u32`), `String`, `Uuid` or another
  of the well-known names, one after its modules (`token: auth::Token`), or a generic
  (`token: Option<Secret>`). A name alone
  (`token: SecretToken`) is a hit there. A literal that is itself such a type is missed:
  `token: SecretHunter` in a declaration, `token: hunter::Token` also on its own line.
- **`id-token: write` is no hit**, nor `read` or `none`: it is a GitHub Actions
  permission. `id-token=write`, any other value under `id-token`, and `write` under any other secret
  name are hits.
- **Prose is no hit.** An unquoted value after `key:` with more words after it on its line (`Enter
  your password: it is on the card`); a YAML plain scalar with a blank inside; an `Authorization`
  value of two words or more whose first is no known scheme; an API key header value with a blank.
  `key:value` with no blank after the colon is a URL or a `user:password` pair, not an assignment,
  unless it is alone on its line or list item and the value looks like a password: one word of 8 to 128
  bytes with a letter and a digit, of letters, digits and `_-.+=!@#$%^&*~` only (`token:hunter2x`).
- **A URL with a user and no password is no hit** (`ssh://git@host`); a token used as the user
  (`https://<token>@host`) is found only if its format is known. A port with no `@` after it is
  no password (`https://host:8443/x`); with one (`https://host:8443/@me`), the digits may be a
  password (`app:2024/abc@db`) and are redacted.

### Names and values apart

In JSON a value is not always next to the name that gives it away. The same names decide in each case,
and a hit is a `json-secret`, or the header's kind:

- **The strings of a list** under a secret name or its plural (`"tokens": ["…"]`, `"api_keys"`), lists
  in it included. Such a list holds words as often as secrets: messages (`"password": ["is too
  short"]`), names (`"secrets": ["DB_PASSWORD"]`), pieces of text (`"tokens": ["the", "cat"]`). So a
  string counts only with at least 6 bytes, a digit and no blank; one that is a secret without a digit
  is missed. Numbers in a list are no hit. In text, a string that starts 64 KiB or more after the `[` is
  not read; in parsed JSON every string is.
- **A header whose value is a list or an object** (`"Set-Cookie": ["…"]`, `"cookie": {"value": "…"}`, a
  list of such objects): its strings, and the `value` member of each object when it is a string, are
  read as the header's values. In text such a string must end within 64 KiB of the first bracket, and a
  list or object of more than 1,024 bytes or 4 levels before `value` ends the look. Under a cookie header
  every string is read, nested ones too (`"cookie": {"raw": "sid=…"}`), as only a session cookie's name
  makes one a hit. Under the other headers only `value` is: `"authorization": {"raw": "Bearer …"}` is missed.
  This adds to the reading of the rest of the line, which is the same as for a header without quotes. So in
  one line of text a cookie in another field after `"cookie": null` or `"cookie": []` is a hit too.
- **A `value` member beside a `name` or `key` member** (`{"name": "DB_PASSWORD", "value": "…"}`, also
  with capitals), when it is a string. In text, `value` may follow with up to 1,024 bytes of strings,
  numbers and words between, or come right before the name; in parsed JSON it may be anywhere in the
  object.
- **Fields of a parsed document**: `Scanner::scan_field` takes the name as a `Field`. `erk scan
  --transcript` and `erk hook` use it, so a secret by its name is found there as in the JSON text.

A number under a secret name is a hit, but under a name that ends in `token` only from 6 digits up:
`"token": 1234` and `"progressToken": 3` are counts, and so is any number with a sign, a fraction or
an exponent. In a text scan a redacted number leaves a
placeholder without quotes, so the text is no longer JSON; `--transcript` and `hook` write a string.
`--log` and `--diff` read each line alone, so a name and a value on two lines are not joined there.

Not read yet: a password given as a separate argument (`-p hunter2`, `--password hunter2`), a
Kubernetes `name:`/`value:` pair in YAML, a YAML plain scalar continued on the next line, a YAML flow
collection (`password: [x]`), a value with no blank after the colon that is shorter than 8 bytes
(`password:hunter2`), longer than 128, has no letter, no digit or any other byte than those listed
above, or is inside a longer line, an `Authorization` scheme erk does not know (`Bot <token>`), and
a YAML plain scalar with blanks (`password: correct horse battery staple`). Values over the 64 KiB cap
(`MAX_QUOTED`) are no hit, which bounds the streaming carry buffer.

## Entropy

A secret with no known format and no telling key can still look random. `Scanner::default()` runs
one more detector, after the format and context ones, that flags such tokens as `high-entropy`:
`deploy with [ERK:high-entropy] today`. A value a format or context detector also finds keeps that
detector's kind (`--password=…` stays a `secret-assignment`). It finds what the others
miss at the price of false positives, so treat its findings as likely, not certain.

The input is cut into words at blanks, quotes, brackets, `,`, `;`, `|`, escapes and any byte that
is not printable ASCII. An escape is `\` with the character after it (`\n`, `\"`, `\\`), plus the
hex digits of `\xXX`, `\uXXXX` and `\UXXXXXXXX`, so a token in a JSON or C string starts after the
escape and the redacted string still parses: `"line one\n[ERK:high-entropy] done"`.

Each run of base64 bytes in a word (`A-Za-z0-9+/_-`, with up to two `=` of padding) is a token. A
word with no random token is also read whole, as a password, when it holds a symbol outside base64
(`!#$%&*.:?@^~`, or `=` that is not padding); after a name and `=` or `:` (`level=…`) only the value
is read. A run of printable bytes that quotes, brackets, `,`, `;` or `|` cut into words with no hit is
read whole too, when it holds two of `!#$%&*?@^~` and nothing that marks it as code (a regular
expression range such as `a-z`, `${`, `$(`, a percent escape, `).`, `?.`, `!.`, `r#"`).

A token is a hit when it is long enough, has the mix of characters its charset needs, and its Shannon
entropy reaches a share of the most a token of its length can have over its charset
(`log2(min(length, charset size))` bits per character):

| Charset | Characters | Must have | Shortest | Share |
| --- | --- | --- | --- | --- |
| hex | `0-9a-f` or `0-9A-F` | a digit and a letter | 32 | 0.75 |
| base64 | `A-Za-z0-9+/_-` (base64, base64url, alphanumeric) | a digit, a lower and an upper case letter | 20 | 0.82 |
| symbols | every byte a word can hold: `A-Za-z0-9!#$%&*+-./:=?@^_~` (79), the whole word | the same, and a symbol outside base64 | 16 | 0.82 |

The thresholds are one table in `src/entropy.rs` (`Thresholds::DEFAULT`). A test generates 1000
random tokens per row below, each with the mix its charset needs, and checks how many are flagged:

| Charset | Length | Flagged, at least |
| --- | --- | --- |
| base64 (alphanumeric) | 20 | 900 |
| base64 (alphanumeric) | 32 | 970 |
| base64 | 20 | 900 |
| base64 | 40 | 970 |
| hex | 48 | 970 |
| symbols | 16 | 900 |
| symbols | 32 | 970 |

Random is not secret: these are random-looking shapes that are no secret, and no hit. Each has a
test; each can also hide a secret of the same shape, which is the price:

- **Hex of a digest's length**: 32, 40, 56, 64, 96 or 128 hex digits (MD5, git and SHA-1, SHA-2) are
  skipped wherever they are, so in practice the hex charset flags runs of 33 or more digits of
  another length. **These are also the lengths of the most common hex keys**: `openssl rand -hex 16`,
  `-hex 20`, `-hex 32` and `-hex 64` print 32, 40, 64 and 128 digits, as do most AES and HMAC keys
  and Rails' `secret_key_base`. Such a key with no key name next to it (`SECRET_KEY_BASE <hex>`, a
  bare line in a file) is missed. What catches it is its key name, through the context detectors:
  `secret_key_base=…`, `"hmac_key": "…"`, `API_SECRET: …`.
- **Digests after a hash label**: `sha256:…`, `h1:…` (go.sum), `sha512-…` and `sha1-…`
  (subresource integrity in `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), `sha512=…`.
  With the rule above this covers `Cargo.lock`, `poetry.lock` and Docker digests.
- **UUIDs** (`8-4-4-4-12` hex digits).
- **Base64 images and data URIs**: a token right after `;base64,`, and base64 that starts like a
  PNG, JPEG, GIF, WebP, PDF, SVG, XML, ICO, WOFF, gzip or zip file. Any other token over 512 bytes
  is skipped too: a blob, not a credential. A PNG or JPEG, and a certificate, certificate request or
  CRL with no `-----BEGIN` line, is also skipped when its base64 is wrapped into lines, of at most 64 KiB:
  in a file, a diff, a log, a list of lines, a string of code or an SVG (`&#10;`). Such a block has to be
  whole: the format says where it ends, and the base64 must end right there. So a cut-off one is read line
  by line, and so is one with another line of base64 right before or after it. A line put between two lines of a JPEG is
  not seen if it is as wide as they are, as the data can be any bytes; in a PNG or a certificate it is.
- **Certificates and public keys**: the body of a PEM block of public material (`CERTIFICATE`,
  `TRUSTED CERTIFICATE`, `X509 CRL`, `CERTIFICATE REQUEST`, `NEW CERTIFICATE REQUEST`,
  `PUBLIC KEY`, `RSA PUBLIC KEY`, `PGP PUBLIC KEY BLOCK`, `PKCS7`, `CMS`, `PGP SIGNATURE`,
  `SSH2 PUBLIC KEY`), through its matching `-----END` line, also inside a JSON string with `\n`
  line ends, in a diff that has the whole block on one side, or with a comment mark, quotes or a time
  stamp around its lines; base64 of such a block (kubeconfig `client-certificate-data:`, a Kubernetes secret's
  `tls.crt:`); and SSH public keys (`ssh-ed25519 AAAA…`, `ssh-rsa AAAA…`, `ecdsa-sha2-… AAAA…`).
  A block of any other label (`EC PARAMETERS`, `ENCRYPTED`, `OPENSSH KEY`, `PGP MESSAGE`, a
  custom one) is read line by line, and so is a public one with no matching `-----END` line or with
  a line in its body that is no base64: a cut-off certificate hides nothing after it. A private key
  block that the `private-key-block` detector finds is skipped here too, so it takes one hit, not
  one per line; any other private key (`PGP PRIVATE KEY BLOCK`) is read line by line. **Base64 of PEM text with a private key** (as kubeconfig `client-key-data:` and a
  Kubernetes secret's `tls.key:` or `tls.pem:` hold it) is a hit whatever its length, wherever the
  key is in it: after a certificate, after `EC PARAMETERS` (`openssl ecparam -genkey`) or after
  `Bag Attributes` (`openssl pkcs12 -nodes`). A token that starts with `LS0tLS1CRUdJTi`
  (`-----BEGIN`) or is over 512 bytes is decoded while it decodes to text, at most 64 KiB, and
  searched for `PRIVATE KEY-----`. **Base64 of any other PEM text** that starts with
  `LS0tLS1CRUdJTi` and decodes to text whole, within those 64 KiB, is read decoded as plain text
  is, and redacted whole when that text has a hit: base64 of an `API KEY` block is caught as the
  block is, while a certificate or public key in it is skipped as above. Longer base64 PEM text with
  no private key in its first 64 KiB is left alone, and decoded text is not decoded again.
- **URLs**: the host and path of a URL (`scheme://` up to `?` or `#`) are skipped, as they are full
  of IDs, but for a Telegram bot token in the path (`/bot<digits>:<token>`, redacted whole). Every
  query and fragment value is read like any other word, so `sig=` (an Azure SAS), `key=`, `code=`
  and any other parameter are checked; a value with percent escapes is decoded first and redacted
  whole. The context detectors also read a URL's user info (`https://user:<password>@host`) and
  keys with a secret-like name (`?access_token=…`, `?api_key=…`). Text glued to a URL (`X=…#https://…`)
  is read as usual. A placeholder in a URL leaves the rest of it read as before, so redacting
  twice changes nothing.
- **Names**: words joined by `-`, `_` or `/`, each in one case or capitalized, short and wordy
  (`iPad`, `macOS`), or in camel case (`v0-rust-Linux-x64-0a1b2c3d`, `AR_x86_64_pc_windows_msvc`,
  `/api/v1/repos/OWNER/NAME`, `iPad-Pro-13-inch-M5-16GB`); tokens whose letters and digits are at
  least 60% words of three letters or more with a vowel (`ed25519PublicKeyFromPem`,
  `protoViewerSha256Field`); and identifiers in camel case whose runs average three characters or
  more with at least 40% of them in vowel-rich words (`lmkPressureX8664Sha256`,
  `h264SpsProfileLevelId`). On random tokens that already pass the other tests, the 60% rule drops
  about 1.6% at 20 characters, 0.3% at 32 and 0.2% at 40; the camel case and name rules together
  drop at most 0.3% at 20 characters and 0.1% at 32 (a test checks these bounds).
- **Paths, dotted names, versions and `key=value`** read as passwords: a word whose parts between
  punctuation are all names, averaging three characters or more (`src/main/Foo2Bar.kt`,
  `png.writeUInt32BE`, `v1.2.3-RC1`), unless it holds two of `!#$%&*?@^~`; a word that is half
  digits or more (coordinates, SVG path data); percent-encoded text (`%20`, or two escapes); and
  `mktemp` names (`/tmp/tmp.81TwxkbMwl`).
- **Alphabets and counters**: a token in which at least a quarter of neighboring pairs are
  consecutive characters (`ABC…XYZabc…xyz0123…`).
- **GitHub node IDs** (`PR_kwDO…`, `PRRT_kwDO…`, `R_kgDO…`), **a provider key prefix on its own**
  (`pypi-AgEIcHlwaS5vcmc`, as in the table above), **Android app directories**
  (`/data/app/~~…==/<package>-…==/`) and **Swift mangled symbols** (`$s10Foundation…`, `_TtC…`):
  a whole word that starts with `$s`, `$S`, `_$s`, `_T0` or `_Tt` and holds only letters, digits,
  `_` and `$`, so `$STORE=<token>` is read. A token of letters and digits alone after such a prefix
  (`_Tt<token>`) is still missed.

**Passwords**: a generated password is caught when it is long enough and its symbols do not cut it
apart. Measured on 10 000 random passwords of 16 to 32 characters per set (any finding / the whole
password redacted): letters, digits and `!@#$%^&*`, 93% / 88%; the same and `-_=+.:?/~`, 92% / 89%;
any printable punctuation, 52% / 44%. A password over every printable symbol is often cut by a
quote, bracket or `,` into words of fewer than 16 characters, and the run is read whole only when it
holds two of `!#$%&*?@^~` and no code marks: reading more runs flags code (`f.run(["up"])).toBe(0`) by
the hundred in a typical repository. A password with no symbol is a base64 token, read from 20
characters.

**Base64 wrapped over several lines** is a token a line, so each gets a placeholder of its own and the
line breaks stay. The last line is often too short to be a token. It is redacted too when the line before
it is a base64 hit of 64 characters or more with no padding (writers wrap at 64, 70 or 76) that ends its
line, and it

- is the next line, has the same before it (an indent, a `+`, `-`, `#` or `//`; after other text, the
  same indent), and is shorter;
- holds only base64, with its padding, up to a line break (`\n`, `\r\n`, or either escaped in a string), the
  end of the input or a closing quote;
- ends like base64: in a whole group of four characters, as far as the width of the line before tells, and
  with no bit set that holds no data. The `+` or `-` of a diff read as plain text is base64 too: it counts as a
  marker, which both lines must have, when the line before has an odd width;
- is no name by the rules above, which a few real names alone on that line still pass (`B8G8R8A8Typeless`,
  `ToASCII=`). With `==` the group is enough. With no padding it is 8 characters or
  more, has a digit, a lower and an upper case letter, and changes between them every 2.25 characters or
  less on average.

So `done`, `README`, `foo=` and `iPhone15` on the next line stay. Of 1000 random values for each length, in
lines of 64 characters, this share of the last lines was taken (2027-01-01, `erk redact`; only values whose
line before it was a hit, which about 1 random line of 64 in 100 is not):

| Last line, padding included | `==` | `=` | no padding |
| --- | --- | --- | --- |
| 4 characters | 100% | 45% | 0% |
| 8 characters | not measured | 87% | 64% |
| 12 characters | 100% | 93% | 74% |
| 16 characters | not measured | not measured | 79% |

What is still missed:

- the rest of those, a last line after one that is no hit itself, and most last lines with their padding
  cut off;
- lines wrapped at an odd width whose last full line starts with `+` or `-`: that is taken for a diff's marker;
- lines under 64 characters, blanks at a line's end, a comma or quotes around each line, `\n` escaped twice,
  and a first line with more than 128 bytes before it;
- `erk scan --diff` and `--log`, and a list of lines in a transcript: they read each line on its own;
- hex, which is read as before.

A last line goes with the line before it: when that one is marked as harmless (`erk harmless`) or dropped by
the classifier, the last line stays too.

Not handled yet: base64 of JSON that is no JWT (`eyJ…` with no dots), which is flagged. The tot classifier seam is in
`src/classifier.rs` (design in `docs/tot-classifier.md`); issue #28 adds the public
`Scanner::with_classifier` / `builtin_with_classifier` wiring, the optional `crates/erk-tot`
adapter and the CLI environment configuration. Base64 PEM tokens over 64 KiB are skipped as blobs,
and public PEM blocks over 64 KiB are read line by line, bounding the entropy detector's spans and
lookahead.

Scanning is linear in the input, base64 PEM decoding included (at most 64 KiB per token); a test
scans 1, 2 and 4 MiB of adversarial inputs under a time cap a quadratic scan cannot meet.

## Classifier seam

`Scanner::default()`, `builtin()`, `Scanner::new()` and `Entropy::default()` attach no classifier,
so scanning without one is unchanged: no call, no error and the same output and report.

`Scanner::with_classifier(classifier: Box<dyn Classifier>, policy: DecisionPolicy) -> Scanner`
builds the built-in detectors under default `Limits` with `classifier` attached to the entropy
detector only; chain `with_limits` to change limits and keep the classifier. The free
`builtin_with_classifier(classifier, policy)` returns the same detector list for `Scanner::new`
when adding detectors such as a known-secret matcher. Provider-format, context and known-secret
hits are never passed to a classifier and never gated by one. It receives the candidate bytes and
a bounded context (at most 256 bytes before and after, with truncation flags; `CONTEXT_BYTES`),
and returns a `Decision` with a calibrated `score` in `0.0..=1.0`, a `confidence` in `0.0..=1.0`,
and static feature contributions that never echo input bytes. Classifiers are pure, synchronous,
deterministic, `Send + Sync`, do no I/O or network work and run only on the user's machine.

`DecisionPolicy` defaults to keeping the hit at score 0.10 or above and requiring confidence 0.75
to suppress a lower score; the thresholds are configurable (`DecisionPolicy::new` or public fields)
and the defaults are provisional pending the owner's decision in tot#13. Any classifier error,
invalid decision, invalid policy, non-finite value, low confidence or panic keeps the detector's hit
(redacts it); only a valid confident low score suppresses it. The interface is `Classifier`,
`Context`, `Decision`, `FeatureContribution`, `DecisionPolicy`, `ClassifyError`, `Verdict` and
`classify_decision`, re-exported from the crate root. The optional `crates/erk-tot` adapter loads
a pinned tot model when built with its `model` feature; the CLI's `tot-classifier` feature
and `ERK_CLASSIFIER_MODEL` / `ERK_CLASSIFIER_PIN` variables configure it. The full design, tot API
mapping, configuration, failure semantics, evaluation numbers and budgets are in
`docs/tot-classifier.md`.

## Known secrets

The `known` module (also re-exported from the crate root) holds the keyed hashes and windowed
matcher for the user's own secrets:

- `enroll(&key, label, secret)` turns a label and 16 to 4096 secret bytes into an `Entry` with only
  keyed HMAC-SHA256 tags and a keyed rolling filter; it never keeps the secret. A store serializes
  `Entry::to_record(&key)` and loads it back with `Entry::from_record(&key, &record)`.
- `Matcher::new(&key, &entries)` validates unique labels, lengths and filters and builds an
  immutable, reusable matcher. `Matcher::find(input)` returns every `KnownHit { label, range }`
  where the whole secret occurs, sorted by `range.start` then label; overlapping hits are all
  returned. `Matcher` implements `Detector`: its kind is `known` (`Kind::of::<Known>()`) and
  `Scanner::new(builtin() + Box::new(matcher))` reports each known hit with kind `known`, the
  placeholder `[ERK:known:<digest>]`, and the entry's label in `Finding::label()` rather than in
  the placeholder. `Finding::label()` is `None` for every other kind. A known hit merged into an
  earlier or longer hit of another kind takes that finding's kind and no label; a known hit that
  is the representative keeps its label. The same secret under two labels merges into one finding
  whose label is the first in the matcher's sorted label order (then detector order).
- A filter hit computes the middle-window tag, and only a window-tag match computes the
  whole-secret tag; both comparisons are constant time, so a filter or single-window match never
  reports a hit. The matcher slides one fixed 16-byte window with a checked-arithmetic rolling
  update and allocates nothing per input byte.

Matching is byte-exact: a changed, escaped, wrapped, encoded or unenrolled secret is missed unless
another detector finds it, and secrets shorter than 16 or longer than 4096 bytes are skipped. The
matcher does no I/O and keeps no secret bytes; erk is a best effort, not a guarantee. The design,
parameters and false-match bounds are in `docs/known-secrets.md`.

## Streaming

`Scanner::stream()` returns a `StreamScanner<'_>` that borrows the scanner (same detectors, limits
and digest key) and redacts input in chunks:

```text
let mut stream = scanner.stream();
let mut out = Vec::new();
for chunk in chunks {
    out.extend_from_slice(&stream.feed(chunk)?);
}
out.extend_from_slice(&stream.finish()?);
// out == scanner.scan(&whole_input)?.redacted
```

- `feed(&[u8]) -> Result<Vec<u8>, ScanError>` appends a chunk and returns the newly emitted
  redacted bytes (empty is fine). An empty chunk is a no-op, and a chunk larger than the internal
  buffer is split into bounded slices; the returned `Vec` holds all output for the chunk.
- `finish(self) -> Result<Vec<u8>, ScanError>` flushes the remaining bytes redacted.
- `buffered_bytes()` is the number of input bytes held internally (the un-emitted window plus the
  already-emitted lead kept as lookbehind context, excluding output just returned). It never
  exceeds `STREAM_CARRY_BYTES` (768 KiB), independent of the input length and chunk sizes.
- Concatenating every `feed` output and the `finish` output equals `Scanner::scan(whole).redacted`
  byte for byte for every chunk split, including secrets split across chunks, multi-pass redaction
  and known-secret `Matcher` hits (same placeholders). The carry keeps enough raw input bytes that
  no future chunk can change an emitted finding or create one overlapping it; the tail is kept in
  input bytes, so placeholder shrinking does not shorten the context.
- `Limits::max_input_bytes` applies to the total bytes fed: the feed that would exceed it returns
  `ScanError::InputTooLarge` and adds nothing. `Limits::max_hits` counts across the stream and
  returns `ScanError::TooManyHits` when exceeded; `InvalidHit` and `Unsettled` pass through, and a
  merged finding over the match-span cap (`ScanError::MergedFindingTooLarge`) becomes
  `StreamCarryExceeded`. A custom `Detector` must report hits and read context within the
  match-span and carry window's bounds; if a full buffer cannot emit safely because a hit spans
  more than the un-emitted tail allows, the stream fails closed with
  `ScanError::StreamCarryExceeded` instead of dropping input or returning a partial result. Unlike
  `Scanner::scan`, a stream cannot retract bytes an earlier `feed` already
  returned when a later `feed` or `finish` fails: stop on the first error and discard the output
  collected so far. Small inputs are scanned on each feed so an error surfaces on the feed that
  carries it.
- Every detector's match span is bounded so the carry is fixed: context values, line values,
  templates, URLs, headers and block scalars are capped at 64 KiB (a longer value is no hit, like
  an entropy token over 512 bytes), private key blocks at 64 KiB of body, base64 PEM tokens at
  64 KiB, JWTs at 4096 bytes per part and known secrets at 4096 bytes. The longest single-pass
  built-in hit is just over 64 KiB (`MAX_DETECTOR_SPAN`, 65,792 bytes); fixed-point redaction can
  merge overlapping hits across a known-secret bridge, so a scan caps any merged finding at
  `MAX_MATCH_SPAN` = 135,680 bytes and fails closed with `ScanError::MergedFindingTooLarge` past
  it. The carry keeps 64 KiB of lookbehind and a trail margin covering one max merged finding plus
  lookahead; the span-proof tests in `src/stream/span.rs` cover every built-in detector's maximum
  fixture and nested-overlap streams. The chunk-carry design is modeled in
  `docs/verification/StreamingCarry.tla`.
- The split tests in `src/stream/splits.rs` cover every built-in detector kind: each provider
  format kind (including JWT, private key blocks and classic/routable GitLab PATs), every context
  kind and high-entropy get a realistic runtime-built sample checked at every two-chunk split point,
  every single-byte chunking, and multi-chunk patterns crossing the secret boundaries with empty
  chunks interleaved. Known-secret matcher samples include 16/19/24-byte secrets at every split,
  a shared-middle-window pair, and a 4096-byte maximum-length secret across representative splits.
  Carry-boundary tests pad past `STREAM_CARRY_BYTES` and place representative secrets from each
  family around the buffer-full, commit and drain boundaries, feeding byte by byte so every secret
  is split at every byte while the carry window flushes.
