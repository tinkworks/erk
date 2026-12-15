# erk-scan

Finds secrets in bytes and redacts them: one call takes text and returns it with each secret
replaced by a placeholder such as `[ERK:github-pat]`, plus a report of each secret's kind and
position that never holds the secret itself. See the crate docs (`src/lib.rs`) for the API.

erk is a best effort, not a guarantee: a secret in a format no detector knows passes through
unchanged, and a pattern can match text that is not a secret. Read what it reports before relying on it.

## Provider key formats

`Scanner::default()` runs a detector for each format below. A key is found when:

- its prefix does not directly follow a letter, a digit or `_`;
- its body is a whole run of the class, with a length in the range shown (a shorter or a longer run
  is no hit); and
- the next byte is not a letter, a digit or `_`.

The kind is the name in the placeholder (`[ERK:<kind>]`). Examples in the tests are made at run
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
| `gitlab-pat` | GitLab personal access | `glpat-` | `A-Za-z0-9_-` | 20 |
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
[ERK:authorization-header]`, `postgres://app:[ERK:connection-string-password]@db/app`. Where a
provider key format also matches, the format's kind names the finding.

| Context | Kind | Example | Where a value may span a line end |
| --- | --- | --- | --- |
| HTTP `Authorization`, `Proxy-Authorization` | `authorization-header` | `Authorization: Bearer <credentials>` (the scheme is kept) | never: a header ends at its line end, or at a `\` escape inside a quoted string |
| API key headers (`X-Api-Key`, `X-Auth-Token`, `Private-Token`, `X-Vault-Token` …) | `api-key-header` | `X-Api-Key: <key>` | never |
| Session cookies in `Cookie` and `Set-Cookie` (a name with `sess` in it, or ending in `sid`, `token`, `auth`, `jwt`) | `session-cookie` | `Cookie: theme=dark; sessionid=<value>` | never |
| URL with a password in its user info (non-database schemes) | `url-password` | `https://user:<password>@host/` | never: a URL ends at a blank |
| Database and broker URLs (`postgres`, `mysql`, `mongodb`, `redis`, `amqp` …) and key=value connection strings (`host=… password=…`, `Server=…;Password=…;`) | `connection-string-password` | `postgres://app:<password>@db/app` | never; libpq `'…'` quoting with `\'` and `\\` is read |
| Quoted key: JSON, and JS or Python literals | `json-secret` | `"password": "<value>"` | a JSON string holds `\n` escapes, not raw line ends: the value is the whole string; JSON inside a JSON string (`{\"password\":\"…\"}`) is read too |
| YAML key at the start of a line or list item | `yaml-secret` | `api_key: <value>` | block scalars (`\|`, `>`, with indicators) through the last line indented more than the key; quoted scalars across lines; a plain scalar ends at its line end |
| Shell or `.env` assignment at the start of a line (or after `export `) | `env-secret` | `DB_PASSWORD=<value>` | inside `"…"` or `'…'`, and after a `\` at a line end |
| Any other `key=value`, `key: value`, `key := value`, `key => value` | `secret-assignment` | `--password=<value>`, `?access_token=<value>&` | only inside backticks (a JS template literal); a cut-off quoted value is redacted to its line end |

A key is secret-like when its last word (split at `_`, `-`, `.` and camel case) is `password`,
`passwd`, `passphrase`, `secret` or `token`; `pass` or `pwd` after another word (`DB_PASS`,
`MYSQL_PWD`; `PWD` alone is the working directory); `key` after `api`, `access`, `secret`, `private`,
`client`, `signing` and a few others; or one word ending in one of those (`PGPASSWORD`,
`clientsecret`, `apikey`). Values are read in quotes (`"…"`, `'…'`, and backticks where the syntax
has them) with their escapes (`\"`, `\\`; `''` in YAML single quotes; none in shell single quotes).

False positives are held down by these rules, each with a negative test:

- **The last word decides.** `password_hint`, `passwordless`, `token_count`, `secret_name`,
  `max_tokens`, `next_page_token` and tokenizer settings (`eos_token`, `pad_token`) are not secret
  keys.
- **Placeholders are no hit.** An empty value; `${PASSWORD}`, `$PASSWORD`, `$(cmd)` and backticks in
  shell; templates (`{{ x }}`, `%(x)s`, `<%= x %>`); a value in angle brackets (`<password>`);
  `YOUR_API_KEY`-style values; masks (`****`, `xxxx`, `...`); `null`, `none`, `true`, `false`, `~`;
  and well-known defaults such as `changeme`, `password` and `secret`. A known default reveals
  nothing, and redacting every example in the docs would hide what they teach. erk's own
  `[ERK:…]` is a placeholder too, so redacting twice changes nothing.
- **Code is no hit.** An unquoted value that is a call or an index (`getpass()`, `env["X"]`) or that
  names the key again (`self.password = password`, `password = args.password`). A comparison
  (`password == x`) is no assignment. A variable with another name (`password = new_password`) is
  redacted: erk cannot tell a name from a value, and redacting too much is the safer error.
- **Prose is no hit.** An unquoted value after `key:` with more words after it on its line (`Enter
  your password: it is on the card`); a YAML plain scalar with a blank inside; an `Authorization`
  value of two words or more whose first is no known scheme; an API key header value with a blank.
  `key:value` with nothing after the colon is a URL or a `user:password` pair, not an assignment.
- **A URL with a user and no password is no hit** (`ssh://git@host`); a token used as the user
  (`https://<token>@host`) is found only if its format is known.

Not read yet: a password given as a separate argument (`-p hunter2`, `--password hunter2`), a
Kubernetes `name:`/`value:` pair, a YAML plain scalar continued on the next line, and values in JSON
numbers (`"password": 12345`).
