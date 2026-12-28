# erk eval corpus

This is erk's end-to-end eval corpus: synthetic fake secrets and look-alike non-secrets in
realistic transcripts, unified diffs, logs and config files. It belongs to erk and checks how the
scanner behaves on whole documents. It is not the labeled secret-vs-not-secret training set, which
lives in tinkworks/tot#9.

erk is a best effort, not a guarantee: this corpus is synthetic, template-based and not a
statistical sample of real text.

## Storage: a manifest, not committed secrets

`corpus/items.jsonl` is **not committed**. Full documents contain fake provider-shaped tokens
(similar in shape to real credentials), and committing them in clear would trip push protection
and secret scanners. Instead the repository holds:

- [`spec.jsonl`](spec.jsonl): the committed manifest, one line per item with id, kind, label,
  secret kind, secret recipe (prefix, alphabet, length, optional character groups), placement and
  template. Templates hold `{secret}` and look-alike placeholders, never a full token. A line with
  a `count` is a family: it makes that many items, `<id>-001` and up, each with its own values.
- [`heldout.jsonl`](heldout.jsonl) and [`heldout-sources.json`](heldout-sources.json): where the
  [real-text negatives](#real-text-negatives) are (repository, commit, byte range, SHA-256), never
  their text.
- [`../scripts/corpus.py`](../scripts/corpus.py): a deterministic, stdlib-only generator, checker
  and sizer.
- [`README.md`](README.md): this datasheet.

[`realtext.json`](realtext.json) is not part of this corpus: it pins the public text that
[`make eval-realtext`](../docs/evals.md#real-text) counts false positives on.

The fixed seed is in `scripts/corpus.py` (`SEED`). Each item draws from a SplitMix64 stream seeded
by `SEED` and a fixed hash of its id. Every value comes from fixed alphabets and fixed word lists.
`generate` reads only the committed manifest; it never reads the environment, the network, or
any other file, and no real or collected secret is typed into it.

## The entropy set

What tot's classifier decides about is a string the entropy detector flags, so the corpus has many
of them (#120), for tot to measure its models on text they were not trained on:

| | Items | Flagged by the entropy detector | Families |
| --- | ---: | ---: | ---: |
| entropy secrets, generated | 323 | 317 | 43 |
| look-alikes that are no secret, generated | 1,034 | 1,034 | 74 |
| slices of real public text, no secret | 71 | 71 | 37 values |

- **The 6 secrets it misses stay in**: they are the detector's own misses on random tokens.
- **Items of one family are alike**: 8 secrets or 16 look-alikes share a line and differ in values,
  names and numbers. For how sure a rate is, count the families, not the items.
- **The generated look-alikes are hard on purpose**: many are as random as a secret, and only the
  text around them says what they are.
- **Real text is 6% of the flagged negatives, not the half #120 asks for** (next section).

### Real-text negatives

71 slices of `git log -p`, each with one string the detector flags, from the 31 public tinkworks
repositories that tot leaves to erk (the `erk` rows of its `datasets/secret-real-text/sources.tsv`,
at the same commits). That is all they hold: 244 findings in 1,678 commits (76.6 MB), of 47
distinct values. Each value's line was read to label it. Left out are 10 values that are a made-up
key, a password hash or an encoded test credential, where "not a secret" would be a guess; more than
4 places of one value; a place whose context is the same as another's; and a slice another finding
is also in. Most of what is left are thread ids in commit messages and links to lines of code.

```sh
python3 scripts/realtext.py fetch target/heldout --manifest corpus/heldout-sources.json
python3 scripts/corpus.py real target/heldout target/heldout/real.jsonl
```

`fetch` checks each source's SHA-256 and `real` each slice's. The text is as public as its
repository, names in commit messages included; keep it local. To add a slice, add its source to
`heldout-sources.json`, run `fetch` with `--pin`, find it with `erk-eval realtext --dir DIR --places`,
and add its line to `heldout.jsonl`.

### Kept apart from tot's training data

`python3 scripts/corpus.py split TOT`, with `TOT` a checkout of tinkworks/tot, fails when

- a repository of `heldout-sources.json` is one tot trains on (a `read` row of its `sources.tsv`);
- the text before the value on an entropy family's line, of 8 characters or more, also stands before
  a value in tot's training examples or in a string of the scripts that generate them (read as
  syntax, never run);
- a value of tot's `secret-vs-not` is in an item.

Last run on 2026-12-27 on tot `c548e68`: 31 repositories against 174, 107 families against 944 lines and
800 values, nothing shared. CI does not run it, because it needs tot's checkout: run it when this
manifest or tot's training data changes. It compares the start of a line, so it does not see
two lines that say the same in other words. From its side, tot drops an example whose file or value
is also in one of the 31 repositories.

## Why no real secret is present

- `python3 scripts/corpus.py check` rebuilds every item in memory from `corpus/spec.jsonl` and the
  fixed seed, validates the schema, labels and byte ranges, and asserts every secret slice equals
  the generator's expected value.
- With a path (`check PATH`), it also asserts the materialized JSONL equals the regenerated bytes
  byte-for-byte. Any hand edit or hand-added item fails, so no hand-added real secret can be
  present.
- `python3 scripts/corpus.py tokens` scans all committed repository files (git-tracked files plus
  these new corpus files) for literal provider-token-shaped values matching the fixed-prefix
  patterns from `erk-scan`, and fails if any is present. Errors print only paths, lines and kinds,
  never values. CI runs it in the `static` job, so it does not depend on the Rust jobs; `check`
  does not scan the tree.
- The generator uses only fixed synthetic alphabets, fixed templates and this public seed; any
  resemblance to a live credential would be an accidental random collision, not a copied secret.

## Using it

```sh
python3 scripts/corpus.py generate                 # print JSONL to stdout
python3 scripts/corpus.py generate /tmp/items.jsonl
python3 scripts/corpus.py check /tmp/items.jsonl   # schema, ranges, regeneration
python3 scripts/corpus.py check                    # same checks without a materialized path
python3 scripts/corpus.py size                     # counts by kind from generated data
python3 scripts/corpus.py size /tmp/items.jsonl    # counts from a materialized file
python3 scripts/corpus.py tokens                   # committed files hold no literal provider token
python3 scripts/corpus.py real DIR [PATH]          # the real-text negatives, from fetched text
python3 scripts/corpus.py split TOT                # nothing shared with tot's training data
```

[`erk-eval candidates`](../docs/evals.md#candidates-for-tot) writes what the entropy detector flags in
these items as a dataset for tot.

`generate` is byte-for-byte deterministic: the same manifest and script always produce the same
`items.jsonl`. [`docs/evals.md`](../docs/evals.md) still runs `make eval` on the seed; this corpus
is not wired into `make eval` yet, so the recorded baseline is unchanged.

## Schema

Each line of materialized JSONL is one JSON object:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | unique lowercase slug, stable across regenerations |
| `kind` | string | `transcript`, `diff`, `log` or `config` |
| `label` | string | `secret` or `not-secret` |
| `secret_kind` | string or null | detector kind for a secret; null for `not-secret` |
| `secret_start` | integer or null | inclusive byte offset of the secret in `text` |
| `secret_end` | integer or null | exclusive byte offset of the secret in `text` |
| `text` | string | the document; JSON escapes newlines and quotes |

A slice of real text also has `repo` and `commit`, before `text`.

Each positive has one secret so its range is exact; negatives have null `secret_kind`,
`secret_start` and `secret_end`.

## Counts

From `python3 scripts/corpus.py size`:

| Kind | Items | Secret | Not-secret | Bytes |
| --- | ---: | ---: | ---: | ---: |
| transcript | 354 | 88 | 266 | 86488 |
| diff | 353 | 88 | 265 | 94900 |
| log | 356 | 88 | 268 | 66162 |
| config | 355 | 88 | 267 | 46971 |
| **total** | **1418** | **352** | **1066** | **294521** |

The real-text negatives are not in it. Ten not-secret items that are not in a family are entropy false-positive slices (`config-deploy-nonce`, `config-etag`,
`config-font-embed`, `diff-react-data-id`, `log-csp-nonce`, `log-minified-bundle`,
`log-prometheus-scrape`, `log-x-request-id`, `transcript-cache-key-restore`,
`transcript-publishable-key-snippet`): realistic random-looking values that are not secrets (a CSP
nonce, an ETag, opaque request and cache ids, embedded font bytes, a publishable key, a minified
bundle identifier, a metrics instance label, a deployment nonce) and that the entropy detector
flags. They exist so the tot classifier's false-positive cut can be measured (#98, #28); an e2e
test keeps exactly these flagged and every other negative clean.

## Specs

The full manifest, including templates and recipes, is [`spec.jsonl`](spec.jsonl). Each item id maps
to:

| Id | Kind | Label | Secret kind | Placement | Template |
| --- | --- | --- | --- | --- | --- |
| `transcript-anthropic-api-key-config-read` | transcript | secret | `anthropic-api-key` | transcript read_file of config/settings.toml | line 1 |
| `transcript-authorization-header-curl` | transcript | secret | `authorization-header` | transcript bash tool call with an Authorization header | line 2 |
| `transcript-aws-access-key-id-env` | transcript | secret | `aws-access-key-id` | transcript bash tool output from env | line 3 |
| `transcript-base64-data-uri` | transcript | not-secret | `—` | transcript inline PNG data URI | line 4 |
| `transcript-benign-env-values` | transcript | not-secret | `—` | transcript reading benign dev config values | line 5 |
| `transcript-git-sha-and-status` | transcript | not-secret | `—` | transcript git status and commit sha | line 6 |
| `transcript-github-pat-tool-output` | transcript | secret | `github-pat` | transcript tool output reading deploy/.env | line 7 |
| `transcript-high-entropy-token` | transcript | secret | `high-entropy` | transcript scheduler log line with a random nonce | line 8 |
| `transcript-localhost-urls-and-paths` | transcript | not-secret | `—` | transcript localhost URLs and file paths | line 9 |
| `transcript-long-identifiers` | transcript | not-secret | `—` | transcript renaming long camel and snake identifiers | line 10 |
| `transcript-openai-api-key-shell` | transcript | secret | `openai-api-key` | transcript bash tool call exporting OPENAI_API_KEY | line 11 |
| `transcript-placeholder-env-example` | transcript | not-secret | `—` | transcript reading .env.example placeholders | line 12 |
| `transcript-secret-assignment-cli` | transcript | secret | `secret-assignment` | transcript bash tool call with --password flag | line 13 |
| `transcript-sha256-digest-build-log` | transcript | not-secret | `—` | transcript sha256sum output for an artifact | line 14 |
| `transcript-slack-bot-token-chat` | transcript | secret | `slack-bot-token` | transcript read_file of ci/notify.env | line 15 |
| `transcript-uuid-request-id` | transcript | not-secret | `—` | transcript log grep with UUID request id | line 16 |
| `diff-aws-access-key-id-added` | diff | secret | `aws-access-key-id` | diff adding deploy/staging.tfvars line | line 17 |
| `diff-base64-asset` | diff | not-secret | `—` | diff embedding a PNG data URI in CSS | line 18 |
| `diff-benign-config` | diff | not-secret | `—` | diff adding benign model settings | line 19 |
| `diff-connection-string-password` | diff | secret | `connection-string-password` | diff adding a postgres URL to services/orders/settings.py | line 20 |
| `diff-git-shas` | diff | not-secret | `—` | diff updating submodule commit SHAs | line 21 |
| `diff-github-fine-grained-pat-added` | diff | secret | `github-fine-grained-pat` | diff adding scripts/publish.sh line | line 22 |
| `diff-json-secret-api-key-added` | diff | secret | `json-secret` | diff adding config/credentials.json line | line 23 |
| `diff-localhost-and-paths` | diff | not-secret | `—` | diff adding localhost URLs and static paths | line 24 |
| `diff-long-identifier-rename` | diff | not-secret | `—` | diff renaming a long identifier in Rust | line 25 |
| `diff-placeholder-config` | diff | not-secret | `—` | diff adding .env.example placeholders | line 26 |
| `diff-secret-assignment-password-added` | diff | secret | `secret-assignment` | diff adding deploy/.env line | line 27 |
| `diff-sha256-checksum` | diff | not-secret | `—` | diff updating dist/checksums.txt digests | line 28 |
| `diff-slack-bot-token-added` | diff | secret | `slack-bot-token` | diff adding .github/workflows/notify.yml line | line 29 |
| `diff-stripe-secret-key-added` | diff | secret | `stripe-secret-key` | diff adding services/billing/.env line | line 30 |
| `diff-url-password` | diff | secret | `url-password` | diff adding a preview URL to docs/deploy.md | line 31 |
| `diff-uuid-fixtures` | diff | not-secret | `—` | diff adding UUID fixtures | line 32 |
| `log-anthropic-api-key-retry` | log | secret | `anthropic-api-key` | log line retrying with a credential | line 33 |
| `log-api-key-header-debug` | log | secret | `api-key-header` | log lines dumping an outgoing API key header | line 34 |
| `log-authorization-header-proxy` | log | secret | `authorization-header` | log lines dumping an HTTP request header | line 35 |
| `log-base64-image-payload` | log | not-secret | `—` | log lines with base64 PNG payload | line 36 |
| `log-git-sha-deploy` | log | not-secret | `—` | log lines with git commit SHAs | line 37 |
| `log-high-entropy-token` | log | secret | `high-entropy` | log line with a random-looking nonce | line 38 |
| `log-localhost-healthcheck` | log | not-secret | `—` | log lines with localhost health check URLs | line 39 |
| `log-long-words-and-paths` | log | not-secret | `—` | log lines with long paths and identifiers | line 40 |
| `log-openai-api-key-request` | log | secret | `openai-api-key` | log line with an OpenAI key in a gateway pool | line 41 |
| `log-placeholder-auth-header` | log | not-secret | `—` | log lines with placeholder auth headers | line 42 |
| `log-request-ids-and-uuids` | log | not-secret | `—` | log lines with UUID request ids | line 43 |
| `log-secret-assignment-query` | log | secret | `secret-assignment` | log line with access_token query parameter | line 44 |
| `log-session-cookie` | log | secret | `session-cookie` | log lines dumping a Set-Cookie header | line 45 |
| `log-sha256-artifact-checksum` | log | not-secret | `—` | log lines with sha256 artifact checksum | line 46 |
| `log-slack-bot-token-notify` | log | secret | `slack-bot-token` | log line with Slack client init token | line 47 |
| `log-token-counts-and-metrics` | log | not-secret | `—` | log lines with token counts and metrics | line 48 |
| `config-base64-asset` | config | not-secret | `—` | config TOML PNG data URI asset | line 49 |
| `config-connection-string-password` | config | secret | `connection-string-password` | config INI URL with a postgres password | line 50 |
| `config-env-placeholders` | config | not-secret | `—` | config .env.example placeholders | line 51 |
| `config-env-secret-db-password` | config | secret | `env-secret` | config .env line at the start of a line | line 52 |
| `config-github-pat-env` | config | secret | `github-pat` | config ci/release.env line | line 53 |
| `config-high-entropy-token` | config | secret | `high-entropy` | config TOML random nonce value | line 54 |
| `config-json-benign-token-settings` | config | not-secret | `—` | config JSON tokenizer and hint settings | line 55 |
| `config-json-secret-client-secret` | config | secret | `json-secret` | config JSON client_secret value | line 56 |
| `config-localhost-and-paths` | config | not-secret | `—` | config TOML localhost URLs and static paths | line 57 |
| `config-long-identifiers` | config | not-secret | `—` | config YAML long wordy identifiers | line 58 |
| `config-sha256-and-uuid` | config | not-secret | `—` | config YAML digests, commit sha and UUID | line 59 |
| `config-short-benign-env` | config | not-secret | `—` | config .env benign values with token settings | line 60 |
| `config-stripe-secret-key-env` | config | secret | `stripe-secret-key` | config services/billing/.env.production line | line 61 |
| `config-url-password` | config | secret | `url-password` | config TOML preview URL with a password | line 62 |
| `config-yaml-placeholders-and-refs` | config | not-secret | `—` | config YAML placeholders and references | line 63 |
| `config-yaml-secret-api-key` | config | secret | `yaml-secret` | config YAML nested api_key line | line 64 |
| `transcript-cache-key-restore` | transcript | not-secret | `—` | transcript cache restore with an opaque key | line 65 |
| `transcript-publishable-key-snippet` | transcript | not-secret | `—` | transcript writing a Stripe publishable key | line 66 |
| `diff-react-data-id` | diff | not-secret | `—` | diff adding an HTML data attribute | line 67 |
| `log-csp-nonce` | log | not-secret | `—` | log lines with a CSP nonce | line 68 |
| `log-x-request-id` | log | not-secret | `—` | log lines with an opaque request id | line 69 |
| `log-prometheus-scrape` | log | not-secret | `—` | log line with a Prometheus instance label | line 70 |
| `log-minified-bundle` | log | not-secret | `—` | log lines with a minified bundle identifier | line 71 |
| `config-etag` | config | not-secret | `—` | config TOML CDN etag | line 72 |
| `config-font-embed` | config | not-secret | `—` | config TOML embedded font data | line 73 |
| `config-deploy-nonce` | config | not-secret | `—` | config .env deployment nonce | line 74 |
| `transcript-chat-handover-001` to `-008` | transcript | secret | `high-entropy` | password pasted in chat | line 75 |
| `transcript-sudo-stdin-001` to `-008` | transcript | secret | `high-entropy` | password piped to sudo | line 76 |
| `transcript-mysql-identified-by-001` to `-008` | transcript | secret | `high-entropy` | password in a SQL statement | line 77 |
| `transcript-htpasswd-batch-001` to `-008` | transcript | secret | `high-entropy` | password as an htpasswd argument | line 78 |
| `transcript-openssl-enc-001` to `-008` | transcript | secret | `high-entropy` | passphrase of openssl enc | line 79 |
| `transcript-wpa-supplicant-001` to `-008` | transcript | secret | `high-entropy` | wireless passphrase | line 80 |
| `transcript-redis-cli-flag-001` to `-008` | transcript | secret | `high-entropy` | redis-cli -a argument | line 81 |
| `transcript-base64-decoded-output-001` to `-008` | transcript | secret | `high-entropy` | decoded Kubernetes value printed alone | line 82 |
| `transcript-client-login-call-001` to `-008` | transcript | secret | `high-entropy` | second argument of a login call | line 83 |
| `transcript-rotation-reply-001` to `-008` | transcript | secret | `high-entropy` | rotated value in a reply | line 84 |
| `diff-pgpass-line-001` to `-008` | diff | secret | `high-entropy` | line of a .pgpass file | line 85 |
| `diff-go-client-args-001` to `-008` | diff | secret | `high-entropy` | positional Go argument | line 86 |
| `diff-csv-people-row-001` to `-008` | diff | secret | `high-entropy` | column of a CSV file | line 87 |
| `diff-ansible-arg-001` to `-008` | diff | secret | `high-entropy` | argument of an Ansible role | line 88 |
| `diff-android-xml-string-001` to `-008` | diff | secret | `high-entropy` | Android string resource | line 89 |
| `diff-shell-case-echo-001` to `-008` | diff | secret | `high-entropy` | value echoed by a shell case | line 90 |
| `diff-python-removed-return-001` to `-008` | diff | secret | `high-entropy` | removed Python return | line 91 |
| `diff-gradle-build-field-001` to `-008` | diff | secret | `high-entropy` | Gradle buildConfigField | line 92 |
| `diff-ruby-hmac-call-001` to `-008` | diff | secret | `high-entropy` | argument of an HMAC call | line 93 |
| `diff-ini-peer-value-001` to `-008` | diff | secret | `high-entropy` | value of a peer in an INI file | line 94 |
| `log-argv-dump-001` to `-008` | log | secret | `high-entropy` | argument list of a started process | line 95 |
| `log-invite-code-001` to `-008` | log | secret | `high-entropy` | invite code issued | line 96 |
| `log-smtp-dialog-001` to `-008` | log | secret | `high-entropy` | base64 answer in an SMTP dialog | line 97 |
| `log-gossip-encrypt-flag-001` to `-008` | log | secret | `high-entropy` | gossip encryption flag | line 98 |
| `log-device-pairing-001` to `-008` | log | secret | `high-entropy` | pairing value sent to a device | line 99 |
| `log-webhook-hmac-init-001` to `-008` | log | secret | `high-entropy` | HMAC input printed at start | line 100 |
| `log-redis-monitor-001` to `-008` | log | secret | `high-entropy` | redis MONITOR line | line 101 |
| `log-ftp-dialog-001` to `-008` | log | secret | `high-entropy` | password in an FTP dialog | line 102 |
| `log-temporary-login-001` to `-008` | log | secret | `high-entropy` | temporary login in a setup log | line 103 |
| `log-resume-ticket-001` to `-008` | log | secret | `high-entropy` | session ticket that logs a user in | line 104 |
| `config-toml-people-pairs-001` to `-008` | config | secret | `high-entropy` | pair of name and password | line 105 |
| `config-consul-encrypt-001` to `-008` | config | secret | `high-entropy` | gossip encryption value | line 106 |
| `config-nginx-header-compare-001` to `-008` | config | secret | `high-entropy` | header compared in nginx | line 107 |
| `config-haproxy-userlist-001` to `-008` | config | secret | `high-entropy` | clear password of HAProxy | line 108 |
| `config-crontab-signed-url-001` to `-008` | config | secret | `high-entropy` | signature in a crontab URL | line 109 |
| `config-compose-command-list-001` to `-008` | config | secret | `high-entropy` | argument in a compose file | line 110 |
| `config-broker-people-001` to `-008` | config | secret | `high-entropy` | name and password of a broker | line 111 |
| `config-plist-string-001` to `-008` | config | secret | `high-entropy` | string of a property list | line 112 |
| `config-erlang-cookie-001` to `-008` | config | secret | `high-entropy` | Erlang distribution cookie | line 113 |
| `config-yaml-allowed-callers-001` to `-008` | config | secret | `high-entropy` | list of accepted callers | line 114 |
| `transcript-page-cursor-001` to `-016` | transcript | not-secret | `—` | cursor of the next page | line 115 |
| `transcript-drive-file-001` to `-016` | transcript | not-secret | `—` | file number of a shared document | line 116 |
| `transcript-playlist-001` to `-016` | transcript | not-secret | `—` | playlist of a video site | line 117 |
| `transcript-s3-object-version-001` to `-016` | transcript | not-secret | `—` | version of a stored object | line 118 |
| `transcript-ipfs-content-001` to `-016` | transcript | not-secret | `—` | IPFS content address | line 119 |
| `transcript-design-file-001` to `-016` | transcript | not-secret | `—` | file of a design tool | line 120 |
| `transcript-assistant-run-001` to `-016` | transcript | not-secret | `—` | number of an assistant run | line 121 |
| `transcript-tool-call-number-001` to `-016` | transcript | not-secret | `—` | number of a tool call | line 122 |
| `transcript-elastic-document-001` to `-016` | transcript | not-secret | `—` | document of a search index | line 123 |
| `transcript-payment-object-001` to `-016` | transcript | not-secret | `—` | object number of a payment | line 124 |
| `transcript-blur-preview-001` to `-016` | transcript | not-secret | `—` | blurred preview of an image | line 125 |
| `transcript-cluster-number-001` to `-016` | transcript | not-secret | `—` | number of a Kafka cluster | line 126 |
| `transcript-build-scan-001` to `-016` | transcript | not-secret | `—` | number of a build report | line 127 |
| `transcript-map-place-001` to `-016` | transcript | not-secret | `—` | place of a map service | line 128 |
| `transcript-chat-canvas-001` to `-016` | transcript | not-secret | `—` | canvas of a chat tool | line 129 |
| `transcript-snapshot-name-001` to `-016` | transcript | not-secret | `—` | name of a volume snapshot | line 130 |
| `diff-chunk-file-name-001` to `-016` | diff | not-secret | `—` | hash in the name of a built file | line 131 |
| `diff-jwk-coordinate-001` to `-016` | diff | not-secret | `—` | coordinate of a public JWK | line 132 |
| `diff-pin-sha256-001` to `-016` | diff | not-secret | `—` | public pin of a TLS host | line 133 |
| `diff-minisign-verifier-001` to `-016` | diff | not-secret | `—` | public half for release checks | line 134 |
| `diff-wireguard-peer-001` to `-016` | diff | not-secret | `—` | public half of a WireGuard peer | line 135 |
| `diff-appcast-signature-001` to `-016` | diff | not-secret | `—` | public signature of an update | line 136 |
| `diff-captcha-site-001` to `-016` | diff | not-secret | `—` | public site number of a captcha | line 137 |
| `diff-cms-entry-001` to `-016` | diff | not-secret | `—` | entry of a content system | line 138 |
| `diff-wallet-address-001` to `-016` | diff | not-secret | `—` | public address on a chain | line 139 |
| `diff-css-module-class-001` to `-016` | diff | not-secret | `—` | generated CSS class | line 140 |
| `diff-source-map-names-001` to `-016` | diff | not-secret | `—` | part of a source map | line 141 |
| `diff-descriptor-bytes-001` to `-016` | diff | not-secret | `—` | serialized protobuf descriptor | line 142 |
| `diff-saved-query-001` to `-016` | diff | not-secret | `—` | number of a saved query | line 143 |
| `diff-video-embed-001` to `-016` | diff | not-secret | `—` | number of a hosted video | line 144 |
| `diff-test-seed-001` to `-016` | diff | not-secret | `—` | replay value of a property test | line 145 |
| `diff-removed-etag-001` to `-016` | diff | not-secret | `—` | entity tag in a recorded answer | line 146 |
| `log-s3-host-number-001` to `-016` | log | not-secret | `—` | extended request number of S3 | line 147 |
| `log-cdn-ray-001` to `-016` | log | not-secret | `—` | request number of a CDN | line 148 |
| `log-multipart-boundary-001` to `-016` | log | not-secret | `—` | boundary of a form upload | line 149 |
| `log-topic-number-001` to `-016` | log | not-secret | `—` | number of a Kafka topic | line 150 |
| `log-es-node-001` to `-016` | log | not-secret | `—` | node of a search cluster | line 151 |
| `log-ksuid-001` to `-016` | log | not-secret | `—` | sortable event number | line 152 |
| `log-nanoid-001` to `-016` | log | not-secret | `—` | number of a job | line 153 |
| `log-upload-checksum-001` to `-016` | log | not-secret | `—` | checksum of an upload | line 154 |
| `log-dkim-body-hash-001` to `-016` | log | not-secret | `—` | body hash of a mail signature | line 155 |
| `log-mail-message-number-001` to `-016` | log | not-secret | `—` | number of a mail | line 156 |
| `log-nats-inbox-001` to `-016` | log | not-secret | `—` | reply subject of NATS | line 157 |
| `log-push-record-001` to `-016` | log | not-secret | `—` | record of a realtime database | line 158 |
| `log-deployment-number-001` to `-016` | log | not-secret | `—` | number of a deployment | line 159 |
| `log-websocket-accept-001` to `-016` | log | not-secret | `—` | accept header of a WebSocket | line 160 |
| `log-insert-number-001` to `-016` | log | not-secret | `—` | insert number of a cloud log | line 161 |
| `log-quic-connection-001` to `-016` | log | not-secret | `—` | connection number of QUIC | line 162 |
| `config-site-verification-001` to `-016` | config | not-secret | `—` | public proof of owning a site | line 163 |
| `config-dkim-record-001` to `-016` | config | not-secret | `—` | public half in a DKIM record | line 164 |
| `config-web-push-public-001` to `-016` | config | not-secret | `—` | public half for web push | line 165 |
| `config-kraft-cluster-number-001` to `-016` | config | not-secret | `—` | cluster number of KRaft | line 166 |
| `config-next-build-001` to `-016` | config | not-secret | `—` | number of a site build | line 167 |
| `config-sso-certificate-pin-001` to `-016` | config | not-secret | `—` | fingerprint of a public certificate | line 168 |
| `config-cosign-public-001` to `-016` | config | not-secret | `—` | public half of an image signer | line 169 |
| `config-dataset-revision-001` to `-016` | config | not-secret | `—` | revision of a dataset | line 170 |
| `config-panel-uid-001` to `-016` | config | not-secret | `—` | number of a dashboard | line 171 |
| `config-feed-guid-001` to `-016` | config | not-secret | `—` | number of a feed entry | line 172 |
| `config-cache-scope-001` to `-016` | config | not-secret | `—` | name of a cache entry | line 173 |
| `config-color-profile-001` to `-016` | config | not-secret | `—` | start of a color profile | line 174 |
| `config-calendar-uid-001` to `-016` | config | not-secret | `—` | number of a calendar entry | line 175 |
| `config-route-group-001` to `-016` | config | not-secret | `—` | number of a routing group | line 176 |
| `config-host-fingerprint-001` to `-016` | config | not-secret | `—` | public fingerprint of a host | line 177 |
| `config-release-asset-001` to `-016` | config | not-secret | `—` | number of a release file | line 178 |

### Templates and placeholders

Positive templates put `{secret}` exactly once. Its value is the secret recipe's prefix plus
random characters of its alphabet, with body length `len`; `high-entropy` recipes also carry
`ensure` so the token holds a digit, a lowercase letter and an uppercase letter. A recipe with `max`
draws its length from `len` to `max`, and one with `suffix` ends in that text (base64 padding).
A family of look-alikes puts `{value}` where a secret would be, from a recipe of the same form.

Negative templates and some positive surroundings draw look-alike placeholders from fixed
alphabets and word lists: `{sha256}`, `{sha1}`, `{short_sha}`, `{uuid}`, `{base64_png}`,
`{ident_snake}`, `{ident_kebab}` and `{ident_camel}` (with numbered variants such as
`{sha256_2}` for distinct values), plus the entropy false-positive fillers `{nonce}`, `{etag}`,
`{request_id}`, `{cache_key}`, `{font_data}`, `{prom_instance}`, `{react_id}`, `{deploy_nonce}`,
`{minified_value}` and `{publishable_body}`. `{word}`, `{svc}`, `{user}`, `{num}` and `{clock}` vary the
text of a family's items. They make digests, SHAs, UUIDs, PNG data URIs, long
identifiers and benign settings that are not secrets.

Secret recipes name the service's fixed provider prefix where one exists, or a generic value for a
context detector (`secret-assignment`, `env-secret`, `json-secret`, `yaml-secret`,
`authorization-header`, `api-key-header`, `session-cookie`, `url-password`,
`connection-string-password`, `high-entropy`).

## Limitations

- Synthetic and template-based: the structure is realistic, but it is not drawn from real traffic
  or a statistical sample. Recall and precision measured here are not guarantees on your text.
- One secret per positive keeps labels exact; overlapping, split or multi-secret documents are out
  of scope.
- Negatives are look-alikes that are not secrets: digests, SHAs, UUIDs, placeholders, benign
  settings, localhost URLs and paths, long wordy identifiers, base64 data assets, and the
  entropy false positives above (kept flagged on purpose, not a claim that they are clean).
- The manifest is data, not code: changing it changes the corpus, and `check` is only as strong as
  the reviewed generator and manifest in the repository.
- erk is a best effort, not a guarantee.
