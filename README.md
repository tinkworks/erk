# erk

Finds and removes secrets from text before it leaves your machine: transcripts, diffs, logs.

## Status

The scanner and the `scan` and `redact` commands below work on a file or on stdin. Streaming,
matching your own known secrets and a release are not there yet. A failure to scan (an unreadable
input, or an input over the scanner's limit) is reported on stderr with nothing written, so
unscanned text never passes through these commands by mistake.

erk will never be a guarantee. It is a best effort to find secrets, and a miss is possible.

## What it does

erk is a library and a command-line tool. It reads text, finds secrets in it, and writes the text
back with each secret replaced by a stable placeholder. It also writes a report of where each hit
was, and never the secret itself. It is planned to work on a stream too, so a long transcript does
not have to fit in memory.

It finds secrets by:

- Known provider key formats and patterns.
- Entropy: strings that look random.
- Context: `key=value`, headers, URLs and connection strings.
- Planned: your own known secrets, matched by keyed hashes (HMAC over windows of text). erk keeps
  only the hashes, never the secrets in clear. Later, small decision models from
  [tinkworks/tot](https://github.com/tinkworks/tot) will help tell a secret from look-alike text.

## Usage

### Commands

| Command | What it does |
| --- | --- |
| `erk inspect` | Event-bus demo: synthetic producers with a live counter report. |
| `erk redact` | Redact a file or stdin and write the redacted text to stdout. |
| `erk scan` | Report each secret in a file or stdin, without printing the text. |

Both `scan` and `redact` take an optional file; omit it or pass `-` to read stdin:

```console
erk scan transcript.txt
cat transcript.txt | erk redact -
erk scan --json transcript.txt
erk redact --json < transcript.txt
```

`scan` prints one line per finding, `source:line:col kind placeholder` (line and byte column),
and nothing when the input is clean. `redact` writes the redacted bytes, so non-UTF-8 input
passes through apart from the redactions. With `--json`, both print instead
`{"source": ..., "findings": [{"kind", "placeholder", "start", "end"}], "count": N}`, where
`start` and `end` are byte offsets in the input and `source` is `null` for stdin. No command
ever prints a secret.

Exit codes are the same for both: `0` when nothing was found, `1` when at least one secret was
found (for `redact` the redacted output is still written), and `2` on error, with the message
on stderr and nothing on stdout.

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

See [AGENTS.md](AGENTS.md) for the rules and commands, and [docs/](docs/) for the build, CI,
fuzzing and verification notes. The repository started from
[tinkworks/rust-build](https://github.com/tinkworks/rust-build).

## License

Licensed under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE-FSL.md)
(FSL-1.1-ALv2): the source is available, you may use it for anything except a competing service, and
each version becomes Apache-2.0 two years after its release. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this project by you is licensed the same way.
