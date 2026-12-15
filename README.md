# erk

Finds and removes secrets from text before it leaves your machine: transcripts, diffs, logs.

## Status

Nothing works yet. This repository is the build setup (CI, Bazel, fuzzing, verification tooling) plus
a plan. There is no scanner, no redaction and no release. Do not rely on it to protect anything.

erk will never be a guarantee. It is a best effort to find secrets, and a miss is possible.

## What it will do

erk is a library and a command-line tool. It reads text, finds secrets in it, and writes the text
back with each secret replaced by a stable placeholder. It also writes a report of where each hit
was, and never the secret itself. It will work on a stream, so a long transcript does not have to fit
in memory.

It will find secrets in four ways:

- Known provider key formats and patterns.
- Entropy: strings that look random.
- Context: `key=value`, headers, URLs and connection strings.
- Your own known secrets, matched by keyed hashes (HMAC over windows of text). erk keeps only the
  hashes, never the secrets in clear. Later, small decision models from
  [tinkworks/tot](https://github.com/tinkworks/tot) will help tell a secret from look-alike text.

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
