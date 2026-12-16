# Versioning and pinning

This page covers erk's version numbers, changelog and release rules, the versions of its
independent contracts (report JSON, known-secret store, hook JSON and the tot classifier seam),
and how waaagh and mek should pin erk. The stable interface itself is in [api.md](api.md).

## Current status

- **Workspace version:** `0.1.0` in the root `Cargo.toml` (`[workspace.package] version`). Every
  workspace crate inherits it, and the internal path dependencies carry exact `=0.1.0` pins
  (`erk-core`, `erk-scan`, `erk-store`, `erk-testkit`, `erk-tot`). One version covers the whole
  workspace.
- **No release has been cut yet:** there are no `v*` tags. The release tooling exists
  (`Makefile` target `release`, `scripts/release/`); the first release will be cut with it.
- **Changelog fragments pending:** the fragments in `changelog.d/` are folded into `## [Unreleased]`
  in `CHANGELOG.md` by the next release.
- **crates.io publishing is approved in principle for public library crates only:** the owner
  decided (2026-12-15, issue #33) to publish `erk-scan` (and `erk-store` if it stays a public
  library) to crates.io, keeping the CLI on its GitHub/Homebrew/container channels. No crate is
  on crates.io yet: every crate still inherits `publish = false`, and the first publish is an
  owner console step at erk's next release. See "crates.io publishing" below.
- **Toolchain:** `rust-version = "1.100"` in `Cargo.toml` and `clippy.toml`, with
  `rust-toolchain.toml` pinned to `1.100.1`; edition 2024; license `FSL-1.1-ALv2`. The MSRV
  follows the pinned toolchain (see [development.md](development.md#msrv)); a published library
  crate may declare an older `rust-version` only with a CI job that tests it.

This documentation update does not bump the version, edit a manifest, cut a release, push a tag
or publish anything.

## Crate versioning policy

erk follows [Semantic Versioning](https://semver.org/), with Cargo's 0.x rule before 1.0:

- **While the version is 0.x (currently 0.1.0):** per Cargo's SemVer compatibility rule, a minor
  bump (`0.1` to `0.2`) may include breaking changes, and a patch bump (`0.1.0` to `0.1.1`) is
  compatible and may add or fix things. This repository uses that rule as follows: a breaking
  change bumps the minor version and resets patch to 0; a backward-compatible addition or fix
  bumps the patch version. The first published version is 0.1.0.
- **From 1.0 onward:** ordinary SemVer. A breaking change bumps the major version; backward-
  compatible additions bump the minor version; fixes bump the patch version.
- **What counts as breaking:** removing or renaming a public item; changing a public function's
  parameters, return type or behavior incompatibly; changing an existing detector kind name;
  changing an existing error variant's meaning; changing a report JSON, store file or key file
  format incompatibly; changing a documented CLI flag, output shape or exit code incompatibly.
  New items, new detector kinds, new additive methods, new `#[non_exhaustive]` error variants
  and new optional report fields are additive within the current compatible version.
- **Once a crate is published,** CI's `semver` job runs `cargo semver-checks` through
  `scripts/release/publish.sh api`: on a pull request it checks a released crate at its published
  version as a minor release, so any breaking change fails until the version is bumped (or the PR
  is labeled `breaking-change`, which skips the check so a release PR can carry the bump).
  `scripts/release/publish.sh semver` runs the same check on a release against a pending crate's
  last release.
- All workspace crates share one version and move together; consumers should not mix crate
  versions from different workspace revisions.

### Releasing and bumping

Releases are made from a verified green `main`:

- `make release VERSION=X.Y.Z` runs `scripts/release/release.sh X.Y.Z`. It creates a branch
  `release/vX.Y.Z` from `origin/main`, calls `scripts/release/set-version.sh` to set the workspace
  version and the exact `=X.Y.Z` internal pins, refreshes lockfiles without upgrading
  dependencies (`cargo update --workspace --offline`), folds `changelog.d/` fragments and
  `CHANGELOG.md`'s Unreleased entries into the release section (`scripts/release/changelog.sh
  cut`), commits, pushes and opens the release pull request. The release workflow runs the full
  build, package and smoke test as a dry run on that PR. Merging the release PR publishes the
  release with tag `vX.Y.Z`: GitHub release archives for the shipped targets, container image,
  provenance and checksums; if any crate is publishable, the same workflow publishes it to
  crates.io (see below). The tag is created last, once the draft release is published.
- The manual path is `scripts/release/bump.sh X.Y.Z [--push]`: it updates the version, commits,
  creates the annotated `vX.Y.Z` tag, and with `--push` pushes commit and tag atomically. Tags are
  immutable: an existing tag fails the release.
- Version bumps are made by the release process, not by feature or docs pull requests. The
  release section's date and contents come from the fragments; `make release` requires a clean
  working tree and `origin/main`.
- The release workflow also checks setup with `scripts/release/preflight.sh` before building:
  it warns when the `release` environment (or `crates-io` when a crate is publishable) is missing,
  and fails a release when a publishable crate has no version on crates.io yet. One-time setup is
  `scripts/release/setup-github.sh` for the GitHub environments (`release` and `crates-io`,
  deployable only from branch `main` and tags `v*`), plus the Homebrew tap token and first-publish
  steps described below.

### Changelog policy

User-visible changes add one fragment, `changelog.d/<slug>.<kind>.md`, where `<kind>` is one of
`added`, `changed`, `deprecated`, `removed`, `fixed` or `security` (the Keep a Changelog
headings). The body is one or more `- ` bullets, with continuation lines indented two spaces, in
the voice of existing entries: what a user notices, not how it was done. Use the PR's topic or
issue as the slug. The rules are in [changelog.d/README.md](../changelog.d/README.md).

- Never edit `CHANGELOG.md` directly. `scripts/release/release.sh` folds the fragments into the
  release's `## [X.Y.Z] - date` section and deletes them; `CHANGELOG.md` keeps `## [Unreleased]`
  in between releases.
- Tests, docs, CI and scripts need no fragment. A PR that changes shipped code (`crates/`,
  `apps/`) with nothing to tell users takes the `no-changelog` label or a `No changelog: <reason>`
  line in its body.
- CI checks fragment names and bodies with `scripts/release/changelog.sh check` and
  `scripts/ci/fragment.sh`.
- This documentation PR changes no shipped code and needs no fragment.

## Independent contract versions

The crate version and the formats below can move independently. Each version is bumped only when
its own compatibility rule says so; a change to a format is also called out in the changelog and
follows the crate's SemVer policy.

### Report JSON (`version` 1)

The report schema is [report.schema.json](report.schema.json) and its current integer version is
`1`, written by `erk-scan`'s `REPORT_JSON_VERSION` and by every `erk --json` summary. It is
independent of the crate version.

- **Within version 1 (additive):** new optional finding fields may be added; new detector kind
  names may appear in `kind`; existing fields keep their names, types and meaning. Consumers must
  check `version`, ignore unknown optional fields and treat unknown `kind` names generically.
- **Breaking changes bump the integer `version`** (for example removing or renaming a field,
  changing a field's type or meaning, adding a required field, or changing a position shape
  incompatibly). `REPORT_JSON_VERSION`, the schema, the CLI summaries and the docs change
  together.
- `Report::to_json` and `erk scan`/`erk redact --json` share the schema; the CLI adds a newline
  and the transcript (`line`, `field`) and diff/log (`path`, `line`, `column`) finding shapes.
- No report ever contains secret bytes; `label` is user-chosen enrollment data, not input.

### Known-secret store and key files

The known-secret store format and key file are separate file contracts, both independent of the
crate version and documented in [known-secrets.md](known-secrets.md) and the
[erk-store README](../crates/erk-store/README.md).

- **Store file (`known.json`):** JSON `{"version":1,"entries":[...]}` with entries sorted by
  label. The integer `version` is the store format version (currently `1`; the constant is private
  to `erk-store`). Loading a version other than 1 fails with `StoreError::UnsupportedVersion`;
  malformed JSON, shapes, labels, hex fields or lengths fail with a typed `StoreError`. An
  incompatible format change bumps the store `version` and needs a documented migration; a new
  optional field could be added only if old readers can still validate the file (they currently
  require the exact shape, so any shape change bumps the version).
- **Key file (`key`):** exactly 32 raw bytes (`KEY_LEN`), with no version header, mode 0600 on
  Unix inside a 0700 directory when erk creates it; an existing key with group or other permission
  bits is refused. The file format has no version field; changing the key length or meaning is a
  breaking change that means starting a new key and re-enrolling, since HMAC tags cannot be
  re-keyed from hashes. The key is never exposed by the library, logged or stored in `known.json`.
- **Hash scheme:** domain-separated HMAC-SHA256 strings carry their own `v1` marker
  (`erk:secret:v1`, `erk:window:v1`, `erk:len:v1`, filter base and offset domains). Changing the
  scheme is an incompatible change requiring new domain versions, new key or re-enrollment, never
  a silent re-interpretation of old entries.

### Claude Code hook JSON

`erk-scan`'s `hook` module and `erk hook` speak Claude Code's command-hook JSON contract, whose
event names and decision fields are defined by the Claude Code hooks reference (fetched
2026-12-15; table in [claude-code-hook.md](claude-code-hook.md)). That external contract is
versioned by Claude Code, not by erk; erk's handling of it changes with the crate version and
changelog. `HookJsonError` is `#[non_exhaustive]`.

### tot classifier seam and models

The classifier seam (`Classifier`, `Context`, `Decision`, `FeatureContribution`,
`DecisionPolicy`, `Verdict`, `ClassifyError`, `CONTEXT_BYTES`, `classify_decision`) is public
contract in `erk-scan` and follows the crate's SemVer policy; design in
[tot-classifier.md](tot-classifier.md).

- **No model file ships in erk.** Model files, model loading, runtime selection and the model
  file version/pinning are owned by [tinkworks/tot](https://github.com/tinkworks/tot), outside
  `erk-scan`. erk's seam carries only candidate and bounded context bytes, static names and
  numbers.
- A classifier identifies itself with stable, non-secret `model_id()` and `model_version()`
  strings; consumers record and pin the model separately through tot. The model budget is at most
  1 MiB and the context bound is `CONTEXT_BYTES` (256 bytes per side).
- `DecisionPolicy::DEFAULT` (keep at score 0.10, require confidence 0.75 to suppress) is a
  provisional interface default pending the owner's operating-point decision in tot#13; #28 may
  change the default, which is why it is configurable and documented.
- No classifier is attached by default; `Scanner::default()`, `builtin()` and the CLI behave
  identically without a model. `Scanner::with_classifier` and `builtin_with_classifier` attach a
  classifier to entropy candidates only; the CLI loads an opt-in adapter (`crates/erk-tot`,
  feature `tot-classifier`, pinned git tot-model) only when explicitly configured with
  `ERK_CLASSIFIER_MODEL` and `ERK_CLASSIFIER_PIN`. A model can only suppress entropy candidates;
  provider-format, context and known-secret hits are never gated.

## How waaagh and mek pin erk

Consumers should depend on `erk-scan` (and on `erk-store` only if they manage the known-secret
store themselves), not on the other workspace crates. Because the API is 0.x, pin exact versions
so an upstream release cannot change behavior or break the build unexpectedly.

- **Once crates are published to crates.io** (approved in principle; not yet published): use an
  exact version requirement in the consumer's manifest, for example in its workspace dependencies:
  `erk-scan = "=0.1.0"` (and `erk-store = "=0.1.0"` if used), and commit `Cargo.lock`. An exact
  pin means upgrades are deliberate; update the pin and lockfile in one pull request per release.
  Do not use a floating `*`, `^0.1`, `>=` or branch dependency.
- **Until the first publish** (the current state): pin by git tag or commit revision, or by
  path during local co-development. There are no release tags yet, so today the exact form is a
  commit pin, for example
  `erk-scan = { git = "https://github.com/tinkworks/erk", rev = "<full-commit-sha>" }`, or a
  `path = "../erk/crates/erk-scan"` while working side by side. Once a release is cut and tagged
  `vX.Y.Z`, a tag pin such as
  `erk-scan = { git = "https://github.com/tinkworks/erk", tag = "vX.Y.Z" }` names the release
  directly; commit `Cargo.lock` either way (Cargo records the exact git revision in the lockfile).
  Never depend on a floating branch (`branch = "main"`); never change a tag.
- **Upgrades:** one consumer pull request per erk release bump, updating the pin (version, tag or
  rev) and `Cargo.lock`, with the consumer's full CI green. Read the release's changelog section
  for breaking changes and contract version bumps before merging.
- **Report JSON version alongside the crate version:** consumers that parse CLI or report JSON
  should check the report's `"version"` field (currently `1`) and test against the schema; record
  the expected report schema version next to the pinned crate version. A report schema bump is
  called out in the changelog and comes with the crate version bump. New optional fields and kind
  names are additive within version 1, so consumers should ignore unknown optional fields and
  handle unknown kinds generically.
- **Toolchain:** consumers need Rust `1.100` or newer (`rust-version` in `Cargo.toml`, edition
  2024, resolver 3); the repository pins `1.100.1` in `rust-toolchain.toml`. Keep the consumer's
  lockfile and toolchain compatible with that MSRV.

## crates.io publishing: approved in principle

**Status: approved in principle for public library crates only (owner decision, 2026-12-15,
issue #33).** Publish `erk-scan`, and `erk-store` if it stays a public library; keep the CLI on
its existing GitHub/Homebrew/container release channels and keep the template, CI and testkit
crates (`erk-core`, `erk-attest`, `erk-classify`, `erk-eval`, `erk-testkit`) and the optional
`erk-tot` adapter (which needs the git-pinned `tot-model`) unpublished with `publish = false`.
Publishing uses crates.io trusted publishing after a one-time manual first
publish, then `trustpub_only` is set once the trusted publisher is live. The first publish is an
owner console step at erk's next release, flagged by the owner; until then no crate is published
and consumers pin by git tag or commit revision.

What exists now:

- `[workspace.package] publish = false` in the root `Cargo.toml`, inherited by every crate (each
  member sets `publish.workspace = true`). `scripts/release/publish.sh list` therefore prints
  nothing, the release workflow's `crates-io` job is a no-op, and no crate has been published.
- The release tooling is opt-in and ready: a crate that stops inheriting `publish = false` (drops
  `publish.workspace = true`) becomes publishable, and `scripts/release/publish.sh` then lists,
  packages (`cargo package --locked`), checks semver against released versions and publishes
  pending crates (`cargo publish --locked`) in dependency order; `scripts/release/preflight.sh`
  fails a release if a publishable crate has never been published, because crates.io trusted
  publishing can create a new version of an existing crate but not a new crate.
- First publish is manual: `scripts/release/first-publish.sh` publishes never-published crates
  once with a personal crates.io token that has the `publish-new` scope, prints the trusted
  publisher page and values for each crate (repository owner/name, workflow `release.yml`,
  environment `crates-io`), and tells you to revoke the token and merge the release PR. After
  that, the release workflow publishes through trusted publishing from the `crates-io`
  environment. `scripts/release/setup-github.sh` creates the `release` and `crates-io`
  environments.
- The license is `FSL-1.1-ALv2` (`[workspace.package] license` and `LICENSE-FSL.md`). The
  workspace's `tear-pbt` git dev-dependency is dropped on publish (dev-dependencies without a
  version are not required by published crates); no crate depends on `aws-lc-rs` (TLS/crypto uses
  `ring`).
- The CLI is distributed separately from crates.io: the release workflow builds signed archives
  for the shipped targets with `cargo binstall` metadata in `apps/erk/Cargo.toml`, publishes a
  container image, and updates the Homebrew tap formula.

The decision (2026-12-15, issue #33) is option 1: publish public library crates only
(`erk-scan`, and `erk-store` if needed), keep the CLI on GitHub archives/`cargo binstall`/Homebrew
and the container image, and keep template/CI/testkit crates unpublished. Trusted publishing is
used once live; set `trustpub_only` after the one-time manual first publish. The first publish is
an owner console step at erk's next release, then consumers pin by exact crates.io version (or by
git tag/rev until then).

No registry action (no `publish` flag change, no `cargo publish`, no token setup) is part of this
pull request; the owner performs the first publish at release time.
