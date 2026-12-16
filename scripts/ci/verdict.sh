#!/usr/bin/env bash
# CI's plan and Kani harness list, from ci-verdict.toml, with the pinned ci-verdict
# (scripts/ci/pinned-binary.sh when no action put it on PATH).
#
#   scripts/ci/verdict.sh plan --check rust --check release --check tla --check loom
#   scripts/ci/verdict.sh kani
#
# A pull request's checkout is the merge commit (fetch-depth: 2), so its change is HEAD^1..HEAD.
# Any other event runs every check. A job decides its own steps as its first step (not in a
# separate job: `needs:` would put a whole job in front of `test`, the critical path).
# `kani` prints `kani=<crates>` and appends it to $GITHUB_OUTPUT: a pull request and the merge
# queue run none, a push classifies its diff, anything else (a dispatch, a schedule) runs none,
# except `*_dispatch` runs every harness. A repository whose first commit has no parent runs
# every harness there too (all its files are new), as the old changes.sh classified them.
#
# Env: EVENT (github.event_name); CI_VERDICT overrides the binary path (tests); GITHUB_OUTPUT
# when set receives the lines.
set -euo pipefail
cd "$(dirname "$0")/../.."

if [[ -n "${CI_VERDICT:-}" ]]; then
  bin=$CI_VERDICT
elif command -v ci-verdict >/dev/null 2>&1; then
  bin=$(command -v ci-verdict)
else
  bin=$(scripts/ci/pinned-binary.sh tinkworks/ci-verdict)
fi

has_parent() { git rev-parse -q --verify HEAD^1 >/dev/null 2>&1; }

plan() {
  local arg passthrough=0
  for arg in "$@"; do
    case "$arg" in
      --paths | --paths=* | --all) passthrough=1 ;;
    esac
  done
  if [[ "$passthrough" == 1 ]]; then
    "$bin" plan "$@"
  elif [[ "${EVENT:-}" == pull_request ]]; then
    "$bin" plan --base HEAD^1 "$@"
  else
    "$bin" plan --all "$@"
  fi
}

kani_empty() {
  printf 'kani=\n'
  [[ -z "${GITHUB_OUTPUT:-}" ]] || printf 'kani=\n' >>"$GITHUB_OUTPUT"
}

kani() {
  local event=${EVENT:-}
  case "$event" in
    pull_request | merge_group)
      if has_parent; then
        "$bin" kani --base HEAD^1 --event "$event"
      else
        kani_empty
      fi
      ;;
    push)
      if has_parent; then "$bin" kani --base HEAD^1 --event push; else "$bin" kani --all; fi
      ;;
    *_dispatch)
      "$bin" kani --all
      ;;
    *)
      if has_parent; then "$bin" kani --base HEAD^1 --event "$event"; else "$bin" kani --all; fi
      ;;
  esac
}

case "${1:-}" in
  plan)
    shift
    plan "$@"
    ;;
  kani)
    (($# == 1)) || { echo "usage: scripts/ci/verdict.sh kani" >&2; exit 2; }
    kani
    ;;
  *)
    echo "usage: scripts/ci/verdict.sh (plan [ARGS...] | kani)" >&2
    exit 2
    ;;
esac
