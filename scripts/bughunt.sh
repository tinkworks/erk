#!/usr/bin/env bash
# Bug-hunting session: run the workspace's tear properties and model tests at a fresh random
# seed per iteration for a stated time, stopping at the first failure (docs/bug-log.md,
# docs/development.md#property-and-model-tests).
#
#   SECONDS=300 scripts/bughunt.sh          5 minutes (the stated time per release; the default)
#   SECONDS=900 scripts/bughunt.sh          a longer session
#   make bughunt                            the same, through the Makefile
#
# Environment:
#   SECONDS          session time in seconds (default 300)
#   PBT_MAX_RUNS     cases per property per seed (default 50000)
#   PBT_FAILURE_DIR  where tear saves failures (default .tear-failures/; `none` disables it)
#
# Each iteration runs one `cargo test --workspace --lib -- props model` at a new PBT_SEED read
# from /dev/urandom. An iteration finishes before the next starts, so a session ends just after
# SECONDS, never in the middle of a seed. Success prints one line per seed and a summary; a
# failure prints the seed, the replay line and the full cargo output, and exits with cargo's
# non-zero status. It never retries a failed seed. Nothing is written outside the target,
# tear's failure store and a temporary log removed on exit.
set -euo pipefail

# Bash's own SECONDS counter starts at 0 when the caller set none, or at the value exported in
# the environment (`SECONDS=300 scripts/bughunt.sh`). Capture it before any work.
requested=${SECONDS:-0}
# A stray replay token would turn every iteration into a single-case replay instead of a session.
unset PBT_REPLAY

case "$requested" in
  '' | 0) duration=300 ;;
  *[!0-9]*)
    echo "bughunt: SECONDS must be a positive integer, got '$requested'" >&2
    exit 2
    ;;
  *) duration=$requested ;;
esac

max_runs=${PBT_MAX_RUNS:-50000}
case "$max_runs" in
  '' | 0 | *[!0-9]*)
    echo "bughunt: PBT_MAX_RUNS must be a positive integer, got '$max_runs'" >&2
    exit 2
    ;;
esac

cd "$(dirname "$0")/.." || exit 1

start=$(date +%s)
log=$(mktemp "${TMPDIR:-/tmp}/erk-bughunt.XXXXXX")
trap 'rm -f "$log"' EXIT

tests=0
cases=0
iterations=0
seeds=()
while :; do
  now=$(date +%s)
  elapsed=$((now - start))
  ((elapsed < duration)) || break

  seed=$(od -An -N8 -tu8 /dev/urandom | tr -d '[:space:]')
  case "$seed" in
    '' | *[!0-9]*)
      echo "bughunt: could not read a random seed from /dev/urandom" >&2
      exit 2
      ;;
  esac

  echo "bughunt: seed=$seed starting (${elapsed}s of ${duration}s)"
  run_start=$(date +%s)
  status=0
  PBT_SEED="$seed" PBT_MAX_RUNS="$max_runs" cargo test --workspace --lib -- props model >"$log" 2>&1 || status=$?
  run_elapsed=$(($(date +%s) - run_start))
  if ((status != 0)); then
    echo "bughunt: FAIL seed=$seed (${run_elapsed}s) -- record this finding in docs/bug-log.md" >&2
    echo "bughunt: rerun seed: PBT_SEED=$seed PBT_MAX_RUNS=$max_runs cargo test --workspace --lib -- props model" >&2
    grep -E 'PBT_REPLAY=' "$log" >&2 || true
    cat "$log" >&2
    exit "$status"
  fi

  ran=$(awk '/^running [0-9]+ tests?$/ { n += $2 } END { print n + 0 }' "$log")
  tests=$((tests + ran))
  cases=$((cases + ran * max_runs))
  iterations=$((iterations + 1))
  seeds+=("$seed")
  echo "bughunt: seed=$seed ok tests=$ran cases=$((ran * max_runs)) (${run_elapsed}s)"
done

echo "bughunt: session done iterations=$iterations tests=$tests cases=$cases (tests x PBT_MAX_RUNS) elapsed=$(($(date +%s) - start))s stated=${duration}s max_runs=$max_runs"
echo "bughunt: seeds ${seeds[*]}"
