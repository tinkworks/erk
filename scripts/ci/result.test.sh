#!/usr/bin/env bash
# Table test for result.sh: the wanted verdict (green: exit 0, red: 1, can't tell: 2), the event, then
# the jobs' results. No network: a stand-in `gh` answers what a push asks (the last run on main).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
fail=0
# shellcheck disable=SC2016 # for the stand-in's shell
printf '%s\n' '#!/bin/sh' 'case "$*" in */compare/*) echo "- a merge" ;; *) echo "fedcba9876543210 success" ;; esac' >"$scratch/gh"
chmod +x "$scratch/gh"

bad() {
  echo "FAIL: $*" >&2
  fail=1
}
# Leaves the output in $scratch/out and the summary in $scratch/summary.
check() {
  local want=$1 event=$2 needs=$3 rc=0 code
  case "$want" in green) code=0 ;; red) code=1 ;; *) code=2 ;; esac
  : >"$scratch/summary"
  PATH="$scratch:$PATH" STALE_BASE=off NEEDS=$needs EVENT=$event WORKFLOW=ci.yml REPO=o/r SHA=0123456789ab RUN_ID=1 \
    GITHUB_EVENT_PATH=/dev/null GITHUB_STEP_SUMMARY="$scratch/summary" "$here/result.sh" >"$scratch/out" 2>&1 || rc=$?
  [[ $rc == "$code" ]] || bad "$event $needs -> exit $rc, want $code ($want)"
  [[ "$(head -n 1 "$scratch/summary")" == "## ci: $want at 012345678"* ]] ||
    bad "$event $needs: the summary says: $(head -n 1 "$scratch/summary")"
}
# As GitHub writes `needs`: these jobs skipped, the rest of ci.yml's succeeded.
skipping() {
  jq -n --arg skipped "$*" '
    ("static lint cross features semver test coverage build" | split(" ")) as $jobs
    | ($skipped | split(" ")) as $skip
    | reduce $jobs[] as $j ({}; .[$j] = {result: (if ($skip | index([$j])) then "skipped" else "success" end), outputs: {}})'
}
events=(pull_request push merge_group workflow_dispatch repository_dispatch)

# What a good run of each event gives. `semver` waits for a first release; a pull request leaves the
# slow jobs to main; a dispatch runs what it was asked for.
check green pull_request "$(skipping features semver coverage build)"
check green pull_request "$(skipping features coverage build)"
check green push "$(skipping semver)"
check green merge_group "$(skipping semver)"
for event in workflow_dispatch repository_dispatch; do
  check green "$event" "$(skipping semver)"
  check green "$event" "$(skipping static lint cross features semver coverage build)"
done

check red repository_dispatch '{"fmt":{"result":"skipped"},"test":{"result":"skipped"}}'
check red workflow_dispatch '{"fmt":{"result":"skipped"}}'
grep -q '::error title=nothing ran::' "$scratch/out" || bad "a dispatch that ran nothing doesn't say so"

for event in "${events[@]}"; do
  check red "$event" '{"fmt":{"result":"failure"},"test":{"result":"success"}}'
  check red "$event" '{"fmt":{"result":"cancelled"}}'
  # A job that needed a failed one is skipped.
  check red "$event" '{"static":{"result":"failure"},"semver":{"result":"skipped"}}'
  # Red wins over can't tell.
  check red "$event" '{"fmt":{"result":"failure"},"test":{"result":"timed_out"}}'
  grep -qxF 'Failed: fmt' "$scratch/summary" || bad "$event: the summary doesn't name the failed job"

  # What GitHub doesn't document is never green (#348), and the job is named.
  while IFS='|' read -r needs says; do
    check "can't tell" "$event" "$needs"
    grep -qF "::error title=can't tell::$says" "$scratch/out" || bad "$event $needs: no error that says: $says"
    grep -qF "Can't tell: $says" "$scratch/summary" || bad "$event $needs: the summary doesn't say: $says"
  done <<'ROWS'
{}|needs is empty
{"test":{}}|job test has no result
{"test":{"result":null}}|job test has no result
{"test":{"Result":"success"}}|job test has no result
{"test":"success"}|job test has no result
{"test":{"result":""}}|job test has the result "",
{"test":{"result":"timed_out"}}|job test has the result "timed_out",
{"test":{"result":"Success"}}|job test has the result "Success",
{"test":{"result":["success"]}}|job test has the result ["success"],
{"fmt":{"result":"success"},"test":{"result":"neutral"}}|job test has the result "neutral",
{"fmt":{"result":"skipped"},"test":{}}|job test has no result
{"a\n::error::b":{}}|job a ::error::b has no result
|NEEDS is not a JSON object of jobs
null|NEEDS is not a JSON object of jobs
[]|NEEDS is not a JSON object of jobs
{"fmt":{"result":"success"}|NEEDS is not a JSON object of jobs
{"fmt":{"result":"success"}} {}|NEEDS is not a JSON object of jobs
ROWS
done

# Main "turned red" only on a red run.
check red push '{"fmt":{"result":"failure"}}'
grep -q '^Main turned red' "$scratch/summary" || bad "a red push doesn't say that main turned red"
check "can't tell" push '{"fmt":{}}'
if grep -q 'main is red\|Main turned red' "$scratch/summary" "$scratch/out"; then bad "a push that can't tell says that main is red"; fi

[[ $fail == 0 ]] && echo "result.sh: ok"
exit $fail
