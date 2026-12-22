#!/usr/bin/env bash
# The one required check of a workflow, by the rule of `ci-verdict gate` (tinkworks/ci-verdict#101).
# Exit 0, green: every job it needs succeeded or was skipped (a dispatch that ran a subset, a PR-only
# job on main).
# Exit 1, red: a job failed or was cancelled, or a dispatch skipped every job.
# Exit 2, can't tell: nothing is red, but a job has no result or one GitHub doesn't document, or NEEDS
# has no job or isn't a JSON object. A normal run has none of these: the workflow is wrong.
#
# On a push to main it also reports which merges this run covers. Main CI never cancels a running
# run: a push while one runs waits, and a newer push replaces the waiting one, so one run covers
# every merge since the last finished run. The summary lists that range so a red main can be bisected
# with scripts/ci/dispatch.sh.
#
# On a pull request it records the base the run tested and, for each failed job, says whether main
# was red the same way at that base or is red now (stale-base.py explain, #148).
#
# A dispatch (ci-dispatch.yml calls the workflow, so its checks are `dispatch / ...`, never `ci`)
# names the jobs it was asked for and the ref it checked out, from the dispatch's own event.
#
# Env: NEEDS (toJSON(needs)), EVENT, WORKFLOW (file name, e.g. ci.yml), REPO, SHA, RUN_ID,
# GH_TOKEN; BASE_SHA on a pull request; GITHUB_EVENT_PATH on a dispatch; GITHUB_STEP_SUMMARY when
# set; STALE_BASE=off skips the comparison (its tests).
set -euo pipefail

summary=${GITHUB_STEP_SUMMARY:-/dev/stdout}

# The verdict is made in jq, from the results: green only when nothing speaks against it. `result` is
# null for a job without one.
if ! verdict=$(jq -cs --arg event "$EVENT" '
  if length != 1 or (.[0] | type) != "object" then error("not one object") else .[0] end
  | to_entries
  | map({name: .key, result: (.value | if type == "object" then .result else null end)}) as $jobs
  | ($jobs | map(select(.result == "failure" or .result == "cancelled"))) as $failed
  | ($jobs | map(select(.result == "skipped"))) as $skipped
  | ($jobs - $failed - $skipped | map(select(.result != "success"))) as $unknown
  | (($event | endswith("_dispatch")) and $jobs != [] and $jobs == $skipped) as $nothing_ran
  | {
      failed: ($failed | map(.name)),
      skipped: ($skipped | map(.name)),
      nothing_ran: $nothing_ran,
      unknown: (
        if $jobs == [] then ["needs is empty: the job that runs this needs nothing, so no job was judged"]
        else $unknown | map(
          if .result == null then "job \(.name) has no result"
          else "job \(.name) has the result \(.result | tojson), which is none of success, skipped, failure and cancelled"
          end)
        end),
    }
  # One line each, so that no name starts a line of its own, which could be a workflow command.
  | .unknown |= map(gsub("[\r\n]"; " "))
  | .state = (
      if .failed != [] or .nothing_ran then "red"
      elif .unknown != [] then "can\u0027t tell"
      else "green" end)' <<<"${NEEDS:-}"); then
  verdict='{"state": "can\u0027t tell", "failed": [], "skipped": [], "unknown": ["NEEDS is not a JSON object of jobs"]}'
fi
state=$(jq -r .state <<<"$verdict")
failed=$(jq -r '.failed[]' <<<"$verdict")
skipped=$(jq -r '.skipped | join(" ")' <<<"$verdict")
# Someone asked for a job by name and nothing ran: a misspelled name, or a PR-only job.
if [[ "$(jq -r .nothing_ran <<<"$verdict")" == true ]]; then
  echo "::error title=nothing ran::no job matched the requested names"
fi
jq -r '.unknown[] | "::error title=can\u0027t tell::\(.)"' <<<"$verdict"

at=${SHA:0:9}
if [[ "$EVENT" == *_dispatch ]]; then
  # workflow_dispatch has `inputs`, repository_dispatch `client_payload`; the defaults are ci.yml's.
  payload=${GITHUB_EVENT_PATH:-/dev/null}
  jobs=$(jq -r '(.inputs.jobs // .client_payload.jobs // "") | select(. != "") // "all"' "$payload" 2>/dev/null || echo all)
  ref=$(jq -r '.inputs.ref // .client_payload.ref // ""' "$payload" 2>/dev/null || true)
  at="${ref:-${SHA:0:9}} (dispatch, jobs: ${jobs:-all})"
fi
{
  echo "## ${WORKFLOW%.yml}: $state at $at"
  if [[ -n "$failed" ]]; then
    echo
    echo "Failed: $(paste -sd' ' - <<<"$failed")"
  fi
  [[ -z "$skipped" ]] || { echo; echo "Skipped: $skipped"; }
  jq -r '.unknown[] | "\nCan\u0027t tell: \(.)"' <<<"$verdict"
} >>"$summary"

if [[ "$EVENT" == push ]]; then
  # The last run on main that finished with a verdict (cancelled ones were superseded).
  prev=$(gh api "repos/$REPO/actions/workflows/$WORKFLOW/runs?branch=main&event=push&status=completed&per_page=20" \
    --jq "[.workflow_runs[] | select(.id != $RUN_ID) | select(.conclusion == \"success\" or .conclusion == \"failure\")][0] | \"\(.head_sha) \(.conclusion)\"" ||
    true)
  prev_sha=${prev%% *}
  prev_state=${prev##* }
  if [[ -n "$prev_sha" && "$prev_sha" != "$SHA" ]]; then
    commits=$(gh api "repos/$REPO/compare/$prev_sha...$SHA" \
      --jq '.commits[] | "- `\(.sha[0:9])` \(.commit.message | split("\n")[0])"' || true)
    n=$(grep -c . <<<"$commits" || true)
    [[ "$prev_state" == success ]] && prev_state=green || prev_state=red
    {
      echo
      echo "Covers $n merge(s) since ${prev_sha:0:9} ($prev_state):"
      echo
      echo "$commits"
      if [[ "$state" == red && "$prev_state" == green ]]; then
        echo
        echo "Main turned red in this range. Bisect one job at one commit:"
        echo
        echo '```bash'
        for job in $failed; do echo "scripts/ci/dispatch.sh ${WORKFLOW%.yml} $job <sha>"; done
        echo '```'
      fi
    } >>"$summary"
    if [[ "$state" == red ]]; then
      echo "::error title=main is red::${WORKFLOW%.yml} red at ${SHA:0:9}; $n merge(s) since ${prev_sha:0:9} ($prev_state). Failed: $(paste -sd' ' - <<<"$failed")"
    fi
  fi
fi

if [[ "$EVENT" == pull_request && "${STALE_BASE:-on}" != off ]]; then
  # A report, never a verdict: when it can't tell, the run's result stands.
  python3 -I "$(dirname "$0")/stale-base.py" explain || echo "::warning title=stale-base::could not compare with main"
fi

case "$state" in
  green) exit 0 ;;
  red) exit 1 ;;
  *) exit 2 ;;
esac
