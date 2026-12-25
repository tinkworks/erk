#!/usr/bin/env bash
# Compares the scan benchmarks of this checkout with those of the commit it goes on top of, with the
# pinned perf-report (ci/tools.txt). Report-only: a slower scan exits 0, a run that failed doesn't.
#
#   scripts/ci/perf.sh [BASE]     BASE: a commit, HEAD^1 if not given (main, in a pull request's merge)
#
# PERF_RUNS (8): runs of each side. Fewer than 6 can't decide on this many metrics.
# In CI the comparison also goes to the run's summary. docs/ci.md, "Scan speed on a pull request".
set -euo pipefail
cd "$(dirname "$0")/../.."
base=$(git rev-parse --verify --quiet "${1:-HEAD^1}^{commit}") || { echo "perf.sh: no commit ${1:-HEAD^1}" >&2; exit 2; }
runs=${PERF_RUNS:-8}
change=$PWD
examples=crates/erk-scan/examples

work=$(mktemp -d)
cleanup() {
  git worktree remove --force "$work/main" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# perf-report has no release yet, so its pin is a commit and it is built from it, once.
rev=$(scripts/ci/tools.sh version perf-report)
tool=$change/target/tools/perf-report-$rev
if [[ ! -x "$tool/bin/perf-report" ]]; then
  cargo install --quiet --locked --git https://github.com/tinkworks/perf-report --rev "$rev" --root "$tool" perf-report
fi

# build DIR SIDE: the programs of the checkout DIR, in $work/SIDE; those that count, in $work/SIDE/count.
# Each step says `|| exit`: `set -e` is off in what `if` calls.
build() {
  local dir=$1 out=$work/$2
  (
    mkdir -p "$out/count" && cd "$dir" || exit 1
    # A target folder of its own: in a shared one cargo can take one side's build for the other's.
    export CARGO_TARGET_DIR=$dir/target
    cargo build --quiet --locked --release -p erk || exit 1
    cargo build --quiet --locked --release -p erk-scan --examples || exit 1
    cp target/release/erk target/release/examples/{findings_bench,findings_input,known_matcher_bench,scan_bench} "$out/" || exit 1
    grep -q '^work-count' crates/erk-scan/Cargo.toml || { echo "perf.sh: $2 has no feature work-count, so no counts"; exit 0; }
    cargo build --quiet --locked --release -p erk-scan --examples --features work-count || exit 1
    cp target/release/examples/{findings_bench,known_matcher_bench,scan_bench} "$out/count/" || exit 1
  )
}

git worktree add --quiet --detach "$work/main" "$base"
# Both sides run the change's benchmarks, so a change to those isn't taken for one of the scanner.
rm -rf "${work:?}/main/$examples"
cp -R "$examples" "$work/main/$examples"
build "$change" change
if ! build "$work/main" main; then
  echo "perf.sh: the change's benchmarks don't build on main, which runs its own"
  git -C "$work/main" checkout --quiet HEAD -- "$examples"
  git -C "$work/main" clean -fdq -- "$examples"
  build "$work/main" main
fi

for findings in 8000 32000; do "$work/change/findings_input" "$findings" 0 "$work/findings-$findings"; done

# measure BIN REPORT [ERK]: every benchmark, small enough that a run takes seconds.
# Each says `|| return`: `set -e` is off in what `||` follows.
measure() {
  local bin=$1 report=$2 erk=("${@:3}") findings
  "$bin/known_matcher_bench" --entries 1000 --mib 16 --secrets 0 --rounds 3 --report "$report" || return
  "$bin/known_matcher_bench" --entries 1000 --mib 16 --secrets 8 --rounds 3 --report "$report" || return
  "$bin/scan_bench" --mode whole --mib 2 --rounds 3 --report "$report" || return
  "$bin/scan_bench" --mode stream --mib 2 --chunk 4096 --rounds 3 --report "$report" || return
  for findings in 8000 32000; do
    "$bin/findings_bench" "${erk[@]+"${erk[@]}"}" --input "$work/findings-$findings" --rounds 5 --report "$report" || return
  done
}

# The counts are the same in every run: taken once, each run's report starts from them.
for side in main change; do
  if [[ -x "$work/$side/count/scan_bench" ]]; then measure "$work/$side/count" "$work/$side/counts.json"; fi
done

# In turn, so what else the machine does meets both sides; chance says which goes first, as a fixed
# order can fall in step with noise that comes and goes.
for ((run = 1; run <= runs; run++)); do
  order=(main change)
  ((RANDOM % 2)) && order=(change main)
  for side in "${order[@]}"; do
    report=$work/$side-$run.json
    if [[ -e "$work/$side/counts.json" ]]; then cp "$work/$side/counts.json" "$report"; fi
    measure "$work/$side" "$report" --erk "$work/$side/erk" >>"$work/log" || { cat "$work/log"; exit 1; }
  done
done

{
  echo "Scan benchmarks of $(git rev-parse --short HEAD) against $(git rev-parse --short "$base"), $runs runs each, $(date -u +'%F %R UTC'), load average $(uptime | sed 's/.*average[s]*: //')"
  "$tool/bin/perf-report" compare --main "$work"/main-*.json --change "$work"/change-*.json
} >"$work/result" || { cat "$work/result"; exit 1; }
cat "$work/result"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  { echo '### Scan speed against main'; echo '```text'; cat "$work/result"; echo '```'; } >>"$GITHUB_STEP_SUMMARY"
fi
