#!/usr/bin/env bash
# perf.sh with a fake cargo, whose "programs" write which side and which benchmarks they are of:
# both sides run the change's benchmarks and their own scanner, every run has a report that starts
# from its side's counts, a main that can't build them runs its own, and a failed step fails.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

repo=$tmp/repo
mkdir -p "$tmp/bin" "$tmp/tmp" "$repo/scripts/ci" "$repo/ci" "$repo/crates/erk-scan/examples"
cp "$here/perf.sh" "$here/tools.sh" "$repo/scripts/ci/"
echo "perf-report abc123 -" >"$repo/ci/tools.txt"
echo /target >"$repo/.gitignore"

# `cargo install` makes a perf-report that prints its arguments and the reports. `cargo build` writes the
# programs, which add one line to the report: scanner, benchmarks, build and program. One whose scanner,
# build, name and arguments match the pattern FAKE_FAIL fails.
cat >"$tmp/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
set -eu
if [[ $1 == install ]]; then
  [[ "$*" == *"--rev abc123 "* ]] || exit 9
  while [[ $1 != --root ]]; do shift; done
  mkdir -p "$2/bin"
  cat >"$2/bin/perf-report" <<'TOOL'
#!/usr/bin/env bash
echo "args: $*"
for f in "$@"; do [[ ! -f $f ]] || { echo "report ${f##*/}"; cat "$f"; }; done
exit "${FAKE_COMPARE:-0}"
TOOL
  chmod +x "$2/bin/perf-report"
  exit
fi
scanner=$(cat crates/erk-scan/scanner) benches=$(cat crates/erk-scan/examples/benches) kind=speed
[[ "$*" != *work-count* ]] || kind=count
[[ "$scanner $benches" != "${FAKE_NO_BUILD:-}" ]] || { echo "error: no build" >&2; exit 101; }
out=$CARGO_TARGET_DIR/release
mkdir -p "$out/examples"
for p in erk examples/findings_input examples/findings_bench examples/known_matcher_bench examples/scan_bench; do
  { echo '#!/usr/bin/env bash'
    echo "[[ \"$scanner $kind ${p##*/} \$*\" != \${FAKE_FAIL:-} ]] || exit 2"
    echo "while (( \$# )); do [[ \$1 != --report ]] || echo '$scanner $benches $kind ${p##*/}' >>\"\$2\"; shift; done"
  } >"$out/$p"
  chmod +x "$out/$p"
done
FAKE
chmod +x "$tmp/bin/cargo"
export PATH="$tmp/bin:$PATH" TMPDIR=$tmp/tmp
unset GITHUB_STEP_SUMMARY PERF_RUNS

cd "$repo"
git init -q
commit() { git add -A && git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q -m "$1"; }
cd crates/erk-scan
echo old-scanner >scanner
echo old-benches >examples/benches
echo 'work-count = []' >Cargo.toml
commit main
echo new-scanner >scanner
echo new-benches >examples/benches
commit change
cd "$repo"

GITHUB_STEP_SUMMARY=$tmp/summary PERF_RUNS=2 scripts/ci/perf.sh >"$tmp/out" || fail "a good run failed: $(cat "$tmp/out")"
grep -q '^args: compare --main [^ ]*/main-1.json [^ ]*/main-2.json --change [^ ]*/change-1.json [^ ]*/change-2.json$' "$tmp/out" ||
  fail "perf-report wasn't given two reports of each side: $(cat "$tmp/out")"
# The six benchmarks, counted and then timed, in this order.
want() { # want SCANNER BENCHES
  local kind p
  for kind in count speed; do
    for p in known_matcher_bench known_matcher_bench scan_bench scan_bench findings_bench findings_bench; do echo "$1 $2 $kind $p"; done
  done
}
got() { awk -v r="report $1" '/^report /{ on = ($0 == r); next } on && NF == 4' "$2"; }
for run in 1 2; do
  [[ "$(got "main-$run.json" "$tmp/out")" == "$(want old-scanner new-benches)" ]] || fail "main's run $run: $(got "main-$run.json" "$tmp/out")"
  [[ "$(got "change-$run.json" "$tmp/out")" == "$(want new-scanner new-benches)" ]] || fail "the change's run $run: $(got "change-$run.json" "$tmp/out")"
done
grep -q '^args: compare' "$tmp/summary" || fail "the summary doesn't have the comparison"
[[ -z "$(git status --porcelain)" && "$(git worktree list | wc -l)" -eq 1 ]] || fail "it left something in the checkout"
[[ -z "$(ls "$tmp/tmp")" ]] || fail "it left something behind: $(ls "$tmp/tmp")"

FAKE_NO_BUILD="old-scanner new-benches" PERF_RUNS=1 scripts/ci/perf.sh >"$tmp/out" 2>&1 || fail "no fallback: $(cat "$tmp/out")"
[[ "$(got main-1.json "$tmp/out")" == "$(want old-scanner old-benches)" ]] || fail "main doesn't run its own benchmarks: $(cat "$tmp/out")"
grep -q "main, which runs its own" "$tmp/out" || fail "it doesn't say that main runs its own benchmarks"

# A "speed" one fails only when timed: the counting run before it passes.
bads=(
  FAKE_NO_BUILD="new-scanner new-benches"
  FAKE_FAIL="old-scanner count scan_bench *"
  FAKE_FAIL="old-scanner speed known_matcher_bench * --secrets 0 *"
  FAKE_FAIL="old-scanner speed known_matcher_bench * --secrets 8 *"
  FAKE_FAIL="old-scanner speed scan_bench --mode whole *"
  FAKE_FAIL="old-scanner speed scan_bench --mode stream *"
  FAKE_FAIL="old-scanner speed findings_bench *findings-8000 *"
  FAKE_FAIL="old-scanner speed findings_bench *findings-32000 *"
  FAKE_COMPARE=2
)
for bad in "${bads[@]}"; do
  if env "$bad" PERF_RUNS=1 scripts/ci/perf.sh >"$tmp/out" 2>&1; then fail "$bad passed"; fi
done
if scripts/ci/perf.sh no-such-commit >/dev/null 2>&1; then fail "an unknown base passed"; fi
echo "perf.sh: ok"
