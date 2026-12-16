#!/usr/bin/env bash
# Test for verdict.sh, with no network: a fake CI_VERDICT records the arguments the wrapper gives
# it. Covers plan's event/base/all/paths passthrough, kani's event table (the rows of the old
# changes.test.sh events), the binary resolution order, and that every command works from any cwd.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() {
  echo "FAIL: $*" >&2
  exit 1
}

mkdir -p "$tmp/repo/scripts/ci" "$tmp/bin"
cp "$here/verdict.sh" "$tmp/repo/scripts/ci/"
cat >"$tmp/bin/ci-verdict" <<'EOF'
#!/usr/bin/env bash
echo "ran $*"
if [[ "$1" == kani && -n "${GITHUB_OUTPUT:-}" ]]; then
  case " $* " in
    *" --all "*) echo "kani=proved" >>"$GITHUB_OUTPUT" ;;
    *) echo "kani=" >>"$GITHUB_OUTPUT" ;;
  esac
fi
EOF
chmod +x "$tmp/bin/ci-verdict"
cd "$tmp/repo"
git init -q
git config user.email t@example.com
git config user.name t
git -c commit.gpgsign=false commit -q --allow-empty -m first

# Argument recording with CI_VERDICT, from another cwd too.
export CI_VERDICT="$tmp/bin/ci-verdict"
got=$(cd "$tmp" && EVENT=pull_request "$tmp/repo/scripts/ci/verdict.sh" plan --check rust --check loom)
[[ "$got" == "ran plan --base HEAD^1 --check rust --check loom" ]] || fail "PR plan: $got"
for event in push merge_group workflow_dispatch repository_dispatch ""; do
  got=$(EVENT=$event scripts/ci/verdict.sh plan --check tla)
  [[ "$got" == "ran plan --all --check tla" ]] || fail "${event:-no event} plan: $got"
done
# --paths and --all pass straight through, whatever the event.
got=$(EVENT=pull_request scripts/ci/verdict.sh plan --paths - --check rust)
[[ "$got" == "ran plan --paths - --check rust" ]] || fail "plan --paths passthrough: $got"
got=$(EVENT=pull_request scripts/ci/verdict.sh plan --all --check rust)
[[ "$got" == "ran plan --all --check rust" ]] || fail "plan --all passthrough: $got"
got=$(EVENT=pull_request scripts/ci/verdict.sh plan --paths "$tmp/paths" --check rust)
[[ "$got" == "ran plan --paths $tmp/paths --check rust" ]] || fail "plan --paths file: $got"

# Kani event table: first commit (no HEAD^1), then a commit with a parent.
event() {
  local event=$1 want=$2 why=$3 got
  got=$(GITHUB_OUTPUT='' EVENT="$event" scripts/ci/verdict.sh kani)
  [[ "$got" == "$want" ]] || fail "$event ($why): want [$want], got [$got]"
}
event push "ran kani --all" "first commit runs every harness"
event pull_request "kani=" "a PR never runs Kani, even on the first commit"
event merge_group "kani=" "merges queue none on the first commit"
event workflow_dispatch "ran kani --all" "a dispatch runs every harness"
event repository_dispatch "ran kani --all" "a dispatch runs every harness"
event schedule "ran kani --all" "other first commit"
event "" "ran kani --all" "no event, first commit"
echo x >file
git add file
git -c commit.gpgsign=false commit -q -m second
event push "ran kani --base HEAD^1 --event push" "push after a parent classifies its diff"
event pull_request "ran kani --base HEAD^1 --event pull_request" "a PR names its event"
event merge_group "ran kani --base HEAD^1 --event merge_group" "merge queue names its event"
event workflow_dispatch "ran kani --all" "a dispatch runs every harness"
event repository_dispatch "ran kani --all" "a dispatch runs every harness"
event schedule "ran kani --base HEAD^1 --event schedule" "other event passes base and event"
event "" "ran kani --base HEAD^1 --event " "no event passes base and empty event"
# The line goes to $GITHUB_OUTPUT too.
out="$tmp/github-output"
GITHUB_OUTPUT="$out" EVENT=workflow_dispatch scripts/ci/verdict.sh kani >/dev/null
[[ "$(cat "$out")" == "kani=proved" ]] || fail "GITHUB_OUTPUT: $(cat "$out")"
GITHUB_OUTPUT="$out" EVENT=pull_request scripts/ci/verdict.sh kani >/dev/null
[[ "$(tail -n 1 "$out")" == "kani=" ]] || fail "GITHUB_OUTPUT empty kani: $(cat "$out")"

# Resolution order: CI_VERDICT first, then ci-verdict on PATH, then the pinned binary.
unset CI_VERDICT
got=$(EVENT=push PATH="$tmp/bin:/usr/bin:/bin" scripts/ci/verdict.sh plan --check rust)
[[ "$got" == "ran plan --all --check rust" ]] || fail "ci-verdict on PATH: $got"
cat >"$tmp/repo/scripts/ci/pinned-binary.sh" <<'EOF'
#!/usr/bin/env bash
echo "$FAKE_PINNED"
EOF
chmod +x "$tmp/repo/scripts/ci/pinned-binary.sh"
cat >"$tmp/pinned" <<'EOF'
#!/usr/bin/env bash
echo "pinned $*"
EOF
chmod +x "$tmp/pinned"
got=$(EVENT=push PATH="/usr/bin:/bin" FAKE_PINNED="$tmp/pinned" scripts/ci/verdict.sh plan --check rust)
[[ "$got" == "pinned plan --all --check rust" ]] || fail "pinned binary: $got"

# Bad usage exits 2.
rc=0
scripts/ci/verdict.sh >/dev/null 2>&1 || rc=$?
[[ "$rc" == 2 ]] || fail "no command: want 2, got $rc"
rc=0
scripts/ci/verdict.sh kani extra >/dev/null 2>&1 || rc=$?
[[ "$rc" == 2 ]] || fail "kani with extra args: want 2, got $rc"

echo "verdict.test.sh: ok"
