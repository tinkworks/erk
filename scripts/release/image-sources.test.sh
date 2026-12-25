#!/usr/bin/env bash
# image-sources.sh names both images or none, and release.yml keeps the digests it reads long enough
# to rerun a failed job.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
workflow=$here/../../.github/workflows/release.yml
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

amd64=sha256:$(printf 'a%.0s' {1..64})
arm64=sha256:$(printf 'b%.0s' {1..64})
# Every case starts from both digests.
reset() {
  rm -rf "$tmp/digests"
  mkdir "$tmp/digests"
  echo "$amd64" >"$tmp/digests/amd64"
  echo "$arm64" >"$tmp/digests/arm64"
}
run() { bash "$here/image-sources.sh" ghcr.io/o/r "$tmp/digests" 2>"$tmp/err"; }
refused() {
  local out
  if out=$(run); then fail "$1: passed"; fi
  [[ -z "$out" ]] || fail "$1: printed $out"
  grep -qF -- "$2" "$tmp/err" || fail "$1: no '$2' in: $(cat "$tmp/err")"
}

reset
[[ "$(run)" == "ghcr.io/o/r@$amd64"$'\n'"ghcr.io/o/r@$arm64" ]] || fail "both digests: $(run) $(cat "$tmp/err")"
for arch in amd64 arm64; do
  reset
  rm "$tmp/digests/$arch"
  refused "without $arch" "no $arch image digest"
  for bad in "" null "sha256:abc" "$amd64 $arm64"; do
    reset
    echo "$bad" >"$tmp/digests/$arch"
    refused "$arch is '$bad'" "the $arch image digest is '$bad'"
  done
done
reset
echo "$amd64" >"$tmp/digests/riscv64"
refused "a third digest" "unexpected image digest 'riscv64'"
rm -rf "$tmp/digests"
refused "no digests at all" "no amd64 image digest"

# The lines of one job of release.yml.
job() { awk -v job="  $1:" '/^  [a-z-]+:$/ { on = ($0 == job) } on' "$workflow"; }
docker=$(job docker)
built=$(sed -nE 's/^ *- \{ arch: ([a-z0-9]+),.*/\1/p' <<<"$docker" | sort | tr '\n' ' ')
[[ "$built" == "amd64 arm64 " ]] || fail "release.yml builds images for '$built', image-sources.sh wants amd64 and arm64"
upload=$(grep -A 7 'name: digest-' <<<"$docker") || fail "release.yml's docker job uploads no digest"
grep -qE '^ *retention-days: 30( |$)' <<<"$upload" || fail "the digests aren't kept 30 days"
grep -qE '^ *overwrite: true( |$)' <<<"$upload" || fail "a rerun can't replace its digest"
# shellcheck disable=SC2016 # the workflow's text
grep -qF 'scripts/release/image-sources.sh "$IMAGE" digests' <<<"$(job ghcr)" || fail "release.yml's ghcr job doesn't check the digests"
echo "image-sources.test.sh: ok"
