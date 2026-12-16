#!/usr/bin/env bash
# notes.sh <tag> [<commit>]: release notes = CHANGELOG section (if any) + commits since the
# previous tag + install/verify instructions. <commit> defaults to <tag>; the release job passes
# the commit, since a release PR's tag only exists once the release is published. erk
# pushes straight to main, so `git log` is the change list (GitHub's --generate-notes would list
# almost nothing but Dependabot PRs).
set -euo pipefail
tag="$1" version="${1#v}" rev="${2:-$1}" repo="${GITHUB_REPOSITORY:-tinkworks/erk}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
plan="$(bash "$here/plan-binary.sh")"
prev="$(git describe --tags --abbrev=0 --match 'v*' "${rev}^" 2>/dev/null || true)"
url="https://github.com/${repo}/releases/download/${tag}"
# A repository without a CHANGELOG.md has no section to print; release-plan's section exits 2 there.
section=""
if [[ -f CHANGELOG.md ]]; then section="$("$plan" changelog section "$version")"; fi
[[ -n "$section" ]] && printf '%s\n\n' "$section"
echo "## Changes${prev:+ since $prev}"
echo
git log --no-merges --format='- %s (%h)' "${prev:+$prev..}$rev"
cat <<NOTES

## Install

\`\`\`sh
brew install tinkworks/tap/erk                     # macOS / Linux (stable releases)
docker pull ghcr.io/${repo}:${version}
curl -LO ${url}/erk-${version}-x86_64-unknown-linux-gnu.tar.gz   # or -musl, aarch64-*, *-apple-darwin, .zip on Windows
\`\`\`

## Verify

\`\`\`sh
curl -LO ${url}/SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify erk-${version}-x86_64-unknown-linux-gnu.tar.gz -R ${repo}
gh attestation verify oci://ghcr.io/${repo}:${version} -R ${repo}
\`\`\`
NOTES
