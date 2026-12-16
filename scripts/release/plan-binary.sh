#!/usr/bin/env bash
# plan-binary.sh: the release-plan binary to run. $RELEASE_PLAN when set (a workflow that already
# installed it, or a test's stand-in), else the pinned one (scripts/ci/pinned-binary.sh, version in
# ci/tools.txt). Prints its path.
set -euo pipefail
if [[ -n "${RELEASE_PLAN:-}" ]]; then
  printf '%s\n' "$RELEASE_PLAN"
  exit 0
fi
cd "$(dirname "$0")/../.."
exec scripts/ci/pinned-binary.sh tinkworks/release-plan
