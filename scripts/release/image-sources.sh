#!/usr/bin/env bash
# image-sources.sh IMAGE DIR: the per-arch images that release.yml tags as one, as IMAGE@DIGEST lines.
# DIR holds one file per architecture, named after it, with the digest its image job pushed.
# Fails, printing no image, unless DIR has a digest for every architecture and nothing else: an index
# made from fewer is a valid image that one architecture's users can't pull.
set -euo pipefail
arches=(
  amd64
  arm64
)
image=${1:?usage: image-sources.sh IMAGE DIR}
dir=${2:?usage: image-sources.sh IMAGE DIR}

die() { echo "::error::$*, so nothing is tagged" >&2; exit 1; }

sources=()
for arch in "${arches[@]}"; do
  [[ -f "$dir/$arch" ]] || die "no $arch image digest: rerun all jobs, or the job 'image ($arch)' and this one"
  digest=$(cat "$dir/$arch")
  [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || die "the $arch image digest is '$digest', not a sha256 digest"
  sources+=("$image@$digest")
done
for file in "$dir"/*; do
  [[ " ${arches[*]} " == *" ${file##*/} "* ]] || die "unexpected image digest '${file##*/}'"
done
printf '%s\n' "${sources[@]}"
