#!/usr/bin/env bash
# package-cli.sh <label> <target>: target/<target>/dist/erk → dist/erk-<label>-<target>.{tar.gz,zip}
# with one top-level directory holding erk, README.md and the LICENSE-* files.
set -euo pipefail
label="$1" target="$2"
name="erk-${label}-${target}"
exe=erk; [[ "$target" == *windows* ]] && exe=erk.exe
stage="dist/stage/$name"
rm -rf dist/stage && mkdir -p "$stage"
cp "target/$target/dist/$exe" README.md LICENSE-* "$stage/"
cd dist/stage
if [[ "$target" == *windows* ]]; then
  7z a -tzip -bso0 "../$name.zip" "$name"
else
  COPYFILE_DISABLE=1 tar -czf "../$name.tar.gz" "$name" # no AppleDouble ._ files from macOS tar
fi
cd .. && rm -rf stage
