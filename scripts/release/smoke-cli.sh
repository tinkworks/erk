#!/usr/bin/env bash
# smoke-cli.sh <dist> <label> <version> <target>: verify, extract and exercise one erk archive.
# Runs under bash on Linux, macOS, Windows (Git Bash) and Alpine. erk ships no sidecar files: an
# archive that gains one must add it to package-cli.sh and exercise it here.
set -euo pipefail
dist="$1" label="$2" version="$3" target="$4"
name="erk-${label}-${target}"
case "$target" in
  *windows*) archive="$name.zip" exe=erk.exe ;;
  *) archive="$name.tar.gz" exe=erk ;;
esac
sum() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
(cd "$dist" && grep "  ${archive}\$" SHA256SUMS | sum -c -)

work="$(mktemp -d)"
case "$archive" in
  *.zip) 7z x -bso0 -o"$work" "$dist/$archive" ;;
  *) tar -xzf "$dist/$archive" -C "$work" ;;
esac
cli="$work/$name/$exe"
# Run from the unpacked archive, as a user would: nothing resolves against the source checkout.
cd "$work"

got="$("$cli" --version | tr -d '\r')"
[[ "$got" == "erk $version" ]] || { echo "erk --version printed '$got', expected 'erk $version'" >&2; exit 1; }

"$cli" inspect --duration 1s --interval 1s >/dev/null
echo "smoke OK: $archive"
