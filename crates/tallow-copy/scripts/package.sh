#!/usr/bin/env bash
# Package the built tallowx binaries into the archive a release ships.
#
#   scripts/package.sh <platform> <out-dir>
#
# Reads target/release and writes <out-dir>/tallow-copy-v<version>-<platform>
# as .tar.gz (.zip for windows-*) with a .sha256 file beside it. It does not
# build: CI and a local run package the same files the same way.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <platform> <out-dir>" >&2
  exit 2
fi
platform=$1
mkdir -p "$2"
out=$(cd "$2" && pwd)
crate=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
bins="${CARGO_TARGET_DIR:-$crate/../../target}/release"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$crate/Cargo.toml" | tr -d '\r' | head -1)
name="tallow-copy-v$version-$platform"

case "$platform" in
  windows-*) exe=.exe archive="$name.zip" ;;
  *) exe='' archive="$name.tar.gz" ;;
esac

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir "$stage/$name"
# tallowx looks for tallowx-net beside itself, so they ship together.
for file in "$bins/tallowx$exe" "$bins/tallowx-net$exe"; do
  [ -f "$file" ] || { echo "missing $file: build -p tallow-copy --release first" >&2; exit 1; }
  install -m755 "$file" "$stage/$name/"
done
install -m644 "$crate/LICENSE" "$crate/README.md" "$crate/CHANGELOG.md" "$stage/$name/"
# The engine inside is licensed by the workspace, which states its composition.
install -m644 "$crate/../../LICENSE" "$stage/$name/LICENSE-engine"
install -m644 "$crate/../../NOTICE" "$stage/$name/"

rm -f "$out/$archive" "$out/$archive.sha256"
cd "$stage"
case "$archive" in
  *.zip) 7z a -tzip -mx=5 "$out/$archive" "$name" >/dev/null ;;
  *) tar -czf "$out/$archive" "$name" ;;
esac
cd "$out"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$archive" >"$archive.sha256"
else
  shasum -a 256 "$archive" >"$archive.sha256"
fi
cat "$archive.sha256"
