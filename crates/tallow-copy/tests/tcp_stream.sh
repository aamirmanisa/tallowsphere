#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rustc --edition=2021 -O scripts/tallowx-net.rs -o "$tmp/helper"
rustc --edition=2021 -O tests/tcp_stream.rs -o "$tmp/test"
timeout -k 5 90 "$tmp/test" "$tmp"
