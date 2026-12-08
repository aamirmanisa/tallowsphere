#!/usr/bin/env bash
# Build the Tallow library, generate its header, and run both hosts.
#
# Usage: ./run.sh [path-to-tallow-binary]
# Exit: 0 when both hosts pass every check.
set -euo pipefail

cd "$(dirname "$0")"
# `set -u` makes an unset $HERE fatal — define it once, here.
HERE="$(pwd)"

TALLOW="${1:-${TALLOW_BIN:-../../target/debug/tallow}}"
if [ ! -x "$TALLOW" ]; then
    echo "run.sh: no tallow binary at $TALLOW" >&2
    echo "        pass one as \$1, or set TALLOW_BIN, or run: cargo build --bin tallow" >&2
    exit 2
fi

echo "== tallow: $("$TALLOW" --version 2>/dev/null | head -1 || echo unknown)"
rm -f shop.h shop.rs libtallow_shop.so libtallow_shop.ll host host-rs

echo "== emit cdylib"
"$TALLOW" build shop.tl --emit=cdylib --out-dir .

echo "== emit header"
"$TALLOW" build shop.tl --emit=header --out-dir .

echo "== C host"
cc -Wall -Werror host.c -o host -L. -ltallow_shop \
    -I../../crates/tallow-abi/include/tallow
LD_LIBRARY_PATH=. ./host

echo
echo "== Rust host"
# The generated module links against `tallow_shop`; tally-abi supplies
# tallow_abi_version()/check_compatible(). Build the rlib once if absent.
# Where the rlib for tallow-abi lives. Ask the BINARY, not the environment: the
# compiler prints its own artefact path, so a clean tree, a CARGO_TARGET_DIR and
# a system install all resolve correctly without a guess. `ls` under
# `set -e -o pipefail` also aborts on a failed glob, which silently skipped every
# fallback here.
TALLOW_DIR="$(cd "$(dirname "$TALLOW")" && pwd)"
TARGET_DIR=""
for cand in "$(dirname "$TALLOW_DIR")" "$TALLOW_DIR"; do
    if compgen -G "$cand/debug/deps/libtallow_abi-*.rlib" >/dev/null 2>&1; then
        TARGET_DIR="$cand"; break
    fi
    if compgen -G "$cand/deps/libtallow_abi-*.rlib" >/dev/null 2>&1; then
        TARGET_DIR="$(dirname "$cand")"; break
    fi
done
if [ -z "$TARGET_DIR" ] && compgen -G "$HERE/../../target/debug/deps/libtallow_abi-*.rlib" >/dev/null 2>&1; then
    TARGET_DIR="$HERE/../../target"
fi
ABI_RLIB=""
if [ -n "$TARGET_DIR" ]; then
    ABI_RLIB=$(compgen -G "$TARGET_DIR/debug/deps/libtallow_abi-*.rlib" | head -1)
fi
if [ -z "$ABI_RLIB" ]; then
    echo "run.sh: no libtallow_abi rlib near $TALLOW; run: cargo build -p tallow-abi" >&2
    exit 2
fi
rustc --edition 2021 host.rs --extern "tallow_abi=$ABI_RLIB" -L . -L "$(dirname "$ABI_RLIB")" -o host-rs
LD_LIBRARY_PATH=. ./host-rs
