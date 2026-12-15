#!/usr/bin/env bash
# Create a DISPOSABLE SoftHSM2 token for the PKCS#11 regression tests in
# src/stdlib/crypto.rs and print the environment that enables them.
#
#   eval "$(scripts/softhsm_test_token.sh)"
#   cargo test --lib hsm -- --test-threads=2
#
# The tests create and destroy keys: never point them at a token you care about.
set -euo pipefail
dir="${1:-$(mktemp -d -t tallow-softhsm-XXXXXX)}"
module="${PKCS11_MODULE:-}"
if [ -z "$module" ]; then
  for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
           /usr/local/lib/softhsm/libsofthsm2.so /opt/homebrew/lib/softhsm/libsofthsm2.so; do
    [ -f "$m" ] && module="$(readlink -f "$m")" && break
  done
fi
[ -n "$module" ] || { echo "softhsm2 not found (apt-get install softhsm2)" >&2; exit 1; }
mkdir -p "$dir/tokens"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$dir" > "$dir/softhsm2.conf"
SOFTHSM2_CONF="$dir/softhsm2.conf" softhsm2-util --init-token --free --label tallow-test \
  --so-pin 12345678 --pin 87654321 >/dev/null
echo "export SOFTHSM2_CONF=$dir/softhsm2.conf PKCS11_MODULE=$module PKCS11_PIN=87654321 TALLOW_TEST_SOFTHSM=1"
