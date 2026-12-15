#!/usr/bin/env bash
# usage: test_install.sh <install.sh>
set -u
INST="$1"; V=9.9.9
case "$(uname -m)" in x86_64|amd64) arch=x86_64;; *) arch=aarch64;; esac
asset="tallow-linux-$arch-$V.tar.gz"
W=$(mktemp -d); mkdir -p "$W/pkg" "$W/rel"
printf '#!/bin/sh\necho 7\n' > "$W/pkg/tallow"; chmod +x "$W/pkg/tallow"; : > "$W/pkg/libtallow.a"
tar czf "$W/rel/$asset" -C "$W/pkg" tallow libtallow.a
fail=0
run() { TALLOW_VERIFY=checksum PREFIX="$W/p-$1" TALLOW_RELEASE_BASE="file://$W/rel" bash "$INST" --version $V >"$W/$1.log" 2>&1; echo $?; }
# a) no checksum -> refuse, nothing installed
rc=$(run a); [ "$rc" = 3 ] && [ ! -e "$W/p-a/bin/tallow" ] && echo "PASS a: missing checksum refused (rc=3)" || { echo "FAIL a rc=$rc"; cat "$W/a.log"; fail=1; }
# b) override
rc=$(TALLOW_ALLOW_UNVERIFIED=1 run b); [ "$rc" = 0 ] && [ -x "$W/p-b/bin/tallow" ] && echo "PASS b: override installs (rc=0)" || { echo "FAIL b rc=$rc"; cat "$W/b.log"; fail=1; }
# c) good checksum
(cd "$W/rel" && sha256sum "$asset" > "$asset.sha256")
rc=$(run c); [ "$rc" = 0 ] && [ -x "$W/p-c/bin/tallow" ] && echo "PASS c: verified install (rc=0)" || { echo "FAIL c rc=$rc"; cat "$W/c.log"; fail=1; }
# d) bad checksum
echo "0000000000000000000000000000000000000000000000000000000000000000  $asset" > "$W/rel/$asset.sha256"
rc=$(run d); [ "$rc" != 0 ] && [ ! -e "$W/p-d/bin/tallow" ] && echo "PASS d: bad checksum refused (rc=$rc)" || { echo "FAIL d rc=$rc"; cat "$W/d.log"; fail=1; }
rm -rf "$W"; exit $fail
