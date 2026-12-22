#!/usr/bin/env bash
# usage: [INST_SHELL=sh] test-install-provenance.sh <install.sh>
#
# Exercises the installer's Sigstore / attestation step against a local mock
# release (file:// base) with stand-in cosign and gh binaries. No network, no
# real signatures: the stand-ins only record their argv and exit with the
# status the case asks for. The real gh/cosign on this machine are hidden by
# running the installer with a PATH that holds only the tools it needs.
set -u
INST="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; V=9.9.9
case "$(uname -s)" in Darwin) os=macos;; *) os=linux;; esac
case "$(uname -m)" in x86_64|amd64) arch=x86_64;; *) arch=aarch64;; esac
asset="tallow-$os-$arch-$V.tar.gz"
W=$(mktemp -d); mkdir -p "$W/pkg" "$W/rel" "$W/sysbin"
trap 'rm -rf "$W"' EXIT
printf '#!/bin/sh\necho 7\n' > "$W/pkg/tallow"; chmod +x "$W/pkg/tallow"; : > "$W/pkg/libtallow.a"
tar czf "$W/rel/$asset" -C "$W/pkg" tallow libtallow.a
(cd "$W/rel" && sha256sum "$asset" > "$asset.sha256")
echo '{"mock":"bundle"}' > "$W/rel/$asset.sigstore.json"

# Only the tools install.sh needs — no cosign, no gh.
for t in bash sh dash env curl tar gzip sha256sum sed mktemp rm mkdir install head basename dirname cat uname printf sleep tr grep; do
    p="$(command -v "$t")" && ln -s "$p" "$W/sysbin/$t"
done

# Stand-ins. COSIGN_RC / GH_AUTH_RC / GH_VERIFY_RC pick the outcome.
mkbin() { # dir name body
    mkdir -p "$1"; printf '#!/bin/sh\n%s\n' "$3" > "$1/$2"; chmod +x "$1/$2"; }
mkbin "$W/cosign" cosign 'echo "$@" >> "$ARGLOG"; [ "$1" = verify-blob ] && exit "${COSIGN_RC:-0}"; exit 0'
mkbin "$W/gh" gh 'echo "$@" >> "$ARGLOG"
case "$1 $2" in
  "attestation --help") exit 0 ;;
  "auth status") exit "${GH_AUTH_RC:-0}" ;;
  "attestation verify") exit "${GH_VERIFY_RC:-0}" ;;
esac; exit 0'

fail=0; n=0
# run <case> <extra PATH dirs (colon list or empty)> [VAR=val ...] [-- installer args]
run() {
    local c="$1" extra="$2"; shift 2
    local args=(--version "$V")
    local envs=()
    while [ $# -gt 0 ]; do case "$1" in --) shift; args=("$@"); break ;; *) envs+=("$1"); shift ;; esac; done
    : > "$W/$c.args"
    env -i HOME="$W" PATH="${extra:+$extra:}$W/sysbin" PREFIX="$W/p-$c" ARGLOG="$W/$c.args" \
        TALLOW_RELEASE_BASE="file://$W/rel" "${envs[@]}" "${INST_SHELL:-bash}" "$INST" "${args[@]}" >"$W/$c.log" 2>&1
    echo $?
}
check() { # name expected_rc actual_rc installed(yes/no) [grep-pattern-in-log]
    n=$((n+1))
    local ok=1
    [ "$3" = "$2" ] || ok=0
    if [ "$4" = yes ]; then [ -x "$W/p-$1/bin/tallow" ] || ok=0; else [ ! -e "$W/p-$1/bin/tallow" ] || ok=0; fi
    if [ -n "${5:-}" ]; then grep -q -- "$5" "$W/$1.log" || ok=0; fi
    if [ $ok = 1 ]; then echo "PASS $1 (rc=$3)"; else echo "FAIL $1 (rc=$3, want $2, installed want $4)"; sed 's/^/    /' "$W/$1.log"; fail=1; fi
}

rc=$(run none "");                                        check none 0 "$rc" yes "signature was NOT checked"
rc=$(run cosign_ok "$W/cosign");                          check cosign_ok 0 "$rc" yes "signature ok"
grep -q -- "--bundle" "$W/cosign_ok.args" && grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$W/cosign_ok.args" \
  && grep -qF -- 'certificate-identity-regexp ^https://github\.com/aamirmanisa/tallowsphere/\.github/workflows/release\.yml@refs/tags/v' "$W/cosign_ok.args" \
  && echo "PASS cosign_ok pins issuer + release-workflow identity" || { echo "FAIL cosign identity args: $(cat "$W/cosign_ok.args")"; fail=1; }
rc=$(run cosign_bad "$W/cosign" COSIGN_RC=1);             check cosign_bad 4 "$rc" no "REJECTED"
mv "$W/rel/$asset.sigstore.json" "$W/bundle.bak"
rc=$(run cosign_nobundle "$W/cosign");                    check cosign_nobundle 4 "$rc" no "found no signature"
rc=$(run cosign_nobundle_override "$W/cosign" TALLOW_VERIFY=checksum); check cosign_nobundle_override 0 "$rc" yes "TALLOW_VERIFY=checksum"
rc=$(run cosign_nobundle_gh "$W/cosign:$W/gh");           check cosign_nobundle_gh 0 "$rc" yes "attestation ok"
mv "$W/bundle.bak" "$W/rel/$asset.sigstore.json"
rc=$(run gh_ok "$W/gh");                                  check gh_ok 0 "$rc" yes "attestation ok"
grep -q -- "attestation verify .* --repo aamirmanisa/tallowsphere --signer-workflow aamirmanisa/tallowsphere/.github/workflows/release.yml" "$W/gh_ok.args" \
  && echo "PASS gh_ok pins repo + signer workflow" || { echo "FAIL gh args: $(cat "$W/gh_ok.args")"; fail=1; }
rc=$(run gh_bad "$W/gh" GH_VERIFY_RC=1);                  check gh_bad 4 "$rc" no "could not verify"
rc=$(run gh_noauth "$W/gh" GH_AUTH_RC=1);                 check gh_noauth 0 "$rc" yes "not logged in"
rc=$(run require_none "" TALLOW_VERIFY=require);          check require_none 4 "$rc" no "TALLOW_VERIFY=require"
rc=$(run bad_mode "" TALLOW_VERIFY=bogus);                check bad_mode 1 "$rc" no "must be auto"
# Signature passes but the checksum is wrong -> still refused.
cp "$W/rel/$asset.sha256" "$W/sha.bak"
echo "0000000000000000000000000000000000000000000000000000000000000000  $asset" > "$W/rel/$asset.sha256"
rc=$(run cosign_ok_badsum "$W/cosign"); n=$((n+1))
if [ "$rc" != 0 ] && [ ! -e "$W/p-cosign_ok_badsum/bin/tallow" ]; then echo "PASS cosign_ok_badsum refused (rc=$rc)"; else echo "FAIL cosign_ok_badsum rc=$rc"; fail=1; fi
# No verifier and no checksum -> the fail-closed checksum path (#41 / TL#1).
rm "$W/rel/$asset.sha256"
rc=$(run none_nosum "");                                  check none_nosum 3 "$rc" no "refusing to install unverified"
mv "$W/sha.bak" "$W/rel/$asset.sha256"
# --from: a bundle beside the archive is verified; a rejected one stops the install.
cp "$W/rel/$asset" "$W/rel/$asset.sigstore.json" "$W/"
rc=$(run from_bad "$W/cosign" COSIGN_RC=1 -- --from "$W/$asset"); check from_bad 4 "$rc" no "REJECTED"
rc=$(run from_ok "$W/cosign" -- --from "$W/$asset");      check from_ok 0 "$rc" yes "signature ok"
rm "$W/$asset.sigstore.json"
rc=$(run from_nobundle "$W/cosign" -- --from "$W/$asset"); check from_nobundle 0 "$rc" yes "provenance not checked"
echo "$n checks run; fail=$fail"
exit $fail
