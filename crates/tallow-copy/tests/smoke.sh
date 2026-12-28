#!/usr/bin/env bash
# smoke.sh — end-to-end checks for tallowx on a scratch tree.
#
# Every assertion is a real command with a real exit status; nothing is
# "verified" by inspection. TALLOWX is the program under test (with its
# tallowx-net helper beside it) and TALLOW the engine for the probe programs;
# both default to PATH.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TALLOW="${TALLOW:-tallow}"
TALLOWX="${TALLOWX:-tallowx}"
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tallowx-smoke.XXXXXX")"
SRC="$ROOT/src"
DST="$ROOT/dst"
fails=0
pass() { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }

# A fixed replacement byte can equal the original random byte. Flip one
# bit instead, and verify the write before testing the tool's response.
flip_byte() {
  "$ROOT/fixture" flip "$1" "$2" || exit 1
}

cleanup() { rm -rf "$ROOT"; }
trap cleanup EXIT
rustc --edition=2021 "$HERE/tests/fixture.rs" -o "$ROOT/fixture" || exit 1

# smoke runs the interpreter plane; say so, as the launcher does,
# so the small-file fast path is exercised here too.
export TALLOWX_PLANE=interpret
run() { "$TALLOWX" "$@" >"$ROOT/out.log" 2>&1; }

# ── does this engine carry the resume primitives? (fs.copy_range, Transfer.hash_prefix)
# The tool's core paths work on any 1.5.x engine; --resume needs the build that
# added copy_range. CI installs the released tarball, which may lag, so probe by
# EXECUTION rather than by version string — two engines both print 1.5.2 and only
# one of them has the primitive.
mkdir -p "$ROOT/probe"
cat > "$ROOT/probe/probe.tl" <<'PROBETL'
fn main() {
    fs.write_file("/tmp/tallowx-resume-probe.src", "0123456789abcdef")?
    fs.copy_range("/tmp/tallowx-resume-probe.src", "/tmp/tallowx-resume-probe.dst", 8, 8)
    let h = Transfer.hash_prefix("/tmp/tallowx-resume-probe.src", 4)
    print("has-resume:" + h.len().to_string())
}
PROBETL
RESUME_OK=0
if out=$("$TALLOW" run "$ROOT/probe/probe.tl" --interpret 2>&1) && printf '%s' "$out" | grep -q 'has-resume:64'; then
  RESUME_OK=1
fi
rm -f /tmp/tallowx-resume-probe.src /tmp/tallowx-resume-probe.dst

# ── fixture: nested dirs, mixed perms, pinned mtimes, empty dir, unicode name
mkdir -p "$SRC/a/b/c" "$SRC/a/empty"
printf 'hello\n' > "$SRC/a/small.txt"
printf 'deep\n'  > "$SRC/a/b/c/deep.txt"
head -c 2000000 /dev/urandom > "$SRC/a/b/rand.bin"
printf 'unicode\n' > "$SRC/a/üñïçødé.txt"
chmod 600 "$SRC/a/small.txt"
chmod 640 "$SRC/a/b/rand.bin"
touch -d '2023-04-05 06:07:08' "$SRC/a/small.txt"
touch -d '2023-05-06 07:08:09' "$SRC/a/b/c/deep.txt"

# 1 · plan writes nothing
run plan "$SRC" "$DST"
if [ ! -e "$DST" ] && grep -q '^plan ' "$ROOT/out.log"; then pass "plan performs no writes"; else fail "plan wrote to the destination"; fi

# 2 · copy + verify
run copy "$SRC" "$DST"
if [ $? -eq 0 ] && grep -q 'failed: 0' "$ROOT/out.log"; then pass "copy exits 0 with no failures"; else fail "copy failed"; fi
if diff -r "$SRC" "$DST" >/dev/null 2>&1; then pass "tree is byte-identical after copy"; else fail "tree differs after copy"; fi
if [ -d "$DST/a/empty" ]; then pass "empty directory preserved"; else fail "empty directory lost"; fi
m1=$(stat -c '%a %Y' "$SRC/a/small.txt"); m2=$(stat -c '%a %Y' "$DST/a/small.txt")
if [ "$m1" = "$m2" ]; then pass "mode+mtime preserved ($m1)"; else fail "metadata differs: $m1 vs $m2"; fi

# 3 · re-run skips everything
run copy "$SRC" "$DST"
if grep -q 'skipped: 4' "$ROOT/out.log" && grep -q 'copied: 0' "$ROOT/out.log" || grep -q 'copy: 0 file' "$ROOT/out.log"; then
  pass "second run is a no-op (skip-if-identical)"
else
  fail "second run copied again"; tail -3 "$ROOT/out.log"
fi

# 4 · corruption is caught
flip_byte "$DST/a/small.txt" 0
run verify "$SRC" "$DST"; rc=$?
if [ $rc -eq 1 ] && grep -q 'mismatch' "$ROOT/out.log"; then pass "verify exits 1 and names the bad file"; else fail "verify missed a corrupted file (rc=$rc)"; fi

# 5 · single-file copy
rm -rf "$ROOT/one.bin"
run copy "$SRC/a/b/rand.bin" "$ROOT/one.bin"
if cmp -s "$SRC/a/b/rand.bin" "$ROOT/one.bin"; then pass "single-file copy is identical"; else fail "single-file copy differs"; fi

if [ "$RESUME_OK" = 1 ]; then
# 4b · without --resume a short destination is re-copied, not resumed
mkdir -p "$ROOT/rsrc/sub" "$ROOT/rdst/sub"
head -c 12582912 /dev/urandom > "$ROOT/rsrc/sub/big.bin"
head -c 5242880 "$ROOT/rsrc/sub/big.bin" > "$ROOT/rdst/sub/big.bin"
run copy "$ROOT/rsrc" "$ROOT/rdst"
if grep -q 'resumed:' "$ROOT/out.log"; then fail "resume ran without --resume"; else pass "resume is opt-in: no --resume, no resume"; fi
if cmp -s "$ROOT/rsrc/sub/big.bin" "$ROOT/rdst/sub/big.bin"; then pass "opt-out copy still produced the right bytes"; else fail "opt-out copy produced wrong bytes"; fi

# 4c · --checksum: a destination that matches on size and mtime but not bytes
mkdir -p "$ROOT/csrc" "$ROOT/cdst"
head -c 2097152 /dev/urandom > "$ROOT/csrc/c.bin"
touch -d '2021-06-01 08:00:00' "$ROOT/csrc/c.bin"
cp -p "$ROOT/csrc/c.bin" "$ROOT/cdst/c.bin"
flip_byte "$ROOT/cdst/c.bin" 5000
touch -r "$ROOT/csrc/c.bin" "$ROOT/cdst/c.bin"   # hide the damage from size+mtime
run copy "$ROOT/csrc" "$ROOT/cdst"
if cmp -s "$ROOT/csrc/c.bin" "$ROOT/cdst/c.bin"; then fail "plain copy claims it repaired a same-size same-mtime file"; else pass "plain copy skips a same-size same-mtime corruption (documented)"; fi
run copy --checksum "$ROOT/csrc" "$ROOT/cdst"
if cmp -s "$ROOT/csrc/c.bin" "$ROOT/cdst/c.bin"; then pass "--checksum finds and repairs it"; else fail "--checksum did not repair the corruption"; fi

# 5 · byte-level resume: a truncated destination is completed, not restarted
mkdir -p "$ROOT/rsrc/sub" "$ROOT/rdst/sub"
head -c 12582912 /dev/urandom > "$ROOT/rsrc/sub/big.bin"      # 12 MiB, over RESUME_MIN
head -c 5242880  "$ROOT/rsrc/sub/big.bin" > "$ROOT/rdst/sub/big.bin"   # interrupted at 5 MiB
run copy --resume "$ROOT/rsrc" "$ROOT/rdst"
if grep -q 'resumed: 1' "$ROOT/out.log"; then pass "resume: tail-only copy reported"; else fail "resume was not used: $(grep -m1 'resumed\|copy:' "$ROOT/out.log")"; fi
if cmp -s "$ROOT/rsrc/sub/big.bin" "$ROOT/rdst/sub/big.bin"; then pass "resume: file byte-identical after completion"; else fail "resume produced a different file"; fi
# and the resumed file is skipped next time (mtime restored, not "now")
run copy --resume "$ROOT/rsrc" "$ROOT/rdst"
if grep -q 'copied: 0\|copy: 0 file' "$ROOT/out.log"; then pass "resume: completed file is skipped next run"; else fail "resumed file was copied again"; fi

# 6 · a destination that is NOT a prefix is replaced, not appended to
head -c 5242880 /dev/urandom > "$ROOT/rdst/sub/big.bin"        # same size, wrong bytes
run copy --resume "$ROOT/rsrc" "$ROOT/rdst"
if cmp -s "$ROOT/rsrc/sub/big.bin" "$ROOT/rdst/sub/big.bin"; then pass "resume: mismatched prefix was replaced"; else fail "resume appended to a mismatched prefix"; fi
else
    echo "skip  resume: this engine has no fs.copy_range/Transfer.hash_prefix (needs tallowsphere 8883409+)"
fi

# A move must reject disabled verification before changing either path.
printf 'source data\n' > "$ROOT/guard-src"
printf 'old destination\n' > "$ROOT/guard-dst"
run move "$ROOT/guard-src" "$ROOT/guard-dst" --no-verify
rc=$?
if [ "$rc" -eq 2 ] && grep -q 'move requires verification' "$ROOT/out.log" &&
   cmp -s "$ROOT/guard-src" <(printf 'source data\n') &&
   cmp -s "$ROOT/guard-dst" <(printf 'old destination\n'); then
    pass "move refuses --no-verify before modifying either file"
else
    fail "move accepted --no-verify or modified a file"
fi

# 6 · move removes verified sources, leaves nothing behind
MVS="$ROOT/mvsrc"; MVD="$ROOT/mvdst"
cp -a "$SRC" "$MVS"
run move "$MVS" "$MVD"
left=$(find "$MVS" -type f | wc -l)
if [ "$left" -eq 0 ] && diff -r "$SRC" "$MVD" >/dev/null 2>&1; then pass "move empties the source and copies cleanly"; else fail "move left $left file(s) or copied wrong"; fi

# 7 · relative paths work (mkdir_p must not absolutise them)
mkdir -p "$ROOT/rel" && cp -a "$SRC" "$ROOT/rel/src"
( cd "$ROOT/rel" && "$TALLOWX" copy src dst >"$ROOT/rel.log" 2>&1 )
if [ $? -eq 0 ] && diff -r "$SRC" "$ROOT/rel/dst" >/dev/null 2>&1; then pass "relative source and destination"; else fail "relative paths broken"; tail -3 "$ROOT/rel.log"; fi
# A relative destination must never resolve to an absolute path. Running as
# root hides that bug (mkdir /dst succeeds), so assert it directly.
if [ -e /dst ]; then fail "relative copy created an absolute /dst"; rmdir /dst/a/b/c /dst/a/b /dst/a /dst 2>/dev/null; else pass "relative copy wrote nothing outside the working directory"; fi

# 9 · mirror mode (--delete): remove extras, keep excluded paths, plan is safe
mkdir -p "$ROOT/msrc/sub" "$ROOT/mdst/sub" "$ROOT/mdst/stale" "$ROOT/mdst/pdfcache"
printf 'keep\n' > "$ROOT/msrc/a.txt"
printf 'keep\n' > "$ROOT/mdst/a.txt"; touch -r "$ROOT/msrc/a.txt" "$ROOT/mdst/a.txt"
printf 'extra\n' > "$ROOT/mdst/sub/gone.txt"
printf 'extra\n' > "$ROOT/mdst/stale/gone.txt"
printf 'cached\n' > "$ROOT/mdst/pdfcache/x.tmp"

XC="run"
run plan "$ROOT/msrc" "$ROOT/mdst" --delete
# Snapshot the destination as "path + POSIX cksum" for every file and compare the
# two snapshots. A bare file count cannot distinguish "wrote nothing" from "wrote
# one and deleted one", cannot see a rewritten file, and counts a find error line
# on stderr as a file - all three of which made this check accuse macOS of a
# write it could not name. cksum is POSIX, so the same snapshot works on GNU and
# BSD userlands; the diff on failure names the exact path that changed.
snapshot() {
    ( cd "$1" || return 1
      find . -type f 2>/dev/null | LC_ALL=C sort | while IFS= read -r f; do
          printf '%s %s\n' "$f" "$(cksum < "$f" 2>/dev/null | cut -d' ' -f1-2)"
      done )
}
before="$(snapshot "$ROOT/mdst")"
run plan "$ROOT/msrc" "$ROOT/mdst" --delete
after="$(snapshot "$ROOT/mdst")"
if [ "$before" = "$after" ]; then
    pass "--delete in plan mode deletes nothing"
else
    fail "plan --delete changed the destination"$'\n'"$(diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") | head -20)"
fi
run copy "$ROOT/msrc" "$ROOT/mdst" --delete --exclude '*.tmp'
if [ ! -e "$ROOT/mdst/sub/gone.txt" ] && [ ! -e "$ROOT/mdst/stale" ]; then pass "--delete removed extras and the emptied directory"; else fail "--delete left extras behind"; fi
[ -f "$ROOT/mdst/pdfcache/x.tmp" ] && pass "--exclude kept the matching path" || fail "--exclude did not protect the path"
grep -q 'deleted: 3' "$ROOT/out.log" && pass "--delete reports what it removed" || fail "--delete did not report a deletion count"
for spec in same inside move empty; do
  case $spec in
    same)   run copy "$ROOT/msrc" "$ROOT/msrc" --delete ;;
    inside) run copy "$ROOT/msrc" "$ROOT/msrc/sub" --delete ;;
    move)   run move "$ROOT/msrc" "$ROOT/mdst" --delete ;;
    empty)  mkdir -p "$ROOT/mempty"; run copy "$ROOT/mempty" "$ROOT/mdst" --delete ;;
  esac
  [ $? -ne 0 ] && pass "--delete refuses $spec" || fail "--delete allowed $spec"
done
[ -f "$ROOT/mdst/a.txt" ] && pass "refused runs left the destination intact" || fail "a refused --delete run still deleted files"

# 8 · usage exit code
"$TALLOWX" >"$ROOT/out.log" 2>&1; rc=$?
if [ $rc -eq 2 ]; then pass "no arguments exits 2"; else fail "usage exit code was $rc"; fi

# 10 · unknown flags and extra positionals are refused, not ignored
run copy "$SRC" "$DST" --delet; rc=$?
if [ $rc -eq 2 ] && grep -q 'unknown flag' "$ROOT/out.log"; then pass "unknown flag exits 2 and is named"; else fail "unknown flag accepted (rc=$rc)"; fi
run copy "$SRC" "$DST" extra; rc=$?
if [ $rc -eq 2 ]; then pass "extra positional exits 2"; else fail "extra positional accepted (rc=$rc)"; fi

# 11 · move never skips on size+mtime alone: a same-size same-mtime corrupted
# destination must be repaired BEFORE the source is deleted, not kept while
# the only good copy is removed.
mkdir -p "$ROOT/mvcsrc" "$ROOT/mvcdst"
printf 'ORIGINAL' > "$ROOT/mvcsrc/f.bin"
printf 'CORRUPTX' > "$ROOT/mvcdst/f.bin"
touch -d '2021-06-01 08:00:00' "$ROOT/mvcsrc/f.bin"
touch -r "$ROOT/mvcsrc/f.bin" "$ROOT/mvcdst/f.bin"
run move "$ROOT/mvcsrc" "$ROOT/mvcdst"
if [ "$(cat "$ROOT/mvcdst/f.bin")" = "ORIGINAL" ] && [ ! -e "$ROOT/mvcsrc" ]; then
  pass "move repairs a same-size same-mtime corruption before deleting the source"
else
  fail "move kept the corrupted destination (dst=$(cat "$ROOT/mvcdst/f.bin" 2>/dev/null))"
fi

# 12 · --delete never follows a symlinked directory out of the destination
mkdir -p "$ROOT/outside" "$ROOT/psrc" "$ROOT/pdst"
printf 'precious\n' > "$ROOT/outside/keep.txt"
printf 'a\n' > "$ROOT/psrc/a.txt"
printf 'a\n' > "$ROOT/pdst/a.txt"
ln -s "$ROOT/outside" "$ROOT/pdst/link"
run copy "$ROOT/psrc" "$ROOT/pdst" --delete
if [ -f "$ROOT/outside/keep.txt" ] && [ ! -e "$ROOT/pdst/link" ]; then
  pass "--delete removes the symlink, not what it points at"
else
  cat "$ROOT/out.log" >&2
  ls -la "$ROOT/pdst" "$ROOT/outside" >&2
  fail "--delete followed a symlink out of the destination"
fi

# 13 · a tree deeper than the walk cap fails loudly instead of copying partially
"$ROOT/fixture" deep "$ROOT" || exit 1
run copy "$ROOT/deep/src" "$ROOT/deep/dst"; rc=$?
if [ $rc -eq 1 ] && grep -q 'depth cap' "$ROOT/out.log"; then
  pass "depth-capped subtree fails the run instead of vanishing"
else
  fail "deep tree copied partially with rc=$rc"
fi

# 14 · manifest + check: clean tree passes, tampered chunk is named
mkdir -p "$ROOT/msrc/sub"
head -c 3145745 /dev/urandom > "$ROOT/msrc/big.bin" || exit 1
printf 'spaces' > "$ROOT/msrc/sub/name with spaces.txt"
run manifest "$ROOT/msrc" "$ROOT/tree.manifest"; rc=$?
run check "$ROOT/msrc" "$ROOT/tree.manifest"; rc2=$?
if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && grep -q 'check ok' "$ROOT/out.log"; then
  pass "manifest round-trips and check passes on a clean tree"
else
  fail "manifest/check clean tree rc=$rc/$rc2"
fi
flip_byte "$ROOT/msrc/big.bin" $((1024*1024+5))
run check "$ROOT/msrc" "$ROOT/tree.manifest"; rc=$?
if [ $rc -eq 1 ] && grep -q 'changed big.bin (1 chunk' "$ROOT/out.log"; then
  pass "check names the tampered file and chunk count"
else
  fail "check missed tamper rc=$rc"
fi

# 15 · --delta reuses matching destination chunks and lands byte-identical
mkdir -p "$ROOT/ddst"
cp "$ROOT/msrc/big.bin" "$ROOT/ddst/big.bin"
flip_byte "$ROOT/msrc/big.bin" $((2*1024*1024+9))
run copy "$ROOT/msrc" "$ROOT/ddst" --delta --json; rc=$?
# Content-defined chunks vary in size, so the count does too: one flipped byte
# may cost at most two of them.
reused=$(sed -n 's/.*"delta_chunks_reused":\([0-9]*\).*/\1/p' "$ROOT/out.log")
if [ $rc -eq 0 ] && cmp -s "$ROOT/msrc/big.bin" "$ROOT/ddst/big.bin" && [ "${reused:-0}" -ge 3 ] && [ ! -e "$ROOT/ddst/big.bin.tallowx-part" ]; then
  pass "--delta reuses $reused chunks, result byte-identical, no temp left"
else
  fail "--delta rc=$rc reused=${reused:-?}"
fi

# 16 · verify reports extra destination files
printf 'extra' > "$ROOT/dst/extra.txt"
run verify "$SRC" "$DST"; rc=$?
rm "$ROOT/dst/extra.txt"
if [ $rc -eq 1 ] && grep -q 'extra' "$ROOT/out.log"; then
  pass "verify names extra destination files"
else
  fail "verify missed extra file rc=$rc"
fi

# 17 · destination inside source refused; single file into a directory
run copy "$SRC" "$SRC/nested"; rc=$?
if [ $rc -eq 1 ] && grep -q 'inside the source' "$ROOT/out.log"; then
  pass "copy into own subtree refused"
else
  fail "nested copy not refused rc=$rc"
fi
mkdir -p "$ROOT/into"
run copy "$SRC/a/small.txt" "$ROOT/into"; rc=$?
if [ $rc -eq 0 ] && [ -f "$ROOT/into/small.txt" ]; then
  pass "single file copied into existing directory"
else
  fail "single-file-into-dir rc=$rc"
fi

# 18 · empty source tree still creates the destination
mkdir -p "$ROOT/empty-src"
run copy "$ROOT/empty-src" "$ROOT/empty-dst"; rc=$?
if [ $rc -eq 0 ] && [ -d "$ROOT/empty-dst" ]; then
  pass "empty tree creates destination"
else
  fail "empty tree rc=$rc"
fi

# 19 · pack/unpack round-trip, byte-identical, tamper caught
run pack "$ROOT/msrc" "$ROOT/tree.pack"; rc=$?
run unpack "$ROOT/tree.pack" "$ROOT/unpacked"; rc2=$?
if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && cmp -s "$ROOT/msrc/big.bin" "$ROOT/unpacked/big.bin" && cmp -s "$ROOT/msrc/sub/name with spaces.txt" "$ROOT/unpacked/sub/name with spaces.txt"; then
  pass "pack/unpack round-trips byte-identical"
else
  fail "pack/unpack rc=$rc/$rc2"
fi
flip_byte "$ROOT/tree.pack" -10
run unpack "$ROOT/tree.pack" "$ROOT/unpacked2"; rc=$?
if [ $rc -eq 1 ] && grep -q 'mismatch' "$ROOT/out.log"; then
  pass "unpack catches a tampered archive"
else
  fail "unpack missed tamper rc=$rc"
fi

# 19b · a pack that names a path outside the destination is refused whole.
# Each replacement is as long as the original, so the header length holds.
mkdir -p "$ROOT/esc-src/sub/aa/bb"
printf 'pwned' > "$ROOT/esc-src/sub/aa/bb/evil.txt"
printf 'fine' > "$ROOT/esc-src/a.txt"
run pack "$ROOT/esc-src" "$ROOT/esc.pack"
esc_n=0
for rel in 'sub/../../evil.txt' '../aa/bb/cevil.txt' '/ub/aa/bb/evil.txt' 'sub/aa/bb/cevil/..' 'sub\\..\\..\\evil.txt'; do
  esc_n=$((esc_n+1))
  LC_ALL=C sed "s#sub/aa/bb/evil.txt#$rel#" "$ROOT/esc.pack" > "$ROOT/esc-bad.pack"
  out="$ROOT/esc-$esc_n"
  mkdir -p "$out"
  run unpack "$ROOT/esc-bad.pack" "$out/dst"; rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'refused path escapes destination' "$ROOT/out.log" && [ -z "$(find "$out" -type f)" ]; then
    pass "unpack refuses $rel and writes nothing"
  else
    fail "unpack accepted $rel rc=$rc"
  fi
done
# Names that only look like traversal still work.
mkdir -p "$ROOT/dots-src/..a/b..c"
printf 'dots' > "$ROOT/dots-src/..a/b..c/d...txt"
run pack "$ROOT/dots-src" "$ROOT/dots.pack"
run unpack "$ROOT/dots.pack" "$ROOT/dots-dst"; rc=$?
if [ "$rc" -eq 0 ] && cmp -s "$ROOT/dots-src/..a/b..c/d...txt" "$ROOT/dots-dst/..a/b..c/d...txt"; then
  pass "unpack keeps names that merely contain dots"
else
  fail "unpack refused a harmless dotted name rc=$rc"
fi

# 19c · without protocol v2, an unencrypted transfer needs an explicit --tcp.
# The capabilities are forced off so this holds on every engine.
for side in "send $ROOT/esc-src 127.0.0.1:9" "receive $ROOT/clear-dst 16932"; do
  # shellcheck disable=SC2086
  TALLOWX_QUIC=0 TALLOWX_CDC=0 "$TALLOW" run --interpret "$HERE/tallowx-net.tl" -- $side >"$ROOT/out.log" 2>&1; rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'refusing an unencrypted transfer' "$ROOT/out.log" && [ ! -e "$ROOT/clear-dst" ]; then
    pass "${side%% *} refuses cleartext without --tcp"
  else
    fail "${side%% *} did not refuse cleartext rc=$rc"
  fi
done

# 20 · send/receive over loopback with manifest delta selection.
# --tcp pins protocol v1: on a QUIC-capable engine the default is now
# protocol v2 (UDP), which this suite cannot exercise end-to-end --
# the dev VM blocks UDP even on loopback. v2's framing/controller/
# pinning math is unit-checked in section 22 instead; the v2 wire
# needs a two-machine test (docs/PROTOCOL-V2.md).
mkdir -p "$ROOT/netsrc/sub" "$ROOT/netdst/sub"
head -c 2097155 /dev/urandom > "$ROOT/netsrc/big.bin" || exit 1
printf 'same' > "$ROOT/netsrc/sub/a.txt"
cp "$ROOT/netsrc/sub/a.txt" "$ROOT/netdst/sub/a.txt"
"$TALLOWX" receive "$ROOT/netdst" 16931 --tcp >"$ROOT/recv.log" 2>&1 &
recv_pid=$!
# The first launcher invocation builds the TCP helper. A fixed delay lets
# the sender race that build and leaves the receiver waiting indefinitely.
for ((tick = 0; tick < 600; tick++)); do
  grep -q 'listening on port 16931' "$ROOT/recv.log" && break
  kill -0 "$recv_pid" 2>/dev/null || break
  sleep 0.1
done
if ! grep -q 'listening on port 16931' "$ROOT/recv.log"; then
  kill "$recv_pid" 2>/dev/null || true
  cat "$ROOT/recv.log" >&2
  fail "receiver did not start within 60 seconds"
  exit 1
fi
# The CLI announces the port immediately before starting the helper.
sleep 1
"$TALLOWX" send "$ROOT/netsrc" 127.0.0.1:16931 --tcp >"$ROOT/send.log" 2>&1; rc=$?
if [ "$rc" -ne 0 ]; then
  kill "$recv_pid" 2>/dev/null || true
fi
wait "$recv_pid"; rc2=$?
if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && cmp -s "$ROOT/netsrc/big.bin" "$ROOT/netdst/big.bin" && grep -q 'sending 1 of 2' "$ROOT/send.log"; then
  pass "send/receive transfers only what the receiver lacks, verified"
else
  cat "$ROOT/recv.log" "$ROOT/send.log" >&2
  fail "send/receive rc=$rc/$rc2"
fi

# 21 · hardlinks + CDC manifest v2 + CDC delta (capability-probed engines)
mkdir -p "$ROOT/probe2"
head -c 200000 /dev/urandom > "$ROOT/probe2/f"
cat > "$ROOT/probe2/link.tl" <<'PROBETL'
fn main() {
    let info = fs.stat(env.args()[0])?
    if info.inode == 0 || info.nlink < 1 { process.exit(1) }
    fs.link(env.args()[0], env.args()[0] + ".link")?
    print("ok")
}
PROBETL
cat > "$ROOT/probe2/cdc.tl" <<'PROBETL'
fn main() {
    let o = fs.cdc_offsets(env.args()[0], 4096, 16384, 65536)?
    if o.len == 0 { process.exit(1) }
    if Transfer.hash_range(env.args()[0], 0, 100).len() != 64 { process.exit(1) }
    print("ok")
}
PROBETL
LINK_OK=0; CDC_OK=0
"$TALLOW" run "$ROOT/probe2/link.tl" --interpret -- "$ROOT/probe2/f" >/dev/null 2>&1 && LINK_OK=1
"$TALLOW" run "$ROOT/probe2/cdc.tl" --interpret -- "$ROOT/probe2/f" >/dev/null 2>&1 && CDC_OK=1
export TALLOWX_LINK=$LINK_OK TALLOWX_CDC=$CDC_OK TALLOWX_CHMOD=$LINK_OK

if [ "$LINK_OK" = 1 ]; then
  mkdir -p "$ROOT/hsrc/sub"
  head -c 300000 /dev/urandom > "$ROOT/hsrc/orig.bin"
  ln "$ROOT/hsrc/orig.bin" "$ROOT/hsrc/sub/alias.bin"
  printf 'solo\n' > "$ROOT/hsrc/solo.txt"
  run copy "$ROOT/hsrc" "$ROOT/hdst" --json; rc=$?
  i1=$(stat -c %i "$ROOT/hdst/orig.bin"); i2=$(stat -c %i "$ROOT/hdst/sub/alias.bin")
  if [ $rc -eq 0 ] && [ "$i1" = "$i2" ] && cmp -s "$ROOT/hsrc/orig.bin" "$ROOT/hdst/sub/alias.bin" && grep -q '"linked":1' "$ROOT/out.log"; then
    pass "hardlink preserved: same inode at destination, linked counted"
  else
    fail "hardlink not preserved rc=$rc inodes=$i1/$i2"
  fi
else
  echo "skip  hardlink: engine has no fs.link/FileInfo.inode"
  mkdir -p "$ROOT/hsrc/sub"
  head -c 300000 /dev/urandom > "$ROOT/hsrc/orig.bin"
  ln "$ROOT/hsrc/orig.bin" "$ROOT/hsrc/sub/alias.bin"
  run copy "$ROOT/hsrc" "$ROOT/hdst"; rc=$?
  if [ $rc -eq 0 ] && cmp -s "$ROOT/hsrc/orig.bin" "$ROOT/hdst/sub/alias.bin"; then
    pass "hardlinked source still copies correctly without fs.link"
  else
    fail "copy of hardlinked source rc=$rc"
  fi
fi

if [ "$CDC_OK" = 1 ]; then
  run manifest "$ROOT/hsrc" "$ROOT/h.manifest"; rc=$?
  run check "$ROOT/hsrc" "$ROOT/h.manifest"; rc2=$?
  if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && head -1 "$ROOT/h.manifest" | grep -q 'tallowx-manifest 2' && grep -q '^cdc 65536 262144 1048576' "$ROOT/h.manifest"; then
    pass "manifest v2 (CDC) written and check passes"
  else
    fail "manifest v2 rc=$rc/$rc2 head=$(head -1 "$ROOT/h.manifest" 2>/dev/null)"
  fi
  flip_byte "$ROOT/hsrc/orig.bin" 1000
  run check "$ROOT/hsrc" "$ROOT/h.manifest"; rc=$?
  if [ $rc -eq 1 ] && grep -q 'changed orig.bin' "$ROOT/out.log"; then
    pass "check v2 detects a changed file"
  else
    fail "check v2 missed change rc=$rc"
  fi
  # CDC delta: inserted prefix shifts offsets; most chunks must reuse.
  mkdir -p "$ROOT/cdcsrc" "$ROOT/cdcdst"
  head -c 4194304 /dev/urandom > "$ROOT/cdcdst/big.bin"
  { head -c 100000 /dev/urandom; cat "$ROOT/cdcdst/big.bin"; } > "$ROOT/cdcsrc/big.bin"
  run copy "$ROOT/cdcsrc" "$ROOT/cdcdst" --delta --json; rc=$?
  reused=$(sed -n 's/.*"delta_chunks_reused":\([0-9]*\).*/\1/p' "$ROOT/out.log")
  if [ $rc -eq 0 ] && cmp -s "$ROOT/cdcsrc/big.bin" "$ROOT/cdcdst/big.bin" && [ "${reused:-0}" -ge 8 ] && [ ! -e "$ROOT/cdcdst/big.bin.tallowx-part" ]; then
    pass "CDC delta with inserted prefix reuses $reused chunks, byte-identical"
  else
    fail "CDC delta rc=$rc reused=${reused:-?}"
  fi
else
  echo "skip  CDC: engine has no fs.cdc_offsets/Transfer.hash_range"
  run manifest "$ROOT/hsrc" "$ROOT/h.manifest"; rc=$?
  run check "$ROOT/hsrc" "$ROOT/h.manifest"; rc2=$?
  if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && head -1 "$ROOT/h.manifest" | grep -q 'tallowx-manifest 1'; then
    pass "manifest stays v1 without CDC support, check passes"
  else
    fail "manifest v1 fallback rc=$rc/$rc2"
  fi
fi
unset TALLOWX_LINK TALLOWX_CDC TALLOWX_CHMOD

# 22 · protocol v2 pure core (framing, bitmaps, pinning, controller)
# plus discover's engine gating. The v2 wire itself needs UDP and a
# second machine; everything decidable without it is checked here.
if "$TALLOW" run "$HERE/tests/protocol-v2.tl" --interpret >"$ROOT/v2.log" 2>&1 && grep -q 'protocol-v2: all checks passed' "$ROOT/v2.log"; then
  pass "protocol v2 unit checks (framing/bitmap/pinning/controller/resume)"
else
  fail "protocol v2 unit checks"; grep '^FAIL' "$ROOT/v2.log" || tail -3 "$ROOT/v2.log"
fi
"$TALLOWX" discover >"$ROOT/discover.log" 2>&1; rc=$?
if grep -q 'discover: .* peer' "$ROOT/discover.log" || grep -q 'no tallowx peers' "$ROOT/discover.log"; then
  pass "discover runs on a QUIC/mDNS engine (rc=$rc)"
elif grep -q 'needs a QuicSession/Mdns-capable engine' "$ROOT/discover.log"; then
  pass "discover refuses cleanly without QUIC/mDNS (rc=$rc)"
elif grep -q 'Mdns.browse: Discovery error' "$ROOT/discover.log"; then
  # Engine has mDNS but this host blocks UDP (the dev VM does): browse
  # fails loudly in the engine and cannot be caught from Tallow.
  pass "discover reaches Mdns.browse; UDP blocked on this host (rc=$rc)"
else
  fail "discover rc=$rc"; tail -3 "$ROOT/discover.log"
fi

echo
if [ "$fails" -eq 0 ]; then
  echo "smoke: all checks passed"
else
  echo "smoke: $fails check(s) failed"
  exit 1
fi
