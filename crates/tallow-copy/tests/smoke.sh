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
case "$TALLOW" in /* | [A-Za-z]:*) ;; */*) TALLOW="$PWD/$TALLOW" ;; esac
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

# smoke runs the interpreter plane, small-file fast path included.
export TALLOWX_PLANE=interpret
run() { "$TALLOWX" "$@" >"$ROOT/out.log" 2>&1; }

# ── does this engine carry the resume primitives? (fs.copy_range, Transfer.hash_prefix)
# Probed by execution: the version string does not say. Relative names, because
# a path inside a program is not translated for Windows as an argument is.
mkdir -p "$ROOT/probe"
cat > "$ROOT/probe/probe.tl" <<'PROBETL'
fn main() {
    fs.write_file("resume.src", "0123456789abcdef")?
    fs.copy_range("resume.src", "resume.dst", 8, 8)
    let h = Transfer.hash_prefix("resume.src", 4)
    print("has-resume:" + h.len().to_string())
}
PROBETL
RESUME_OK=0
if out=$(cd "$ROOT/probe" && "$TALLOW" run probe.tl --interpret 2>&1) && printf '%s' "$out" | grep -q 'has-resume:64'; then
  RESUME_OK=1
fi

# ── fixture: nested dirs, mixed perms, pinned mtimes, empty dir, unicode name
mkdir -p "$SRC/a/b/c" "$SRC/a/empty"
printf 'hello\n' > "$SRC/a/small.txt"
printf 'deep\n'  > "$SRC/a/b/c/deep.txt"
head -c 2000000 /dev/urandom > "$SRC/a/b/rand.bin"
printf 'unicode\n' > "$SRC/a/üñïçødé.txt"
chmod 600 "$SRC/a/small.txt"
chmod 640 "$SRC/a/b/rand.bin"
touch -t 202304050607.08 "$SRC/a/small.txt"
touch -t 202305060708.09 "$SRC/a/b/c/deep.txt"

# 1 · plan writes nothing
run plan "$SRC" "$DST"
if [ ! -e "$DST" ] && grep -q '^plan ' "$ROOT/out.log"; then pass "plan performs no writes"; else fail "plan wrote to the destination"; fi

# 2 · copy + verify
run copy "$SRC" "$DST"
if [ $? -eq 0 ] && grep -q 'failed: 0' "$ROOT/out.log"; then pass "copy exits 0 with no failures"; else fail "copy failed"; fi
if diff -r "$SRC" "$DST" >/dev/null 2>&1; then pass "tree is byte-identical after copy"; else fail "tree differs after copy"; fi
if [ -d "$DST/a/empty" ]; then pass "empty directory preserved"; else fail "empty directory lost"; fi
m1=$("$ROOT/fixture" meta "$SRC/a/small.txt"); m2=$("$ROOT/fixture" meta "$DST/a/small.txt")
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
touch -t 202106010800.00 "$ROOT/csrc/c.bin"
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
touch -t 202106010800.00 "$ROOT/mvcsrc/f.bin"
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

# 19a · empty files have no chunks to hash; they must still pack, alone or
# beside others, and a pack that claims bytes for them must not verify.
mkdir -p "$ROOT/zero-src/sub" "$ROOT/zero-only"
: > "$ROOT/zero-src/empty.txt"
: > "$ROOT/zero-src/sub/.keep"
printf 'data' > "$ROOT/zero-src/sub/full.txt"
: > "$ROOT/zero-only/one"
for tree in zero-src zero-only; do
  run pack "$ROOT/$tree" "$ROOT/$tree.pack"; rc=$?
  run unpack "$ROOT/$tree.pack" "$ROOT/$tree-out"; rc2=$?
  if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && diff -r "$ROOT/$tree" "$ROOT/$tree-out" >/dev/null 2>&1; then
    pass "pack/unpack keeps empty files ($tree)"
  else
    fail "pack/unpack of empty files ($tree) rc=$rc/$rc2"
  fi
done
# The recorded hash of the empty file is checked, not assumed.
LC_ALL=C sed 's/^\(file 0 [0-9]* \)af1349/\1000000/' "$ROOT/zero-only.pack" > "$ROOT/zero-bad.pack"
run unpack "$ROOT/zero-bad.pack" "$ROOT/zero-bad-out"; rc=$?
if [ "$rc" -eq 1 ] && grep -q 'mismatch one' "$ROOT/out.log" && [ ! -e "$ROOT/zero-bad-out/one" ]; then
  pass "unpack rejects a wrong hash on an empty file"
else
  fail "unpack accepted a wrong hash on an empty file rc=$rc"
fi
run manifest "$ROOT/zero-src" "$ROOT/zero.manifest"; rc=$?
run check "$ROOT/zero-src" "$ROOT/zero.manifest"; rc2=$?
printf 'x' > "$ROOT/zero-src/empty.txt"
run check "$ROOT/zero-src" "$ROOT/zero.manifest"; rc3=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && [ "$rc3" -eq 1 ] && grep -q 'changed empty.txt' "$ROOT/out.log"; then
  pass "manifest/check cover empty files"
else
  fail "manifest/check with empty files rc=$rc/$rc2/$rc3"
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

# 19c · a corrupt pack leaves the files already in the destination alone.
mkdir -p "$ROOT/keep-src" "$ROOT/keep-dst"
printf 'new-a' > "$ROOT/keep-src/a.txt"
printf 'new-b' > "$ROOT/keep-src/b.txt"
run pack "$ROOT/keep-src" "$ROOT/keep.pack"
LC_ALL=C sed 's/new-a/bad-a/' "$ROOT/keep.pack" > "$ROOT/keep-bad.pack"
printf 'precious' > "$ROOT/keep-dst/a.txt"
printf 'old-b' > "$ROOT/keep-dst/b.txt"
run unpack "$ROOT/keep-bad.pack" "$ROOT/keep-dst"; rc=$?
if [ "$rc" -eq 1 ] && grep -q 'mismatch a.txt' "$ROOT/out.log" && [ "$(cat "$ROOT/keep-dst/a.txt")" = precious ] && [ "$(cat "$ROOT/keep-dst/b.txt")" = new-b ]; then
  pass "corrupt pack entry leaves the existing file untouched"
else
  fail "corrupt pack entry damaged an existing file rc=$rc"
fi
# A pack cut short mid-data is the same promise.
keep_len=$(($(wc -c < "$ROOT/keep.pack")))
head -c $((keep_len-7)) "$ROOT/keep.pack" > "$ROOT/keep-short.pack"
printf 'precious' > "$ROOT/keep-dst/a.txt"
printf 'precious' > "$ROOT/keep-dst/b.txt"
run unpack "$ROOT/keep-short.pack" "$ROOT/keep-dst"; rc=$?
if [ "$rc" -eq 1 ] && grep -q 'pack is truncated' "$ROOT/out.log" && [ "$(cat "$ROOT/keep-dst/a.txt")" = precious ] && [ "$(cat "$ROOT/keep-dst/b.txt")" = precious ] && [ -z "$(find "$ROOT/keep-dst" -name '*.tallowx-part')" ]; then
  pass "truncated pack leaves existing files untouched"
else
  fail "truncated pack damaged an existing file rc=$rc"
fi
run unpack "$ROOT/keep.pack" "$ROOT/keep-dst"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$ROOT/keep-dst/a.txt")" = new-a ] && [ -z "$(find "$ROOT/keep-dst" -name '*.tallowx-part')" ]; then
  pass "intact pack replaces existing files and leaves no temp"
else
  fail "intact pack did not replace cleanly rc=$rc"
fi
rm "$ROOT/keep-dst/a.txt"
mkdir "$ROOT/keep-dst/a.txt"
printf 'inside' > "$ROOT/keep-dst/a.txt/inner"
run unpack "$ROOT/keep.pack" "$ROOT/keep-dst"; rc=$?
if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/keep-dst/a.txt/inner")" = inside ]; then
  pass "unpack does not replace a directory with a file"
else
  fail "unpack replaced a directory rc=$rc"
fi

# 19d · copy builds beside the destination and replaces it only once verified.
# A file-size limit stops the engine mid-write, as a full disk or a crash would.
mkdir -p "$ROOT/st-src" "$ROOT/st-dst"
for size in 300000 9437184; do
  head -c "$size" /dev/urandom > "$ROOT/st-src/f.bin"
  printf 'precious' > "$ROOT/st-dst/f.bin"
  ( ulimit -f 64; run copy "$ROOT/st-src" "$ROOT/st-dst" ) >/dev/null 2>&1; rc=$?
  if [ "$rc" -eq 0 ] && cmp -s "$ROOT/st-src/f.bin" "$ROOT/st-dst/f.bin"; then
    echo "skip  interrupted copy of $size bytes: this platform does not enforce ulimit -f"
  elif [ "$rc" -ne 0 ] && [ "$(cat "$ROOT/st-dst/f.bin")" = precious ]; then
    pass "interrupted copy of $size bytes leaves the existing file untouched"
  else
    fail "interrupted copy of $size bytes damaged the existing file rc=$rc"
  fi
  run copy "$ROOT/st-src" "$ROOT/st-dst"; rc=$?
  rm -f "$ROOT/st-dst"/*.tallowx-part*   # left by the interrupted run
  if [ "$rc" -eq 0 ] && diff -r "$ROOT/st-src" "$ROOT/st-dst" >/dev/null 2>&1; then
    pass "the next copy of $size bytes finishes"
  else
    fail "copy after an interruption rc=$rc"; ls -la "$ROOT/st-dst"
  fi
done
if [ "$RESUME_OK" = 1 ]; then
  # --resume picks up the temp file an interrupted copy left behind.
  printf 'precious' > "$ROOT/st-dst/f.bin"
  head -c 5242880 "$ROOT/st-src/f.bin" > "$ROOT/st-dst/f.bin.tallowx-part"
  run copy --resume "$ROOT/st-src" "$ROOT/st-dst"; rc=$?
  if [ "$rc" -eq 0 ] && grep -q 'resumed: 1' "$ROOT/out.log" && diff -r "$ROOT/st-src" "$ROOT/st-dst" >/dev/null 2>&1; then
    pass "--resume continues from the interrupted temp file"
  else
    fail "--resume ignored the interrupted temp file rc=$rc"
  fi
fi
# A file at the temp name that is not a piece of the source is someone's data.
printf 'old' > "$ROOT/st-dst/f.bin"
printf 'mine' > "$ROOT/st-dst/f.bin.tallowx-part"
run copy "$ROOT/st-src" "$ROOT/st-dst"; rc=$?
if [ "$rc" -eq 0 ] && cmp -s "$ROOT/st-src/f.bin" "$ROOT/st-dst/f.bin" && [ "$(cat "$ROOT/st-dst/f.bin.tallowx-part")" = mine ]; then
  pass "copy keeps an unrelated file that uses the temp name"
else
  fail "copy destroyed an unrelated file at the temp name rc=$rc"
fi
# A directory in the way is refused, not deleted.
rm "$ROOT/st-dst/f.bin"
mkdir "$ROOT/st-dst/f.bin"
printf 'inside' > "$ROOT/st-dst/f.bin/inner"
run copy "$ROOT/st-src" "$ROOT/st-dst"; rc=$?
if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/st-dst/f.bin/inner")" = inside ]; then
  pass "copy does not replace a directory with a file"
else
  fail "copy replaced a directory with a file rc=$rc"
fi
# The temp name must not collide with source names or exceed the name limit.
mkdir -p "$ROOT/nm-src"
# Windows limits the whole path, so only the collision applies there.
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) long=short ;;
  *) long=$(printf 'n%.0s' $(seq 1 250)) ;;
esac
printf 'long' > "$ROOT/nm-src/$long"
printf 'abcdef' > "$ROOT/nm-src/x"
printf 'abc' > "$ROOT/nm-src/x.tallowx-part"
run copy "$ROOT/nm-src" "$ROOT/nm-dst"; rc=$?
run pack "$ROOT/nm-src" "$ROOT/nm.pack"
run unpack "$ROOT/nm.pack" "$ROOT/nm-out"; rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && diff -r "$ROOT/nm-src" "$ROOT/nm-dst" >/dev/null 2>&1 && diff -r "$ROOT/nm-src" "$ROOT/nm-out" >/dev/null 2>&1; then
  pass "copy and unpack handle long names and names that end like a temp file"
else
  fail "copy/unpack of awkward names rc=$rc/$rc2"
fi
# The source may itself be a leftover temp file, or a link to one.
printf 'data' > "$ROOT/self.tallowx-part"
run copy "$ROOT/self.tallowx-part" "$ROOT/self"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$ROOT/self.tallowx-part")" = data ] && [ "$(cat "$ROOT/self")" = data ]; then
  pass "copying a leftover temp file to its real name keeps the source"
else
  fail "copy lost a source named like a temp file rc=$rc"
fi
if [ "$RESUME_OK" = 1 ]; then
  head -c 9437184 /dev/urandom > "$ROOT/self2.tallowx-part"
  ln -s "$ROOT/self2.tallowx-part" "$ROOT/self2-link"
  run copy --resume "$ROOT/self2-link" "$ROOT/self2"; rc=$?
  if [ "$rc" -eq 0 ] && cmp -s "$ROOT/self2.tallowx-part" "$ROOT/self2"; then
    pass "--resume does not take over the file it is copying"
  else
    fail "--resume took over its own source rc=$rc"
  fi
fi
# Two runs with the same destination do not share a temp file.
race_bad=0
for i in 1 2 3 4 5; do
  head -c 3000000 /dev/urandom > "$ROOT/race-src"
  rm -f "$ROOT/race-dst"   # same size and second would count as unchanged
  "$TALLOWX" copy "$ROOT/race-src" "$ROOT/race-dst" >"$ROOT/race1.log" 2>&1 & race_pid=$!
  "$TALLOWX" copy "$ROOT/race-src" "$ROOT/race-dst" >"$ROOT/race2.log" 2>&1 || race_bad=$((race_bad+1))
  wait "$race_pid" || race_bad=$((race_bad+1))
  cmp -s "$ROOT/race-src" "$ROOT/race-dst" || race_bad=$((race_bad+1))
done
if [ "$race_bad" -eq 0 ] && [ -z "$(find "$ROOT" -maxdepth 1 -name 'race-dst.*')" ]; then
  pass "two copies to one destination at once both succeed"
else
  fail "simultaneous copies: $race_bad problem(s)"; tail -2 "$ROOT/race1.log" "$ROOT/race2.log"
fi
# A mismatch drops the temp file and keeps the destination.
{ awk '/^fn main\(\) \{/{exit} {print}' "$HERE/tallowx.tl"; cat <<'PROBETL'
fn main() {
    let dir = env.args()[0]
    fs.write_file(dir + "/pub-src", "good")?
    fs.write_file(dir + "/pub-part", "evil")?
    fs.write_file(dir + "/pub-dst", "precious")?
    match publish(dir + "/pub-src", dir + "/pub-part", dir + "/pub-dst", true, "copy") {
        Ok(done) -> { print("published") }
        Err(e) -> { print("refused " + e) }
    }
}
PROBETL
} > "$ROOT/publish.tl"
"$TALLOW" run --interpret "$ROOT/publish.tl" -- "$ROOT" >"$ROOT/out.log" 2>&1
if grep -q 'refused blake3 mismatch' "$ROOT/out.log" && [ "$(cat "$ROOT/pub-dst")" = precious ] && [ ! -e "$ROOT/pub-part" ]; then
  pass "a copy that fails verification never reaches the destination"
else
  fail "a copy that failed verification changed the destination"; tail -3 "$ROOT/out.log"
fi

# 19e · two names for one folder, or one folder inside the other, are refused
# before anything is written, however the paths are spelled.
mkdir -p "$ROOT/ov/s/sub"
printf 'one' > "$ROOT/ov/s/a"
printf 'two' > "$ROOT/ov/s/sub/a"
# Git Bash on Windows makes copies instead of links, so those cases need a probe.
LINKS_OK=0
ln -s s "$ROOT/ov/same" 2>/dev/null
pairs=("s ./s" "s ./s/sub" "s ./s/new" "s/sub ./s")
if [ -L "$ROOT/ov/same" ]; then
  LINKS_OK=1
  ln -s s/sub "$ROOT/ov/inner"
  ln -s . "$ROOT/ov/outer"
  pairs+=("s same" "same s" "s same/../s" "s inner" "s inner/new" "s outer" "s/sub inner/..")
else
  rm -rf "$ROOT/ov/same"
  echo "skip  moves between linked folders: no symlinks on this platform"
fi
# find does not follow the links, one of which is a loop.
ov_state() { ( cd "$ROOT/ov" && find . | LC_ALL=C sort && cat s/a s/sub/a ) 2>&1; }
cp -RP "$ROOT/ov" "$ROOT/ov-want"
ov_want=$(ov_state)
for pair in "${pairs[@]}"; do
  # shellcheck disable=SC2086
  set -- $pair
  for cmd in move "copy --delete"; do
    ( cd "$ROOT/ov" || exit 9; run $cmd "$1" "$2" ); rc=$?
    if [ "$rc" -eq 1 ] && [ "$(ov_state)" = "$ov_want" ]; then
      pass "$cmd refuses $1 -> $2 and changes nothing"
    else
      fail "$cmd $1 -> $2 rc=$rc"; ov_state
      rm -rf "$ROOT/ov"; cp -RP "$ROOT/ov-want" "$ROOT/ov"
    fi
  done
done
# The same for single files.
printf 'solo' > "$ROOT/ov/f"
names=(./f)
if [ "$LINKS_OK" = 1 ]; then
  ln -s f "$ROOT/ov/flink"
  names+=(flink)
fi
for to in "${names[@]}"; do
  ( cd "$ROOT/ov" || exit 9; run move f "$to" ); rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/ov/f")" = solo ]; then
    pass "move of a file onto itself as $to keeps it"
  else
    fail "move f $to rc=$rc"; printf 'solo' > "$ROOT/ov/f"
  fi
done
# A move onto identical files still empties the source, and only the source.
mkdir -p "$ROOT/mi/src/sub/empty"
printf 'data' > "$ROOT/mi/src/sub/f"
cp -Rp "$ROOT/mi/src" "$ROOT/mi/dst"
run move "$ROOT/mi/src" "$ROOT/mi/dst"; rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$ROOT/mi/src" ] && [ "$(cat "$ROOT/mi/dst/sub/f")" = data ]; then
  pass "move onto identical files removes the source folder"
else
  fail "move onto identical files rc=$rc"
fi
if [ "$LINKS_OK" = 1 ]; then
# Links to folders are followed, then removed with the source; what a link
# points at outside the source keeps its folder.
mkdir -p "$ROOT/lk/src/real" "$ROOT/lk/ext"
printf 'in' > "$ROOT/lk/src/real/x"
printf 'out' > "$ROOT/lk/ext/y"
ln -s real "$ROOT/lk/src/alias"
ln -s ../ext "$ROOT/lk/src/away"
run move "$ROOT/lk/src" "$ROOT/lk/dst"; rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$ROOT/lk/src" ] && [ -d "$ROOT/lk/ext" ] && [ "$(cat "$ROOT/lk/dst/away/y")" = out ] && [ "$(cat "$ROOT/lk/dst/real/x" "$ROOT/lk/dst/alias/x" 2>/dev/null | cut -c1-2)" = in ]; then
  pass "move of a folder with linked folders removes the source"
else
  fail "move with linked folders rc=$rc"; tail -5 "$ROOT/out.log"
fi
# What was not copied is not deleted: a dangling link keeps its folder.
mkdir -p "$ROOT/dl/src"
printf 'data' > "$ROOT/dl/src/f"
ln -s nowhere "$ROOT/dl/src/broken"
run move "$ROOT/dl/src" "$ROOT/dl/dst"; rc=$?
if [ "$rc" -eq 1 ] && [ -L "$ROOT/dl/src/broken" ] && [ "$(cat "$ROOT/dl/dst/f")" = data ] && grep -q 'source folder kept' "$ROOT/out.log"; then
  pass "move keeps a source folder that still holds something"
else
  fail "move with a dangling link rc=$rc"
fi
fi

# 19f · names outside ASCII, where characters and bytes differ
mkdir -p "$ROOT/uni/dü" "$ROOT/uni/src/ordnér"
printf 'one' > "$ROOT/uni/f"
printf 'two' > "$ROOT/uni/src/ordnér/naïve 文件.txt"
( cd "$ROOT/uni" || exit 9; run copy f dü/ ); rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$ROOT/uni/dü/f")" = one ]; then
  pass "copy into a non-ASCII folder with a trailing slash lands inside it"
else
  fail "copy into dü/ rc=$rc: $(grep '^copy  ' "$ROOT/out.log")"
fi
run pack "$ROOT/uni/src" "$ROOT/uni.pack"; rc=$?
run unpack "$ROOT/uni.pack" "$ROOT/uni-out"; rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && diff -r "$ROOT/uni/src" "$ROOT/uni-out" >/dev/null 2>&1; then
  pass "pack/unpack keeps non-ASCII names"
else
  fail "pack/unpack of non-ASCII names rc=$rc/$rc2"
fi

# 19g · without protocol v2, an unencrypted transfer needs an explicit --tcp.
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

# 19h · an entry that cannot be read fails the run, and nothing is deleted
# because of it: not its last copy in a mirror, not the folder it sits in.
mkdir -p "$ROOT/ur/src/sub" "$ROOT/ur/dst/vol/deep"
printf 'data' > "$ROOT/ur/src/sub/f"
printf 'last copy' > "$ROOT/ur/dst/vol/deep/g"
if [ "$LINKS_OK" = 1 ]; then
  ln -s nowhere "$ROOT/ur/src/vol"
  run copy --delete "$ROOT/ur/src" "$ROOT/ur/dst"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/ur/dst/sub/f")" = data ] && [ "$(cat "$ROOT/ur/dst/vol/deep/g")" = 'last copy' ]; then
    pass "copy --delete removes nothing while a source entry cannot be read"
  else
    fail "copy --delete with an unreadable entry rc=$rc"
  fi
  printf 'old pack' > "$ROOT/ur/p"
  run pack "$ROOT/ur/src" "$ROOT/ur/p"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/ur/p")" = 'old pack' ]; then
    pass "pack refuses to leave an entry out and keeps the pack that was there"
  else
    fail "pack with an unreadable entry rc=$rc"
  fi
  rm "$ROOT/ur/src/vol"
fi
if [ "$(uname -s)" = Linux ]; then
  # Only Linux filesystems take a name that is not valid UTF-8.
  printf 'only copy' > "$ROOT/ur/src/sub/"$'caf\xe9'
  run copy "$ROOT/ur/src" "$ROOT/ur/out"; rc=$?
  run move "$ROOT/ur/src" "$ROOT/ur/out"; rc2=$?
  if [ "$rc" -eq 1 ] && [ "$rc2" -eq 1 ] && [ "$(cat "$ROOT/ur/src/sub/"$'caf\xe9')" = 'only copy' ] && [ "$(cat "$ROOT/ur/out/sub/f")" = data ]; then
    pass "copy and move report a name they cannot represent"
  else
    fail "a name that is not UTF-8 rc=$rc/$rc2"
  fi
fi
case "$(uname -s)" in Linux|Darwin) mkfifo "$ROOT/ur/pipe" ;; esac
if [ -p "$ROOT/ur/pipe" ]; then
  mkdir "$ROOT/ur/dev"; mv "$ROOT/ur/pipe" "$ROOT/ur/dev/"; printf 'x' > "$ROOT/ur/dev/x"
  run copy "$ROOT/ur/dev" "$ROOT/ur/dev-out"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/ur/dev-out/x")" = x ]; then
    pass "copy reports a pipe instead of reading it"
  else
    fail "copy of a pipe rc=$rc"
  fi
fi

if [ "$LINKS_OK" = 1 ]; then
# What lies behind a linked folder is copied, and stays where it is.
mkdir -p "$ROOT/bl/src/real" "$ROOT/bl/ext"
printf 'in' > "$ROOT/bl/src/real/x"
printf 'out' > "$ROOT/bl/ext/y"
ln -s real "$ROOT/bl/src/alias"
ln -s ../ext "$ROOT/bl/src/away"
ln -s real/x "$ROOT/bl/src/a-link"
run move "$ROOT/bl/src" "$ROOT/bl/dst"; rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$ROOT/bl/src" ] && [ "$(cat "$ROOT/bl/ext/y")" = out ] && [ "$(cat "$ROOT/bl/dst/away/y")" = out ] &&
   [ "$(cat "$ROOT/bl/dst/real/x" "$ROOT/bl/dst/alias/x" "$ROOT/bl/dst/a-link")" = ininin ]; then
  pass "move copies through links and deletes nothing behind them"
else
  fail "move with links rc=$rc"; tail -5 "$ROOT/out.log"
fi
# A link in the destination may lead anywhere but into the source.
for cmd in copy move; do
  rm -rf "$ROOT/il"; mkdir -p "$ROOT/il/src/a" "$ROOT/il/src/b" "$ROOT/il/dst" "$ROOT/il/vol"
  printf 'first' > "$ROOT/il/src/a/f"
  printf 'second' > "$ROOT/il/src/b/f"
  ln -s ../src/b "$ROOT/il/dst/a"
  run $cmd "$ROOT/il/src" "$ROOT/il/dst"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/il/src/a/f" "$ROOT/il/src/b/f")" = firstsecond ]; then
    pass "$cmd refuses a destination folder that is a source folder"
  else
    fail "$cmd through a link into the source rc=$rc"
  fi
  rm "$ROOT/il/dst/a"; ln -s ../vol "$ROOT/il/dst/a"
  run $cmd "$ROOT/il/src" "$ROOT/il/dst"; rc=$?
  if [ "$rc" -eq 0 ] && [ "$(cat "$ROOT/il/vol/f" "$ROOT/il/dst/b/f")" = firstsecond ]; then
    pass "$cmd still follows a destination link that leads elsewhere"
  else
    fail "$cmd through a link to another folder rc=$rc"
  fi
done
# A link at the destination name is not a copy, even when it reads the same.
mkdir -p "$ROOT/sl/src" "$ROOT/sl/dst"
printf 'same' > "$ROOT/sl/src/a"; cp -p "$ROOT/sl/src/a" "$ROOT/sl/other"
ln -s ../other "$ROOT/sl/dst/a"
run move "$ROOT/sl/src" "$ROOT/sl/dst"; rc=$?
if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/sl/src/a")" = same ]; then
  pass "move keeps a source file whose destination is only a link"
else
  fail "move onto a link with the same content rc=$rc"
fi
fi

# Pack reads back what it wrote, and unpack accepts only what pack writes.
mkdir -p "$ROOT/pc/src/sub" "$ROOT/pc/dst/dir"
: > "$ROOT/pc/src/empty"
printf 'x' > "$ROOT/pc/src/one"
head -c 1048576 /dev/urandom > "$ROOT/pc/src/chunk"
head -c 1048577 /dev/urandom > "$ROOT/pc/src/sub/chunk and one"
printf 'old pack' > "$ROOT/pc/p"
run pack "$ROOT/pc/src" "$ROOT/pc/p"; rc=$?
run unpack "$ROOT/pc/p" "$ROOT/pc/out"; rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && diff -r "$ROOT/pc/src" "$ROOT/pc/out" >/dev/null 2>&1 && [ "$(find "$ROOT/pc" -name '*.tallowx-part*')" = "" ]; then
  pass "pack/unpack round-trips empty, one-byte and chunk-sized files and leaves no temp"
else
  fail "pack/unpack rc=$rc/$rc2"
fi
( ulimit -f 64; run pack "$ROOT/pc/src" "$ROOT/pc/p" ) >/dev/null 2>&1; rc=$?
run unpack "$ROOT/pc/p" "$ROOT/pc/out2"; rc2=$?
if [ "$rc2" -eq 0 ] && diff -r "$ROOT/pc/src" "$ROOT/pc/out2" >/dev/null 2>&1; then
  pass "an interrupted pack leaves the finished one in place"
else
  fail "an interrupted pack damaged the existing one rc=$rc/$rc2"
fi
rm -f "$ROOT/pc"/p.tallowx-part*
run pack "$ROOT/pc/src" "$ROOT/pc/dst"; rc=$?
if [ "$rc" -eq 1 ] && [ -d "$ROOT/pc/dst/dir" ]; then pass "pack does not replace a folder"; else fail "pack onto a folder rc=$rc"; fi
printf 'old' > "$ROOT/pc/dst/one"
printf 'keep' > "$ROOT/pc/dst/dir/keep"
pc_kept() { [ "$(cat "$ROOT/pc/dst/one" "$ROOT/pc/dst/dir/keep")" = oldkeep ] && [ "$(find "$ROOT/pc/dst" | wc -l | tr -d ' ')" = 4 ]; }
for name in . ./one ../one one/ sub//one; do
  "$ROOT/fixture" pack-edit "$ROOT/pc/p" "$ROOT/pc/bad" ' one' " $name" || exit 1
  run unpack "$ROOT/pc/bad" "$ROOT/pc/dst"; rc=$?
  if [ "$rc" -eq 1 ] && pc_kept; then pass "unpack refuses the name $name and changes nothing"; else fail "unpack of the name $name rc=$rc"; fi
done
pc_len=$(($(wc -c < "$ROOT/pc/p")))
for cut in 19 32 90 $((pc_len-1)); do
  head -c "$cut" "$ROOT/pc/p" > "$ROOT/pc/bad"
  run unpack "$ROOT/pc/bad" "$ROOT/pc/dst"; rc=$?
  if [ "$rc" -eq 1 ] && pc_kept; then pass "unpack refuses a pack cut to $cut bytes and changes nothing"; else fail "unpack of a pack cut to $cut rc=$rc"; fi
done
{ cat "$ROOT/pc/p"; printf 'more'; } > "$ROOT/pc/bad"
run unpack "$ROOT/pc/bad" "$ROOT/pc/dst"; rc=$?
if [ "$rc" -eq 1 ] && pc_kept; then pass "unpack refuses data that no entry names"; else fail "unpack of a pack with extra data rc=$rc"; fi
"$ROOT/fixture" pack-edit "$ROOT/pc/p" "$ROOT/pc/bad" ' empty' ' one' || exit 1
run unpack "$ROOT/pc/bad" "$ROOT/pc/out3"; rc=$?
if [ "$rc" -eq 1 ] && grep -q 'second entry for one file' "$ROOT/out.log"; then
  pass "unpack refuses a second entry for one file"
else
  fail "unpack of a repeated name rc=$rc"
fi
# Windows drops a dot at the end of a name: "one." would replace "one".
"$ROOT/fixture" pack-edit "$ROOT/pc/p" "$ROOT/pc/bad" ' empty' ' one.' || exit 1
run unpack "$ROOT/pc/bad" "$ROOT/pc/out4"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(find "$ROOT/pc/out4" -name 'one*' | wc -l | tr -d ' ')" = 2 ]; then
  pass "unpack keeps one and one. apart"
elif [ "$rc" -eq 1 ] && grep -q 'would store as another' "$ROOT/out.log" && [ -z "$(find "$ROOT/pc/out4" -type f)" ]; then
  pass "unpack refuses a name that is stored as another here"
else
  fail "unpack of a name with a dot at the end rc=$rc"; tail -3 "$ROOT/out.log"
fi
if [ "$LINKS_OK" = 1 ]; then
  mkdir "$ROOT/pc/other"; ln -s ../other "$ROOT/pc/dst/sub"
  run unpack "$ROOT/pc/p" "$ROOT/pc/dst"; rc=$?
  if [ "$rc" -eq 1 ] && [ "$(cat "$ROOT/pc/dst/one")" = old ] && [ "$(ls "$ROOT/pc/other")" = "" ]; then
    pass "unpack does not write through a link in the destination"
  else
    fail "unpack through a link rc=$rc"
  fi
fi
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) ;;   # Windows has no such names
  *)
    mkdir "$ROOT/pc/nl"; printf 'x' > "$ROOT/pc/nl/"$'a\nb'
    run pack "$ROOT/pc/nl" "$ROOT/pc/nl.p"; rc=$?
    if [ "$rc" -eq 1 ] && [ ! -e "$ROOT/pc/nl.p" ]; then pass "pack refuses a name its header cannot hold"; else fail "pack of a name with a line break rc=$rc"; fi
    ;;
esac
mkdir "$ROOT/pc/sp"; printf 'x' > "$ROOT/pc/sp/ a"
run manifest "$ROOT/pc/sp" "$ROOT/pc/sp.m"; rc=$?
run check "$ROOT/pc/sp" "$ROOT/pc/sp.m"; rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ]; then pass "a manifest keeps a leading space in a name"; else fail "manifest of a name with a leading space rc=$rc/$rc2"; fi

# Where names that differ only in case are one file, the old spelling stays.
mkdir -p "$ROOT/cs/src" "$ROOT/cs/dst"
printf 'new photo' > "$ROOT/cs/src/photo.jpg"
printf 'old' > "$ROOT/cs/dst/PHOTO.JPG"
if [ -e "$ROOT/cs/dst/photo.jpg" ]; then
  run copy --delete "$ROOT/cs/src" "$ROOT/cs/dst"; rc=$?
  if [ "$rc" -eq 0 ] && [ "$(cat "$ROOT/cs/dst/photo.jpg")" = 'new photo' ]; then
    pass "copy --delete keeps the file it just wrote when case is ignored"
  else
    fail "copy --delete over another spelling rc=$rc"
  fi
  mkdir "$ROOT/cs/two"; printf 'one' > "$ROOT/cs/two/a1"; printf 'two' > "$ROOT/cs/two/b1"
  run pack "$ROOT/cs/two" "$ROOT/cs/p"
  "$ROOT/fixture" pack-edit "$ROOT/cs/p" "$ROOT/cs/bad" ' b1' ' A1' || exit 1
  run unpack "$ROOT/cs/bad" "$ROOT/cs/out"; rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'second entry for one file' "$ROOT/out.log"; then
    pass "unpack reports two names that are one file here"
  else
    fail "unpack of names that differ only in case rc=$rc"
  fi
else
  echo "skip  names that differ only in case: this filesystem keeps them apart"
fi

# The senders check for the same things before they contact anyone.
if [ "$LINKS_OK" = 1 ]; then
  mkdir -p "$ROOT/sd/src"; printf 'x' > "$ROOT/sd/src/x"; ln -s nowhere "$ROOT/sd/src/y"
  "$TALLOWX" send "$ROOT/sd/src" 127.0.0.1:9 --tcp >"$ROOT/out.log" 2>&1; rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'cannot be sent' "$ROOT/out.log"; then
    pass "send refuses to leave an entry out"
  else
    fail "send with an unreadable entry rc=$rc"; tail -3 "$ROOT/out.log"
  fi
fi
# The receiver checks every name of a manifest before it asks for a chunk.
{ awk '/^fn main\(\) \{/{exit} {print}' "$HERE/tallowx.tl"; awk '/^fn (names_problem|same_names)\(/{on=1} on{print} /^}/{on=0}' "$HERE/scripts/net-commands.tl.inc"; cat <<'PROBETL'
fn show(what: String, problem: String) {
    if problem == "" {
        print(what + " fine")
    } else {
        print(what + " " + problem)
    }
}
fn main() {
    let dst = env.args()[0]
    let plain: []String = ["a", "a b", "a-b", "a.txt", "A", "sub/a", "sub b/a", "...a", "ü/文"]
    show("plain", names_problem(dst, plain, false))
    show("folded", names_problem(dst, plain, true))
    let twice: []String = ["b", "a", "b"]
    show("twice", names_problem(dst, twice, false))
    let both: []String = ["a", "a b", "a/c"]
    show("both", names_problem(dst, both, false))
    for bad in ["../a", "/a", "a/../b", "./a", "a//b", "a/", ""] {
        let one: []String = [bad]
        show("bad", names_problem(dst, one, false))
    }
    for own in [".tallowx-resume", ".tallowx-parts/x", ".TALLOWX-Incoming.manifest"] {
        let one: []String = [own]
        show("own", names_problem(dst, one, false))
    }
    let folder: []String = ["folder"]
    show("folder", names_problem(dst, folder, false))
    let linked: []String = ["linked/a"]
    show("linked", names_problem(dst, linked, false))
    let short: []String = ["a"]
    if is_rewritten("a.") && is_rewritten("a /b") && is_rewritten("a:b") && is_rewritten("a\\b") && !is_rewritten("..a/b c.d") {
        print("rewritten")
    }
    if same_names(plain, plain) && !same_names(plain, short) && !same_names(short, folder) {
        print("compared")
    }
}
PROBETL
} > "$ROOT/names.tl"
mkdir -p "$ROOT/nmdst/folder"
ln -s folder "$ROOT/nmdst/linked" 2>/dev/null
"$TALLOW" run --interpret "$ROOT/names.tl" -- "$ROOT/nmdst" >"$ROOT/out.log" 2>&1
names_want=ok
for want in 'plain fine' 'folded refused two entries' 'twice refused two entries' 'both refused two entries' 'folder refused to replace a directory' 'rewritten' 'compared'; do
  grep -q "^$want" "$ROOT/out.log" || names_want="missing: $want"
done
[ "$(grep -c '^bad refused path' "$ROOT/out.log")" -eq 7 ] || names_want="a bad path passed"
[ "$(grep -c '^own refused a name the receiver uses' "$ROOT/out.log")" -eq 3 ] || names_want="a reserved name passed"
[ ! -L "$ROOT/nmdst/linked" ] || grep -q '^linked refused to write through a link' "$ROOT/out.log" || names_want="a linked folder passed"
if [ "$names_want" = ok ]; then
  pass "the receiver refuses unsafe, repeated and conflicting names"
else
  fail "the receiver's name check, $names_want"; cat "$ROOT/out.log"
fi

# 20 · send/receive over loopback with manifest delta selection.
# --tcp pins protocol v1. Whole protocol v2 transfers are in tests/cli.rs,
# and v2's framing/controller/pinning math is unit-checked in section 22.
mkdir -p "$ROOT/netsrc/sub" "$ROOT/netdst/sub"
head -c 2097155 /dev/urandom > "$ROOT/netsrc/big.bin" || exit 1
printf 'same' > "$ROOT/netsrc/sub/a.txt"
cp "$ROOT/netsrc/sub/a.txt" "$ROOT/netdst/sub/a.txt"
: > "$ROOT/netsrc/sub/empty-new"
: > "$ROOT/netsrc/sub/empty-same"
: > "$ROOT/netdst/sub/empty-same"
"$TALLOWX" receive "$ROOT/netdst" 16931 --tcp >"$ROOT/recv.log" 2>&1 &
recv_pid=$!
# A fixed delay would let the sender race a receiver that is slow to start,
# and leave the receiver waiting indefinitely.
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
if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && cmp -s "$ROOT/netsrc/big.bin" "$ROOT/netdst/big.bin" && [ -f "$ROOT/netdst/sub/empty-new" ] && grep -q 'sending 2 of 4' "$ROOT/send.log"; then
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
  i1=$("$ROOT/fixture" inode "$ROOT/hdst/orig.bin"); i2=$("$ROOT/fixture" inode "$ROOT/hdst/sub/alias.bin")
  if [ $rc -eq 0 ] && [ "$i1" = "$i2" ] && cmp -s "$ROOT/hsrc/orig.bin" "$ROOT/hdst/sub/alias.bin" && grep -q '"linked":1' "$ROOT/out.log"; then
    pass "hardlink preserved: same inode at destination, linked counted"
  else
    fail "hardlink not preserved rc=$rc inodes=$i1/$i2"
  fi
  # Both names exist now; new content must replace them and stay linked.
  head -c 310000 /dev/urandom > "$ROOT/hsrc/orig.bin"
  chmod 640 "$ROOT/hsrc/orig.bin"
  run copy "$ROOT/hsrc" "$ROOT/hdst"; rc=$?
  i1=$("$ROOT/fixture" inode "$ROOT/hdst/orig.bin"); i2=$("$ROOT/fixture" inode "$ROOT/hdst/sub/alias.bin")
  if [ $rc -eq 0 ] && [ "$i1" = "$i2" ] && [ "$("$ROOT/fixture" mode "$ROOT/hdst/orig.bin")" = "$("$ROOT/fixture" mode "$ROOT/hsrc/orig.bin")" ] && diff -r "$ROOT/hsrc" "$ROOT/hdst" >/dev/null 2>&1; then
    pass "hardlinked files are replaced, stay linked, keep mode, leave no temp"
  else
    fail "hardlink replacement rc=$rc inodes=$i1/$i2"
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
# plus discover's engine gating.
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
