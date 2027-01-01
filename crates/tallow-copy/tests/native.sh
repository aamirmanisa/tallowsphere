#!/usr/bin/env bash
# native.sh — the smoke suite, run against the COMPILED plane.
#
# smoke.sh exercises the interpreter plane. This script asks a different
# question: does the copy of tallowx.tl that build.rs compiled ahead of time
# (the `native` feature) behave the same? It runs the same fixtures with that
# plane forced, so an engine regression that only affects codegen shows up as a
# failure here instead of in a user's copy.
#
# TALLOWX is the program under test and TALLOW the engine for the probe
# programs; both default to PATH. Skips cleanly (exit 0, "skipped") when
# TALLOWX was built without the feature, unless TALLOW_REQUIRE_NATIVE=1.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TALLOW="${TALLOW:-tallow}"
case "$TALLOW" in /* | [A-Za-z]:*) ;; */*) TALLOW="$PWD/$TALLOW" ;; esac
ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tallowx-native.XXXXXX")"
SRC="$ROOT/src"
DST="$ROOT/dst"
fails=0
pass() { printf 'ok    %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; fails=$((fails+1)); }
cleanup() { rm -rf "$ROOT"; }
trap cleanup EXIT
rustc --edition=2021 "$HERE/tests/fixture.rs" -o "$ROOT/fixture" || exit 1

# ── the program under test ───────────────────────────────────────────────
# A binary without the `native` feature refuses this plane, so asking for it by
# name proves that compiled code ran and not the interpreter.
BIN="${TALLOWX:-tallowx}"
export TALLOWX_PLANE=native
if ! "$BIN" --version >"$ROOT/out.log" 2>&1; then
    if [ "${TALLOW_REQUIRE_NATIVE:-0}" = 1 ]; then
        cat "$ROOT/out.log" >&2
        exit 1
    fi
    printf 'skipped  no native plane: %s\n' "$(head -1 "$ROOT/out.log" | cut -c1-120)"
    exit 0
fi
pass "native plane is built in"

run() { "$BIN" "$@" >"$ROOT/out.log" 2>&1; }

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
if grep -q 'copied: 0' "$ROOT/out.log" || grep -q 'copy: 0 file' "$ROOT/out.log"; then
    pass "second run copies nothing"
else
    fail "second run copied again: $(grep -m1 'copy' "$ROOT/out.log")"
fi

# 4 · verify detects nothing when the trees match
run verify "$SRC" "$DST"
if [ $? -eq 0 ]; then pass "verify passes on identical trees"; else fail "verify failed on identical trees"; fi

# 5 · and catches one flipped byte
printf 'X' | dd of="$DST/a/small.txt" bs=1 seek=0 conv=notrunc status=none
run verify "$SRC" "$DST"
rc=$?
if [ $rc -ne 0 ] && grep -q 'differs\|mismatch\|failed' "$ROOT/out.log"; then pass "verify exits non-zero and names the corruption"; else fail "verify missed a single flipped byte (exit $rc)"; fi
printf 'hello\n' > "$DST/a/small.txt"

if [ "$RESUME_OK" = 1 ]; then
# 4b · without --resume a short destination is re-copied, not resumed
mkdir -p "$ROOT/rsrc/sub" "$ROOT/rdst/sub"
head -c 12582912 /dev/urandom > "$ROOT/rsrc/sub/big.bin"
head -c 5242880 "$ROOT/rsrc/sub/big.bin" > "$ROOT/rdst/sub/big.bin"
run copy "$ROOT/rsrc" "$ROOT/rdst"
if grep -q 'resumed:' "$ROOT/out.log"; then fail "resume ran without --resume"; else pass "resume is opt-in: no --resume, no resume"; fi
if cmp -s "$ROOT/rsrc/sub/big.bin" "$ROOT/rdst/sub/big.bin"; then pass "opt-out copy still produced the right bytes"; else fail "opt-out copy produced wrong bytes"; fi

flip_byte() {
  "$ROOT/fixture" flip "$1" "$2" || exit 1
}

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

# 6 · move removes the source tree
mkdir -p "$ROOT/mv-src/x"
printf 'move me\n' > "$ROOT/mv-src/x/f.txt"
run move "$ROOT/mv-src" "$ROOT/mv-dst"
if [ ! -e "$ROOT/mv-src" ] && [ -f "$ROOT/mv-dst/x/f.txt" ] && cmp -s "$ROOT/mv-dst/x/f.txt" <(printf 'move me\n'); then
    pass "move removed the source and kept the payload"
else
    fail "move left the source behind or lost the payload"
fi

# 7 · relative paths stay relative (running as root hides absolutising bugs)
mkdir -p "$ROOT/rel"
( cd "$ROOT/rel" && "$BIN" copy "$ROOT/mv-dst" ./out >"$ROOT/out.log" 2>&1 )
if [ -d "$ROOT/rel/out" ] && [ ! -e /out ]; then pass "relative copy wrote nothing outside the working directory"; else fail "relative copy wrote outside the working directory"; fi

# 9 · mirror mode (--delete): remove extras, keep excluded paths, plan is safe
mkdir -p "$ROOT/msrc/sub" "$ROOT/mdst/sub" "$ROOT/mdst/stale" "$ROOT/mdst/pdfcache"
printf 'keep\n' > "$ROOT/msrc/a.txt"
printf 'keep\n' > "$ROOT/mdst/a.txt"; touch -r "$ROOT/msrc/a.txt" "$ROOT/mdst/a.txt"
printf 'extra\n' > "$ROOT/mdst/sub/gone.txt"
printf 'extra\n' > "$ROOT/mdst/stale/gone.txt"
printf 'cached\n' > "$ROOT/mdst/pdfcache/x.tmp"

"$BIN" plan "$ROOT/msrc" "$ROOT/mdst" --delete >"$ROOT/out.log" 2>&1
[ "$(find "$ROOT/mdst" -type f | wc -l)" -eq 4 ] && pass "--delete in plan mode deletes nothing" || fail "plan --delete wrote to the destination"
if ! "$BIN" copy "$ROOT/msrc" "$ROOT/mdst" --delete --exclude '*.tmp' >"$ROOT/out.log" 2>&1; then
    cat "$ROOT/out.log" >&2
    fail "native mirror copy failed"
fi
if [ ! -e "$ROOT/mdst/sub/gone.txt" ] && [ ! -e "$ROOT/mdst/stale" ]; then pass "--delete removed extras and the emptied directory"; else fail "--delete left extras behind"; fi
[ -f "$ROOT/mdst/pdfcache/x.tmp" ] && pass "--exclude kept the matching path" || fail "--exclude did not protect the path"
grep -q 'deleted: 3' "$ROOT/out.log" && pass "--delete reports what it removed" || fail "--delete did not report a deletion count"
for spec in same inside move empty; do
  case $spec in
    same)   "$BIN" copy "$ROOT/msrc" "$ROOT/msrc" --delete >/dev/null 2>&1 ;;
    inside) "$BIN" copy "$ROOT/msrc" "$ROOT/msrc/sub" --delete >/dev/null 2>&1 ;;
    move)   "$BIN" move "$ROOT/msrc" "$ROOT/mdst" --delete >/dev/null 2>&1 ;;
    empty)  mkdir -p "$ROOT/mempty"; "$BIN" copy "$ROOT/mempty" "$ROOT/mdst" --delete >/dev/null 2>&1 ;;
  esac
  [ $? -ne 0 ] && pass "--delete refuses $spec" || fail "--delete allowed $spec"
done
[ -f "$ROOT/mdst/a.txt" ] && pass "refused runs left the destination intact" || fail "a refused --delete run still deleted files"

# Mirror must unlink a directory link without descending into the target.
mkdir -p "$ROOT/outside" "$ROOT/linkdst"
printf 'preserve\n' > "$ROOT/outside/keep"
ln -s "$ROOT/outside" "$ROOT/linkdst/extra" || exit 1
if "$BIN" copy "$ROOT/msrc" "$ROOT/linkdst" --delete >"$ROOT/link.log" 2>&1 &&
   [ ! -L "$ROOT/linkdst/extra" ] && grep -qx preserve "$ROOT/outside/keep"; then
    pass "native mirror preserves the linked directory"
else
    cat "$ROOT/link.log" >&2
    ls -la "$ROOT/linkdst" "$ROOT/outside" >&2
    fail "native mirror symlink handling"
fi

# 8 · no arguments exits 2
"$BIN" >/dev/null 2>&1
[ $? -eq 2 ] && pass "no arguments exits 2" || fail "no arguments did not exit 2"

# 10 · hardlinks + CDC on the native plane
mkdir -p "$ROOT/hsrc/sub"
head -c 300000 /dev/urandom > "$ROOT/hsrc/orig.bin"
ln "$ROOT/hsrc/orig.bin" "$ROOT/hsrc/sub/alias.bin"
TALLOWX_LINK=1 TALLOWX_CDC=1 TALLOWX_CHMOD=1 run copy "$ROOT/hsrc" "$ROOT/hdst" --json; rc=$?
i1=$("$ROOT/fixture" inode "$ROOT/hdst/orig.bin" 2>/dev/null); i2=$("$ROOT/fixture" inode "$ROOT/hdst/sub/alias.bin" 2>/dev/null)
if [ $rc -eq 0 ] && [ -n "$i1" ] && [ "$i1" = "$i2" ] && grep -q '"linked":1' "$ROOT/out.log"; then
  pass "native hardlink preserved (same inode, linked counted)"
else
  fail "native hardlink rc=$rc inodes=$i1/$i2"
fi
TALLOWX_CDC=1 run manifest "$ROOT/hsrc" "$ROOT/h.manifest"; rc=$?
TALLOWX_CDC=1 run check "$ROOT/hsrc" "$ROOT/h.manifest"; rc2=$?
if [ $rc -eq 0 ] && [ $rc2 -eq 0 ] && head -1 "$ROOT/h.manifest" | grep -q 'tallowx-manifest 2'; then
  pass "native manifest v2 + check"
else
  fail "native manifest v2 rc=$rc/$rc2"
fi
mkdir -p "$ROOT/cdcsrc" "$ROOT/cdcdst"
head -c 4194304 /dev/urandom > "$ROOT/cdcdst/big.bin"
{ head -c 100000 /dev/urandom; cat "$ROOT/cdcdst/big.bin"; } > "$ROOT/cdcsrc/big.bin"
TALLOWX_CDC=1 TALLOWX_CHMOD=1 run copy "$ROOT/cdcsrc" "$ROOT/cdcdst" --delta --json; rc=$?
reused=$(sed -n 's/.*"delta_chunks_reused":\([0-9]*\).*/\1/p' "$ROOT/out.log")
if [ $rc -eq 0 ] && cmp -s "$ROOT/cdcsrc/big.bin" "$ROOT/cdcdst/big.bin" && [ "${reused:-0}" -ge 8 ]; then
  pass "native CDC delta reuses $reused chunks after inserted prefix"
else
  fail "native CDC delta rc=$rc reused=${reused:-?}"
fi

# 11 · empty files survive pack and unpack on the native plane too
mkdir -p "$ROOT/zero/sub"
: > "$ROOT/zero/empty.txt"
printf 'data' > "$ROOT/zero/sub/full.txt"
run pack "$ROOT/zero" "$ROOT/zero.pack"; rc=$?
run unpack "$ROOT/zero.pack" "$ROOT/zero-out"; rc2=$?
if [ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && diff -r "$ROOT/zero" "$ROOT/zero-out" >/dev/null 2>&1; then
  pass "native pack/unpack keeps empty files"
else
  fail "native pack/unpack of empty files rc=$rc/$rc2"
fi

# 12 · copy builds beside the destination and replaces it only once verified.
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

# 13 · two names for one folder, or one folder inside the other, are refused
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

# 14 · names outside ASCII, where characters and bytes differ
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

# 15 · an entry that cannot be read fails the run, and nothing is deleted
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

printf '\nnative: %d check(s) failed\n' "$fails"
[ "$fails" -eq 0 ]
