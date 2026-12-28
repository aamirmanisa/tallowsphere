#!/usr/bin/env bash
# Run this PKGBUILD's own functions against this checkout, without makepkg, and
# try what they install. For machines without pacman, and as a fast check that
# the recipe still describes the tree. It reuses the workspace's target
# directory, so after a build only the packaging steps are left to do.
#
# Not covered: the pinned source download and the dependency list. Those need
# makepkg on Arch.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
workspace=$(cd "$here/../../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/tallowx-pkg.XXXXXX")
trap 'rm -rf "$work"' EXIT

CARCH=$(uname -m)
srcdir="$work/src"
pkgdir="$work/pkg"
export CARCH srcdir pkgdir
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$workspace/target}"
mkdir -p "$srcdir" "$pkgdir"
# shellcheck source=PKGBUILD
source "$here/PKGBUILD"
ln -s "$workspace" "$srcdir/tallowsphere-$_ref"

crate_version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$here/../../Cargo.toml" | head -1)
[ "$pkgver" = "$crate_version" ] || { echo "FAIL pkgver $pkgver, crate $crate_version"; exit 1; }
echo "ok   pkgver $pkgver matches the crate"

# makepkg stops at the first failing command of each function; so does this.
for step in prepare build package; do
  (set -e; "$step")
  echo "ok   $step()"
done

for file in usr/bin/tallowx usr/bin/tallowx-net usr/share/doc/tallowx/README.md \
  usr/share/licenses/tallowx/LICENSE; do
  [ -f "$pkgdir/$file" ] || { echo "FAIL package: missing $file"; exit 1; }
done
echo "ok   package holds $(find "$pkgdir" -type f | wc -l) files"

# The installed program must work without the checkout or an engine on PATH.
cd "$work"
tallowx=(env -i "HOME=$work" PATH=/usr/bin:/bin "$pkgdir/usr/bin/tallowx")
[ "$("${tallowx[@]}" --version)" = "tallowx $pkgver" ] || { echo "FAIL installed version"; exit 1; }
mkdir -p in out && printf 'x\n' >in/f
"${tallowx[@]}" copy in out >/dev/null
cmp in/f out/f
env -i "HOME=$work" PATH=/usr/bin:/bin TALLOWX_PLANE=native "$pkgdir/usr/bin/tallowx" verify in out >/dev/null
echo "ok   installed tallowx copies and verifies, compiled code included"
echo "PASS recipe verified"
