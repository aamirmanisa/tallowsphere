# Arch / CachyOS package

The recipe builds `tallowx` from the tallowsphere workspace. It compiles the
Tallow engine, lets that engine compile `tallowx.tl`, and links both into one
executable. The installed package needs no engine and no compiler.

## Build

```sh
sudo pacman -S --needed base-devel
cd crates/tallow-copy/packaging/arch
makepkg -si
```

`makepkg -s` installs the build dependencies. Expect 10 to 30 minutes and about
10 GB of disk, because the whole engine is compiled.

`rust-toolchain.toml` pins the compiler for people who use rustup. The `rust`
package from the Arch repositories works too, as long as it is not older than
that pin.

## What the package installs

- `/usr/bin/tallowx` — the tool, with the engine inside
- `/usr/bin/tallowx-net` — carries the bytes for `send` and `receive --tcp`;
  `tallowx` looks for it in its own directory
- licence, README and changelog under the usual Arch paths

It replaces the earlier `tallowx` package, which installed a launcher script in
`/usr/lib/tallowx` and needed the engine installed separately.

## The pinned source

No release of Tallow Copy has been tagged yet, so the recipe downloads a pinned
commit and checks its hash. When `tallow-copy-v<pkgver>` exists, set `_ref` to
that tag and run `updpkgsums`.

## Checks

`check()` runs both end-to-end suites against the files it is about to package:
`tests/smoke.sh` on the interpreter and `tests/native.sh` on the compiled code.

`verify-recipe.sh` runs the recipe's own `prepare`, `build` and `package`
functions against this checkout without `makepkg`, then tries what they install.
CI runs it on every change to the crate.
