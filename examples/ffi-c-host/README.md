# Calling Tallow from C and Rust

A Tallow library built with `--emit=cdylib` exports named C symbols. This
directory is the smallest complete example: one `.tl` file, one C host, one Rust
host, each asserting the values it gets back.

```console
$ tallow build shop.tl --emit=cdylib --out-dir .    # libtallow_shop.so
$ tallow build shop.tl --emit=header --out-dir .    # shop.h + shop.rs

$ cc host.c -o host -L. -ltallow_shop \
      -I../../crates/tallow-abi/include/tallow
$ LD_LIBRARY_PATH=. ./host
tallow ABI 1.0
ok   tallow_shop_price() = 4200
ok   add(20, 22) = 42
ok   tallow_shop_double(21) = 42
ok   tallow_shop_in_stock() = 1
ok   version = shop/1

all checks passed
```

`./run.sh` does all of it in one step.

## The three pieces

| file | who writes it |
|---|---|
| `shop.tl` | you |
| `shop.h`, `shop.rs` | `tallow build --emit=header` |
| `host.c`, `host.rs` | you — against the generated header, not against the `.tl` |

The generated header is the contract. If a symbol is not in it, it is not in the
library as far as a host is concerned.

## What `@export` does

```tl
@export(name: "tallow_shop_price")   // this symbol
fn price() -> i64 { 4200 }
```

Without `@export`, a `pub fn` keeps its internal `tallow.<name>` symbol and never
appears in the header. `@export` also only produces anything under
`--emit=cdylib`; `tallow check` says so as `W0400` if you forget the flag.

## Types that cross — and the ones that do not (yet)

| `.tl` | C | status |
|---|---|---|
| `i64`, `i32`, `f64` | `int64_t`, `int32_t`, `double` | works |
| `bool` | `uint8_t` (0 or 1) | works |
| `String` | `const char *`, borrowed | works |
| `Bytes` | `tallow_buf` | declared, exercised by the crate tests |
| a struct | `#[repr(C)]` by value | **not yet** |
| `T?` | `tallow_option`, 16 bytes | **not yet** |

**The last two are the honest gap.** `crates/tallow-abi` documents a struct that
crosses by value and a 16-byte option with an explicit `present` byte. The
compiler does not emit either yet: it lowers a struct return and a `T?` return to
a bare pointer to its own internal layout. A host reading the documented field
offsets out of that pointer gets garbage — measured, before the generator refused
these shapes.

So `tallow build --emit=header` now **refuses** an `@export` whose signature uses
a struct or `T?`, with that reason, instead of writing a header that promises a
layout the library does not produce. `Module::codegen_gaps` is the list; closing
it means teaching codegen the `#[repr(C)]` layout, at which point the refusal
comes out and the example can grow those cases.

## What the host must always do

1. Resolve `tallow_abi_version()` and refuse unless the major matches.
2. Treat a returned pointer as owned per its symbol's documentation — a `String`
   is borrowed, and a host must not free it.
3. Never dereference a handle.

`crates/tallow-abi/README.md` carries the full rules; `docs/rust-tallow-interop.md`
explains why `libtallow_runtime.a` is not the seam for any of this.
