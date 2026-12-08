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
| a struct, **returned** | `tallow_<name>` by value | works |
| a struct, **as a parameter** | `tallow_<name>` by value | **not yet** |
| `T?` | `tallow_option`, 16 bytes | **not yet** |

**Structs returned by value now work, and the two conventions differ.** A C
caller returns an aggregate over two eightbytes (16 bytes) through a hidden
`sret` pointer, and one that fits in registers. The compiler decides from the
actual field types — the ones the header prints, `uint8_t` for `bool`, not the
internal `i1` — so both sides agree. Three shapes are pinned by tests:
`{i64,bool,f64}` (24 bytes, sret), `{String,i64}` (16 bytes, registers) and a
single-field struct.

**A struct PARAMETER is refused by name.** Handing a by-value aggregate back
into the runtime's pointer representation is not implemented, and leaving it
unrefused produced a segfault rather than a wrong value: the exported function
took `tallow_point p` while the thunk dereferenced it as a `ptr`.

`T?` is also refused: the runtime's optional is a nullable box, and its mapping
onto the 16-byte `tallow_option` was reverted with the rest of a change that was
only verified against one shape. `Module::codegen_gaps` is the list; each entry
comes out only when a C caller proves it.

## What the host must always do

1. Resolve `tallow_abi_version()` and refuse unless the major matches.
2. Treat a returned pointer as owned per its symbol's documentation — a `String`
   is borrowed, and a host must not free it.
3. Never dereference a handle.

`crates/tallow-abi/README.md` carries the full rules; `docs/rust-tallow-interop.md`
explains why `libtallow_runtime.a` is not the seam for any of this.
