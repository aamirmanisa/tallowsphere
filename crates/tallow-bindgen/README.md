# tallow-bindgen

Generate Rust (`.rs`) and C (`.h`) bindings for a Tallow library from its `.tl`
public declarations. This is the library behind `tallow build --emit=header`;
`tallow-emit-header` is the standalone binary for the same job.

## Usage

```console
$ tallow build mylib.tl --emit=header --out-dir bindings/
header: bindings/shop.rs and bindings/shop.h
```

The C symbol is EXACTLY the `@export` string — `@export(name: "tallow_shop_price")`
gives `tallow_shop_price`, and a bare `@export` uses the `.tl` function name.
There is no `tallow_<module>_<fn>` mangling: a plain `pub fn` without `@export`
exports nothing at all.

The generated Rust file carries `#[link(name = "tallow_<module>")]`, where
`<module>` comes from the `module` header in the `.tl` file — while
`--emit=cdylib` names the library after the SOURCE FILE STEM
(`libtallow_<stem>.so`). Keep the module name and the file stem the same, or the
link name will not match the built library.

## What can cross

| `.tl` | C | Rust |
|---|---|---|
| `i64`, `i32`, `f64` | `int64_t`, `int32_t`, `double` | `i64`, `i32`, `f64` |
| `bool` | `uint8_t` | `u8` |
| `String` | `const char *` (UTF-8, NUL-terminated) | `*const c_char` |
| `Bytes` | `tallow_buf` | `TallowBuf` |
| struct of the above, **returned** | `tallow_<name>` by value | `#[repr(C)] struct` |
| struct of the above, **as a parameter** | — | refused (not implemented) |
| `T?` | — | refused (not implemented) |
| `@handle` struct | `typedef tallow_handle tallow_<name>` | `Handle` |

A struct is always passed and returned **by value as a C struct**, never as a
pointer the caller must free.

## What is refused, and why

The generator exits non-zero and writes **nothing** when any declaration names:

- `@legal` — the audit obligation is discharged by the Tallow runtime, which does
  not own the other side of a C boundary.
- `private` / `secret` — crossing the boundary exports the value and drops the
  compiler's proof that it was never logged or serialized. The qualifier lives
  on a **type alias or field** (`type SecretStr = private String`), not on a
  parameter spelling; `fn f(x: private String)` does not parse.
- a type outside the table above — maps, arrays, closures, sum types.

A refusal names each offending declaration and its reason, so the fix is visible
at build time rather than as undefined behaviour at run time.

## Verification

`tests/e2e_link.rs` renders both artifacts, compiles a C implementation of them
with `cc -Wall -Werror` against the emitted header, `dlopen`s the result and
asserts every field. A field-order or width mistake fails there as a wrong value.

## Related

- [tallow-abi](https://crates.io/crates/tallow-abi) — stable C ABI contract for Tallow-produced libraries
- [tallow-rt-core](https://crates.io/crates/tallow-rt-core) — minimal pure-`libc` runtime archive for compiled `.tl` programs
- [tallowsphere](https://github.com/aamirmanisa/tallowsphere) — Tallow compiler & engine (`v1.8.0`)
- [Tallow-Language](https://github.com/aamirmanisa/Tallow-Language) — language specification & conformance suite

License: MIT.
