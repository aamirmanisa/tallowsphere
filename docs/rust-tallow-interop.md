# The Rust ↔ Tallow seam

There is exactly **one** supported way for Rust code and Tallow code to call each
other, and it is one direction per arrow. This page names it, so that the next
person does not invent a second one.

## Rust → Tallow (a Rust program calling Tallow code)

Three pieces, in this order:

1. **The ABI contract.** `crates/tallow-abi` — `TallowBuf`, `TallowStatus`,
   `TallowOption`, `Handle`, and `tallow_abi_version()`. Read it before writing a
   single `extern "C"` by hand.

   That crate is an **rlib**: it supplies the types and their layout guarantees,
   but the `tallow_abi_version` symbol in a `.so` is emitted by
   `--emit=cdylib` codegen, not linked from this crate. Do not expect to find the
   ABI symbols by linking `tallow-abi` alone.
2. **The generated bindings.** `tallow build mylib.tl --emit=header --out-dir
   bindings/` writes `bindings/<module>.rs` and `bindings/<module>.h` from the
   `.tl` public surface. The `.rs` file carries `#[link(name =
   "tallow_<module>")]`; add it to your crate and call the symbols. Nothing else
   is required.
3. **The library.** `tallow build mylib.tl --emit=cdylib` produces
   `libtallow_<stem>.so` / `libtallow_<stem>.dylib` / `tallow_<stem>.dll`, where
   `<stem>` is the input FILE name (not the `module` header). Point `-L` (or
   `cargo:rustc-link-search`) at the directory holding it.

The generated header only carries declarations whose types are in the ABI's
exportable set. Anything else — `@legal`, a `private`/`secret` qualifier, maps,
closures — is **refused at build time**, by name, and nothing is written.

The qualifier attaches to a **type alias** or a field, not to a parameter
spelling: `type SecretStr = private String` then `fn f(x: SecretStr)` — not
`fn f(x: private String)`, which the parser rejects. Both `--emit=header` and
`--emit=cdylib` refuse it, and the compiler resolves the alias, so a qualified
type cannot reach a shared library by being named obliquely. That is
the property, not a limitation to be worked around: a `.tl` declaration that
needs one of those types to cross the boundary is a declaration that should not
cross it.

## Tallow → Rust (a Tallow program calling Rust code)

Supported through `tallow.ffi`: a Rust `cdylib` (or any C-ABI shared library)
listed in a **host-declared manifest** can be called from `.tl` by
`(library, function)` name. The manifest path comes from `TALLOW_FFI_MANIFEST`,
captured at process start before any script code runs — a script can name a
library, it cannot name a path (the same rule as the PKCS#11 module path).

```toml skip:manifest file, not a program; the ffi_e2e test writes one
# ffi-manifest.toml — the TOML named by TALLOW_FFI_MANIFEST
[[lib]]
name = "mylib"
path = "/abs/path/libtallow_mylib.so"

[[lib.fn]]
name = "add"
sig = "i64,i64->i64"     # args: i64 | str, return: i64 | str | void
```

```tallow skip:needs TALLOW_FFI_MANIFEST and a third-party cdylib; covered by tests/ffi_e2e.rs
ffi.has("mylib", "add")                                   // true
ffi.call_i64("mylib", "add", 40, 2, 0, 0, 0, 0, 0, 0)     // 42 (manifest arity 2)
ffi.call_str("mylib", "shout", "hello")                   // "HELLO"
```

The boundary is the same C ABI as the other direction: i64 scalars and
NUL-terminated strings, at most 8 arguments. A manifest entry with another
signature refuses the whole library by name; an undeclared library or symbol
refuses at the call; a non-zero slot past the declared arity refuses. The
runtime side (`src/stdlib/ffi.rs`) is shared by both planes, so `tallow run`
and `tallow build` enforce the same manifest rules.

What is still **not** a seam: linking `libtallow_runtime.a` into a foreign
program (see below). The manifest is for calling *out*, not for exposing the
compiler's own runtime.

## The runtime archive is NOT the seam

`libtallow_runtime.a` (the `staticlib` built by the root crate) is the **link
target of the compiler's own emitted code**: `src/codegen.rs` links it into every
native Tallow program, and the ~318 `tallow_*` symbols under `src/runtime/` are
its ABI to that generated code. Names, signatures and ownership of those symbols
are an **internal contract between the compiler and its own output**; they are
not versioned, not documented here per symbol, and change whenever a lowering
changes.

Do **not** link `libtallow_runtime.a` into a Rust program to call Tallow stdlib
functions. Use the generated bindings and `--emit=cdylib` surface instead. If a
function is missing there, the fix is to declare it in `.tl` with ABI-exportable
types, not to reach into the runtime archive.

Build it as:

```console
$ cargo build --release --lib      # NOT --bin: --bin does not refresh libtallow.a
```

A `--bin`-only build leaves the archive from the previous build in place while
the binary's mtime looks current — the stale-archive trap. Any measurement of the
runtime archive must follow `--lib`.

## What is versioned

| Surface | Versioned by | Compatible change |
|---|---|---|
| `tallow-abi` types + status codes | `tallow_abi_version()` | New status code, new release symbol → minor. Field reorder/retype → major. |
| Generated headers | The ABI version they are generated against | Regenerate; a header generated against a different major is not usable. |
| `tallow_*` symbols in `src/runtime/` | Nothing | They may change per commit. Internal only. |

## C hosts

Same seam, without Rust: include `crates/tallow-abi/include/tallow/tallow_abi.h`
plus the generated `tallow_<module>.h`, link `libtallow_<stem>.so` (stem = file name).
