// tallow.ffi — host-declared dynamic libraries (Tallow -> Rust / C)
//
// A Rust `cdylib` (or any C-ABI shared library) is listed in the manifest
// named by the host-captured `TALLOW_FFI_MANIFEST` TOML file; a script calls
// the declared symbols by (library, function) name. The script cannot name a
// path: the manifest is captured at process start, before any script code
// runs (the same rule as the PKCS#11 module path).
//
// Manifest:
//   [[lib]]
//   name = "mylib"
//   path = "/abs/path/libtallow_mylib.so"
//   [[lib.fn]]
//   name = "add"
//   sig = "i64,i64->i64"     # args: i64 | str, return: i64 | str | void
//
// Signatures are limited to i64, str and void; at most 8 arguments.

/// Is `name` declared for library `lib` in the manifest?
native fn has(lib: String, name: String) -> Bool

/// Call a symbol declared to return i64. Each argument is coerced to i64.
native fn call_i64(lib: String, name: String, a0: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64, a6: i64, a7: i64) -> i64

/// Call a symbol declared `str->str`; the returned C string is copied into a
/// Tallow String.
native fn call_str(lib: String, name: String, arg: String) -> String
