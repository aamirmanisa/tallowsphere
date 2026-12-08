//! `tallow build --emit=header` — the stable C ABI's binding surface.
//!
//! This is the compiler-side door onto the `tallow-bindgen` crate. The rules
//! (which types may cross, and why `private`/`secret`/`@legal` may not) live in
//! that crate and are not restated here: see
//! `crates/tallow-bindgen/src/lib.rs`.
//!
//! The output is two files beside the source (or in `--out-dir`):
//!
//! * `<module>.rs` — `#[repr(C)]` mirrors of the exported structs and an
//!   `extern "C"` block carrying `#[link(name = "tallow_<module>")]`.
//! * `<module>.h` — the C header, including `tallow/tallow_abi.h`.
//!
//! A refused declaration aborts the whole file: no partial bindings are ever
//! written, because a header that omits a field is worse than no header.

pub use tallow_bindgen::{camel, parse_module, render_c, render_rust, snake, Func, Module, Param, Struct, Ty};
