//! Runs the copy of `tallowx.tl` that `build.rs` compiled ahead of time.

use std::process::ExitCode;

// Force the engine crate into the link: the compiled program calls its
// `extern "C"` runtime, which nothing in this file names.
use tallow as _;

#[link(name = "tallowx_native", kind = "static")]
unsafe extern "C" {
    /// The entry the Tallow compiler emits for `fn main`. It reads the process
    /// arguments itself.
    fn __tallow_entry() -> i32;
}

/// Run the command in this process's arguments and return its exit status. The
/// program ends with `process.exit`, so this usually does not return.
pub fn run() -> ExitCode {
    // SAFETY: the symbol has this signature by construction (src/codegen.rs),
    // is called once, and uses only the runtime linked into this binary.
    let status = unsafe { __tallow_entry() };
    ExitCode::from(u8::try_from(status).unwrap_or(1))
}
