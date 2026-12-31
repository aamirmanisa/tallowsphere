//! Standard library: `tallow.io` — standard input/output streams.
//!
//! Cross-platform standard input. A Tallow program used to reach standard input
//! only through `fs.read_lines("/dev/stdin")`, which is a Unix path and fails
//! on Windows (issue #102). `io.read_stdin_lines()` reads the process's own
//! standard input instead of opening a device path, so it works on every
//! platform and on both engines.
//!
//! Splitting matches `fs.read_lines` on both engines: a final newline does not
//! produce a trailing empty element and CRLF is handled (`str::lines()`).

use super::StdlibResult;
use crate::interp::Value;

/// Dispatch a `tallow.io.*` function call.
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "read_stdin_lines" => Some(read_stdin_lines(&args)),
        _ => None,
    }
}

/// `io.read_stdin_lines() -> []String`
///
/// Reads all of standard input to EOF and returns its lines. Takes no
/// arguments. A read error is a loud runtime error, never an empty array —
/// same rule as `fs.read_lines`.
fn read_stdin_lines(args: &[Value]) -> StdlibResult {
    if !args.is_empty() {
        return Err(format!(
            "io.read_stdin_lines takes no arguments, got {}",
            args.len()
        ));
    }
    use std::io::Read;
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| format!("io.read_stdin_lines: {e}"))?;
    Ok(Value::Array(
        text.lines().map(|l| Value::String(l.to_string())).collect(),
    ))
}
