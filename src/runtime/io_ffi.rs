//! Runtime FFI: standard input (`io.*`) for compiled programs.
//!
//! The reading, the text check and the messages are the interpreter's own
//! (`src/stdlib/io.rs`). These entry points only hand the result over in the
//! compiled layout.

use std::ffi::c_void;
use std::os::raw::c_char;

use super::browser::native_array;
use super::{set_last_error, string_to_cstr};

/// `io.read_stdin_lines()` -> native array of the input's lines, or null with
/// `tallow_last_error` set when it cannot be read or is not text.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_io_read_stdin_lines() -> *mut c_void {
    match crate::stdlib::io::read_stdin_text() {
        Ok(text) => native_array(text.lines().map(|line| string_to_cstr(line) as i64).collect()),
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        }
    }
}

/// `io.read_stdin()` -> the whole input, or null with `tallow_last_error` set
/// when it cannot be read or is not text.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_io_read_stdin() -> *mut c_char {
    match crate::stdlib::io::read_stdin_text() {
        Ok(text) => string_to_cstr(&text),
        Err(e) => {
            set_last_error(e);
            std::ptr::null_mut()
        }
    }
}
