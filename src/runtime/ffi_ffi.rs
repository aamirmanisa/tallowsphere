//! Runtime FFI: `tallow.ffi` — host-declared dynamic libraries.
//!
//! C-ABI shims for the compiled plane (`tallow build`). The compiled program
//! cannot call a Rust `Result` across LLVM; it calls one of these and gets
//! either the value or null + `tallow_last_error`. Both planes go through the
//! same loader and manifest rules in `crate::stdlib::ffi` (path is
//! host-captured by `capture_manifest`, signature must match the manifest).

use std::os::raw::c_char;

use crate::interp::Value;
use crate::stdlib::ffi::{call_i64, call_str, declare_arity, has};

/// `tallow_ffi_has(lib, name) -> i32` (1/0).
#[unsafe(no_mangle)]
pub extern "C" fn tallow_ffi_has(lib: *const c_char, name: *const c_char) -> i32 {
    let (Some(lib), Some(name)) = (
        unsafe { crate::runtime::cstr_to_str(lib) },
        unsafe { crate::runtime::cstr_to_str(name) },
    ) else {
        crate::runtime::set_last_error("ffi.has: null string argument".to_string());
        return 0;
    };
    i32::from(has(lib, name))
}

/// `tallow_ffi_call_i64(lib, name, n, args) -> i64` — `args` is a pointer to
/// `n` i64 slots (`n <= 8`).
#[unsafe(no_mangle)]
pub extern "C" fn tallow_ffi_call_i64(
    lib: *const c_char,
    name: *const c_char,
    n: i32,
    args: *const i64,
) -> i64 {
    let (Some(lib), Some(name)) = (
        unsafe { crate::runtime::cstr_to_str(lib) },
        unsafe { crate::runtime::cstr_to_str(name) },
    ) else {
        crate::runtime::set_last_error("ffi.call_i64: null string argument".to_string());
        return 0;
    };
    if !(0..=8).contains(&n) {
        crate::runtime::set_last_error(format!("ffi.call_i64: {n} arguments (at most 8)"));
        return 0;
    }
    // The compiled plane always passes the eight declared slots; the manifest
    // arity decides how many are real, and a non-zero slot beyond it is an
    // error (same rule as the interpreter's `call_i64`).
    let declared = match declare_arity(lib, name) {
        Ok(d) => d,
        Err(e) => {
            crate::runtime::set_last_error(e);
            return 0;
        }
    };
    if (n as usize) < declared {
        crate::runtime::set_last_error(format!(
            "ffi: {lib}.{name} takes {declared} arg(s), got {n}"
        ));
        return 0;
    }
    let mut vals = Vec::with_capacity(declared);
    for i in 0..n as usize {
        let v = if args.is_null() { 0 } else { unsafe { *args.add(i) } };
        if i >= declared && v != 0 {
            crate::runtime::set_last_error(format!(
                "ffi: {lib}.{name} takes {declared} arg(s); slot {i} is non-zero padding"
            ));
            return 0;
        }
        if i < declared {
            vals.push(Value::Int(v as i128));
        }
    }
    match call_i64(lib, name, &vals) {
        Ok(v) => v,
        Err(e) => {
            crate::runtime::set_last_error(e);
            0
        }
    }
}

/// `tallow_ffi_call_str(lib, name, arg) -> *mut c_char`.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_ffi_call_str(
    lib: *const c_char,
    name: *const c_char,
    arg: *const c_char,
) -> *mut c_char {
    let (Some(lib), Some(name), Some(arg)) = (
        unsafe { crate::runtime::cstr_to_str(lib) },
        unsafe { crate::runtime::cstr_to_str(name) },
        unsafe { crate::runtime::cstr_to_str(arg) },
    ) else {
        crate::runtime::set_last_error("ffi.call_str: null string argument".to_string());
        return std::ptr::null_mut();
    };
    match call_str(lib, name, &Value::String(arg.to_string())) {
        Ok(s) => crate::runtime::string_to_cstr(&s),
        Err(e) => {
            crate::runtime::set_last_error(e);
            std::ptr::null_mut()
        }
    }
}
