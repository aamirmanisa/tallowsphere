//! Minimal pure-std/libc runtime archive for compiled Tallow programs.
//!
//! This crate isolates the core runtime ABI symbols that ordinary CLI and
//! compute `.tl` binaries need (`tallow_last_error`, `tallow_free_string`,
//! `tallow_print_optional`, `tallow_no_match`, `tallow_str_parse_i64`,
//! `tallow_math_gcd`, `tallow_math_lcm`) without pulling in the compiler
//! frontend, `tokio`, `wreq`/BoringSSL, `rusqlite`, `blst`, or `regex`.
//!
//! Phase 0 foundation: built as a standalone `staticlib` (`libtallow_rt_core.a`)
//! alongside the legacy `libtallow.a` so link size and ABI parity can be
//! verified before switching `src/codegen.rs` over to demand-linked archives.

use std::ffi::{CStr, CString, c_int};
use std::os::raw::c_char;

thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<CString>> = const { std::cell::RefCell::new(None) };
}

/// Store an error message for retrieval via [`tallow_last_error`].
pub fn set_last_error(msg: String) {
    LAST_ERROR.with(|e| {
        *e.borrow_mut() = CString::new(msg).ok();
    });
}

/// Convert a C string pointer to `&str`. Returns `None` if null or invalid UTF-8.
///
/// # Safety
/// The caller must ensure `ptr` points to a valid null-terminated C string
/// (or is null, in which case `None` is returned).
pub unsafe fn cstr_to_str<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(ptr).to_str().ok() }
}

/// Allocate a C string on the heap. Caller must free with [`tallow_free_string`].
pub fn string_to_cstr(s: &str) -> *mut c_char {
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// Retrieve the last error message. Returns null if no error is recorded.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_last_error() -> *const c_char {
    LAST_ERROR.with(|e| match &*e.borrow() {
        Some(cstr) => cstr.as_ptr(),
        None => std::ptr::null(),
    })
}

/// Free a string previously returned by a runtime function. Safe to call with null.
///
/// # Safety
/// `ptr` must be null or previously returned by `CString::into_raw` from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tallow_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            drop(CString::from_raw(ptr));
        }
    }
}

/// Boxed optional layout matching the native code generator (`kind`: 0 int, 1 string, 2 float, 3 bool).
#[repr(C)]
pub struct OptionalBox {
    pub kind: i64,
    pub payload: i64,
}

/// Print an [`OptionalBox`] matching the interpreter's formatting.
///
/// # Safety
/// `boxed` must be null or point to a valid `OptionalBox` (and if `kind == 1` and
/// `payload != 0`, `payload` must point to a valid NUL-terminated C string).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tallow_print_optional(boxed: *const OptionalBox) {
    unsafe {
        if boxed.is_null() {
            libc::printf(b"nil\0".as_ptr() as *const libc::c_char);
            return;
        }
        let b = &*boxed;
        match b.kind {
            3 => {
                let text: &[u8] = if b.payload != 0 {
                    b"true\0"
                } else {
                    b"false\0"
                };
                libc::printf(text.as_ptr() as *const libc::c_char);
            }
            2 => {
                let f = f64::from_bits(b.payload as u64);
                libc::printf(b"%g\0".as_ptr() as *const libc::c_char, f);
            }
            1 => {
                if b.payload == 0 {
                    libc::printf(b"nil\0".as_ptr() as *const libc::c_char);
                } else {
                    libc::printf(
                        b"%s\0".as_ptr() as *const libc::c_char,
                        b.payload as *const libc::c_char,
                    );
                }
            }
            _ => {
                libc::printf(b"%lld\0".as_ptr() as *const libc::c_char, b.payload);
            }
        }
    }
}

/// Abort the process, reporting a non-exhaustive `match`.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_no_match(line: c_int, col: c_int) -> ! {
    if line > 0 {
        eprintln!("runtime error: non-exhaustive match (at {line}:{col})");
    } else {
        eprintln!("runtime error: non-exhaustive match");
    }
    std::process::exit(1)
}

/// Result of [`tallow_str_parse_i64`]: valid `i64`.
pub const PARSE_OK: i32 = 0;
/// Result of [`tallow_str_parse_i64`]: not a number.
pub const PARSE_NOT_A_NUMBER: i32 = 1;
/// Result of [`tallow_str_parse_i64`]: parses as `f64` (cannot be carried as `i64`).
pub const PARSE_FLOAT: i32 = 2;

/// `String.parse()` on the native plane.
///
/// # Safety
/// `s` must be null or a NUL-terminated string, and `out` must point to a writable `i64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tallow_str_parse_i64(s: *const c_char, out: *mut i64) -> i32 {
    let Some(text) = (unsafe { cstr_to_str(s) }) else {
        return PARSE_NOT_A_NUMBER;
    };
    if let Ok(n) = text.parse::<i64>() {
        if !out.is_null() {
            unsafe { *out = n };
        }
        return PARSE_OK;
    }
    if text.parse::<f64>().is_ok() {
        PARSE_FLOAT
    } else {
        PARSE_NOT_A_NUMBER
    }
}

fn gcd_i64(a: i64, b: i64) -> Result<i64, String> {
    let (mut x, mut y) = (a.unsigned_abs(), b.unsigned_abs());
    while y != 0 {
        let r = x % y;
        x = y;
        y = r;
    }
    i64::try_from(x).map_err(|_| format!("math.gcd({a}, {b}): result overflows i64"))
}

fn lcm_i64(a: i64, b: i64) -> Result<i64, String> {
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let g = u128::from(gcd_i64(a, b)? as u64);
    let p = (u128::from(a.unsigned_abs()) / g) * u128::from(b.unsigned_abs());
    i64::try_from(p).map_err(|_| format!("math.lcm({a}, {b}): result overflows i64"))
}

fn write_i64_result(r: Result<i64, String>, out: *mut i64) -> i32 {
    match r {
        Ok(v) => {
            if !out.is_null() {
                unsafe { *out = v };
            }
            0
        }
        Err(e) => {
            set_last_error(e);
            1
        }
    }
}

/// `math.gcd(a, b)`.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_math_gcd(a: i64, b: i64, out: *mut i64) -> i32 {
    write_i64_result(gcd_i64(a, b), out)
}

/// `math.lcm(a, b)`.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_math_lcm(a: i64, b: i64, out: *mut i64) -> i32 {
    write_i64_result(lcm_i64(a, b), out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_i64_and_float_classification() {
        let mut out: i64 = -1;
        let ok = CString::new("42").unwrap();
        assert_eq!(unsafe { tallow_str_parse_i64(ok.as_ptr(), &mut out) }, PARSE_OK);
        assert_eq!(out, 42);

        let flt = CString::new("3.14").unwrap();
        assert_eq!(unsafe { tallow_str_parse_i64(flt.as_ptr(), &mut out) }, PARSE_FLOAT);

        let bad = CString::new("abc").unwrap();
        assert_eq!(unsafe { tallow_str_parse_i64(bad.as_ptr(), &mut out) }, PARSE_NOT_A_NUMBER);
    }

    #[test]
    fn gcd_and_lcm_overflow_safety() {
        let mut out: i64 = 0;
        assert_eq!(tallow_math_gcd(48, 18, &mut out), 0);
        assert_eq!(out, 6);
        assert_eq!(tallow_math_lcm(12, 18, &mut out), 0);
        assert_eq!(out, 36);
        assert_eq!(tallow_math_gcd(i64::MIN, 0, &mut out), 1);
        assert!(!tallow_last_error().is_null());
    }
}
