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
    i64::try_from(x).map_err(|_| "math.gcd: result overflows i64".to_string())
}

fn lcm_i64(a: i64, b: i64) -> Result<i64, String> {
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let g = u128::from(gcd_i64(a, b)? as u64);
    let p = (u128::from(a.unsigned_abs()) / g) * u128::from(b.unsigned_abs());
    i64::try_from(p).map_err(|_| "math.lcm: result overflows i64".to_string())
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

/// Allocate a native tallow array buffer `[count: i64][elem0: i64]…`.
fn native_array(items: Vec<i64>) -> *mut std::ffi::c_void {
    let mut slots: Vec<i64> = Vec::with_capacity(items.len() + 1);
    slots.push(items.len() as i64);
    slots.extend(items);
    let boxed: Box<[i64]> = slots.into_boxed_slice();
    Box::into_raw(boxed) as *mut std::ffi::c_void
}

/// `env.args()` -> native array of the program arguments (`argv[1..]`).
#[unsafe(no_mangle)]
pub extern "C" fn tallow_env_args() -> *mut std::ffi::c_void {
    let slots: Vec<i64> = std::env::args()
        .skip(1)
        .map(|a| string_to_cstr(&a) as i64)
        .collect();
    native_array(slots)
}

/// `env.exe_path()` -> path of the running executable, or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_env_exe_path() -> *mut c_char {
    match std::env::current_exe() {
        Ok(p) => string_to_cstr(&p.to_string_lossy()),
        Err(e) => {
            set_last_error(e.to_string());
            std::ptr::null_mut()
        }
    }
}

/// Value tags written into a native map's trailing tags array.
const TAG_INT: i64 = 0;
const TAG_STR: i64 = 1;
const TAG_FLOAT: i64 = 2;
const TAG_BOOL: i64 = 3;
const TAG_NIL: i64 = 4;
const TAG_MAP: i64 = 5;
const TAG_ARRAY: i64 = 6;

/// Element-kind codes for native arrays (`[count][e0]…`).
const ELEM_INT: i32 = 0;
const ELEM_STR: i32 = 1;
const ELEM_FLOAT: i32 = 2;
const ELEM_BOOL: i32 = 3;

fn display_to_cstring(s: String) -> *mut c_char {
    let clean = if s.contains('\0') {
        s.replace('\0', "")
    } else {
        s
    };
    CString::new(clean)
        .map(|c| c.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn read_word(buf: *const i64, idx: usize) -> i64 {
    unsafe { *buf.add(idx) }
}

unsafe fn read_cstr(payload: i64) -> String {
    if payload == 0 {
        return String::new();
    }
    unsafe { CStr::from_ptr(payload as *const c_char) }
        .to_string_lossy()
        .into_owned()
}

unsafe fn render_tagged(tag: i64, payload: i64, keys_are_strings: i32) -> String {
    match tag {
        TAG_INT => payload.to_string(),
        TAG_STR => format!("\"{}\"", unsafe { read_cstr(payload) }),
        TAG_FLOAT => format!("{}", f64::from_bits(payload as u64)),
        TAG_BOOL => if payload != 0 { "true" } else { "false" }.to_string(),
        TAG_NIL => "nil".to_string(),
        TAG_MAP => unsafe { render_map(payload as *const i64, keys_are_strings) },
        TAG_ARRAY => unsafe { render_array(payload as *const i64, ELEM_INT) },
        _ => format!("<tag:{tag}>"),
    }
}

unsafe fn render_map(buf: *const i64, keys_are_strings: i32) -> String {
    if buf.is_null() {
        return "nil".to_string();
    }
    let count = unsafe { read_word(buf, 0) }.max(0) as usize;
    let mut parts: Vec<String> = Vec::with_capacity(count);
    for i in 0..count {
        let k = unsafe { read_word(buf, 1 + 2 * i) };
        let v = unsafe { read_word(buf, 2 + 2 * i) };
        let tag = unsafe { read_word(buf, 1 + 2 * count + i) };
        let key = if keys_are_strings != 0 {
            format!("\"{}\"", unsafe { read_cstr(k) })
        } else {
            k.to_string()
        };
        let val = unsafe { render_tagged(tag, v, keys_are_strings) };
        parts.push(format!("{key}: {val}"));
    }
    format!("{{{}}}", parts.join(", "))
}

unsafe fn render_array(buf: *const i64, elem_kind: i32) -> String {
    if buf.is_null() {
        return "nil".to_string();
    }
    let count = unsafe { read_word(buf, 0) }.max(0) as usize;
    let mut parts: Vec<String> = Vec::with_capacity(count);
    for i in 0..count {
        let e = unsafe { read_word(buf, 1 + i) };
        parts.push(match elem_kind {
            ELEM_STR => format!("\"{}\"", unsafe { read_cstr(e) }),
            ELEM_FLOAT => format!("{}", f64::from_bits(e as u64)),
            ELEM_BOOL => if e != 0 { "true" } else { "false" }.to_string(),
            _ => e.to_string(),
        });
    }
    format!("[{}]", parts.join(", "))
}

/// `print(<map>)` -> the interpreter's `{…}` text.
///
/// # Safety
/// `buf` must be null or a valid native tagged map buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tallow_display_map(buf: *const i64, keys_are_strings: i32) -> *mut c_char {
    display_to_cstring(unsafe { render_map(buf, keys_are_strings) })
}

/// `print(<array>)` -> the interpreter's `[…]` text.
///
/// # Safety
/// `buf` must be null or a valid native array buffer matching `elem_kind`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tallow_display_array(buf: *const i64, elem_kind: i32) -> *mut c_char {
    display_to_cstring(unsafe { render_array(buf, elem_kind) })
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
        assert_eq!(
            unsafe { cstr_to_str(tallow_last_error()) },
            Some("math.gcd: result overflows i64")
        );
        assert_eq!(out, 36);

        // Case 62 requires the same diagnostic on both execution planes.
        assert_eq!(tallow_math_lcm(i64::MAX, i64::MAX - 1, &mut out), 1);
        assert_eq!(
            unsafe { cstr_to_str(tallow_last_error()) },
            Some("math.lcm: result overflows i64")
        );
        assert_eq!(out, 36);
        assert_eq!(tallow_math_lcm(i64::MIN, 0, &mut out), 0);
        assert_eq!(out, 0);
    }

    #[test]
    fn env_args_and_exe_path_work() {
        let arr = tallow_env_args();
        assert!(!arr.is_null());
        let exe = tallow_env_exe_path();
        assert!(!exe.is_null());
        unsafe { tallow_free_string(exe) };
    }

    #[test]
    fn display_array_and_map_render() {
        let arr_buf = [3_i64, 1, 2, 3];
        let s = unsafe { tallow_display_array(arr_buf.as_ptr(), ELEM_INT) };
        assert_eq!(unsafe { cstr_to_str(s) }, Some("[1, 2, 3]"));
        unsafe { tallow_free_string(s) };

        let k = CString::new("a").unwrap();
        let map_buf = [1_i64, k.as_ptr() as i64, 7, TAG_INT];
        let m = unsafe { tallow_display_map(map_buf.as_ptr(), 1) };
        assert_eq!(unsafe { cstr_to_str(m) }, Some("{\"a\": 7}"));
        unsafe { tallow_free_string(m) };
    }
}
