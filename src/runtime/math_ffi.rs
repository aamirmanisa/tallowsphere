//! Runtime FFI: `math.gcd` / `math.lcm` for compiled programs (STD-1).
//!
//! Both planes call the same Rust functions (`crate::stdlib::math::gcd_i64` /
//! `lcm_i64`), so a result or an overflow refusal cannot differ between the
//! interpreter and the native binary. The C ABI returns a status: `0` with the
//! answer in `*out`, or `1` with the reason in `tallow_last_error`, which the
//! emitted code turns into a fatal runtime error (exit 1) — never a wrapped
//! value.

use super::set_last_error;

fn write_result(r: Result<i64, String>, out: *mut i64) -> i32 {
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
    write_result(crate::stdlib::math::gcd_i64(a, b), out)
}

/// `math.lcm(a, b)`.
#[unsafe(no_mangle)]
pub extern "C" fn tallow_math_lcm(a: i64, b: i64, out: *mut i64) -> i32 {
    write_result(crate::stdlib::math::lcm_i64(a, b), out)
}
