//! Standard library: `tallow.math` -- Math utilities.

use super::StdlibResult;
use crate::interp::Value;

/// Extract a numeric value from the first argument, converting Int to f64.
fn extract_number(fn_name: &str, args: &[Value]) -> Result<f64, String> {
    match args.first() {
        Some(Value::Float(f)) => Ok(*f),
        Some(Value::Int(n)) => Ok(*n as f64),
        _ => Err(format!("{fn_name} expects a number argument")),
    }
}

/// Dispatch a `tallow.math.*` function call.
///
/// Functions already implemented inline in interp.rs (sin, cos, sqrt, pow, abs,
/// floor, ceil, min, max, log, pi, e) return None to fall through. Only newly
/// implemented functions are handled here.
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        // Implemented inline in interp.rs — fall through
        "sin" | "cos" | "sqrt" | "pow" | "abs" | "floor" | "ceil" | "min" | "max" | "log"
        | "pi" | "e" => None,

        // Trigonometric
        "tan" => {
            let val = extract_number("math.tan", &args);
            Some(val.map(|v| Value::Float(v.tan())))
        }
        // Inverse trig, cube root — declared in stdlib/math.tl since the surface
        // was first written, but absent from every dispatcher and from the inline
        // set above, so `math.asin(0.5)` died with "undefined function". Added
        // 2026-10-22 as part of the surface audit.
        "asin" => Some(extract_number("math.asin", &args).map(|v| Value::Float(v.asin()))),
        "acos" => Some(extract_number("math.acos", &args).map(|v| Value::Float(v.acos()))),
        "atan" => Some(extract_number("math.atan", &args).map(|v| Value::Float(v.atan()))),
        "atan2" => {
            let y = extract_number("math.atan2", &args);
            let x = match args.get(1) {
                Some(Value::Float(f)) => Ok(*f),
                Some(Value::Int(n)) => Ok(*n as f64),
                _ => Err("math.atan2 expects two numbers".to_string()),
            };
            Some(match (y, x) {
                (Ok(y), Ok(x)) => Ok(Value::Float(y.atan2(x))),
                (Err(e), _) | (_, Err(e)) => Err(e),
            })
        }
        "cbrt" => Some(extract_number("math.cbrt", &args).map(|v| Value::Float(v.cbrt()))),

        // STD-1: declared in stdlib/math.tl and listed in the spec, but answered
        // by no dispatcher on either plane ("undefined function"). The compiled
        // plane lowers the same six (codegen `emit_stdlib_math`), and gcd/lcm
        // share `gcd_i64`/`lcm_i64` below so the two planes cannot drift.
        "exp" => Some(extract_number("math.exp", &args).map(|v| Value::Float(v.exp()))),
        "ln" => Some(extract_number("math.ln", &args).map(|v| Value::Float(v.ln()))),
        "trunc" => Some(extract_number("math.trunc", &args).map(|v| Value::Float(v.trunc()))),
        "clamp" => {
            let num = |i: usize| match args.get(i) {
                Some(Value::Float(f)) => Ok(*f),
                Some(Value::Int(n)) => Ok(*n as f64),
                _ => Err("math.clamp expects three numbers".to_string()),
            };
            Some((|| {
                let (x, lo, hi) = (num(0)?, num(1)?, num(2)?);
                clamp_f64(x, lo, hi).map(Value::Float)
            })())
        }
        "gcd" | "lcm" => {
            let (a, b) = match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => (*a, *b),
                _ => return Some(Err(format!("math.{function} expects two Ints"))),
            };
            let to64 = |n: i128| {
                i64::try_from(n).map_err(|_| format!("math.{function}: argument {n} does not fit in i64"))
            };
            Some((|| {
                let (a, b) = (to64(a)?, to64(b)?);
                let r = if function == "gcd" { gcd_i64(a, b)? } else { lcm_i64(a, b)? };
                Ok(Value::Int(r as i128))
            })())
        }

        // Integer helpers. These are pure .tl in stdlib/math.tl for min_i/max_i/
        // clamp_i, but the file declares them as free functions the runtime must
        // still resolve, so they are answered here rather than left undefined.
        "abs_i" => match args.first() {
            Some(Value::Int(n)) => Some(Ok(Value::Int(n.abs()))),
            _ => Some(Err("math.abs_i expects an Int".into())),
        },
        "min_i" | "max_i" => {
            let (a, b) = match (args.first(), args.get(1)) {
                (Some(Value::Int(a)), Some(Value::Int(b))) => (*a, *b),
                _ => return Some(Err(format!("math.{function} expects two Ints"))),
            };
            Some(Ok(Value::Int(if function == "min_i" { a.min(b) } else { a.max(b) })))
        }
        "clamp_i" => match (args.first(), args.get(1), args.get(2)) {
            (Some(Value::Int(x)), Some(Value::Int(lo)), Some(Value::Int(hi))) => {
                Some(Ok(Value::Int((*x).max(*lo).min(*hi))))
            }
            _ => Some(Err("math.clamp_i expects three Ints".into())),
        },

        // Rounding
        "round" => match args.first() {
            Some(Value::Int(n)) => Some(Ok(Value::Int(*n))),
            Some(Value::Float(f)) => Some(Ok(Value::Int(f.round() as i128))),
            _ => Some(Err("math.round expects a number argument".into())),
        },

        // Logarithms
        "log2" => {
            let val = extract_number("math.log2", &args);
            Some(val.map(|v| Value::Float(v.log2())))
        }
        "log10" => {
            let val = extract_number("math.log10", &args);
            Some(val.map(|v| Value::Float(v.log10())))
        }

        // Constants (no args needed)
        "tau" => Some(Ok(Value::Float(std::f64::consts::TAU))),
        "infinity" => Some(Ok(Value::Float(f64::INFINITY))),
        "nan" => Some(Ok(Value::Float(f64::NAN))),

        _ => None,
    }
}

/// STD-1: `math.clamp` — shared by both planes. `lo > hi` is an error, not a
/// silent pick of one bound (Rust's `f64::clamp` would panic there).
pub fn clamp_f64(x: f64, lo: f64, hi: f64) -> Result<f64, String> {
    if lo > hi {
        return Err("math.clamp: lo is greater than hi".to_string());
    }
    Ok(x.max(lo).min(hi))
}

/// STD-1: `math.gcd` on i64 — shared by both planes (the compiled plane calls
/// it through `tallow_math_gcd`). Always non-negative; `gcd(0, 0) == 0`. The
/// one unrepresentable answer (`2^63`, from `i64::MIN`) is an error.
pub fn gcd_i64(a: i64, b: i64) -> Result<i64, String> {
    let (mut x, mut y) = (a.unsigned_abs(), b.unsigned_abs());
    while y != 0 {
        let t = x % y;
        x = y;
        y = t;
    }
    i64::try_from(x).map_err(|_| "math.gcd: result overflows i64".to_string())
}

/// STD-1: `math.lcm` on i64 — shared by both planes. Non-negative;
/// `lcm(0, n) == 0`; an answer outside i64 is an error, never a wrapped value.
pub fn lcm_i64(a: i64, b: i64) -> Result<i64, String> {
    if a == 0 || b == 0 {
        return Ok(0);
    }
    let g = gcd_i64(a, b)?;
    (a / g)
        .checked_mul(b)
        .and_then(|v| v.checked_abs())
        .ok_or_else(|| "math.lcm: result overflows i64".to_string())
}

#[cfg(test)]
mod std1_tests {
    use super::*;

    #[test]
    fn gcd_lcm_values() {
        assert_eq!(gcd_i64(12, 18), Ok(6));
        assert_eq!(gcd_i64(-12, 18), Ok(6));
        assert_eq!(gcd_i64(0, 0), Ok(0));
        assert_eq!(lcm_i64(4, 6), Ok(12));
        assert_eq!(lcm_i64(-4, 6), Ok(12));
        assert_eq!(lcm_i64(0, 6), Ok(0));
        assert!(gcd_i64(i64::MIN, 0).is_err());
        assert!(lcm_i64(i64::MAX, i64::MAX - 1).is_err());
    }

    #[test]
    fn clamp_values() {
        assert_eq!(clamp_f64(5.5, 0.0, 3.0), Ok(3.0));
        assert_eq!(clamp_f64(-1.0, 0.0, 3.0), Ok(0.0));
        assert_eq!(clamp_f64(1.5, 0.0, 3.0), Ok(1.5));
        assert!(clamp_f64(1.0, 3.0, 0.0).is_err());
    }

    #[test]
    fn dispatch_answers_all_six() {
        for f in ["clamp", "exp", "ln", "trunc", "gcd", "lcm"] {
            let args = match f {
                "clamp" => vec![Value::Float(5.0), Value::Float(0.0), Value::Float(3.0)],
                "gcd" | "lcm" => vec![Value::Int(4), Value::Int(6)],
                _ => vec![Value::Float(1.0)],
            };
            assert!(matches!(dispatch(f, args), Some(Ok(_))), "math.{f} not answered");
        }
    }
}

/// Dispatch a method call on a `tallow.math` object.
pub fn dispatch_method(_object: &Value, _method: &str, _args: Vec<Value>) -> Option<StdlibResult> {
    None
}
