//! Standard library: `tallow.decimal` — fixed-point decimal arithmetic for finance.
//!
//! Provides exact decimal arithmetic with user-configurable precision.
//! Avoids floating-point imprecision essential for financial calculations.
//!
//! # API
//! - `Decimal.new(value, scale?)` — create from a string with scale (default 10)
//! - `decimal.add(other)` — exact addition
//! - `decimal.sub(other)` — exact subtraction
//! - `decimal.mul(other)` — exact multiplication; the scales add up
//! - `decimal.div(other)` — division, half-even at 6 digits past the larger scale
//! - `decimal.round(places)` — round half-even to N decimal places
//! - `decimal.to_string()` — formatted output
//! - `decimal.cmp(other)` — comparison (-1, 0, 1)
//!
//! All arithmetic is `tallow_money::Dec128`: operands are read exactly, a result
//! is rounded half-even once, and overflow, malformed text or a scale outside
//! 0 to 38 is an error.

use super::StdlibResult;
use crate::interp::{type_name, Value};
use tallow_money::{Dec128, MoneyError, MAX_SCALE};

/// Digits after the point when a caller does not pass a scale.
const DEFAULT_SCALE: u8 = 10;

fn to_value(d: Dec128) -> Value {
    Value::Struct {
        name: "Decimal".into(),
        fields: vec![
            ("value".into(), Value::Int(d.value)),
            ("scale".into(), Value::Int(i128::from(d.scale))),
            ("formatted".into(), Value::String(d.format_fixed())),
        ],
    }
}

fn dec_scale(scale: i128) -> Result<u8, String> {
    u8::try_from(scale)
        .ok()
        .filter(|s| *s <= MAX_SCALE)
        .ok_or_else(|| format!("Decimal: scale {scale} is outside 0 to {MAX_SCALE}"))
}

/// Scale of an exact product. Its digits are the sum of both operands' digits.
fn product_scale(a: u8, b: u8) -> Result<u8, String> {
    let digits = u32::from(a) + u32::from(b);
    u8::try_from(digits)
        .ok()
        .filter(|s| *s <= MAX_SCALE)
        .ok_or_else(|| {
            format!("Decimal: a product of scales {a} and {b} needs {digits} digits, the maximum is {MAX_SCALE}")
        })
}

fn money_err(e: MoneyError) -> String {
    format!("Decimal: {e}")
}

// Financial-specific constants and helpers
fn decimal_from_value(val: &Value) -> Result<Dec128, String> {
    match val {
        Value::String(s) => Dec128::parse_with_scale(s, DEFAULT_SCALE).map_err(money_err),
        Value::Int(i) => Ok(Dec128 { value: *i, scale: 0 }),
        Value::Float(f) => {
            Dec128::parse_with_scale(&format!("{f:.10}"), DEFAULT_SCALE).map_err(money_err)
        }
        Value::Struct { name, fields } if name == "Decimal" => {
            let value = get_i128(fields, "value")?;
            let scale = dec_scale(get_i128(fields, "scale")?)?;
            Ok(Dec128 { value, scale })
        }
        _ => Err(format!("Expected Decimal, Int, Float, or String, got {}", type_name(val))),
    }
}

fn get_i128(fields: &[(String, Value)], name: &str) -> Result<i128, String> {
    fields.iter().find(|(n,_)| n == name)
        .and_then(|(_, v)| if let Value::Int(i) = v { Some(*i) } else { None })
        .ok_or_else(|| format!("Decimal: missing field '{}'", name))
}

// ── Dispatch ──

pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "new" => Some(dec_new(args)),
        // ── Contract parity with stdlib/decimal.tl (2026-08-27) ──
        // The .tl declarations expose flat string functions
        // (decimal_add(a,b,scale) -> String, etc.). Implement them here so
        // code written against the documented API dispatches for real.
        "decimal_add" => Some(dec_flat_binop(args, FlatOp::Add)),
        "decimal_sub" => Some(dec_flat_binop(args, FlatOp::Sub)),
        "decimal_mul" => Some(dec_flat_binop(args, FlatOp::Mul)),
        "decimal_div" => Some(dec_flat_div(args)),
        "decimal_round" => Some(dec_flat_round(args)),
        "decimal_cmp" => Some(dec_flat_cmp(args)),
        _ => None,
    }
}

// ── Flat API helpers (match stdlib/decimal.tl) ──────────────────────────────

#[derive(Clone, Copy)]
enum FlatOp {
    Add,
    Sub,
    Mul,
}

/// The `(a, b, scale)` arguments of a flat function. Operands are read exactly:
/// cutting them to `scale` first would lose digits before the maths, and would
/// turn a divisor such as 0.005 into zero.
fn flat_operands(args: &[Value]) -> Result<(Dec128, Dec128, u8), String> {
    let a = Dec128::parse(expect_str(args, 0, "a")?).map_err(money_err)?;
    let b = Dec128::parse(expect_str(args, 1, "b")?).map_err(money_err)?;
    Ok((a, b, scale_arg(args, 2, DEFAULT_SCALE)?))
}

/// Sum and difference have `scale` digits. A product has `2 * scale`, so it is
/// exact whenever neither operand has more than `scale` digits.
fn dec_flat_binop(args: Vec<Value>, op: FlatOp) -> StdlibResult {
    let (a, b, scale) = flat_operands(&args)?;
    let result = match op {
        FlatOp::Add => a.add(b).and_then(|d| d.rescale(scale)),
        FlatOp::Sub => a.sub(b).and_then(|d| d.rescale(scale)),
        FlatOp::Mul => a.mul_round(b, product_scale(scale, scale)?),
    };
    result.map(|d| Value::String(d.format_fixed())).map_err(money_err)
}

/// Quotient rounded half-even to `scale` digits.
fn dec_flat_div(args: Vec<Value>) -> StdlibResult {
    let (dividend, divisor, scale) = flat_operands(&args)?;
    let quotient = dividend.div_round(divisor, scale).map_err(money_err)?;
    Ok(Value::String(quotient.format_fixed()))
}

/// `value` rounded half-even to `new_scale` digits. `scale` describes the input
/// and is only checked: rounding to it first would round twice.
fn dec_flat_round(args: Vec<Value>) -> StdlibResult {
    let value = expect_str(&args, 0, "value")?;
    scale_arg(&args, 1, DEFAULT_SCALE)?;
    let new_scale = scale_arg(&args, 2, 2)?;
    let rounded = Dec128::parse_with_scale(value, new_scale).map_err(money_err)?;
    Ok(Value::String(rounded.format_fixed()))
}

/// Compares the exact values. `scale` is only checked.
fn dec_flat_cmp(args: Vec<Value>) -> StdlibResult {
    let (a, b, _) = flat_operands(&args)?;
    Ok(Value::Int(a.cmp_exact(b) as i128))
}

pub fn dispatch_method(object: &Value, method: &str, args: Vec<Value>) -> Option<StdlibResult> {
    let dec = match decimal_from_value(object) {
        Ok(d) => d,
        Err(_) => return None,
    };
    match method {
        "add" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(dec.add(other).map(to_value).map_err(money_err))
        }
        "sub" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(dec.sub(other).map(to_value).map_err(money_err))
        }
        "mul" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(
                product_scale(dec.scale, other.scale)
                    .and_then(|s| dec.mul_round(other, s).map_err(money_err))
                    .map(to_value),
            )
        }
        "div" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            // Six digits past the larger scale.
            let target = i128::from(dec.scale.max(other.scale)) + 6;
            Some(
                dec_scale(target)
                    .and_then(|s| dec.div_round(other, s).map_err(money_err))
                    .map(to_value),
            )
        }
        "round" => {
            // Half-even at `places`; the result keeps the receiver's scale.
            Some(scale_arg(&args, 0, 2).and_then(|places| {
                if places >= dec.scale {
                    return Ok(to_value(dec));
                }
                dec.rescale(places)
                    .and_then(|d| d.rescale(dec.scale))
                    .map(to_value)
                    .map_err(money_err)
            }))
        }
        "cmp" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(Ok(Value::Int(dec.cmp_exact(other) as i128)))
        }
        "to_string" => Some(Ok(Value::String(dec.format_fixed()))),
        "to_float" => Some(Ok(Value::Float((dec.value as f64) / 10f64.powi(i32::from(dec.scale))))),
        _ => None,
    }
}

pub fn is_known_function(function: &str) -> bool {
    matches!(
        function,
        "new" | "decimal_add" | "decimal_sub" | "decimal_mul" | "decimal_div" | "decimal_round"
            | "decimal_cmp"
    )
}

fn dec_new(args: Vec<Value>) -> StdlibResult {
    let value_str = expect_str(&args, 0, "value")?;
    let scale = scale_arg(&args, 1, DEFAULT_SCALE)?;
    Dec128::parse_with_scale(value_str, scale).map(to_value).map_err(money_err)
}

fn expect_str<'a>(args: &'a [Value], index: usize, name: &str) -> Result<&'a str, String> {
    match args.get(index) {
        Some(Value::String(s)) => Ok(s),
        Some(o) => Err(format!("Expected String {name}, got {}", type_name(o))),
        None => Err(format!("Missing {name} argument")),
    }
}

/// An optional scale argument: `default` when it is not passed.
fn scale_arg(args: &[Value], index: usize, default: u8) -> Result<u8, String> {
    match args.get(index) {
        None => Ok(default),
        Some(Value::Int(i)) => dec_scale(*i),
        Some(o) => Err(format!("Expected Int scale, got {}", type_name(o))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(function: &str, args: &[&str], scales: &[i128]) -> StdlibResult {
        let args = args
            .iter()
            .map(|s| Value::String((*s).into()))
            .chain(scales.iter().map(|n| Value::Int(*n)))
            .collect();
        dispatch(function, args).expect("known function")
    }

    fn text(result: StdlibResult) -> String {
        match result {
            Ok(Value::String(s)) => s,
            other => panic!("expected String, got {other:?}"),
        }
    }

    fn formatted(result: Option<StdlibResult>) -> String {
        decimal_from_value(&result.expect("known method").expect("ok"))
            .expect("Decimal")
            .format_fixed()
    }

    /// Every vector tallow-ledger checks against its own core.
    #[test]
    fn matches_shared_ledger_vectors() {
        let mut ran = 0;
        for line in include_str!("../../crates/tallow-money/tests/vectors.tsv").lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            let num = |s: &str| s.parse::<i128>().expect("scale");
            let (expected, result) = match *f.as_slice() {
                [want, "dec-add", a, b, s] => (want, call("decimal_add", &[a, b], &[num(s)])),
                [want, "dec-sub", a, b, s] => (want, call("decimal_sub", &[a, b], &[num(s)])),
                [want, "dec-div", a, b, s] => (want, call("decimal_div", &[a, b], &[num(s)])),
                [want, "dec-round", v, s] => (want, call("decimal_round", &[v], &[10, num(s)])),
                [want, "dec-cmp", a, b] => (want, call("decimal_cmp", &[a, b], &[])),
                // As core.tl does it: multiply at the operands' own scale for an
                // exact product of twice that many digits, then round once.
                [want, "dec-mul", a, b, s] => {
                    let digits = |v: &str| v.split_once('.').map_or(0, |(_, frac)| frac.len());
                    let own = digits(a).max(digits(b)) as i128;
                    let product = text(call("decimal_mul", &[a, b], &[own]));
                    (want, call("decimal_round", &[&product], &[2 * own, num(s)]))
                }
                _ => panic!("malformed vector {line}"),
            };
            let actual = match result {
                Ok(Value::Int(i)) => i.to_string(),
                Err(e) if e == "Decimal: division by zero" => "err:div_by_zero".into(),
                other => text(other),
            };
            assert_eq!(actual, expected, "{line}");
            ran += 1;
        }
        assert_eq!(ran, 39, "vector count changed");
    }

    /// Expected values come from Python's `decimal` with ROUND_HALF_EVEN.
    #[test]
    fn flat_functions_are_exact_and_round_once() {
        const MAX: &str = "170141183460469231731687303715884105727";
        const MIN: &str = "-170141183460469231731687303715884105728";
        let zeros = |n: usize| "0".repeat(n);
        let e29 = format!("1{}", zeros(29));
        let cases: &[(&str, &[&str], &[i128], &str)] = &[
            ("decimal_round", &["0.0250000000001"], &[10, 2], "0.03"),
            ("decimal_round", &["-0.0050000000001"], &[10, 2], "-0.01"),
            ("decimal_round", &[&e29], &[10, 2], &format!("{e29}.00")),
            ("decimal_round", &[".5"], &[10, 0], "0"),
            ("decimal_round", &["1.5"], &[10, 0], "2"),
            ("decimal_round", &["-0.019"], &[2, 2], "-0.02"),
            ("decimal_add", &["0.015", "0"], &[2], "0.02"),
            ("decimal_add", &["-0.015", "0"], &[2], "-0.02"),
            ("decimal_add", &["-0.019", "0"], &[2], "-0.02"),
            ("decimal_add", &["0.005", "0.005"], &[2], "0.01"),
            ("decimal_add", &["1.5", "2"], &[0], "4"),
            ("decimal_add", &[".5", "+0."], &[2], "0.50"),
            ("decimal_add", &["-0.004", "0"], &[2], "0.00"),
            ("decimal_add", &["1.50", "2.25"], &[], "3.7500000000"),
            ("decimal_add", &[MIN, "0"], &[0], MIN),
            ("decimal_add", &[MAX, "-1"], &[0], "170141183460469231731687303715884105726"),
            (
                "decimal_add",
                &["-1701411834604692317316873037158841057.28", "0"],
                &[2],
                "-1701411834604692317316873037158841057.28",
            ),
            ("decimal_sub", &["0", "0.015"], &[2], "-0.02"),
            ("decimal_sub", &["1", "1"], &[38], &format!("0.{}", zeros(38))),
            ("decimal_mul", &["12.50", "3.00"], &[2], "37.5000"),
            ("decimal_mul", &["-0.00", "5.00"], &[2], "0.0000"),
            ("decimal_mul", &["0.015", "1.00"], &[2], "0.0150"),
            ("decimal_mul", &["-0.015", "1.00"], &[2], "-0.0150"),
            ("decimal_mul", &["0.00005", "1"], &[2], "0.0000"),
            ("decimal_mul", &["0.00015", "-1"], &[2], "-0.0002"),
            ("decimal_mul", &["1.5", "3"], &[0], "4"),
            ("decimal_mul", &["100", "2"], &[17], &format!("200.{}", zeros(34))),
            ("decimal_mul", &["1.5", "2000"], &[17], &format!("3000.{}", zeros(34))),
            ("decimal_mul", &["0.1", "0.1"], &[19], &format!("0.01{}", zeros(36))),
            ("decimal_mul", &["-1", "1"], &[19], &format!("-1.{}", zeros(38))),
        ];
        for (function, args, scales, want) in cases {
            assert_eq!(text(call(function, args, scales)), *want, "{function} {args:?} {scales:?}");
        }
    }

    #[test]
    fn flat_cmp_is_exact() {
        for (a, b, scales, want) in [
            ("0.001", "0.002", &[2][..], -1),
            ("0.002", "0.001", &[2], 1),
            ("2", "1", &[38], 1),
            ("-2", "1", &[38], -1),
            ("1.0", "1.000", &[0], 0),
            ("-0.0", "0", &[], 0),
        ] {
            let got = call("decimal_cmp", &[a, b], scales);
            assert!(matches!(got, Ok(Value::Int(i)) if i == want), "{a} {b}: {got:?}");
        }
    }

    #[test]
    fn overflow_is_an_error() {
        const MAX: &str = "170141183460469231731687303715884105727";
        const MIN: &str = "-170141183460469231731687303715884105728";
        for (function, args, scale) in [
            ("decimal_add", [MAX, "1"], 0),
            ("decimal_add", [MAX, "0"], 1),
            ("decimal_add", ["1", "1"], 38),
            ("decimal_add", ["2", "0"], 38),
            // Fits at two digits, but not at the 19 digits the exact sum needs.
            ("decimal_add", ["100000000000000000000", "0.0000000000000000001"], 2),
            ("decimal_add", ["170141183460469231731687303715884105728", "0"], 0),
            ("decimal_sub", [MIN, "1"], 0),
            ("decimal_mul", ["100", "2"], 18),
            ("decimal_mul", ["1.5", "2000"], 18),
            ("decimal_mul", [MIN, "-1"], 0),
            ("decimal_div", [MIN, "-1"], 0),
        ] {
            let got = call(function, &args, &[scale]);
            assert_eq!(got.unwrap_err(), "Decimal: decimal arithmetic overflow", "{function} {args:?}");
        }
    }

    #[test]
    fn malformed_text_is_an_error() {
        let long = format!("0.{}1", "0".repeat(38));
        for bad in [
            "", " ", ".", "-", "--1.25", "+-1", "1.-5", "1.2.3", "1.5abc", "1.\u{e9}", "\u{661}", "1e3",
            "1_000", "NaN", &long,
        ] {
            for function in ["decimal_add", "decimal_sub", "decimal_mul", "decimal_div", "decimal_cmp"] {
                assert!(call(function, &[bad, "1"], &[1]).is_err(), "{function} {bad:?}");
                assert!(call(function, &["1", bad], &[1]).is_err(), "{function} {bad:?}");
            }
            assert!(call("decimal_round", &[bad], &[1, 1]).is_err(), "{bad:?}");
            assert!(call("new", &[bad], &[1]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn div_reads_operands_exactly() {
        assert_eq!(text(call("decimal_div", &["1.00", "0.005"], &[2])), "200.00");
        assert_eq!(text(call("decimal_div", &["2", "3"], &[4])), "0.6667");
    }

    #[test]
    fn round_can_widen() {
        assert_eq!(text(call("decimal_round", &["1.5"], &[2, 4])), "1.5000");
    }

    #[test]
    fn round_is_half_even_and_never_negative_zero() {
        // The exact examples in stdlib/decimal.tl's decimal_round doc comment.
        // Positive and negative ties both pick the even last kept digit, and a
        // tie that rounds down from a negative input must print "0.00", not "-0.00".
        let cases = [
            ("0.005", "0.00"),
            ("0.015", "0.02"),
            ("-0.015", "-0.02"),
            ("-0.025", "-0.02"),
            ("0.025", "0.02"),
            ("-0.005", "0.00"),
            ("-0.001", "0.00"),
        ];
        for (value, want) in cases {
            assert_eq!(
                text(call("decimal_round", &[value], &[10, 2])),
                want,
                "decimal_round({value}, 10, 2)"
            );
        }
        // Equal scale is the identity; a larger new_scale widens with zeros.
        assert_eq!(text(call("decimal_round", &["1.50"], &[10, 2])), "1.50");
    }

    #[test]
    fn out_of_range_scale_is_an_error() {
        for bad in [-1, 39, 128, 256, 4_294_967_298, i128::MAX, i128::MIN] {
            for function in ["decimal_add", "decimal_sub", "decimal_mul", "decimal_div", "decimal_cmp"] {
                assert!(call(function, &["1", "3"], &[bad]).is_err(), "{function} {bad}");
            }
            assert!(call("decimal_round", &["1.5"], &[bad, 2]).is_err(), "{bad}");
            assert!(call("decimal_round", &["1.5"], &[2, bad]).is_err(), "{bad}");
            assert!(call("new", &["1.5"], &[bad]).is_err(), "{bad}");
        }
        // The product needs twice the digits.
        assert!(call("decimal_mul", &["0", "0"], &[20]).is_err());
        let text_scale = ["1", "3", "2"].map(|s| Value::String(s.into())).to_vec();
        assert!(dispatch("decimal_add", text_scale).expect("known function").is_err());
    }

    #[test]
    fn methods_round_half_even_across_scales() {
        let dec = |value, scale| to_value(Dec128 { value, scale });
        // 1.00 / 4 with different operand scales.
        assert_eq!(formatted(dispatch_method(&dec(100, 2), "div", vec![dec(4, 0)])), "0.25000000");
        assert_eq!(formatted(dispatch_method(&dec(2, 0), "div", vec![dec(3, 0)])), "0.666667");
        for (value, want) in [(5, "0.000"), (15, "0.020"), (-15, "-0.020"), (-5, "0.000")] {
            let got = dispatch_method(&dec(value, 3), "round", vec![Value::Int(2)]);
            assert_eq!(formatted(got), want);
        }
    }

    #[test]
    fn methods_are_exact_and_checked() {
        let dec = |value, scale| to_value(Dec128 { value, scale });
        assert_eq!(formatted(dispatch_method(&dec(150, 2), "add", vec![dec(5, 3)])), "1.505");
        assert_eq!(formatted(dispatch_method(&dec(150, 2), "sub", vec![dec(5, 3)])), "1.495");
        assert_eq!(formatted(dispatch_method(&dec(150, 2), "mul", vec![dec(5, 3)])), "0.00750");
        for (method, a, b) in [
            ("add", dec(i128::MAX, 0), dec(1, 0)),
            ("add", dec(i128::MAX, 0), dec(1, 1)),
            ("sub", dec(i128::MIN, 0), dec(1, 0)),
            ("mul", dec(i128::MAX, 0), dec(2, 0)),
            ("mul", dec(1, 19), dec(1, 20)),
            ("div", dec(1, 33), dec(1, 0)),
        ] {
            let got = dispatch_method(&a, method, vec![b]).expect("known method");
            assert!(got.is_err(), "{method}: {got:?}");
        }
        assert_eq!(formatted(Some(call("new", &["-0.019"], &[2]))), "-0.02");
    }
}
