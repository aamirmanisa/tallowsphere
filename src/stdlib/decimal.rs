//! Standard library: `tallow.decimal` — fixed-point decimal arithmetic for finance.
//!
//! Provides exact decimal arithmetic with user-configurable precision.
//! Avoids floating-point imprecision essential for financial calculations.
//!
//! # API
//! - `Decimal.new(value, scale?)` — create from string or number with scale (default 4)
//! - `decimal.add(other)` — exact addition
//! - `decimal.sub(other)` — exact subtraction
//! - `decimal.mul(other)` — exact multiplication
//! - `decimal.div(other)` — division, half-even at 6 digits past the larger scale
//! - `decimal.round(places)` — round half-even to N decimal places
//! - `decimal.to_string()` — formatted output
//! - `decimal.cmp(other)` — comparison (-1, 0, 1)

use super::StdlibResult;
use crate::interp::{type_name, Value};
use tallow_money::{Dec128, MoneyError};

/// A fixed-point decimal number stored as an integer with a scale factor.
/// e.g., 123.45 with scale 2 is stored as 12345_i128.
#[derive(Debug, Clone)]
#[allow(dead_code)] // fields kept for display/debug; constructed by dispatch
struct Decimal {
    value: i128,
    scale: u32,   // number of decimal places
    name: String,  // for Struct representation
}

impl Decimal {
    fn new(value: i128, scale: u32) -> Self {
        Decimal { value, scale, name: "Decimal".into() }
    }

    fn from_str(s: &str, scale: u32) -> Result<Self, String> {
        let s = s.trim();
        if let Some(dot_pos) = s.find('.') {
            let int_part = &s[..dot_pos];
            let frac_part = &s[dot_pos+1..];
            let sign = if s.starts_with('-') { -1i128 } else { 1i128 };
            let abs_int: i128 = int_part.trim_start_matches('-').parse().map_err(|e| format!("invalid number: {e}"))?;
            let frac_padded = format!("{:0<width$}", frac_part, width = scale as usize);
            let frac_val: i128 = frac_padded[..scale as usize].parse().map_err(|e| format!("invalid decimal: {e}"))?;
            Ok(Decimal {
                value: sign * (abs_int * 10i128.pow(scale) + frac_val),
                scale,
                name: "Decimal".into(),
            })
        } else {
            let val: i128 = s.parse().map_err(|e| format!("invalid number: {e}"))?;
            Ok(Decimal {
                value: val * 10i128.pow(scale),
                scale,
                name: "Decimal".into(),
            })
        }
    }

    fn to_value(&self) -> Value {
        Value::Struct {
            name: "Decimal".into(),
            fields: vec![
                ("value".into(), Value::Int(self.value)),
                ("scale".into(), Value::Int(self.scale as i128)),
                ("formatted".into(), Value::String(self.to_formatted())),
            ],
        }
    }

    fn to_formatted(&self) -> String {
        let abs = self.value.abs();
        let int_part = abs / 10i128.pow(self.scale);
        let frac_part = abs % 10i128.pow(self.scale);
        let sign = if self.value < 0 { "-" } else { "" };
        if self.scale == 0 {
            format!("{}{}", sign, int_part)
        } else {
            format!("{}{}.{:0>width$}", sign, int_part, frac_part, width = self.scale as usize)
        }
    }

    fn to_f64(&self) -> f64 {
        (self.value as f64) / 10f64.powi(self.scale as i32)
    }

    fn add(&self, other: &Decimal) -> Decimal {
        let (a, b, scale) = align(self, other);
        Decimal { value: a + b, scale, name: "Decimal".into() }
    }

    fn sub(&self, other: &Decimal) -> Decimal {
        let (a, b, scale) = align(self, other);
        Decimal { value: a - b, scale, name: "Decimal".into() }
    }

    fn mul(&self, other: &Decimal) -> Decimal {
        let result_scale = self.scale + other.scale;
        Decimal {
            value: self.value * other.value,
            scale: result_scale,
            name: "Decimal".into(),
        }
    }

    fn div(&self, other: &Decimal) -> StdlibResult {
        if other.value == 0 {
            return Err("Decimal: division by zero".into());
        }
        let target = self.scale.max(other.scale).saturating_add(6); // extra precision
        let quotient = self
            .to_dec128()?
            .div_round(other.to_dec128()?, dec_scale(target)?)
            .map_err(money_err)?;
        Decimal::from(quotient).to_value_ok()
    }

    fn to_dec128(&self) -> Result<Dec128, String> {
        Ok(Dec128 { value: self.value, scale: dec_scale(self.scale)? })
    }

    fn to_value_ok(&self) -> StdlibResult {
        Ok(self.to_value())
    }

    /// Half-even at `places`; the result keeps `self.scale` digits.
    fn round(&self, places: u32) -> Result<Decimal, String> {
        if places >= self.scale {
            return Ok(self.clone());
        }
        let full = dec_scale(self.scale)?;
        self.to_dec128()?
            .rescale(dec_scale(places)?)
            .and_then(|d| d.rescale(full))
            .map(Decimal::from)
            .map_err(money_err)
    }

    fn cmp(&self, other: &Decimal) -> i32 {
        let (a, b, _) = align(self, other);
        a.cmp(&b) as i32
    }
}

impl From<Dec128> for Decimal {
    fn from(d: Dec128) -> Self {
        Decimal::new(d.value, u32::from(d.scale))
    }
}

fn dec_scale(scale: u32) -> Result<u8, String> {
    u8::try_from(scale)
        .ok()
        .filter(|s| *s <= tallow_money::MAX_SCALE)
        .ok_or_else(|| format!("Decimal: scale {scale} exceeds maximum {}", tallow_money::MAX_SCALE))
}

fn money_err(e: MoneyError) -> String {
    format!("Decimal: {e}")
}

fn align(a: &Decimal, b: &Decimal) -> (i128, i128, u32) {
    let scale = a.scale.max(b.scale);
    let a_val = a.value * 10i128.pow(scale - a.scale);
    let b_val = b.value * 10i128.pow(scale - b.scale);
    (a_val, b_val, scale)
}

// Financial-specific constants and helpers
fn decimal_from_value(val: &Value) -> Result<Decimal, String> {
    match val {
        Value::String(s) => Decimal::from_str(s, 10),
        Value::Int(i) => Ok(Decimal::new(*i, 0)),
        Value::Float(f) => Decimal::from_str(&format!("{:.10}", f), 10),
        Value::Struct { name, fields } if name == "Decimal" => {
            let value = get_i128(fields, "value")?;
            let scale = get_i128(fields, "scale")? as u32;
            Ok(Decimal { value, scale, name: "Decimal".into() })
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

fn dec_flat_binop(args: Vec<Value>, op: FlatOp) -> StdlibResult {
    let a = expect_first_str(&args, "a")?;
    let b = match args.get(1) {
        Some(Value::String(s)) => s,
        Some(o) => return Err(format!("Expected String b, got {}", type_name(o))),
        None => return Err("Missing b argument".into()),
    };
    let scale = args.get(2).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(10);
    let da = Decimal::from_str(a, scale)?;
    let db = Decimal::from_str(b, scale)?;
    let result = match op {
        FlatOp::Add => da.add(&db).to_value_ok()?,
        FlatOp::Sub => da.sub(&db).to_value_ok()?,
        FlatOp::Mul => da.mul(&db).to_value_ok()?,
    };
    let dec = decimal_from_value(&result)?;
    Ok(Value::String(dec.to_formatted()))
}

/// Quotient rounded half-even to `scale` digits. Operands are parsed exactly:
/// cutting them to `scale` first would turn a divisor such as 0.005 into zero.
fn dec_flat_div(args: Vec<Value>) -> StdlibResult {
    let a = expect_first_str(&args, "a")?;
    let b = match args.get(1) {
        Some(Value::String(s)) => s,
        Some(o) => return Err(format!("Expected String b, got {}", type_name(o))),
        None => return Err("Missing b argument".into()),
    };
    let scale = args.get(2).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(10);
    let dividend = Dec128::parse(a).map_err(money_err)?;
    let divisor = Dec128::parse(b).map_err(money_err)?;
    let quotient = dividend.div_round(divisor, dec_scale(scale)?).map_err(money_err)?;
    Ok(Value::String(quotient.format_fixed()))
}

fn dec_flat_round(args: Vec<Value>) -> StdlibResult {
    let value = expect_first_str(&args, "value")?;
    let scale = args.get(1).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(10);
    let new_scale = args.get(2).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(2);
    dec_scale(scale)?; // before from_str, whose 10^scale would overflow
    let rounded = Decimal::from_str(value, scale)?
        .to_dec128()?
        .rescale(dec_scale(new_scale)?)
        .map_err(money_err)?;
    Ok(Value::String(rounded.format_fixed()))
}

fn dec_flat_cmp(args: Vec<Value>) -> StdlibResult {
    let a = expect_first_str(&args, "a")?;
    let b = match args.get(1) {
        Some(Value::String(s)) => s,
        Some(o) => return Err(format!("Expected String b, got {}", type_name(o))),
        None => return Err("Missing b argument".into()),
    };
    let scale = args.get(2).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(10);
    let da = Decimal::from_str(a, scale)?;
    let db = Decimal::from_str(b, scale)?;
    Ok(Value::Int(da.cmp(&db) as i128))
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
            Some(dec.add(&other).to_value_ok())
        }
        "sub" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(dec.sub(&other).to_value_ok())
        }
        "mul" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(dec.mul(&other).to_value_ok())
        }
        "div" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(dec.div(&other))
        }
        "round" => {
            let places = args.first().and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(2);
            Some(dec.round(places).and_then(|d| d.to_value_ok()))
        }
        "cmp" => {
            let other = match args.first().and_then(|v| decimal_from_value(v).ok()) {
                Some(d) => d,
                None => return None,
            };
            Some(Ok(Value::Int(dec.cmp(&other) as i128)))
        }
        "to_string" => Some(Ok(Value::String(dec.to_formatted()))),
        "to_float" => Some(Ok(Value::Float(dec.to_f64()))),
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
    let value_str = expect_first_str(&args, "value")?;
    let scale = args.get(1).and_then(|v| if let Value::Int(i) = v { Some(*i as u32) } else { None }).unwrap_or(10);
    Decimal::from_str(value_str, scale).map(|d| d.to_value())
}

fn expect_first_str<'a>(args: &'a [Value], name: &str) -> Result<&'a String, String> {
    match args.first() {
        Some(Value::String(s)) => Ok(s),
        Some(o) => Err(format!("Expected String {name}, got {}", type_name(o))),
        None => Err(format!("Missing {name} argument")),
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
            .to_formatted()
    }

    /// The div and round vectors tallow-ledger checks against its own core.
    #[test]
    fn matches_shared_ledger_vectors() {
        let mut ran = 0;
        for line in include_str!("../../crates/tallow-money/tests/vectors.tsv").lines() {
            let f: Vec<&str> = line.split('\t').collect();
            let (expected, result) = match *f.as_slice() {
                [want, "dec-div", a, b, s] => {
                    (want, call("decimal_div", &[a, b], &[s.parse().unwrap()]))
                }
                [want, "dec-round", v, s] => {
                    (want, call("decimal_round", &[v], &[10, s.parse().unwrap()]))
                }
                _ => continue,
            };
            if expected == "err:div_by_zero" {
                assert_eq!(result.unwrap_err(), "Decimal: division by zero");
            } else {
                assert_eq!(text(result), expected, "{line}");
            }
            ran += 1;
        }
        assert_eq!(ran, 18, "div/round vector count changed");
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
        assert!(call("decimal_div", &["1", "3"], &[39]).is_err());
        assert!(call("decimal_round", &["1.5"], &[39, 2]).is_err());
        assert!(call("decimal_round", &["1.5"], &[2, 39]).is_err());
    }

    #[test]
    fn methods_round_half_even_across_scales() {
        let dec = |value, scale| Decimal::new(value, scale).to_value();
        // 1.00 / 4 with different operand scales.
        assert_eq!(formatted(dispatch_method(&dec(100, 2), "div", vec![dec(4, 0)])), "0.25000000");
        assert_eq!(formatted(dispatch_method(&dec(2, 0), "div", vec![dec(3, 0)])), "0.666667");
        for (value, want) in [(5, "0.000"), (15, "0.020"), (-15, "-0.020"), (-5, "0.000")] {
            let got = dispatch_method(&dec(value, 3), "round", vec![Value::Int(2)]);
            assert_eq!(formatted(got), want);
        }
    }
}
