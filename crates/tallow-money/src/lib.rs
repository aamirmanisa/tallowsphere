//! Exact fixed-point `i128` decimal money math and minimal ISO-8601 calendar dates.
//!
//! No floating-point (`f32`/`f64`) types are used anywhere in this module. All
//! rounding uses IEEE banker's rounding (`half-even`), including negative ties
//! (e.g., `-0.005 -> 0.00` and `-0.015 -> -0.02` at scale 2).

use std::cmp::Ordering;
use std::fmt;

use thiserror::Error;

/// Maximum supported decimal scale (`10^38 < i128::MAX < 10^39`).
pub const MAX_SCALE: u8 = 38;

/// Errors returned by exact decimal arithmetic, parsing, or ISO date validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MoneyError {
    /// Input string is not a valid ASCII fixed-point decimal.
    #[error("invalid decimal '{0}'")]
    ParseDecimal(String),
    /// Requested or parsed scale exceeds [`MAX_SCALE`].
    #[error("decimal scale {0} exceeds maximum {MAX_SCALE}")]
    ScaleOverflow(u8),
    /// Arithmetic result exceeds the signed `i128` range.
    #[error("decimal arithmetic overflow")]
    Overflow,
    /// Attempted to divide by zero.
    #[error("division by zero")]
    DivisionByZero,
    /// Input string is not a valid `YYYY-MM-DD` Gregorian calendar date.
    #[error("invalid ISO date '{0}'")]
    ParseDate(String),
}

/// Exact fixed-point decimal represented as `value * 10^(-scale)`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Dec128 {
    /// Unscaled signed integer value.
    pub value: i128,
    /// Number of fractional decimal digits (`0..=MAX_SCALE` for validated values).
    pub scale: u8,
}

impl Dec128 {
    /// Parses a decimal string with optional leading `+`/`-` and optional fractional part.
    ///
    /// Rejects empty strings, lone `.`, multiple `.`, non-ASCII digits, scales above
    /// [`MAX_SCALE`], and values outside the `i128` range.
    pub fn parse(s: &str) -> Result<Self, MoneyError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(MoneyError::ParseDecimal(s.to_owned()));
        }

        let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest)
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest)
        } else {
            (false, trimmed)
        };

        let mut parts = body.split('.');
        let int_part = parts.next().unwrap_or("");
        let frac_part = parts.next().unwrap_or("");
        if parts.next().is_some() {
            return Err(MoneyError::ParseDecimal(s.to_owned()));
        }

        if int_part.is_empty() && frac_part.is_empty() {
            return Err(MoneyError::ParseDecimal(s.to_owned()));
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(MoneyError::ParseDecimal(s.to_owned()));
        }

        let scale =
            u8::try_from(frac_part.len()).map_err(|_| MoneyError::ScaleOverflow(u8::MAX))?;
        if scale > MAX_SCALE {
            return Err(MoneyError::ScaleOverflow(scale));
        }

        let mut value: i128 = 0;
        for b in int_part.bytes().chain(frac_part.bytes()) {
            let digit = i128::from(b - b'0');
            value = value.checked_mul(10).ok_or(MoneyError::Overflow)?;
            value = if neg {
                value.checked_sub(digit).ok_or(MoneyError::Overflow)?
            } else {
                value.checked_add(digit).ok_or(MoneyError::Overflow)?
            };
        }

        Ok(Self { value, scale })
    }

    /// Parses a decimal string and rescales it to `scale` using banker's (`half-even`) rounding.
    pub fn parse_with_scale(s: &str, scale: u8) -> Result<Self, MoneyError> {
        check_scale(scale)?;
        Self::parse(s)?.rescale(scale)
    }

    /// Adds two decimals, aligning to the larger scale with checked arithmetic.
    #[allow(clippy::should_implement_trait)] // Inherent fallible method required instead of panicking/Result `Add`.
    pub fn add(self, other: Self) -> Result<Self, MoneyError> {
        let target = self.scale.max(other.scale);
        let a = self.rescale(target)?;
        let b = other.rescale(target)?;
        let value = a.value.checked_add(b.value).ok_or(MoneyError::Overflow)?;
        Ok(Self {
            value,
            scale: target,
        })
    }

    /// Subtracts `other` from `self`, aligning to the larger scale with checked arithmetic.
    #[allow(clippy::should_implement_trait)] // Inherent fallible method required instead of panicking/Result `Sub`.
    pub fn sub(self, other: Self) -> Result<Self, MoneyError> {
        let target = self.scale.max(other.scale);
        let a = self.rescale(target)?;
        let b = other.rescale(target)?;
        let value = a.value.checked_sub(b.value).ok_or(MoneyError::Overflow)?;
        Ok(Self {
            value,
            scale: target,
        })
    }

    /// Multiplies `self` by `other` and rounds to `target_scale` using `half-even` rounding.
    pub fn mul_round(self, other: Self, target_scale: u8) -> Result<Self, MoneyError> {
        check_scale(target_scale)?;
        let neg = (self.value < 0) ^ (other.value < 0);
        let prod = U256::mul_u128(self.value.unsigned_abs(), other.value.unsigned_abs());
        let prod_scale = u32::from(self.scale) + u32::from(other.scale);
        let target = u32::from(target_scale);

        let mag = if target >= prod_scale {
            let scaled = prod
                .checked_mul_pow10(target - prod_scale)
                .ok_or(MoneyError::Overflow)?;
            if scaled.hi != 0 {
                return Err(MoneyError::Overflow);
            }
            scaled.lo
        } else {
            let den = U256::ONE
                .checked_mul_pow10(prod_scale - target)
                .ok_or(MoneyError::Overflow)?;
            half_even_div_u256(prod, den).ok_or(MoneyError::Overflow)?
        };

        Ok(Self {
            value: apply_sign(mag, neg)?,
            scale: target_scale,
        })
    }

    /// Divides `self` by `other` and rounds to `target_scale` using `half-even` rounding.
    pub fn div_round(self, other: Self, target_scale: u8) -> Result<Self, MoneyError> {
        if other.value == 0 {
            return Err(MoneyError::DivisionByZero);
        }
        check_scale(target_scale)?;
        check_scale(self.scale)?;
        check_scale(other.scale)?;

        let neg = (self.value < 0) ^ (other.value < 0);
        let num = self.value.unsigned_abs();
        let den = other.value.unsigned_abs();
        let exp = i32::from(target_scale) + i32::from(other.scale) - i32::from(self.scale);

        let mag = if exp >= 0 {
            let mut q = num / den;
            let mut r = num % den;
            let den_u256 = U256::from_u128(den);
            for _ in 0..exp {
                q = q.checked_mul(10).ok_or(MoneyError::Overflow)?;
                let (digit, r_next) = U256::mul_u128(r, 10).div_rem(den_u256);
                debug_assert_eq!(digit.hi, 0);
                debug_assert_eq!(r_next.hi, 0);
                q = q.checked_add(digit.lo).ok_or(MoneyError::Overflow)?;
                r = r_next.lo;
            }
            half_even_round_u128(q, r, den).ok_or(MoneyError::Overflow)?
        } else {
            let neg_exp = u8::try_from(-exp).map_err(|_| MoneyError::Overflow)?;
            let scaled_den = U256::mul_u128(den, pow10(neg_exp)?.unsigned_abs());
            half_even_div_u256(U256::from_u128(num), scaled_den).ok_or(MoneyError::Overflow)?
        };

        Ok(Self {
            value: apply_sign(mag, neg)?,
            scale: target_scale,
        })
    }

    /// Rescales `self` to `target_scale`, using banker's (`half-even`) rounding when reducing scale.
    pub fn rescale(self, target_scale: u8) -> Result<Self, MoneyError> {
        check_scale(target_scale)?;
        if self.scale == target_scale {
            return Ok(self);
        }
        if self.scale < target_scale {
            let factor = pow10(target_scale - self.scale)?;
            let value = self.value.checked_mul(factor).ok_or(MoneyError::Overflow)?;
            Ok(Self {
                value,
                scale: target_scale,
            })
        } else {
            let den = pow10(self.scale - target_scale)?.unsigned_abs();
            let neg = self.value < 0;
            let mag = self.value.unsigned_abs();
            let rounded =
                half_even_round_u128(mag / den, mag % den, den).ok_or(MoneyError::Overflow)?;
            Ok(Self {
                value: apply_sign(rounded, neg)?,
                scale: target_scale,
            })
        }
    }

    /// Compares two decimals by exact numeric value regardless of their scales.
    #[must_use]
    pub fn cmp_exact(self, other: Self) -> Ordering {
        match (self.value.signum(), other.value.signum()) {
            (-1, 0 | 1) | (0, 1) => return Ordering::Less,
            (1, -1 | 0) | (0, -1) => return Ordering::Greater,
            (0, 0) => return Ordering::Equal,
            _ => {}
        }

        let a = self.value.unsigned_abs();
        let b = other.value.unsigned_abs();
        let mag_ord = match self.scale.cmp(&other.scale) {
            Ordering::Equal => a.cmp(&b),
            Ordering::Less => {
                let shift = u32::from(other.scale - self.scale);
                match U256::from_u128(a).checked_mul_pow10(shift) {
                    Some(scaled_a) => scaled_a.cmp(&U256::from_u128(b)),
                    None => Ordering::Greater,
                }
            }
            Ordering::Greater => {
                let shift = u32::from(self.scale - other.scale);
                match U256::from_u128(b).checked_mul_pow10(shift) {
                    Some(scaled_b) => U256::from_u128(a).cmp(&scaled_b),
                    None => Ordering::Less,
                }
            }
        };

        if self.value < 0 {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }

    /// Formats the decimal with exactly `self.scale` fractional digits and no negative zero.
    #[must_use]
    pub fn format_fixed(self) -> String {
        let scale = usize::from(self.scale);
        if self.value == 0 {
            return if scale == 0 {
                "0".to_owned()
            } else {
                format!("0.{}", "0".repeat(scale))
            };
        }

        let neg = self.value < 0;
        let digits = self.value.unsigned_abs().to_string();
        if scale == 0 {
            if neg { format!("-{digits}") } else { digits }
        } else if digits.len() <= scale {
            let zeros = "0".repeat(scale - digits.len());
            if neg {
                format!("-0.{zeros}{digits}")
            } else {
                format!("0.{zeros}{digits}")
            }
        } else {
            let (int_part, frac_part) = digits.split_at(digits.len() - scale);
            if neg {
                format!("-{int_part}.{frac_part}")
            } else {
                format!("{int_part}.{frac_part}")
            }
        }
    }
}

impl fmt::Display for Dec128 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_fixed())
    }
}

/// Fixed-point quantity paired with a commodity code (e.g. `USD`, `JPY`, `BTC`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Amount {
    /// Exact numeric quantity.
    pub qty: Dec128,
    /// Commodity symbol or currency code.
    pub commodity: String,
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.commodity.is_empty() {
            write!(f, "{}", self.qty)
        } else {
            write!(f, "{} {}", self.qty, self.commodity)
        }
    }
}

/// Minimal proleptic Gregorian calendar date (`YYYY-MM-DD`).
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    /// Calendar year (`1..=9999` for parsed ISO dates).
    pub year: i32,
    /// Calendar month (`1..=12`).
    pub month: u8,
    /// Day of month (`1..=31`).
    pub day: u8,
}

impl Date {
    /// Parses a strict `YYYY-MM-DD` calendar date, validating month and leap-year day bounds.
    pub fn parse(s: &str) -> Result<Self, MoneyError> {
        let bytes = s.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(MoneyError::ParseDate(s.to_owned()));
        }
        let digit_bytes = [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[5], bytes[6], bytes[8], bytes[9],
        ];
        if !digit_bytes.iter().all(u8::is_ascii_digit) {
            return Err(MoneyError::ParseDate(s.to_owned()));
        }

        let year = parse_ascii_i32(&bytes[0..4]);
        let month = parse_ascii_u8(&bytes[5..7]);
        let day = parse_ascii_u8(&bytes[8..10]);
        if year < 1 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return Err(MoneyError::ParseDate(s.to_owned()));
        }

        Ok(Self { year, month, day })
    }

    /// Returns signed calendar day difference `self - other`.
    #[must_use]
    pub fn days_since(&self, other: &Self) -> i64 {
        self.to_days() - other.to_days()
    }

    /// Returns `(year, month)`.
    #[must_use]
    pub fn ym(&self) -> (i32, u8) {
        (self.year, self.month)
    }

    /// Adds `n` calendar months, clamping the day to the target month's last valid day.
    #[must_use]
    pub fn add_months(&self, n: i32) -> Self {
        let total_months = i64::from(self.year) * 12 + i64::from(self.month - 1) + i64::from(n);
        let new_year = total_months.div_euclid(12) as i32;
        let new_month = (total_months.rem_euclid(12) + 1) as u8;
        let new_day = self.day.min(days_in_month(new_year, new_month));
        Self {
            year: new_year,
            month: new_month,
            day: new_day,
        }
    }

    /// Converts a Gregorian civil date to days since `1970-01-01` (Howard Hinnant's algorithm).
    fn to_days(self) -> i64 {
        let y = i64::from(self.year) - i64::from(self.month <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let m = i64::from(self.month);
        let d = i64::from(self.day);
        let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn check_scale(scale: u8) -> Result<(), MoneyError> {
    if scale > MAX_SCALE {
        Err(MoneyError::ScaleOverflow(scale))
    } else {
        Ok(())
    }
}

fn pow10(exp: u8) -> Result<i128, MoneyError> {
    check_scale(exp)?;
    10_i128
        .checked_pow(u32::from(exp))
        .ok_or(MoneyError::Overflow)
}

fn apply_sign(mag: u128, neg: bool) -> Result<i128, MoneyError> {
    if mag == 0 {
        return Ok(0);
    }
    if neg {
        if mag == (i128::MAX as u128) + 1 {
            Ok(i128::MIN)
        } else {
            let pos = i128::try_from(mag).map_err(|_| MoneyError::Overflow)?;
            Ok(-pos)
        }
    } else {
        i128::try_from(mag).map_err(|_| MoneyError::Overflow)
    }
}

fn half_even_round_u128(q: u128, r: u128, den: u128) -> Option<u128> {
    let half = den >> 1;
    let round_up = if den & 1 == 0 {
        r > half || (r == half && (q & 1) == 1)
    } else {
        r > half
    };
    if round_up { q.checked_add(1) } else { Some(q) }
}

fn half_even_div_u256(num: U256, den: U256) -> Option<u128> {
    let (mut q, r) = num.div_rem(den);
    let half = den.shr1();
    let round_up = if den.lo & 1 == 0 {
        r > half || (r == half && (q.lo & 1) == 1)
    } else {
        r > half
    };
    if round_up {
        q = q.checked_add_one()?;
    }
    if q.hi == 0 { Some(q.lo) } else { None }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_ascii_i32(bytes: &[u8]) -> i32 {
    bytes
        .iter()
        .fold(0_i32, |acc, &b| acc * 10 + i32::from(b - b'0'))
}

fn parse_ascii_u8(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0_u8, |acc, &b| acc * 10 + (b - b'0'))
}

/// Minimal unsigned 256-bit integer for overflow-free intermediate fixed-point math.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct U256 {
    hi: u128,
    lo: u128,
}

impl U256 {
    const ZERO: Self = Self { hi: 0, lo: 0 };
    const ONE: Self = Self { hi: 0, lo: 1 };

    const fn from_u128(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    fn mul_u128(a: u128, b: u128) -> Self {
        let mask = u128::from(u64::MAX);
        let a_lo = a & mask;
        let a_hi = a >> 64;
        let b_lo = b & mask;
        let b_hi = b >> 64;

        let p0 = a_lo * b_lo;
        let p1 = a_lo * b_hi;
        let p2 = a_hi * b_lo;
        let p3 = a_hi * b_hi;

        let mid = (p0 >> 64) + (p1 & mask) + (p2 & mask);
        let lo = (p0 & mask) | (mid << 64);
        let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);
        Self { hi, lo }
    }

    fn checked_mul_u128(self, rhs: u128) -> Option<Self> {
        let lo_prod = Self::mul_u128(self.lo, rhs);
        let hi_prod = Self::mul_u128(self.hi, rhs);
        if hi_prod.hi != 0 {
            return None;
        }
        let hi = lo_prod.hi.checked_add(hi_prod.lo)?;
        Some(Self { hi, lo: lo_prod.lo })
    }

    fn checked_mul_pow10(mut self, mut exp: u32) -> Option<Self> {
        while exp > 0 {
            let chunk = exp.min(u32::from(MAX_SCALE));
            self = self.checked_mul_u128(10_u128.pow(chunk))?;
            exp -= chunk;
        }
        Some(self)
    }

    fn checked_add_one(self) -> Option<Self> {
        let (lo, carry) = self.lo.overflowing_add(1);
        let hi = if carry {
            self.hi.checked_add(1)?
        } else {
            self.hi
        };
        Some(Self { hi, lo })
    }

    fn shl1(self) -> Self {
        Self {
            hi: (self.hi << 1) | (self.lo >> 127),
            lo: self.lo << 1,
        }
    }

    fn shr1(self) -> Self {
        Self {
            hi: self.hi >> 1,
            lo: (self.lo >> 1) | (self.hi << 127),
        }
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        let hi = self
            .hi
            .wrapping_sub(rhs.hi)
            .wrapping_sub(u128::from(borrow));
        Self { hi, lo }
    }

    fn div_rem(self, den: Self) -> (Self, Self) {
        debug_assert!(den != Self::ZERO);
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256_u32).rev() {
            let carry = (r.hi >> 127) != 0;
            r = r.shl1();
            let bit = if i >= 128 {
                (self.hi >> (i - 128)) & 1
            } else {
                (self.lo >> i) & 1
            };
            r.lo |= bit;
            if carry || r >= den {
                r = r.wrapping_sub(den);
                if i >= 128 {
                    q.hi |= 1_u128 << (i - 128);
                } else {
                    q.lo |= 1_u128 << i;
                }
            }
        }
        (q, r)
    }
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
