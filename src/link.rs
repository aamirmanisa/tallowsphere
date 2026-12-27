//! Offline deterministic vendor normalization and fuzzy receipt-to-transaction matching.
//!
//! No floating-point (`f32`/`f64`) types are used anywhere in this module. Similarity
//! and composite scores are expressed in integer basis points (`0..=10_000`), and
//! monetary tolerance checks use exact [`Dec128`] fixed-point arithmetic.

use std::cmp::Ordering;
use std::fmt;

use crate::money::{Dec128, MAX_SCALE, MoneyError};

/// Maximum basis-point score (`100.00%`).
const MAX_BP: u16 = 10_000;
const MAX_BP_U128: u128 = 10_000;

/// Match band thresholds in basis points and calendar days.
const MATCH_VENDOR_MIN_BP: u16 = 8_500;
const MATCH_MAX_DAYS: u64 = 5;
const PROBABLE_VENDOR_MIN_BP: u16 = 7_000;
const PROBABLE_MAX_DAYS: u64 = 7;
const POSSIBLE_VENDOR_MIN_BP: u16 = 7_500;
const POSSIBLE_MAX_DAYS: u64 = 14;

/// Discrete verdict returned by [`match_score`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum MatchVerdict {
    /// Exact amount magnitude, high vendor similarity (`>= 8500 bp`), within `±5` days.
    Match,
    /// Amount within tip/tax tolerance (`max(5%, 20.00)`), vendor `>= 7000 bp`, within `±7` days.
    Probable,
    /// Exact amount magnitude or vendor `>= 7500 bp`, within `±14` days.
    Possible,
    /// Outside all matching bands.
    No,
}

impl MatchVerdict {
    /// Returns the canonical lowercase string label (`"match"`, `"probable"`, `"possible"`, `"no"`).
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Probable => "probable",
            Self::Possible => "possible",
            Self::No => "no",
        }
    }
}

impl fmt::Display for MatchVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Result of scoring a receipt against a candidate ledger/bank transaction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct MatchScore {
    /// Vendor name similarity in basis points (`0..=10_000`).
    pub vendor_score_bp: u16,
    /// Deterministic weighted composite score (50% vendor, 30% amount, 20% date) in `0..=10_000`.
    pub combined_bp: u16,
    /// Banded verdict derived from amount tolerance, vendor similarity, and date delta.
    pub verdict: MatchVerdict,
}

/// Canonicalizes a vendor name to match `tallow.recordlink::normalize_name`:
/// ASCII lowercase, ASCII alphanumeric characters retained, all other characters
/// replaced with spaces, and whitespace collapsed/trimmed.
#[must_use]
pub fn normalize_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Computes normalized vendor similarity in basis points (`0..=10_000`) as the
/// maximum of integer Jaro-Winkler and token-set similarity.
///
/// Empty or punctuation-only normalized names return `0` so blank vendor fields
/// never produce false-positive high scores.
#[must_use]
pub fn name_similarity_bp(a: &str, b: &str) -> u16 {
    let na = normalize_name(a);
    let nb = normalize_name(b);
    if na.is_empty() || nb.is_empty() {
        return 0;
    }
    if na == nb {
        return MAX_BP;
    }
    let jw = jaro_winkler_bp(na.as_bytes(), nb.as_bytes());
    let ts = token_set_bp(&na, &nb);
    jw.max(ts)
}

/// Scores a receipt/transaction pair using normalized vendor similarity, exact
/// [`Dec128`] amount magnitudes, and absolute calendar day difference.
///
/// Amounts are compared by **absolute magnitude** so a positive receipt total
/// (e.g. `64.28`) matches a negative bank debit (e.g. `-64.28`).
///
/// Tip/tax variance holds when `|(|amount_a| - |amount_b|)| <= max(5% of max(|amount_a|, |amount_b|), 20.00)`.
///
/// Bands:
/// - `exact_amount && vendor >= 8500 && |day_diff| <= 5` -> [`MatchVerdict::Match`]
/// - `within_tip_or_tax && vendor >= 7000 && |day_diff| <= 7` -> [`MatchVerdict::Probable`]
/// - `(exact_amount || vendor >= 7500) && |day_diff| <= 14` -> [`MatchVerdict::Possible`]
/// - otherwise -> [`MatchVerdict::No`]
#[must_use]
pub fn match_score(
    vendor_a: &str,
    vendor_b: &str,
    amount_a: Dec128,
    amount_b: Dec128,
    day_diff: i64,
) -> MatchScore {
    let vendor_score_bp = name_similarity_bp(vendor_a, vendor_b);
    let abs_days = day_diff.unsigned_abs();
    let (exact_amount, within_tip_or_tax, amount_score_bp) = evaluate_amounts(amount_a, amount_b);

    let verdict =
        if exact_amount && vendor_score_bp >= MATCH_VENDOR_MIN_BP && abs_days <= MATCH_MAX_DAYS {
            MatchVerdict::Match
        } else if within_tip_or_tax
            && vendor_score_bp >= PROBABLE_VENDOR_MIN_BP
            && abs_days <= PROBABLE_MAX_DAYS
        {
            MatchVerdict::Probable
        } else if (exact_amount || vendor_score_bp >= POSSIBLE_VENDOR_MIN_BP)
            && abs_days <= POSSIBLE_MAX_DAYS
        {
            MatchVerdict::Possible
        } else {
            MatchVerdict::No
        };

    let date_score_bp = if abs_days <= POSSIBLE_MAX_DAYS {
        let num = u128::from(POSSIBLE_MAX_DAYS - abs_days) * MAX_BP_U128;
        div_round_half_even_u128(num, u128::from(POSSIBLE_MAX_DAYS)) as u16
    } else {
        0
    };

    // Deterministic weighted sum: 50% vendor + 30% amount + 20% date proximity.
    let weighted = u128::from(vendor_score_bp) * 5
        + u128::from(amount_score_bp) * 3
        + u128::from(date_score_bp) * 2;
    let combined_bp = div_round_half_even_u128(weighted, 10).min(MAX_BP_U128) as u16;

    MatchScore {
        vendor_score_bp,
        combined_bp,
        verdict,
    }
}

/// Evaluates `(exact_amount, within_tip_or_tax, amount_score_bp)` on absolute magnitudes.
fn evaluate_amounts(amount_a: Dec128, amount_b: Dec128) -> (bool, bool, u16) {
    let (Ok(abs_a), Ok(abs_b)) = (dec_abs(amount_a), dec_abs(amount_b)) else {
        let exact = amount_a.scale == amount_b.scale
            && amount_a.value.unsigned_abs() == amount_b.value.unsigned_abs();
        let score = if exact { MAX_BP } else { 0 };
        return (exact, exact, score);
    };

    let (min_amt, max_amt) = match abs_a.cmp_exact(abs_b) {
        Ordering::Equal => return (true, true, MAX_BP),
        Ordering::Less => (abs_a, abs_b),
        Ordering::Greater => (abs_b, abs_a),
    };

    let Ok(diff) = max_amt.sub(min_amt) else {
        return (false, false, 0);
    };

    let flat_20 = Dec128 {
        value: 2_000,
        scale: 2,
    };
    let five_pct_rate = Dec128 { value: 5, scale: 2 };
    let pct_scale = max_amt.scale.saturating_add(2).min(MAX_SCALE);
    let tolerance = match max_amt.mul_round(five_pct_rate, pct_scale) {
        Ok(five_pct) if five_pct.cmp_exact(flat_20) == Ordering::Greater => five_pct,
        _ => flat_20,
    };

    if diff.cmp_exact(tolerance) == Ordering::Greater {
        return (false, false, 0);
    }

    // Inside tip/tax band: linearly scale from 10_000 bp (diff = 0) to 7_000 bp (diff = tolerance).
    let bonus = match tolerance
        .sub(diff)
        .and_then(|remaining| remaining.div_round(tolerance, 4))
    {
        Ok(ratio) => div_round_half_even_u128(ratio.value.unsigned_abs() * 3_000, MAX_BP_U128),
        Err(_) => 0,
    };
    let amount_score_bp = (7_000_u128 + bonus).min(MAX_BP_U128) as u16;
    (false, true, amount_score_bp)
}

fn dec_abs(d: Dec128) -> Result<Dec128, MoneyError> {
    Ok(Dec128 {
        value: d.value.checked_abs().ok_or(MoneyError::Overflow)?,
        scale: d.scale,
    })
}

/// Exact integer Jaro-Winkler similarity in basis points (`0..=10_000`).
///
/// Inputs are normalized ASCII byte slices. Applies the standard Winkler prefix
/// boost (`p = min(4, common_prefix)`, scale `0.1`) only when `jaro > 0.7`.
fn jaro_winkler_bp(a: &[u8], b: &[u8]) -> u16 {
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    if a == b {
        return MAX_BP;
    }

    let len_a = a.len();
    let len_b = b.len();
    let match_dist = (len_a.max(len_b) / 2).saturating_sub(1);

    let mut matched_a = vec![false; len_a];
    let mut matched_b = vec![false; len_b];
    let mut matches: usize = 0;

    for (i, &ca) in a.iter().enumerate() {
        let start = i.saturating_sub(match_dist);
        let end = (i + match_dist + 1).min(len_b);
        for j in start..end {
            if !matched_b[j] && b[j] == ca {
                matched_a[i] = true;
                matched_b[j] = true;
                matches += 1;
                break;
            }
        }
    }

    if matches == 0 {
        return 0;
    }

    let mut transpositions_twice: usize = 0;
    let mut k: usize = 0;
    for (i, &is_matched) in matched_a.iter().enumerate() {
        if !is_matched {
            continue;
        }
        while !matched_b[k] {
            k += 1;
        }
        if a[i] != b[k] {
            transpositions_twice += 1;
        }
        k += 1;
    }

    let l1 = len_a as u128;
    let l2 = len_b as u128;
    let m = matches as u128;
    let t2 = transpositions_twice as u128;

    // J = (m/l1 + m/l2 + (2m - t2)/(2m)) / 3
    // Put over common denominator 6 * l1 * l2 * m.
    let j_num = 2 * m * m * (l1 + l2) + (2 * m - t2) * l1 * l2;
    let j_den = 6 * l1 * l2 * m;

    // Apply Winkler prefix boost (max 4 chars, weight 0.1) only when J > 0.7.
    let (final_num, final_den) = if j_num * 10 > j_den * 7 {
        let prefix = a
            .iter()
            .zip(b.iter())
            .take(4)
            .take_while(|(x, y)| x == y)
            .count() as u128;
        (10 * j_num + prefix * (j_den - j_num), 10 * j_den)
    } else {
        (j_num, j_den)
    };

    div_round_half_even_u128(final_num * MAX_BP_U128, final_den).min(MAX_BP_U128) as u16
}

/// Token-set similarity in basis points (`0..=10_000`) using integer indel ratio (`2*LCS / (|a|+|b|)`).
///
/// Unlike naive FuzzyWuzzy token-set, avoids the degenerate `t0 == t0` self-comparison
/// when one token set is a strict subset of the other so a single shared stopword
/// (e.g. `"The"` vs `"The Coffee Shop"`) does not score `10_000 bp`.
fn token_set_bp(norm_a: &str, norm_b: &str) -> u16 {
    let mut toks_a: Vec<&str> = norm_a.split(' ').filter(|t| !t.is_empty()).collect();
    let mut toks_b: Vec<&str> = norm_b.split(' ').filter(|t| !t.is_empty()).collect();
    toks_a.sort_unstable();
    toks_a.dedup();
    toks_b.sort_unstable();
    toks_b.dedup();

    let mut inter: Vec<&str> = Vec::new();
    let mut diff_a: Vec<&str> = Vec::new();
    let mut diff_b: Vec<&str> = Vec::new();

    let (mut i, mut j) = (0, 0);
    while i < toks_a.len() && j < toks_b.len() {
        match toks_a[i].cmp(toks_b[j]) {
            Ordering::Equal => {
                inter.push(toks_a[i]);
                i += 1;
                j += 1;
            }
            Ordering::Less => {
                diff_a.push(toks_a[i]);
                i += 1;
            }
            Ordering::Greater => {
                diff_b.push(toks_b[j]);
                j += 1;
            }
        }
    }
    diff_a.extend_from_slice(&toks_a[i..]);
    diff_b.extend_from_slice(&toks_b[j..]);

    let t0 = inter.join(" ");
    let t1 = join_pair(&t0, &diff_a);
    let t2 = join_pair(&t0, &diff_b);

    let mut best = indel_ratio_bp(t1.as_bytes(), t2.as_bytes());
    if !t0.is_empty() && !diff_a.is_empty() && !diff_b.is_empty() {
        best = best.max(indel_ratio_bp(t0.as_bytes(), t1.as_bytes()));
        best = best.max(indel_ratio_bp(t0.as_bytes(), t2.as_bytes()));
    }
    best
}

fn join_pair(prefix: &str, rest: &[&str]) -> String {
    if rest.is_empty() {
        return prefix.to_owned();
    }
    let tail = rest.join(" ");
    if prefix.is_empty() {
        tail
    } else {
        format!("{prefix} {tail}")
    }
}

/// Indel similarity `2 * LCS(a, b) / (|a| + |b|)` rounded half-even to basis points.
fn indel_ratio_bp(a: &[u8], b: &[u8]) -> u16 {
    if a.is_empty() && b.is_empty() {
        return MAX_BP;
    }
    if a.is_empty() || b.is_empty() {
        return 0;
    }
    if a == b {
        return MAX_BP;
    }

    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut prev = vec![0_usize; short.len() + 1];
    let mut curr = vec![0_usize; short.len() + 1];

    for &lb in long {
        for (idx, &sb) in short.iter().enumerate() {
            curr[idx + 1] = if lb == sb {
                prev[idx] + 1
            } else {
                prev[idx + 1].max(curr[idx])
            };
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    let lcs = prev[short.len()] as u128;
    let total = (a.len() + b.len()) as u128;
    div_round_half_even_u128(2 * lcs * MAX_BP_U128, total).min(MAX_BP_U128) as u16
}

fn div_round_half_even_u128(num: u128, den: u128) -> u128 {
    let q = num / den;
    let r = num % den;
    let half = den >> 1;
    let round_up = if den & 1 == 0 {
        r > half || (r == half && (q & 1) == 1)
    } else {
        r > half
    };
    if round_up { q + 1 } else { q }
}
