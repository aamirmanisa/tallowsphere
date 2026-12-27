//! Dual-plane `tallow-core` parity bridge and Rust-side selftest runner.
//!
//! Executes the exact same TSV vector protocol as `tallow-core/core.tl` against
//! [`Dec128`] and [`crate::link`], and optionally delegates batch double-entry
//! balance verification to a compiled `tallow-core` executable (`--batch`).

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use thiserror::Error;

use crate::link::{match_score, normalize_name};
use crate::money::{Dec128, MoneyError};

/// Single transaction's real postings prepared for oracle balance checking.
///
/// Designed as a minimal, journal-independent DTO so `journal.rs` (Task 5) and
/// `check --verify-core` can invoke [`verify_balances_via_core`] directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BalanceCheckItem {
    /// Minimum fixed decimal scale used when formatting any non-zero imbalance.
    pub scale: u8,
    /// `(commodity, exact_decimal_string)` pairs for the transaction's postings.
    pub postings: Vec<(String, String)>,
}

/// Errors produced by TSV vector evaluation, selftest checks, or oracle subprocess calls.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreError {
    /// Malformed or unsupported vector command line.
    #[error("line {line}: invalid vector: {reason}")]
    InvalidVector {
        /// 1-based line number in the TSV input.
        line: usize,
        /// Human-readable reason.
        reason: String,
    },
    /// Underlying decimal arithmetic error while evaluating a vector.
    #[error("decimal error: {0}")]
    Money(#[from] MoneyError),
    /// Selftest output diverged from the expected column in `vectors.tsv`.
    #[error(
        "line {line}: vector mismatch: expected `{expected}`, got `{actual}` (input: `{input}`)"
    )]
    Mismatch {
        /// 1-based line number in the TSV input.
        line: usize,
        /// Expected output from column 0.
        expected: String,
        /// Actual output produced by the Rust core.
        actual: String,
        /// Input command portion (`<op>\t...`).
        input: String,
    },
    /// Failed to spawn, write to, or read from the external `tallow-core` binary.
    #[error("tallow-core subprocess error: {0}")]
    Io(String),
    /// The external `tallow-core` binary exited with a non-zero status.
    #[error("tallow-core exited with {status}: {stderr}")]
    SubprocessFailed {
        /// Formatted process exit status.
        status: String,
        /// Captured stderr output.
        stderr: String,
    },
    /// One or more balance check items were rejected by `tallow-core`.
    #[error("tallow-core balance verification failed for item {index}: {detail}")]
    Unbalanced {
        /// 0-based index into the submitted `items` slice.
        index: usize,
        /// Exact oracle output line (e.g. `err:unbalanced:USD:0.01`).
        detail: String,
    },
    /// Oracle returned a different number of output lines than submitted items.
    #[error("tallow-core returned {got} lines for {expected} balance items")]
    LineCountMismatch {
        /// Number of items submitted.
        expected: usize,
        /// Number of non-empty lines returned.
        got: usize,
    },
}

/// Evaluates a single TSV command line (`<op>\t<arg1>[\t...]`, with no expected-output
/// column) using the Rust core (`Dec128` and `crate::link`).
pub fn eval_vector_line(line: &str) -> Result<String, CoreError> {
    let fields: Vec<&str> = line.split('\t').collect();
    let op = fields[0];
    let args = &fields[1..];

    let invalid = |reason: String| CoreError::InvalidVector { line: 0, reason };

    match op {
        "dec-add" => {
            let [a, b, scale_s] = args else {
                return Err(invalid(
                    "dec-add expects 3 args: <a> <b> <scale>".to_owned(),
                ));
            };
            let scale = parse_scale(scale_s, 0)?;
            let da = Dec128::parse(a)?;
            let db = Dec128::parse(b)?;
            Ok(da.add(db)?.rescale(scale)?.format_fixed())
        }
        "dec-sub" => {
            let [a, b, scale_s] = args else {
                return Err(invalid(
                    "dec-sub expects 3 args: <a> <b> <scale>".to_owned(),
                ));
            };
            let scale = parse_scale(scale_s, 0)?;
            let da = Dec128::parse(a)?;
            let db = Dec128::parse(b)?;
            Ok(da.sub(db)?.rescale(scale)?.format_fixed())
        }
        "dec-mul" => {
            let [a, b, scale_s] = args else {
                return Err(invalid(
                    "dec-mul expects 3 args: <a> <b> <scale>".to_owned(),
                ));
            };
            let scale = parse_scale(scale_s, 0)?;
            let da = Dec128::parse(a)?;
            let db = Dec128::parse(b)?;
            Ok(da.mul_round(db, scale)?.format_fixed())
        }
        "dec-div" => {
            let [a, b, scale_s] = args else {
                return Err(invalid(
                    "dec-div expects 3 args: <a> <b> <scale>".to_owned(),
                ));
            };
            let scale = parse_scale(scale_s, 0)?;
            let da = Dec128::parse(a)?;
            let db = Dec128::parse(b)?;
            match da.div_round(db, scale) {
                Ok(res) => Ok(res.format_fixed()),
                Err(MoneyError::DivisionByZero) => Ok("err:div_by_zero".to_owned()),
                Err(e) => Err(e.into()),
            }
        }
        "dec-round" => {
            let [val, scale_s] = args else {
                return Err(invalid(
                    "dec-round expects 2 args: <value> <scale>".to_owned(),
                ));
            };
            let scale = parse_scale(scale_s, 0)?;
            let dv = Dec128::parse(val)?;
            Ok(dv.rescale(scale)?.format_fixed())
        }
        "dec-cmp" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(invalid(
                    "dec-cmp expects 2 or 3 args: <a> <b> [<scale>]".to_owned(),
                ));
            }
            let da = Dec128::parse(args[0])?;
            let db = Dec128::parse(args[1])?;
            let ord = match da.cmp_exact(db) {
                Ordering::Less => "-1",
                Ordering::Equal => "0",
                Ordering::Greater => "1",
            };
            Ok(ord.to_owned())
        }
        "check-balance" => {
            let Some((scale_s, postings)) = args.split_first() else {
                return Err(invalid(
                    "check-balance expects <scale> and at least one posting".to_owned(),
                ));
            };
            let min_scale = parse_scale(scale_s, 0)?;
            let mut totals: BTreeMap<String, Dec128> = BTreeMap::new();
            for item in postings {
                let (commodity, amt_s) = match item.split_once('=') {
                    Some((c, a)) => (c.trim(), a.trim()),
                    None => ("", item.trim()),
                };
                let amt = Dec128::parse(amt_s)?;
                let entry = totals.entry(commodity.to_owned()).or_insert(Dec128 {
                    value: 0,
                    scale: min_scale,
                });
                *entry = entry.add(amt)?;
            }
            for (commodity, sum) in totals {
                if sum.value != 0 {
                    let target_scale = sum.scale.max(min_scale);
                    let formatted = sum.rescale(target_scale)?.format_fixed();
                    return Ok(format!("err:unbalanced:{commodity}:{formatted}"));
                }
            }
            Ok("ok".to_owned())
        }
        "norm-vendor" => {
            let [name] = args else {
                return Err(invalid("norm-vendor expects 1 arg: <name>".to_owned()));
            };
            Ok(normalize_name(name))
        }
        "match-score" => {
            let [va, vb, aa, ab, days_s] = args else {
                return Err(invalid(
                    "match-score expects 5 args: <vendor_a> <vendor_b> <amount_a> <amount_b> <day_diff>"
                        .to_owned(),
                ));
            };
            let amt_a = Dec128::parse(aa)?;
            let amt_b = Dec128::parse(ab)?;
            let day_diff: i64 = days_s
                .trim()
                .parse()
                .map_err(|_| invalid(format!("invalid day_diff `{days_s}`")))?;
            let score = match_score(va, vb, amt_a, amt_b, day_diff);
            Ok(format!(
                "{}:{}:{}",
                score.vendor_score_bp,
                score.combined_bp,
                score.verdict.as_str()
            ))
        }
        other => Err(invalid(format!("unknown op `{other}`"))),
    }
}

/// Evaluates all non-empty, non-comment vectors in `vectors_tsv`
/// (`<expected>\t<op>\t<arg1>[\t...]`), verifies each output against column 0,
/// and returns the canonical output lines in order.
pub fn run_selftest_outputs(vectors_tsv: &str) -> Result<Vec<String>, CoreError> {
    let mut outputs = Vec::new();
    for (idx, raw_line) in vectors_tsv.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.is_empty() || raw_line.starts_with('#') {
            continue;
        }
        let Some((expected, input)) = raw_line.split_once('\t') else {
            return Err(CoreError::InvalidVector {
                line: line_no,
                reason: "missing tab separator between expected output and command".to_owned(),
            });
        };
        let actual = eval_vector_line(input).map_err(|err| match err {
            CoreError::InvalidVector { reason, .. } => CoreError::InvalidVector {
                line: line_no,
                reason,
            },
            other => other,
        })?;
        if actual != expected {
            return Err(CoreError::Mismatch {
                line: line_no,
                expected: expected.to_owned(),
                actual,
                input: input.to_owned(),
            });
        }
        outputs.push(actual);
    }
    Ok(outputs)
}

/// Runs all golden vectors in `vectors_tsv` and returns the number of verified vectors.
pub fn run_selftest(vectors_tsv: &str) -> Result<usize, CoreError> {
    let outputs = run_selftest_outputs(vectors_tsv)?;
    Ok(outputs.len())
}

/// Verifies double-entry balance items by executing `core_bin --batch` with a TSV
/// payload on stdin (zero shell interpolation; strict data/instruction isolation).
///
/// Each item is serialized as `check-balance\t<scale>\t<commodity>=<amount>...`.
/// Returns `Ok(())` iff every line returned by `core_bin` is exactly `"ok"`.
pub fn verify_balances_via_core(
    core_bin: &Path,
    items: &[BalanceCheckItem],
) -> Result<(), CoreError> {
    if items.is_empty() {
        return Ok(());
    }

    let mut payload = String::new();
    for item in items {
        payload.push_str("check-balance\t");
        payload.push_str(&item.scale.to_string());
        for (commodity, amount) in &item.postings {
            let safe_comm = commodity.replace(['\t', '\n', '\r'], " ");
            let safe_amt = amount.replace(['\t', '\n', '\r'], " ");
            payload.push('\t');
            if !safe_comm.is_empty() {
                payload.push_str(&safe_comm);
                payload.push('=');
            }
            payload.push_str(&safe_amt);
        }
        payload.push('\n');
    }

    let mut child = Command::new(core_bin)
        .arg("--batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CoreError::Io(format!("spawn {}: {e}", core_bin.display())))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.as_bytes())
            .map_err(|e| CoreError::Io(format!("write stdin: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| CoreError::Io(format!("wait {}: {e}", core_bin.display())))?;

    if !output.status.success() {
        return Err(CoreError::SubprocessFailed {
            status: output.status.to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }

    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| CoreError::Io(format!("non-UTF-8 stdout: {e}")))?;
    let lines: Vec<&str> = stdout.lines().collect();
    if lines.len() != items.len() {
        return Err(CoreError::LineCountMismatch {
            expected: items.len(),
            got: lines.len(),
        });
    }

    for (index, line) in lines.iter().enumerate() {
        if *line != "ok" {
            return Err(CoreError::Unbalanced {
                index,
                detail: (*line).to_owned(),
            });
        }
    }

    Ok(())
}

fn parse_scale(s: &str, line: usize) -> Result<u8, CoreError> {
    s.trim()
        .parse::<u8>()
        .map_err(|_| CoreError::InvalidVector {
            line,
            reason: format!("invalid scale `{s}`"),
        })
}
