//! Ordered merchant categorization rules and deterministic CSV bank importer.
//!
//! No floating-point (`f32`/`f64`) types are used anywhere in this module. All
//! monetary values use exact [`Dec128`] fixed-point arithmetic and similarity scores
//! use integer basis points from [`crate::link`].

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use csv::ReaderBuilder;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::journal::{Entry, Journal, Posting, Tag, Transaction, TxnStatus, VirtualKind};
use crate::link::{MatchScore, MatchVerdict, match_score, normalize_name};
use crate::money::{Amount, Date, Dec128, MoneyError};
use crate::vault::{DocMeta, DocStatus, sha256_hex};

/// Minimum vendor similarity (basis points) required for `--auto-attach-exact`.
pub const AUTO_ATTACH_MIN_VENDOR_BP: u16 = 9_000;

/// Maximum calendar-day delta allowed for `--auto-attach-exact`.
pub const AUTO_ATTACH_MAX_DAYS: u64 = 3;

/// Default counter-account for unmatched negative (outflow) bank rows.
const DEFAULT_EXPENSE_ACCOUNT: &str = "Expenses:Uncategorized";

/// Default counter-account for unmatched positive (inflow) bank rows.
const DEFAULT_INCOME_ACCOUNT: &str = "Income:Uncategorized";

/// Errors produced by rule compilation, TOML loading, or CSV bank import.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RulesError {
    /// CSV syntax or I/O parse error.
    #[error("CSV parse error on row {row}: {message}")]
    Csv {
        /// 1-based data row number (0 if reading headers or stream error).
        row: usize,
        /// Human-readable diagnostic.
        message: String,
    },
    /// Required column index is outside the CSV record.
    #[error("missing column index {col} on row {row} (row has {len} columns)")]
    MissingColumn {
        /// 1-based data row number.
        row: usize,
        /// Requested 0-based column index.
        col: usize,
        /// Number of fields present in the record.
        len: usize,
    },
    /// Date field did not match the configured format or failed calendar validation.
    #[error("invalid date `{value}` on row {row} for format `{format}`")]
    InvalidDate {
        /// 1-based data row number.
        row: usize,
        /// Raw date field value.
        value: String,
        /// Profile `date_format`.
        format: String,
    },
    /// Profile specified a `date_format` pattern that is not supported.
    #[error("unsupported date format `{0}`")]
    UnsupportedDateFormat(String),
    /// Amount field could not be parsed as an exact fixed-point decimal.
    #[error("invalid amount `{value}` on row {row}: {message}")]
    InvalidAmount {
        /// 1-based data row number.
        row: usize,
        /// Raw amount field value.
        value: String,
        /// Parse or overflow reason.
        message: String,
    },
    /// A `RuleKind::Regex` pattern failed to compile with `regex_lite`.
    #[error("invalid regex rule `{pattern}`: {message}")]
    InvalidRegex {
        /// Raw regex pattern from the rule.
        pattern: String,
        /// Regex compiler diagnostic.
        message: String,
    },
    /// Invalid TOML rule or CSV profile configuration.
    #[error("config error: {0}")]
    Config(String),
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {message}")]
    Io {
        /// Path associated with the failure.
        path: PathBuf,
        /// OS error description.
        message: String,
    },
    /// Empty or invalid target bank account name.
    #[error("invalid account: {0}")]
    InvalidAccount(String),
    /// Underlying exact decimal or date error.
    #[error("money error: {0}")]
    Money(#[from] MoneyError),
}

/// Matching mode for a merchant categorization [`Rule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Case-insensitive substring match against the bank row description.
    #[default]
    Contains,
    /// Regular expression match using `regex_lite`.
    Regex,
}

/// Ordered merchant categorization rule (first matching rule wins).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Substring or regular expression pattern.
    pub pattern: String,
    /// Matching mode (`contains` or `regex`).
    #[serde(default)]
    pub kind: RuleKind,
    /// Optional normalized payee name overriding the raw bank description.
    #[serde(default)]
    pub payee: Option<String>,
    /// Counter-account assigned to the imported transaction.
    pub account: String,
    /// Optional tags (`"key:value"` or bare `"name"`, emitted as `tag:name`).
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Column mapping and parsing options for a bank CSV export format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CsvProfile {
    /// Human-readable profile name.
    pub name: String,
    /// 0-based column index containing the transaction date.
    pub date_col: usize,
    /// 0-based column index containing the merchant description.
    pub desc_col: usize,
    /// 0-based column index containing the signed amount.
    pub amount_col: usize,
    /// Whether the first CSV row is a header row.
    pub has_header: bool,
    /// Multiply parsed CSV amounts by `-1` (useful for credit card exports).
    pub negate_amount: bool,
    /// Date format string (e.g. `"%Y-%m-%d"`, `"%m/%d/%Y"`, `"%d/%m/%Y"`).
    pub date_format: String,
    /// Commodity/currency code assigned to imported postings.
    pub commodity: String,
}

impl Default for CsvProfile {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            date_col: 0,
            desc_col: 1,
            amount_col: 2,
            has_header: true,
            negate_amount: false,
            date_format: "%Y-%m-%d".to_owned(),
            commodity: "USD".to_owned(),
        }
    }
}

/// Candidate receipt-to-transaction link discovered during CSV import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuggestedMatch {
    /// Deterministic 12-hex import fingerprint (`; fp:<12hex>`).
    pub fingerprint: String,
    /// Imported bank transaction date.
    pub date: Date,
    /// Transaction description (normalized rule payee if a rule matched).
    pub description: String,
    /// Signed bank row amount posted to the imported account.
    pub amount: Amount,
    /// Matched receipt SHA-256 digest.
    pub doc_sha256: String,
    /// Receipt vendor name, if present.
    pub doc_vendor: Option<String>,
    /// Receipt date.
    pub doc_date: Date,
    /// Receipt total amount.
    pub doc_total: Amount,
    /// Signed day delta (`doc_date - txn_date`).
    pub day_diff: i64,
    /// Vendor similarity and composite score from [`match_score`].
    pub score: MatchScore,
    /// Whether this receipt was automatically attached (`false` for staged suggestions).
    pub auto_attached: bool,
}

/// Result produced by [`import_csv`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportPlan {
    /// New balanced double-entry transactions ready to append.
    pub transactions: Vec<Transaction>,
    /// Fingerprints skipped because they were already present in `existing_fps`.
    pub skipped_fingerprints: Vec<String>,
    /// Staged fuzzy or exact receipt matches that were not auto-attached.
    pub suggested_matches: Vec<SuggestedMatch>,
    /// Number of receipts automatically attached via `; receipt:sha256:<sha>`.
    pub auto_attached_count: usize,
}

#[derive(Debug, Default, Deserialize)]
struct RulesFile {
    #[serde(default, rename = "rule")]
    rules: Vec<Rule>,
}

enum CompiledRule<'a> {
    Contains { lower: String, rule: &'a Rule },
    Regex { regex: Regex, rule: &'a Rule },
}

impl<'a> CompiledRule<'a> {
    fn is_match(&self, text: &str, lower_text: &str) -> bool {
        match self {
            Self::Contains { lower, .. } => lower_text.contains(lower.as_str()),
            Self::Regex { regex, .. } => regex.is_match(text),
        }
    }

    fn rule(&self) -> &'a Rule {
        match self {
            Self::Contains { rule, .. } | Self::Regex { rule, .. } => rule,
        }
    }
}

/// Formats a [`Dec128`] without trailing fractional zeros or a trailing decimal point
/// so `-5`, `-5.00`, and `-5.000` (and `0` / `0.00`) produce identical canonical strings.
fn canonical_decimal_str(qty: Dec128) -> String {
    let s = qty.format_fixed();
    if let Some((int_part, frac_part)) = s.split_once('.') {
        let trimmed = frac_part.trim_end_matches('0');
        if trimmed.is_empty() {
            int_part.to_owned()
        } else {
            format!("{int_part}.{trimmed}")
        }
    } else {
        s
    }
}

/// Computes the deterministic 12-character lowercase hex SHA-256 fingerprint prefix
/// for a bank CSV row: `SHA256("{account}|{date}|{canonical_qty}|{norm_desc}|{occ_idx}")[..12]`.
#[must_use]
pub fn compute_fingerprint(
    account: &str,
    date: Date,
    qty: Dec128,
    norm_desc: &str,
    occ_idx: usize,
) -> String {
    let canonical_qty = canonical_decimal_str(qty);
    let payload = format!("{account}|{date}|{canonical_qty}|{norm_desc}|{occ_idx}");
    sha256_hex(payload.as_bytes())[..12].to_owned()
}

/// Extracts all `; fp:<value>` tag values from transactions and postings in `journal`.
#[must_use]
pub fn existing_fingerprints(journal: &Journal) -> HashSet<String> {
    let mut fps = HashSet::new();
    for entry in &journal.entries {
        if let Entry::Transaction(txn) = entry {
            for tag in txn
                .tags
                .iter()
                .chain(txn.postings.iter().flat_map(|p| p.tags.iter()))
            {
                if tag.key == "fp" && !tag.value.is_empty() {
                    fps.insert(tag.value.clone());
                }
            }
        }
    }
    fps
}

/// Extracts all linked SHA-256 digests from `; receipt:sha256:<sha>` tags in `journal`.
#[must_use]
pub fn existing_receipt_shas(journal: &Journal) -> HashSet<String> {
    let mut shas = HashSet::new();
    for entry in &journal.entries {
        if let Entry::Transaction(txn) = entry {
            for tag in txn
                .tags
                .iter()
                .chain(txn.postings.iter().flat_map(|p| p.tags.iter()))
            {
                if tag.key == "receipt"
                    && let Some(hex) = tag.value.strip_prefix("sha256:")
                    && !hex.is_empty()
                {
                    shas.insert(hex.to_owned());
                }
            }
        }
    }
    shas
}

/// Parses ordered merchant rules from TOML text (`[[rule]]` array of tables).
pub fn load_rules_toml(toml_str: &str) -> Result<Vec<Rule>, RulesError> {
    let parsed: RulesFile = toml::from_str(toml_str)
        .map_err(|e| RulesError::Config(format!("parse merchant rules: {e}")))?;
    Ok(parsed.rules)
}

/// Reads and parses ordered merchant rules from a TOML file on disk.
pub fn load_rules_file(path: &Path) -> Result<Vec<Rule>, RulesError> {
    let text = fs::read_to_string(path).map_err(|e| RulesError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    load_rules_toml(&text)
}

/// Parses a [`CsvProfile`] from TOML text.
pub fn load_csv_profile_toml(toml_str: &str) -> Result<CsvProfile, RulesError> {
    toml::from_str(toml_str).map_err(|e| RulesError::Config(format!("parse CSV profile: {e}")))
}

/// Reads and parses a [`CsvProfile`] from a TOML file on disk.
pub fn load_csv_profile_file(path: &Path) -> Result<CsvProfile, RulesError> {
    let text = fs::read_to_string(path).map_err(|e| RulesError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    load_csv_profile_toml(&text)
}

/// Parses a bank CSV string, deduplicates rows using `occ_idx`-scoped SHA-256 fingerprints,
/// categorizes entries via ordered `rules` (first match wins), and matches against vault `docs`.
///
/// When `auto_attach_exact` is `false`, all receipt matches are staged in
/// [`ImportPlan::suggested_matches`] without attaching `; receipt:sha256:...` tags.
/// When `auto_attach_exact` is `true`, a receipt is auto-attached only when:
/// - receipt status is [`DocStatus::Ready`] and both `date` and `total` are present
/// - commodity is non-empty and matches `profile.commodity`
/// - `|doc_total| == |row_amount|` exactly
/// - `vendor_score_bp >= 9000`
/// - `|day_diff| <= 3`
/// - no other distinct eligible receipt ties on `(combined_bp, vendor_score_bp, |day_diff|)`
/// - the receipt has not already been auto-attached to another row in this import
pub fn import_csv(
    csv_str: &str,
    account: &str,
    profile: &CsvProfile,
    rules: &[Rule],
    existing_fps: &HashSet<String>,
    docs: &[DocMeta],
    auto_attach_exact: bool,
) -> Result<ImportPlan, RulesError> {
    let account = account.trim();
    if account.is_empty() {
        return Err(RulesError::InvalidAccount(
            "account cannot be empty".to_owned(),
        ));
    }

    // Validate date format and compile all regex rules up front so errors always surface.
    let date_kind = DateFormatKind::parse(&profile.date_format)?;
    let compiled_rules = compile_rules(rules)?;

    let mut reader = ReaderBuilder::new()
        .has_headers(profile.has_header)
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(csv_str.as_bytes());

    let mut occ_counts: HashMap<(String, Date, String, String), usize> = HashMap::new();
    let mut used_auto_shas: HashSet<String> = HashSet::new();
    let mut plan = ImportPlan::default();

    for (idx, record_res) in reader.records().enumerate() {
        let row_num = idx + 1;
        let record = record_res.map_err(|e| RulesError::Csv {
            row: row_num,
            message: e.to_string(),
        })?;

        let raw_date = record
            .get(profile.date_col)
            .ok_or(RulesError::MissingColumn {
                row: row_num,
                col: profile.date_col,
                len: record.len(),
            })?;
        let raw_desc = record
            .get(profile.desc_col)
            .ok_or(RulesError::MissingColumn {
                row: row_num,
                col: profile.desc_col,
                len: record.len(),
            })?;
        let raw_amt = record
            .get(profile.amount_col)
            .ok_or(RulesError::MissingColumn {
                row: row_num,
                col: profile.amount_col,
                len: record.len(),
            })?;

        let date = parse_date_with_format(raw_date, date_kind, &profile.date_format, row_num)?;
        let desc_trimmed = sanitize_single_line(raw_desc);
        let norm_desc = normalize_name(&desc_trimmed);

        let mut qty = parse_csv_amount(raw_amt, row_num)?;
        if profile.negate_amount {
            let neg_val = qty
                .value
                .checked_neg()
                .ok_or_else(|| RulesError::InvalidAmount {
                    row: row_num,
                    value: raw_amt.to_owned(),
                    message: "decimal arithmetic overflow".to_owned(),
                })?;
            qty = Dec128 {
                value: neg_val,
                scale: qty.scale,
            };
        }

        let canonical_qty = canonical_decimal_str(qty);
        let occ_key = (account.to_owned(), date, canonical_qty, norm_desc.clone());
        let occ_idx = *occ_counts.get(&occ_key).unwrap_or(&0);
        occ_counts.insert(occ_key, occ_idx + 1);

        let fp = compute_fingerprint(account, date, qty, &norm_desc, occ_idx);
        if existing_fps.contains(&fp) {
            plan.skipped_fingerprints.push(fp);
            continue;
        }

        let desc_lower = desc_trimmed.to_lowercase();
        let matched_rule = compiled_rules
            .iter()
            .find(|cr| cr.is_match(&desc_trimmed, &desc_lower))
            .map(CompiledRule::rule);

        let (payee, counter_account, rule_tags) = match matched_rule {
            Some(rule) => {
                let payee = rule
                    .payee
                    .as_deref()
                    .map(sanitize_single_line)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| desc_trimmed.clone());
                (payee, rule.account.trim().to_owned(), rule.tags.as_slice())
            }
            None => {
                let fallback = if qty.value > 0 {
                    DEFAULT_INCOME_ACCOUNT
                } else {
                    DEFAULT_EXPENSE_ACCOUNT
                };
                (desc_trimmed.clone(), fallback.to_owned(), [].as_slice())
            }
        };

        let mut tags = vec![
            Tag {
                key: "fp".to_owned(),
                value: fp.clone(),
            },
            Tag {
                key: "imported".to_owned(),
                value: "csv".to_owned(),
            },
        ];
        for raw_tag in rule_tags {
            if let Some(tag) = parse_rule_tag(raw_tag) {
                tags.push(tag);
            }
        }

        let commodity = profile.commodity.trim().to_owned();
        if let Some(candidate) = find_best_receipt_match(
            docs,
            &desc_trimmed,
            &payee,
            date,
            qty,
            &commodity,
            &used_auto_shas,
        ) {
            let can_auto_attach =
                auto_attach_exact && candidate.auto_eligible && !candidate.ambiguous_auto;

            if can_auto_attach {
                tags.push(Tag {
                    key: "receipt".to_owned(),
                    value: format!("sha256:{}", candidate.doc.sha256),
                });
                used_auto_shas.insert(candidate.doc.sha256.clone());
                plan.auto_attached_count += 1;
            } else {
                plan.suggested_matches.push(SuggestedMatch {
                    fingerprint: fp,
                    date,
                    description: payee.clone(),
                    amount: Amount {
                        qty,
                        commodity: commodity.clone(),
                    },
                    doc_sha256: candidate.doc.sha256.clone(),
                    doc_vendor: candidate.doc.vendor.clone(),
                    doc_date: candidate.doc_date,
                    doc_total: candidate.doc_total,
                    day_diff: candidate.day_diff,
                    score: candidate.score,
                    auto_attached: false,
                });
            }
        }

        let neg_val = qty
            .value
            .checked_neg()
            .ok_or_else(|| RulesError::InvalidAmount {
                row: row_num,
                value: raw_amt.to_owned(),
                message: "decimal arithmetic overflow".to_owned(),
            })?;
        let neg_qty = Dec128 {
            value: neg_val,
            scale: qty.scale,
        };

        let txn = Transaction {
            date,
            status: TxnStatus::Unmarked,
            code: None,
            description: payee,
            comment: String::new(),
            tags,
            postings: vec![
                Posting {
                    account: account.to_owned(),
                    virtual_kind: VirtualKind::None,
                    amount: Some(Amount {
                        qty,
                        commodity: commodity.clone(),
                    }),
                    cost: None,
                    assertion: None,
                    comment: String::new(),
                    tags: Vec::new(),
                    raw_line: String::new(),
                },
                Posting {
                    account: counter_account,
                    virtual_kind: VirtualKind::None,
                    amount: Some(Amount {
                        qty: neg_qty,
                        commodity,
                    }),
                    cost: None,
                    assertion: None,
                    comment: String::new(),
                    tags: Vec::new(),
                    raw_line: String::new(),
                },
            ],
            raw_lines: Vec::new(),
        };
        plan.transactions.push(txn);
    }

    Ok(plan)
}

struct ReceiptCandidate<'a> {
    doc: &'a DocMeta,
    doc_date: Date,
    doc_total: Amount,
    day_diff: i64,
    score: MatchScore,
    auto_eligible: bool,
    ambiguous_auto: bool,
}

fn find_best_receipt_match<'a>(
    docs: &'a [DocMeta],
    raw_desc: &str,
    payee: &str,
    row_date: Date,
    row_qty: Dec128,
    row_commodity: &str,
    used_auto_shas: &HashSet<String>,
) -> Option<ReceiptCandidate<'a>> {
    let mut best: Option<ReceiptCandidate<'a>> = None;
    let mut auto_best_key: Option<(u16, u16, u64)> = None;
    let mut auto_best_sha: Option<&'a str> = None;
    let mut auto_tied = false;

    for doc in docs {
        if doc.status == DocStatus::Approved || used_auto_shas.contains(&doc.sha256) {
            continue;
        }
        let Some(doc_date) = doc.date else {
            continue;
        };
        let Some(doc_total) = doc.total.clone() else {
            continue;
        };

        let doc_comm = doc_total.commodity.trim();
        let row_comm = row_commodity.trim();
        if !doc_comm.is_empty() && !row_comm.is_empty() && doc_comm != row_comm {
            continue;
        }
        let commodity_matches = !doc_comm.is_empty() && doc_comm == row_comm;

        let vendor = doc.vendor.as_deref().unwrap_or("");
        let day_diff = doc_date.days_since(&row_date);

        let score_raw = match_score(vendor, raw_desc, doc_total.qty, row_qty, day_diff);
        let score = if payee != raw_desc {
            let score_payee = match_score(vendor, payee, doc_total.qty, row_qty, day_diff);
            if (score_payee.combined_bp, score_payee.vendor_score_bp)
                > (score_raw.combined_bp, score_raw.vendor_score_bp)
            {
                score_payee
            } else {
                score_raw
            }
        } else {
            score_raw
        };

        if score.verdict == MatchVerdict::No {
            continue;
        }

        let exact_amount = dec_abs_eq(doc_total.qty, row_qty);
        let auto_eligible = doc.status == DocStatus::Ready
            && exact_amount
            && commodity_matches
            && score.vendor_score_bp >= AUTO_ATTACH_MIN_VENDOR_BP
            && day_diff.unsigned_abs() <= AUTO_ATTACH_MAX_DAYS;

        if auto_eligible {
            let rank = (
                score.combined_bp,
                score.vendor_score_bp,
                day_diff.unsigned_abs(),
            );
            match auto_best_key {
                None => {
                    auto_best_key = Some(rank);
                    auto_best_sha = Some(doc.sha256.as_str());
                    auto_tied = false;
                }
                Some(prev) => {
                    let cmp_rank = (rank.0, rank.1, std::cmp::Reverse(rank.2));
                    let cmp_prev = (prev.0, prev.1, std::cmp::Reverse(prev.2));
                    match cmp_rank.cmp(&cmp_prev) {
                        Ordering::Greater => {
                            auto_best_key = Some(rank);
                            auto_best_sha = Some(doc.sha256.as_str());
                            auto_tied = false;
                        }
                        Ordering::Equal if auto_best_sha != Some(doc.sha256.as_str()) => {
                            auto_tied = true;
                        }
                        Ordering::Equal | Ordering::Less => {}
                    }
                }
            }
        }

        let candidate = ReceiptCandidate {
            doc,
            doc_date,
            doc_total,
            day_diff,
            score,
            auto_eligible,
            ambiguous_auto: false,
        };

        let replace = match &best {
            None => true,
            Some(curr) => {
                let c_key = (
                    candidate.auto_eligible,
                    candidate.score.combined_bp,
                    candidate.score.vendor_score_bp,
                    std::cmp::Reverse(candidate.day_diff.unsigned_abs()),
                    std::cmp::Reverse(candidate.doc.sha256.as_str()),
                );
                let b_key = (
                    curr.auto_eligible,
                    curr.score.combined_bp,
                    curr.score.vendor_score_bp,
                    std::cmp::Reverse(curr.day_diff.unsigned_abs()),
                    std::cmp::Reverse(curr.doc.sha256.as_str()),
                );
                c_key > b_key
            }
        };
        if replace {
            best = Some(candidate);
        }
    }

    if let Some(ref mut winner) = best
        && winner.auto_eligible
        && auto_tied
    {
        winner.ambiguous_auto = true;
    }

    best
}

fn dec_abs_eq(a: Dec128, b: Dec128) -> bool {
    match (a.value.checked_abs(), b.value.checked_abs()) {
        (Some(va), Some(vb)) => {
            let abs_a = Dec128 {
                value: va,
                scale: a.scale,
            };
            let abs_b = Dec128 {
                value: vb,
                scale: b.scale,
            };
            abs_a.cmp_exact(abs_b) == Ordering::Equal
        }
        _ => a.scale == b.scale && a.value.unsigned_abs() == b.value.unsigned_abs(),
    }
}

fn compile_rules(rules: &[Rule]) -> Result<Vec<CompiledRule<'_>>, RulesError> {
    let mut compiled = Vec::with_capacity(rules.len());
    for rule in rules {
        if rule.account.trim().is_empty() {
            return Err(RulesError::InvalidAccount(format!(
                "rule `{}` has empty account",
                rule.pattern
            )));
        }
        match rule.kind {
            RuleKind::Contains => compiled.push(CompiledRule::Contains {
                lower: rule.pattern.to_lowercase(),
                rule,
            }),
            RuleKind::Regex => {
                let regex = Regex::new(&rule.pattern).map_err(|e| RulesError::InvalidRegex {
                    pattern: rule.pattern.clone(),
                    message: e.to_string(),
                })?;
                compiled.push(CompiledRule::Regex { regex, rule });
            }
        }
    }
    Ok(compiled)
}

fn parse_rule_tag(raw: &str) -> Option<Tag> {
    let cleaned = sanitize_single_line(raw).replace([',', ';'], " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((k, v)) = trimmed.split_once(':') {
        let key = k.trim();
        if key.is_empty() {
            return None;
        }
        Some(Tag {
            key: key.to_owned(),
            value: v.trim().to_owned(),
        })
    } else {
        Some(Tag {
            key: "tag".to_owned(),
            value: trimmed.to_owned(),
        })
    }
}

fn sanitize_single_line(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' | ';' => ' ',
            other => other,
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_csv_amount(raw: &str, row_num: usize) -> Result<Dec128, RulesError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RulesError::InvalidAmount {
            row: row_num,
            value: raw.to_owned(),
            message: "empty amount".to_owned(),
        });
    }

    // Strip optional leading '$' after optional sign, e.g. "-$12.34" or "$12.34".
    let (sign, rest) = if let Some(after) = trimmed.strip_prefix('-') {
        ("-", after.trim_start())
    } else if let Some(after) = trimmed.strip_prefix('+') {
        ("+", after.trim_start())
    } else {
        ("", trimmed)
    };
    let rest = rest.strip_prefix('$').unwrap_or(rest).trim_start();

    let normalized = if rest.contains(',') {
        let Some(stripped) = strip_valid_thousands_commas(rest) else {
            return Err(RulesError::InvalidAmount {
                row: row_num,
                value: raw.to_owned(),
                message: "invalid comma grouping".to_owned(),
            });
        };
        format!("{sign}{stripped}")
    } else {
        format!("{sign}{rest}")
    };

    Dec128::parse(&normalized).map_err(|e| RulesError::InvalidAmount {
        row: row_num,
        value: raw.to_owned(),
        message: e.to_string(),
    })
}

fn strip_valid_thousands_commas(num: &str) -> Option<String> {
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) if !f.contains(',') && !f.contains('.') => (i, Some(f)),
        Some(_) => return None,
        None => (num, None),
    };
    let mut groups = int_part.split(',');
    let first = groups.next()?;
    if first.is_empty() || first.len() > 3 || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut out = String::with_capacity(num.len());
    out.push_str(first);
    for g in groups {
        if g.len() != 3 || !g.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out.push_str(g);
    }
    if let Some(frac) = frac_part {
        out.push('.');
        out.push_str(frac);
    }
    Some(out)
}

#[derive(Debug, Clone, Copy)]
enum DateFormatKind {
    Ymd(char),
    Mdy(char),
    Dmy(char),
}

impl DateFormatKind {
    fn parse(fmt: &str) -> Result<Self, RulesError> {
        match fmt.trim() {
            "%Y-%m-%d" => Ok(Self::Ymd('-')),
            "%Y/%m/%d" => Ok(Self::Ymd('/')),
            "%Y.%m.%d" => Ok(Self::Ymd('.')),
            "%m/%d/%Y" => Ok(Self::Mdy('/')),
            "%m-%d-%Y" => Ok(Self::Mdy('-')),
            "%d/%m/%Y" => Ok(Self::Dmy('/')),
            "%d-%m-%Y" => Ok(Self::Dmy('-')),
            "%d.%m.%Y" => Ok(Self::Dmy('.')),
            other => Err(RulesError::UnsupportedDateFormat(other.to_owned())),
        }
    }
}

fn parse_date_with_format(
    raw: &str,
    kind: DateFormatKind,
    fmt: &str,
    row_num: usize,
) -> Result<Date, RulesError> {
    let err = || RulesError::InvalidDate {
        row: row_num,
        value: raw.to_owned(),
        format: fmt.to_owned(),
    };
    let (sep, order) = match kind {
        DateFormatKind::Ymd(s) => (s, 0),
        DateFormatKind::Mdy(s) => (s, 1),
        DateFormatKind::Dmy(s) => (s, 2),
    };
    let parts: Vec<&str> = raw.trim().split(sep).collect();
    if parts.len() != 3 {
        return Err(err());
    }
    let (y_s, m_s, d_s) = match order {
        0 => (parts[0], parts[1], parts[2]),
        1 => (parts[2], parts[0], parts[1]),
        _ => (parts[2], parts[1], parts[0]),
    };
    if y_s.len() != 4
        || !(1..=2).contains(&m_s.len())
        || !(1..=2).contains(&d_s.len())
        || !y_s.bytes().all(|b| b.is_ascii_digit())
        || !m_s.bytes().all(|b| b.is_ascii_digit())
        || !d_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(err());
    }
    let iso = format!("{y_s}-{m_s:0>2}-{d_s:0>2}");
    Date::parse(&iso).map_err(|_| err())
}
