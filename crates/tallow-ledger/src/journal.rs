//! Lossless `hledger 2.0`-compatible journal parser, validator, reporting helpers,
//! and atomic append-only writer.
//!
//! All monetary arithmetic delegates exclusively to [`Dec128`] (no floating-point types).

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::core_verify::BalanceCheckItem;
use crate::money::{Amount, Date, Dec128, MoneyError};

/// Maximum nested `include` depth before aborting to prevent path/symlink bombs.
const MAX_INCLUDE_DEPTH: usize = 32;

/// Monotonic counter for generating unique temp file names in the same directory.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned while parsing, loading, validating, or writing journals.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JournalError {
    /// Syntax error on a specific 1-based line.
    #[error("line {line}: parse error: {message}")]
    Parse {
        /// 1-based source line number.
        line: usize,
        /// Human-readable diagnostic.
        message: String,
    },
    /// Underlying exact decimal or date error.
    #[error("decimal error: {0}")]
    Money(#[from] MoneyError),
    /// A transaction contains zero postings.
    #[error("transaction has no postings on {date} ({description})")]
    EmptyPostings {
        /// Transaction date.
        date: Date,
        /// Transaction description.
        description: String,
    },
    /// More than one posting in a balance group omits its amount.
    #[error("multiple elided posting amounts in transaction on {date} ({description})")]
    MultipleElided {
        /// Transaction date.
        date: Date,
        /// Transaction description.
        description: String,
    },
    /// Cannot infer a single elided amount when explicit postings span multiple commodities.
    #[error("cannot infer elided amount for multi-commodity transaction on {date} ({description})")]
    ElidedMultiCommodity {
        /// Transaction date.
        date: Date,
        /// Transaction description.
        description: String,
    },
    /// Real postings do not sum to zero in `commodity`.
    #[error("unbalanced transaction on {date} ({description}): {commodity} off by {delta}")]
    Unbalanced {
        /// Transaction date.
        date: Date,
        /// Transaction description.
        description: String,
        /// Commodity whose postings failed to sum to zero.
        commodity: String,
        /// Signed imbalance formatted with `Dec128`.
        delta: String,
    },
    /// Balanced virtual postings (`[...]`) do not sum to zero in `commodity`.
    #[error("unbalanced virtual postings on {date} ({description}): {commodity} off by {delta}")]
    UnbalancedVirtual {
        /// Transaction date.
        date: Date,
        /// Transaction description.
        description: String,
        /// Commodity whose balanced virtual postings failed to sum to zero.
        commodity: String,
        /// Signed imbalance formatted with `Dec128`.
        delta: String,
    },
    /// Invalid `@` or `@@` cost notation.
    #[error("invalid cost notation on line {line}: {message}")]
    InvalidCost {
        /// 1-based source line number (0 if validated programmatically).
        line: usize,
        /// Human-readable reason.
        message: String,
    },
    /// Invalid `= <amount>` balance assertion notation.
    #[error("invalid balance assertion on line {line}: {message}")]
    InvalidAssertion {
        /// 1-based source line number.
        line: usize,
        /// Human-readable reason.
        message: String,
    },
    /// An `include` directive formed a cycle.
    #[error("cyclic include detected: {path}")]
    CyclicInclude {
        /// Canonical path that closed the cycle.
        path: PathBuf,
    },
    /// An `include` target (or root journal file) does not exist.
    #[error("missing include file: {path}")]
    MissingInclude {
        /// Path that could not be found.
        path: PathBuf,
    },
    /// Nested `include` depth exceeded [`MAX_INCLUDE_DEPTH`].
    #[error("include depth limit ({max}) exceeded at {path}")]
    IncludeDepthExceeded {
        /// Configured depth limit.
        max: usize,
        /// Path where the limit was exceeded.
        path: PathBuf,
    },
    /// Filesystem I/O failure.
    #[error("I/O error at {path}: {message}")]
    Io {
        /// Path associated with the I/O operation.
        path: PathBuf,
        /// OS error description.
        message: String,
    },
}

/// Optional transaction clearance marker in `hledger` syntax.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TxnStatus {
    /// No status marker.
    #[default]
    Unmarked,
    /// `!` pending marker.
    Pending,
    /// `*` cleared marker.
    Cleared,
}

/// Inline metadata tag extracted from a `; comment` (e.g. `receipt:sha256:abc`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag {
    /// Tag name before the first colon.
    pub key: String,
    /// Tag value after the first colon (may itself contain colons).
    pub value: String,
}

/// Unit (`@`) or total (`@@`) posting cost notation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Cost {
    /// Per-unit cost (`@ <amount>`).
    Unit(Amount),
    /// Total lot cost (`@@ <amount>`).
    Total(Amount),
}

/// Virtual posting wrapper kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum VirtualKind {
    /// Real posting (`Account`).
    #[default]
    None,
    /// Unbalanced virtual posting (`(Account)`).
    Unbalanced,
    /// Balanced virtual posting (`[Account]`).
    Balanced,
}

/// Single posting line within a [`Transaction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Posting {
    /// Account name with virtual wrappers stripped (`(...)` / `[...]`).
    pub account: String,
    /// Virtual posting kind.
    pub virtual_kind: VirtualKind,
    /// Explicit amount, or `None` if elided/implicit.
    pub amount: Option<Amount>,
    /// Optional `@` unit cost or `@@` total cost.
    pub cost: Option<Cost>,
    /// Optional `= <amount>` balance assertion.
    pub assertion: Option<Amount>,
    /// Raw trailing comment text (without leading `;`).
    pub comment: String,
    /// Parsed inline `key:value` tags from `comment` and continuation comment lines.
    pub tags: Vec<Tag>,
    /// Original posting line text (without line terminator).
    pub raw_line: String,
}

/// Double-entry transaction entry parsed from an `hledger` journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// Transaction posting date.
    pub date: Date,
    /// Optional cleared (`*`) or pending (`!`) status.
    pub status: TxnStatus,
    /// Optional `(code)` check/reference identifier.
    pub code: Option<String>,
    /// Payee / description text.
    pub description: String,
    /// Header comment text (without leading `;`), plus any transaction-level comment lines.
    pub comment: String,
    /// Parsed inline `key:value` tags.
    pub tags: Vec<Tag>,
    /// Ordered postings belonging to this transaction.
    pub postings: Vec<Posting>,
    /// Original source lines for lossless inspection (without line terminators).
    pub raw_lines: Vec<String>,
}

/// Top-level journal entry preserving transactions, directives, comments, and blank lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// Parsed double-entry transaction.
    Transaction(Transaction),
    /// Known or unknown directive line(s), preserved verbatim.
    Directive(String),
    /// Comment or blank line preserved verbatim.
    Raw(String),
}

/// Parsed `hledger 2.0`-compatible journal document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Journal {
    /// Ordered entries as they appeared in the source (and included files).
    pub entries: Vec<Entry>,
    /// Declared per-commodity decimal precision from `commodity` directives.
    pub commodities: BTreeMap<String, u8>,
    /// Account aliases from `alias old = new` directives.
    pub aliases: BTreeMap<String, String>,
}

impl Transaction {
    /// Converts this transaction's real postings into a [`BalanceCheckItem`] suitable for
    /// `core_verify::verify_balances_via_core`.
    pub fn to_balance_check_item(
        &self,
        commodities: &BTreeMap<String, u8>,
        default_scale: u8,
    ) -> Result<BalanceCheckItem, JournalError> {
        let resolved = resolve_posting_group(self, VirtualKind::None, commodities)?;
        let mut min_scale = default_scale;
        let postings = resolved
            .into_iter()
            .map(|r| {
                min_scale = min_scale.max(r.bal_qty.scale);
                (r.bal_commodity.to_owned(), r.bal_qty.format_fixed())
            })
            .collect();
        Ok(BalanceCheckItem {
            scale: min_scale,
            postings,
        })
    }
}

/// Parses an `hledger 2.0`-compatible journal string without touching the filesystem.
///
/// Handles both LF and CRLF line endings, preserves unknown directives (`P`, `=`, `~`,
/// `account`, `payee`, etc.), comments, and blank lines verbatim, and collects
/// `commodity` precision declarations and `alias` directives.
pub fn parse_journal(input: &str) -> Result<Journal, JournalError> {
    let mut journal = Journal::default();
    let lines: Vec<&str> = input.lines().collect();
    journal.entries.reserve(lines.len() / 4);
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let line_no = i + 1;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            journal.entries.push(Entry::Raw(line.to_owned()));
            i += 1;
            continue;
        }

        if starts_with_date(line) {
            let (txn, next_i) = parse_transaction(&lines, i)?;
            journal.entries.push(Entry::Transaction(txn));
            i = next_i;
            continue;
        }

        // Handle directives (including indented continuation lines for `~`, `=`, `commodity`, etc.).
        let first_line = line;
        let mut block_lines = vec![first_line];
        i += 1;
        while i < lines.len() {
            let cont = lines[i];
            if cont.starts_with(' ') || cont.starts_with('\t') {
                block_lines.push(cont);
                i += 1;
            } else {
                break;
            }
        }

        record_directive_metadata(&block_lines, line_no, &mut journal)?;
        journal
            .entries
            .push(Entry::Directive(block_lines.join("\n")));
    }

    Ok(journal)
}

/// Loads a journal from `path`, recursively resolving `include <relpath>` directives
/// read-only with canonical-path cycle detection and depth limiting.
pub fn load_with_includes(path: &Path) -> Result<Journal, JournalError> {
    let mut active = HashSet::new();
    load_with_includes_inner(path, &mut active, 0)
}

fn load_with_includes_inner(
    path: &Path,
    active: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Journal, JournalError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(JournalError::IncludeDepthExceeded {
            max: MAX_INCLUDE_DEPTH,
            path: path.to_path_buf(),
        });
    }

    let canonical = fs::canonicalize(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            JournalError::MissingInclude {
                path: path.to_path_buf(),
            }
        } else {
            JournalError::Io {
                path: path.to_path_buf(),
                message: err.to_string(),
            }
        }
    })?;

    if !active.insert(canonical.clone()) {
        return Err(JournalError::CyclicInclude { path: canonical });
    }

    let content = fs::read_to_string(&canonical).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            JournalError::MissingInclude {
                path: canonical.clone(),
            }
        } else {
            JournalError::Io {
                path: canonical.clone(),
                message: err.to_string(),
            }
        }
    })?;

    let parent = canonical.parent().unwrap_or_else(|| Path::new("."));
    let parsed = match parse_journal(&content) {
        Ok(j) => j,
        Err(err) => {
            active.remove(&canonical);
            return Err(err);
        }
    };

    let mut merged = Journal {
        entries: Vec::with_capacity(parsed.entries.len()),
        commodities: BTreeMap::new(),
        aliases: BTreeMap::new(),
    };

    for entry in parsed.entries {
        if let Entry::Directive(ref dir_text) = entry {
            if let Some(target_spec) = parse_include_directive(dir_text) {
                if target_spec.is_empty() {
                    active.remove(&canonical);
                    return Err(JournalError::Parse {
                        line: 0,
                        message: "include directive requires a file path".to_owned(),
                    });
                }
                let target_path = if Path::new(target_spec).is_absolute() {
                    PathBuf::from(target_spec)
                } else {
                    parent.join(target_spec)
                };
                let included = match load_with_includes_inner(&target_path, active, depth + 1) {
                    Ok(j) => j,
                    Err(err) => {
                        active.remove(&canonical);
                        return Err(err);
                    }
                };
                merged.entries.push(entry);
                merged.entries.extend(included.entries);
                for (comm, scale) in included.commodities {
                    merged.commodities.insert(comm, scale);
                }
                for (alias, target) in included.aliases {
                    merged.aliases.insert(alias, target);
                }
                continue;
            }
            let block_lines: Vec<&str> = dir_text.lines().collect();
            if !block_lines.is_empty()
                && let Err(err) = record_directive_metadata(&block_lines, 0, &mut merged)
            {
                active.remove(&canonical);
                return Err(err);
            }
        }
        merged.entries.push(entry);
    }

    active.remove(&canonical);
    Ok(merged)
}

/// Validates a transaction's double-entry balance for real postings and balanced virtual
/// postings (`[...]`).
///
/// - Rejects transactions with zero postings.
/// - Allows at most one elided posting amount per balance group, inferring its value when
///   all explicit postings in that group share a single balancing commodity.
/// - Balances `@` (unit cost) postings in the cost commodity using [`Dec128::mul_round`]
///   with banker's (`half-even`) rounding, and `@@` (total cost) postings in the cost commodity.
/// - Ignores unbalanced virtual postings (`(...)`).
pub fn validate_transaction(
    txn: &Transaction,
    commodities: &BTreeMap<String, u8>,
) -> Result<(), JournalError> {
    if txn.postings.is_empty() {
        return Err(JournalError::EmptyPostings {
            date: txn.date,
            description: txn.description.clone(),
        });
    }

    // Validate real postings without allocating a resolved Vec.
    validate_posting_group(txn, VirtualKind::None, commodities)?;

    // Validate balanced virtual postings separately if present.
    if txn
        .postings
        .iter()
        .any(|p| p.virtual_kind == VirtualKind::Balanced)
    {
        validate_posting_group(txn, VirtualKind::Balanced, commodities)?;
    }

    Ok(())
}

/// Formats a [`Transaction`] into canonical `hledger`-compatible journal text ending in `\n`.
#[must_use]
pub fn format_transaction(txn: &Transaction) -> String {
    let mut out = String::new();
    out.push_str(&txn.date.to_string());
    match txn.status {
        TxnStatus::Unmarked => {}
        TxnStatus::Pending => out.push_str(" !"),
        TxnStatus::Cleared => out.push_str(" *"),
    }
    if let Some(code) = &txn.code
        && !code.is_empty()
    {
        out.push_str(" (");
        out.push_str(code);
        out.push(')');
    }
    if !txn.description.is_empty() {
        out.push(' ');
        out.push_str(&txn.description);
    }

    write_comment_and_tags(&mut out, &txn.comment, &txn.tags);
    out.push('\n');

    for posting in &txn.postings {
        let acct = match posting.virtual_kind {
            VirtualKind::None => posting.account.clone(),
            VirtualKind::Unbalanced => format!("({})", posting.account),
            VirtualKind::Balanced => format!("[{}]", posting.account),
        };

        out.push_str("    ");
        out.push_str(&acct);

        let mut tail = String::new();
        if let Some(amt) = &posting.amount {
            tail.push_str(&format_amount(amt));
        }
        if let Some(cost) = &posting.cost {
            if !tail.is_empty() {
                tail.push(' ');
            }
            match cost {
                Cost::Unit(c) => {
                    tail.push_str("@ ");
                    tail.push_str(&format_amount(c));
                }
                Cost::Total(c) => {
                    tail.push_str("@@ ");
                    tail.push_str(&format_amount(c));
                }
            }
        }
        if let Some(assertion) = &posting.assertion {
            if !tail.is_empty() {
                tail.push(' ');
            }
            tail.push_str("= ");
            tail.push_str(&format_amount(assertion));
        }

        if !tail.is_empty() {
            let pad = if acct.len() < 32 { 32 - acct.len() } else { 2 };
            for _ in 0..pad {
                out.push(' ');
            }
            out.push_str(&tail);
        }

        write_comment_and_tags(&mut out, &posting.comment, &posting.tags);
        out.push('\n');
    }

    out
}

/// Atomically appends `txn` to `path`, preserving all existing file bytes verbatim.
///
/// Writes to a freshly created temporary file in the same directory, calls `sync_all()`,
/// applies `0600` permissions for new files on Unix (or preserves existing permissions),
/// and atomically replaces `path` via `rename()`.
pub fn append_transaction_atomic(path: &Path, txn: &Transaction) -> Result<(), JournalError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let (mut buf, is_new, existing_perms) = match fs::read(path) {
        Ok(bytes) => {
            let perms = fs::metadata(path).ok().map(|m| m.permissions());
            (bytes, false, perms)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => (Vec::new(), true, None),
        Err(err) => {
            return Err(JournalError::Io {
                path: path.to_path_buf(),
                message: err.to_string(),
            });
        }
    };

    if !buf.is_empty() {
        if !buf.ends_with(b"\n") {
            buf.push(b'\n');
        }
        if !buf.ends_with(b"\n\n") && !buf.ends_with(b"\r\n\r\n") {
            buf.push(b'\n');
        }
    }
    buf.extend_from_slice(format_transaction(txn).as_bytes());

    let (tmp_path, mut tmp_file) = create_temp_file(parent, path, is_new, existing_perms)?;

    let write_res = tmp_file.write_all(&buf).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(JournalError::Io {
            path: tmp_path,
            message: err.to_string(),
        });
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(JournalError::Io {
            path: path.to_path_buf(),
            message: format!("rename temp file: {err}"),
        });
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Computes per-`(account, commodity)` real account balances across the journal.
///
/// Resolves single elided postings and applies `alias` directives. Virtual postings
/// (`(...)` and `[...]`) are excluded so balances represent real accounts only.
#[must_use]
pub fn balances(journal: &Journal) -> BTreeMap<(String, String), Dec128> {
    let mut totals: BTreeMap<(Cow<'_, str>, &str), Dec128> = BTreeMap::new();

    for entry in &journal.entries {
        let Entry::Transaction(txn) = entry else {
            continue;
        };
        let Ok(resolved) = resolve_posting_group(txn, VirtualKind::None, &journal.commodities)
        else {
            continue;
        };

        for item in resolved {
            if item.native_commodity.is_empty() {
                continue;
            }
            let acct = resolve_alias(item.account, &journal.aliases);
            let key = (acct, item.native_commodity);
            if let Some(cur) = totals.get_mut(&key) {
                if let Ok(sum) = cur.add(item.native_qty) {
                    *cur = sum;
                }
            } else {
                totals.insert(key, item.native_qty);
            }
        }
    }

    totals
        .into_iter()
        .map(|((acct, comm), qty)| ((acct.into_owned(), comm.to_owned()), qty))
        .collect()
}

/// Computes per-commodity net worth (`Assets` minus liability debt magnitude).
///
/// Because double-entry liabilities carry negative balances (e.g., `-$250.00` on a credit card),
/// net worth is the signed sum of all `Assets` (`Assets` / `Assets:...`) and `Liabilities`
/// (`Liabilities` / `Liabilities:...`) balances per commodity.
#[must_use]
pub fn net_worth(journal: &Journal) -> BTreeMap<String, Dec128> {
    let mut nw: BTreeMap<String, Dec128> = BTreeMap::new();
    for ((account, commodity), qty) in balances(journal) {
        if is_top_account(&account, "Assets") || is_top_account(&account, "Liabilities") {
            nw.entry(commodity)
                .and_modify(|cur| {
                    if let Ok(sum) = cur.add(qty) {
                        *cur = sum;
                    }
                })
                .or_insert(qty);
        }
    }
    nw
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ResolvedPosting<'a> {
    pub(crate) account: &'a str,
    pub(crate) native_commodity: &'a str,
    pub(crate) native_qty: Dec128,
    pub(crate) bal_commodity: &'a str,
    pub(crate) bal_qty: Dec128,
}

enum CommodityTotals<'a> {
    Empty,
    Single(&'a str, Dec128),
    Multi(BTreeMap<&'a str, Dec128>),
}

impl<'a> CommodityTotals<'a> {
    fn add(&mut self, key: &'a str, qty: Dec128) -> Result<(), MoneyError> {
        match self {
            Self::Empty => {
                *self = Self::Single(key, qty);
            }
            Self::Single(existing_key, existing_qty) => {
                if *existing_key == key {
                    *existing_qty = existing_qty.add(qty)?;
                } else {
                    let mut map = BTreeMap::new();
                    map.insert(*existing_key, *existing_qty);
                    map.insert(key, qty);
                    *self = Self::Multi(map);
                }
            }
            Self::Multi(map) => {
                if let Some(cur) = map.get_mut(key) {
                    *cur = cur.add(qty)?;
                } else {
                    map.insert(key, qty);
                }
            }
        }
        Ok(())
    }

    fn check_balance(self, txn: &Transaction, kind: VirtualKind) -> Result<(), JournalError> {
        match self {
            Self::Empty => Ok(()),
            Self::Single(comm, sum) => {
                if sum.value != 0 {
                    return Err(unbalanced_error(txn, kind, comm, sum));
                }
                Ok(())
            }
            Self::Multi(map) => {
                for (comm, sum) in map {
                    if sum.value != 0 {
                        return Err(unbalanced_error(txn, kind, comm, sum));
                    }
                }
                Ok(())
            }
        }
    }
}

fn unbalanced_error(
    txn: &Transaction,
    kind: VirtualKind,
    commodity: &str,
    sum: Dec128,
) -> JournalError {
    let delta = sum.format_fixed();
    if kind == VirtualKind::Balanced {
        JournalError::UnbalancedVirtual {
            date: txn.date,
            description: txn.description.clone(),
            commodity: commodity.to_owned(),
            delta,
        }
    } else {
        JournalError::Unbalanced {
            date: txn.date,
            description: txn.description.clone(),
            commodity: commodity.to_owned(),
            delta,
        }
    }
}

fn validate_posting_group(
    txn: &Transaction,
    kind: VirtualKind,
    commodities: &BTreeMap<String, u8>,
) -> Result<(), JournalError> {
    let mut has_elided = false;
    let mut totals = CommodityTotals::Empty;

    for posting in &txn.postings {
        if posting.virtual_kind != kind {
            continue;
        }
        match &posting.amount {
            None => {
                if has_elided {
                    return Err(JournalError::MultipleElided {
                        date: txn.date,
                        description: txn.description.clone(),
                    });
                }
                has_elided = true;
            }
            Some(amt) => {
                let (bal_comm, bal_qty) =
                    posting_balance_contribution(amt, posting.cost.as_ref(), commodities)?;
                totals.add(bal_comm, bal_qty)?;
            }
        }
    }

    if has_elided {
        match totals {
            CommodityTotals::Multi(ref map) if map.len() > 1 => {
                return Err(JournalError::ElidedMultiCommodity {
                    date: txn.date,
                    description: txn.description.clone(),
                });
            }
            CommodityTotals::Single(_, sum) => {
                let _ = sum.value.checked_neg().ok_or(MoneyError::Overflow)?;
            }
            CommodityTotals::Multi(map) => {
                if let Some((_, sum)) = map.into_iter().next() {
                    let _ = sum.value.checked_neg().ok_or(MoneyError::Overflow)?;
                }
            }
            CommodityTotals::Empty => {}
        }
        return Ok(());
    }

    totals.check_balance(txn, kind)
}

pub(crate) fn resolve_posting_group<'a>(
    txn: &'a Transaction,
    kind: VirtualKind,
    commodities: &BTreeMap<String, u8>,
) -> Result<Vec<ResolvedPosting<'a>>, JournalError> {
    let mut resolved = Vec::with_capacity(txn.postings.len());
    let mut elided_idx: Option<usize> = None;
    let mut totals = CommodityTotals::Empty;

    for posting in &txn.postings {
        if posting.virtual_kind != kind {
            continue;
        }
        match &posting.amount {
            None => {
                if elided_idx.is_some() {
                    return Err(JournalError::MultipleElided {
                        date: txn.date,
                        description: txn.description.clone(),
                    });
                }
                elided_idx = Some(resolved.len());
                resolved.push(ResolvedPosting {
                    account: posting.account.as_str(),
                    native_commodity: "",
                    native_qty: Dec128 { value: 0, scale: 0 },
                    bal_commodity: "",
                    bal_qty: Dec128 { value: 0, scale: 0 },
                });
            }
            Some(amt) => {
                let (bal_comm, bal_qty) =
                    posting_balance_contribution(amt, posting.cost.as_ref(), commodities)?;
                totals.add(bal_comm, bal_qty)?;
                resolved.push(ResolvedPosting {
                    account: posting.account.as_str(),
                    native_commodity: amt.commodity.as_str(),
                    native_qty: amt.qty,
                    bal_commodity: bal_comm,
                    bal_qty,
                });
            }
        }
    }

    if let Some(idx) = elided_idx {
        let single_total = match totals {
            CommodityTotals::Empty => None,
            CommodityTotals::Single(comm, sum) => Some((comm, sum)),
            CommodityTotals::Multi(map) => {
                if map.len() > 1 {
                    return Err(JournalError::ElidedMultiCommodity {
                        date: txn.date,
                        description: txn.description.clone(),
                    });
                }
                map.into_iter().next()
            }
        };
        if let Some((comm, sum)) = single_total {
            let neg_val = sum.value.checked_neg().ok_or(MoneyError::Overflow)?;
            let inferred = Dec128 {
                value: neg_val,
                scale: sum.scale,
            };
            resolved[idx].native_commodity = comm;
            resolved[idx].native_qty = inferred;
            resolved[idx].bal_commodity = comm;
            resolved[idx].bal_qty = inferred;
        }
        return Ok(resolved);
    }

    totals.check_balance(txn, kind)?;
    Ok(resolved)
}

fn posting_balance_contribution<'a>(
    amt: &'a Amount,
    cost: Option<&'a Cost>,
    commodities: &BTreeMap<String, u8>,
) -> Result<(&'a str, Dec128), JournalError> {
    let Some(cost) = cost else {
        return Ok((amt.commodity.as_str(), amt.qty));
    };

    match cost {
        Cost::Unit(unit) => {
            if unit.qty.value < 0 {
                return Err(JournalError::InvalidCost {
                    line: 0,
                    message: "unit cost '@' cannot be negative".to_owned(),
                });
            }
            let target_scale = commodities
                .get(&unit.commodity)
                .copied()
                .unwrap_or(unit.qty.scale);
            let total = amt.qty.mul_round(unit.qty, target_scale)?;
            Ok((unit.commodity.as_str(), total))
        }
        Cost::Total(total) => {
            if total.qty.value < 0 {
                return Err(JournalError::InvalidCost {
                    line: 0,
                    message: "total cost '@@' cannot be negative".to_owned(),
                });
            }
            let signed_value = if amt.qty.value < 0 {
                total.qty.value.checked_neg().ok_or(MoneyError::Overflow)?
            } else {
                total.qty.value
            };
            Ok((
                total.commodity.as_str(),
                Dec128 {
                    value: signed_value,
                    scale: total.qty.scale,
                },
            ))
        }
    }
}

fn starts_with_date(line: &str) -> bool {
    let bytes = line.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let sep = bytes[4];
    if (sep != b'-' && sep != b'/') || bytes[7] != sep {
        return false;
    }
    if bytes.len() > 10 && !bytes[10].is_ascii_whitespace() {
        return false;
    }
    [0, 1, 2, 3, 5, 6, 8, 9]
        .iter()
        .all(|&idx| bytes[idx].is_ascii_digit())
}

fn parse_date_token(token: &str, line_no: usize) -> Result<Date, JournalError> {
    let normalized = if token.contains('/') {
        Cow::Owned(token.replace('/', "-"))
    } else {
        Cow::Borrowed(token)
    };
    Date::parse(&normalized).map_err(|_| JournalError::Parse {
        line: line_no,
        message: format!("invalid transaction date '{token}'"),
    })
}

fn parse_transaction(lines: &[&str], start: usize) -> Result<(Transaction, usize), JournalError> {
    let header_line = lines[start];
    let header_line_no = start + 1;
    let (header_body, header_comment_raw) = split_comment(header_line);
    let header_body = header_body.trim();

    if header_body.len() < 10 {
        return Err(JournalError::Parse {
            line: header_line_no,
            message: "truncated transaction header".to_owned(),
        });
    }
    let date = parse_date_token(&header_body[..10], header_line_no)?;
    let mut rest = header_body[10..].trim_start();

    let status = if rest == "*" {
        rest = "";
        TxnStatus::Cleared
    } else if let Some(after) = rest.strip_prefix("* ") {
        rest = after.trim_start();
        TxnStatus::Cleared
    } else if let Some(after) = rest.strip_prefix("*\t") {
        rest = after.trim_start();
        TxnStatus::Cleared
    } else if rest == "!" {
        rest = "";
        TxnStatus::Pending
    } else if let Some(after) = rest.strip_prefix("! ") {
        rest = after.trim_start();
        TxnStatus::Pending
    } else if let Some(after) = rest.strip_prefix("!\t") {
        rest = after.trim_start();
        TxnStatus::Pending
    } else {
        TxnStatus::Unmarked
    };

    let code = if let Some(after_open) = rest.strip_prefix('(') {
        let Some(close_idx) = after_open.find(')') else {
            return Err(JournalError::Parse {
                line: header_line_no,
                message: "unclosed transaction code '('".to_owned(),
            });
        };
        let c = after_open[..close_idx].trim().to_owned();
        rest = after_open[close_idx + 1..].trim_start();
        Some(c)
    } else {
        None
    };

    let description = rest.trim().to_owned();
    let mut comment = header_comment_raw.trim().to_owned();
    let mut tags = if comment.contains(':') {
        parse_tags(&comment)
    } else {
        Vec::new()
    };
    let mut postings: Vec<Posting> = Vec::with_capacity(2);
    let mut raw_lines = Vec::with_capacity(4);
    raw_lines.push(header_line.to_owned());

    let mut i = start + 1;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }

        raw_lines.push(line.to_owned());
        if let Some(after_semi) = trimmed.strip_prefix(';') {
            let note = after_semi.trim();
            if let Some(last_posting) = postings.last_mut() {
                if !note.is_empty() {
                    if !last_posting.comment.is_empty() {
                        last_posting.comment.push('\n');
                    }
                    last_posting.comment.push_str(note);
                }
                if note.contains(':') {
                    last_posting.tags.extend(parse_tags(note));
                }
            } else {
                if !note.is_empty() {
                    if !comment.is_empty() {
                        comment.push('\n');
                    }
                    comment.push_str(note);
                }
                if note.contains(':') {
                    tags.extend(parse_tags(note));
                }
            }
            i += 1;
            continue;
        }

        let posting = parse_posting(line, i + 1)?;
        postings.push(posting);
        i += 1;
    }

    Ok((
        Transaction {
            date,
            status,
            code,
            description,
            comment,
            tags,
            postings,
            raw_lines,
        },
        i,
    ))
}

fn parse_posting(line: &str, line_no: usize) -> Result<Posting, JournalError> {
    let (body, comment_raw) = split_comment(line);
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(JournalError::Parse {
            line: line_no,
            message: "empty posting line".to_owned(),
        });
    }

    let (acct_raw, rest_raw) = split_account_and_rest(trimmed);
    let (virtual_kind, account) =
        if acct_raw.starts_with('(') && acct_raw.ends_with(')') && acct_raw.len() > 2 {
            (
                VirtualKind::Unbalanced,
                acct_raw[1..acct_raw.len() - 1].trim().to_owned(),
            )
        } else if acct_raw.starts_with('[') && acct_raw.ends_with(']') && acct_raw.len() > 2 {
            (
                VirtualKind::Balanced,
                acct_raw[1..acct_raw.len() - 1].trim().to_owned(),
            )
        } else {
            (VirtualKind::None, acct_raw.trim().to_owned())
        };

    if account.is_empty() {
        return Err(JournalError::Parse {
            line: line_no,
            message: "empty account name".to_owned(),
        });
    }

    let tail = if rest_raw.is_empty() {
        PostingTail::default()
    } else {
        parse_posting_tail(rest_raw, line_no)?
    };

    let comment = comment_raw.trim().to_owned();
    let tags = if comment.contains(':') {
        parse_tags(&comment)
    } else {
        Vec::new()
    };

    Ok(Posting {
        account,
        virtual_kind,
        amount: tail.amount,
        cost: tail.cost,
        assertion: tail.assertion,
        comment,
        tags,
        raw_line: line.to_owned(),
    })
}

#[derive(Default)]
struct PostingTail {
    amount: Option<Amount>,
    cost: Option<Cost>,
    assertion: Option<Amount>,
}

fn split_account_and_rest(trimmed: &str) -> (&str, &str) {
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\t' {
            return (trimmed[..i].trim_end(), trimmed[i + 1..].trim_start());
        }
        if bytes[i] == b' ' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            return (trimmed[..i].trim_end(), trimmed[i + 2..].trim_start());
        }
        i += 1;
    }
    (trimmed, "")
}

fn parse_posting_tail(tail: &str, line_no: usize) -> Result<PostingTail, JournalError> {
    let (before_assert, assertion) = if let Some(eq_idx) = tail.find('=') {
        let lhs = tail[..eq_idx].trim();
        let after_eq = tail[eq_idx + 1..].trim_start();
        // Support strict `==` assertions as well as standard `=`.
        let assert_str = after_eq.strip_prefix('=').unwrap_or(after_eq).trim();
        if assert_str.is_empty() {
            return Err(JournalError::InvalidAssertion {
                line: line_no,
                message: "missing assertion amount after '='".to_owned(),
            });
        }
        let amt =
            parse_amount(assert_str, line_no).map_err(|_| JournalError::InvalidAssertion {
                line: line_no,
                message: format!("invalid assertion amount '{assert_str}'"),
            })?;
        (lhs, Some(amt))
    } else {
        (tail.trim(), None)
    };

    if before_assert.is_empty() {
        return Ok(PostingTail {
            amount: None,
            cost: None,
            assertion,
        });
    }

    let (amt_str, cost) = if let Some(idx) = before_assert.find('@') {
        let is_total = before_assert.as_bytes().get(idx + 1) == Some(&b'@');
        let lhs = before_assert[..idx].trim();
        let rhs = before_assert[idx + if is_total { 2 } else { 1 }..].trim();
        let (op_label, kind_label) = if is_total {
            ("@@", "total")
        } else {
            ("@", "unit")
        };
        if lhs.is_empty() {
            return Err(JournalError::InvalidCost {
                line: line_no,
                message: format!("missing posting amount before '{op_label}'"),
            });
        }
        if rhs.is_empty() {
            return Err(JournalError::InvalidCost {
                line: line_no,
                message: format!("missing cost amount after '{op_label}'"),
            });
        }
        let cost_amt = parse_amount(rhs, line_no).map_err(|_| JournalError::InvalidCost {
            line: line_no,
            message: format!("invalid {kind_label} cost amount '{rhs}'"),
        })?;
        if cost_amt.qty.value < 0 {
            return Err(JournalError::InvalidCost {
                line: line_no,
                message: format!("{kind_label} cost '{op_label}' cannot be negative"),
            });
        }
        let cost = if is_total {
            Cost::Total(cost_amt)
        } else {
            Cost::Unit(cost_amt)
        };
        (lhs, Some(cost))
    } else {
        (before_assert, None)
    };

    let amount = parse_amount(amt_str, line_no)?;
    Ok(PostingTail {
        amount: Some(amount),
        cost,
        assertion,
    })
}

fn parse_amount(input: &str, line_no: usize) -> Result<Amount, JournalError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(JournalError::Parse {
            line: line_no,
            message: "empty amount".to_owned(),
        });
    }

    let (leading_neg, after_lead) = if let Some(rest) = trimmed.strip_prefix('-') {
        (Some(true), rest.trim_start())
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (Some(false), rest.trim_start())
    } else {
        (None, trimmed)
    };

    if after_lead.is_empty() {
        return Err(JournalError::Parse {
            line: line_no,
            message: format!("invalid amount '{input}'"),
        });
    }

    let (commodity, num_raw, neg) = if let Some(after_quote) = after_lead.strip_prefix('"') {
        let Some(end_quote) = after_quote.find('"') else {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("unclosed quoted commodity in '{input}'"),
            });
        };
        let comm = after_quote[..end_quote].to_owned();
        let tail = after_quote[end_quote + 1..].trim_start();
        let (neg, num_str) = resolve_sign(leading_neg, tail, input, line_no)?;
        (comm, num_str, neg)
    } else if starts_with_num_char(after_lead) {
        let num_end = after_lead
            .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ','))
            .unwrap_or(after_lead.len());
        let num_str = &after_lead[..num_end];
        let comm_raw = after_lead[num_end..].trim();
        let comm = unquote_commodity(comm_raw, input, line_no)?;
        if comm.chars().any(char::is_whitespace) {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("invalid trailing text in amount '{input}'"),
            });
        }
        (comm, num_str, leading_neg.unwrap_or(false))
    } else {
        let comm_end = find_commodity_prefix_end(after_lead);
        let comm = after_lead[..comm_end].trim().to_owned();
        let tail = after_lead[comm_end..].trim_start();
        if comm.is_empty() || tail.is_empty() {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("invalid amount '{input}'"),
            });
        }
        let (neg, num_str) = resolve_sign(leading_neg, tail, input, line_no)?;
        (comm, num_str, neg)
    };

    let clean_num = strip_thousands_commas(num_raw).ok_or_else(|| JournalError::Parse {
        line: line_no,
        message: format!("invalid numeric format '{num_raw}' in amount '{input}'"),
    })?;
    let mut qty = Dec128::parse(&clean_num)?;
    if neg && qty.value != 0 {
        qty.value = qty.value.checked_neg().ok_or(MoneyError::Overflow)?;
    }

    Ok(Amount { qty, commodity })
}

fn resolve_sign<'a>(
    leading_neg: Option<bool>,
    tail: &'a str,
    full_input: &str,
    line_no: usize,
) -> Result<(bool, &'a str), JournalError> {
    if let Some(rest) = tail.strip_prefix('-') {
        if leading_neg.is_some() {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("duplicate sign in amount '{full_input}'"),
            });
        }
        Ok((true, rest.trim_start()))
    } else if let Some(rest) = tail.strip_prefix('+') {
        if leading_neg.is_some() {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("duplicate sign in amount '{full_input}'"),
            });
        }
        Ok((false, rest.trim_start()))
    } else {
        Ok((leading_neg.unwrap_or(false), tail))
    }
}

fn starts_with_num_char(s: &str) -> bool {
    matches!(s.as_bytes().first(), Some(b'0'..=b'9' | b'.'))
}

fn find_commodity_prefix_end(s: &str) -> usize {
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() || ch.is_ascii_digit() || ch == '.' {
            return idx;
        }
        if (ch == '+' || ch == '-') && idx > 0 {
            let next = &s[idx + ch.len_utf8()..];
            if starts_with_num_char(next) {
                return idx;
            }
        }
    }
    s.len()
}

fn unquote_commodity(raw: &str, full_input: &str, line_no: usize) -> Result<String, JournalError> {
    if let Some(after) = raw.strip_prefix('"') {
        let Some(end) = after.strip_suffix('"') else {
            return Err(JournalError::Parse {
                line: line_no,
                message: format!("unclosed quoted commodity in '{full_input}'"),
            });
        };
        Ok(end.to_owned())
    } else {
        Ok(raw.to_owned())
    }
}

fn strip_thousands_commas(num: &str) -> Option<Cow<'_, str>> {
    if num.is_empty() {
        return None;
    }
    let (int_part, frac_part) = match num.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (i, Some(f))
        }
        None => (num, None),
    };
    if int_part.is_empty() && frac_part.is_none_or(str::is_empty) {
        return None;
    }

    if !int_part.contains(',') {
        if int_part.bytes().all(|b| b.is_ascii_digit()) {
            return Some(Cow::Borrowed(num));
        }
        return None;
    }

    let mut clean = String::with_capacity(num.len());
    for (idx, group) in int_part.split(',').enumerate() {
        let valid_len = if idx == 0 {
            !group.is_empty() && group.len() <= 3
        } else {
            group.len() == 3
        };
        if !valid_len || !group.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        clean.push_str(group);
    }
    if let Some(frac) = frac_part {
        clean.push('.');
        clean.push_str(frac);
    }
    Some(Cow::Owned(clean))
}

fn split_comment(line: &str) -> (&str, &str) {
    match line.split_once(';') {
        Some((before, after)) => (before, after),
        None => (line, ""),
    }
}

fn parse_tags(comment: &str) -> Vec<Tag> {
    let mut tags = Vec::new();
    for line in comment.lines() {
        for segment in line.split(',') {
            let seg = segment.trim();
            let Some((raw_key, raw_val)) = seg.split_once(':') else {
                continue;
            };
            let key = raw_key.trim();
            if !is_valid_tag_key(key) {
                continue;
            }
            tags.push(Tag {
                key: key.to_owned(),
                value: raw_val.trim().to_owned(),
            });
        }
    }
    tags
}

fn is_valid_tag_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

fn record_directive_metadata(
    block_lines: &[&str],
    line_no: usize,
    journal: &mut Journal,
) -> Result<(), JournalError> {
    let (head, _) = split_comment(block_lines[0]);
    let trimmed = head.trim();

    if let Some(rest) = trimmed
        .strip_prefix("commodity ")
        .or_else(|| trimmed.strip_prefix("commodity\t"))
    {
        let spec = rest.trim();
        if let Ok(amt) = parse_amount(spec, line_no) {
            journal.commodities.insert(amt.commodity, amt.qty.scale);
        } else {
            // Bare commodity name: check indented `format <example>` subdirective.
            for sub in &block_lines[1..] {
                let (sub_body, _) = split_comment(sub);
                let sub_trim = sub_body.trim();
                if let Some(fmt_spec) = sub_trim
                    .strip_prefix("format ")
                    .or_else(|| sub_trim.strip_prefix("format\t"))
                    && let Ok(amt) = parse_amount(fmt_spec.trim(), line_no)
                {
                    journal.commodities.insert(amt.commodity, amt.qty.scale);
                }
            }
        }
    } else if let Some(rest) = trimmed
        .strip_prefix("alias ")
        .or_else(|| trimmed.strip_prefix("alias\t"))
        && let Some((lhs, rhs)) = rest.split_once('=')
    {
        let alias = lhs.trim();
        let target = rhs.trim();
        if !alias.is_empty() && !target.is_empty() {
            journal.aliases.insert(alias.to_owned(), target.to_owned());
        }
    }

    Ok(())
}

fn parse_include_directive(dir_text: &str) -> Option<&str> {
    let first_line = dir_text.lines().next().unwrap_or(dir_text);
    let (body, _) = split_comment(first_line);
    let trimmed = body.trim();
    if trimmed == "include" {
        return Some("");
    }
    trimmed
        .strip_prefix("include ")
        .or_else(|| trimmed.strip_prefix("include\t"))
        .map(str::trim)
}

fn format_amount(amt: &Amount) -> String {
    let formatted_qty = amt.qty.format_fixed();
    if amt.commodity.is_empty() {
        return formatted_qty;
    }
    if matches!(amt.commodity.as_str(), "$" | "€" | "£" | "¥" | "₹" | "¢") {
        if let Some(unsigned) = formatted_qty.strip_prefix('-') {
            format!("-{}{unsigned}", amt.commodity)
        } else {
            format!("{}{formatted_qty}", amt.commodity)
        }
    } else {
        format!("{formatted_qty} {}", amt.commodity)
    }
}

fn write_comment_and_tags(out: &mut String, comment: &str, tags: &[Tag]) {
    let base = comment.trim();
    let existing_tags = parse_tags(base);
    let extra_tags: Vec<String> = tags
        .iter()
        .filter(|tag| !existing_tags.contains(tag))
        .map(|tag| format!("{}:{}", tag.key, tag.value))
        .collect();

    if base.is_empty() {
        if !extra_tags.is_empty() {
            out.push_str("  ; ");
            out.push_str(&extra_tags.join(", "));
        }
        return;
    }

    let mut lines = base.lines();
    let first = lines.next().unwrap_or("").trim_end();
    out.push_str("  ; ");
    out.push_str(first);

    let mut multiline = false;
    for cont in lines {
        multiline = true;
        let trimmed = cont.trim_end();
        if trimmed.is_empty() {
            out.push_str("\n    ;");
        } else {
            out.push_str("\n    ; ");
            out.push_str(trimmed);
        }
    }

    if !extra_tags.is_empty() {
        if multiline {
            out.push_str("\n    ; ");
        } else {
            out.push_str(", ");
        }
        out.push_str(&extra_tags.join(", "));
    }
}

pub(crate) fn resolve_alias<'a>(
    account: &'a str,
    aliases: &'a BTreeMap<String, String>,
) -> Cow<'a, str> {
    if let Some(target) = aliases.get(account) {
        return Cow::Borrowed(target.as_str());
    }
    let mut best: Option<(&str, &str, &str)> = None;
    for (prefix, target) in aliases {
        if let Some(suffix) = account.strip_prefix(prefix.as_str())
            && suffix.starts_with(':')
            && best.is_none_or(|(bp, _, _)| prefix.len() > bp.len())
        {
            best = Some((prefix.as_str(), target.as_str(), suffix));
        }
    }
    if let Some((_, target, suffix)) = best {
        return Cow::Owned(format!("{target}{suffix}"));
    }
    Cow::Borrowed(account)
}

fn is_top_account(account: &str, top: &str) -> bool {
    account == top
        || account
            .strip_prefix(top)
            .is_some_and(|rest| rest.starts_with(':'))
}

fn create_temp_file(
    parent: &Path,
    target: &Path,
    is_new: bool,
    existing_perms: Option<fs::Permissions>,
) -> Result<(PathBuf, File), JournalError> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("journal");

    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(
            ".{file_name}.tmp.{}.{nanos}.{seq}",
            std::process::id()
        ));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mode = if is_new {
                0o600
            } else {
                existing_perms
                    .as_ref()
                    .map(|p| {
                        use std::os::unix::fs::PermissionsExt;
                        p.mode() & 0o777
                    })
                    .unwrap_or(0o600)
            };
            opts.mode(mode);
        }

        match opts.open(&candidate) {
            Ok(file) => {
                // Ensure permissions match on Unix regardless of umask.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let perms = if is_new {
                        fs::Permissions::from_mode(0o600)
                    } else if let Some(ref p) = existing_perms {
                        p.clone()
                    } else {
                        fs::Permissions::from_mode(0o600)
                    };
                    if let Err(err) = file.set_permissions(perms) {
                        drop(file);
                        let _ = fs::remove_file(&candidate);
                        return Err(JournalError::Io {
                            path: candidate,
                            message: format!("set permissions: {err}"),
                        });
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = (is_new, &existing_perms);
                }
                return Ok((candidate, file));
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(JournalError::Io {
                    path: candidate,
                    message: err.to_string(),
                });
            }
        }
    }

    Err(JournalError::Io {
        path: target.to_path_buf(),
        message: "failed to allocate unique temporary file".to_owned(),
    })
}
