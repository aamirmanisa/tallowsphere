//! Monthly rollover budgets, derived virtual savings goals (piggy banks),
//! and deterministic recurring transaction queue.
//!
//! No floating-point (`f32`/`f64`) types are used anywhere in this module. All
//! monetary math delegates exclusively to [`Dec128`] exact fixed-point arithmetic.
//! Virtual savings goals are purely derived from real journal balances and never
//! mutate `ledger.journal`.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::journal::{
    Cost, Entry, Journal, JournalError, Posting, Tag, Transaction, TxnStatus, VirtualKind,
    append_transaction_atomic, balances, load_with_includes, validate_transaction,
};
use crate::money::{Amount, Date, Dec128, MoneyError};
use crate::vault::sha256_hex;

/// Monotonic counter for unique atomic temporary filenames.
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors produced by budget/goal/recurring configuration loading, parsing, or persistence.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetError {
    /// Invalid or malformed TOML configuration.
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
    /// Invalid `YYYY-MM` period string.
    #[error("invalid period '{0}' (expected YYYY-MM)")]
    InvalidPeriod(String),
    /// Invalid user argument or duplicate action.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Requested recurring template id was not found.
    #[error("recurring template not found: '{0}'")]
    NotFound(String),
    /// Underlying journal error.
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
    /// Underlying exact decimal or date error.
    #[error("money error: {0}")]
    Money(#[from] MoneyError),
}

/// Monthly budget carry-forward behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Rollover {
    /// Reset every month with zero carry-forward.
    None,
    /// Carry positive surplus forward; clamp overspend to zero.
    #[default]
    Positive,
    /// Carry both surplus and negative overspend forward (envelope budgeting).
    All,
}

impl Rollover {
    /// Returns the lowercase canonical string name (`"none"`, `"positive"`, or `"all"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Positive => "positive",
            Self::All => "all",
        }
    }
}

/// Configured monthly spending budget for an account prefix and commodity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetLine {
    /// Account or prefix matched segment-wise (e.g. `Expenses:Food`).
    pub account: String,
    /// Monthly budget limit (positive exact decimal).
    pub monthly_limit: Dec128,
    /// Commodity code isolated from all other commodities.
    pub commodity: String,
    /// Rollover carry policy between consecutive months.
    pub rollover: Rollover,
}

/// Computed budget snapshot for a single [`BudgetLine`] at month `up_to`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetStatus {
    /// Configured budget account prefix.
    pub account: String,
    /// Commodity code.
    pub commodity: String,
    /// Target calendar month `(year, month)`.
    pub month: (i32, u8),
    /// Configured monthly limit.
    pub monthly_limit: Dec128,
    /// Balance carried in from the previous month.
    pub carried_in: Dec128,
    /// Total funds available this month (`carried_in + monthly_limit`).
    pub available: Dec128,
    /// Net spend this month (refunds/reimbursements reduce spend).
    pub spent: Dec128,
    /// Remaining budget at month end (`available - spent`).
    pub remaining: Dec128,
    /// Amount carried into the following month under `rollover`.
    pub carry_out: Dec128,
    /// Active rollover policy.
    pub rollover: Rollover,
}

/// Derived virtual savings goal (piggy bank) tracked against account balances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavingsGoal {
    /// Display name of the goal.
    pub name: String,
    /// Account or segment prefix whose real balances fund this goal.
    pub account_prefix: String,
    /// Target savings amount.
    pub target: Dec128,
    /// Commodity code isolated from all other commodities.
    pub commodity: String,
}

/// Derived progress snapshot for a single [`SavingsGoal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalStatus {
    /// Display name of the goal.
    pub name: String,
    /// Configured account prefix.
    pub account_prefix: String,
    /// Current real balance across matching accounts in `commodity`.
    pub current: Dec128,
    /// Configured target amount.
    pub target: Dec128,
    /// Remaining amount needed (`max(target - current, 0)`).
    pub remaining: Dec128,
    /// Commodity code.
    pub commodity: String,
    /// Integer progress in basis points (`0..=10000`), computed without floats.
    pub progress_bp: u16,
}

/// Configured monthly recurring transaction template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecurringTemplate {
    /// Unique template identifier (no `:`, `,`, or whitespace).
    pub id: String,
    /// Transaction description/payee.
    pub description: String,
    /// Debit (receiving) account name.
    pub debit_account: String,
    /// Credit (source) account name.
    pub credit_account: String,
    /// Transaction amount (positive exact decimal).
    pub amount: Dec128,
    /// Commodity code.
    pub commodity: String,
    /// Preferred day of month (`1..=31`), clamped to end-of-month when shorter.
    pub day_of_month: u8,
    /// Optional earliest month `(year, month)` to scan for missed periods.
    /// When `None`, only the current month of `today` is checked once due.
    pub start_ym: Option<(i32, u8)>,
    /// Explicitly skipped periods in `YYYY-MM` format.
    pub skipped_periods: Vec<String>,
}

/// Due or past-due recurring item awaiting confirmation or skip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecurring {
    /// Template identifier.
    pub id: String,
    /// Period string (`YYYY-MM`).
    pub period: String,
    /// Clamped calendar due date within `period`.
    pub due_date: Date,
    /// Transaction description/payee.
    pub description: String,
    /// Debit account name.
    pub debit_account: String,
    /// Credit account name.
    pub credit_account: String,
    /// Transaction amount.
    pub amount: Dec128,
    /// Commodity code.
    pub commodity: String,
}

/// Parsed contents of `budgets.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetsConfig {
    /// Monthly budget lines (`[[budgets]]`).
    pub budgets: Vec<BudgetLine>,
    /// Virtual savings goals (`[[goals]]`).
    pub goals: Vec<SavingsGoal>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct BudgetsFile {
    #[serde(default)]
    budgets: Vec<BudgetLineFile>,
    #[serde(default)]
    goals: Vec<SavingsGoalFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BudgetLineFile {
    account: String,
    monthly_limit: String,
    commodity: String,
    #[serde(default)]
    rollover: Rollover,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavingsGoalFile {
    name: String,
    account_prefix: String,
    target: String,
    commodity: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RecurringFile {
    #[serde(default)]
    recurring: Vec<RecurringTemplateFile>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RecurringTemplateFile {
    id: String,
    description: String,
    debit_account: String,
    credit_account: String,
    amount: String,
    commodity: String,
    day_of_month: u8,
    #[serde(default)]
    start_ym: Option<String>,
    #[serde(default)]
    skipped_periods: Vec<String>,
}

/// Computes monthly budget status for every line in `budgets` up to and including `up_to`.
///
/// Walks chronologically from the earliest matching transaction month (up to `up_to`),
/// applying the line's [`Rollover`] rule across every intervening calendar month.
/// Unbalanced virtual postings (`VirtualKind::Unbalanced`) and other commodities are ignored.
#[must_use]
pub fn compute_budget_status(
    budgets: &[BudgetLine],
    journal: &Journal,
    up_to: (i32, u8),
) -> Vec<BudgetStatus> {
    let postings = collect_budget_postings(journal, up_to);

    budgets
        .iter()
        .map(|budget| {
            let zero = Dec128 {
                value: 0,
                scale: budget.monthly_limit.scale,
            };
            let mut monthly_spend: BTreeMap<(i32, u8), Dec128> = BTreeMap::new();
            for (ym, acct, comm, qty) in &postings {
                if comm == &budget.commodity && account_matches_prefix(acct, &budget.account) {
                    monthly_spend
                        .entry(*ym)
                        .and_modify(|cur| {
                            if let Ok(sum) = cur.add(*qty) {
                                *cur = sum;
                            }
                        })
                        .or_insert_with(|| zero.add(*qty).unwrap_or(*qty));
                }
            }

            let Some(&first_ym) = monthly_spend.keys().next() else {
                let remaining = budget.monthly_limit;
                let carry_out = compute_carry(remaining, budget.rollover, zero);
                return BudgetStatus {
                    account: budget.account.clone(),
                    commodity: budget.commodity.clone(),
                    month: up_to,
                    monthly_limit: budget.monthly_limit,
                    carried_in: zero,
                    available: budget.monthly_limit,
                    spent: zero,
                    remaining,
                    carry_out,
                    rollover: budget.rollover,
                };
            };

            let mut carried = zero;
            let mut ym = first_ym;
            let mut last = BudgetStatus {
                account: budget.account.clone(),
                commodity: budget.commodity.clone(),
                month: up_to,
                monthly_limit: budget.monthly_limit,
                carried_in: zero,
                available: budget.monthly_limit,
                spent: zero,
                remaining: budget.monthly_limit,
                carry_out: zero,
                rollover: budget.rollover,
            };

            while ym <= up_to {
                let spent = monthly_spend.get(&ym).copied().unwrap_or(zero);
                let available = carried.add(budget.monthly_limit).unwrap_or(carried);
                let remaining = available.sub(spent).unwrap_or(available);
                let carry_out = compute_carry(remaining, budget.rollover, zero);
                last = BudgetStatus {
                    account: budget.account.clone(),
                    commodity: budget.commodity.clone(),
                    month: ym,
                    monthly_limit: budget.monthly_limit,
                    carried_in: carried,
                    available,
                    spent,
                    remaining,
                    carry_out,
                    rollover: budget.rollover,
                };
                carried = carry_out;
                ym = next_month(ym);
            }

            last
        })
        .collect()
}

/// Derives virtual savings goal progress from real account balances without mutating `journal`.
#[must_use]
pub fn compute_goals(goals: &[SavingsGoal], journal: &Journal) -> Vec<GoalStatus> {
    let bals = balances(journal);

    goals
        .iter()
        .map(|goal| {
            let zero = Dec128 {
                value: 0,
                scale: goal.target.scale,
            };
            let mut current = zero;
            for ((acct, comm), qty) in &bals {
                if comm == &goal.commodity && account_matches_prefix(acct, &goal.account_prefix) {
                    current = current.add(*qty).unwrap_or(current);
                }
            }

            let diff = goal.target.sub(current).unwrap_or(zero);
            let remaining = if diff.value > 0 { diff } else { zero };
            let progress_bp = compute_progress_bp(current, goal.target);

            GoalStatus {
                name: goal.name.clone(),
                account_prefix: goal.account_prefix.clone(),
                current,
                target: goal.target,
                remaining,
                commodity: goal.commodity.clone(),
                progress_bp,
            }
        })
        .collect()
}

/// Returns all due or past-due recurring items as of `today`, excluding skipped periods
/// and periods already tagged `; recurring:<id>:<YYYY-MM>` in `journal`.
#[must_use]
pub fn pending_recurring(
    templates: &[RecurringTemplate],
    journal: &Journal,
    today: Date,
) -> Vec<PendingRecurring> {
    let posted = collect_posted_recurring_tags(journal);
    let end_ym = today.ym();
    let mut pending = Vec::new();

    for tpl in templates {
        let start_ym = tpl.start_ym.unwrap_or(end_ym);
        if start_ym > end_ym {
            continue;
        }
        let mut ym = start_ym;
        while ym <= end_ym {
            let max_day = days_in_month(ym.0, ym.1);
            let clamped_day = tpl.day_of_month.clamp(1, max_day);
            let due_date = Date {
                year: ym.0,
                month: ym.1,
                day: clamped_day,
            };
            if due_date <= today {
                let period = format_year_month(ym);
                let tag_value = format!("{}:{period}", tpl.id);
                let is_skipped = tpl.skipped_periods.iter().any(|p| p == &period);
                let is_posted = posted.contains(&tag_value);
                if !is_skipped && !is_posted {
                    pending.push(PendingRecurring {
                        id: tpl.id.clone(),
                        period,
                        due_date,
                        description: tpl.description.clone(),
                        debit_account: tpl.debit_account.clone(),
                        credit_account: tpl.credit_account.clone(),
                        amount: tpl.amount,
                        commodity: tpl.commodity.clone(),
                    });
                }
            }
            ym = next_month(ym);
        }
    }

    pending.sort_by(|a, b| {
        a.due_date
            .cmp(&b.due_date)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.period.cmp(&b.period))
    });
    pending
}

/// Parses a strict `YYYY-MM` period string into `(year, month)`.
pub fn parse_year_month(s: &str) -> Result<(i32, u8), BudgetError> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 7 || bytes[4] != b'-' {
        return Err(BudgetError::InvalidPeriod(s.to_owned()));
    }
    if ![0, 1, 2, 3, 5, 6]
        .iter()
        .all(|&idx| bytes[idx].is_ascii_digit())
    {
        return Err(BudgetError::InvalidPeriod(s.to_owned()));
    }
    let year: i32 = trimmed[0..4]
        .parse()
        .map_err(|_| BudgetError::InvalidPeriod(s.to_owned()))?;
    let month: u8 = trimmed[5..7]
        .parse()
        .map_err(|_| BudgetError::InvalidPeriod(s.to_owned()))?;
    if year < 1 || !(1..=12).contains(&month) {
        return Err(BudgetError::InvalidPeriod(s.to_owned()));
    }
    Ok((year, month))
}

/// Formats `(year, month)` as `YYYY-MM`.
#[must_use]
pub fn format_year_month(ym: (i32, u8)) -> String {
    format!("{:04}-{:02}", ym.0, ym.1)
}

/// Returns the number of calendar days in `(year, month)` (Gregorian leap-year rules).
#[must_use]
pub fn days_in_month(year: i32, month: u8) -> u8 {
    let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Returns `true` when `account` equals `prefix` or is a `:`-delimited child subaccount.
#[must_use]
pub fn account_matches_prefix(account: &str, prefix: &str) -> bool {
    account == prefix
        || account
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// Parses `budgets.toml` contents (`[[budgets]]` and `[[goals]]`).
pub fn parse_budgets_toml(input: &str) -> Result<BudgetsConfig, BudgetError> {
    let raw: BudgetsFile =
        toml::from_str(input).map_err(|e| BudgetError::Config(format!("budgets TOML: {e}")))?;

    let mut budgets = Vec::with_capacity(raw.budgets.len());
    for item in raw.budgets {
        let account = item.account.trim().to_owned();
        if account.is_empty() {
            return Err(BudgetError::Config(
                "budget `account` must not be empty".to_owned(),
            ));
        }
        let commodity = item.commodity.trim().to_owned();
        if commodity.is_empty() {
            return Err(BudgetError::Config(
                "budget `commodity` must not be empty".to_owned(),
            ));
        }
        let monthly_limit = Dec128::parse(&item.monthly_limit)?;
        if monthly_limit.value < 0 {
            return Err(BudgetError::Config(format!(
                "budget `monthly_limit` for `{account}` must be non-negative"
            )));
        }
        budgets.push(BudgetLine {
            account,
            monthly_limit,
            commodity,
            rollover: item.rollover,
        });
    }

    let mut goals = Vec::with_capacity(raw.goals.len());
    for item in raw.goals {
        let name = item.name.trim().to_owned();
        if name.is_empty() {
            return Err(BudgetError::Config(
                "goal `name` must not be empty".to_owned(),
            ));
        }
        let account_prefix = item.account_prefix.trim().to_owned();
        if account_prefix.is_empty() {
            return Err(BudgetError::Config(format!(
                "goal `account_prefix` for `{name}` must not be empty"
            )));
        }
        let commodity = item.commodity.trim().to_owned();
        if commodity.is_empty() {
            return Err(BudgetError::Config(format!(
                "goal `commodity` for `{name}` must not be empty"
            )));
        }
        let target = Dec128::parse(&item.target)?;
        if target.value < 0 {
            return Err(BudgetError::Config(format!(
                "goal `target` for `{name}` must be non-negative"
            )));
        }
        goals.push(SavingsGoal {
            name,
            account_prefix,
            target,
            commodity,
        });
    }

    Ok(BudgetsConfig { budgets, goals })
}

/// Loads and validates `budgets.toml` from disk.
pub fn load_budgets_file(path: &Path) -> Result<BudgetsConfig, BudgetError> {
    let text = fs::read_to_string(path).map_err(|e| BudgetError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    parse_budgets_toml(&text)
}

/// Parses `recurring.toml` contents (`[[recurring]]`).
pub fn parse_recurring_toml(input: &str) -> Result<Vec<RecurringTemplate>, BudgetError> {
    let raw: RecurringFile =
        toml::from_str(input).map_err(|e| BudgetError::Config(format!("recurring TOML: {e}")))?;

    let mut seen_ids = HashSet::new();
    let mut out = Vec::with_capacity(raw.recurring.len());
    for item in raw.recurring {
        let id = item.id.trim().to_owned();
        validate_template_id(&id)?;
        if !seen_ids.insert(id.clone()) {
            return Err(BudgetError::Config(format!(
                "duplicate recurring template id `{id}`"
            )));
        }
        let description = item.description.trim().to_owned();
        if description.is_empty() {
            return Err(BudgetError::Config(format!(
                "recurring `{id}` description must not be empty"
            )));
        }
        let debit_account = item.debit_account.trim().to_owned();
        let credit_account = item.credit_account.trim().to_owned();
        if debit_account.is_empty() || credit_account.is_empty() {
            return Err(BudgetError::Config(format!(
                "recurring `{id}` debit_account and credit_account must not be empty"
            )));
        }
        let commodity = item.commodity.trim().to_owned();
        if commodity.is_empty() {
            return Err(BudgetError::Config(format!(
                "recurring `{id}` commodity must not be empty"
            )));
        }
        let amount = Dec128::parse(&item.amount)?;
        if amount.value <= 0 {
            return Err(BudgetError::Config(format!(
                "recurring `{id}` amount must be positive"
            )));
        }
        if !(1..=31).contains(&item.day_of_month) {
            return Err(BudgetError::Config(format!(
                "recurring `{id}` day_of_month must be in 1..=31 (got {})",
                item.day_of_month
            )));
        }
        let start_ym = match item.start_ym {
            Some(ref s) if !s.trim().is_empty() => Some(parse_year_month(s)?),
            _ => None,
        };
        let mut skipped_periods = Vec::with_capacity(item.skipped_periods.len());
        for p in item.skipped_periods {
            let ym = parse_year_month(&p)?;
            skipped_periods.push(format_year_month(ym));
        }
        out.push(RecurringTemplate {
            id,
            description,
            debit_account,
            credit_account,
            amount,
            commodity,
            day_of_month: item.day_of_month,
            start_ym,
            skipped_periods,
        });
    }
    Ok(out)
}

/// Loads and validates `recurring.toml` from disk.
pub fn load_recurring_file(path: &Path) -> Result<Vec<RecurringTemplate>, BudgetError> {
    let text = fs::read_to_string(path).map_err(|e| BudgetError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    parse_recurring_toml(&text)
}

/// Atomically writes `templates` back to `path` with owner-only `0o600` permissions on Unix.
pub fn save_recurring_file(
    path: &Path,
    templates: &[RecurringTemplate],
) -> Result<(), BudgetError> {
    let file = RecurringFile {
        recurring: templates
            .iter()
            .map(|t| RecurringTemplateFile {
                id: t.id.clone(),
                description: t.description.clone(),
                debit_account: t.debit_account.clone(),
                credit_account: t.credit_account.clone(),
                amount: t.amount.format_fixed(),
                commodity: t.commodity.clone(),
                day_of_month: t.day_of_month,
                start_ym: t.start_ym.map(format_year_month),
                skipped_periods: t.skipped_periods.clone(),
            })
            .collect(),
    };
    let rendered = toml::to_string(&file)
        .map_err(|e| BudgetError::Config(format!("serialize recurring TOML: {e}")))?;
    write_file_atomic_0600(path, rendered.as_bytes())
}

/// Records `period` (`YYYY-MM`) in `skipped_periods` for template `id`, writing atomically
/// with `0o600` permissions. Returns `Ok(true)` if newly added or `Ok(false)` if already skipped.
pub fn skip_recurring_period(path: &Path, id: &str, period: &str) -> Result<bool, BudgetError> {
    validate_template_id(id)?;
    let norm_period = format_year_month(parse_year_month(period)?);
    let mut templates = load_recurring_file(path)?;
    let Some(tpl) = templates.iter_mut().find(|t| t.id == id) else {
        return Err(BudgetError::NotFound(id.to_owned()));
    };
    if tpl.skipped_periods.iter().any(|p| p == &norm_period) {
        return Ok(false);
    }
    tpl.skipped_periods.push(norm_period);
    tpl.skipped_periods.sort();
    save_recurring_file(path, &templates)?;
    Ok(true)
}

/// Builds a balanced [`Transaction`] for `template` and `period` (`YYYY-MM`),
/// tagged `; recurring:<id>:<YYYY-MM>` and `; id:rec-<sha10>`.
pub fn build_recurring_transaction(
    template: &RecurringTemplate,
    period: &str,
) -> Result<Transaction, BudgetError> {
    validate_template_id(&template.id)?;
    let ym = parse_year_month(period)?;
    let norm_period = format_year_month(ym);
    let due_date = Date {
        year: ym.0,
        month: ym.1,
        day: template.day_of_month.clamp(1, days_in_month(ym.0, ym.1)),
    };
    let neg_val = template
        .amount
        .value
        .checked_neg()
        .ok_or(MoneyError::Overflow)?;
    let neg_qty = Dec128 {
        value: neg_val,
        scale: template.amount.scale,
    };
    let rec_tag = format!("{}:{norm_period}", template.id);
    let txn_id = format!("rec-{}", &sha256_hex(rec_tag.as_bytes())[..10]);

    Ok(Transaction {
        date: due_date,
        status: TxnStatus::Unmarked,
        code: None,
        description: template.description.clone(),
        comment: String::new(),
        tags: vec![
            Tag {
                key: "id".to_owned(),
                value: txn_id,
            },
            Tag {
                key: "recurring".to_owned(),
                value: rec_tag,
            },
        ],
        postings: vec![
            Posting {
                account: template.debit_account.clone(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: template.amount,
                    commodity: template.commodity.clone(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
            Posting {
                account: template.credit_account.clone(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: neg_qty,
                    commodity: template.commodity.clone(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
        ],
        raw_lines: Vec::new(),
    })
}

/// Validates and atomically appends a confirmed recurring transaction tagged
/// `; recurring:<id>:<YYYY-MM>` to `ledger_path`.
pub fn confirm_recurring_period(
    ledger_path: &Path,
    templates: &[RecurringTemplate],
    id: &str,
    period: &str,
) -> Result<Transaction, BudgetError> {
    validate_template_id(id)?;
    let norm_period = format_year_month(parse_year_month(period)?);
    let Some(tpl) = templates.iter().find(|t| t.id == id) else {
        return Err(BudgetError::NotFound(id.to_owned()));
    };
    let journal = load_with_includes(ledger_path)?;
    let rec_tag = format!("{id}:{norm_period}");
    if collect_posted_recurring_tags(&journal).contains(&rec_tag) {
        return Err(BudgetError::InvalidInput(format!(
            "recurring period `{rec_tag}` is already posted"
        )));
    }
    let txn = build_recurring_transaction(tpl, &norm_period)?;
    validate_transaction(&txn, &journal.commodities)?;
    append_transaction_atomic(ledger_path, &txn)?;
    Ok(txn)
}

/// Parses an `<id>:<YYYY-MM>` selector used by `--confirm` and `--skip`.
pub fn parse_id_period(spec: &str) -> Result<(String, String), BudgetError> {
    let Some((id, period)) = spec.rsplit_once(':') else {
        return Err(BudgetError::InvalidInput(format!(
            "expected `<id>:<YYYY-MM>`, got `{spec}`"
        )));
    };
    validate_template_id(id)?;
    let norm_period = format_year_month(parse_year_month(period)?);
    Ok((id.to_owned(), norm_period))
}

/// Returns the current UTC Gregorian calendar date without external crates.
#[must_use]
pub fn today_utc() -> Date {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    date_from_unix_days(days)
}

/// Converts days since `1970-01-01` to a proleptic Gregorian [`Date`] (Howard Hinnant's algorithm).
#[must_use]
pub fn date_from_unix_days(days: i64) -> Date {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    Date {
        year,
        month: m as u8,
        day: d as u8,
    }
}

fn validate_template_id(id: &str) -> Result<(), BudgetError> {
    if id.is_empty()
        || id
            .chars()
            .any(|c| c == ':' || c == ',' || c.is_whitespace() || c.is_control())
    {
        return Err(BudgetError::InvalidInput(format!(
            "invalid recurring template id `{id}` (must be non-empty without ':', ',', or whitespace)"
        )));
    }
    Ok(())
}

fn next_month(ym: (i32, u8)) -> (i32, u8) {
    if ym.1 >= 12 {
        (ym.0 + 1, 1)
    } else {
        (ym.0, ym.1 + 1)
    }
}

fn compute_carry(remaining: Dec128, rollover: Rollover, zero: Dec128) -> Dec128 {
    match rollover {
        Rollover::None => zero,
        Rollover::Positive => {
            if remaining.value > 0 {
                remaining
            } else {
                zero
            }
        }
        Rollover::All => remaining,
    }
}

fn compute_progress_bp(current: Dec128, target: Dec128) -> u16 {
    if target.value <= 0 || current.value <= 0 {
        return 0;
    }
    if current.cmp_exact(target) != Ordering::Less {
        return 10_000;
    }
    let Ok(ratio) = current.div_round(target, 4) else {
        return 0;
    };
    let clamped = ratio.value.clamp(0, 10_000);
    clamped as u16
}

fn collect_posted_recurring_tags(journal: &Journal) -> HashSet<String> {
    let mut posted = HashSet::new();
    for entry in &journal.entries {
        let Entry::Transaction(txn) = entry else {
            continue;
        };
        for tag in &txn.tags {
            if tag.key == "recurring" && !tag.value.is_empty() {
                posted.insert(tag.value.clone());
            }
        }
        for p in &txn.postings {
            for tag in &p.tags {
                if tag.key == "recurring" && !tag.value.is_empty() {
                    posted.insert(tag.value.clone());
                }
            }
        }
    }
    posted
}

/// Collects `(ym, resolved_account, commodity, qty)` across real (`VirtualKind::None`)
/// and balanced virtual (`VirtualKind::Balanced`) postings up to `up_to`, skipping
/// unbalanced virtual postings (`VirtualKind::Unbalanced`).
fn collect_budget_postings(
    journal: &Journal,
    up_to: (i32, u8),
) -> Vec<((i32, u8), String, String, Dec128)> {
    let mut out = Vec::new();
    for entry in &journal.entries {
        let Entry::Transaction(txn) = entry else {
            continue;
        };
        let ym = txn.date.ym();
        if ym > up_to {
            continue;
        }
        for kind in [VirtualKind::None, VirtualKind::Balanced] {
            collect_group_postings(txn, kind, &journal.commodities, &journal.aliases, &mut out);
        }
    }
    out
}

fn collect_group_postings(
    txn: &Transaction,
    kind: VirtualKind,
    commodities: &BTreeMap<String, u8>,
    aliases: &BTreeMap<String, String>,
    out: &mut Vec<((i32, u8), String, String, Dec128)>,
) {
    let group: Vec<&Posting> = txn
        .postings
        .iter()
        .filter(|p| p.virtual_kind == kind)
        .collect();
    if group.is_empty() {
        return;
    }

    let ym = txn.date.ym();
    let mut elided_acct: Option<&str> = None;
    let mut bal_totals: BTreeMap<String, Dec128> = BTreeMap::new();
    let mut multiple_elided = false;

    for posting in group {
        match &posting.amount {
            None => {
                if elided_acct.is_some() {
                    multiple_elided = true;
                } else {
                    elided_acct = Some(posting.account.as_str());
                }
            }
            Some(amt) => {
                let acct = resolve_alias(&posting.account, aliases).into_owned();
                out.push((ym, acct, amt.commodity.clone(), amt.qty));
                if let Some((bal_comm, bal_qty)) =
                    posting_bal_contribution(amt, posting.cost.as_ref(), commodities)
                {
                    bal_totals
                        .entry(bal_comm)
                        .and_modify(|cur| {
                            if let Ok(sum) = cur.add(bal_qty) {
                                *cur = sum;
                            }
                        })
                        .or_insert(bal_qty);
                }
            }
        }
    }

    if !multiple_elided
        && let Some(acct_raw) = elided_acct
        && bal_totals.len() == 1
        && let Some((comm, sum)) = bal_totals.into_iter().next()
        && let Some(neg_val) = sum.value.checked_neg()
    {
        let inferred = Dec128 {
            value: neg_val,
            scale: sum.scale,
        };
        let acct = resolve_alias(acct_raw, aliases).into_owned();
        out.push((ym, acct, comm, inferred));
    }
}

fn posting_bal_contribution(
    amt: &Amount,
    cost: Option<&Cost>,
    commodities: &BTreeMap<String, u8>,
) -> Option<(String, Dec128)> {
    let Some(cost) = cost else {
        return Some((amt.commodity.clone(), amt.qty));
    };
    match cost {
        Cost::Unit(unit) => {
            let scale = commodities
                .get(&unit.commodity)
                .copied()
                .unwrap_or(unit.qty.scale);
            let total = amt.qty.mul_round(unit.qty, scale).ok()?;
            Some((unit.commodity.clone(), total))
        }
        Cost::Total(total) => {
            let signed_value = if amt.qty.value < 0 {
                total.qty.value.checked_neg()?
            } else {
                total.qty.value
            };
            Some((
                total.commodity.clone(),
                Dec128 {
                    value: signed_value,
                    scale: total.qty.scale,
                },
            ))
        }
    }
}

fn resolve_alias<'a>(account: &'a str, aliases: &'a BTreeMap<String, String>) -> Cow<'a, str> {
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

fn write_file_atomic_0600(target: &Path, bytes: &[u8]) -> Result<(), BudgetError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recurring.toml");

    let (tmp_path, mut tmp_file) = create_temp_file_0600(parent, file_name)?;
    let write_res = tmp_file.write_all(bytes).and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(BudgetError::Io {
            path: tmp_path,
            message: err.to_string(),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(BudgetError::Io {
                path: tmp_path,
                message: err.to_string(),
            });
        }
    }

    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(BudgetError::Io {
            path: target.to_path_buf(),
            message: format!("rename temp file: {err}"),
        });
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

fn create_temp_file_0600(parent: &Path, file_name: &str) -> Result<(PathBuf, File), BudgetError> {
    for _ in 0..16 {
        let seq = TMP_FILE_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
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
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(BudgetError::Io {
                    path: candidate,
                    message: err.to_string(),
                });
            }
        }
    }

    Err(BudgetError::Io {
        path: parent.join(file_name),
        message: "failed to allocate unique temporary file".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_from_unix_days_known_dates() {
        assert_eq!(date_from_unix_days(0), Date::parse("1970-01-01").unwrap());
        assert_eq!(
            date_from_unix_days(11_016),
            Date::parse("2000-02-29").unwrap()
        );
        assert_eq!(
            date_from_unix_days(20_814),
            Date::parse("2026-12-27").unwrap()
        );
    }
}
