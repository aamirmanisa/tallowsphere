//! Headless state machine, key handling, modal workflows, and `mtime` reload for the TUI.
//!
//! No floating-point (`f32`/`f64`) arithmetic is used anywhere in this module.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::Frame;

use crate::budget::{
    BudgetStatus, BudgetsConfig, GoalStatus, PendingRecurring, compute_budget_status,
    compute_goals, confirm_recurring_period, load_budgets_file, load_recurring_file,
    pending_recurring, skip_recurring_period, today_utc,
};
use crate::extract::extract_receipt;
use crate::journal::{
    Entry, Journal, Posting, Tag, Transaction, TxnStatus, VirtualKind, append_transaction_atomic,
    balances, load_with_includes, net_worth, validate_transaction,
};
use crate::link::match_score;
use crate::money::{Amount, Date, Dec128};
use crate::tui::theme::{Theme, ThemeKind};
use crate::tui::views;
use crate::vault::{DocMeta, DocStatus, IntegrityReport, Vault, is_valid_sha256, sha256_hex};

/// Top-level navigation tabs (`1`–`6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    /// Vault overview, integrity badge, net worth snapshot, and pending alerts.
    #[default]
    Dashboard,
    /// Double-entry transaction register with posting & receipt detail pane.
    Register,
    /// Waiting inbox files plus quarantined and ready receipt drafts.
    Inbox,
    /// Complete content-addressed document archive.
    Vault,
    /// Monthly rollover budgets, virtual savings goals, and pending recurring items.
    Budgets,
    /// Account balances and per-commodity net worth breakdown.
    NetWorth,
}

impl Tab {
    /// All six tabs in display order.
    pub const ALL: [Self; 6] = [
        Self::Dashboard,
        Self::Register,
        Self::Inbox,
        Self::Vault,
        Self::Budgets,
        Self::NetWorth,
    ];

    /// Display label rendered in the tab strip.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Dashboard",
            Self::Register => "Register",
            Self::Inbox => "Inbox",
            Self::Vault => "Vault",
            Self::Budgets => "Budgets",
            Self::NetWorth => "Net Worth",
        }
    }

    /// 0-based tab index.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Dashboard => 0,
            Self::Register => 1,
            Self::Inbox => 2,
            Self::Vault => 3,
            Self::Budgets => 4,
            Self::NetWorth => 5,
        }
    }

    /// 1-based tab shortcut digit (`1..=6`).
    #[must_use]
    pub const fn number(self) -> u8 {
        self.index() as u8 + 1
    }

    /// Maps a 1-based shortcut digit (`1..=6`) to a tab.
    #[must_use]
    pub const fn from_number(n: u8) -> Option<Self> {
        match n {
            1 => Some(Self::Dashboard),
            2 => Some(Self::Register),
            3 => Some(Self::Inbox),
            4 => Some(Self::Vault),
            5 => Some(Self::Budgets),
            6 => Some(Self::NetWorth),
            _ => None,
        }
    }

    /// Advances to the next tab (wrapping around).
    #[must_use]
    pub const fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    /// Moves to the previous tab (wrapping around).
    #[must_use]
    pub const fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Severity level for status bar notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    /// Neutral informational message.
    Info,
    /// Action succeeded.
    Ok,
    /// Non-fatal warning or empty selection hint.
    Warn,
    /// Validation, I/O, or integrity failure.
    Error,
}

/// Transient message displayed in the footer status line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMessage {
    /// Severity level.
    pub kind: StatusKind,
    /// Single-line user message.
    pub text: String,
}

/// Flattened transaction row prepared for the Register table and detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnRow {
    /// Sequential 0-based transaction index in the journal.
    pub index: usize,
    /// Value of `; id:<txn_id>` tag if present.
    pub id: Option<String>,
    /// Posting date.
    pub date: Date,
    /// Payee / description.
    pub description: String,
    /// First real posting account (usually debit/expense/asset).
    pub primary_account: String,
    /// Second real posting account (offset/credit).
    pub offset_account: String,
    /// Exact formatted amount of the first explicit posting.
    pub amount_display: String,
    /// Exact numeric quantity of the first explicit posting (if available).
    pub amount_qty: Option<Dec128>,
    /// Commodity code of the first explicit posting.
    pub commodity: String,
    /// Attached receipt SHA-256 digests extracted from `; receipt:sha256:...` tags.
    pub receipt_shas: Vec<String>,
    /// Single-character status indicator (`*`, `!`, or space).
    pub status_char: &'static str,
    /// Full underlying transaction record.
    pub txn: Transaction,
}

/// Form state for the Quick-Add balanced transaction modal (`a`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddTxnForm {
    /// `YYYY-MM-DD` date string.
    pub date: String,
    /// Transaction payee / description.
    pub description: String,
    /// Debit (receiving) account name.
    pub debit: String,
    /// Credit (source) account name.
    pub credit: String,
    /// Positive decimal amount string.
    pub amount: String,
    /// Commodity code.
    pub commodity: String,
    /// Focused field index (`0..=5`).
    pub focused: usize,
    /// Inline validation or write error.
    pub error: Option<String>,
}

impl AddTxnForm {
    /// Returns the number of editable fields.
    pub const FIELD_COUNT: usize = 6;

    /// Returns a mutable reference to the currently focused input string.
    fn focused_field_mut(&mut self) -> &mut String {
        match self.focused {
            0 => &mut self.date,
            1 => &mut self.description,
            2 => &mut self.debit,
            3 => &mut self.credit,
            4 => &mut self.amount,
            _ => &mut self.commodity,
        }
    }
}

/// Form state for the Inbox/Quarantine review & approve modal (`e`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveForm {
    /// Receipt SHA-256 digest being approved.
    pub sha256: String,
    /// Read-only vendor preview.
    pub vendor: String,
    /// Read-only date preview.
    pub date: String,
    /// Read-only total preview.
    pub total: String,
    /// Editable debit/category account.
    pub debit_account: String,
    /// Editable offset/payment account.
    pub offset_account: String,
    /// Focused field index (`0` = debit, `1` = offset).
    pub focused: usize,
    /// Inline validation or approval error.
    pub error: Option<String>,
}

/// Ranked candidate pairing shown inside [`LinkForm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCandidate {
    /// Candidate receipt SHA-256 digest.
    pub sha256: String,
    /// Candidate transaction `; id:` tag value.
    pub txn_id: String,
    /// Concise single-line label for display.
    pub label: String,
    /// Composite score in basis points (`0..=10000`).
    pub score_bp: u16,
    /// Discrete match verdict label (`match`, `probable`, `possible`, `no`).
    pub verdict: String,
}

/// Direction from which the Link modal was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOrigin {
    /// Started from a receipt in Inbox/Vault; user picks a transaction.
    FromReceipt,
    /// Started from a transaction in Register; user picks a receipt.
    FromTransaction,
}

/// Form state for the Receipt ↔ Transaction Link modal (`l`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkForm {
    /// Where the modal was launched from.
    pub origin: LinkOrigin,
    /// Active receipt SHA-256 (fixed when `origin == FromReceipt`).
    pub sha256: String,
    /// Active transaction id (fixed when `origin == FromTransaction`).
    pub txn_id: String,
    /// Short human-readable summary of the anchor item.
    pub anchor_summary: String,
    /// Ranked candidate matches scored via [`match_score`].
    pub candidates: Vec<LinkCandidate>,
    /// Selected index in `candidates`.
    pub selected: usize,
    /// Manual entry mode for linking an arbitrary SHA-256 / txn id.
    pub manual_mode: bool,
    /// Inline error message.
    pub error: Option<String>,
}

/// Active modal dialog overlay, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    /// Live substring search prompt (`/`).
    Search {
        /// Current search query string.
        query: String,
    },
    /// Quick-Add balanced transaction modal (`a`).
    AddTxn(AddTxnForm),
    /// Review & approve quarantined/ready receipt draft (`e`).
    Approve(ApproveForm),
    /// Link a receipt SHA-256 digest to a journal transaction (`l`).
    Link(LinkForm),
}

/// Lightweight `(mtime, len)` file stamp for change detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

impl FileStamp {
    fn capture(path: &Path) -> Self {
        match fs::metadata(path) {
            Ok(meta) => Self {
                modified: meta.modified().ok(),
                len: meta.len(),
            },
            Err(_) => Self::default(),
        }
    }
}

/// Lightweight directory stamp combining dir mtime, entry count, and newest child mtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct DirStamp {
    modified: Option<SystemTime>,
    count: usize,
    max_child_mtime: Option<SystemTime>,
}

impl DirStamp {
    fn capture(dir: &Path) -> Self {
        let modified = fs::metadata(dir).ok().and_then(|m| m.modified().ok());
        let mut count = 0usize;
        let mut max_child_mtime: Option<SystemTime> = None;
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                count += 1;
                if let Ok(meta) = entry.metadata()
                    && let Ok(mt) = meta.modified()
                {
                    max_child_mtime = Some(match max_child_mtime {
                        Some(prev) => prev.max(mt),
                        None => mt,
                    });
                }
            }
        }
        Self {
            modified,
            count,
            max_child_mtime,
        }
    }
}

/// Composite filesystem stamp polled every 500ms for seamless auto-reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct WatchStamp {
    ledger: FileStamp,
    accounts: FileStamp,
    budgets: FileStamp,
    recurring: FileStamp,
    docs_meta: DirStamp,
    quarantine: DirStamp,
    inbox: DirStamp,
}

impl WatchStamp {
    fn capture(root: &Path) -> Self {
        Self {
            ledger: FileStamp::capture(&root.join("ledger.journal")),
            accounts: FileStamp::capture(&root.join("accounts.journal")),
            budgets: FileStamp::capture(&root.join("budgets.toml")),
            recurring: FileStamp::capture(&root.join("recurring.toml")),
            docs_meta: DirStamp::capture(&root.join("docs/meta")),
            quarantine: DirStamp::capture(&root.join("quarantine")),
            inbox: DirStamp::capture(&root.join("inbox")),
        }
    }
}

/// Active pane focus on the `Budgets` tab (`Space` toggles between them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BudgetsFocus {
    /// Monthly budget lines table.
    #[default]
    Budgets,
    /// Pending recurring items queue.
    Recurring,
}

/// Complete headless TUI application state.
#[derive(Debug, Clone)]
pub struct App {
    /// Handle to the open vault.
    pub vault: Vault,
    /// Loaded journal entries, commodities, and aliases.
    pub journal: Journal,
    /// Flattened register rows derived from `journal`.
    pub txns: Vec<TxnRow>,
    /// All receipt metadata documents from `docs/meta/`, sorted for review.
    pub docs: Vec<DocMeta>,
    /// Regular files currently sitting in `vault/inbox/` awaiting ingestion.
    pub inbox_files: Vec<PathBuf>,
    /// Monthly budget lines evaluated for `active_month`.
    pub budgets: Vec<BudgetStatus>,
    /// Derived virtual savings goals.
    pub goals: Vec<GoalStatus>,
    /// Due or past-due recurring items awaiting confirm or skip.
    pub pending_recurring: Vec<PendingRecurring>,
    /// Per-`(account, commodity)` real account balances.
    pub balances: BTreeMap<(String, String), Dec128>,
    /// Per-commodity net worth (`Assets + Liabilities`).
    pub net_worth: BTreeMap<String, Dec128>,
    /// Most recent integrity report from `c` (`vault.check_integrity()`).
    pub integrity: Option<IntegrityReport>,
    /// Calendar date used for recurring calculations and Quick-Add defaults.
    pub today: Date,
    /// Target month `(year, month)` for budget calculations.
    pub active_month: (i32, u8),
    /// Currently visible top-level tab.
    active_tab: Tab,
    /// Active theme variant.
    theme_kind: ThemeKind,
    /// Per-tab selected row index.
    selected: [usize; 6],
    /// Independent selected row index for the pending recurring queue on `Tab::Budgets`.
    recurring_selected: usize,
    /// Active pane focus when `active_tab == Tab::Budgets`.
    budgets_focus: BudgetsFocus,
    /// Live case-insensitive substring search filter.
    search_query: String,
    /// Active modal overlay, if any.
    modal: Option<Modal>,
    /// Status notification shown in the bottom bar.
    status: StatusMessage,
    /// Last transient load error (if any reload failed mid-write).
    load_error: Option<String>,
    /// Cached filesystem stamp for `mtime`-based auto-reload.
    watch_stamp: WatchStamp,
    /// Set to `true` when the user presses `q` (or `Ctrl-C`).
    should_quit: bool,
}

impl App {
    /// Creates a new `App` bound to `vault`, loading initial data and theme immediately.
    #[must_use]
    pub fn new(vault: Vault) -> Self {
        let today = today_utc();
        let active_month = today.ym();
        let theme_kind = ThemeKind::from_config(&vault.config.theme);
        let watch_stamp = WatchStamp::capture(&vault.root);

        let mut app = Self {
            vault,
            journal: Journal::default(),
            txns: Vec::new(),
            docs: Vec::new(),
            inbox_files: Vec::new(),
            budgets: Vec::new(),
            goals: Vec::new(),
            pending_recurring: Vec::new(),
            balances: BTreeMap::new(),
            net_worth: BTreeMap::new(),
            integrity: None,
            today,
            active_month,
            active_tab: Tab::Dashboard,
            theme_kind,
            selected: [0; 6],
            recurring_selected: 0,
            budgets_focus: BudgetsFocus::Budgets,
            search_query: String::new(),
            modal: None,
            status: StatusMessage {
                kind: StatusKind::Info,
                text: "Ready. Press 1-6 for tabs, a add, i ingest, c check, t theme, q quit."
                    .to_owned(),
            },
            load_error: None,
            watch_stamp,
            should_quit: false,
        };

        if let Err(err) = app.reload() {
            app.set_status(StatusKind::Error, format!("Load error: {err}"));
        }
        app
    }

    /// Returns the active top-level tab.
    #[must_use]
    pub const fn active_tab(&self) -> Tab {
        self.active_tab
    }

    /// Returns the active color theme variant.
    #[must_use]
    pub const fn theme_kind(&self) -> ThemeKind {
        self.theme_kind
    }

    /// Returns the resolved color palette for the active theme.
    #[must_use]
    pub const fn theme(&self) -> Theme {
        Theme::for_kind(self.theme_kind)
    }

    /// Returns the currently open modal overlay, if any.
    #[must_use]
    pub const fn modal(&self) -> Option<&Modal> {
        self.modal.as_ref()
    }

    /// Returns the active substring search query.
    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    /// Returns the current footer status message.
    #[must_use]
    pub const fn status(&self) -> &StatusMessage {
        &self.status
    }

    /// Returns the latest non-fatal load error, if any.
    #[must_use]
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Returns the selected row index for the currently active tab (or focused Budgets pane).
    #[must_use]
    pub const fn selected_index(&self) -> usize {
        if matches!(self.active_tab, Tab::Budgets)
            && matches!(self.budgets_focus, BudgetsFocus::Recurring)
        {
            self.recurring_selected
        } else {
            self.selected[self.active_tab.index()]
        }
    }

    /// Returns which pane currently has focus on `Tab::Budgets`.
    #[must_use]
    pub const fn budgets_focus(&self) -> BudgetsFocus {
        self.budgets_focus
    }

    /// Returns the selected row index of the monthly budget table on `Tab::Budgets`.
    #[must_use]
    pub const fn budgets_selected(&self) -> usize {
        self.selected[Tab::Budgets.index()]
    }

    /// Returns the selected row index of the pending recurring queue on `Tab::Budgets`.
    #[must_use]
    pub const fn recurring_selected(&self) -> usize {
        self.recurring_selected
    }

    /// Returns `true` when the application should exit the event loop.
    #[must_use]
    pub const fn should_quit(&self) -> bool {
        self.should_quit
    }

    /// Updates the footer status line.
    pub fn set_status(&mut self, kind: StatusKind, text: impl Into<String>) {
        self.status = StatusMessage {
            kind,
            text: text.into(),
        };
    }

    /// Returns the basename of the vault root directory for the header bar.
    #[must_use]
    pub fn vault_name(&self) -> String {
        self.vault
            .root
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| self.vault.root.display().to_string())
    }

    /// Returns count of documents currently in [`DocStatus::Quarantined`].
    #[must_use]
    pub fn quarantined_count(&self) -> usize {
        self.docs
            .iter()
            .filter(|d| d.status == DocStatus::Quarantined)
            .count()
    }

    /// Returns count of unapproved documents (`Quarantined` or `Ready`).
    #[must_use]
    pub fn review_count(&self) -> usize {
        self.docs
            .iter()
            .filter(|d| d.status != DocStatus::Approved)
            .count()
    }

    /// Returns transactions matching the active substring filter.
    #[must_use]
    pub fn filtered_txns(&self) -> Vec<&TxnRow> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.txns
            .iter()
            .filter(|row| {
                if q.is_empty() {
                    return true;
                }
                row.description.to_ascii_lowercase().contains(&q)
                    || row.primary_account.to_ascii_lowercase().contains(&q)
                    || row.offset_account.to_ascii_lowercase().contains(&q)
                    || row.amount_display.to_ascii_lowercase().contains(&q)
                    || row.commodity.to_ascii_lowercase().contains(&q)
                    || row.date.to_string().contains(&q)
                    || row
                        .id
                        .as_deref()
                        .is_some_and(|id| id.to_ascii_lowercase().contains(&q))
                    || row.receipt_shas.iter().any(|s| s.contains(&q))
            })
            .collect()
    }

    /// Returns unapproved (`Quarantined` or `Ready`) docs matching the active filter.
    #[must_use]
    pub fn filtered_inbox_docs(&self) -> Vec<&DocMeta> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.docs
            .iter()
            .filter(|d| d.status != DocStatus::Approved && doc_matches_query(d, &q))
            .collect()
    }

    /// Returns all vault docs matching the active filter.
    #[must_use]
    pub fn filtered_vault_docs(&self) -> Vec<&DocMeta> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.docs
            .iter()
            .filter(|d| doc_matches_query(d, &q))
            .collect()
    }

    /// Reloads journal, receipts, inbox files, budgets, goals, and recurring items from disk.
    ///
    /// On transient parse/read errors, keeps the previous valid snapshot intact so an
    /// external mid-write never crashes or blanks the UI.
    pub fn reload(&mut self) -> Result<(), String> {
        let ledger_path = self.vault.root.join("ledger.journal");
        let journal = if ledger_path.is_file() {
            load_with_includes(&ledger_path).map_err(|e| e.to_string())?
        } else {
            Journal::default()
        };

        let docs_raw = self.vault.list_docs().map_err(|e| e.to_string())?;
        let mut docs = docs_raw;
        docs.sort_by(|a, b| {
            status_rank(a.status)
                .cmp(&status_rank(b.status))
                .then_with(|| doc_display_name(a).cmp(doc_display_name(b)))
                .then_with(|| a.sha256.cmp(&b.sha256))
        });

        let inbox_files = list_inbox_files(&self.vault.root.join("inbox"));

        let budgets_path = self.vault.root.join("budgets.toml");
        let budgets_cfg = if budgets_path.is_file() {
            load_budgets_file(&budgets_path).map_err(|e| e.to_string())?
        } else {
            BudgetsConfig::default()
        };

        let recurring_path = self.vault.root.join("recurring.toml");
        let recurring_tpls = if recurring_path.is_file() {
            load_recurring_file(&recurring_path).map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };

        let txns = build_txn_rows(&journal);
        let bals = balances(&journal);
        let nw = net_worth(&journal);
        let budgets = compute_budget_status(&budgets_cfg.budgets, &journal, self.active_month);
        let goals = compute_goals(&budgets_cfg.goals, &journal);
        let pending_rec = pending_recurring(&recurring_tpls, &journal, self.today);

        self.journal = journal;
        self.txns = txns;
        self.docs = docs;
        self.inbox_files = inbox_files;
        self.balances = bals;
        self.net_worth = nw;
        self.budgets = budgets;
        self.goals = goals;
        self.pending_recurring = pending_rec;
        self.load_error = None;
        self.watch_stamp = WatchStamp::capture(&self.vault.root);
        self.clamp_all_selections();
        Ok(())
    }

    /// Checks tracked file/directory `mtime` stamps and reloads if any changed.
    ///
    /// Returns `true` if a reload succeeded, or `false` if nothing changed or a
    /// transient mid-write error occurred (previous state is preserved).
    pub fn reload_if_changed(&mut self) -> bool {
        let current = WatchStamp::capture(&self.vault.root);
        if current == self.watch_stamp {
            return false;
        }
        self.watch_stamp = current;
        match self.reload() {
            Ok(()) => {
                self.set_status(StatusKind::Info, "Reloaded vault from disk.");
                true
            }
            Err(err) => {
                self.load_error = Some(err.clone());
                self.set_status(StatusKind::Warn, format!("Deferred reload: {err}"));
                false
            }
        }
    }

    /// Renders the entire TUI frame via [`views::render`].
    pub fn render(&self, frame: &mut Frame) {
        views::render(self, frame);
    }

    /// Processes a single crossterm key event, ignoring key-release events.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }

        // Ctrl+C always exits cleanly.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        if self.modal.is_some() {
            self.handle_modal_key(key);
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Char('t') => {
                self.theme_kind = self.theme_kind.next();
                self.set_status(
                    StatusKind::Info,
                    format!("Theme: {}", self.theme_kind.as_str()),
                );
            }
            KeyCode::Char(c @ '1'..='6') => {
                if let Some(tab) = Tab::from_number(c as u8 - b'0') {
                    self.active_tab = tab;
                    self.clamp_active_selection();
                }
            }
            KeyCode::Tab => {
                self.active_tab = self.active_tab.next();
                self.clamp_active_selection();
            }
            KeyCode::BackTab => {
                self.active_tab = self.active_tab.prev();
                self.clamp_active_selection();
            }
            KeyCode::Char('j') | KeyCode::Down => self.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('g') | KeyCode::Home => {
                if self.active_tab == Tab::Budgets && self.budgets_focus == BudgetsFocus::Recurring
                {
                    self.recurring_selected = 0;
                } else {
                    self.selected[self.active_tab.index()] = 0;
                }
            }
            KeyCode::Char('G') | KeyCode::End => {
                let len = self.active_list_len();
                let target = len.saturating_sub(1);
                if self.active_tab == Tab::Budgets && self.budgets_focus == BudgetsFocus::Recurring
                {
                    self.recurring_selected = target;
                } else {
                    self.selected[self.active_tab.index()] = target;
                }
            }
            KeyCode::Char(' ') if self.active_tab == Tab::Budgets => {
                self.budgets_focus = match self.budgets_focus {
                    BudgetsFocus::Budgets => BudgetsFocus::Recurring,
                    BudgetsFocus::Recurring => BudgetsFocus::Budgets,
                };
                self.clamp_active_selection();
            }
            KeyCode::Char('/') => {
                self.modal = Some(Modal::Search {
                    query: self.search_query.clone(),
                });
            }
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                    self.clamp_all_selections();
                    self.set_status(StatusKind::Info, "Search filter cleared.");
                }
            }
            KeyCode::Char('a') => self.open_add_modal(),
            KeyCode::Char('e') => self.open_approve_modal(),
            KeyCode::Char('l') => self.open_link_modal(),
            KeyCode::Char('i') => self.ingest_inbox(),
            KeyCode::Char('c') => self.run_integrity_check(),
            KeyCode::Enter if self.active_tab == Tab::Budgets => self.confirm_selected_recurring(),
            KeyCode::Char('x') if self.active_tab == Tab::Budgets => {
                self.skip_selected_recurring();
            }
            _ => {}
        }
    }

    /// Opens the Quick-Add balanced transaction modal.
    pub fn open_add_modal(&mut self) {
        self.modal = Some(Modal::AddTxn(AddTxnForm {
            date: self.today.to_string(),
            description: String::new(),
            debit: "Expenses:Uncategorized".to_owned(),
            credit: "Assets:Checking".to_owned(),
            amount: String::new(),
            commodity: self.vault.config.default_commodity.clone(),
            focused: 0,
            error: None,
        }));
    }

    /// Opens the Quarantine/Inbox Review & Approve modal for the currently selected receipt.
    pub fn open_approve_modal(&mut self) {
        let doc = match self.active_tab {
            Tab::Inbox => self
                .filtered_inbox_docs()
                .get(self.selected[Tab::Inbox.index()])
                .copied(),
            Tab::Vault => self
                .filtered_vault_docs()
                .get(self.selected[Tab::Vault.index()])
                .copied(),
            _ => self.filtered_inbox_docs().first().copied(),
        };

        let Some(doc) = doc else {
            self.set_status(
                StatusKind::Warn,
                "No pending receipt selected to approve (press i to ingest inbox).",
            );
            return;
        };

        if doc.status == DocStatus::Approved {
            self.set_status(StatusKind::Warn, "Selected receipt is already approved.");
            return;
        }

        self.modal = Some(Modal::Approve(ApproveForm {
            sha256: doc.sha256.clone(),
            vendor: doc
                .vendor
                .clone()
                .unwrap_or_else(|| "(missing vendor)".to_owned()),
            date: doc
                .date
                .map(|d| d.to_string())
                .unwrap_or_else(|| "(missing date)".to_owned()),
            total: doc
                .total
                .as_ref()
                .map(ToString::to_string)
                .unwrap_or_else(|| "(missing total)".to_owned()),
            debit_account: "Expenses:Uncategorized".to_owned(),
            offset_account: self.vault.config.default_offset_account.clone(),
            focused: 0,
            error: None,
        }));
    }

    /// Opens the Receipt ↔ Transaction Link modal, ranking candidates via [`match_score`].
    pub fn open_link_modal(&mut self) {
        if self.active_tab == Tab::Register {
            let Some(txn_row) = self
                .filtered_txns()
                .get(self.selected[Tab::Register.index()])
                .copied()
            else {
                self.set_status(StatusKind::Warn, "No transaction selected to link.");
                return;
            };
            let Some(txn_id) = txn_row.id.clone() else {
                self.set_status(
                    StatusKind::Warn,
                    "Selected transaction has no `; id:` tag to link.",
                );
                return;
            };

            let mut candidates: Vec<LinkCandidate> = self
                .docs
                .iter()
                .map(|doc| {
                    let (score_bp, verdict) = score_pair(doc, txn_row);
                    let short_sha = sha_prefix(&doc.sha256, 10);
                    let total = doc
                        .total
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "?".to_owned());
                    let date = doc
                        .date
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "????-??-??".to_owned());
                    LinkCandidate {
                        sha256: doc.sha256.clone(),
                        txn_id: txn_id.clone(),
                        label: format!(
                            "{} | {} | {} | {short_sha}",
                            date,
                            doc_display_name(doc),
                            total
                        ),
                        score_bp,
                        verdict,
                    }
                })
                .collect();
            sort_candidates(&mut candidates);

            let first_sha = candidates
                .first()
                .map(|c| c.sha256.clone())
                .unwrap_or_default();
            let manual_mode = candidates.is_empty();
            self.modal = Some(Modal::Link(LinkForm {
                origin: LinkOrigin::FromTransaction,
                sha256: first_sha,
                txn_id,
                anchor_summary: format!(
                    "{} {} ({})",
                    txn_row.date, txn_row.description, txn_row.amount_display
                ),
                candidates,
                selected: 0,
                manual_mode,
                error: None,
            }));
            return;
        }

        let doc = match self.active_tab {
            Tab::Inbox => self
                .filtered_inbox_docs()
                .get(self.selected[Tab::Inbox.index()])
                .copied(),
            Tab::Vault => self
                .filtered_vault_docs()
                .get(self.selected[Tab::Vault.index()])
                .copied(),
            _ => self
                .filtered_inbox_docs()
                .first()
                .copied()
                .or_else(|| self.docs.first()),
        };

        let Some(doc) = doc else {
            self.set_status(StatusKind::Warn, "No receipt selected to link.");
            return;
        };

        let mut candidates: Vec<LinkCandidate> = self
            .txns
            .iter()
            .filter_map(|txn_row| {
                let txn_id = txn_row.id.clone()?;
                let (score_bp, verdict) = score_pair(doc, txn_row);
                Some(LinkCandidate {
                    sha256: doc.sha256.clone(),
                    txn_id,
                    label: format!(
                        "{} | {} | {}",
                        txn_row.date, txn_row.description, txn_row.amount_display
                    ),
                    score_bp,
                    verdict,
                })
            })
            .collect();
        sort_candidates(&mut candidates);

        let first_txn_id = candidates
            .first()
            .map(|c| c.txn_id.clone())
            .unwrap_or_default();
        let manual_mode = candidates.is_empty();
        let short_sha = sha_prefix(&doc.sha256, 10);
        self.modal = Some(Modal::Link(LinkForm {
            origin: LinkOrigin::FromReceipt,
            sha256: doc.sha256.clone(),
            txn_id: first_txn_id,
            anchor_summary: format!("{} ({short_sha})", doc_display_name(doc)),
            candidates,
            selected: 0,
            manual_mode,
            error: None,
        }));
    }

    /// Ingests all regular files currently waiting in `vault/inbox/` without deleting them.
    pub fn ingest_inbox(&mut self) {
        let files = list_inbox_files(&self.vault.root.join("inbox"));
        if files.is_empty() {
            self.set_status(StatusKind::Info, "Inbox folder is empty.");
            return;
        }

        let mut stored = 0usize;
        let mut dedup = 0usize;
        let mut errors = 0usize;
        let mut last_err = String::new();

        for path in &files {
            let extracted = extract_receipt(path, &self.vault.config.default_commodity);
            match self.vault.ingest_file(path, extracted) {
                Ok(res) if res.deduplicated => dedup += 1,
                Ok(_) => stored += 1,
                Err(err) => {
                    errors += 1;
                    last_err = err.to_string();
                }
            }
        }

        let _ = self.reload();
        if errors > 0 {
            self.set_status(
                StatusKind::Warn,
                format!("Ingest: {stored} new, {dedup} dup, {errors} err ({last_err})"),
            );
        } else {
            self.set_status(
                StatusKind::Ok,
                format!("Ingested {stored} new receipt(s), {dedup} deduplicated."),
            );
        }
    }

    /// Runs [`Vault::check_integrity`] and displays a concise summary.
    pub fn run_integrity_check(&mut self) {
        match self.vault.check_integrity() {
            Ok(report) => {
                let ok = report.is_ok();
                let issues = report.unbalanced_transactions.len()
                    + report.missing_blobs.len()
                    + report.corrupted_blobs.len()
                    + report.invalid_receipt_tags.len();
                let warnings = report.orphan_docs.len() + report.permission_warnings.len();
                self.integrity = Some(report);
                if ok {
                    self.set_status(
                        StatusKind::Ok,
                        format!("Integrity OK ({warnings} warning(s))."),
                    );
                } else {
                    self.set_status(
                        StatusKind::Error,
                        format!("Integrity FAILED: {issues} error(s), {warnings} warning(s)."),
                    );
                }
            }
            Err(err) => {
                self.set_status(StatusKind::Error, format!("Integrity check error: {err}"));
            }
        }
    }

    /// Confirms the selected pending recurring item on the Budgets tab.
    pub fn confirm_selected_recurring(&mut self) {
        if self.pending_recurring.is_empty() {
            self.set_status(StatusKind::Info, "No pending recurring item selected.");
            return;
        }
        let idx = self
            .recurring_selected
            .min(self.pending_recurring.len().saturating_sub(1));
        self.recurring_selected = idx;
        let item = self.pending_recurring[idx].clone();
        let recurring_path = self.vault.root.join("recurring.toml");
        let ledger_path = self.vault.root.join("ledger.journal");
        let templates = match load_recurring_file(&recurring_path) {
            Ok(t) => t,
            Err(err) => {
                self.set_status(StatusKind::Error, format!("Recurring load error: {err}"));
                return;
            }
        };
        match confirm_recurring_period(&ledger_path, &templates, &item.id, &item.period) {
            Ok(_) => {
                let _ = self.reload();
                self.set_status(
                    StatusKind::Ok,
                    format!("Confirmed recurring {}:{}.", item.id, item.period),
                );
            }
            Err(err) => {
                self.set_status(StatusKind::Error, format!("Confirm failed: {err}"));
            }
        }
    }

    /// Skips the selected pending recurring item on the Budgets tab.
    pub fn skip_selected_recurring(&mut self) {
        if self.pending_recurring.is_empty() {
            self.set_status(StatusKind::Info, "No pending recurring item selected.");
            return;
        }
        let idx = self
            .recurring_selected
            .min(self.pending_recurring.len().saturating_sub(1));
        self.recurring_selected = idx;
        let item = self.pending_recurring[idx].clone();
        let recurring_path = self.vault.root.join("recurring.toml");
        match skip_recurring_period(&recurring_path, &item.id, &item.period) {
            Ok(_) => {
                let _ = self.reload();
                self.set_status(
                    StatusKind::Ok,
                    format!("Skipped recurring {}:{}.", item.id, item.period),
                );
            }
            Err(err) => {
                self.set_status(StatusKind::Error, format!("Skip failed: {err}"));
            }
        }
    }

    fn handle_modal_key(&mut self, key: KeyEvent) {
        let Some(modal) = self.modal.take() else {
            return;
        };

        match modal {
            Modal::Search { mut query } => match key.code {
                KeyCode::Esc => {
                    self.search_query.clear();
                    self.clamp_all_selections();
                    self.set_status(StatusKind::Info, "Search cleared.");
                }
                KeyCode::Enter => {
                    self.search_query = query;
                    self.clamp_all_selections();
                    if self.search_query.is_empty() {
                        self.set_status(StatusKind::Info, "Search cleared.");
                    } else {
                        self.set_status(
                            StatusKind::Info,
                            format!("Filter active: /{}", self.search_query),
                        );
                    }
                }
                KeyCode::Backspace => {
                    query.pop();
                    self.search_query = query.clone();
                    self.clamp_all_selections();
                    self.modal = Some(Modal::Search { query });
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    query.push(c);
                    self.search_query = query.clone();
                    self.clamp_all_selections();
                    self.modal = Some(Modal::Search { query });
                }
                _ => {
                    self.modal = Some(Modal::Search { query });
                }
            },
            Modal::AddTxn(mut form) => match key.code {
                KeyCode::Esc => {
                    self.set_status(StatusKind::Info, "Add transaction cancelled.");
                }
                KeyCode::Tab | KeyCode::Down => {
                    form.focused = (form.focused + 1) % AddTxnForm::FIELD_COUNT;
                    self.modal = Some(Modal::AddTxn(form));
                }
                KeyCode::BackTab | KeyCode::Up => {
                    form.focused =
                        (form.focused + AddTxnForm::FIELD_COUNT - 1) % AddTxnForm::FIELD_COUNT;
                    self.modal = Some(Modal::AddTxn(form));
                }
                KeyCode::Backspace => {
                    form.focused_field_mut().pop();
                    form.error = None;
                    self.modal = Some(Modal::AddTxn(form));
                }
                KeyCode::Enter => match self.submit_add_txn(&form) {
                    Ok(txn_id) => {
                        let _ = self.reload();
                        self.set_status(StatusKind::Ok, format!("Added transaction {txn_id}."));
                    }
                    Err(msg) => {
                        form.error = Some(msg);
                        self.modal = Some(Modal::AddTxn(form));
                    }
                },
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    form.focused_field_mut().push(c);
                    form.error = None;
                    self.modal = Some(Modal::AddTxn(form));
                }
                _ => {
                    self.modal = Some(Modal::AddTxn(form));
                }
            },
            Modal::Approve(mut form) => match key.code {
                KeyCode::Esc => {
                    self.set_status(StatusKind::Info, "Approve cancelled.");
                }
                KeyCode::Tab | KeyCode::BackTab | KeyCode::Up | KeyCode::Down => {
                    form.focused = 1 - form.focused;
                    self.modal = Some(Modal::Approve(form));
                }
                KeyCode::Backspace => {
                    if form.focused == 0 {
                        form.debit_account.pop();
                    } else {
                        form.offset_account.pop();
                    }
                    form.error = None;
                    self.modal = Some(Modal::Approve(form));
                }
                KeyCode::Enter => {
                    match self.vault.approve_draft(
                        &form.sha256,
                        &form.debit_account,
                        &form.offset_account,
                    ) {
                        Ok(_) => {
                            let short = sha_prefix(&form.sha256, 10);
                            let _ = self.reload();
                            self.set_status(
                                StatusKind::Ok,
                                format!("Approved receipt {short} into journal."),
                            );
                        }
                        Err(err) => {
                            form.error = Some(err.to_string());
                            self.modal = Some(Modal::Approve(form));
                        }
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    if form.focused == 0 {
                        form.debit_account.push(c);
                    } else {
                        form.offset_account.push(c);
                    }
                    form.error = None;
                    self.modal = Some(Modal::Approve(form));
                }
                _ => {
                    self.modal = Some(Modal::Approve(form));
                }
            },
            Modal::Link(mut form) => match key.code {
                KeyCode::Esc => {
                    self.set_status(StatusKind::Info, "Link cancelled.");
                }
                KeyCode::Char('m') if !form.manual_mode => {
                    form.manual_mode = true;
                    form.error = None;
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Tab if form.manual_mode && !form.candidates.is_empty() => {
                    form.manual_mode = false;
                    form.error = None;
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Char('j') | KeyCode::Down
                    if !form.manual_mode && !form.candidates.is_empty() =>
                {
                    form.selected = (form.selected + 1).min(form.candidates.len() - 1);
                    self.sync_link_selection(&mut form);
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Char('k') | KeyCode::Up
                    if !form.manual_mode && !form.candidates.is_empty() =>
                {
                    form.selected = form.selected.saturating_sub(1);
                    self.sync_link_selection(&mut form);
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Backspace if form.manual_mode => {
                    match form.origin {
                        LinkOrigin::FromReceipt => {
                            form.txn_id.pop();
                        }
                        LinkOrigin::FromTransaction => {
                            form.sha256.pop();
                        }
                    }
                    form.error = None;
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Char(c)
                    if form.manual_mode && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    match form.origin {
                        LinkOrigin::FromReceipt => form.txn_id.push(c),
                        LinkOrigin::FromTransaction => form.sha256.push(c),
                    }
                    form.error = None;
                    self.modal = Some(Modal::Link(form));
                }
                KeyCode::Enter => {
                    if !form.manual_mode {
                        self.sync_link_selection(&mut form);
                    }
                    let sha = form.sha256.trim().to_owned();
                    let txn_id = form.txn_id.trim().to_owned();
                    if !is_valid_sha256(&sha) {
                        form.error = Some("Invalid 64-char lowercase SHA-256 digest.".to_owned());
                        self.modal = Some(Modal::Link(form));
                    } else if txn_id.is_empty() {
                        form.error = Some("Transaction ID cannot be empty.".to_owned());
                        self.modal = Some(Modal::Link(form));
                    } else {
                        match self.vault.link_receipt_to_txn(&sha, &txn_id) {
                            Ok(()) => {
                                let short = sha_prefix(&sha, 10);
                                let _ = self.reload();
                                self.set_status(
                                    StatusKind::Ok,
                                    format!("Linked receipt {short} <-> {txn_id}."),
                                );
                            }
                            Err(err) => {
                                form.error = Some(err.to_string());
                                self.modal = Some(Modal::Link(form));
                            }
                        }
                    }
                }
                _ => {
                    self.modal = Some(Modal::Link(form));
                }
            },
        }
    }

    fn sync_link_selection(&self, form: &mut LinkForm) {
        if let Some(cand) = form.candidates.get(form.selected) {
            form.sha256 = cand.sha256.clone();
            form.txn_id = cand.txn_id.clone();
        }
    }

    fn submit_add_txn(&self, form: &AddTxnForm) -> Result<String, String> {
        let date = Date::parse(form.date.trim()).map_err(|e| e.to_string())?;
        let desc = form.description.trim();
        if desc.is_empty() {
            return Err("Description cannot be empty.".to_owned());
        }
        let debit = form.debit.trim();
        if debit.is_empty() {
            return Err("Debit account cannot be empty.".to_owned());
        }
        let credit = form.credit.trim();
        if credit.is_empty() {
            return Err("Credit account cannot be empty.".to_owned());
        }
        let qty = Dec128::parse(form.amount.trim()).map_err(|e| e.to_string())?;
        if qty.value == 0 {
            return Err("Amount must be non-zero.".to_owned());
        }
        let neg_val = qty
            .value
            .checked_neg()
            .ok_or_else(|| "Decimal overflow.".to_owned())?;
        let neg_qty = Dec128 {
            value: neg_val,
            scale: qty.scale,
        };
        let commodity = form.commodity.trim();
        let comm = if commodity.is_empty() {
            self.vault.config.default_commodity.clone()
        } else {
            commodity.to_owned()
        };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seed = format!(
            "{}|{desc}|{debit}|{credit}|{}|{comm}|{nanos}",
            form.date.trim(),
            qty.format_fixed()
        );
        let txn_id = format!("tx-{}", &sha256_hex(seed.as_bytes())[..10]);

        let txn = Transaction {
            date,
            status: TxnStatus::Unmarked,
            code: None,
            description: desc.to_owned(),
            comment: String::new(),
            tags: vec![Tag {
                key: "id".to_owned(),
                value: txn_id.clone(),
            }],
            postings: vec![
                Posting {
                    account: debit.to_owned(),
                    virtual_kind: VirtualKind::None,
                    amount: Some(Amount {
                        qty,
                        commodity: comm.clone(),
                    }),
                    cost: None,
                    assertion: None,
                    comment: String::new(),
                    tags: Vec::new(),
                    raw_line: String::new(),
                },
                Posting {
                    account: credit.to_owned(),
                    virtual_kind: VirtualKind::None,
                    amount: Some(Amount {
                        qty: neg_qty,
                        commodity: comm,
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

        validate_transaction(&txn, &self.journal.commodities).map_err(|e| e.to_string())?;
        let ledger_path = self.vault.root.join("ledger.journal");
        append_transaction_atomic(&ledger_path, &txn).map_err(|e| e.to_string())?;
        Ok(txn_id)
    }

    fn active_list_len(&self) -> usize {
        match self.active_tab {
            Tab::Dashboard => self.net_worth.len(),
            Tab::Register => self.filtered_txns().len(),
            Tab::Inbox => self.filtered_inbox_docs().len(),
            Tab::Vault => self.filtered_vault_docs().len(),
            Tab::Budgets => match self.budgets_focus {
                BudgetsFocus::Budgets => self.budgets.len(),
                BudgetsFocus::Recurring => self.pending_recurring.len(),
            },
            Tab::NetWorth => self.balances.len(),
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.active_list_len();
        let slot =
            if self.active_tab == Tab::Budgets && self.budgets_focus == BudgetsFocus::Recurring {
                &mut self.recurring_selected
            } else {
                &mut self.selected[self.active_tab.index()]
            };
        if len == 0 {
            *slot = 0;
            return;
        }
        if delta > 0 {
            *slot = (*slot).saturating_add(delta as usize).min(len - 1);
        } else {
            *slot = (*slot).saturating_sub(delta.unsigned_abs());
        }
    }

    fn clamp_active_selection(&mut self) {
        let len = self.active_list_len();
        let slot =
            if self.active_tab == Tab::Budgets && self.budgets_focus == BudgetsFocus::Recurring {
                &mut self.recurring_selected
            } else {
                &mut self.selected[self.active_tab.index()]
            };
        if len == 0 {
            *slot = 0;
        } else if *slot >= len {
            *slot = len - 1;
        }
    }

    fn clamp_all_selections(&mut self) {
        let lens = [
            self.net_worth.len(),
            self.filtered_txns().len(),
            self.filtered_inbox_docs().len(),
            self.filtered_vault_docs().len(),
            self.budgets.len(),
            self.balances.len(),
        ];
        for (slot, len) in self.selected.iter_mut().zip(lens) {
            if len == 0 {
                *slot = 0;
            } else if *slot >= len {
                *slot = len - 1;
            }
        }
        let rec_len = self.pending_recurring.len();
        if rec_len == 0 {
            self.recurring_selected = 0;
        } else if self.recurring_selected >= rec_len {
            self.recurring_selected = rec_len - 1;
        }
    }
}

fn status_rank(status: DocStatus) -> u8 {
    match status {
        DocStatus::Quarantined => 0,
        DocStatus::Ready => 1,
        DocStatus::Approved => 2,
    }
}

/// Returns the best human-readable label for a [`DocMeta`].
#[must_use]
pub fn doc_display_name(doc: &DocMeta) -> &str {
    doc.vendor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&doc.orig_name)
}

fn doc_matches_query(doc: &DocMeta, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    doc.orig_name.to_ascii_lowercase().contains(q)
        || doc.sha256.contains(q)
        || doc
            .vendor
            .as_deref()
            .is_some_and(|v| v.to_ascii_lowercase().contains(q))
        || doc.snippet.to_ascii_lowercase().contains(q)
        || doc
            .reasons
            .iter()
            .any(|r| r.to_ascii_lowercase().contains(q))
        || doc.tags.iter().any(|t| t.to_ascii_lowercase().contains(q))
}

fn build_txn_rows(journal: &Journal) -> Vec<TxnRow> {
    let mut rows = Vec::new();
    for entry in &journal.entries {
        let Entry::Transaction(txn) = entry else {
            continue;
        };
        let id = txn
            .tags
            .iter()
            .find(|t| t.key == "id")
            .map(|t| t.value.clone());
        let receipt_shas: Vec<String> = txn
            .tags
            .iter()
            .filter(|t| t.key == "receipt")
            .filter_map(|t| t.value.strip_prefix("sha256:").map(str::to_owned))
            .collect();
        let primary_account = txn
            .postings
            .first()
            .map(|p| p.account.clone())
            .unwrap_or_default();
        let offset_account = txn
            .postings
            .get(1)
            .map(|p| p.account.clone())
            .unwrap_or_default();
        let (amount_display, amount_qty, commodity) = txn
            .postings
            .iter()
            .find_map(|p| p.amount.as_ref())
            .map(|a| (a.to_string(), Some(a.qty), a.commodity.clone()))
            .unwrap_or_else(|| ("(elided)".to_owned(), None, String::new()));
        let status_char = match txn.status {
            TxnStatus::Cleared => "*",
            TxnStatus::Pending => "!",
            TxnStatus::Unmarked => " ",
        };
        rows.push(TxnRow {
            index: rows.len(),
            id,
            date: txn.date,
            description: txn.description.clone(),
            primary_account,
            offset_account,
            amount_display,
            amount_qty,
            commodity,
            receipt_shas,
            status_char,
            txn: txn.clone(),
        });
    }
    rows
}

fn sha_prefix(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn list_inbox_files(inbox_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(inbox_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_file()))
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files
}

fn score_pair(doc: &DocMeta, txn: &TxnRow) -> (u16, String) {
    let doc_vendor = doc_display_name(doc);
    let doc_qty = doc
        .total
        .as_ref()
        .map(|a| a.qty)
        .unwrap_or(Dec128 { value: 0, scale: 2 });
    let txn_qty = txn.amount_qty.unwrap_or(Dec128 { value: 0, scale: 2 });
    let day_diff = doc
        .date
        .map(|d| txn.date.days_since(&d))
        .unwrap_or(i64::MAX / 2);
    let score = match_score(doc_vendor, &txn.description, doc_qty, txn_qty, day_diff);
    (score.combined_bp, score.verdict.as_str().to_owned())
}

fn verdict_rank(verdict: &str) -> u8 {
    match verdict {
        "match" => 3,
        "probable" => 2,
        "possible" => 1,
        _ => 0,
    }
}

fn sort_candidates(candidates: &mut [LinkCandidate]) {
    candidates.sort_by(|a, b| {
        verdict_rank(&b.verdict)
            .cmp(&verdict_rank(&a.verdict))
            .then_with(|| b.score_bp.cmp(&a.score_bp))
            .then_with(|| a.label.cmp(&b.label))
    });
}
