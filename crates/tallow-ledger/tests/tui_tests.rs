use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use tallow_ledger::extract::ExtractedReceipt;
use tallow_ledger::journal::{
    Posting, Tag, Transaction, TxnStatus, VirtualKind, append_transaction_atomic,
};
use tallow_ledger::money::{Amount, Date, Dec128};
use tallow_ledger::tui::{App, BudgetsFocus, Modal, Tab, ThemeKind};
use tallow_ledger::vault::{DocStatus, Vault};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("tallow_tui_{prefix}_{pid}_{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent {
        code,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn key_char(c: char) -> KeyEvent {
    key(KeyCode::Char(c))
}

fn render_to_string(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| app.render(frame))
        .expect("draw TUI frame");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn type_text(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key(key_char(ch));
    }
}

fn clear_field(app: &mut App, count: usize) {
    for _ in 0..count {
        app.handle_key(key(KeyCode::Backspace));
    }
}

fn make_balanced_txn(
    id: &str,
    date: &str,
    desc: &str,
    debit: &str,
    credit: &str,
    amount: &str,
    commodity: &str,
) -> Transaction {
    let qty = Dec128::parse(amount).expect("parse amount");
    let neg_qty = Dec128 {
        value: -qty.value,
        scale: qty.scale,
    };
    Transaction {
        date: Date::parse(date).expect("parse date"),
        status: TxnStatus::Cleared,
        code: None,
        description: desc.to_owned(),
        comment: String::new(),
        tags: vec![Tag {
            key: "id".to_owned(),
            value: id.to_owned(),
        }],
        postings: vec![
            Posting {
                account: debit.to_owned(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty,
                    commodity: commodity.to_owned(),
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
                    commodity: commodity.to_owned(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
        ],
        raw_lines: Vec::new(),
    }
}

fn extracted_receipt(
    vendor: &str,
    date: &str,
    total: &str,
    commodity: &str,
    confidence_bp: u16,
    reasons: Vec<&str>,
) -> ExtractedReceipt {
    ExtractedReceipt {
        vendor: Some(vendor.to_owned()),
        date: Some(Date::parse(date).expect("parse date")),
        total: Some(Amount {
            qty: Dec128::parse(total).expect("parse total"),
            commodity: commodity.to_owned(),
        }),
        snippet: format!("{vendor}\nDate: {date}\nTOTAL: {total} {commodity}"),
        confidence_bp,
        reasons: reasons.into_iter().map(str::to_owned).collect(),
        adapter: "test".to_owned(),
    }
}

#[test]
fn test_all_six_tabs_render_at_80x24_on_empty_vault() {
    let dir = TempDir::new("empty_80x24");
    let vault = Vault::init(&dir.path).expect("init vault");
    let mut app = App::new(vault);

    let tabs = [
        ('1', Tab::Dashboard, "Dashboard"),
        ('2', Tab::Register, "Register"),
        ('3', Tab::Inbox, "Inbox"),
        ('4', Tab::Vault, "Vault"),
        ('5', Tab::Budgets, "Budgets"),
        ('6', Tab::NetWorth, "Net Worth"),
    ];

    for (digit, expected_tab, label) in tabs {
        app.handle_key(key_char(digit));
        assert_eq!(app.active_tab(), expected_tab);
        let screen = render_to_string(&app, 80, 24);
        assert!(
            screen.contains("tallow-ledger"),
            "tab {label} missing app title:\n{screen}"
        );
        assert!(
            screen.contains(label),
            "tab {label} missing tab label:\n{screen}"
        );
        assert_eq!(screen.lines().count(), 24, "expected 24 lines at 80x24");
        for line in screen.lines() {
            assert!(
                line.chars().count() <= 80,
                "line exceeded 80 chars on tab {label}: {line:?}"
            );
        }
    }
}

#[test]
fn test_vim_navigation_tab_switch_and_theme_cycle() {
    let dir = TempDir::new("nav_theme");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-01",
            "2026-01-02",
            "Coffee Shop",
            "Expenses:Food:Coffee",
            "Assets:Checking",
            "5.50",
            "USD",
        ),
    )
    .expect("append tx-01");
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-02",
            "2026-01-03",
            "Corner Market",
            "Expenses:Groceries",
            "Assets:Checking",
            "42.00",
            "USD",
        ),
    )
    .expect("append tx-02");
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-03",
            "2026-01-04",
            "Bookstore",
            "Expenses:Books",
            "Assets:Checking",
            "18.99",
            "USD",
        ),
    )
    .expect("append tx-03");

    let mut app = App::new(vault);
    assert_eq!(app.active_tab(), Tab::Dashboard);
    assert_eq!(app.theme_kind(), ThemeKind::Dark);

    // Theme cycle: Dark -> Light -> Solarized -> Dark
    app.handle_key(key_char('t'));
    assert_eq!(app.theme_kind(), ThemeKind::Light);
    app.handle_key(key_char('t'));
    assert_eq!(app.theme_kind(), ThemeKind::Solarized);
    app.handle_key(key_char('t'));
    assert_eq!(app.theme_kind(), ThemeKind::Dark);

    // Tab cycling via Tab / BackTab
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.active_tab(), Tab::Register);
    app.handle_key(key(KeyCode::BackTab));
    assert_eq!(app.active_tab(), Tab::Dashboard);

    // Direct jump to Register and vim j/k navigation
    app.handle_key(key_char('2'));
    assert_eq!(app.active_tab(), Tab::Register);
    assert_eq!(app.selected_index(), 0);

    app.handle_key(key_char('j'));
    assert_eq!(app.selected_index(), 1);
    app.handle_key(key_char('j'));
    assert_eq!(app.selected_index(), 2);
    // Clamps at end
    app.handle_key(key_char('j'));
    assert_eq!(app.selected_index(), 2);
    // Moves back up
    app.handle_key(key_char('k'));
    assert_eq!(app.selected_index(), 1);
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.selected_index(), 0);
    // Clamps at start
    app.handle_key(key_char('k'));
    assert_eq!(app.selected_index(), 0);

    // Quit flag
    assert!(!app.should_quit());
    app.handle_key(key_char('q'));
    assert!(app.should_quit());
}

#[test]
fn test_inbox_quarantine_approve_and_link_modal_state() {
    let dir = TempDir::new("approve_link");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    // Existing transaction matching the second receipt
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-grocery",
            "2026-02-10",
            "Trader Joes",
            "Expenses:Groceries",
            "Assets:Checking",
            "64.28",
            "USD",
        ),
    )
    .expect("append txn");

    // Quarantined receipt #1 (low confidence -> staged in quarantine)
    let r1_path = dir.path.join("r1.txt");
    fs::write(&r1_path, "Blue Bottle Coffee\nTOTAL 7.50 USD\n").expect("write r1");
    let r1 = vault
        .ingest_file(
            &r1_path,
            extracted_receipt(
                "Blue Bottle Coffee",
                "2026-02-11",
                "7.50",
                "USD",
                5000,
                vec!["low confidence"],
            ),
        )
        .expect("ingest r1");
    assert_eq!(r1.meta.status, DocStatus::Quarantined);

    // Ready receipt #2 (high confidence, matches Trader Joes txn)
    let r2_path = dir.path.join("r2.txt");
    fs::write(&r2_path, "Trader Joes\nTOTAL 64.28 USD\n").expect("write r2");
    let r2 = vault
        .ingest_file(
            &r2_path,
            extracted_receipt("Trader Joes", "2026-02-10", "64.28", "USD", 9500, vec![]),
        )
        .expect("ingest r2");
    assert_eq!(r2.meta.status, DocStatus::Ready);

    let mut app = App::new(vault.clone());
    app.handle_key(key_char('3')); // Inbox tab
    assert_eq!(app.active_tab(), Tab::Inbox);

    // Quarantined doc should sort first in Inbox
    let screen = render_to_string(&app, 80, 24);
    assert!(screen.contains("Blue Bottle Coffee"), "inbox:\n{screen}");

    // Open Approve modal with `e`
    app.handle_key(key_char('e'));
    assert!(matches!(app.modal(), Some(Modal::Approve(_))));
    let approve_screen = render_to_string(&app, 80, 24);
    assert!(
        approve_screen.contains("Approve"),
        "approve modal missing title:\n{approve_screen}"
    );
    // Enter approves using defaults (Expenses:Uncategorized / Liabilities:Pending)
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal().is_none(), "approve modal should close");

    let docs_after = vault.list_docs().expect("list docs");
    let r1_after = docs_after
        .iter()
        .find(|d| d.sha256 == r1.sha256)
        .expect("find r1");
    assert_eq!(r1_after.status, DocStatus::Approved);

    // Now the remaining doc in Inbox should be r2 (Trader Joes). Open Link modal with `l`.
    app.handle_key(key_char('l'));
    match app.modal() {
        Some(Modal::Link(form)) => {
            assert_eq!(form.sha256, r2.sha256);
            assert!(!form.candidates.is_empty(), "expected ranked candidates");
            assert_eq!(form.candidates[0].txn_id, "tx-grocery");
        }
        other => panic!("expected Modal::Link, got {other:?}"),
    }
    let link_screen = render_to_string(&app, 80, 24);
    assert!(
        link_screen.contains("Link"),
        "link modal missing title:\n{link_screen}"
    );
    assert!(
        link_screen.contains("Trader Joes"),
        "link modal missing candidate:\n{link_screen}"
    );

    // Confirm link with Enter
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal().is_none(), "link modal should close");

    let journal_text = fs::read_to_string(&ledger).expect("read journal");
    assert!(
        journal_text.contains(&format!("receipt:sha256:{}", r2.sha256)),
        "expected receipt tag in journal:\n{journal_text}"
    );
}

#[test]
fn test_quick_add_modal_validation_and_atomic_write() {
    let dir = TempDir::new("quick_add");
    let vault = Vault::init(&dir.path).expect("init vault");
    let mut app = App::new(vault.clone());

    app.handle_key(key_char('a'));
    assert!(matches!(app.modal(), Some(Modal::AddTxn(_))));

    // Submit empty description/amount -> stays open with error
    app.handle_key(key(KeyCode::Enter));
    match app.modal() {
        Some(Modal::AddTxn(form)) => {
            assert!(form.error.is_some(), "expected validation error");
        }
        other => panic!("expected AddTxn modal to remain open, got {other:?}"),
    }

    // Fill all 6 fields: date, desc, debit, credit, amount, commodity
    // Field 0: date (pre-filled with today)
    clear_field(&mut app, 12);
    type_text(&mut app, "2026-03-15");
    app.handle_key(key(KeyCode::Tab));
    // Field 1: desc
    type_text(&mut app, "Acme Bakery");
    app.handle_key(key(KeyCode::Tab));
    // Field 2: debit
    clear_field(&mut app, 40);
    type_text(&mut app, "Expenses:Food");
    app.handle_key(key(KeyCode::Tab));
    // Field 3: credit
    clear_field(&mut app, 40);
    type_text(&mut app, "Assets:Checking");
    app.handle_key(key(KeyCode::Tab));
    // Field 4: amount
    type_text(&mut app, "12.34");
    app.handle_key(key(KeyCode::Tab));
    // Field 5: commodity (pre-filled USD)
    app.handle_key(key(KeyCode::Enter));

    assert!(app.modal().is_none(), "expected AddTxn modal to close");
    let text = fs::read_to_string(vault.root.join("ledger.journal")).expect("read journal");
    assert!(text.contains("Acme Bakery"));
    assert!(text.contains("12.34 USD"));
    assert!(text.contains("-12.34 USD"));
}

#[test]
fn test_search_filter_filters_register_vault_and_inbox() {
    let dir = TempDir::new("search_filter");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-a",
            "2026-01-10",
            "Alpha Coffee",
            "Expenses:Food",
            "Assets:Checking",
            "4.50",
            "USD",
        ),
    )
    .expect("append tx-a");
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-b",
            "2026-01-11",
            "Beta Hardware",
            "Expenses:Tools",
            "Assets:Checking",
            "29.99",
            "USD",
        ),
    )
    .expect("append tx-b");

    let mut app = App::new(vault);
    app.handle_key(key_char('2')); // Register
    assert_eq!(app.filtered_txns().len(), 2);

    app.handle_key(key_char('/'));
    assert!(matches!(app.modal(), Some(Modal::Search { .. })));
    type_text(&mut app, "beta");
    assert_eq!(app.filtered_txns().len(), 1);
    assert_eq!(app.filtered_txns()[0].description, "Beta Hardware");

    // Enter keeps filter and closes search modal
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal().is_none());
    assert_eq!(app.search_query(), "beta");
    assert_eq!(app.filtered_txns().len(), 1);

    // Esc clears active filter
    app.handle_key(key(KeyCode::Esc));
    assert!(app.search_query().is_empty());
    assert_eq!(app.filtered_txns().len(), 2);
}

#[test]
fn test_populated_vault_renders_all_tabs_at_80x24() {
    let dir = TempDir::new("populated");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-sal",
            "2026-05-01",
            "Employer Payroll",
            "Assets:Checking",
            "Income:Salary",
            "5000.00",
            "USD",
        ),
    )
    .expect("append salary");
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-food",
            "2026-05-05",
            "Whole Foods",
            "Expenses:Food:Groceries",
            "Assets:Checking",
            "150.00",
            "USD",
        ),
    )
    .expect("append groceries");

    fs::write(
        vault.root.join("budgets.toml"),
        r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "400.00"
commodity = "USD"
rollover = "positive"

[[goals]]
name = "Emergency Fund"
account_prefix = "Assets:Checking"
target = "10000.00"
commodity = "USD"
"#,
    )
    .expect("write budgets.toml");

    fs::write(
        vault.root.join("recurring.toml"),
        r#"
[[recurring]]
id = "rent"
description = "Monthly Rent"
debit_account = "Expenses:Housing:Rent"
credit_account = "Assets:Checking"
amount = "1200.00"
commodity = "USD"
day_of_month = 1
start_month = "2026-05"
"#,
    )
    .expect("write recurring.toml");

    let mut app = App::new(vault);
    for (digit, expected) in [
        ('1', "5000.00"),
        ('2', "Whole Foods"),
        ('5', "Expenses:Food"),
        ('6', "Assets:Checking"),
    ] {
        app.handle_key(key_char(digit));
        let screen = render_to_string(&app, 80, 24);
        assert!(
            screen.contains(expected) || screen.contains("4850.00"),
            "tab {digit} missing expected `{expected}`:\n{screen}"
        );
    }

    // Verify Budgets tab shows goal name
    app.handle_key(key_char('5'));
    let budgets_screen = render_to_string(&app, 80, 24);
    assert!(
        budgets_screen.contains("Emergency Fund"),
        "budgets tab missing goal:\n{budgets_screen}"
    );
}

#[test]
fn test_mtime_reload_detects_external_journal_edit() {
    let dir = TempDir::new("mtime_reload");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    let mut app = App::new(vault);
    assert_eq!(app.filtered_txns().len(), 0);
    assert!(!app.reload_if_changed());

    // Ensure filesystem mtime advances even on coarse timestamp resolution
    thread::sleep(Duration::from_millis(50));
    append_transaction_atomic(
        &ledger,
        &make_balanced_txn(
            "tx-ext",
            "2026-04-01",
            "External Entry",
            "Expenses:Misc",
            "Assets:Checking",
            "9.99",
            "USD",
        ),
    )
    .expect("external append");
    // Touch mtime +2s forward defensively in case filesystem has 1s granularity
    let updated = fs::read_to_string(&ledger).expect("read");
    fs::write(&ledger, updated).expect("rewrite");

    // If the FS has 1s mtime granularity, bump by sleeping once only if needed
    let mut reloaded = app.reload_if_changed();
    if !reloaded {
        thread::sleep(Duration::from_millis(1100));
        let content = fs::read_to_string(&ledger).expect("read");
        fs::write(&ledger, content).expect("rewrite");
        reloaded = app.reload_if_changed();
    }
    assert!(reloaded, "expected mtime reload to fire");
    assert_eq!(app.filtered_txns().len(), 1);
    assert_eq!(app.filtered_txns()[0].description, "External Entry");

    // Simulate transient corrupt mid-write: must not panic and keeps prior valid state
    thread::sleep(Duration::from_millis(50));
    fs::write(&ledger, "2026-04-02 Broken txn\n    invalid line").expect("corrupt write");
    let _ = app.reload_if_changed();
    assert_eq!(app.filtered_txns().len(), 1);
}

#[test]
fn test_ingest_inbox_and_integrity_check_keys() {
    let dir = TempDir::new("ingest_check");
    let vault = Vault::init(&dir.path).expect("init vault");

    fs::write(
        vault.root.join("inbox/receipt.txt"),
        "Green Grocer\n2026-05-12\nTOTAL: $23.45\n",
    )
    .expect("write inbox receipt");

    let mut app = App::new(vault.clone());
    app.handle_key(key_char('i'));
    let docs = vault.list_docs().expect("list docs");
    assert_eq!(docs.len(), 1, "expected 1 doc ingested from inbox");

    app.handle_key(key_char('c'));
    let screen = render_to_string(&app, 80, 24);
    assert!(
        screen.contains("OK") || screen.contains("ok"),
        "expected integrity OK status on dashboard:\n{screen}"
    );
}

#[test]
fn test_inbox_ingest_skips_symlinks_and_subdirs() {
    let dir = TempDir::new("inbox_symlinks");
    let vault = Vault::init(&dir.path).expect("init vault");

    let inbox = vault.root.join("inbox");
    let regular = inbox.join("real_receipt.txt");
    fs::write(&regular, "Real Shop\n2026-06-01\nTOTAL: $11.00\n").expect("write real receipt");

    let subdir = inbox.join("nested_dir");
    fs::create_dir_all(&subdir).expect("create subdir");
    fs::write(
        subdir.join("inside.txt"),
        "Hidden Shop\n2026-06-01\nTOTAL: $99.00\n",
    )
    .expect("write nested file");

    #[cfg(unix)]
    {
        let secret = dir.path.join("outside_secret.txt");
        fs::write(&secret, "Secret Vendor\n2026-06-01\nTOTAL: $500.00\n")
            .expect("write outside secret");
        std::os::unix::fs::symlink(&secret, inbox.join("evil_link.txt"))
            .expect("create symlink in inbox");
    }

    let mut app = App::new(vault.clone());
    assert_eq!(
        app.inbox_files.len(),
        1,
        "only the real regular file should be listed in inbox_files"
    );

    app.handle_key(key_char('i'));
    let docs = vault.list_docs().expect("list docs");
    assert_eq!(
        docs.len(),
        1,
        "symlinks and subdirectories must be skipped by inbox ingest"
    );
    assert_eq!(docs[0].orig_name, "real_receipt.txt");
}

#[test]
fn test_modal_typing_q_and_t_does_not_quit_or_cycle_theme() {
    let dir = TempDir::new("modal_qt");
    let vault = Vault::init(&dir.path).expect("init vault");
    let mut app = App::new(vault);

    assert_eq!(app.theme_kind(), ThemeKind::Dark);
    assert!(!app.should_quit());

    // Search modal accepts 'q' and 't' as literal characters
    app.handle_key(key_char('/'));
    type_text(&mut app, "qt");
    assert!(!app.should_quit());
    assert_eq!(app.theme_kind(), ThemeKind::Dark);
    assert_eq!(app.search_query(), "qt");
    app.handle_key(key(KeyCode::Esc));

    // AddTxn modal accepts 'q' and 't' in description field
    app.handle_key(key_char('a'));
    app.handle_key(key(KeyCode::Tab)); // move to desc
    type_text(&mut app, "quote");
    assert!(!app.should_quit());
    assert_eq!(app.theme_kind(), ThemeKind::Dark);
    match app.modal() {
        Some(Modal::AddTxn(form)) => assert_eq!(form.description, "quote"),
        other => panic!("expected Modal::AddTxn, got {other:?}"),
    }
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.should_quit());
}

#[test]
fn test_link_modal_and_budgets_recurring_scrolling_and_focus() {
    let dir = TempDir::new("scrolling_focus");
    let vault = Vault::init(&dir.path).expect("init vault");
    let ledger = vault.root.join("ledger.journal");

    // Seed 10 transactions so Link modal overflows its 7-row window
    for i in 0..10 {
        append_transaction_atomic(
            &ledger,
            &make_balanced_txn(
                &format!("tx-{i:02}"),
                &format!("2026-05-{:02}", i + 1),
                &format!("Vendor-{i:02}"),
                "Expenses:Misc",
                "Assets:Checking",
                &format!("{}.00", i + 10),
                "USD",
            ),
        )
        .expect("append txn");
    }

    let r_path = dir.path.join("r.txt");
    fs::write(&r_path, "Unmatched\nTOTAL 999.00 USD\n").expect("write receipt");
    vault
        .ingest_file(
            &r_path,
            extracted_receipt("Unmatched", "2026-06-01", "999.00", "USD", 9000, vec![]),
        )
        .expect("ingest receipt");

    // Configure 2 budgets and 6 recurring templates so Recurring overflows its 4-row window
    fs::write(
        vault.root.join("budgets.toml"),
        r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "300.00"
commodity = "USD"

[[budgets]]
account = "Expenses:Misc"
monthly_limit = "500.00"
commodity = "USD"
"#,
    )
    .expect("write budgets.toml");

    let mut rec_toml = String::new();
    for i in 0..6 {
        rec_toml.push_str(&format!(
            r#"
[[recurring]]
id = "sub-{i:02}"
description = "Subscription {i:02}"
debit_account = "Expenses:Misc"
credit_account = "Assets:Checking"
amount = "{}.00"
commodity = "USD"
day_of_month = 1
start_month = "2026-12"
"#,
            i + 5
        ));
    }
    fs::write(vault.root.join("recurring.toml"), rec_toml).expect("write recurring.toml");

    let mut app = App::new(vault);
    app.today = Date::parse("2026-12-15").expect("parse today");
    app.reload().expect("reload with fixed today");

    // 1. Link modal sliding window past row 7 (index 9)
    app.handle_key(key_char('3')); // Inbox
    app.handle_key(key_char('l')); // Open Link modal
    let last_label = match app.modal() {
        Some(Modal::Link(form)) => {
            assert_eq!(form.candidates.len(), 10);
            form.candidates[9].label.clone()
        }
        other => panic!("expected Modal::Link, got {other:?}"),
    };
    let last_vendor = last_label
        .split('|')
        .nth(1)
        .map(str::trim)
        .expect("vendor token");
    for _ in 0..9 {
        app.handle_key(key_char('j'));
    }
    let link_screen = render_to_string(&app, 80, 24);
    assert!(
        link_screen.contains(last_vendor),
        "scrolled Link modal should keep candidate 9 ({last_vendor}) visible:\n{link_screen}"
    );
    app.handle_key(key(KeyCode::Esc));

    // 2. Tab::Budgets Space focus toggle & independent selection + Recurring sliding window
    app.handle_key(key_char('5')); // Budgets
    assert_eq!(app.budgets_focus(), BudgetsFocus::Budgets);
    app.handle_key(key_char('j')); // move Budgets selection to index 1
    assert_eq!(app.budgets_selected(), 1);
    assert_eq!(app.recurring_selected(), 0);

    // Space switches focus to Recurring; moving down scrolls past row 4 without touching Budgets
    app.handle_key(key_char(' '));
    assert_eq!(app.budgets_focus(), BudgetsFocus::Recurring);
    for _ in 0..5 {
        app.handle_key(key_char('j'));
    }
    assert_eq!(app.recurring_selected(), 5);
    assert_eq!(app.budgets_selected(), 1);

    let budgets_screen = render_to_string(&app, 80, 24);
    assert!(
        budgets_screen.contains("sub-05:2026-12"),
        "scrolled Recurring pane should keep item 5 visible:\n{budgets_screen}"
    );
    assert!(
        budgets_screen.contains("Expenses:Misc"),
        "Budgets breakdown should still reflect budgets_selected == 1:\n{budgets_screen}"
    );

    // Confirming posts sub-05 (the independently selected recurring item)
    app.handle_key(key(KeyCode::Enter));
    let journal_text = fs::read_to_string(&ledger).expect("read journal");
    assert!(
        journal_text.contains("recurring:sub-05:2026-12"),
        "expected Enter to confirm sub-05:\n{journal_text}"
    );
}
