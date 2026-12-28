use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tallow_ledger::budget::{
    BudgetLine, RecurringTemplate, Rollover, SavingsGoal, compute_budget_status, compute_goals,
    load_budgets_file, load_recurring_file, parse_budgets_toml, parse_recurring_toml,
    pending_recurring, skip_recurring_period,
};
use tallow_ledger::journal::parse_journal;
use tallow_ledger::money::{Date, Dec128};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn dec(s: &str) -> Dec128 {
    Dec128::parse(s).expect("valid test decimal")
}

fn date(s: &str) -> Date {
    Date::parse(s).expect("valid test date")
}

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "tallow-budget-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let bin = env!("CARGO_BIN_EXE_tallow-ledger");
    let out = Command::new(bin).args(args).output().expect("run CLI");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn test_rollover_positive_carries_surplus_clamps_overspend() {
    let journal = parse_journal(
        "\
2026-01-10 Groceries
    Expenses:Food:Groceries   300.00 USD
    Assets:Checking

2026-02-12 Dining Out
    Expenses:Food:Dining      800.00 USD
    Assets:Checking

2026-03-05 Market
    Expenses:Food:Groceries   120.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Food".to_owned(),
        monthly_limit: dec("500.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::Positive,
    }];

    // Jan: limit 500, spent 300 -> remaining 200, carry_out 200
    let jan = &compute_budget_status(&budgets, &journal, (2026, 1))[0];
    assert_eq!(jan.carried_in.format_fixed(), "0.00");
    assert_eq!(jan.available.format_fixed(), "500.00");
    assert_eq!(jan.spent.format_fixed(), "300.00");
    assert_eq!(jan.remaining.format_fixed(), "200.00");
    assert_eq!(jan.carry_out.format_fixed(), "200.00");

    // Feb: carried 200 + 500 = 700, spent 800 -> remaining -100, carry_out clamped to 0
    let feb = &compute_budget_status(&budgets, &journal, (2026, 2))[0];
    assert_eq!(feb.carried_in.format_fixed(), "200.00");
    assert_eq!(feb.available.format_fixed(), "700.00");
    assert_eq!(feb.spent.format_fixed(), "800.00");
    assert_eq!(feb.remaining.format_fixed(), "-100.00");
    assert_eq!(feb.carry_out.format_fixed(), "0.00");

    // Mar: carried 0 + 500 = 500, spent 120 -> remaining 380
    let mar = &compute_budget_status(&budgets, &journal, (2026, 3))[0];
    assert_eq!(mar.carried_in.format_fixed(), "0.00");
    assert_eq!(mar.available.format_fixed(), "500.00");
    assert_eq!(mar.spent.format_fixed(), "120.00");
    assert_eq!(mar.remaining.format_fixed(), "380.00");
    assert_eq!(mar.carry_out.format_fixed(), "380.00");
}

#[test]
fn test_rollover_all_carries_negative_envelope() {
    let journal = parse_journal(
        "\
2026-01-10 Big Dinner
    Expenses:Food   650.00 USD
    Assets:Checking

2026-02-15 Groceries
    Expenses:Food   200.00 USD
    Assets:Checking

2026-03-01 Light Month
    Expenses:Food   100.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Food".to_owned(),
        monthly_limit: dec("500.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::All,
    }];

    // Jan: 500 - 650 = -150 carried forward
    let jan = &compute_budget_status(&budgets, &journal, (2026, 1))[0];
    assert_eq!(jan.remaining.format_fixed(), "-150.00");
    assert_eq!(jan.carry_out.format_fixed(), "-150.00");

    // Feb: -150 + 500 = 350 available, spent 200 -> 150 remaining
    let feb = &compute_budget_status(&budgets, &journal, (2026, 2))[0];
    assert_eq!(feb.carried_in.format_fixed(), "-150.00");
    assert_eq!(feb.available.format_fixed(), "350.00");
    assert_eq!(feb.spent.format_fixed(), "200.00");
    assert_eq!(feb.remaining.format_fixed(), "150.00");
    assert_eq!(feb.carry_out.format_fixed(), "150.00");

    // Mar: 150 + 500 = 650 available, spent 100 -> 550 remaining
    let mar = &compute_budget_status(&budgets, &journal, (2026, 3))[0];
    assert_eq!(mar.carried_in.format_fixed(), "150.00");
    assert_eq!(mar.available.format_fixed(), "650.00");
    assert_eq!(mar.remaining.format_fixed(), "550.00");
}

#[test]
fn test_rollover_none_resets_every_month() {
    let journal = parse_journal(
        "\
2026-01-10 Groceries
    Expenses:Food   100.00 USD
    Assets:Checking

2026-02-12 Groceries
    Expenses:Food   450.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Food".to_owned(),
        monthly_limit: dec("500.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::None,
    }];

    let jan = &compute_budget_status(&budgets, &journal, (2026, 1))[0];
    assert_eq!(jan.remaining.format_fixed(), "400.00");
    assert_eq!(jan.carry_out.format_fixed(), "0.00");

    let feb = &compute_budget_status(&budgets, &journal, (2026, 2))[0];
    assert_eq!(feb.carried_in.format_fixed(), "0.00");
    assert_eq!(feb.available.format_fixed(), "500.00");
    assert_eq!(feb.remaining.format_fixed(), "50.00");
}

#[test]
fn test_refund_reduces_net_category_spend() {
    let journal = parse_journal(
        "\
2026-04-02 Hardware Store
    Expenses:Home   200.00 USD
    Assets:Checking

2026-04-10 Return Refund
    Assets:Checking   75.00 USD
    Expenses:Home    -75.00 USD
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Home".to_owned(),
        monthly_limit: dec("300.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::Positive,
    }];

    let apr = &compute_budget_status(&budgets, &journal, (2026, 4))[0];
    assert_eq!(apr.spent.format_fixed(), "125.00");
    assert_eq!(apr.remaining.format_fixed(), "175.00");
    assert_eq!(apr.carry_out.format_fixed(), "175.00");
}

#[test]
fn test_virtual_piggy_bank_does_not_mutate_journal() {
    let raw = "\
2026-01-01 Transfer to Emergency Fund
    Assets:Savings:Emergency   2500.00 USD
    Assets:Checking

2026-01-15 Top up
    Assets:Savings:Emergency:HYSA   500.00 USD
    Assets:Checking

2026-01-20 Virtual Note
    (Assets:Savings:Emergency)   9999.00 USD
";
    let journal = parse_journal(raw).expect("parse journal");
    let before = journal.clone();

    let goals = vec![
        SavingsGoal {
            name: "Emergency Fund".to_owned(),
            account_prefix: "Assets:Savings:Emergency".to_owned(),
            target: dec("10000.00"),
            commodity: "USD".to_owned(),
        },
        SavingsGoal {
            name: "Vacation".to_owned(),
            account_prefix: "Assets:Savings:Vacation".to_owned(),
            target: dec("1000.00"),
            commodity: "USD".to_owned(),
        },
    ];

    let statuses = compute_goals(&goals, &journal);
    assert_eq!(statuses.len(), 2);

    assert_eq!(statuses[0].name, "Emergency Fund");
    assert_eq!(statuses[0].current.format_fixed(), "3000.00");
    assert_eq!(statuses[0].target.format_fixed(), "10000.00");
    assert_eq!(statuses[0].remaining.format_fixed(), "7000.00");
    assert_eq!(statuses[0].progress_bp, 3000);

    assert_eq!(statuses[1].name, "Vacation");
    assert_eq!(statuses[1].current.format_fixed(), "0.00");
    assert_eq!(statuses[1].remaining.format_fixed(), "1000.00");
    assert_eq!(statuses[1].progress_bp, 0);

    // Journal is completely untouched.
    assert_eq!(journal, before);
}

#[test]
fn test_goals_progress_bp_clamping_and_zero_target() {
    let journal = parse_journal(
        "\
2026-01-01 Saved
    Assets:Savings:Goal   1500.00 USD
    Assets:Checking

2026-01-02 Overdrawn
    Assets:Savings:Neg   -100.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let goals = vec![
        SavingsGoal {
            name: "Overfunded".to_owned(),
            account_prefix: "Assets:Savings:Goal".to_owned(),
            target: dec("1000.00"),
            commodity: "USD".to_owned(),
        },
        SavingsGoal {
            name: "Negative Balance".to_owned(),
            account_prefix: "Assets:Savings:Neg".to_owned(),
            target: dec("500.00"),
            commodity: "USD".to_owned(),
        },
        SavingsGoal {
            name: "Zero Target".to_owned(),
            account_prefix: "Assets:Savings:Goal".to_owned(),
            target: dec("0.00"),
            commodity: "USD".to_owned(),
        },
    ];

    let s = compute_goals(&goals, &journal);
    assert_eq!(s[0].progress_bp, 10_000);
    assert_eq!(s[0].remaining.format_fixed(), "0.00");
    assert_eq!(s[1].progress_bp, 0);
    assert_eq!(s[1].remaining.format_fixed(), "600.00");
    assert_eq!(s[2].progress_bp, 0);
}

#[test]
fn test_segment_aware_prefix_matching() {
    let journal = parse_journal(
        "\
2026-05-01 Groceries
    Expenses:Food:Groceries   100.00 USD
    Assets:Checking

2026-05-02 Taco Truck
    Expenses:FoodTruck         50.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Food".to_owned(),
        monthly_limit: dec("200.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::Positive,
    }];

    let may = &compute_budget_status(&budgets, &journal, (2026, 5))[0];
    assert_eq!(may.spent.format_fixed(), "100.00");
    assert_eq!(may.remaining.format_fixed(), "100.00");
}

#[test]
fn test_multi_commodity_isolation_and_skips_unbalanced_virtual() {
    let journal = parse_journal(
        "\
2026-05-01 USD Groceries
    Expenses:Food   100.00 USD
    Assets:Checking

2026-05-02 EUR Groceries
    Expenses:Food    80.00 EUR
    Assets:CheckingEUR

2026-05-03 Unbalanced Virtual Note
    (Expenses:Food)  500.00 USD
",
    )
    .expect("parse journal");

    let budgets = vec![
        BudgetLine {
            account: "Expenses:Food".to_owned(),
            monthly_limit: dec("200.00"),
            commodity: "USD".to_owned(),
            rollover: Rollover::Positive,
        },
        BudgetLine {
            account: "Expenses:Food".to_owned(),
            monthly_limit: dec("150.00"),
            commodity: "EUR".to_owned(),
            rollover: Rollover::Positive,
        },
    ];

    let statuses = compute_budget_status(&budgets, &journal, (2026, 5));
    assert_eq!(statuses[0].commodity, "USD");
    assert_eq!(statuses[0].spent.format_fixed(), "100.00");
    assert_eq!(statuses[1].commodity, "EUR");
    assert_eq!(statuses[1].spent.format_fixed(), "80.00");
}

#[test]
fn test_unbalanced_and_multiple_elided_groups_do_not_leak_into_budget_spend() {
    let journal = parse_journal(
        "\
2026-06-01 Valid Groceries
    Expenses:Food:Groceries   100.00 USD
    Assets:Checking

2026-06-02 Unbalanced Transaction
    Expenses:Food:Dining       75.00 USD
    Assets:Checking           -50.00 USD

2026-06-03 Multiple Elided Postings
    Expenses:Food:Coffee       10.00 USD
    Expenses:Food:Snacks
    Assets:Checking

2026-06-04 Unbalanced Balanced Virtual
    [Expenses:Food:Virtual]    40.00 USD
    [Assets:Envelope]         -30.00 USD
",
    )
    .expect("parse journal");

    let budgets = vec![BudgetLine {
        account: "Expenses:Food".to_owned(),
        monthly_limit: dec("300.00"),
        commodity: "USD".to_owned(),
        rollover: Rollover::Positive,
    }];

    let june = &compute_budget_status(&budgets, &journal, (2026, 6))[0];
    assert_eq!(june.spent.format_fixed(), "100.00");
    assert_eq!(june.remaining.format_fixed(), "200.00");
}

#[test]
fn test_recurring_detects_missed_and_respects_skipped_and_posted_tags() {
    let journal = parse_journal(
        "\
2026-01-01 Landlord  ; recurring:rent:2026-01
    Expenses:Housing:Rent   1500.00 USD
    Assets:Checking

2026-03-01 Cloud Host  ; id:tx-1, recurring:vps:2026-03
    Expenses:Tech:Cloud       20.00 USD
    Assets:Checking
",
    )
    .expect("parse journal");

    let templates = vec![
        RecurringTemplate {
            id: "rent".to_owned(),
            description: "Monthly Rent".to_owned(),
            debit_account: "Expenses:Housing:Rent".to_owned(),
            credit_account: "Assets:Checking".to_owned(),
            amount: dec("1500.00"),
            commodity: "USD".to_owned(),
            day_of_month: 1,
            start_ym: Some((2026, 1)),
            skipped_periods: vec!["2026-02".to_owned()],
        },
        RecurringTemplate {
            id: "vps".to_owned(),
            description: "Cloud Host".to_owned(),
            debit_account: "Expenses:Tech:Cloud".to_owned(),
            credit_account: "Assets:Checking".to_owned(),
            amount: dec("20.00"),
            commodity: "USD".to_owned(),
            day_of_month: 1,
            start_ym: None,
            skipped_periods: vec![],
        },
        RecurringTemplate {
            id: "internet".to_owned(),
            description: "Fiber Internet".to_owned(),
            debit_account: "Expenses:Utilities:Internet".to_owned(),
            credit_account: "Assets:Checking".to_owned(),
            amount: dec("70.00"),
            commodity: "USD".to_owned(),
            day_of_month: 15,
            start_ym: None,
            skipped_periods: vec![],
        },
    ];

    // On 2026-03-10:
    // - rent: 2026-01 posted, 2026-02 skipped, 2026-03 pending (due 2026-03-01 <= 2026-03-10)
    // - vps: 2026-03 already posted
    // - internet: due 2026-03-15 > 2026-03-10 (not due yet)
    let pending = pending_recurring(&templates, &journal, date("2026-03-10"));
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "rent");
    assert_eq!(pending[0].period, "2026-03");
    assert_eq!(pending[0].due_date, date("2026-03-01"));

    // On 2026-04-05: rent has 2026-03 and 2026-04 pending, vps has 2026-04 pending, internet not due yet
    let pending_apr = pending_recurring(&templates, &journal, date("2026-04-05"));
    let keys: Vec<(&str, &str)> = pending_apr
        .iter()
        .map(|p| (p.id.as_str(), p.period.as_str()))
        .collect();
    assert_eq!(
        keys,
        vec![("rent", "2026-03"), ("rent", "2026-04"), ("vps", "2026-04"),]
    );
}

#[test]
fn test_recurring_end_of_month_day_clamping_leap_and_non_leap() {
    let journal = parse_journal("").expect("empty journal");
    let templates = vec![RecurringTemplate {
        id: "eom".to_owned(),
        description: "End of month bill".to_owned(),
        debit_account: "Expenses:Misc".to_owned(),
        credit_account: "Assets:Checking".to_owned(),
        amount: dec("50.00"),
        commodity: "USD".to_owned(),
        day_of_month: 31,
        start_ym: Some((2024, 1)),
        skipped_periods: vec!["2024-01".to_owned(), "2024-03".to_owned()],
    }];

    // Leap year Feb 2024 clamps day 31 -> 2024-02-29
    let before = pending_recurring(&templates, &journal, date("2024-02-28"));
    assert!(before.is_empty());
    let leap_due = pending_recurring(&templates, &journal, date("2024-02-29"));
    assert_eq!(leap_due.len(), 1);
    assert_eq!(leap_due[0].due_date, date("2024-02-29"));
    assert_eq!(leap_due[0].period, "2024-02");

    // Non-leap year Feb 2025 clamps day 31 -> 2025-02-28
    let non_leap = vec![RecurringTemplate {
        start_ym: Some((2025, 2)),
        skipped_periods: vec![],
        ..templates[0].clone()
    }];
    let feb25 = pending_recurring(&non_leap, &journal, date("2025-02-28"));
    assert_eq!(feb25.len(), 1);
    assert_eq!(feb25[0].due_date, date("2025-02-28"));
    assert_eq!(feb25[0].period, "2025-02");
}

#[test]
fn test_budgets_and_recurring_toml_loaders_and_validation() {
    let budgets_toml = r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "500.00"
commodity = "USD"
rollover = "all"

[[budgets]]
account = "Expenses:Fun"
monthly_limit = "100.00"
commodity = "USD"

[[goals]]
name = "Emergency Fund"
account_prefix = "Assets:Savings:Emergency"
target = "10000.00"
commodity = "USD"
"#;
    let parsed_b = parse_budgets_toml(budgets_toml).expect("parse budgets toml");
    assert_eq!(parsed_b.budgets.len(), 2);
    assert_eq!(parsed_b.budgets[0].rollover, Rollover::All);
    assert_eq!(parsed_b.budgets[1].rollover, Rollover::Positive);
    assert_eq!(parsed_b.goals.len(), 1);

    let recurring_toml = r#"
[[recurring]]
id = "rent"
description = "Apartment Rent"
debit_account = "Expenses:Housing:Rent"
credit_account = "Assets:Checking"
amount = "1800.00"
commodity = "USD"
day_of_month = 1
start_ym = "2026-01"
skipped_periods = ["2026-02"]
"#;
    let parsed_r = parse_recurring_toml(recurring_toml).expect("parse recurring toml");
    assert_eq!(parsed_r.len(), 1);
    assert_eq!(parsed_r[0].start_ym, Some((2026, 1)));
    assert_eq!(parsed_r[0].skipped_periods, vec!["2026-02"]);

    // Reject invalid rollover / day_of_month / id containing ':'
    assert!(
        parse_budgets_toml(
            r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "100.00"
commodity = "USD"
rollover = "invalid"
"#
        )
        .is_err()
    );
    assert!(
        parse_recurring_toml(
            r#"
[[recurring]]
id = "bad:id"
description = "Bad"
debit_account = "Expenses:A"
credit_account = "Assets:B"
amount = "10.00"
commodity = "USD"
day_of_month = 1
"#
        )
        .is_err()
    );
    assert!(
        parse_recurring_toml(
            r#"
[[recurring]]
id = "bad_day"
description = "Bad"
debit_account = "Expenses:A"
credit_account = "Assets:B"
amount = "10.00"
commodity = "USD"
day_of_month = 32
"#
        )
        .is_err()
    );

    // Atomic file load + skip persistence
    let dir = temp_dir("toml");
    let bpath = dir.join("budgets.toml");
    let rpath = dir.join("recurring.toml");
    fs::write(&bpath, budgets_toml).unwrap();
    fs::write(&rpath, recurring_toml).unwrap();

    assert_eq!(load_budgets_file(&bpath).unwrap().budgets.len(), 2);
    assert!(skip_recurring_period(&rpath, "rent", "2026-03").unwrap());
    assert!(!skip_recurring_period(&rpath, "rent", "2026-03").unwrap());

    let reloaded = load_recurring_file(&rpath).unwrap();
    assert_eq!(reloaded[0].skipped_periods, vec!["2026-02", "2026-03"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&rpath).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_budget_goals_recurring_json_and_confirm_skip() {
    let dir = temp_dir("cli");
    let v = dir.to_str().unwrap();

    let (code, _, stderr) = run_cli(&["init", v, "--json"]);
    assert_eq!(code, 0, "init stderr: {stderr}");

    // Seed budgets.toml and recurring.toml
    fs::write(
        dir.join("budgets.toml"),
        r#"
[[budgets]]
account = "Expenses:Food"
monthly_limit = "400.00"
commodity = "USD"
rollover = "positive"

[[goals]]
name = "Rainy Day"
account_prefix = "Assets:Savings:Rainy"
target = "2000.00"
commodity = "USD"
"#,
    )
    .unwrap();
    fs::write(
        dir.join("recurring.toml"),
        r#"
[[recurring]]
id = "rent"
description = "Monthly Rent"
debit_account = "Expenses:Housing:Rent"
credit_account = "Assets:Checking"
amount = "1200.00"
commodity = "USD"
day_of_month = 1
start_ym = "2026-01"
"#,
    )
    .unwrap();

    let (code, _, stderr) = run_cli(&[
        "add",
        "--vault",
        v,
        "--date",
        "2026-01-10",
        "--desc",
        "Groceries",
        "--debit",
        "Expenses:Food:Groceries",
        "--credit",
        "Assets:Checking",
        "--amount",
        "150.00",
        "--json",
    ]);
    assert_eq!(code, 0, "add stderr: {stderr}");

    let (code, _, stderr) = run_cli(&[
        "add",
        "--vault",
        v,
        "--date",
        "2026-01-12",
        "--desc",
        "Save",
        "--debit",
        "Assets:Savings:Rainy",
        "--credit",
        "Assets:Checking",
        "--amount",
        "500.00",
        "--json",
    ]);
    assert_eq!(code, 0, "add save stderr: {stderr}");

    let (code, stdout, stderr) = run_cli(&["budget", "--month", "2026-02", "--vault", v, "--json"]);
    assert_eq!(code, 0, "budget stderr: {stderr}");
    assert!(stdout.contains("\"ok\":true"), "stdout: {stdout}");
    assert!(
        stdout.contains("\"command\":\"budget\""),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("\"carried_in\":\"250.00\""),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("\"available\":\"650.00\""),
        "stdout: {stdout}"
    );

    let (code, stdout, stderr) = run_cli(&["goals", "--vault", v, "--json"]);
    assert_eq!(code, 0, "goals stderr: {stderr}");
    assert!(stdout.contains("\"ok\":true"), "stdout: {stdout}");
    assert!(stdout.contains("\"progress_bp\":2500"), "stdout: {stdout}");

    // Recurring list on 2026-02-05 -> rent 2026-01 and 2026-02
    let (code, stdout, stderr) =
        run_cli(&["recurring", "--vault", v, "--today", "2026-02-05", "--json"]);
    assert_eq!(code, 0, "recurring stderr: {stderr}");
    assert!(
        stdout.contains("\"period\":\"2026-01\""),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("\"period\":\"2026-02\""),
        "stdout: {stdout}"
    );

    // Confirm 2026-01 and skip 2026-02
    let (code, stdout, stderr) = run_cli(&[
        "recurring",
        "--vault",
        v,
        "--confirm",
        "rent:2026-01",
        "--json",
    ]);
    assert_eq!(code, 0, "confirm stderr: {stderr}");
    assert!(stdout.contains("\"ok\":true"), "stdout: {stdout}");
    assert!(
        stdout.contains("\"tag\":\"recurring:rent:2026-01\""),
        "stdout: {stdout}"
    );

    // Double-confirming must fail
    let (code, stdout, _) = run_cli(&[
        "recurring",
        "--vault",
        v,
        "--confirm",
        "rent:2026-01",
        "--json",
    ]);
    assert_eq!(code, 1, "double confirm should fail: {stdout}");

    let (code, stdout, stderr) = run_cli(&[
        "recurring",
        "--vault",
        v,
        "--skip",
        "rent:2026-02",
        "--json",
    ]);
    assert_eq!(code, 0, "skip stderr: {stderr}");
    assert!(stdout.contains("\"skipped\":true"), "stdout: {stdout}");

    // Now pending on 2026-02-05 is empty
    let (code, stdout, stderr) =
        run_cli(&["recurring", "--vault", v, "--today", "2026-02-05", "--json"]);
    assert_eq!(code, 0, "recurring empty stderr: {stderr}");
    assert!(stdout.contains("\"pending\":[]"), "stdout: {stdout}");

    // Check vault integrity passes after recurring confirm
    let (code, stdout, stderr) = run_cli(&["check", "--vault", v, "--json"]);
    assert_eq!(code, 0, "check stderr: {stderr}, stdout: {stdout}");

    let _ = fs::remove_dir_all(&dir);
}
