use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use tallow_ledger::extract::ExtractedReceipt;
use tallow_ledger::journal::{format_transaction, parse_journal, validate_transaction};
use tallow_ledger::link::{MatchVerdict, normalize_name};
use tallow_ledger::money::{Amount, Date, Dec128};
use tallow_ledger::rules::{
    CsvProfile, Rule, RuleKind, RulesError, compute_fingerprint, existing_fingerprints,
    existing_receipt_shas, import_csv, load_csv_profile_toml, load_rules_toml,
};
use tallow_ledger::vault::{DocMeta, DocStatus, Vault, sha256_hex};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tallow_rules_{prefix}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn dec(s: &str) -> Dec128 {
    Dec128::parse(s).expect("valid decimal")
}

fn date(s: &str) -> Date {
    Date::parse(s).expect("valid date")
}

fn default_profile() -> CsvProfile {
    CsvProfile::default()
}

fn make_doc(
    sha: &str,
    vendor: Option<&str>,
    d: Option<&str>,
    total: Option<(&str, &str)>,
    status: DocStatus,
) -> DocMeta {
    DocMeta {
        sha256: sha.to_owned(),
        orig_name: "receipt.pdf".to_owned(),
        ext: "pdf".to_owned(),
        status,
        vendor: vendor.map(str::to_owned),
        date: d.map(date),
        total: total.map(|(q, c)| Amount {
            qty: dec(q),
            commodity: c.to_owned(),
        }),
        tags: Vec::new(),
        snippet: String::new(),
        confidence_bp: 9500,
        reasons: Vec::new(),
    }
}

fn sha(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_tallow-ledger")
}

#[test]
fn test_compute_fingerprint_matches_sha256_prefix() {
    let d = date("2026-03-10");
    let qty = dec("-5.00");
    let norm = normalize_name("BLUE BOTTLE #42");
    let fp = compute_fingerprint("Assets:Checking", d, qty, &norm, 0);
    let expected_input = format!("Assets:Checking|2026-03-10|-5|{norm}|0");
    let expected = &sha256_hex(expected_input.as_bytes())[..12];
    assert_eq!(fp, expected);
    assert_eq!(fp.len(), 12);
    assert!(
        fp.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
}

#[test]
fn test_identical_same_day_coffees_distinct_and_dedup_on_reimport() {
    let csv_two = "\
date,desc,amount
2026-03-10,BLUE BOTTLE COFFEE,-5.00
2026-03-10,Blue Bottle Coffee!,-5.00
";
    let rules = vec![Rule {
        pattern: "blue bottle".to_owned(),
        kind: RuleKind::Contains,
        payee: Some("Blue Bottle Coffee".to_owned()),
        account: "Expenses:Food:Coffee".to_owned(),
        tags: vec!["coffee".to_owned()],
    }];
    let existing = HashSet::new();
    let plan1 = import_csv(
        csv_two,
        "Assets:Checking",
        &default_profile(),
        &rules,
        &existing,
        &[],
        false,
    )
    .expect("first import succeeds");

    assert_eq!(plan1.transactions.len(), 2);
    assert!(plan1.skipped_fingerprints.is_empty());

    let norm = normalize_name("BLUE BOTTLE COFFEE");
    let fp0 = compute_fingerprint(
        "Assets:Checking",
        date("2026-03-10"),
        dec("-5.00"),
        &norm,
        0,
    );
    let fp1 = compute_fingerprint(
        "Assets:Checking",
        date("2026-03-10"),
        dec("-5.00"),
        &norm,
        1,
    );
    assert_ne!(fp0, fp1);

    let got_fp0 = plan1.transactions[0]
        .tags
        .iter()
        .find(|t| t.key == "fp")
        .map(|t| t.value.as_str());
    let got_fp1 = plan1.transactions[1]
        .tags
        .iter()
        .find(|t| t.key == "fp")
        .map(|t| t.value.as_str());
    assert_eq!(got_fp0, Some(fp0.as_str()));
    assert_eq!(got_fp1, Some(fp1.as_str()));

    for txn in &plan1.transactions {
        assert!(
            txn.tags
                .iter()
                .any(|t| t.key == "imported" && t.value == "csv")
        );
        validate_transaction(txn, &Default::default()).expect("balanced transaction");
        assert_eq!(txn.postings[0].account, "Assets:Checking");
        assert_eq!(txn.postings[0].amount.as_ref().unwrap().qty, dec("-5.00"));
        assert_eq!(txn.postings[1].account, "Expenses:Food:Coffee");
        assert_eq!(txn.postings[1].amount.as_ref().unwrap().qty, dec("5.00"));
    }

    // Re-importing the exact same CSV skips both.
    let seen: HashSet<String> = [fp0.clone(), fp1.clone()].into_iter().collect();
    let plan2 = import_csv(
        csv_two,
        "Assets:Checking",
        &default_profile(),
        &rules,
        &seen,
        &[],
        false,
    )
    .expect("reimport succeeds");
    assert!(plan2.transactions.is_empty());
    assert_eq!(plan2.skipped_fingerprints, vec![fp0, fp1]);

    // Importing an overlapping CSV with a 3rd identical coffee imports ONLY occ_idx = 2.
    let csv_three = "\
date,desc,amount
2026-03-10,BLUE BOTTLE COFFEE,-5.00
2026-03-10,BLUE BOTTLE COFFEE,-5.00
2026-03-10,BLUE BOTTLE COFFEE,-5.00
";
    let plan3 = import_csv(
        csv_three,
        "Assets:Checking",
        &default_profile(),
        &rules,
        &seen,
        &[],
        false,
    )
    .expect("overlapping import succeeds");
    assert_eq!(plan3.transactions.len(), 1);
    assert_eq!(plan3.skipped_fingerprints.len(), 2);
    let fp2 = compute_fingerprint(
        "Assets:Checking",
        date("2026-03-10"),
        dec("-5.00"),
        &norm,
        2,
    );
    let got_fp2 = plan3.transactions[0]
        .tags
        .iter()
        .find(|t| t.key == "fp")
        .map(|t| t.value.as_str());
    assert_eq!(got_fp2, Some(fp2.as_str()));
}

#[test]
fn test_rules_first_match_wins_and_normalizes_payee() {
    let rules = vec![
        Rule {
            pattern: "^SQ \\*BLUE".to_owned(),
            kind: RuleKind::Regex,
            payee: Some("Blue Bottle Coffee".to_owned()),
            account: "Expenses:Coffee:Specialty".to_owned(),
            tags: vec!["cat:coffee".to_owned(), "favorite".to_owned()],
        },
        Rule {
            pattern: "BLUE".to_owned(),
            kind: RuleKind::Contains,
            payee: Some("Wrong Second Rule".to_owned()),
            account: "Expenses:Other".to_owned(),
            tags: vec!["wrong".to_owned()],
        },
        Rule {
            pattern: "trader joe".to_owned(),
            kind: RuleKind::Contains,
            payee: None,
            account: "Expenses:Groceries".to_owned(),
            tags: Vec::new(),
        },
    ];
    let csv_data = "\
date,desc,amount
2026-03-10,SQ *BLUE BOTTLE #9,-6.50
2026-03-11,TRADER JOE'S #123,-42.10
2026-03-12,UNKNOWN CORNER STORE,-12.00
2026-03-13,DIRECT DEPOSIT PAYROLL,2500.00
";
    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &rules,
        &HashSet::new(),
        &[],
        false,
    )
    .expect("import succeeds");

    assert_eq!(plan.transactions.len(), 4);

    // First match wins + regex payee normalization + tags.
    let t0 = &plan.transactions[0];
    assert_eq!(t0.description, "Blue Bottle Coffee");
    assert_eq!(t0.postings[1].account, "Expenses:Coffee:Specialty");
    assert!(
        t0.tags
            .iter()
            .any(|t| t.key == "cat" && t.value == "coffee")
    );
    assert!(
        t0.tags
            .iter()
            .any(|t| t.key == "tag" && t.value == "favorite")
    );

    // Contains rule without payee override keeps trimmed original description.
    let t1 = &plan.transactions[1];
    assert_eq!(t1.description, "TRADER JOE'S #123");
    assert_eq!(t1.postings[1].account, "Expenses:Groceries");

    // Unmatched outflow -> Expenses:Uncategorized.
    let t2 = &plan.transactions[2];
    assert_eq!(t2.description, "UNKNOWN CORNER STORE");
    assert_eq!(t2.postings[1].account, "Expenses:Uncategorized");

    // Unmatched inflow -> Income:Uncategorized.
    let t3 = &plan.transactions[3];
    assert_eq!(t3.description, "DIRECT DEPOSIT PAYROLL");
    assert_eq!(t3.postings[1].account, "Income:Uncategorized");
}

#[test]
fn test_csv_stages_fuzzy_receipt_match_by_default() {
    let csv_data = "\
date,desc,amount
2026-03-10,TRADER JOE'S #123,-64.28
";
    let doc_ready = make_doc(
        &sha('a'),
        Some("Trader Joes"),
        Some("2026-03-11"),
        Some(("64.28", "USD")),
        DocStatus::Ready,
    );
    let doc_approved = make_doc(
        &sha('b'),
        Some("Trader Joes"),
        Some("2026-03-10"),
        Some(("64.28", "USD")),
        DocStatus::Approved,
    );
    let doc_incomplete = make_doc(
        &sha('c'),
        Some("Trader Joes"),
        None,
        Some(("64.28", "USD")),
        DocStatus::Quarantined,
    );
    let doc_eur = make_doc(
        &sha('d'),
        Some("Trader Joes"),
        Some("2026-03-10"),
        Some(("64.28", "EUR")),
        DocStatus::Ready,
    );

    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[doc_ready, doc_approved, doc_incomplete, doc_eur],
        false,
    )
    .expect("import succeeds");

    assert_eq!(plan.transactions.len(), 1);
    assert_eq!(plan.auto_attached_count, 0);
    assert!(
        !plan.transactions[0].tags.iter().any(|t| t.key == "receipt"),
        "default mode must NOT auto-attach receipt tags"
    );
    assert_eq!(plan.suggested_matches.len(), 1);
    let sug = &plan.suggested_matches[0];
    assert_eq!(sug.doc_sha256, sha('a'));
    assert_eq!(sug.score.verdict, MatchVerdict::Match);
    assert!(!sug.auto_attached);
}

#[test]
fn test_auto_attach_exact_only_attaches_exact_match_within_3_days() {
    let csv_data = "\
date,desc,amount
2026-03-10,Whole Foods Market,-45.00
2026-03-10,Target Store,-30.00
2026-03-10,Starbucks Coffee,-7.50
2026-03-10,Acme Hardware,-20.00
2026-03-10,Euro Cafe,-15.00
2026-03-10,Blue Bottle,-5.00
2026-03-10,Blue Bottle,-5.00
";
    use tallow_ledger::link::name_similarity_bp;
    let borderline_vendor = "Acme Hardware Supply Co Inc Ltd";
    let borderline_bp = name_similarity_bp(borderline_vendor, "Acme Hardware");
    assert!(
        (8_500..9_000).contains(&borderline_bp),
        "expected borderline vendor in 8500..9000, got {borderline_bp}"
    );

    let docs = vec![
        // Exact match, day_diff = 3 -> AUTO-ATTACH
        make_doc(
            &sha('1'),
            Some("Whole Foods Market"),
            Some("2026-03-13"),
            Some(("45.00", "USD")),
            DocStatus::Ready,
        ),
        // Exact match, day_diff = 4 -> STAGE ONLY
        make_doc(
            &sha('2'),
            Some("Target Store"),
            Some("2026-03-14"),
            Some(("30.00", "USD")),
            DocStatus::Ready,
        ),
        // Off by $0.01 -> STAGE ONLY (Probable)
        make_doc(
            &sha('3'),
            Some("Starbucks Coffee"),
            Some("2026-03-10"),
            Some(("7.51", "USD")),
            DocStatus::Ready,
        ),
        // Exact amount + same day, but vendor similarity in [8500, 9000) -> STAGE ONLY
        make_doc(
            &sha('4'),
            Some(borderline_vendor),
            Some("2026-03-10"),
            Some(("20.00", "USD")),
            DocStatus::Ready,
        ),
        // Commodity mismatch EUR vs USD -> neither attached nor suggested
        make_doc(
            &sha('5'),
            Some("Euro Cafe"),
            Some("2026-03-10"),
            Some(("15.00", "EUR")),
            DocStatus::Ready,
        ),
        // Single receipt for two identical Blue Bottle rows -> attach at most ONCE
        make_doc(
            &sha('6'),
            Some("Blue Bottle"),
            Some("2026-03-10"),
            Some(("5.00", "USD")),
            DocStatus::Ready,
        ),
    ];

    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &docs,
        true,
    )
    .expect("import succeeds");

    assert_eq!(plan.transactions.len(), 7);
    assert_eq!(plan.auto_attached_count, 2);

    let receipt_of = |idx: usize| {
        plan.transactions[idx]
            .tags
            .iter()
            .find(|t| t.key == "receipt")
            .map(|t| t.value.as_str())
    };

    let expected_wf = format!("sha256:{}", sha('1'));
    assert_eq!(receipt_of(0), Some(expected_wf.as_str()));
    assert_eq!(receipt_of(1), None);
    assert_eq!(receipt_of(2), None);
    assert_eq!(receipt_of(3), None);
    assert_eq!(receipt_of(4), None);

    let expected_bb = format!("sha256:{}", sha('6'));
    assert_eq!(receipt_of(5), Some(expected_bb.as_str()));
    assert_eq!(receipt_of(6), None);

    let staged_shas: Vec<&str> = plan
        .suggested_matches
        .iter()
        .map(|s| s.doc_sha256.as_str())
        .collect();
    assert!(staged_shas.contains(&sha('2').as_str()));
    assert!(staged_shas.contains(&sha('3').as_str()));
    assert!(staged_shas.contains(&sha('4').as_str()));
    assert!(!staged_shas.contains(&sha('1').as_str()));
    assert!(!staged_shas.contains(&sha('5').as_str()));
}

#[test]
fn test_invalid_regex_rule_returns_error() {
    let rules = vec![Rule {
        pattern: "[unclosed".to_owned(),
        kind: RuleKind::Regex,
        payee: None,
        account: "Expenses:Bad".to_owned(),
        tags: Vec::new(),
    }];
    let err = import_csv(
        "date,desc,amount\n",
        "Assets:Checking",
        &default_profile(),
        &rules,
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("invalid regex must fail");
    assert!(matches!(err, RulesError::InvalidRegex { .. }), "got: {err}");
}

#[test]
fn test_csv_parse_and_validation_errors() {
    // Missing column
    let err = import_csv(
        "date,desc,amount\n2026-03-10,Coffee\n",
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("missing column must fail");
    assert!(
        matches!(
            err,
            RulesError::MissingColumn { .. } | RulesError::Csv { .. }
        ),
        "got: {err}"
    );

    // Invalid date
    let err = import_csv(
        "date,desc,amount\n2026-02-30,Coffee,-5.00\n",
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("invalid calendar date must fail");
    assert!(matches!(err, RulesError::InvalidDate { .. }), "got: {err}");

    // Unsupported date format
    let bad_profile = CsvProfile {
        date_format: "%d %b %Y".to_owned(),
        ..default_profile()
    };
    let err = import_csv(
        "date,desc,amount\n10 Mar 2026,Coffee,-5.00\n",
        "Assets:Checking",
        &bad_profile,
        &[],
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("unsupported date format must fail");
    assert!(
        matches!(err, RulesError::UnsupportedDateFormat(_)),
        "got: {err}"
    );

    // Invalid amount
    let err = import_csv(
        "date,desc,amount\n2026-03-10,Coffee,not-a-number\n",
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("invalid amount must fail");
    assert!(
        matches!(err, RulesError::InvalidAmount { .. }),
        "got: {err}"
    );
}

#[test]
fn test_toml_rule_and_profile_loaders() {
    let empty = load_rules_toml("# only a comment\n").expect("empty rules TOML");
    assert!(empty.is_empty());

    let rules_toml = r#"
[[rule]]
pattern = "BLUE BOTTLE"
payee = "Blue Bottle Coffee"
account = "Expenses:Food:Coffee"
tags = ["cat:coffee"]

[[rule]]
pattern = "^AMZN"
kind = "regex"
account = "Expenses:Shopping"
"#;
    let rules = load_rules_toml(rules_toml).expect("valid rules TOML");
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].kind, RuleKind::Contains);
    assert_eq!(rules[0].payee.as_deref(), Some("Blue Bottle Coffee"));
    assert_eq!(rules[1].kind, RuleKind::Regex);

    let profile_toml = r#"
name = "chase-card"
date_col = 2
desc_col = 0
amount_col = 1
has_header = false
negate_amount = true
date_format = "%m/%d/%Y"
commodity = "USD"
"#;
    let profile = load_csv_profile_toml(profile_toml).expect("valid profile TOML");
    assert_eq!(profile.name, "chase-card");
    assert!(!profile.has_header);
    assert!(profile.negate_amount);
    assert_eq!(profile.date_format, "%m/%d/%Y");

    let csv_data = "BLUE BOTTLE,5.75,03/10/2026\n";
    let plan = import_csv(
        csv_data,
        "Liabilities:CreditCard",
        &profile,
        &rules,
        &HashSet::new(),
        &[],
        false,
    )
    .expect("custom profile import succeeds");
    assert_eq!(plan.transactions.len(), 1);
    let txn = &plan.transactions[0];
    assert_eq!(txn.date, date("2026-03-10"));
    assert_eq!(txn.description, "Blue Bottle Coffee");
    assert_eq!(txn.postings[0].amount.as_ref().unwrap().qty, dec("-5.75"));
    assert_eq!(txn.postings[1].account, "Expenses:Food:Coffee");
    assert_eq!(txn.postings[1].amount.as_ref().unwrap().qty, dec("5.75"));
}

#[test]
fn test_existing_fingerprints_extracts_from_journal() {
    let journal = parse_journal(
        "\
2026-03-10 Coffee  ; fp:0123456789ab, imported:csv
    Assets:Checking    -5.00 USD
    Expenses:Coffee     5.00 USD
",
    )
    .expect("parse journal");
    let fps = existing_fingerprints(&journal);
    assert!(fps.contains("0123456789ab"));
    assert_eq!(fps.len(), 1);
}

#[test]
fn test_cli_import_dry_run_and_apply_json() {
    let dir = temp_dir("cli_import");
    let vault_dir = dir.join("vault");
    let csv_path = dir.join("bank.csv");
    let receipt_path = dir.join("receipt.txt");

    // Init vault
    let init_out = Command::new(bin_path())
        .args(["init", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run init");
    assert!(
        init_out.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Seed merchant rule
    fs::write(
        vault_dir.join("rules/merchants.toml"),
        r#"
[[rule]]
pattern = "BLUE BOTTLE"
kind = "contains"
payee = "Blue Bottle Coffee"
account = "Expenses:Food:Coffee"
"#,
    )
    .expect("write rules");

    // Ingest a receipt with matching metadata directly via Vault API
    fs::write(&receipt_path, b"BLUE BOTTLE 2026-03-10 TOTAL 5.00 USD").expect("write receipt");
    let vault = Vault::open(&vault_dir).expect("open vault");
    vault
        .ingest_file(
            &receipt_path,
            ExtractedReceipt {
                vendor: Some("Blue Bottle Coffee".to_owned()),
                date: Some(date("2026-03-10")),
                total: Some(Amount {
                    qty: dec("5.00"),
                    commodity: "USD".to_owned(),
                }),
                confidence_bp: 9500,
                snippet: "BLUE BOTTLE".to_owned(),
                reasons: Vec::new(),
                adapter: "test".to_owned(),
            },
        )
        .expect("ingest receipt");

    fs::write(
        &csv_path,
        "date,desc,amount\n2026-03-10,BLUE BOTTLE,-5.00\n2026-03-10,BLUE BOTTLE,-5.00\n",
    )
    .expect("write csv");

    let ledger_before =
        fs::read_to_string(vault_dir.join("ledger.journal")).expect("read ledger before");

    // Dry run must NOT modify ledger.journal
    let dry_out = Command::new(bin_path())
        .args([
            "import",
            csv_path.to_str().unwrap(),
            "--account",
            "Assets:Checking",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run import dry-run");
    assert!(
        dry_out.status.success(),
        "dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_stdout = String::from_utf8(dry_out.stdout).expect("utf8 stdout");
    assert!(dry_stdout.contains("\"ok\":true"), "got: {dry_stdout}");
    assert!(dry_stdout.contains("\"dry_run\":true"), "got: {dry_stdout}");
    assert!(
        dry_stdout.contains("\"imported_count\":2"),
        "got: {dry_stdout}"
    );
    assert!(
        dry_stdout.contains("\"suggested_matches\":["),
        "got: {dry_stdout}"
    );
    let ledger_after_dry =
        fs::read_to_string(vault_dir.join("ledger.journal")).expect("read ledger after dry-run");
    assert_eq!(ledger_before, ledger_after_dry);

    // Real import with --auto-attach-exact
    let apply_out = Command::new(bin_path())
        .args([
            "import",
            csv_path.to_str().unwrap(),
            "--account",
            "Assets:Checking",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--auto-attach-exact",
            "--json",
        ])
        .output()
        .expect("run import apply");
    assert!(
        apply_out.status.success(),
        "apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply_out.stdout),
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_stdout = String::from_utf8(apply_out.stdout).expect("utf8 stdout");
    assert!(apply_stdout.contains("\"ok\":true"), "got: {apply_stdout}");
    assert!(
        apply_stdout.contains("\"imported_count\":2"),
        "got: {apply_stdout}"
    );
    assert!(
        apply_stdout.contains("\"auto_attached_count\":1"),
        "got: {apply_stdout}"
    );

    // Re-import skips both
    let reimport_out = Command::new(bin_path())
        .args([
            "import",
            csv_path.to_str().unwrap(),
            "--account",
            "Assets:Checking",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run reimport");
    assert!(reimport_out.status.success());
    let reimport_stdout = String::from_utf8(reimport_out.stdout).expect("utf8 stdout");
    assert!(
        reimport_stdout.contains("\"imported_count\":0"),
        "got: {reimport_stdout}"
    );
    assert!(
        reimport_stdout.contains("\"skipped_count\":2"),
        "got: {reimport_stdout}"
    );

    // Vault integrity check passes
    let check_out = Command::new(bin_path())
        .args(["check", "--vault", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run check");
    assert!(
        check_out.status.success(),
        "check failed: stdout={}",
        String::from_utf8_lossy(&check_out.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_semicolon_in_description_and_payee_preserves_fp_tag_roundtrip() {
    let csv_data = "\
date,desc,amount
2026-03-10,CAFE; ROASTERY,-5.00
2026-03-11,RULE MATCH; RAW,-8.00
";
    let rules = vec![Rule {
        pattern: "rule match".to_owned(),
        kind: RuleKind::Contains,
        payee: Some("Clean; Payee".to_owned()),
        account: "Expenses:Food".to_owned(),
        tags: Vec::new(),
    }];
    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &rules,
        &HashSet::new(),
        &[],
        false,
    )
    .expect("import succeeds");

    assert_eq!(plan.transactions.len(), 2);
    assert!(!plan.transactions[0].description.contains(';'));
    assert_eq!(plan.transactions[0].description, "CAFE ROASTERY");
    assert_eq!(plan.transactions[1].description, "Clean Payee");

    let expected_fps: HashSet<String> = plan
        .transactions
        .iter()
        .map(|t| {
            t.tags
                .iter()
                .find(|tag| tag.key == "fp")
                .expect("fp tag")
                .value
                .clone()
        })
        .collect();

    let rendered: String = plan.transactions.iter().map(format_transaction).collect();
    let parsed = parse_journal(&rendered).expect("round-trip journal parses");
    let parsed_fps = existing_fingerprints(&parsed);
    assert_eq!(parsed_fps, expected_fps);
}

#[test]
fn test_cli_cross_import_does_not_reuse_linked_receipt() {
    let dir = temp_dir("cli_cross_import");
    let vault_dir = dir.join("vault");
    let csv1 = dir.join("week1.csv");
    let csv2 = dir.join("week2.csv");
    let receipt_path = dir.join("receipt.txt");

    let init_out = Command::new(bin_path())
        .args(["init", vault_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run init");
    assert!(init_out.status.success());

    fs::write(&receipt_path, b"BLUE BOTTLE 2026-03-10 5.00 USD").expect("write receipt");
    let vault = Vault::open(&vault_dir).expect("open vault");
    let ingested = vault
        .ingest_file(
            &receipt_path,
            ExtractedReceipt {
                vendor: Some("Blue Bottle".to_owned()),
                date: Some(date("2026-03-10")),
                total: Some(Amount {
                    qty: dec("5.00"),
                    commodity: "USD".to_owned(),
                }),
                confidence_bp: 9500,
                snippet: "BLUE BOTTLE".to_owned(),
                reasons: Vec::new(),
                adapter: "test".to_owned(),
            },
        )
        .expect("ingest receipt");

    // Week 1 CSV attaches the receipt.
    fs::write(&csv1, "date,desc,amount\n2026-03-10,Blue Bottle,-5.00\n").expect("write csv1");
    let out1 = Command::new(bin_path())
        .args([
            "import",
            csv1.to_str().unwrap(),
            "--account",
            "Assets:Checking",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--auto-attach-exact",
            "--json",
        ])
        .output()
        .expect("import week1");
    assert!(out1.status.success());
    let s1 = String::from_utf8(out1.stdout).expect("utf8");
    assert!(s1.contains("\"auto_attached_count\":1"), "got: {s1}");

    // Verify existing_receipt_shas sees the linked receipt.
    let journal_text = fs::read_to_string(vault_dir.join("ledger.journal")).expect("read journal");
    let journal = parse_journal(&journal_text).expect("parse journal");
    assert!(existing_receipt_shas(&journal).contains(&ingested.sha256));

    // Week 2 CSV has a distinct transaction on 2026-03-11 (within 3 days of receipt)
    // and MUST NOT auto-attach or re-suggest the already-linked receipt.
    fs::write(&csv2, "date,desc,amount\n2026-03-11,Blue Bottle,-5.00\n").expect("write csv2");
    let out2 = Command::new(bin_path())
        .args([
            "import",
            csv2.to_str().unwrap(),
            "--account",
            "Assets:Checking",
            "--vault",
            vault_dir.to_str().unwrap(),
            "--auto-attach-exact",
            "--json",
        ])
        .output()
        .expect("import week2");
    assert!(out2.status.success());
    let s2 = String::from_utf8(out2.stdout).expect("utf8");
    assert!(s2.contains("\"imported_count\":1"), "got: {s2}");
    assert!(s2.contains("\"auto_attached_count\":0"), "got: {s2}");
    assert!(s2.contains("\"suggested_matches\":[]"), "got: {s2}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_quarantined_doc_never_auto_attached_but_staged() {
    let csv_data = "date,desc,amount\n2026-03-10,Blue Bottle,-5.00\n";
    let quarantined = make_doc(
        &sha('q'),
        Some("Blue Bottle"),
        Some("2026-03-10"),
        Some(("5.00", "USD")),
        DocStatus::Quarantined,
    );

    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[quarantined],
        true,
    )
    .expect("import succeeds");

    assert_eq!(plan.auto_attached_count, 0);
    assert!(
        !plan.transactions[0].tags.iter().any(|t| t.key == "receipt"),
        "quarantined doc must NOT be auto-attached"
    );
    assert_eq!(plan.suggested_matches.len(), 1);
    assert_eq!(plan.suggested_matches[0].doc_sha256, sha('q'));
    assert!(!plan.suggested_matches[0].auto_attached);
}

#[test]
fn test_ambiguous_tied_exact_receipts_are_staged_not_auto_attached() {
    let csv_data = "date,desc,amount\n2026-03-10,Blue Bottle,-5.00\n";
    let doc_a = make_doc(
        &sha('a'),
        Some("Blue Bottle"),
        Some("2026-03-10"),
        Some(("5.00", "USD")),
        DocStatus::Ready,
    );
    let doc_b = make_doc(
        &sha('b'),
        Some("Blue Bottle"),
        Some("2026-03-10"),
        Some(("5.00", "USD")),
        DocStatus::Ready,
    );

    let plan = import_csv(
        csv_data,
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[doc_a, doc_b],
        true,
    )
    .expect("import succeeds");

    assert_eq!(plan.auto_attached_count, 0);
    assert!(
        !plan.transactions[0].tags.iter().any(|t| t.key == "receipt"),
        "ambiguous tie must NOT auto-attach either receipt"
    );
    assert_eq!(plan.suggested_matches.len(), 1);
    assert!(!plan.suggested_matches[0].auto_attached);
}

#[test]
fn test_fingerprint_canonicalizes_trailing_decimal_zeros() {
    let d = date("2026-03-10");
    let norm = normalize_name("Blue Bottle");
    let fp_int = compute_fingerprint("Assets:Checking", d, dec("-5"), &norm, 0);
    let fp_2 = compute_fingerprint("Assets:Checking", d, dec("-5.00"), &norm, 0);
    let fp_3 = compute_fingerprint("Assets:Checking", d, dec("-5.000"), &norm, 0);
    assert_eq!(fp_int, fp_2);
    assert_eq!(fp_2, fp_3);

    let fp_z0 = compute_fingerprint("Assets:Checking", d, dec("0"), &norm, 0);
    let fp_z2 = compute_fingerprint("Assets:Checking", d, dec("0.00"), &norm, 0);
    let fp_nz = compute_fingerprint("Assets:Checking", d, dec("-0.00"), &norm, 0);
    assert_eq!(fp_z0, fp_z2);
    assert_eq!(fp_z2, fp_nz);

    // Mixed-scale identical same-day rows share the same occ_key sequence (0, 1).
    let csv_mixed = "\
date,desc,amount
2026-03-10,Blue Bottle,-5
2026-03-10,Blue Bottle,-5.00
";
    let plan = import_csv(
        csv_mixed,
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[],
        false,
    )
    .expect("import succeeds");
    assert_eq!(plan.transactions.len(), 2);
    let fp0 = plan.transactions[0]
        .tags
        .iter()
        .find(|t| t.key == "fp")
        .unwrap()
        .value
        .clone();
    let fp1 = plan.transactions[1]
        .tags
        .iter()
        .find(|t| t.key == "fp")
        .unwrap()
        .value
        .clone();
    assert_eq!(fp0, fp_int);
    assert_ne!(fp0, fp1);
    assert_eq!(
        fp1,
        compute_fingerprint("Assets:Checking", d, dec("-5.00"), &norm, 1)
    );
}

#[test]
fn test_empty_rule_account_and_empty_doc_commodity_guards() {
    let bad_rules = vec![Rule {
        pattern: "coffee".to_owned(),
        kind: RuleKind::Contains,
        payee: None,
        account: "   ".to_owned(),
        tags: Vec::new(),
    }];
    let err = import_csv(
        "date,desc,amount\n",
        "Assets:Checking",
        &default_profile(),
        &bad_rules,
        &HashSet::new(),
        &[],
        false,
    )
    .expect_err("empty rule account must fail");
    assert!(matches!(err, RulesError::InvalidAccount(_)), "got: {err}");

    // Doc with empty commodity must NOT auto-attach to a USD bank row.
    let doc_no_comm = make_doc(
        &sha('e'),
        Some("Blue Bottle"),
        Some("2026-03-10"),
        Some(("5.00", "")),
        DocStatus::Ready,
    );
    let plan = import_csv(
        "date,desc,amount\n2026-03-10,Blue Bottle,-5.00\n",
        "Assets:Checking",
        &default_profile(),
        &[],
        &HashSet::new(),
        &[doc_no_comm],
        true,
    )
    .expect("import succeeds");
    assert_eq!(plan.auto_attached_count, 0);
    assert_eq!(plan.suggested_matches.len(), 1);
}
