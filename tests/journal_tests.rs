use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use tallow_ledger::journal::{
    Cost, Entry, JournalError, Tag, Transaction, TxnStatus, VirtualKind, append_transaction_atomic,
    balances, format_transaction, load_with_includes, net_worth, parse_journal,
    validate_transaction,
};
use tallow_ledger::money::{Amount, Date, Dec128};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tallow-ledger-journal-test-{}-{}-{}",
        std::process::id(),
        label,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_parse_balanced_and_elided_posting() {
    let src = "\
2026-01-15 * (CHK-101) Whole Foods Market  ; id:tx-1, fp:abc123
    Expenses:Food & Drink    $64.28
    Assets:Checking
";
    let journal = parse_journal(src).expect("parse journal");
    assert_eq!(journal.entries.len(), 1);

    let Entry::Transaction(txn) = &journal.entries[0] else {
        panic!("expected transaction entry");
    };
    assert_eq!(txn.date, Date::parse("2026-01-15").unwrap());
    assert_eq!(txn.status, TxnStatus::Cleared);
    assert_eq!(txn.code.as_deref(), Some("CHK-101"));
    assert_eq!(txn.description, "Whole Foods Market");
    assert_eq!(
        txn.tags,
        vec![
            Tag {
                key: "id".to_owned(),
                value: "tx-1".to_owned(),
            },
            Tag {
                key: "fp".to_owned(),
                value: "abc123".to_owned(),
            },
        ]
    );
    assert_eq!(txn.postings.len(), 2);
    assert_eq!(txn.postings[0].account, "Expenses:Food & Drink");
    assert_eq!(
        txn.postings[0].amount,
        Some(Amount {
            qty: Dec128::parse("64.28").unwrap(),
            commodity: "$".to_owned(),
        })
    );
    assert_eq!(txn.postings[1].account, "Assets:Checking");
    assert_eq!(txn.postings[1].amount, None);

    validate_transaction(txn, &journal.commodities).expect("valid elided txn");

    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("Expenses:Food & Drink".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("64.28").unwrap())
    );
    assert_eq!(
        bals.get(&("Assets:Checking".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("-64.28").unwrap())
    );

    // Formatting a transaction with the inferred amount shows -$64.28 cleanly.
    let mut resolved = txn.clone();
    resolved.postings[1].amount = Some(Amount {
        qty: Dec128::parse("-64.28").unwrap(),
        commodity: "$".to_owned(),
    });
    let formatted = format_transaction(&resolved);
    assert!(
        formatted.contains("-$64.28"),
        "expected -$64.28 in formatted output:\n{formatted}"
    );
}

#[test]
fn test_reject_unbalanced_and_double_elided_posting() {
    let unbalanced = "\
2026-01-16 Coffee Shop
    Expenses:Coffee    $5.50
    Assets:Cash       -$5.49
";
    let j = parse_journal(unbalanced).expect("parse unbalanced");
    let Entry::Transaction(txn) = &j.entries[0] else {
        panic!("expected txn");
    };
    let err = validate_transaction(txn, &j.commodities).expect_err("must reject unbalanced");
    assert!(
        matches!(err, JournalError::Unbalanced { ref commodity, .. } if commodity == "$"),
        "unexpected error: {err:?}"
    );

    let double_elided = "\
2026-01-17 Mystery
    Expenses:Misc
    Assets:Cash
";
    let j2 = parse_journal(double_elided).expect("parse double elided");
    let Entry::Transaction(txn2) = &j2.entries[0] else {
        panic!("expected txn");
    };
    let err2 = validate_transaction(txn2, &j2.commodities).expect_err("must reject two elided");
    assert!(
        matches!(err2, JournalError::MultipleElided { .. }),
        "unexpected error: {err2:?}"
    );

    // Multi-commodity with an elided posting must be rejected loudly.
    let multi_elided = "\
2026-01-18 FX
    Assets:EUR    100.00 EUR
    Assets:USD    108.00 USD
    Assets:Clearing
";
    let j3 = parse_journal(multi_elided).expect("parse multi elided");
    let Entry::Transaction(txn3) = &j3.entries[0] else {
        panic!("expected txn");
    };
    let err3 = validate_transaction(txn3, &j3.commodities).expect_err("must reject multi elided");
    assert!(
        matches!(err3, JournalError::ElidedMultiCommodity { .. }),
        "unexpected error: {err3:?}"
    );
}

#[test]
fn test_cost_notation_at_and_at_at_balances() {
    // Banker's rounding (half-even) with @ unit cost:
    // 0.5 * 100.01 = 50.005 -> half-even at scale 2 is 50.00
    // 0.5 * 100.03 = 50.015 -> half-even at scale 2 is 50.02
    let src = "\
commodity $1,000.00

2026-02-01 Buy Half Share Even
    Assets:Brokerage    0.5 ACME @ $100.01
    Assets:Checking    -$50.00

2026-02-02 Buy Half Share Odd
    Assets:Brokerage    0.5 ACME @ $100.03
    Assets:Checking    -$50.02

2026-02-03 Buy Shares Total Cost
    Assets:Brokerage    10 AAPL @@ $1,500.00
    Assets:Checking   -$1,500.00

2026-02-04 Sell Shares Total Cost
    Assets:Brokerage   -2 AAPL @@ $320.00
    Assets:Checking    $320.00
";
    let journal = parse_journal(src).expect("parse costs");
    assert_eq!(journal.commodities.get("$"), Some(&2));

    let txns: Vec<&Transaction> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(txns.len(), 4);

    assert!(matches!(
        txns[0].postings[0].cost,
        Some(Cost::Unit(ref c)) if c.commodity == "$" && c.qty == Dec128::parse("100.01").unwrap()
    ));
    assert!(matches!(
        txns[2].postings[0].cost,
        Some(Cost::Total(ref c)) if c.commodity == "$" && c.qty == Dec128::parse("1500.00").unwrap()
    ));

    for txn in &txns {
        validate_transaction(txn, &journal.commodities)
            .unwrap_or_else(|e| panic!("txn {} failed validation: {e}", txn.description));
    }

    // Account balances keep the native asset commodity (ACME / AAPL) for brokerage.
    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("Assets:Brokerage".to_owned(), "AAPL".to_owned())),
        Some(&Dec128::parse("8").unwrap())
    );
    assert_eq!(
        bals.get(&("Assets:Checking".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("-1280.02").unwrap())
    );

    // An unbalanced @ cost must fail.
    let bad = "\
2026-02-05 Bad Cost
    Assets:Brokerage    0.5 ACME @ $100.01
    Assets:Checking    -$50.01
";
    let jb = parse_journal(bad).expect("parse bad cost");
    let Entry::Transaction(bad_txn) = &jb.entries[0] else {
        panic!("expected txn");
    };
    assert!(validate_transaction(bad_txn, &jb.commodities).is_err());
}

#[test]
fn test_preserves_unknown_directives_assertions_and_crlf() {
    let src = concat!(
        "; Top comment\r\n",
        "P 2026-01-01 EUR $1.08\r\n",
        "account Assets:Checking\r\n",
        "payee Corner Bakery\r\n",
        "alias chk = Assets:Checking\r\n",
        "commodity 1,000.00 USD\r\n",
        "commodity 1000 JPY\r\n",
        "~ monthly\r\n",
        "    Expenses:Rent    $1,200.00\r\n",
        "    Assets:Checking\r\n",
        "= Expenses:Food\r\n",
        "    (Budget:Food)    1\r\n",
        "\r\n",
        "2026/03/01 ! Corner Bakery\r\n",
        "    Expenses:Food    $12.50  ; note: pastry\r\n",
        "    chk    $-12.50 = $987.50\r\n",
        "    (Tracking:Treats)    1\r\n",
        "    [Reserve:Food]    -$12.50\r\n",
        "    [Assets:Envelope]  $12.50\r\n",
    );

    let journal = parse_journal(src).expect("parse CRLF journal");
    assert_eq!(journal.commodities.get("USD"), Some(&2));
    assert_eq!(journal.commodities.get("JPY"), Some(&0));
    assert_eq!(
        journal.aliases.get("chk").map(String::as_str),
        Some("Assets:Checking")
    );

    let directives: Vec<&str> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Directive(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        directives
            .iter()
            .any(|d| d.starts_with("P 2026-01-01 EUR $1.08"))
    );
    assert!(
        directives
            .iter()
            .any(|d| d.starts_with("account Assets:Checking"))
    );
    assert!(
        directives
            .iter()
            .any(|d| d.starts_with("payee Corner Bakery"))
    );
    assert!(directives.iter().any(|d| d.starts_with("~ monthly")));
    assert!(directives.iter().any(|d| d.starts_with("= Expenses:Food")));

    let raw_entries: Vec<&str> = journal
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::Raw(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert!(raw_entries.contains(&"; Top comment"));

    let txn = journal
        .entries
        .iter()
        .find_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .expect("transaction present");
    assert_eq!(txn.date, Date::parse("2026-03-01").unwrap());
    assert_eq!(txn.status, TxnStatus::Pending);
    assert_eq!(
        txn.postings[1].assertion,
        Some(Amount {
            qty: Dec128::parse("987.50").unwrap(),
            commodity: "$".to_owned(),
        })
    );
    assert_eq!(txn.postings[2].virtual_kind, VirtualKind::Unbalanced);
    assert_eq!(txn.postings[2].account, "Tracking:Treats");
    assert_eq!(txn.postings[3].virtual_kind, VirtualKind::Balanced);
    assert_eq!(txn.postings[3].account, "Reserve:Food");

    validate_transaction(txn, &journal.commodities).expect("valid with virtual postings");

    // Alias resolves in balances.
    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("Assets:Checking".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("-12.50").unwrap())
    );
    // Unbalanced virtual posting excluded from real balances.
    assert!(!bals.contains_key(&("Tracking:Treats".to_owned(), "".to_owned())));
}

#[test]
fn test_cyclic_include_rejected_loudly() {
    let dir = make_temp_dir("cycle");
    let a = dir.join("a.journal");
    let b = dir.join("b.journal");
    fs::write(&a, "include b.journal\n").unwrap();
    fs::write(&b, "include a.journal\n").unwrap();

    let err = load_with_includes(&a).expect_err("cyclic include must fail");
    assert!(
        matches!(err, JournalError::CyclicInclude { .. }),
        "expected CyclicInclude, got {err:?}"
    );

    // Self-include cycle
    let s = dir.join("self.journal");
    fs::write(&s, "include self.journal\n").unwrap();
    let err_self = load_with_includes(&s).expect_err("self-include must fail");
    assert!(
        matches!(err_self, JournalError::CyclicInclude { .. }),
        "expected CyclicInclude, got {err_self:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_missing_include_returns_err() {
    let dir = make_temp_dir("missing");
    let main = dir.join("main.journal");
    fs::write(&main, "include does-not-exist.journal\n").unwrap();

    let err = load_with_includes(&main).expect_err("missing include must fail");
    assert!(
        matches!(err, JournalError::MissingInclude { .. }),
        "expected MissingInclude, got {err:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_atomic_append_preserves_existing_comments_and_parses_tags() {
    let dir = make_temp_dir("append");
    let path = dir.join("ledger.journal");
    let original = "; Existing header comment\r\nP 2026-01-01 EUR $1.10\r\n; Keep CRLF verbatim";
    fs::write(&path, original).unwrap();

    let txn = Transaction {
        date: Date::parse("2026-04-10").unwrap(),
        status: TxnStatus::Cleared,
        code: Some("42".to_owned()),
        description: "Cloud Hosting".to_owned(),
        comment: String::new(),
        tags: vec![
            Tag {
                key: "id".to_owned(),
                value: "tx-99".to_owned(),
            },
            Tag {
                key: "fp".to_owned(),
                value: "f00ba7".to_owned(),
            },
            Tag {
                key: "receipt".to_owned(),
                value: "sha256:0123456789abcdef".to_owned(),
            },
            Tag {
                key: "recurring".to_owned(),
                value: "monthly".to_owned(),
            },
        ],
        postings: vec![
            tallow_ledger::journal::Posting {
                account: "Expenses:Infra".to_owned(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: Dec128::parse("20.00").unwrap(),
                    commodity: "$".to_owned(),
                }),
                cost: None,
                assertion: None,
                comment: String::new(),
                tags: Vec::new(),
                raw_line: String::new(),
            },
            tallow_ledger::journal::Posting {
                account: "Assets:Checking".to_owned(),
                virtual_kind: VirtualKind::None,
                amount: Some(Amount {
                    qty: Dec128::parse("-20.00").unwrap(),
                    commodity: "$".to_owned(),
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

    append_transaction_atomic(&path, &txn).expect("append atomic");

    let content = fs::read_to_string(&path).expect("read updated file");
    assert!(
        content.starts_with(original),
        "existing bytes must be preserved verbatim, got:\n{content:?}"
    );
    // Ensure no leftover temp files in dir.
    let entries: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1, "unexpected leftover files: {entries:?}");

    // Re-parse and verify tags including receipt:sha256:... (two colons).
    let reparsed = parse_journal(&content).expect("re-parse appended journal");
    let parsed_txn = reparsed
        .entries
        .iter()
        .find_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .expect("appended txn present");
    assert_eq!(parsed_txn.tags.len(), 4);
    assert!(parsed_txn.tags.contains(&Tag {
        key: "id".to_owned(),
        value: "tx-99".to_owned(),
    }));
    assert!(parsed_txn.tags.contains(&Tag {
        key: "fp".to_owned(),
        value: "f00ba7".to_owned(),
    }));
    assert!(parsed_txn.tags.contains(&Tag {
        key: "receipt".to_owned(),
        value: "sha256:0123456789abcdef".to_owned(),
    }));
    assert!(parsed_txn.tags.contains(&Tag {
        key: "recurring".to_owned(),
        value: "monthly".to_owned(),
    }));

    // Verify new file creation gets 0600 permissions on Unix.
    let new_path = dir.join("brand_new.journal");
    append_transaction_atomic(&new_path, &txn).expect("create new atomic");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&new_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on new journal, got {mode:#o}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_bal_and_net_worth_multi_commodity() {
    let src = "\
2026-01-01 Opening Balances
    Assets:Checking         $1,000.00
    Assets:EURWallet        500.00 EUR
    Assets:BTCWallet        0.00500000 BTC
    Liabilities:CreditCard  -$250.00
    Equity:Opening          -$750.00
    Equity:Opening          -500.00 EUR
    Equity:Opening          -0.00500000 BTC

2026-01-10 Groceries on Card
    Expenses:Food           $100.00
    Liabilities:CreditCard  -$100.00

2026-01-12 Paycheck
    Assets:Checking         $500.00
    Income:Salary           -$500.00
";
    let journal = parse_journal(src).expect("parse multi-commodity");
    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("Assets:Checking".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("1500.00").unwrap())
    );
    assert_eq!(
        bals.get(&("Liabilities:CreditCard".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("-350.00").unwrap())
    );
    assert_eq!(
        bals.get(&("Assets:EURWallet".to_owned(), "EUR".to_owned())),
        Some(&Dec128::parse("500.00").unwrap())
    );
    assert_eq!(
        bals.get(&("Assets:BTCWallet".to_owned(), "BTC".to_owned())),
        Some(&Dec128::parse("0.00500000").unwrap())
    );

    let nw = net_worth(&journal);
    // Assets ($1500.00) + Liabilities (-$350.00) = $1150.00 net worth
    assert_eq!(nw.get("$"), Some(&Dec128::parse("1150.00").unwrap()));
    assert_eq!(nw.get("EUR"), Some(&Dec128::parse("500.00").unwrap()));
    assert_eq!(nw.get("BTC"), Some(&Dec128::parse("0.00500000").unwrap()));
}

#[test]
fn test_valid_nested_includes_and_balance_check_item() {
    let dir = make_temp_dir("nested");
    let sub = dir.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(
        sub.join("defs.journal"),
        "commodity JPY\n    format 1,000 JPY\nalias exp = Expenses\nalias exp:food = Dining\n",
    )
    .unwrap();
    fs::write(
        sub.join("txns.journal"),
        "include defs.journal\n2026-05-01 Sushi\n    exp:food\t1200 JPY\n    Assets:Cash  = 8800 JPY\n",
    )
    .unwrap();
    let main = dir.join("main.journal");
    fs::write(&main, "include sub/txns.journal\n").unwrap();

    let journal = load_with_includes(&main).expect("load nested includes");
    assert_eq!(journal.commodities.get("JPY"), Some(&0));

    let txn = journal
        .entries
        .iter()
        .find_map(|e| match e {
            Entry::Transaction(t) => Some(t),
            _ => None,
        })
        .expect("included transaction");
    assert_eq!(txn.postings[0].account, "exp:food");
    assert_eq!(txn.postings[1].amount, None);
    assert_eq!(
        txn.postings[1].assertion,
        Some(Amount {
            qty: Dec128::parse("8800").unwrap(),
            commodity: "JPY".to_owned(),
        })
    );

    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("Dining".to_owned(), "JPY".to_owned())),
        Some(&Dec128::parse("1200").unwrap())
    );
    assert_eq!(
        bals.get(&("Assets:Cash".to_owned(), "JPY".to_owned())),
        Some(&Dec128::parse("-1200").unwrap())
    );

    let dto = txn
        .to_balance_check_item(&journal.commodities, 0)
        .expect("balance check DTO");
    assert_eq!(dto.scale, 0);
    assert_eq!(
        dto.postings,
        vec![
            ("JPY".to_owned(), "1200".to_owned()),
            ("JPY".to_owned(), "-1200".to_owned()),
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_edge_cases_commas_negative_cost_and_indented_tags() {
    assert!(parse_journal("2026-01-01 Bad\n    A    1,23 USD\n    B\n").is_err());
    assert!(parse_journal("2026-01-01 Bad\n    A    10 AAPL @ -$5.00\n    B\n").is_err());
    assert!(parse_journal("2026-01-01 Bad\n    A    10 AAPL @@ -$50.00\n    B\n").is_err());
    assert!(parse_journal("2026-02-30 Bad Date\n    A    $1.00\n    B\n").is_err());

    let src = "\
2026-06-01 Hardware Store  ; id:10
    ; receipt:sha256:deadbeef
    Expenses:Tools    $45.00
    ; category:diy
    Assets:Checking
";
    let j = parse_journal(src).expect("parse indented tags");
    let Entry::Transaction(t) = &j.entries[0] else {
        panic!("expected txn");
    };
    assert!(t.tags.contains(&Tag {
        key: "id".to_owned(),
        value: "10".to_owned(),
    }));
    assert!(t.tags.contains(&Tag {
        key: "receipt".to_owned(),
        value: "sha256:deadbeef".to_owned(),
    }));
    assert!(t.postings[0].tags.contains(&Tag {
        key: "category".to_owned(),
        value: "diy".to_owned(),
    }));

    // Verify format_transaction does not drop id:1 even when comment contains id:10.
    let mut t2 = t.clone();
    t2.comment = "id:10".to_owned();
    t2.tags = vec![Tag {
        key: "id".to_owned(),
        value: "1".to_owned(),
    }];
    let formatted = format_transaction(&t2);
    assert!(
        formatted.contains("id:10, id:1"),
        "expected both id:10 and id:1 in:\n{formatted}"
    );
}

#[test]
fn test_multiline_comment_roundtrip_and_tag_dedup() {
    let src = "\
2026-07-01 Bookstore  ; id:10
    ; receipt:sha256:deadbeef
    Expenses:Books    $32.00  ; note: gift
    ; category:gifts, sku:99
    Assets:Checking
";
    let parsed = parse_journal(src).expect("parse multiline");
    let Entry::Transaction(txn) = &parsed.entries[0] else {
        panic!("expected txn");
    };
    let formatted = format_transaction(txn);
    assert!(
        formatted.contains("\n    ; receipt:sha256:deadbeef\n"),
        "expected prefixed header continuation line in:\n{formatted}"
    );
    assert!(
        formatted.contains("\n    ; category:gifts, sku:99\n"),
        "expected prefixed posting continuation line in:\n{formatted}"
    );
    // Re-parse formatted output and ensure no duplicated tags and intact postings.
    let reparsed = parse_journal(&formatted).expect("re-parse formatted multiline");
    assert_eq!(reparsed.entries.len(), 1);
    let Entry::Transaction(rt) = &reparsed.entries[0] else {
        panic!("expected txn");
    };
    assert_eq!(rt.postings.len(), 2);
    assert_eq!(rt.tags, txn.tags);
    assert_eq!(rt.postings[0].tags, txn.postings[0].tags);
    assert_eq!(rt.comment, "id:10\nreceipt:sha256:deadbeef");
    assert_eq!(rt.postings[0].comment, "note: gift\ncategory:gifts, sku:99");
}

#[test]
fn test_include_precedence_parent_after_include_wins() {
    let dir = make_temp_dir("precedence");
    fs::write(
        dir.join("defaults.journal"),
        "commodity $1,000.00\nalias exp = Expenses\n",
    )
    .unwrap();
    let main = dir.join("main.journal");
    fs::write(
        &main,
        "include defaults.journal\ncommodity $1,000.0000\nalias exp = BizExpenses\n2026-08-01 Paper\n    exp:Office    $12.3456\n    Assets:Checking\n",
    )
    .unwrap();

    let journal = load_with_includes(&main).expect("load with precedence");
    assert_eq!(journal.commodities.get("$"), Some(&4));
    assert_eq!(
        journal.aliases.get("exp").map(String::as_str),
        Some("BizExpenses")
    );
    let bals = balances(&journal);
    assert_eq!(
        bals.get(&("BizExpenses:Office".to_owned(), "$".to_owned())),
        Some(&Dec128::parse("12.3456").unwrap())
    );
    assert!(!bals.contains_key(&("Expenses:Office".to_owned(), "$".to_owned())));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_assertion_only_elided_posting_has_no_empty_commodity_balance() {
    let src = "\
2026-09-01 Balance Check
    Assets:Cash  = $500.00
";
    let journal = parse_journal(src).expect("parse assertion-only txn");
    let Entry::Transaction(txn) = &journal.entries[0] else {
        panic!("expected txn");
    };
    validate_transaction(txn, &journal.commodities).expect("assertion-only txn valid");

    let bals = balances(&journal);
    assert!(
        !bals.contains_key(&("Assets:Cash".to_owned(), String::new())),
        "expected no empty-commodity phantom entry, got {bals:?}"
    );
    assert!(bals.is_empty(), "expected empty balance map, got {bals:?}");
}
