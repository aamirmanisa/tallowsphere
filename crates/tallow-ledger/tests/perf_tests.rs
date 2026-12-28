use std::time::Instant;

use tallow_ledger::journal::{Entry, balances, net_worth, parse_journal, validate_transaction};
use tallow_ledger::money::Dec128;

const TXN_COUNT: usize = 10_000;

/// Generates a deterministic `hledger 2.0`-compatible journal containing `count`
/// balanced transactions and returns `(journal_text, expected_expenses_cents, expected_checking_cents)`.
fn generate_synthetic_journal(count: usize) -> (String, i128, i128) {
    let mut out = String::with_capacity(count * 128 + 128);
    out.push_str("commodity 1000.00 USD\n\n");

    let mut total_expense_cents: i128 = 0;
    let mut total_income_cents: i128 = 0;

    let merchants = [
        ("Greenleaf Market", "Expenses:Food:Groceries"),
        ("Corner Bakery", "Expenses:Food:Coffee"),
        ("Metro Books", "Expenses:Books"),
        ("FiberNet ISP", "Expenses:Utilities:Internet"),
    ];

    for i in 0..count {
        let day = (i % 28) + 1;
        let month = ((i / 28) % 12) + 1;
        let year = 2020 + (i / (28 * 12));
        if i % 20 == 0 {
            let cents: i128 = 250_000 + (((i / 20) as i128 % 5) * 10_000);
            total_income_cents += cents;
            out.push_str(&format!(
                "{year:04}-{month:02}-{day:02} * Acme Payroll\n    \
                 Assets:Checking    {}.{:02} USD\n    \
                 Income:Salary\n\n",
                cents / 100,
                cents % 100
            ));
        } else {
            let (merchant, account) = merchants[i % merchants.len()];
            let cents: i128 = 100 + ((i as i128 * 37) % 15_000);
            total_expense_cents += cents;
            out.push_str(&format!(
                "{year:04}-{month:02}-{day:02} * {merchant}\n    \
                 {account}    {}.{:02} USD\n    \
                 Assets:Checking\n\n",
                cents / 100,
                cents % 100
            ));
        }
    }

    let expected_checking_cents = total_income_cents - total_expense_cents;
    (out, total_expense_cents, expected_checking_cents)
}

#[test]
fn bench_10k_transactions_parse_validate_balance() {
    let (journal_text, expected_expense_cents, expected_checking_cents) =
        generate_synthetic_journal(TXN_COUNT);

    let t0 = Instant::now();
    let journal = parse_journal(&journal_text).expect("synthetic 10k journal should parse");
    let parse_elapsed = t0.elapsed();

    let t1 = Instant::now();
    let mut parsed_txns = 0usize;
    for entry in &journal.entries {
        if let Entry::Transaction(txn) = entry {
            validate_transaction(txn, &journal.commodities)
                .expect("every synthetic transaction should balance");
            parsed_txns += 1;
        }
    }
    let validate_elapsed = t1.elapsed();

    let t2 = Instant::now();
    let bal = balances(&journal);
    let balance_elapsed = t2.elapsed();

    let t3 = Instant::now();
    let nw = net_worth(&journal);
    let networth_elapsed = t3.elapsed();

    let total_elapsed = parse_elapsed + validate_elapsed + balance_elapsed;

    assert_eq!(parsed_txns, TXN_COUNT);

    let expected_checking = Dec128 {
        value: expected_checking_cents,
        scale: 2,
    };
    let actual_checking = *bal
        .get(&("Assets:Checking".to_owned(), "USD".to_owned()))
        .expect("Assets:Checking USD balance missing");
    assert_eq!(
        actual_checking.value, expected_checking.value,
        "checking total mismatch"
    );
    assert_eq!(actual_checking.scale, 2);

    let expected_expenses = Dec128 {
        value: expected_expense_cents,
        scale: 2,
    };
    let actual_expenses: i128 = bal
        .iter()
        .filter(|((acct, comm), _)| acct.starts_with("Expenses:") && comm == "USD")
        .map(|(_, v)| {
            assert_eq!(v.scale, 2);
            v.value
        })
        .sum();
    assert_eq!(actual_expenses, expected_expenses.value);

    // Net worth equals Assets:Checking since there are no other assets/liabilities.
    let actual_nw = *nw.get("USD").expect("USD net worth missing");
    assert_eq!(actual_nw.value, expected_checking.value);

    eprintln!(
        "perf_10k_txn ({}): txns={}, bytes={}, parse={:.3} ms, validate={:.3} ms, balances={:.3} ms, net_worth={:.3} ms, parse+validate+balances={:.3} ms",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        },
        parsed_txns,
        journal_text.len(),
        parse_elapsed.as_secs_f64() * 1000.0,
        validate_elapsed.as_secs_f64() * 1000.0,
        balance_elapsed.as_secs_f64() * 1000.0,
        networth_elapsed.as_secs_f64() * 1000.0,
        total_elapsed.as_secs_f64() * 1000.0,
    );

    // Generous release regression guard (prevents O(n^2) slowdowns without flaking
    // on shared CI runners). See README.md for measured hardware benchmarks.
    #[cfg(not(debug_assertions))]
    assert!(
        total_elapsed.as_secs_f64() * 1000.0 < 250.0,
        "expected 10k-txn parse+validate+balance < 250 ms in release, got {:.3} ms",
        total_elapsed.as_secs_f64() * 1000.0
    );
}
