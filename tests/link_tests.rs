use tallow_ledger::link::{MatchVerdict, match_score, name_similarity_bp, normalize_name};
use tallow_ledger::money::{Date, Dec128};

fn dec(s: &str) -> Dec128 {
    Dec128::parse(s).expect("valid test decimal")
}

#[test]
fn test_normalize_name_matches_tallow() {
    assert_eq!(normalize_name("TRADER JOE'S #123"), "trader joe s 123");
    assert_eq!(
        normalize_name("  Whole   Foods\tMarket! "),
        "whole foods market"
    );
    assert_eq!(
        normalize_name("AT&T---Mobile/Wireless"),
        "at t mobile wireless"
    );
    assert_eq!(normalize_name("   !!!???   "), "");
    assert_eq!(normalize_name(""), "");
    assert_eq!(normalize_name("Café #7"), "caf 7");
    assert_eq!(
        normalize_name("SQ *BLUE BOTTLE COFFEE"),
        "sq blue bottle coffee"
    );
}

#[test]
fn test_match_verdict_as_str() {
    assert_eq!(MatchVerdict::Match.as_str(), "match");
    assert_eq!(MatchVerdict::Probable.as_str(), "probable");
    assert_eq!(MatchVerdict::Possible.as_str(), "possible");
    assert_eq!(MatchVerdict::No.as_str(), "no");
}

#[test]
fn test_match_exact_receipt() {
    let score = match_score(
        "TRADER JOE'S #123",
        "Trader Joes",
        dec("64.28"),
        dec("64.28"),
        2,
    );
    assert_eq!(score.verdict, MatchVerdict::Match);
    assert!(
        score.vendor_score_bp >= 8500,
        "expected vendor_score_bp >= 8500, got {}",
        score.vendor_score_bp
    );
    assert!(
        score.combined_bp <= 10_000,
        "combined_bp out of range: {}",
        score.combined_bp
    );

    // Positive receipt matches negative bank debit of identical magnitude and different scale.
    let signed = match_score(
        "TRADER JOE'S #123",
        "Trader Joes",
        dec("64.28"),
        dec("-64.2800"),
        -2,
    );
    assert_eq!(signed, score);
}

#[test]
fn test_match_tip_variance_is_probable() {
    let score = match_score("Sushi Bar", "Sushi Bar", dec("50.00"), dec("58.00"), 1);
    assert_eq!(score.verdict, MatchVerdict::Probable);
    assert_eq!(score.vendor_score_bp, 10_000);
    assert!(score.combined_bp <= 10_000);
}

#[test]
fn test_match_outside_window_is_no() {
    let score = match_score("Sushi Bar", "Sushi Bar", dec("50.00"), dec("75.00"), 30);
    assert_eq!(score.verdict, MatchVerdict::No);
    assert_eq!(score.vendor_score_bp, 10_000);
    assert!(score.combined_bp <= 10_000);
}

#[test]
fn test_match_same_amount_different_vendor_is_possible() {
    let score = match_score(
        "Netflix Subscription",
        "City Electric Utility",
        dec("19.99"),
        dec("19.99"),
        3,
    );
    assert_eq!(score.verdict, MatchVerdict::Possible);
    assert!(
        score.vendor_score_bp < 7500,
        "expected unrelated vendor score < 7500, got {}",
        score.vendor_score_bp
    );
    assert!(score.combined_bp <= 10_000);
}

#[test]
fn test_name_similarity_bp_bounds_and_cases() {
    assert_eq!(name_similarity_bp("Sushi Bar", "sushi bar"), 10_000);
    assert_eq!(name_similarity_bp("Joe's Pizza", "Pizza Joe's"), 10_000);
    assert_eq!(name_similarity_bp("", ""), 0);
    assert_eq!(name_similarity_bp("!!!", "???"), 0);
    assert_eq!(name_similarity_bp("Sushi Bar", ""), 0);
    assert_eq!(name_similarity_bp("", "Sushi Bar"), 0);

    // Standard Jaro-Winkler scores prefix match "the" vs "the coffee shop" at 8133 bp;
    // our token-set must not inflate this subset stopword match to 10_000 bp.
    let stopword = name_similarity_bp("The", "The Coffee Shop");
    assert_eq!(stopword, 8133, "expected exact Jaro-Winkler 8133 bp");

    let shared_the = name_similarity_bp("The Coffee Shop", "The Hardware Store");
    assert!(
        shared_the < 7000,
        "expected 'The Coffee Shop' vs 'The Hardware Store' < 7000, got {shared_the}"
    );

    let trader = name_similarity_bp("TRADER JOE'S #123", "Trader Joes");
    assert!(
        (8500..=10_000).contains(&trader),
        "expected trader score in 8500..=10000, got {trader}"
    );
}

#[test]
fn test_match_tolerance_boundaries() {
    // Flat $20.00 tolerance floor (5% of $70.00 is $3.50 < $20.00).
    let at_20 = match_score("Coffee Shop", "Coffee Shop", dec("50.00"), dec("70.00"), 1);
    assert_eq!(at_20.verdict, MatchVerdict::Probable);

    let over_20 = match_score("Coffee Shop", "Coffee Shop", dec("50.00"), dec("70.01"), 1);
    assert_eq!(over_20.verdict, MatchVerdict::Possible);

    // 5% percentage tolerance above $400.00 using exact scale (no premature rounding).
    let within_5pct = match_score(
        "Cloud Hosting",
        "Cloud Hosting",
        dec("1000.00"),
        dec("1052.631"),
        1,
    );
    assert_eq!(within_5pct.verdict, MatchVerdict::Probable);

    let over_5pct = match_score(
        "Cloud Hosting",
        "Cloud Hosting",
        dec("1000.00"),
        dec("1052.632"),
        1,
    );
    assert_eq!(over_5pct.verdict, MatchVerdict::Possible);
}

#[test]
fn test_match_day_window_boundaries() {
    let receipt_date = Date::parse("2026-12-01").unwrap();
    let d5 = Date::parse("2026-12-06").unwrap().days_since(&receipt_date);
    let d6 = Date::parse("2026-12-07").unwrap().days_since(&receipt_date);
    let d7 = Date::parse("2026-12-08").unwrap().days_since(&receipt_date);
    let d8 = Date::parse("2026-12-09").unwrap().days_since(&receipt_date);
    let d14 = Date::parse("2026-12-15").unwrap().days_since(&receipt_date);
    let d15 = Date::parse("2026-12-16").unwrap().days_since(&receipt_date);

    // Exact amount + exact vendor: <=5 Match, 6..=7 Probable, 8..=14 Possible, >=15 No.
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d5).verdict,
        MatchVerdict::Match
    );
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d6).verdict,
        MatchVerdict::Probable
    );
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d7).verdict,
        MatchVerdict::Probable
    );
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d8).verdict,
        MatchVerdict::Possible
    );
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d14).verdict,
        MatchVerdict::Possible
    );
    assert_eq!(
        match_score("Acme", "Acme", dec("25.00"), dec("25.00"), d15).verdict,
        MatchVerdict::No
    );

    // Unrelated vendor + exact amount: <=14 Possible, >=15 No.
    assert_eq!(
        match_score("Alpha", "Zebra", dec("19.99"), dec("19.99"), d14).verdict,
        MatchVerdict::Possible
    );
    assert_eq!(
        match_score("Alpha", "Zebra", dec("19.99"), dec("19.99"), d15).verdict,
        MatchVerdict::No
    );
}

#[test]
fn test_match_score_symmetry_and_extreme_values() {
    let pairs = [
        ("TRADER JOE'S #123", "Trader Joes", "64.28", "-64.28", 2),
        ("Sushi Bar", "Sushi Bar Grill", "50.00", "58.00", -4),
        ("Netflix", "Electric Co", "19.99", "88.00", 12),
        ("Joe's Pizza", "Pizza Joe's", "0.00", "-0.00", 0),
    ];

    for (va, vb, aa, ab, days) in pairs {
        let fwd = match_score(va, vb, dec(aa), dec(ab), days);
        let rev = match_score(vb, va, dec(ab), dec(aa), -days);
        assert_eq!(fwd, rev, "asymmetry for ({va}, {vb}, {aa}, {ab}, {days})");
        assert!(fwd.vendor_score_bp <= 10_000);
        assert!(fwd.combined_bp <= 10_000);
    }

    // Extreme i128 and i64 values must not panic.
    let min_amt = Dec128 {
        value: i128::MIN,
        scale: 2,
    };
    let max_amt = Dec128 {
        value: i128::MAX,
        scale: 2,
    };
    let extreme_same = match_score("Acme", "Acme", min_amt, min_amt, i64::MIN);
    assert_eq!(extreme_same.verdict, MatchVerdict::No);
    assert!(extreme_same.combined_bp <= 10_000);

    let extreme_diff = match_score("Acme", "Acme", min_amt, max_amt, 0);
    assert_eq!(extreme_diff.verdict, MatchVerdict::Possible);
    assert!(extreme_diff.combined_bp <= 10_000);
}
