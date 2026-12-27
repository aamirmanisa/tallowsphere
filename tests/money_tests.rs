use std::cmp::Ordering;

use tallow_ledger::money::{Amount, Date, Dec128, MoneyError};

#[test]
fn test_decimal_add_no_float_drift() {
    let a = Dec128::parse("0.10").unwrap();
    let b = Dec128::parse("0.20").unwrap();
    let sum = a.add(b).unwrap();
    assert_eq!(sum.format_fixed(), "0.30");
    assert_eq!(
        sum.cmp_exact(Dec128::parse("0.3").unwrap()),
        Ordering::Equal
    );

    let c = Dec128::parse("19.99").unwrap();
    let d = Dec128::parse("0.01").unwrap();
    let sum2 = c.add(d).unwrap();
    assert_eq!(sum2.format_fixed(), "20.00");

    // Mixed scales promote cleanly without losing precision.
    let diff = Dec128::parse("20")
        .unwrap()
        .sub(Dec128::parse("0.01").unwrap())
        .unwrap();
    assert_eq!(diff.format_fixed(), "19.99");
}

#[test]
fn test_decimal_mul_rounds_back_to_scale() {
    let qty = Dec128::parse("12.50").unwrap();
    let rate = Dec128::parse("3.00").unwrap();
    let prod = qty.mul_round(rate, 2).unwrap();
    assert_eq!(prod.scale, 2);
    assert_eq!(prod.format_fixed(), "37.50");

    // Scaling up when target_scale > sum of operand scales.
    let up = Dec128::parse("1.5")
        .unwrap()
        .mul_round(Dec128::parse("2").unwrap(), 4)
        .unwrap();
    assert_eq!(up.format_fixed(), "3.0000");

    // Huge intermediate product that would overflow i128 without wider math.
    let big_a = Dec128::parse("10000000000000000000.00").unwrap(); // 10^19
    let big_b = Dec128::parse("0.00000000000000000001").unwrap(); // 10^-20
    assert_eq!(big_a.mul_round(big_b, 2).unwrap().format_fixed(), "0.10");
}

#[test]
fn test_half_even_rounding_positive_and_negative() {
    let cases = [
        ("0.005", "0.00"),
        ("0.015", "0.02"),
        ("0.025", "0.02"),
        ("-0.005", "0.00"),
        ("-0.015", "-0.02"),
        ("-0.025", "-0.02"),
        ("0.0050001", "0.01"),
        ("-0.0050001", "-0.01"),
        ("0.0149999", "0.01"),
        ("-0.0149999", "-0.01"),
    ];

    for (input, expected) in cases {
        let parsed = Dec128::parse(input).unwrap();
        let rounded = parsed.rescale(2).unwrap();
        assert_eq!(rounded.format_fixed(), expected, "rescale({input}, 2)");

        let via_parse = Dec128::parse_with_scale(input, 2).unwrap();
        assert_eq!(
            via_parse.format_fixed(),
            expected,
            "parse_with_scale({input}, 2)"
        );

        // Same half-even behavior through mul_round and div_round.
        let via_mul = parsed.mul_round(Dec128::parse("1").unwrap(), 2).unwrap();
        assert_eq!(
            via_mul.format_fixed(),
            expected,
            "mul_round({input} * 1, 2)"
        );

        let via_div = parsed.div_round(Dec128::parse("1").unwrap(), 2).unwrap();
        assert_eq!(
            via_div.format_fixed(),
            expected,
            "div_round({input} / 1, 2)"
        );
    }

    // Division ties directly (1 / 200 = 0.005 -> 0.00, 3 / 200 = 0.015 -> 0.02).
    let d200 = Dec128::parse("200").unwrap();
    assert_eq!(
        Dec128::parse("1")
            .unwrap()
            .div_round(d200, 2)
            .unwrap()
            .format_fixed(),
        "0.00"
    );
    assert_eq!(
        Dec128::parse("3")
            .unwrap()
            .div_round(d200, 2)
            .unwrap()
            .format_fixed(),
        "0.02"
    );
    assert_eq!(
        Dec128::parse("-1")
            .unwrap()
            .div_round(d200, 2)
            .unwrap()
            .format_fixed(),
        "0.00"
    );
    assert_eq!(
        Dec128::parse("-3")
            .unwrap()
            .div_round(d200, 2)
            .unwrap()
            .format_fixed(),
        "-0.02"
    );
}

#[test]
fn test_div_by_zero_and_overflow_return_err() {
    let one = Dec128::parse("1.00").unwrap();
    let zero = Dec128::parse("0.00").unwrap();
    assert_eq!(one.div_round(zero, 2), Err(MoneyError::DivisionByZero));

    let max = Dec128 {
        value: i128::MAX,
        scale: 0,
    };
    assert_eq!(
        max.add(Dec128::parse("1").unwrap()),
        Err(MoneyError::Overflow)
    );
    assert_eq!(
        Dec128 {
            value: i128::MIN,
            scale: 0,
        }
        .sub(Dec128::parse("1").unwrap()),
        Err(MoneyError::Overflow)
    );
    assert_eq!(
        max.mul_round(Dec128::parse("2").unwrap(), 0),
        Err(MoneyError::Overflow)
    );
    assert_eq!(
        max.div_round(Dec128::parse("0.5").unwrap(), 0),
        Err(MoneyError::Overflow)
    );
    assert_eq!(max.rescale(38), Err(MoneyError::Overflow));
    assert_eq!(
        Dec128 {
            value: i128::MIN,
            scale: 0,
        }
        .div_round(Dec128::parse("-1").unwrap(), 0),
        Err(MoneyError::Overflow)
    );

    // Scale above max supported returns explicit error.
    assert!(matches!(
        one.rescale(39),
        Err(MoneyError::ScaleOverflow(39))
    ));
    assert!(matches!(
        Dec128::parse_with_scale("1", 39),
        Err(MoneyError::ScaleOverflow(39))
    ));
}

#[test]
fn test_multi_commodity_scales() {
    let usd = Amount {
        qty: Dec128::parse_with_scale("42.5", 2).unwrap(),
        commodity: "USD".to_owned(),
    };
    let jpy = Amount {
        qty: Dec128::parse_with_scale("1500", 0).unwrap(),
        commodity: "JPY".to_owned(),
    };
    let btc = Amount {
        qty: Dec128::parse_with_scale("0.00123456", 8).unwrap(),
        commodity: "BTC".to_owned(),
    };

    assert_eq!(usd.qty.format_fixed(), "42.50");
    assert_eq!(jpy.qty.format_fixed(), "1500");
    assert_eq!(btc.qty.format_fixed(), "0.00123456");
    assert_eq!(usd.to_string(), "42.50 USD");
    assert_eq!(jpy.to_string(), "1500 JPY");
    assert_eq!(btc.to_string(), "0.00123456 BTC");

    // Cross-scale exact comparison.
    assert_eq!(
        Dec128::parse("100")
            .unwrap()
            .cmp_exact(Dec128::parse("100.00000000").unwrap()),
        Ordering::Equal
    );
    assert_eq!(
        Dec128::parse("-0.05")
            .unwrap()
            .cmp_exact(Dec128::parse("-0.050").unwrap()),
        Ordering::Equal
    );
    assert_eq!(
        Dec128::parse("-0.06")
            .unwrap()
            .cmp_exact(Dec128::parse("-0.05").unwrap()),
        Ordering::Less
    );
}

#[test]
fn test_parse_and_format_edge_cases() {
    assert_eq!(Dec128::parse("+12.34").unwrap().format_fixed(), "12.34");
    assert_eq!(Dec128::parse("-0.05").unwrap().format_fixed(), "-0.05");
    assert_eq!(Dec128::parse("0.05").unwrap().format_fixed(), "0.05");
    assert_eq!(Dec128::parse("-0.00").unwrap().format_fixed(), "0.00");
    assert_eq!(Dec128::parse("-0").unwrap().format_fixed(), "0");
    assert_eq!(Dec128::parse("100").unwrap().format_fixed(), "100");
    assert_eq!(Dec128::parse(".5").unwrap().format_fixed(), "0.5");
    assert_eq!(Dec128::parse("5.").unwrap().format_fixed(), "5");
    assert_eq!(
        Dec128::parse("-1701411834604692317316873037158841057.28")
            .unwrap()
            .format_fixed(),
        "-1701411834604692317316873037158841057.28"
    );

    let invalid = [
        "",
        "   ",
        ".",
        "+.",
        "-.",
        "+",
        "-",
        "1.2.3",
        "1..2",
        "++1",
        "--1",
        "+-1",
        "1a",
        "1.2b",
        "1 000",
        "١٢٣",                                       // Arabic-Indic non-ASCII digits
        "1.000000000000000000000000000000000000000", // 39 fractional digits
        "999999999999999999999999999999999999999",   // overflows i128
    ];
    for s in invalid {
        assert!(Dec128::parse(s).is_err(), "expected error for {s:?}");
    }
}

#[test]
fn test_div_round_large_operands_no_premature_overflow() {
    let a = Dec128::parse("100000000000000000000000000000").unwrap(); // 10^29
    let b = Dec128::parse("0.000000000000000000000000000001").unwrap(); // 10^-30
    // 10^29 / 10^-30 would overflow i128, so test a ratio that fits:
    // (10^30, scale 0) / (10^30, scale 38) -> mathematically 10^38.
    let n = Dec128 {
        value: 10_i128.pow(30),
        scale: 0,
    };
    let d = Dec128 {
        value: 10_i128.pow(30),
        scale: 38,
    };
    assert_eq!(n.div_round(d, 0).unwrap().value, 10_i128.pow(38));

    // Negative exponent in div_round: (10, scale 38) / (10, scale 0) at scale 0 -> 0.
    let tiny = Dec128 {
        value: 10,
        scale: 38,
    };
    let ten = Dec128::parse("10").unwrap();
    assert_eq!(tiny.div_round(ten, 0).unwrap().format_fixed(), "0");

    // Sanity check a/a == 1.00 even with huge values.
    assert_eq!(a.div_round(a, 2).unwrap().format_fixed(), "1.00");
    assert_eq!(b.div_round(b, 2).unwrap().format_fixed(), "1.00");
}

#[test]
fn test_date_diff_leap_year() {
    let feb28_2024 = Date::parse("2024-02-28").unwrap();
    let feb29_2024 = Date::parse("2024-02-29").unwrap();
    let mar01_2024 = Date::parse("2024-03-01").unwrap();
    assert_eq!(mar01_2024.days_since(&feb28_2024), 2);
    assert_eq!(feb28_2024.days_since(&mar01_2024), -2);
    assert_eq!(feb29_2024.ym(), (2024, 2));
    assert_eq!(feb29_2024.to_string(), "2024-02-29");

    // Century leap-year rules: 2000 is leap, 1900 is not.
    assert!(Date::parse("2000-02-29").is_ok());
    assert!(Date::parse("1900-02-29").is_err());

    // Invalid non-leap-year and malformed dates.
    let bad_dates = [
        "2026-02-29",
        "2026-00-10",
        "2026-13-01",
        "2026-04-31",
        "2026-01-00",
        "2026-1-01",
        "2026-01-1",
        "2026/01/01",
        "0000-01-01",
        "2026-01-01 ",
        "",
    ];
    for s in bad_dates {
        assert!(Date::parse(s).is_err(), "expected error for {s:?}");
    }

    // add_months end-of-month clamping.
    let jan31_2024 = Date::parse("2024-01-31").unwrap();
    assert_eq!(jan31_2024.add_months(1), Date::parse("2024-02-29").unwrap());
    assert_eq!(
        jan31_2024.add_months(13),
        Date::parse("2025-02-28").unwrap()
    );
    assert_eq!(
        jan31_2024.add_months(-1),
        Date::parse("2023-12-31").unwrap()
    );

    let jan31_2026 = Date::parse("2026-01-31").unwrap();
    assert_eq!(jan31_2026.add_months(1), Date::parse("2026-02-28").unwrap());
    assert_eq!(jan31_2026.add_months(3), Date::parse("2026-04-30").unwrap());
    assert_eq!(
        Date::parse("2026-03-31").unwrap().add_months(-1),
        Date::parse("2026-02-28").unwrap()
    );
}
