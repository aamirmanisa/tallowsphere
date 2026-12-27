# tallow-money

Exact fixed-point money arithmetic: no floats, and every rounding step is
half-even (banker's rounding), including on negative ties.

It backs `decimal.decimal_div` and `decimal.decimal_round` in the Tallow
standard library. The code comes from
[tallow-ledger](https://github.com/aamirmanisa/tallowsphere/tree/main/crates/tallow-ledger), and
`tests/vectors.tsv` holds the decimal vectors from its parity suite.

```rust
use tallow_money::Dec128;

let total = Dec128::parse("10.00")?;
let each = total.div_round(Dec128::parse("3")?, 2)?;
assert_eq!(each.format_fixed(), "3.33");

// Ties go to the even digit, and zero is never negative.
assert_eq!(Dec128::parse("-0.015")?.rescale(2)?.format_fixed(), "-0.02");
assert_eq!(Dec128::parse("-0.005")?.rescale(2)?.format_fixed(), "0.00");
# Ok::<(), tallow_money::MoneyError>(())
```

| Type | What it is |
|---|---|
| `Dec128` | `value * 10^-scale` in an `i128`, scale 0 to 38. Overflow is an error, not a wrap or a panic |
| `Amount` | A `Dec128` with a commodity code such as `USD` |
| `Date` | A validated `YYYY-MM-DD` date with day differences and month arithmetic |
