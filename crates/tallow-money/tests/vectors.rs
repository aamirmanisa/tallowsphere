//! Runs the decimal vectors shared with tallow-ledger's parity suite.

use std::cmp::Ordering;

use tallow_money::{Dec128, MoneyError};

fn eval(fields: &[&str]) -> Result<String, MoneyError> {
    let scale = |s: &str| s.parse::<u8>().expect("scale");
    let out = match *fields {
        ["dec-round", v, s] => Dec128::parse_with_scale(v, scale(s))?,
        ["dec-cmp", a, b] => {
            return Ok(match Dec128::parse(a)?.cmp_exact(Dec128::parse(b)?) {
                Ordering::Less => "-1",
                Ordering::Equal => "0",
                Ordering::Greater => "1",
            }
            .to_owned());
        }
        [op, a, b, s] => {
            let (a, b, s) = (Dec128::parse(a)?, Dec128::parse(b)?, scale(s));
            match op {
                "dec-add" => a.add(b)?.rescale(s)?,
                "dec-sub" => a.sub(b)?.rescale(s)?,
                "dec-mul" => a.mul_round(b, s)?,
                "dec-div" => a.div_round(b, s)?,
                _ => panic!("unknown op {op}"),
            }
        }
        _ => panic!("malformed vector {fields:?}"),
    };
    Ok(out.format_fixed())
}

#[test]
fn shared_vectors_match() {
    let mut ran = 0;
    for line in include_str!("vectors.tsv").lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (expected, input) = line.split_once('\t').expect("tab-separated vector");
        let fields: Vec<&str> = input.split('\t').collect();
        let actual = match eval(&fields) {
            Ok(s) => s,
            Err(MoneyError::DivisionByZero) => "err:div_by_zero".to_owned(),
            Err(e) => panic!("{input}: {e}"),
        };
        assert_eq!(actual, expected, "{input}");
        ran += 1;
    }
    assert_eq!(ran, 39, "vector count changed");
}
