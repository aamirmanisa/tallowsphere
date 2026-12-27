// Standalone integration test accounting for CI and releases.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    process::{Command, ExitCode},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn date(s: &str) -> bool {
    if s.len() != 10
        || !s.bytes().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return false;
    }
    let y = s[..4].parse::<u32>().unwrap();
    let m = s[5..7].parse::<usize>().unwrap();
    let d = s[8..].parse::<u32>().unwrap();
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    y > 0 && (1..=12).contains(&m) && (1..=days[m - 1]).contains(&d)
}
fn validate(
    targets: &BTreeSet<String>,
    workflow: &str,
    registry: &str,
    today: &str,
) -> Vec<String> {
    let run: BTreeSet<_> = workflow
        .split("--test")
        .skip(1)
        .filter(|tail| tail.starts_with(char::is_whitespace))
        .map(|tail| {
            tail.trim_start()
                .split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
                .next()
                .unwrap()
        })
        .collect();
    let mut errors = Vec::new();
    let mut debt = BTreeSet::new();
    let mut buckets = BTreeMap::new();
    for line in registry
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        let parts: Vec<_> = line.split('|').map(str::trim).collect();
        let &[name, bucket, owner, reason, expires] = parts.as_slice() else {
            errors.push(format!("MALFORMED {line}"));
            continue;
        };
        if !matches!(
            bucket,
            "browser" | "service" | "perf" | "host" | "parked" | "triage"
        ) {
            errors.push(format!("BAD BUCKET {name}"))
        }
        if owner.is_empty() || reason.is_empty() {
            errors.push(format!("MISSING OWNER OR REASON {name}"))
        }
        if !date(expires) {
            errors.push(format!("BAD EXPIRY {name}"))
        } else if expires < today {
            errors.push(format!("EXPIRED {name} ({bucket}, {owner})"))
        }
        if !targets.contains(name) {
            errors.push(format!("STALE {name}"))
        }
        if !debt.insert(name) {
            errors.push(format!("DUPLICATE {name}"))
        }
        *buckets.entry(bucket).or_insert(0) += 1;
    }
    let mut covered = 0;
    for name in targets {
        if run.contains(name.as_str()) {
            covered += 1
        } else if !debt.contains(name.as_str()) {
            errors.push(format!("UNACCOUNTED {name}"))
        }
    }
    println!(
        "{} targets, {covered} in CI, {} registered as debt {buckets:?}, {} problems",
        targets.len(),
        debt.len(),
        errors.len()
    );
    errors
}
fn main() -> Result<ExitCode> {
    let date_out = Command::new("date").args(["-u", "+%Y-%m-%d"]).output()?;
    let today = std::str::from_utf8(&date_out.stdout)?.trim();
    if !date_out.status.success() || !date(today) {
        return Err("cannot determine UTC date".into());
    }
    let mut targets = BTreeSet::new();
    for e in fs::read_dir("tests")? {
        let path = e?.path();
        if path.extension().is_some_and(|e| e == "rs") {
            targets.insert(
                path.file_stem()
                    .unwrap()
                    .to_str()
                    .ok_or("invalid filename")?
                    .to_owned(),
            );
        }
    }
    if targets.is_empty() {
        return Err("no test targets".into());
    }
    let errors = validate(
        &targets,
        &fs::read_to_string(".github/workflows/ci.yml")?,
        &fs::read_to_string("ci-excluded-suites.txt")?,
        today,
    );
    for err in &errors {
        eprintln!("{err}")
    }
    Ok(if errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
#[test]
fn accounting() {
    let t = BTreeSet::from(["a".to_owned(), "b".to_owned()]);
    let check = |row| validate(&t, "cargo test --test a", row, "2026-12-26");
    let good = "b | host | team | needs host | 2026-12-26";
    assert!(check(good).is_empty());
    for row in [
        "",
        "malformed",
        "b|x|team|why|2027-01-01",
        "b|host||why|2027-01-01",
        "b|host|team|why|2026-12-25",
        "b|host|team|why|2027-02-29",
        "c|host|team|why|2027-01-01",
    ] {
        assert!(!check(row).is_empty())
    }
    assert!(!check(&format!("{good}\n{good}")).is_empty());
    assert!(date("2028-02-29"));
}
