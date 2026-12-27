// Standalone offline gate. Compile with rustc --edition=2021.
// Run from the repository root. --today YYYY-MM-DD exercises the cutoff.
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

fn days(date: &str) -> Option<i64> {
    if date.len() != 10
        || !date.bytes().enumerate().all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
    {
        return None;
    }
    let y: i64 = date[..4].parse().ok()?;
    let m: usize = date[5..7].parse().ok()?;
    let d: i64 = date[8..].parse().ok()?;
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let months = [
        31,
        28 + i64::from(leap),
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
    if y == 0 || !(1..=12).contains(&m) || !(1..=months[m - 1]).contains(&d) {
        return None;
    }
    let prior = |y: i64| 365 * y + y / 4 - y / 100 + y / 400;
    Some(prior(y - 1) - prior(1969) + months[..m - 1].iter().sum::<i64>() + d - 1)
}
fn database() -> io::Result<Option<BTreeSet<String>>> {
    let dirs = [
        env::var_os("CARGO_ADVISORY_DB").map(PathBuf::from),
        env::var_os("HOME").map(|p| PathBuf::from(p).join(".cargo/advisory-db")),
    ];
    for base in dirs.into_iter().flatten() {
        let crates = base.join("crates");
        if !crates.is_dir() {
            continue;
        }
        let mut known = BTreeSet::new();
        for entry in fs::read_dir(crates)? {
            let dir = entry?.path();
            if !dir.is_dir() {
                continue;
            }
            for item in fs::read_dir(dir)? {
                let p = item?.path();
                if p.extension().is_some_and(|s| s == "md") {
                    known.insert(p.file_stem().unwrap().to_string_lossy().into_owned());
                }
            }
        }
        return Ok(Some(known));
    }
    Ok(None)
}
fn check(file: &str, text: &str, today: i64, db: Option<&BTreeSet<String>>) -> bool {
    let dates: Vec<_> = text
        .lines()
        .filter_map(|l| {
            l.trim_start()
                .strip_prefix('#')?
                .trim_start()
                .strip_prefix("review-deadline:")
                .map(str::trim)
        })
        .collect();
    let mut ids = BTreeSet::new();
    let mut valid = true;
    for id in text
        .split('"')
        .skip(1)
        .filter(|s| s.starts_with("RUSTSEC-"))
    {
        let Some((year, num)) = id[8..].split_once('-') else {
            return false;
        };
        if year.len() != 4
            || num.len() != 4
            || !year.bytes().chain(num.bytes()).all(|c| c.is_ascii_digit())
            || db.is_some_and(|known| !known.contains(id))
        {
            eprintln!("{file}: unknown or malformed {id}");
            valid = false;
        }
        ids.insert(id);
    }
    if dates.len() != 1 || days(dates[0]).is_none_or(|deadline| today > deadline) {
        eprintln!(
            "{file}: missing, invalid, ambiguous or expired review deadline {dates:?} for {ids:?}"
        );
        return false;
    }
    println!(
        "{file} review deadline {} for {} entries",
        dates[0],
        ids.len()
    );
    valid
}
fn run() -> io::Result<ExitCode> {
    let args: Vec<_> = env::args().skip(1).collect();
    let today = match args.as_slice() {
        [] => {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(io::Error::other)?
                .as_secs() as i64
                / 86400
        }
        [opt, date] if opt == "--today" => {
            days(date).ok_or_else(|| io::Error::other("invalid date"))?
        }
        _ => return Err(io::Error::other("expected [--today YYYY-MM-DD]")),
    };
    let db = database()?;
    if db.is_none() {
        eprintln!("No local advisory database. Advisory ID existence checks skipped.")
    }
    let mut ok = true;
    for file in ["deny.toml", ".cargo/audit.toml"] {
        ok &= check(file, &fs::read_to_string(file)?, today, db.as_ref());
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
fn main() -> ExitCode {
    run().unwrap_or_else(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })
}
#[test]
fn dates() {
    assert_eq!(days("1970-01-01"), Some(0));
    assert_eq!(days("2000-02-29"), Some(11016));
    for d in [
        "1900-02-29",
        "2026-02-29",
        "2026-04-31",
        "2026-01-00",
        "0000-01-01",
    ] {
        assert_eq!(days(d), None)
    }
}
#[test]
fn deadline() {
    let text = "# review-deadline: 2027-01-31\n\"RUSTSEC-2026-0001\"\n";
    let last = days("2027-01-31").unwrap();
    assert!(check("fixture", text, last, None));
    assert!(!check("fixture", text, last + 1, None));
    assert!(!check("fixture", &text.repeat(2), last, None));
    assert!(!check("fixture", "", last, None));
    assert!(!check("fixture", text, last, Some(&BTreeSet::new())));
}
