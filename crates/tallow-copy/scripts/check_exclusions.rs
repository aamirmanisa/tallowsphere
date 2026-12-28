// Fail when a CI exclusion in .github/macos-x86-exclusion.txt has expired.
//
// An exclusion that cannot fail is not a decision, it is a hole. Every line
// carries a review date; this exits non-zero once that date passes, so the
// waiver has to be remade rather than silently renewed.
//
// Build & run (CI does exactly this):
//   rustc --edition 2021 -O scripts/check_exclusions.rs -o /tmp/check_exclusions
//   /tmp/check_exclusions

use std::path::PathBuf;
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

/// Days since the Unix epoch for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Parse `YYYY-MM-DD` into epoch days; None if unparseable or invalid.
fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Reject overflow dates like 2027-02-31 by round-tripping month length.
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if d > dim[(m - 1) as usize] {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn main() {
    // Register sits at <repo>/.github/macos-x86-exclusion.txt; this source
    // lives in <repo>/scripts/, but the compiled binary may live anywhere,
    // so resolve from the current directory first, then relative to argv[0]
    // is unreliable — CI runs from the repo root.
    let mut register = PathBuf::from(".github/macos-x86-exclusion.txt");
    if !register.is_file() {
        let alt = PathBuf::from("../.github/macos-x86-exclusion.txt");
        if alt.is_file() {
            register = alt;
        }
    }
    if !register.is_file() {
        println!(
            "exclusions: {} is missing; nothing to check",
            register.display()
        );
        return;
    }
    let text = match std::fs::read_to_string(&register) {
        Ok(t) => t,
        Err(e) => {
            println!("exclusions: cannot read {}: {e}", register.display());
            exit(2);
        }
    };
    let today = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0))
        / 86400;
    let mut expired: Vec<String> = Vec::new();
    let mut checked = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').map(|p| p.trim()).collect();
        if parts.len() != 3 {
            println!("exclusions: malformed entry (want 3 fields): {line}");
            exit(2);
        }
        let (target, reason, deadline) = (parts[0], parts[1], parts[2]);
        // Accept both `2027-02-01` and the explicit `review-by 2027-02-01`.
        let deadline = deadline.strip_prefix("review-by").unwrap_or(deadline).trim();
        let review_by = match parse_date(deadline) {
            Some(d) => d,
            None => {
                println!("exclusions: {target} has an unparseable review date: {deadline:?}");
                exit(2);
            }
        };
        if reason.is_empty() {
            println!("exclusions: {target} is excluded with no reason");
            exit(2);
        }
        checked += 1;
        if today > review_by {
            expired.push(format!("  {target}: review was due {deadline}"));
        }
    }
    if !expired.is_empty() {
        println!("exclusions: EXPIRED — re-decide or re-date these before merging:");
        println!("{}", expired.join("\n"));
        exit(1);
    }
    println!(
        "exclusions: {checked} entr{} inside their review date",
        if checked == 1 { "y" } else { "ies" }
    );
}
