// Summarize a system_battery.sh results.tsv: counts + every non-PASS row.
use std::{env, fs, io, path::Path};

fn summarize(input: &str) -> String {
    let rows: Vec<_> = input
        .lines()
        .filter_map(|line| {
            let mut parts = line.splitn(3, '\t');
            Some((parts.next()?, parts.next()?, parts.next().unwrap_or("")))
        })
        .collect();
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for &(_, verdict, _) in &rows {
        if let Some((_, count)) = counts.iter_mut().find(|(v, _)| *v == verdict) {
            *count += 1;
        } else {
            counts.push((verdict, 1));
        }
    }
    // Stable sort preserves encounter order for equal counts (Counter.most_common).
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let mut output = format!("total rows: {}\n", rows.len());
    for (verdict, count) in counts {
        output.push_str(&format!("  {verdict:9} {count}\n"));
    }
    output.push_str("\n== non-PASS ==\n");
    for (name, verdict, note) in rows {
        if verdict != "PASS" {
            let note: String = note.chars().take(200).collect();
            output.push_str(&format!("[{verdict}] {name} :: {note}\n"));
        }
    }
    output
}

fn main() -> io::Result<()> {
    let path = env::args_os().nth(1);
    let path = path
        .as_deref()
        .map(Path::new)
        .unwrap_or(Path::new("/tmp/nixe-verify/results.tsv"));
    let content = String::from_utf8_lossy(&fs::read(path)?)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    print!("{}", summarize(&content));
    Ok(())
}

#[test]
fn stable_counts_and_non_pass_rows() {
    let input = "a\tPASS\tx\nb\tFAIL\twhy\nc\tSKIP\nd\tPASS\ninvalid\ne\tFINDING\tnote\twith tab\n";
    assert_eq!(summarize(input), "total rows: 5\n  PASS      2\n  FAIL      1\n  SKIP      1\n  FINDING   1\n\n== non-PASS ==\n[FAIL] b :: why\n[SKIP] c :: \n[FINDING] e :: note\twith tab\n");
}
#[test]
fn empty_and_unicode_truncation() {
    assert_eq!(summarize(""), "total rows: 0\n\n== non-PASS ==\n");
    let note = "é".repeat(201);
    assert!(summarize(&format!("n\tFAIL\t{note}")).ends_with(&format!("{}\n", "é".repeat(200))));
}
