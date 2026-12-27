// Validate DONE rows against files and, when provided, source lines and symbols.
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn index(dir: &Path, files: &mut BTreeMap<String, Vec<PathBuf>>) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let e = item?;
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if e.file_type()?.is_symlink() {
            continue;
        }
        if path.is_dir() {
            if !matches!(name.as_str(), "target" | "node_modules" | ".git") {
                index(&path, files)?
            }
        } else if matches!(
            path.extension().and_then(|x| x.to_str()),
            Some("rs" | "py" | "tl" | "md" | "yml" | "toml" | "json")
        ) {
            files.entry(name).or_default().push(path);
        }
    }
    Ok(())
}
fn citation(span: &str) -> Option<(&str, Option<usize>, Option<&str>)> {
    let len = span
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || b"_./-".contains(b))
        .count();
    let path = &span[..len];
    if !matches!(
        path.rsplit_once('.')?.1,
        "rs" | "tl" | "py" | "md" | "json" | "toml" | "yml"
    ) {
        return None;
    }
    let Some(tail) = span[len..].strip_prefix(':') else {
        return Some((path, None, None));
    };
    let n = tail.bytes().take_while(u8::is_ascii_digit).count();
    if n == 0 {
        return Some((path, None, None));
    }
    let line = tail[..n].parse().unwrap_or(0);
    let symbol = tail[n..].split_whitespace().next().filter(|s| {
        !s.as_bytes()[0].is_ascii_digit()
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    });
    Some((path, Some(line), symbol))
}
fn check(root: &Path, document: &str) -> Result<bool> {
    let mut files = BTreeMap::new();
    index(root, &mut files)?;
    let (mut rows, mut refs, mut errors, mut bare) = (0, 0, 0, 0);
    for line in document.lines().filter(|s| s.starts_with("| ")) {
        let cells: Vec<_> = line
            .trim()
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        let id = cells[0];
        if cells.len() < 7
            || !id.starts_with(['N', 'G', 'A'])
            || id.len() < 2
            || !id[1..].bytes().all(|b| b.is_ascii_digit())
            || !cells[5].eq_ignore_ascii_case("DONE")
        {
            continue;
        }
        rows += 1;
        let before = refs;
        let mut spans = cells[6].split('`').skip(1);
        while let Some(span) = spans.next() {
            if spans.next().is_none() {
                break;
            }
            let Some((name, number, symbol)) = citation(span) else {
                continue;
            };
            let mut path = root.join(name);
            if !path.is_file() {
                let base = Path::new(name)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                match files.get(base).map(Vec::as_slice) {
                    Some([p]) => path = p.clone(),
                    _ => {
                        eprintln!("{id}: missing or ambiguous {name}");
                        errors += 1;
                        continue;
                    }
                }
            }
            let path = path.canonicalize()?;
            if !path.starts_with(root) {
                errors += 1;
                eprintln!("{id}: outside repository {name}");
                continue;
            }
            refs += 1;
            if let Some(n) = number {
                let bytes = fs::read(path)?;
                let text = String::from_utf8_lossy(&bytes);
                match n.checked_sub(1).and_then(|i| text.lines().nth(i)) {
                    None => {
                        errors += 1;
                        eprintln!("{id}: invalid line {name}:{n}")
                    }
                    Some(source) => match symbol {
                        Some(s) if !source.contains(s) => {
                            errors += 1;
                            eprintln!("{id}: {name}:{n} does not mention {s}")
                        }
                        None => {
                            bare += 1;
                            eprintln!("Advisory {id}: {name}:{n} has no symbol anchor")
                        }
                        _ => {}
                    },
                }
            }
        }
        if refs == before {
            errors += 1;
            eprintln!("{id}: DONE without checkable evidence")
        }
    }
    println!("{rows} DONE rows, {refs} references, {bare} unanchored, {errors} problems");
    Ok(errors == 0)
}
fn main() -> Result<ExitCode> {
    let mut root = PathBuf::from(".");
    let mut file = PathBuf::from("docs/plans/2026-10-tallow-2.0-feature-backlog.md");
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or("missing path")?;
        match arg.as_str() {
            "--root" => root = value.into(),
            "--file" => file = value.into(),
            _ => return Err("expected --root or --file".into()),
        }
    }
    let root = root.canonicalize()?;
    Ok(if check(&root, &fs::read_to_string(root.join(file))?)? {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
#[test]
fn anchors() {
    assert_eq!(
        citation("src/a.rs:17 name"),
        Some(("src/a.rs", Some(17), Some("name")))
    );
    assert_eq!(citation("a.tl:8"), Some(("a.tl", Some(8), None)));
    assert_eq!(citation("symbol:1"), None);
}
#[test]
fn evidence() -> Result<()> {
    let root = Path::new("scripts").canonicalize()?;
    for (span, pass) in [
        ("check_backlog_evidence.rs:1 Validate", true),
        ("check_backlog_evidence.rs:1 wrong", false),
        ("check_backlog_evidence.rs:0", false),
        ("check_backlog_evidence.rs:999999", false),
        ("nothing.rs", false),
        ("symbol:17", false),
    ] {
        assert_eq!(
            check(&root, &format!("| N01 | x | x | x | x | DONE | `{span}` |"))?,
            pass
        );
    }
    Ok(())
}
