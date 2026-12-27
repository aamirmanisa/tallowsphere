//! Extract published SHA-256 BBS draft vectors without manual transcription.
use crate::Res;
use regex::Regex;
use std::{collections::BTreeSet, fs, path::PathBuf};

const BLOCKS: [(&str, &str); 9] = [
    ("messages", "8.2.  Messages"),
    ("key", "8.4.1.  Key Pair"),
    ("msgscalars", "8.4.2.  Map Messages to Scalars"),
    ("generators", "8.4.3.  Message Generators"),
    ("sign1", "8.4.4.1.  Valid Single Message Signature"),
    ("sign10", "8.4.4.2.  Valid Multi-Message Signature"),
    ("proofs", "8.4.5.  Proof Fixtures"),
    ("d22_1", "D.2.2.1.  No Header Valid Proof"),
    ("d22_2", "D.2.2.2.  No Presentation Header Valid Proof"),
];

fn extract(source: &str) -> Res<Vec<(String, String)>> {
    let furniture = Regex::new(r"\[Page \d+\]|^Internet-Draft\b|^Looker, et al\.|\x0c")?;
    let boundary = Regex::new(r"^(\d+(\.\d+)*\.\s|Appendix [A-Z]\.|D\.\d)")?;
    let field = Regex::new(r#"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("(.*)|)$"#)?;
    let lines: Vec<_> = source.lines().filter(|l| !furniture.is_match(l)).collect();
    let starts: Vec<_> = BLOCKS
        .iter()
        .map(|(_, h)| {
            lines
                .iter()
                .rposition(|l| l.trim().starts_with(h) && !l.contains(". . ."))
                .ok_or_else(|| format!("heading not found: {h}"))
        })
        .collect::<Result<_, _>>()?;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for (idx, (prefix, _)) in BLOCKS.iter().enumerate() {
        let start = starts[idx];
        let end = starts.get(idx + 1).copied().unwrap_or(lines.len());
        if end <= start {
            return Err("headings out of order".into());
        }
        let mut i = start + 1;
        let before = result.len();
        while i < end {
            let line = lines[i];
            if boundary.is_match(line) {
                break;
            }
            i += 1;
            let Some(c) = field.captures(line) else {
                continue;
            };
            let name = format!("{prefix}.{}", &c[1]);
            let mut quoted = c[2].to_string();
            while quoted.matches('"').count() < 2 {
                if i >= end || boundary.is_match(lines[i]) || field.is_match(lines[i]) {
                    return Err(format!("unterminated quoted field: {name}").into());
                }
                quoted.push_str(lines[i]);
                i += 1;
            }
            let value: String = quoted
                .split('"')
                .nth(1)
                .ok_or("missing quote")?
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let value =
                if let Some(list) = value.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                    if !list.is_empty()
                        && !list
                            .split(',')
                            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                    {
                        return Err(format!("invalid index list: {name}").into());
                    }
                    list.to_owned()
                } else if value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if !value.len().is_multiple_of(2) {
                        return Err(format!("odd hex length: {name}").into());
                    }
                    value
                } else {
                    continue;
                };
            if !seen.insert(name.clone()) {
                return Err(format!("duplicate field: {name}").into());
            }
            result.push((name, value));
        }
        if result.len() == before {
            return Err(format!("no vectors in {prefix}").into());
        }
    }
    Ok(result)
}

pub fn run(args: &[&str]) -> Res<()> {
    let (mut draft, mut out) = (None, None);
    for pair in args.chunks(2) {
        match pair {
            ["--draft", p] if draft.is_none() => draft = Some(PathBuf::from(p)),
            ["--out", p] if out.is_none() => out = Some(PathBuf::from(p)),
            _ => {
                return Err("usage: cargo forge bbs-extract-vectors --draft PATH --out PATH".into())
            }
        }
    }
    let draft = draft.ok_or("missing --draft")?;
    let out = out.ok_or("missing --out")?;
    let vectors = extract(&fs::read_to_string(draft)?)?;
    let mut body = String::from("# BBS draft-irtf-cfrg-bbs-signatures-08, ciphersuite BLS12-381-SHA-256 (section 8.4).\n# Extracted mechanically from the draft text by cargo forge bbs-extract-vectors — never typed.\n# Lines are 'block.field = hex'. Blocks sign1/sign10 are the two Sign fixtures.\n\n");
    for (name, value) in vectors {
        body.push_str(&format!("{name} = {value}\n"));
    }
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out, body)?;
    println!("wrote {}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> String {
        BLOCKS.iter().map(|(_, heading)| format!("{heading}\n  SK =\n  \"ab\n[Page 23]\n cd\"\n  revealed_indexes = \"[ 0, 2 ]\"\n  constant = \"H2G_\"\n")).collect()
    }
    #[test]
    fn joins_and_namespaces_vectors_without_leaking_other_sections() {
        let s = sample().replace(
            "8.4.1.  Key Pair",
            "8.3.  SHAKE\n  SK = \"dead\"\n8.4.1.  Key Pair",
        );
        let vectors = extract(&s).unwrap();
        assert_eq!(vectors.len(), 18);
        assert!(vectors.contains(&("sign10.SK".into(), "abcd".into())));
        assert!(vectors.contains(&("messages.revealed_indexes".into(), "0,2".into())));
        assert!(!vectors.iter().any(|(_, v)| v == "dead"));
    }
    #[test]
    fn rejects_truncated_odd_and_duplicate_fields() {
        let s = sample();
        assert!(extract(&s.replace("cd\"", "c\"")).is_err());
        assert!(extract(&s.replace("cd\"", "cd")).is_err());
        assert!(extract(&s.replace("constant = \"H2G_\"", "SK = \"ff\"")).is_err());
        assert!(extract("nothing").is_err());
    }
    #[test]
    fn committed_fixture_is_well_formed() {
        let fixture = include_str!("../../../tests/fixtures/bbs-bls12381-sha256-8.4.txt");
        let mut seen = BTreeSet::new();
        for line in fixture
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            let (key, value) = line.split_once(" = ").unwrap();
            assert!(seen.insert(key), "{key}");
            if key.ends_with(".revealed_indexes") {
                assert!(value.split(',').all(|s| s.parse::<usize>().is_ok()));
            } else {
                assert!(
                    value.len().is_multiple_of(2) && value.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{key}"
                );
            }
        }
        for (prefix, _) in BLOCKS {
            assert!(seen
                .iter()
                .any(|key| key.starts_with(&format!("{prefix}."))));
        }
    }
}
