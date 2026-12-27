// Move-only regeneration of the historical MON-1/MON-2 test-module split.
// Run with rustc --edition=2021 tools/split_monoliths.rs -o /tmp/split-monoliths
// from the crate root; --dry-run reports changes without writing them.
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

const PLAN: &[(&str, &str, bool, &[&str])] = &[
    ("src/interp.rs", "src/interp", false, &["tests"]),
    (
        "src/codegen.rs",
        "src/codegen",
        false,
        &["deterministic_linker_flag_tests", "tests"],
    ),
    ("src/typeck.rs", "src/typeck", false, &["tests"]),
    (
        "src/main.rs",
        "src/main_tests",
        true,
        &[
            "crypto_surface_tests",
            "doctor_conformance_tests",
            "capabilities_report_tests",
            "pia_tests",
            "opsec_integration_tests",
            "test_framework_tests",
            "test_coverage_tests",
            "cli_target_tests",
            "phase66_enterprise_cli_tests",
        ],
    ),
];

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

// Byte offsets are safe: Rust delimiters are ASCII, UTF-8 text is copied verbatim.
fn skip_non_code(s: &[u8], i: usize) -> Option<usize> {
    let rest = &s[i..];
    if rest.starts_with(b"//") {
        return Some(i + rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len()));
    }
    if rest.starts_with(b"/*") {
        let (mut depth, mut j) = (1usize, i + 2);
        while j < s.len() && depth > 0 {
            if s[j..].starts_with(b"/*") {
                depth += 1;
                j += 2;
            } else if s[j..].starts_with(b"*/") {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(j);
    }
    let ident = i > 0 && (s[i - 1].is_ascii_alphanumeric() || s[i - 1] == b'_' || s[i - 1] >= 128);
    if !ident {
        let mut j = i + usize::from(s[i] == b'b' || s[i] == b'c');
        if s.get(j) == Some(&b'r') {
            j += 1;
            let hashes = s[j..].iter().take_while(|&&b| b == b'#').count();
            j += hashes;
            if s.get(j) == Some(&b'"') {
                j += 1;
                while j < s.len() {
                    if s[j] == b'"'
                        && s.get(j + 1..j + 1 + hashes)
                            .is_some_and(|r| r.iter().all(|&b| b == b'#'))
                    {
                        return Some(j + 1 + hashes);
                    }
                    j += 1;
                }
                return Some(s.len());
            }
        }
    }
    let prefixed = !ident && matches!(s[i], b'b' | b'c');
    let start = i + usize::from(prefixed);
    if s.get(start) == Some(&b'"') {
        let mut j = start + 1;
        while j < s.len() {
            match s[j] {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        return Some(s.len());
    }
    if s.get(start) == Some(&b'\'') {
        let j = start + 1;
        if s.get(j) == Some(&b'\\') {
            return s
                .get(j + 2..)?
                .iter()
                .position(|&b| b == b'\'')
                .map(|k| j + 3 + k);
        }
        let width = match *s.get(j)? {
            0..=127 => 1,
            192..=223 => 2,
            224..=239 => 3,
            240..=247 => 4,
            _ => return None,
        };
        if s.get(j + width) == Some(&b'\'') {
            return Some(j + width + 1);
        }
        // Lifetime or label, not a char literal.
    }
    None
}

fn match_brace(s: &str, open: usize) -> io::Result<usize> {
    let b = s.as_bytes();
    let (mut depth, mut i) = (0usize, open);
    while i < b.len() {
        if let Some(j) = skip_non_code(b, i) {
            i = j;
            continue;
        }
        match b[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    Err(invalid(format!("unbalanced braces from offset {open}")))
}

fn fix_include_paths(text: &str) -> String {
    let mut output = String::new();
    let mut start = 0;
    while let Some(offset) = text[start..].find("include_") {
        let pos = start + offset;
        output.push_str(&text[start..pos]);
        let tail = &text[pos..];
        let Some(prefix) = ["include_str!(", "include_bytes!("]
            .iter()
            .find(|p| tail.starts_with(**p))
        else {
            output.push_str("include_");
            start = pos + 8;
            continue;
        };
        let rest = &tail[prefix.len()..];
        let white = rest.len() - rest.trim_start().len();
        let end = pos + prefix.len() + white;
        if text.as_bytes().get(end) == Some(&b'"') {
            output.push_str(&text[pos..=end]);
            if text
                .as_bytes()
                .get(end + 1)
                .is_some_and(|&b| b != b'/' && b != b'"')
            {
                output.push_str("../");
            }
            start = end + 1;
        } else {
            output.push_str(prefix);
            start = pos + prefix.len();
        }
    }
    output.push_str(&text[start..]);
    output
}

fn find_module<'a>(s: &'a str, name: &str) -> Option<(usize, usize, &'a str)> {
    let marker = "#[cfg(test)]\n";
    for (idx, _) in s.match_indices(marker) {
        if idx > 0 && s.as_bytes()[idx - 1] != b'\n' {
            continue;
        }
        let attrs_start = idx + marker.len();
        let mut at = attrs_start;
        while s[at..].starts_with("#[") {
            let Some(end) = s[at..].find('\n') else {
                break;
            };
            if !s[at..at + end].ends_with(']') {
                break;
            }
            at += end + 1;
        }
        let decl = format!("mod {name} {{");
        if s[at..].starts_with(&decl) {
            return Some((idx, at + decl.len() - 1, &s[attrs_start..at]));
        }
    }
    None
}

fn move_test_mod(
    root: &Path,
    rel: &str,
    dir: &str,
    path_attr: bool,
    name: &str,
    dry: bool,
) -> io::Result<usize> {
    let path = root.join(rel);
    let s = fs::read_to_string(&path)?;
    let Some((start, open, attrs)) = find_module(&s, name) else {
        if s.lines()
            .any(|line| line.starts_with(&format!("mod {name};")))
        {
            if !root.join(dir).join(format!("{name}.rs")).is_file() {
                return Err(invalid(format!(
                    "{rel}::{name} declares a missing moved module"
                )));
            }
            println!("  {rel}::{name} already moved");
            return Ok(0);
        }
        return Err(invalid(format!("{rel}: test module {name} not found")));
    };
    let close = match_brace(&s, open)?;
    let body = &s[open + 1..close];
    let body = body.strip_prefix('\n').unwrap_or(body);
    let dest_rel = format!("{dir}/{name}.rs");
    let mut decl = format!("#[cfg(test)]\n{attrs}");
    if path_attr {
        decl.push_str(&format!(
            "#[path = \"{}\"]\n",
            dest_rel.strip_prefix("src/").unwrap_or(&dest_rel)
        ));
    }
    decl.push_str(&format!("mod {name};"));
    let lines = body.bytes().filter(|&b| b == b'\n').count();
    println!("  {rel}::{name} -> {dest_rel} ({lines} lines)");
    if !dry {
        fs::create_dir_all(root.join(dir))?;
        let mut dest = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(&dest_rel))?;
        // Keep the original provenance label for byte-for-byte historic regeneration.
        dest.write_all(
            format!(
                "// Moved verbatim from {rel} by tools/split_monoliths.py (MON-1/MON-2).\n\n{}",
                fix_include_paths(body)
            )
            .as_bytes(),
        )?;
        fs::write(path, format!("{}{decl}{}", &s[..start], &s[close + 1..]))?;
    }
    Ok(lines)
}

fn main() -> io::Result<()> {
    let mut root = PathBuf::from(".");
    let mut dry = false;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--root") => {
                root = args
                    .next()
                    .ok_or_else(|| invalid("--root needs a path"))?
                    .into()
            }
            Some("--dry-run") => dry = true,
            _ => return Err(invalid("usage: split-monoliths [--root PATH] [--dry-run]")),
        }
    }
    let mut total = 0;
    let mut manifest = "# Generated by tools/split_monoliths.py: files holding test modules\n# moved out of their parent. Each is declared #[cfg(test)] in the parent.\n".to_string();
    for &(rel, dir, path_attr, names) in PLAN {
        let line_count = || -> io::Result<usize> {
            Ok(fs::read(root.join(rel))?
                .iter()
                .filter(|&&b| b == b'\n')
                .count())
        };
        let before = line_count()?;
        for name in names {
            total += move_test_mod(&root, rel, dir, path_attr, name, dry)?;
            manifest.push_str(&format!("{dir}/{name}.rs\n"));
        }
        println!("{rel}: {before} -> {} lines", line_count()?);
    }
    println!("moved {total} lines");
    if !dry {
        fs::write(root.join("tools/split_monoliths.moved"), manifest)?;
    }
    Ok(())
}

#[test]
fn braces_ignore_literals_comments_and_lifetimes() {
    let source = r###"{ let a = r#" } "#; let b = " } "; /* { /* } */ */ let c = 'é'; let d = '}'; let e: &'static str = ""; { } } tail"###;
    assert_eq!(
        match_brace(source, 0).unwrap(),
        source.find("} tail").unwrap()
    );
    assert!(match_brace("{ /* } */", 0).is_err());
}
#[test]
fn module_and_relative_paths() {
    let s = "#[cfg(test)]\n#[allow(dead_code)]\nmod tests {\n  let x = 1;\n}\n";
    let (_, open, attr) = find_module(s, "tests").unwrap();
    assert_eq!(&s[open..open + 1], "{");
    assert_eq!(attr, "#[allow(dead_code)]\n");
    assert_eq!(
        fix_include_paths(r#"include_str!("foo") include_bytes!( "/abs") include_str!(name)"#),
        r#"include_str!("../foo") include_bytes!( "/abs") include_str!(name)"#
    );
}
