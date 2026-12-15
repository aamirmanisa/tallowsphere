//! Test-only helper: compile every static regex literal in a source file.
//!
//! The `regex` crate rejects backreferences (`\1`), look-around and
//! unknown escapes at runtime, so an invalid literal either panics at an
//! `.unwrap()` or silently disappears behind `.ok()` / `if let Ok`. Clippy's
//! `invalid_regex` lint catches some of these, but only when clippy runs; this
//! keeps the check inside `cargo test`.

/// Finds every `Regex::new(r"...")` and `Regex::new(r#"..."#)` literal in
/// `src` (format-built patterns are not literals and are exercised by
/// behaviour tests instead), compiles each, and panics listing every one
/// that fails. Returns how many literals were checked.
pub(crate) fn assert_static_regexes_compile(src: &str) -> usize {
    let mut checked = 0;
    let mut failures = Vec::new();
    let needle = "Regex::new(";
    let mut rest = src;
    let mut offset = 0;
    while let Some(i) = rest.find(needle) {
        let after = rest[i + needle.len()..].trim_start();
        let lit = if let Some(body) = after.strip_prefix("r#\"") {
            body.find("\"#").map(|end| &body[..end])
        } else if let Some(body) = after.strip_prefix("r\"") {
            body.find('"').map(|end| &body[..end])
        } else {
            None
        };
        if let Some(pat) = lit {
            checked += 1;
            if let Err(e) = regex::Regex::new(pat) {
                let line = src[..offset + i].matches('\n').count() + 1;
                failures.push(format!("line {line}: {pat:?}: {e}"));
            }
        }
        offset += i + needle.len();
        rest = &rest[i + needle.len()..];
    }
    assert!(failures.is_empty(), "invalid regex literals:\n{}", failures.join("\n"));
    checked
}
