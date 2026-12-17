//! The legal pass's fetch()/personal_data advisory is W0105, a warning.
//!
//! It used to reuse W0100, the code the type checker gave unknown type names
//! until COE-3 made those error E0127. One code now means one thing: W0100 is
//! emitted by nothing, and this advisory stays a warning unless strict mode
//! (--deny-warnings) promotes it.

use std::process::Command;

const SRC: &str = r#"@legal(basis: .consent, purpose: "collect emails", personal_data: true, retain_for: 30.days, consent_ref: "v1")
fn collect(url: String) -> String { fetch(url) }

fn main() {
    print("ok")
}
"#;

fn check(extra: &[&str]) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("tallow-w0105-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("advisory.tl");
    std::fs::write(&file, SRC).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tallow"))
        .arg("check")
        .args(extra)
        .arg(&file)
        .current_dir(&dir)
        .output()
        .expect("run tallow check");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn personal_data_fetch_advisory_is_w0105_and_a_warning() {
    let (ok, text) = check(&[]);
    assert!(ok, "an advisory must not fail check:\n{text}");
    assert!(text.contains("W0105"), "expected W0105:\n{text}");
    assert!(!text.contains("W0100"), "W0100 is retired; nothing may emit it:\n{text}");
}

#[test]
fn strict_mode_promotes_w0105() {
    let (ok, text) = check(&["--deny-warnings"]);
    assert!(!ok, "--deny-warnings must refuse the advisory:\n{text}");
    assert!(text.contains("W0105"), "the refusal names the code:\n{text}");
}
