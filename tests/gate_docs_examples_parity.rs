//! Regression tests for the native documentation gate using the actual engine.
//! The previous differential suite could pass with every fence skipped.
use std::path::Path;
use std::process::{Command, Output};
fn engine() -> &'static str {
    env!("CARGO_BIN_EXE_tallow")
}
fn run(root: &Path, bin: &str, extra: &[&str]) -> Output {
    Command::new(engine())
        .args(["gate", "docs-examples", "--root"])
        .arg(root)
        .args(["--bin", bin])
        .args(extra)
        .output()
        .expect("engine must run")
}
#[test]
fn real_docs_execute_at_least_one_example() {
    let result = run(Path::new(env!("CARGO_MANIFEST_DIR")), engine(), &[]);
    assert!(
        result.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(text.starts_with("docs_examples: "));
    let executed = text
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!(
        executed > 0,
        "documentation gate must execute at least one local example"
    );
    assert!(text.contains("0 failed"));
}
#[test]
fn good_and_broken_markers_and_wrong_binary() {
    let root = tempfile::tempdir().unwrap();
    let readme = root.path().join("README.md");
    std::fs::write(
        &readme,
        concat!(
            "```tallow run\nfn main() { print(\"hello\") }\n```\n",
            "```tl run:fail:E0116\nfn main() {\n    let x: i64 = nil\n    print(x)\n}\n```\n",
            "```tl skip:illustrative\nnot executable\n```\n"
        ),
    )
    .unwrap();
    let good = run(root.path(), engine(), &[]);
    assert_eq!(
        good.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&good.stdout)
    );
    assert_eq!(
        good.stdout,
        b"docs_examples: 2 executed, 1 skipped, 0 failed\n"
    );
    std::fs::write(&readme, "```tl\nnot executable\n```\n").unwrap();
    let bad = run(root.path(), engine(), &["--only", "not-readme"]);
    assert_eq!(bad.status.code(), Some(1));
    assert_eq!(bad.stdout, "docs_examples: 0 executed, 0 skipped, 1 failed\n  FAIL README.md:1: unmarked fence — add `run`, `run:fail:<CODE>` or `skip:<reason>`\n".as_bytes());
    let missing = run(
        root.path(),
        root.path().join("absent").to_str().unwrap(),
        &[],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("no repo tallow binary"));
}
