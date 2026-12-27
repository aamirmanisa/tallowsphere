//! Native gate contract against the independently committed legacy snapshot.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tallow"))
        .args(["gate", "sbom"])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run SBOM gate")
}
const SNAPSHOT: &str = "scripts/sbom.snapshot.json";
#[test]
fn generate_matches_committed_snapshot() {
    let generated = run(&[]);
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    assert_eq!(
        generated.stdout,
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT)).unwrap()
    );
}
#[test]
fn check_clean_and_drift() {
    assert!(run(&["--check", SNAPSHOT]).status.success());
    let path = std::env::temp_dir().join(format!("tallow-sbom-drift-{}.json", std::process::id()));
    let p = path.to_str().unwrap();
    let written = run(&["--write", p]);
    assert!(written.status.success());
    assert_eq!(
        fs::read(&path).unwrap(),
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT)).unwrap()
    );
    fs::write(&path, "{}\n").unwrap();
    let drift = run(&["--check", p]);
    assert_eq!(drift.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&drift.stderr).contains("SBOM DRIFT"));
    fs::remove_file(&path).unwrap();
    assert_eq!(run(&["--check", p]).status.code(), Some(2));
}
#[test]
fn invalid_arguments_fail() {
    assert_eq!(run(&["--check"]).status.code(), Some(2));
    assert_eq!(run(&["--nonsense"]).status.code(), Some(2));
}
