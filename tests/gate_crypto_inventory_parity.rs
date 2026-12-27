//! Native gate contract against the independently committed legacy snapshot.
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tallow"))
        .args(["gate", "crypto-inventory"])
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run crypto-inventory gate")
}
const SNAPSHOT: &str = "scripts/crypto-inventory.json";
fn expected() -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT)).unwrap()
}
#[test]
fn generate_matches_committed_snapshot() {
    let r = run(&[]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(r.stdout, expected());
}
#[test]
fn write_and_drift() {
    let path = std::env::temp_dir().join(format!("tallow-cbom-drift-{}.json", std::process::id()));
    let p = path.to_str().unwrap();
    assert!(run(&["--write", p]).status.success());
    let artifact = fs::read(&path).unwrap();
    assert_eq!(artifact, expected());
    let text = String::from_utf8(artifact).unwrap();
    let n = text.find("\"count\":").unwrap() + "\"count\":".len();
    let end = n + text[n..].find(|c: char| !c.is_ascii_digit()).unwrap();
    let mut drift = text.clone();
    drift.replace_range(
        n..end,
        &(text[n..end].parse::<u64>().unwrap() + 1).to_string(),
    );
    fs::write(&path, drift).unwrap();
    let r = run(&["--check", p]);
    assert_eq!(r.status.code(), Some(1));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(err.contains("CBOM DRIFT") && err.contains("@@"));
    fs::remove_file(&path).unwrap();
    assert_eq!(run(&["--check", p]).status.code(), Some(2));
}
#[test]
fn clean_and_registry_only() {
    assert!(run(&["--check", SNAPSHOT]).status.success());
    assert!(run(&["--check"]).status.success());
}
#[test]
fn lifecycle_and_guardrail_drills() {
    let r = run(&["--self-test"]);
    assert!(
        r.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
}
#[test]
fn invalid_args() {
    let r = run(&["--nonsense"]);
    assert_eq!(r.status.code(), Some(2));
    assert!(r.stdout.is_empty());
    assert!(String::from_utf8_lossy(&r.stderr).contains("unrecognized argument"));
}
