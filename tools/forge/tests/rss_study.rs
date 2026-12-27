use serde_json::{json, Value};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-rss-test-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    c.arg("rss-24h");
    c
}
fn check(o: Output, code: i32, needle: &str) {
    let s = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.status.code(), Some(code), "{s}");
    assert!(s.contains(needle), "{s}");
}
#[test]
fn report_refuses_empty_or_never_observed() {
    let t = Tmp::new();
    let p = t.0.join("report.jsonl");
    check(
        command().arg("--report").arg(&p).output().unwrap(),
        3,
        "no such file",
    );
    fs::write(&p, "broken json\n").unwrap();
    check(
        command().arg("--report").arg(&p).output().unwrap(),
        2,
        "nothing measured",
    );
    fs::write(
        &p,
        format!(
            "{}\n",
            json!({"subject":"ghost","epoch":1,"alive":false,"pid":null})
        ),
    )
    .unwrap();
    check(
        command().arg("--report").arg(&p).output().unwrap(),
        2,
        "NEVER-OBSERVED",
    );
}
#[test]
fn invalid_usage() {
    check(command().arg("--help").output().unwrap(), 0, "usage:");
    check(command().output().unwrap(), 3, "--out is required");
    let t = Tmp::new();
    let p = t.0.join("data.jsonl");
    check(
        command()
            .args(["--match", "a", "--duration", "NaN", "--out"])
            .arg(&p)
            .output()
            .unwrap(),
        3,
        "positive finite",
    );
    assert!(!p.exists());
}
#[cfg(target_os = "linux")]
#[test]
fn spawned_subject_recorded_and_reaped() {
    let t = Tmp::new();
    let p = t.0.join("probe.jsonl");
    check(
        command()
            .args([
                "--spawn",
                "owned-sleep::sleep 20",
                "--duration",
                "0.0005",
                "--interval",
                "0.25",
                "--out",
            ])
            .arg(&p)
            .output()
            .unwrap(),
        0,
        "study finished",
    );
    let rows: Vec<Value> = fs::read_to_string(&p)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let first = rows
        .iter()
        .find(|r| r["alive"] == true && r["vm_rss_kb"].as_u64().is_some_and(|x| x > 0))
        .unwrap();
    assert_eq!(first["subject"], "owned-sleep");
    assert!(!PathBuf::from(format!("/proc/{}", first["pid"])).exists());
    check(
        command().arg("--report").arg(&p).output().unwrap(),
        0,
        "TOO-SHORT-TO-TREND",
    );
}
#[cfg(target_os = "linux")]
#[test]
fn no_match_not_a_clean_result() {
    let t = Tmp::new();
    let p = t.0.join("never.jsonl");
    check(
        command()
            .args([
                "--match",
                "^TALLOW-UNMATCHABLE-SUBJECT-1234567890$",
                "--duration",
                "0.0001",
                "--interval",
                "0.1",
                "--out",
            ])
            .arg(&p)
            .output()
            .unwrap(),
        2,
        "no subject observed",
    );
}
