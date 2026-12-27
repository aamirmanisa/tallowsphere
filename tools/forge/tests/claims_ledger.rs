//! Native CLI regression tests for all six claims ledger rules.
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p = std::env::temp_dir().join(format!("claims-ledger-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn write(&self, path: &str, text: &str) {
        let p = self.0.join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    fn run(&self, flags: &[&str]) -> (i32, Value) {
        let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
            .arg("claims-ledger")
            .args(["--root"])
            .arg(&self.0)
            .args(["--format", "json", "--now", "2026-12-27"])
            .args(flags)
            .output()
            .unwrap();
        let v = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| panic!("{err}: {out:?}"));
        (out.status.code().unwrap(), v)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const CLEAN: &str = "entries:
- id: claim1
  claim: one verified fact
  bucket: A
  label: shipped
  owner: tests
  action: keep
  sources:
  - facts.md:1
  method: tests/proof.rs::verified
  last_verified: '2026-12-27'
";
#[test]
fn clean_then_warning_and_hard_rules() {
    let f = Fixture::new();
    f.write("facts.md", "one verified fact\nordinary words\n");
    f.write("tests/proof.rs", "fn verified() {}\n");
    f.write("docs/claims-ledger.yaml", CLEAN);
    let (rc, v) = f.run(&[]);
    assert_eq!(rc, 0);
    assert_eq!(v["ok"], true);
    assert_eq!(v["summary"]["entries"], 1);
    f.write(
        "facts.md",
        "one verified fact\nAn unregistered 31MB/s benchmark. BLAKE2s.\n",
    );
    f.write(
        "docs/claims-ledger.yaml",
        &CLEAN.replace("'2026-12-27'", "'2026-09-01'"),
    );
    let (rc, v) = f.run(&[]);
    assert_eq!(rc, 2);
    assert_eq!(v["summary"]["warnings_total"], 2);
    assert_eq!(v["warnings"][0]["rule"], "R5");
    assert_eq!(v["warnings"][1]["rule"], "R4");
    assert_eq!(v["warnings"][1]["match"], "31MB/s");
    let hard=format!("{}\n- id: claim1\n  bucket: D\n  label: shipped\n  action: keep\n  sources: [facts.md:99, '../outside:1']\n  method: tests/proof.rs::missing\n",CLEAN);
    f.write("docs/claims-ledger.yaml", &hard);
    let (rc, v) = f.run(&[]);
    assert_eq!(rc, 1);
    assert_eq!(v["ok"], false);
    let findings = v["hard"].as_array().unwrap();
    for rule in ["R1", "R2", "R3"] {
        assert!(findings.iter().any(|h| h["rule"] == rule), "{rule} missing");
    }
    assert!(findings
        .iter()
        .any(|h| h["msg"].as_str().unwrap().contains("duplicate id")));
    let (rc, v) = f.run(&["--warn-only"]);
    assert_eq!(rc, 0);
    assert_eq!(v["ok"], false);
    assert_eq!(v["warn_only"], true);
}
#[test]
fn structural_failure_never_warn_only() {
    let f = Fixture::new();
    for (i, bad) in [
        "entries: [",
        "entries: {a: 1}",
        "entries: []\nentries: []",
        "entries: &x [*x]",
        "entries: []\n---\nentries: []",
    ]
    .iter()
    .enumerate()
    {
        f.write("docs/claims-ledger.yaml", bad);
        let (rc, v) = f.run(&["--warn-only"]);
        assert_eq!(rc, 3, "{i}: {v}");
        assert_eq!(v["ok"], false);
        assert!(v["error"].is_string());
    }
    fs::remove_file(f.0.join("docs/claims-ledger.yaml")).unwrap();
    let (rc, v) = f.run(&["--warn-only"]);
    assert_eq!(rc, 3);
    assert!(v["error"].is_string());
}
#[test]
fn warning_cap_is_visible() {
    let f = Fixture::new();
    f.write(
        "facts.md",
        &format!("registered\n{}", "99MB/s\n".repeat(55)),
    );
    f.write("tests/proof.rs", "fn verified() {}");
    f.write("docs/claims-ledger.yaml", CLEAN);
    let (rc, v) = f.run(&[]);
    assert_eq!(rc, 2);
    assert_eq!(v["summary"]["warnings_total"], 55);
    assert_eq!(v["warnings"].as_array().unwrap().len(), 40);
    assert_eq!(v["warnings_truncated"], true);
}
#[cfg(unix)]
#[test]
fn source_paths_cannot_escape_root_even_via_symlink() {
    let f = Fixture::new();
    let outside = Fixture::new();
    outside.write("private.md", "secret");
    std::os::unix::fs::symlink(outside.0.join("private.md"), f.0.join("facts.md")).unwrap();
    f.write(
        "docs/claims-ledger.yaml",
        &CLEAN.replace("tests/proof.rs::verified", "benches/unknown"),
    );
    let (rc, v) = f.run(&[]);
    assert_eq!(rc, 1);
    assert!(v["hard"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["msg"] == "missing source file: facts.md"));
}
#[test]
fn canonical_smoke_has_no_hard_findings() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
        .arg("claims-ledger")
        .args(["--root"])
        .arg(root)
        .args(["--format", "json", "--now", "2026-12-27"])
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["summary"]["hard_findings"], 0);
    assert!(v["summary"]["entries"].as_u64().unwrap() >= 75);
    assert!(v["summary"]["sweep_files"].as_u64().unwrap() > 0);
}
