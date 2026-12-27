use serde_json::Value;
use std::{fs, path::PathBuf, process::Command};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p = std::env::temp_dir().join(format!(
            "tallow-shell-evidence-{:032x}",
            u128::from_ne_bytes(n)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn forge() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
}
#[test]
fn evidence_schema_and_stickiness() {
    let t = Tmp::new();
    let p = t.0.join("egress.json");
    let out = forge()
        .arg("egress-evidence")
        .arg(&p)
        .env("EXITS_JSON", "192.0.2.1\n\n2001:db8::1\n\n")
        .env("N", "4")
        .env("OKRUNS", "3")
        .env("DISTINCT", "2")
        .env("MIN", "2")
        .env("BOX", "192.0.2.2")
        .env("S1", "192.0.2.1")
        .env("S2", "192.0.2.1")
        .env("SID", "test-id")
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("exit-set recorded"));
    let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    assert_eq!(v["schema"], "tallow.egress_diversity.v1");
    assert_eq!(v["runs"], 4);
    assert_eq!(v["ok_runs"], 3);
    assert_eq!(v["distinct_exits"], 2);
    assert_eq!(v["min_required"], 2);
    assert_eq!(v["exits"], serde_json::json!(["192.0.2.1", "2001:db8::1"]));
    assert_eq!(v["box_ip"], "192.0.2.2");
    assert_eq!(v["sticky"]["held"], true);
    assert_eq!(v["sticky"]["stream_id"], "test-id");
    let out = forge()
        .arg("egress-evidence")
        .arg(&p)
        .env("N", "4")
        .env("OKRUNS", "3")
        .env("DISTINCT", "2")
        .env("MIN", "2")
        .env("BOX", "192.0.2.2")
        .env("S1", "")
        .env("S2", "")
        .env("SID", "different-id")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
    assert_eq!(v["sticky"]["held"], false);
}
#[test]
fn invalid_environment_fails_without_output() {
    let t = Tmp::new();
    let p = t.0.join("egress.json");
    let o = forge()
        .arg("egress-evidence")
        .arg(&p)
        .env("N", "bogus")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(!p.exists());
}
#[test]
fn validate_json_is_strict() {
    let t = Tmp::new();
    let p = t.0.join("input.json");
    assert!(!forge()
        .arg("validate-json")
        .arg(&p)
        .output()
        .unwrap()
        .status
        .success());
    for (data, expected) in [
        ("{\"a\":[1,true,null,\"x\"]}", true),
        ("{}", true),
        ("null", true),
        ("{\"a\":}", false),
        ("{} {}", false),
        ("", false),
    ] {
        fs::write(&p, data).unwrap();
        assert_eq!(
            forge()
                .arg("validate-json")
                .arg(&p)
                .output()
                .unwrap()
                .status
                .success(),
            expected,
            "{data}"
        );
    }
}
