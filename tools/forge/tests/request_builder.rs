use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut n = [0u8; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-builder-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn manifest() -> Value {
    let compliance = json!({"source_authority":"public_web","purpose":"phase2_test","legal_basis":"legitimate_interest","pii_policy":"no_pii_expected","retention_days":7,"robots_mode":"strict"});
    json!({"schema_version":"tallow.target_manifest.v2","manifest_id":"qa-get-only","defaults":{"headers":{"Accept":"application/json","User-Agent":"TallowBot/phase2-test"},"browser_fallback":{"mode":"never"}},"targets":[{"id":"example_a","url":"https://example.com/a","method":"GET","compliance":compliance},{"id":"example_b","url":"https://example.com/b","method":"GET","compliance":compliance}],"policy":{"allowlist":{"domains":["example.com"]},"denylist":{},"robots":{"mode":"strict"},"rate_limits":{"per_domain":{"example.com":{"concurrent":2}},"per_ip_pool":{"default":{"concurrent":2}}}}})
}
fn post() -> Value {
    let mut m = manifest();
    m["manifest_id"] = json!("qa-post-body");
    let mut t = m["targets"][0].clone();
    t["id"] = json!("example_graphql");
    t["url"] = json!("https://example.com/graphql");
    t["method"] = json!("POST");
    t["body"] = json!({"kind":"json","value":{"query":"query Example { products { name } }"},"content_type":"application/json","redaction":"hash"});
    t["graphql"] = json!({"operation_type":"query","operation_name":"Example"});
    m["targets"] = json!([t]);
    m
}
fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn run(tmp: &Tmp, m: &Value, extra: &[&str]) -> Output {
    let manifest = tmp.0.join("manifest.json");
    fs::write(&manifest, serde_json::to_string_pretty(m).unwrap() + "\n").unwrap();
    Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
        .current_dir(root())
        .args(["build-request-plan", "--manifest"])
        .arg(manifest)
        .arg("--output")
        .arg(tmp.0.join("plan.json"))
        .arg("--legacy-tl-output")
        .arg(tmp.0.join("legacy.tl"))
        .arg("--report-path")
        .arg(tmp.0.join("report.json"))
        .args(extra)
        .output()
        .unwrap()
}
#[test]
fn get_only_manifest_writes_request_plan_and_legacy_tl() {
    let tmp = Tmp::new();
    let o = run(&tmp, &manifest(), &[]);
    assert!(o.status.success(), "{:?}", o);
    let plan = read(&tmp.0.join("plan.json"));
    assert_eq!(plan["schema_version"], "tallow.request_plan.v1");
    assert_eq!(plan["request_count"], 2);
    assert_eq!(plan["requests"][0]["target_id"], "example_a");
    assert_eq!(plan["requests"][1]["target_id"], "example_b");
    assert!(plan["requests"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["method"] == "GET"));
    assert_eq!(plan["legacy_http_batch"]["compatible"], true);
    let tl = fs::read_to_string(tmp.0.join("legacy.tl")).unwrap();
    for phrase in [
        "\"https://example.com/a\"",
        "\"https://example.com/b\"",
        "\"Accept\": \"application/json\"",
        "import tallow.http",
        "http.batch(target_urls",
        "fn main() with Net(batch) {",
    ] {
        assert!(tl.contains(phrase));
    }
    assert!(tl.find("import tallow.http").unwrap() < tl.find("@cra_class").unwrap());
    let report = read(&tmp.0.join("report.json"));
    assert_eq!(report["passed"], true);
    assert_eq!(report["legacy_tl"]["emitted"], true);
    assert_eq!(
        report["output"]["sha256"],
        format!(
            "{:x}",
            Sha256::digest(fs::read(tmp.0.join("plan.json")).unwrap())
        )
    );
    assert_eq!(
        plan["source_manifest"]["sha256"],
        format!(
            "{:x}",
            Sha256::digest(fs::read(tmp.0.join("manifest.json")).unwrap())
        )
    );
}
#[test]
fn post_body_manifest_writes_plan_but_refuses_legacy_tl() {
    let tmp = Tmp::new();
    let o = run(&tmp, &post(), &[]);
    assert_eq!(o.status.code(), Some(2), "{:?}", o);
    assert!(!tmp.0.join("legacy.tl").exists());
    let plan = read(&tmp.0.join("plan.json"));
    assert_eq!(plan["legacy_http_batch"]["compatible"], false);
    let reasons = plan["legacy_http_batch"]["blocked_reasons"].to_string();
    for phrase in ["method POST", "body", "graphql"] {
        assert!(reasons.contains(phrase));
    }
    assert!(String::from_utf8_lossy(&o.stderr)
        .contains("cannot be represented in legacy http.batch TL"));
    assert_eq!(
        plan["requests"][0]["body"]["value"]["query"],
        "query Example { products { name } }"
    );
}
#[test]
fn incompatible_manifest_removes_only_generated_stale_tl_output() {
    let tmp = Tmp::new();
    assert!(run(&tmp, &manifest(), &[]).status.success());
    assert!(tmp.0.join("legacy.tl").exists());
    let o = run(&tmp, &post(), &[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(!tmp.0.join("legacy.tl").exists());
    let r = read(&tmp.0.join("report.json"));
    assert_eq!(r["legacy_tl"]["compatible"], false);
    assert_eq!(r["legacy_tl"]["emitted"], false);
    assert!(!String::from_utf8_lossy(&o.stdout).contains("legacy TL written"));
    fs::write(tmp.0.join("legacy.tl"), "user content").unwrap();
    assert_eq!(run(&tmp, &post(), &[]).status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(tmp.0.join("legacy.tl")).unwrap(),
        "user content"
    );
}
#[test]
fn per_target_headers_refuse_transport_without_losing_metadata() {
    let tmp = Tmp::new();
    let mut m = manifest();
    m["targets"][0]["headers"] = json!({"X-Per-Target":"1"});
    assert_eq!(run(&tmp, &m, &[]).status.code(), Some(2));
    let plan = read(&tmp.0.join("plan.json"));
    assert_eq!(plan["requests"][0]["headers"]["X-Per-Target"], "1");
    assert!(plan["legacy_http_batch"]["blocked_reasons"]
        .to_string()
        .contains("per-target headers"));
    assert!(!tmp.0.join("legacy.tl").exists());
}
#[test]
fn inherited_retry_refuses_transport_without_losing_metadata() {
    let tmp = Tmp::new();
    let mut m = manifest();
    m["defaults"]["retry"] =
        json!({"max_attempts":3,"retry_on_error_kinds":["timeout"],"backoff_ms":[100]});
    assert_eq!(run(&tmp, &m, &[]).status.code(), Some(2));
    let plan = read(&tmp.0.join("plan.json"));
    assert_eq!(plan["requests"][0]["retry"]["max_attempts"], 3);
    assert!(plan["legacy_http_batch"]["blocked_reasons"]
        .to_string()
        .contains("retry"));
    assert!(!tmp.0.join("legacy.tl").exists());
}
#[test]
fn duplicate_ids_invalid_headers_and_output_aliases_rejected() {
    let tmp = Tmp::new();
    let mut m = manifest();
    m["targets"][1]["id"] = m["targets"][0]["id"].clone();
    assert_eq!(run(&tmp, &m, &[]).status.code(), Some(1));
    assert!(!tmp.0.join("plan.json").exists());
    m = manifest();
    m["defaults"]["headers"]["Accept"] = json!(123);
    assert_eq!(run(&tmp, &m, &[]).status.code(), Some(1));
    assert!(!tmp.0.join("plan.json").exists());
    m = manifest();
    let path = tmp.0.join("manifest.json");
    assert_eq!(
        run(&tmp, &m, &["--output", path.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(read(&path), m);
}
