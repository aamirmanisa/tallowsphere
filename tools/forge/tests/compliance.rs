use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Fixture {
    dir: PathBuf,
    manifest: Value,
}
impl Fixture {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let dir =
            std::env::temp_dir().join(format!("tallow-compliance-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&dir).unwrap();
        let manifest = json!({"schema_version":"tallow.target_manifest.v2","manifest_id":"phase9-local-no-secret-test",
            "targets":[{"id":"phase9_local_target","url":"https://example.com/products","method":"GET","headers":{"Accept":"application/json"},"auth_ref":"vault://local/phase9-demo-token","compliance":{"source_authority":"public_web","purpose":"phase9_local_no_secret_proof","legal_basis":"legitimate_interest","pii_policy":"redact","retention_days":14,"robots_mode":"strict","requires_approval":false},"artifact_policy":{"capture_body":"redacted","screenshots":"never","har":"never"}}],
            "policy":{"allowlist":{"domains":["example.com"],"url_patterns":["https://example.com/*"]},"denylist":{"domains":[],"url_patterns":["https://example.com/admin/*"]},"robots":{"mode":"strict"},"rate_limits":{"per_domain":{"example.com":{"requests_per_minute":60,"concurrent":1}},"per_ip_pool":{"default":{"requests_per_minute":60,"concurrent":1}}}}});
        Self { dir, manifest }
    }
    fn run(&self, extra: &[&str], code: i32) -> Value {
        fs::write(
            self.dir.join("manifest.json"),
            serde_json::to_vec_pretty(&self.manifest).unwrap(),
        )
        .unwrap();
        let out = command()
            .args(["compliance-gate", "--target-manifest"])
            .arg(self.dir.join("manifest.json"))
            .arg("--output-dir")
            .arg(self.dir.join("proof"))
            .args(extra)
            .output()
            .unwrap();
        check(&out, code);
        self.read("compliance_audit_report.json")
    }
    fn read(&self, name: &str) -> Value {
        serde_json::from_str(&self.raw(name)).unwrap()
    }
    fn raw(&self, name: &str) -> String {
        fs::read_to_string(self.dir.join("proof").join(name)).unwrap()
    }
    fn digest(&self) -> String {
        hash(&serde_json::to_vec(&self.manifest).unwrap())
    }
    fn validate(&self) {
        check(
            &command()
                .args(["validate-contracts", "--compliance-gate-report"])
                .arg(self.dir.join("proof/compliance_audit_report.json"))
                .arg("--report-path")
                .arg(self.dir.join("validation.json"))
                .output()
                .unwrap(),
            0,
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    c.current_dir(root());
    c
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn check(o: &Output, code: i32) {
    assert_eq!(
        o.status.code(),
        Some(code),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}
fn has(r: &Value, section: &str, code: &str) {
    assert!(
        r[section]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["code"] == code),
        "missing {code}: {r}"
    );
}
#[test]
fn help() {
    let o = command()
        .args(["compliance-gate", "--help"])
        .output()
        .unwrap();
    check(&o, 0);
    assert!(String::from_utf8_lossy(&o.stdout).contains("usage:"));
}
#[test]
fn local_reports_and_hashes() {
    let f = Fixture::new();
    let scan = f.dir.join("response.txt");
    fs::write(&scan, "customer=<redacted:sha256:abc123> status=ok\n").unwrap();
    let r = f.run(&["--scan-path", scan.to_str().unwrap()], 0);
    assert_eq!(r["schema_version"], "tallow.compliance_gate_report.v1");
    assert_eq!(r["passed"], true);
    assert_eq!(r["network_scope"], "local");
    assert_eq!(r["vault"]["no_secret_material_resolved"], true);
    assert_eq!(r["vault"]["references_total"], 1);
    assert_eq!(r["redaction"]["findings_total"], 0);
    assert_eq!(r["retention"]["dry_run"], true);
    assert_eq!(r["retention"]["destructive_action_performed"], false);
    assert_eq!(r["non_claims"]["no_live_external_scraping"], true);
    assert_eq!(r["non_claims"]["no_real_secret_material"], true);
    for n in [
        "vault_resolution_report.json",
        "redaction_scan_report.json",
        "retention_dry_run_report.json",
        "manifest_hash_verification.json",
        "command-log.txt",
        "artifact_manifest.json",
    ] {
        assert!(f.dir.join("proof").join(n).is_file(), "{n}");
    }
    let a = f.read("artifact_manifest.json");
    assert_eq!(a["schema_version"], "tallow.artifact_manifest.v1");
    assert_eq!(a["redaction"]["status"], "passed");
    assert_eq!(a["replay"]["safe_to_replay"], false);
    for x in a["files"].as_array().unwrap() {
        let p = root().join(x["path"].as_str().unwrap());
        let b = fs::read(&p).unwrap();
        assert_eq!(x["size_bytes"], b.len());
        assert_eq!(x["sha256"], hash(&b));
    }
    f.validate();
}
#[test]
fn local_approval_metadata() {
    let f = Fixture::new();
    let r = f.run(
        &["--human-approval-ref", "P1-010-LOCAL-PREFLIGHT-APPROVAL"],
        0,
    );
    assert_eq!(r["passed"], true);
    let p = &r["production_gate"];
    assert_eq!(p["approval_id"], "P1-010-LOCAL-PREFLIGHT-APPROVAL");
    assert_eq!(p["legal_metadata_status"], "complete");
    assert_eq!(p["redaction_status"], "passed");
    assert_eq!(p["retention_status"], "dry_run_only");
    assert_eq!(p["network_io_performed"], false);
    assert_eq!(p["destructive_retention_performed"], false);
    let l = r["legal"]["targets"].as_array().unwrap();
    assert_eq!(l.len(), 1);
    for k in [
        "target_id",
        "source_authority",
        "purpose",
        "legal_basis",
        "pii_policy",
        "retention_days",
        "robots_mode",
    ] {
        assert!(l[0].get(k).is_some(), "{k}");
    }
    f.validate();
}
#[test]
fn inline_auth_and_purge() {
    let mut f = Fixture::new();
    let a = "Bearer phase9-secret-canary";
    let b = "phase9-api-key-canary";
    f.manifest["targets"][0]["auth_ref"] = json!(a);
    f.manifest["targets"][0]["headers"] = json!({"Authorization":a,"X-Api-Key":b});
    let r = f.run(&["--retention-action", "purge"], 2);
    for c in [
        "inline_auth_ref",
        "sensitive_header",
        "destructive_retention_requires_human_approval",
    ] {
        has(&r, "violations", c);
    }
    let s = f.raw("compliance_audit_report.json");
    assert!(!s.contains(a) && !s.contains(b));
    assert_eq!(r["passed"], false);
    assert_eq!(r["retention"]["destructive_action_performed"], false);
}
#[test]
fn sensitive_header() {
    let mut f = Fixture::new();
    let a = "phase9-client-secret-canary";
    f.manifest["targets"][0]["auth_ref"] = Value::Null;
    f.manifest["targets"][0]["headers"] = json!({"X-Client-Secret":a});
    let r = f.run(&[], 2);
    has(&r, "violations", "sensitive_header");
    assert!(!f.raw("compliance_audit_report.json").contains(a));
    assert_eq!(r["passed"], false);
    assert_eq!(r["production_gate"]["accepted_for_live_preflight"], false);
}
#[test]
fn real_vault_reference() {
    let mut f = Fixture::new();
    let a = "vault://aws-sm/prod/phase9-canary-token";
    f.manifest["targets"][0]["auth_ref"] = json!(a);
    let r = f.run(&[], 2);
    has(&r, "violations", "unsupported_vault_provider");
    for file in [
        "compliance_audit_report.json",
        "vault_resolution_report.json",
    ] {
        assert!(!f.raw(file).contains(a));
    }
    assert_eq!(r["passed"], false);
    assert_eq!(r["vault"]["secret_material_serialized"], false);
    assert_eq!(r["vault"]["real_vault_contacted"], false);
    let x = &r["vault"]["references"][0];
    assert_eq!(x["provider_id"], "aws-sm");
    assert_eq!(x["resolution_status"], "unsupported_provider_fail_closed");
    assert_eq!(x["reference_hash"], hash(a.as_bytes()));
    for k in [
        "secret_material_serialized",
        "auth_ref_serialized",
        "real_vault_contacted",
    ] {
        assert_eq!(x[k], false);
    }
}
#[test]
fn scan_hash_only() {
    let f = Fixture::new();
    let p = f.dir.join("response.txt");
    let a = "customer@example.com";
    let b = "Bearer phase9-token-canary";
    fs::write(&p, format!("email={a}\nauth={b}\n")).unwrap();
    f.run(&["--scan-path", p.to_str().unwrap()], 2);
    let r = f.read("redaction_scan_report.json");
    assert_eq!(r["findings_total"], 2);
    let raw = f.raw("redaction_scan_report.json");
    assert!(!raw.contains(a) && !raw.contains(b));
    for (k, v) in [("email", a), ("bearer_token", b)] {
        assert!(r["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["kind"] == k && x["sha256"] == hash(v.as_bytes())));
    }
}
#[test]
fn live_no_approval() {
    let f = Fixture::new();
    let r = f.run(&["--network-scope", "live"], 2);
    assert_eq!(r["passed"], false);
    has(
        &r,
        "violations",
        "human_gate.live_external_execution_not_approved",
    );
}
#[test]
fn live_unbound_approval() {
    let f = Fixture::new();
    let r = f.run(
        &[
            "--network-scope",
            "live",
            "--human-approval-ref",
            "owner-said-yes",
        ],
        2,
    );
    assert_eq!(r["passed"], false);
    has(
        &r,
        "violations",
        "human_gate.approval_not_bound_to_manifest",
    );
}
#[test]
fn live_changed_manifest() {
    let mut f = Fixture::new();
    let a = format!("owner;manifest:{}", f.digest());
    f.manifest["targets"][0]["url"] = json!("https://example.com/other");
    let r = f.run(&["--network-scope", "live", "--human-approval-ref", &a], 2);
    has(
        &r,
        "violations",
        "human_gate.approval_not_bound_to_manifest",
    );
}
#[test]
fn live_bound_approval() {
    let f = Fixture::new();
    let a = format!("owner;manifest:{}", f.digest());
    let r = f.run(&["--network-scope", "live", "--human-approval-ref", &a], 0);
    assert_eq!(r["passed"], true);
    assert_eq!(r["network_scope"], "live");
    assert_eq!(
        r["target_manifest"]["sha256"],
        hash(&fs::read(f.dir.join("manifest.json")).unwrap())
    );
    has(&r, "warnings", "human_gate.live_scope_approved");
    assert_eq!(r["production_gate"]["network_io_performed"], false);
    assert_eq!(r["production_gate"]["accepted_for_live_execution"], false);
}
#[test]
fn defaults_sensitive_and_ambiguous_url() {
    let mut f = Fixture::new();
    f.manifest["defaults"]["headers"] = json!({"X-Token":"not-for-reporting"});
    f.manifest["targets"][0]["url"] = json!("https://example.com@elsewhere.test/");
    let r = f.run(&[], 2);
    has(&r, "violations", "sensitive_header");
    assert!(!f
        .raw("compliance_audit_report.json")
        .contains("not-for-reporting"));
    assert!(r["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["path"] == "manifest.targets[0].url"));
}
#[test]
fn denylist_canonical_error() {
    let mut f = Fixture::new();
    f.manifest["policy"]["denylist"]["domains"] = json!(["example.com"]);
    let r = f.run(&[], 2);
    let e = &r["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["code"] == "policy.denylist_match")
        .unwrap()["error"];
    assert_eq!(e["kind"], "robots_policy");
    assert_eq!(e["policy_blocked"], true);
    assert_eq!(e["phase"], "compliance_gate");
    assert_eq!(e["retryable"], false);
    for k in ["message", "source_target_id", "url"] {
        assert!(e.get(k).is_some());
    }
}
#[test]
fn skip_secret_paths() {
    let f = Fixture::new();
    let p = f.dir.join("scan");
    fs::create_dir(&p).unwrap();
    fs::write(p.join(".env"), "Bearer canary-not-to-be-read").unwrap();
    #[cfg(unix)]
    {
        let elsewhere = f.dir.join("external.txt");
        fs::write(&elsewhere, "Bearer canary-not-to-be-read").unwrap();
        std::os::unix::fs::symlink(elsewhere, p.join("link.txt")).unwrap();
    }
    f.run(&["--scan-path", p.to_str().unwrap()], 0);
    let r = f.read("redaction_scan_report.json");
    assert_eq!(r["findings_total"], 0);
    assert_eq!(r["paths_scanned"], json!([]));
    assert!(!r["paths_skipped"].as_array().unwrap().is_empty());
}
#[test]
fn malformed_denylist_and_unknown_auth_scheme_fail_closed() {
    let mut f = Fixture::new();
    f.manifest["policy"]["denylist"]["domains"] = json!("example.com");
    f.manifest["targets"][0]["auth_ref"] = json!("secret-canary-as-scheme:abc");
    let r = f.run(&[], 2);
    has(&r, "violations", "policy.pattern_invalid");
    has(&r, "violations", "inline_auth_ref");
    assert!(!f
        .raw("compliance_audit_report.json")
        .contains("secret-canary-as-scheme"));
}
