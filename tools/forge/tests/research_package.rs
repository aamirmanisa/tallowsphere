use serde_json::Value;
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
            std::env::temp_dir().join(format!("tallow-research-{:032x}", u128::from_ne_bytes(n)));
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
fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn run(tmp: &Tmp, public: bool, extra: &[&str]) -> Output {
    let entities = tmp.0.join("entities.csv");
    let queries = tmp.0.join("queries.md");
    fs::write(
        &entities,
        "name,type\nExample Public LLC,business\nExample Owner,business_role\n",
    )
    .unwrap();
    fs::write(&queries,"# Queries\n\n- `Example Public LLC official registry`\n- `Example Public LLC permit record`\n").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    cmd.current_dir(root())
        .args([
            "research-package",
            "--slug",
            "example_public_research",
            "--entities",
        ])
        .arg(entities)
        .arg("--queries")
        .arg(queries)
        .arg("--output")
        .arg(tmp.0.join("package"))
        .args(["--mock-base-url", "http://127.0.0.1:9"])
        .args(extra);
    if public {
        cmd.arg("--public-only");
    }
    cmd.output().unwrap()
}
#[test]
fn canonical_research_package_init_writes_all_artifacts_without_network() {
    let tmp = Tmp::new();
    let o = run(&tmp, true, &[]);
    assert!(o.status.success(), "{:?}", o);
    let out = tmp.0.join("package");
    for file in [
        "README.md",
        "EXAMPLE_PUBLIC_RESEARCH.md",
        "queries.md",
        "entities.csv",
        "sources_manifest.json",
        "example_public_research.request-plan.v1.json",
        "example_public_research.request-plan-report.json",
        "example_public_research.legacy-http-batch.tl",
        "tallow_contract_validation_report.json",
        "request_plan_dry_run_report.json",
        "run_notes.md",
        "tallow_run_report.md",
        "request_plan_dry_run_artifacts/artifact_manifest.json",
    ] {
        assert!(out.join(file).is_file(), "missing {file}");
    }
    let manifest = read(&out.join("sources_manifest.json"));
    assert_eq!(manifest["schema_version"], "tallow.target_manifest.v2");
    assert_eq!(
        manifest["manifest_id"],
        "example_public_research_public_sources"
    );
    assert_eq!(
        manifest["policy"]["allowlist"]["domains"],
        serde_json::json!(["www.bing.com"])
    );
    let targets = manifest["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert!(targets
        .iter()
        .all(|t| t["method"] == "GET" && t["compliance"]["legal_basis"] == "public_data"));
    let plan = read(&out.join("example_public_research.request-plan.v1.json"));
    assert_eq!(plan["schema_version"], "tallow.request_plan.v1");
    assert_eq!(plan["request_count"], 2);
    assert_eq!(plan["legacy_http_batch"]["compatible"], true);
    assert_eq!(
        plan["source_manifest"]["path"],
        out.join("sources_manifest.json").to_string_lossy().as_ref()
    );
    let report = read(&out.join("request_plan_dry_run_report.json"));
    assert_eq!(report["passed"], true);
    assert_eq!(report["dry_run"], true);
    assert_eq!(report["summary"]["planned"], 2);
    assert_eq!(report["summary"]["executed"], 0);
    let doc = fs::read_to_string(out.join("README.md")).unwrap();
    for phrase in [
        "Canonical source-backed research package",
        "No login-gated scraping",
        "request_plan_dry_run_report.json",
    ] {
        assert!(doc.contains(phrase));
    }
}
#[test]
fn package_refuses_nonpublic_nonloopback_and_unsafe_destinations() {
    let tmp = Tmp::new();
    assert_eq!(run(&tmp, false, &[]).status.code(), Some(1));
    assert!(!tmp.0.join("package").exists());
    assert_eq!(
        run(&tmp, true, &["--mock-base-url", "https://example.com"])
            .status
            .code(),
        Some(1)
    );
    assert!(!tmp.0.join("package").exists());
    assert_eq!(
        run(&tmp, true, &["--search-host", "user@example.com"])
            .status
            .code(),
        Some(1)
    );
    assert!(!tmp.0.join("package").exists());
    fs::create_dir(tmp.0.join("package")).unwrap();
    fs::write(tmp.0.join("package/keep.txt"), "keep").unwrap();
    assert_eq!(run(&tmp, true, &[]).status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(tmp.0.join("package/keep.txt")).unwrap(),
        "keep"
    );
}
