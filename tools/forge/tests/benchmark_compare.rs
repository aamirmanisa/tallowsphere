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
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-benchmark-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn hash(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    c.current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    c.arg("benchmark-compare");
    for v in [
        "TALLOW_RUN_LIVE_BENCHMARKS",
        "TALLOW_LIVE_BENCHMARK_APPROVAL",
        "TALLOW_ENABLE_PAID_APIS",
        "FIRECRAWL_API_KEY",
        "FIRECRAWL_TOKEN",
        "FIRECRAWL_BASE_URL",
    ] {
        c.env_remove(v);
    }
    c
}
fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn write(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_vec_pretty(v).unwrap()).unwrap();
}
fn sign(dir: &Path) {
    let files: Vec<_> = ["config.json", "summary.json", "raw.jsonl"]
        .into_iter()
        .map(|name| {
            let p = dir.join(name);
            let b = fs::read(&p).unwrap();
            json!({"path":p,"size_bytes":b.len(),"sha256":hash(&b)})
        })
        .collect();
    write(
        &dir.join("artifact_manifest.json"),
        &json!({"schema_version":"tallow.artifact_manifest.v1","files":files}),
    );
}
fn run_fixture(dir: &Path, provider: &str, corpus: &str, mismatch: bool) {
    fs::create_dir(dir).unwrap();
    write(
        &dir.join("config.json"),
        &json!({"provider":provider,"mode":"local_fixture","protocol_version":"1.0-local-offline","manifest_version":"phase10-v1","corpus_id":corpus,"run_id":provider}),
    );
    write(
        &dir.join("summary.json"),
        &json!({"mode":"local_fixture","protocol_version":"1.0-local-offline"}),
    );
    let a = json!({"url":"fixture://a","target_id":"a","validation_passed":!mismatch,"error_class":if mismatch{"bad"}else{"none"},"fixture":{"expected_fields":{"x":1},"extracted_fields":{"x":if mismatch{2}else{1}},"category":"test"}});
    fs::write(dir.join("raw.jsonl"), format!("{a}\n")).unwrap();
    sign(dir);
}
fn setup(corpus: &str, mismatch: bool) -> Tmp {
    let tmp = Tmp::new();
    run_fixture(&tmp.0.join("t"), "tallow-local", "sample", false);
    run_fixture(&tmp.0.join("f"), "firecrawl-mock", corpus, mismatch);
    tmp
}
fn compare(t: &Tmp) -> Output {
    command()
        .arg("--tallow-run-dir")
        .arg(t.0.join("t"))
        .arg("--firecrawl-run-dir")
        .arg(t.0.join("f"))
        .arg("--output-dir")
        .arg(t.0.join("out"))
        .output()
        .unwrap()
}
fn check(o: Output, code: i32, contains: &str) {
    let s = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(o.status.code(), Some(code), "{s}");
    assert!(s.contains(contains), "{s}");
}
#[test]
fn help_and_live_env() {
    check(command().arg("--help").output().unwrap(), 0, "usage:");
    check(
        command()
            .env("TALLOW_ENABLE_PAID_APIS", "true")
            .env("FIRECRAWL_API_KEY", "secret-canary")
            .args(["--verify-manifest", "missing.json"])
            .output()
            .unwrap(),
        2,
        "TALLOW_ENABLE_PAID_APIS must be unset/false",
    );
}
#[test]
fn outputs_match_and_verify() {
    let t = setup("sample", false);
    check(compare(&t), 0, "performance_claim=not_claimed");
    let p = t.0.join("out");
    let v = read(&p.join("comparison.json"));
    assert_eq!(
        v["schema_version"],
        "tallow.phase10_firecrawl_comparison.v1"
    );
    assert_eq!(v["comparison_mode"], "offline_fixture");
    assert_eq!(v["firecrawl_mode"], "mock_fixture_projection");
    assert_eq!(v["status"], "PASS");
    assert_eq!(v["speed_cost_claim"], "not_claimed");
    for k in ["no_live_firecrawl", "no_paid_api", "no_performance_claim"] {
        assert_eq!(v["non_claims"][k], true);
    }
    assert!(fs::read_to_string(p.join("comparison.md"))
        .unwrap()
        .contains("Firecrawl service was not started"));
    assert!(fs::read_to_string(p.join("comparison.csv"))
        .unwrap()
        .contains("a,True,True,True,True,True"));
    let m = read(&p.join("artifact_manifest.json"));
    for x in m["files"].as_array().unwrap() {
        let b = fs::read(x["path"].as_str().unwrap()).unwrap();
        assert_eq!(x["size_bytes"], b.len());
        assert_eq!(x["sha256"], hash(&b));
    }
    check(
        command()
            .arg("--verify-manifest")
            .arg(p.join("artifact_manifest.json"))
            .output()
            .unwrap(),
        0,
        "artifact manifest verified",
    );
}
#[test]
fn differences_warn_without_performance_claim() {
    let t = setup("sample", true);
    check(compare(&t), 0, "performance_claim=not_claimed");
    let v = read(&t.0.join("out/comparison.json"));
    assert_eq!(v["status"], "WARN");
    for k in ["validation_parity", "field_parity", "error_class_parity"] {
        assert_eq!(v[k]["matching_targets"], 0);
        assert_eq!(v[k]["all_match"], false);
    }
}
#[test]
fn mismatch_refused() {
    let t = setup("another", false);
    check(compare(&t), 2, "corpus mismatch");
    assert!(!t.0.join("out").exists());
}
#[test]
fn unverified_or_tampered_files_refused() {
    let t = setup("sample", false);
    let dir = t.0.join("f");
    fs::write(dir.join("raw.jsonl"), "bad").unwrap();
    check(compare(&t), 2, "size mismatch");
    let mut m = read(&dir.join("artifact_manifest.json"));
    m["files"].as_array_mut().unwrap().pop();
    write(&dir.join("artifact_manifest.json"), &m);
    check(
        compare(&t),
        2,
        "required input file not covered by manifest",
    );
}
#[test]
fn non_fixture_or_duplicate_targets_refused() {
    let t = setup("sample", false);
    let d = t.0.join("f");
    fs::write(
        d.join("raw.jsonl"),
        "{\"url\":\"https://example.com\",\"target_id\":\"a\"}\n",
    )
    .unwrap();
    sign(&d);
    check(compare(&t), 2, "non-fixture URL");
    let line = "{\"url\":\"fixture://a\",\"target_id\":\"a\"}\n";
    fs::write(d.join("raw.jsonl"), line.repeat(2)).unwrap();
    sign(&d);
    check(compare(&t), 2, "duplicate target_id");
}

fn fixture_command() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    c.current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    c.arg("benchmark-fixture");
    for v in [
        "TALLOW_RUN_LIVE_BENCHMARKS",
        "TALLOW_LIVE_BENCHMARK_APPROVAL",
        "TALLOW_ENABLE_PAID_APIS",
        "FIRECRAWL_API_KEY",
        "FIRECRAWL_TOKEN",
        "FIRECRAWL_BASE_URL",
    ] {
        c.env_remove(v);
    }
    c
}
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/benchmarks/fixtures/phase10-local-corpus.json")
}
fn generate_native(c: &Path, dir: &Path, provider: &str) -> Output {
    fixture_command()
        .arg("--corpus")
        .arg(c)
        .args([
            "--provider",
            provider,
            "--run-id",
            "phase10-native-test",
            "--window-id",
            "A",
            "--concurrency-level",
            "1",
            "--output-dir",
        ])
        .arg(dir)
        .output()
        .unwrap()
}
#[test]
fn real_fixture_protocol_end_to_end() {
    let t = Tmp::new();
    check(
        fixture_command().arg("--help").output().unwrap(),
        0,
        "usage:",
    );
    for (provider, dir) in [
        ("tallow-local", t.0.join("t")),
        ("firecrawl-mock", t.0.join("f")),
    ] {
        check(
            generate_native(&corpus(), &dir, provider),
            0,
            "network_io=none",
        );
        for filename in [
            "config.json",
            "summary.json",
            "kpi.csv",
            "errors.csv",
            "raw.jsonl",
            "system-metrics.json",
            "command-log.txt",
            "artifact_manifest.json",
        ] {
            assert!(fs::metadata(dir.join(filename)).unwrap().len() > 0);
        }
        let s = read(&dir.join("summary.json"));
        assert_eq!(s["protocol_version"], "1.0-local-offline");
        assert_eq!(s["measurement_scope"], "local_fixture_only");
        assert_eq!(s["summary"]["targets_total"], 3);
        assert_eq!(s["summary"]["validation_failures"], 1);
        assert_eq!(s["non_claims"]["no_live_external_scraping"], true);
        assert_eq!(s["non_claims"]["no_performance_claim"], true);
        let rows: Vec<Value> = fs::read_to_string(dir.join("raw.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        for r in &rows {
            for k in [
                "run_id",
                "protocol_version",
                "manifest_version",
                "window_id",
                "timestamp_utc",
                "target_id",
                "url",
                "attempt",
                "status_code",
                "success",
                "duration_ms",
                "bytes_received",
                "error_class",
                "validation_passed",
                "worker_id",
                "concurrency_level",
            ] {
                assert!(r.get(k).is_some(), "{k}");
            }
            assert_eq!(r["protocol_version"], "1.0-local-offline");
            assert_eq!(r["manifest_version"], "phase10-local-fixture-v1");
            assert_eq!(r["window_id"], "A");
            assert_eq!(r["concurrency_level"], 1);
            assert!(r["url"].as_str().unwrap().starts_with("fixture://"));
            assert!(r["attempt"].as_u64().unwrap() <= 3);
            assert!(matches!(
                r["error_class"].as_str(),
                Some("none" | "validation")
            ));
            for k in ["extracted_fields", "expected_fields"] {
                assert!(r["fixture"][k].is_object());
            }
        }
        assert_eq!(
            rows.iter()
                .filter(|r| r["validation_passed"] == true)
                .count(),
            2
        );
        assert_eq!(
            rows.iter()
                .filter(|r| r["error_class"] == "validation")
                .count(),
            1
        );
        check(
            command()
                .arg("--verify-manifest")
                .arg(dir.join("artifact_manifest.json"))
                .output()
                .unwrap(),
            0,
            "artifact manifest verified",
        );
        let config = read(&dir.join("config.json"));
        assert_eq!(config["environment_lock"]["implementation"], "rust");
        assert!(config["environment_lock"]["python_version"].is_null());
    }
    check(compare(&t), 0, "performance_claim=not_claimed");
    check(
        command()
            .arg("--verify-manifest")
            .arg(t.0.join("out/artifact_manifest.json"))
            .output()
            .unwrap(),
        0,
        "artifact manifest verified",
    );
}
#[test]
fn generator_refuses_live_urls_and_env() {
    let t = Tmp::new();
    let out = t.0.join("out");
    let p = t.0.join("bad.json");
    let mut data = read(&corpus());
    data["targets"][0]["url"] = json!("https://example.invalid/live");
    write(&p, &data);
    check(
        generate_native(&p, &out, "tallow-local"),
        2,
        "non-fixture URL refused",
    );
    assert!(!out.exists());
    let o = fixture_command()
        .env("TALLOW_RUN_LIVE_BENCHMARKS", "1")
        .env("FIRECRAWL_API_KEY", "present-for-fail-closed-test")
        .args([
            "--provider",
            "tallow-local",
            "--run-id",
            "blocked",
            "--output-dir",
        ])
        .arg(&out)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("FIRECRAWL_API_KEY must be unset/false"));
    assert!(!err.contains("present-for-fail-closed-test"));
    check(o, 2, "TALLOW_RUN_LIVE_BENCHMARKS must be unset/false");
    assert!(!out.exists());
}
#[test]
fn real_generator_corpus_mismatch() {
    let t = Tmp::new();
    check(
        generate_native(&corpus(), &t.0.join("t"), "tallow-local"),
        0,
        "network_io=none",
    );
    let p = t.0.join("different.json");
    let mut data = read(&corpus());
    data["corpus_id"] = json!("different-corpus");
    write(&p, &data);
    check(
        generate_native(&p, &t.0.join("f"), "firecrawl-mock"),
        0,
        "network_io=none",
    );
    check(compare(&t), 2, "corpus mismatch");
}
