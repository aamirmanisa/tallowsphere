mod support;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use support::*;
const SHORT: Duration = Duration::from_secs(10);
fn plan(example: &str, code: i32) -> (Temp, Value) {
    let t = Temp::new(example);
    let mock = Mock::start();
    let out = t.0.join("artifacts");
    let report = out.join("execution_report.json");
    assert_code(
        bounded(
            forge()
                .args(["request-runner", "--plan"])
                .arg(
                    root()
                        .join("examples")
                        .join(example)
                        .join("request-plan.v1.json"),
                )
                .arg("--report-path")
                .arg(&report)
                .arg("--output-dir")
                .arg(&out)
                .args(["--mock-base-url", &mock.base, "--timeout-seconds", "5"]),
            SHORT,
        ),
        code,
    );
    let data = read(&report);
    (t, data)
}
#[test]
fn get_only_loopback() {
    let (_, r) = plan("request_plan_get_only", 0);
    assert_eq!(r["passed"], true);
    for key in ["planned", "executed", "succeeded"] {
        assert_eq!(r["summary"][key], 2);
    }
    for key in ["live_external_scraping", "vault_secret_resolution"] {
        assert_eq!(r["non_claims"][key], false);
    }
}
#[test]
fn graphql_post_loopback() {
    let (_, r) = plan("request_plan_post_graphql", 0);
    assert_eq!(r["passed"], true);
    for key in ["planned", "executed", "succeeded"] {
        assert_eq!(r["summary"][key], 1);
    }
    assert_eq!(r["requests"][0]["method"], "POST");
    assert_eq!(r["requests"][0]["is_graphql"], true);
    assert_eq!(r["requests"][0]["graphql"]["operation_name"], "Products");
}
#[test]
fn html_extraction_rows() {
    let (t, r) = plan("extraction_schema_html", 0);
    assert_eq!(r["passed"], true);
    assert_eq!(r["summary"]["extraction_rows"], 2);
    assert_eq!(r["summary"]["extraction_quarantined"], 0);
    let rows = fs::read_to_string(t.0.join("artifacts/extraction/rows.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap()["fields"]["name"]["value"].clone())
        .collect::<Vec<_>>();
    assert_eq!(rows, ["Local Mock Granola", "Fixture Coffee"]);
}
#[test]
fn browser_fallback_fails_closed() {
    let (_, r) = plan("browser_fallback_manual_gate", 2);
    assert_eq!(r["passed"], false);
    assert_eq!(r["summary"]["executed"], 0);
    assert_eq!(r["summary"]["blocked"], 1);
    assert_eq!(r["summary"]["unsupported"], 1);
    assert_eq!(
        r["unsupported"][0]["code"],
        "live_browser_fallback_not_enabled"
    );
    assert_eq!(r["non_claims"]["browser_execution"], false);
}
#[test]
fn example_readmes_document_commands_outputs_and_boundaries() {
    for name in [
        "public_source_get_batch.README.md",
        "request_plan_get_only/README.md",
        "request_plan_post_graphql/README.md",
        "extraction_schema_html/README.md",
        "browser_fallback_manual_gate/README.md",
    ] {
        let s = fs::read_to_string(root().join("examples").join(name)).unwrap();
        for heading in ["## Command", "## Expected output", "## Non-claims"] {
            assert!(s.contains(heading), "{name}: {heading}");
        }
    }
}
fn resolve_engine(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let p = explicit.unwrap_or_else(|| {
        root()
            .join("target/debug")
            .join(format!("tallow{}", std::env::consts::EXE_SUFFIX))
    });
    if !p.is_file() {
        return Err(format!(
            "TALLOW_BIN is set to or defaults to missing binary: {}",
            p.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&p)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o111
            == 0
        {
            return Err(format!("TALLOW_BIN is not executable: {}", p.display()));
        }
    }
    Ok(p)
}
fn engine() -> PathBuf {
    resolve_engine(std::env::var_os("TALLOW_BIN").map(PathBuf::from)).unwrap()
}
fn engine_cmd(bin: &Path, verb: &str, file: &Path) -> String {
    assert_code(
        bounded(
            Command::new(bin)
                .current_dir(root())
                .env("NO_PROXY", "127.0.0.1,localhost")
                .env("TALLOW_ALLOW_DIRECT", "1")
                .arg(verb)
                .arg(file),
            Duration::from_secs(120),
        ),
        0,
    )
}
#[test]
fn misset_tallow_bin_is_error_not_skip() {
    let t = Temp::new("missing-engine");
    assert!(resolve_engine(Some(t.0.join("not-there")))
        .unwrap_err()
        .contains("TALLOW_BIN"));
}
#[test]
#[ignore = "requires built engine; CI runs explicitly after building it"]
fn public_source_get_batch_typechecks() {
    let s = engine_cmd(
        &engine(),
        "check",
        &root().join("examples/public_source_get_batch.tl"),
    );
    assert!(s.contains("check passed"), "{s}");
    assert!(s.contains("1 warning"), "{s}"); // W0130 is the intentional G21 effect advisory.
}
struct Recorder {
    base: String,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Recorder {
    fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        l.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(vec![]));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, q) = (seen.clone(), stop.clone());
        let worker = thread::spawn(move || {
            while !q.load(Ordering::Relaxed) {
                if let Ok((mut socket, _)) = l.accept() {
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut r = BufReader::new(&socket);
                    let mut line = String::new();
                    if r.read_line(&mut line).is_err() {
                        continue;
                    }
                    let mut words = line.split_whitespace();
                    if words.next() != Some("GET") {
                        continue;
                    }
                    let Some(path) = words.next() else {
                        continue;
                    };
                    let path = path.to_owned();
                    loop {
                        let mut header = String::new();
                        if r.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                            break;
                        }
                    }
                    s.lock().unwrap().push(path.clone());
                    let body = serde_json::json!({"ok":true,"path":path}).to_string();
                    let _=write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body);
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Self {
            base,
            seen,
            stop,
            worker: Some(worker),
        }
    }
    fn counts(&self, n: usize) {
        let seen = self.seen.lock().unwrap();
        assert_eq!(seen.len(), 2 * n, "{seen:?}");
        for p in ["/alpha", "/beta"] {
            assert_eq!(
                seen.iter().filter(|x| x.as_str() == p).count(),
                n,
                "{seen:?}"
            );
        }
    }
}
impl Drop for Recorder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}
#[test]
#[ignore = "requires built engine and linker; CI runs explicitly after building it"]
fn generated_package_validates_builds_and_runs() {
    let t = Temp::new("generated");
    let server = Recorder::start();
    let bin = engine();
    let manifest = t.0.join("manifest.json");
    let contract = t.0.join("contract.json");
    let plan = t.0.join("plan.json");
    let report = t.0.join("build.json");
    let tl = t.0.join("legacy.tl");
    let run_report = t.0.join("run.json");
    let artifacts = t.0.join("artifacts");
    let mut m = read(&root().join("tests/fixtures/public_source_manifest_minimal.json"));
    let targets = m["targets"].as_array_mut().unwrap();
    assert_eq!(targets.len(), 2);
    for (target, suffix) in targets.iter_mut().zip(["alpha", "beta"]) {
        target["url"] = format!("{}/{suffix}", server.base).into();
    }
    write(&manifest, &m);
    assert_code(
        bounded(
            forge()
                .args(["validate-contracts", "--target-manifest"])
                .arg(&manifest)
                .arg("--report-path")
                .arg(&contract),
            SHORT,
        ),
        0,
    );
    assert_eq!(read(&contract)["passed"], true);
    assert_code(
        bounded(
            forge()
                .args(["build-request-plan", "--manifest"])
                .arg(&manifest)
                .arg("--output")
                .arg(&plan)
                .arg("--report-path")
                .arg(&report)
                .arg("--legacy-tl-output")
                .arg(&tl),
            SHORT,
        ),
        0,
    );
    let p = read(&plan);
    assert_eq!(p["schema_version"], "tallow.request_plan.v1");
    assert_eq!(p["request_count"], 2);
    assert_eq!(p["legacy_http_batch"]["compatible"], true);
    let r = read(&report);
    assert_eq!(r["passed"], true);
    assert_eq!(r["legacy_tl"]["emitted"], true);
    let s = fs::read_to_string(&tl).unwrap();
    assert!(s.find("import tallow.http").unwrap() < s.find("@legal").unwrap());
    assert!(s.contains("http.batch(target_urls"));
    assert_code(
        bounded(
            forge()
                .args(["request-runner", "--plan"])
                .arg(&plan)
                .arg("--report-path")
                .arg(&run_report)
                .arg("--output-dir")
                .arg(&artifacts),
            SHORT,
        ),
        0,
    );
    let r = read(&run_report);
    assert_eq!(r["passed"], true);
    for k in ["executed", "succeeded"] {
        assert_eq!(r["summary"][k], 2);
    }
    let a = read(&artifacts.join("artifact_manifest.json"));
    assert_eq!(a["schema_version"], "tallow.artifact_manifest.v1");
    let files = a["files"].as_array().unwrap();
    assert!(!files.is_empty());
    for f in files {
        if f["exists"] == true {
            let path = artifacts.join(f["path"].as_str().unwrap());
            assert!(path.is_file());
            if let Some(hash) = f["sha256"].as_str() {
                assert_eq!(
                    format!("{:x}", Sha256::digest(fs::read(path).unwrap())),
                    hash
                );
            }
        }
    }
    server.counts(1);
    let s = engine_cmd(&bin, "check", &tl);
    assert!(s.contains("check passed") && s.contains("1 warning"), "{s}");
    let s = engine_cmd(&bin, "run", &tl);
    assert!(s.contains("legacy transport request count=2"), "{s}");
    server.counts(2);
    let s = engine_cmd(&bin, "build", &tl);
    assert!(s.contains("built:"), "{s}");
    assert!(tl.with_extension(std::env::consts::EXE_EXTENSION).is_file());
    server.counts(2);
}
