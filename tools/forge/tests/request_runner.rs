use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut b = [0u8; 16];
        getrandom::getrandom(&mut b).unwrap();
        let p =
            std::env::temp_dir().join(format!("request-runner-{:032x}", u128::from_ne_bytes(b)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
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
fn write(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_vec(v).unwrap()).unwrap()
}
fn legal() -> Value {
    json!({"source_authority":"public_web","purpose":"test","legal_basis":"public_data","pii_policy":"no_pii_expected","retention_days":7,"robots_mode":"strict"})
}
fn req(url: &str) -> Value {
    json!({"target_id":"one","url":url,"method":"GET","headers":{},"compliance":legal()})
}
fn plan(reqs: Vec<Value>) -> Value {
    json!({"schema_version":"tallow.request_plan.v1","manifest_id":"test","request_count":reqs.len(),"requests":reqs})
}
fn run(t: &Temp, p: Value, flags: &[&str]) -> (i32, Value) {
    write(&t.0.join("plan.json"), &p);
    let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
        .current_dir(root())
        .arg("request-runner")
        .arg("--plan")
        .arg(t.0.join("plan.json"))
        .arg("--report-path")
        .arg(t.0.join("report.json"))
        .arg("--output-dir")
        .arg(t.0.join("run"))
        .args(flags)
        .output()
        .unwrap();
    let code = out.status.code().unwrap();
    assert!(
        t.0.join("report.json").is_file(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (code, read(&t.0.join("report.json")))
}
fn serve(replies: Vec<(u16, String)>) -> (String, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let h = thread::spawn(move || {
        let mut all = vec![];
        for (status, body) in replies {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut buf = vec![];
            let mut chunk = [0; 8192];
            loop {
                let n = stream.read(&mut chunk).unwrap_or(0);
                buf.extend_from_slice(&chunk[..n]);
                if n == 0 {
                    break;
                }
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&buf[..end]);
                    let len = header
                        .lines()
                        .find_map(|s| {
                            s.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|s| s.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            all.push(String::from_utf8_lossy(&buf).into());
            let extra = if status == 302 {
                "Location: http://example.com/\r\n"
            } else {
                ""
            };
            write!(stream,"HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n{extra}\r\n{body}",body.len()).unwrap();
        }
        all
    });
    (url, h)
}
#[test]
fn dry_run_contract_no_network() {
    let t = Temp::new();
    let (c, r) = run(&t, plan(vec![req("http://127.0.0.1:9/")]), &["--dry-run"]);
    assert_eq!(c, 0);
    assert_eq!(r["requests"][0]["status"], "planned");
    assert_eq!(r["summary"]["executed"], 0);
    assert_eq!(r["execution_core"]["role"], "rust_native_runner");
    assert_eq!(r["execution_core"]["max_response_bytes_default"], 1048576);
}
#[test]
fn external_and_live_fail_closed() {
    for (url, flags, code) in [
        ("https://example.com", vec![], "external_network_disabled"),
        (
            "http://localhost:9",
            vec!["--network-scope", "live"],
            "live_execution_disabled",
        ),
        (
            "http://localhost:9",
            vec!["--network-scope", "live-preflight"],
            "compliance_gate_report_required",
        ),
    ] {
        let t = Temp::new();
        let (c, r) = run(&t, plan(vec![req(url)]), &flags);
        assert_eq!(c, 2);
        assert_eq!(r["unsupported"][0]["code"], code);
        assert_eq!(r["summary"]["executed"], 0);
    }
}
#[test]
fn sensitive_inputs_redacted() {
    let t = Temp::new();
    let mut q = req("http://127.0.0.1:9/?token=URL_SECRET");
    q["headers"] = json!({"X-Test":"Bearer SUPER_SECRET","X-Api-Key":"API_SECRET"});
    q["auth_ref"] = json!("vault://aws-sm/SECRET_REF");
    let (c, r) = run(&t, plan(vec![q]), &[]);
    assert_eq!(c, 2);
    assert_eq!(r["summary"]["executed"], 0);
    for p in [
        "report.json",
        "run/requests.jsonl",
        "run/request_plan.v1.json",
        "run/vault_resolution_report.json",
    ] {
        let s = fs::read_to_string(t.0.join(p)).unwrap();
        for secret in ["URL_SECRET", "SUPER_SECRET", "API_SECRET", "SECRET_REF"] {
            assert!(!s.contains(secret), "{p} leaked {secret}");
        }
    }
}
#[test]
fn browser_and_mixed_graphql_refused() {
    let t = Temp::new();
    let mut q = req("http://127.0.0.1:9");
    q["method"] = json!("POST");
    q["body"] = json!({"kind":"json","value":{"query":"query Q { x } mutation M { y }"}});
    q["graphql"] = json!({"operation_type":"query"});
    q["browser_fallback"] = json!({"mode":"reasoned"});
    q["artifact_policy"] = json!({"har":"always"});
    let (c, r) = run(&t, plan(vec![q]), &[]);
    assert_eq!(c, 2);
    for code in [
        "unsupported_graphql",
        "live_browser_fallback_not_enabled",
        "browser_artifact_capture_not_enabled",
    ] {
        assert!(r["unsupported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["code"] == code));
    }
}
#[test]
fn retry_artifact_and_graphql() {
    let t = Temp::new();
    let (url, h) = serve(vec![
        (503, "{}".into()),
        (
            200,
            r#"{"query":"query Products { x }","name":"safe"}"#.into(),
        ),
    ]);
    let mut q = req(&url);
    q["method"] = json!("POST");
    q["body"] = json!({"kind":"json","value":{"query":"query Products { x }"}});
    q["graphql"] = json!({"operation_type":"query","operation_name":"Products"});
    q["retry"] = json!({"max_attempts":2,"retry_on_error_kinds":["http_5xx"],"backoff_ms":[1]});
    q["artifact_policy"] = json!({"capture_body":"redacted"});
    let (c, r) = run(&t, plan(vec![q]), &[]);
    assert_eq!(c, 0);
    assert_eq!(r["summary"]["attempts"], 2);
    assert_eq!(h.join().unwrap().len(), 2);
    let p = r["requests"][0]["artifacts"]["response_body"]
        .as_str()
        .unwrap();
    let text = fs::read_to_string(t.0.join("run").join(p)).unwrap();
    assert!(!text.contains("query Products"));
    assert!(text.contains("<redacted:sha256:"));
    assert!(t.0.join("run/artifact_manifest.json").is_file());
}
#[test]
fn no_redirect_and_body_limit() {
    for (status, body, flags, kind) in [
        (302, "{}".to_owned(), vec![], "robots_policy"),
        (
            200,
            "123456".to_owned(),
            vec!["--max-response-bytes", "3"],
            "body_too_large",
        ),
        (401, "{}".to_owned(), vec![], "auth"),
        (403, "{}".to_owned(), vec![], "auth"),
    ] {
        let t = Temp::new();
        let (url, h) = serve(vec![(status, body)]);
        let (c, r) = run(&t, plan(vec![req(&url)]), &flags);
        assert_eq!(c, 3);
        assert_eq!(r["requests"][0]["error_kind"], kind);
        h.join().unwrap();
    }
}
#[test]
fn policy_denylist_and_missing_manifest() {
    let t = Temp::new();
    let url = "http://127.0.0.1:9/status";
    let src = t.0.join("source.json");
    let m = json!({"targets":[],"policy":{"allowlist":{"domains":["127.0.0.1"]},"denylist":{"url_patterns":["*/status"]},"robots":{"mode":"strict"},"rate_limits":{"per_domain":{"127.0.0.1":{"requests_per_minute":10,"concurrent":1}}}}});
    write(&src, &m);
    let mut p = plan(vec![req(url)]);
    p["source_manifest"] =
        json!({"path":src,"sha256":format!("{:x}",Sha256::digest(fs::read(&src).unwrap()))});
    let (c, r) = run(&t, p, &[]);
    assert_eq!(c, 2);
    assert_eq!(r["unsupported"][0]["code"], "policy_denylist");
    let t = Temp::new();
    let mut p = plan(vec![req(url), req(url)]);
    p["source_manifest"] = json!({"path":t.0.join("missing.json")});
    let (c, r) = run(&t, p, &[]);
    assert_eq!(c, 2);
    assert_eq!(r["summary"]["blocked"], 2);
    assert_eq!(r["unsupported"][0]["code"], "source_manifest_missing");
}
#[test]
fn extraction_rows_and_quarantine() {
    for (name, expected) in [
        (json!("Local Mock Granola"), "accepted"),
        (Value::Null, "quarantined"),
    ] {
        let t = Temp::new();
        let payload = json!({"products":[{"name":name,"price":"$4.99","rating":"4.5","url":"https://example.com"}]});
        let (url, h) = serve(vec![(200, payload.to_string())]);
        let mut q = req(&url);
        q["extraction_schema_ref"] =
            json!("schemas/tallow/examples/product-listing.extraction.schema.json");
        let (c, r) = run(&t, plan(vec![q]), &[]);
        assert_eq!(c, 0);
        h.join().unwrap();
        assert_eq!(r["summary"]["extraction_rows"], 1);
        let rows = fs::read_to_string(t.0.join("run/extraction/rows.jsonl")).unwrap();
        let row: Value = serde_json::from_str(rows.trim()).unwrap();
        assert_eq!(row["status"], expected);
    }
}

#[test]
fn live_preflight_requires_manifest_binding_and_legal_proof() {
    for invalid in [false, true] {
        let t = Temp::new();
        let url = "http://127.0.0.1:9/status";
        let src = t.0.join("source.json");
        write(
            &src,
            &json!({"targets":[{"id":"one","url":url,"compliance":legal()}],"policy":{"allowlist":{"domains":["127.0.0.1"]},"denylist":{},"robots":{"mode":"strict"},"rate_limits":{"per_domain":{"127.0.0.1":{"requests_per_minute":60,"concurrent":1}}}}}),
        );
        let sha = format!("{:x}", Sha256::digest(fs::read(&src).unwrap()));
        let mut p = plan(vec![req(url)]);
        p["source_manifest"] = json!({"path":src,"sha256":sha});
        let mut lt = legal();
        lt["target_id"] = json!("one");
        let gate = t.0.join("gate.json");
        write(
            &gate,
            &json!({"schema_version":"tallow.compliance_gate_report.v1","passed":true,"target_manifest":{"sha256":if invalid{"invalid"}else{&sha}},"production_gate":{"legal_metadata_status":"complete","redaction_status":"passed","retention_status":"dry_run_only","network_io_performed":false,"destructive_retention_performed":false,"accepted_for_live_preflight":true},"legal":{"targets":[lt]},"vault":{"real_vault_contacted":false,"secret_material_serialized":false},"redaction":{"raw_values_emitted":false},"retention":{"destructive_action_performed":false}}),
        );
        let (c, r) = run(
            &t,
            p,
            &[
                "--network-scope",
                "live-preflight",
                "--compliance-gate-report",
                gate.to_str().unwrap(),
            ],
        );
        assert_eq!(c, if invalid { 2 } else { 0 });
        assert_eq!(r["summary"]["executed"], 0);
        if invalid {
            assert_eq!(
                r["unsupported"][0]["field"],
                "compliance_gate_report.target_manifest.sha256"
            );
        } else {
            assert_eq!(r["requests"][0]["status"], "policy_preflight_passed");
        }
    }
}
#[test]
fn refuses_reused_report_or_artifact_dir() {
    let t = Temp::new();
    let p = plan(vec![req("http://127.0.0.1:9")]);
    let (c, _) = run(&t, p, &["--dry-run"]);
    assert_eq!(c, 0);
    let before = fs::read(t.0.join("report.json")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
        .current_dir(root())
        .arg("request-runner")
        .arg("--plan")
        .arg(t.0.join("plan.json"))
        .arg("--report-path")
        .arg(t.0.join("report.json"))
        .arg("--output-dir")
        .arg(t.0.join("run"))
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(t.0.join("report.json")).unwrap(), before);
}

#[test]
fn conventional_embedded_report_is_allowed_but_reserved_artifact_paths_are_rejected() {
    for (filename, expected) in [
        ("execution_report.json", 0),
        ("artifact_manifest.json", 1),
        ("request_plan.v1.json", 1),
    ] {
        let t = Temp::new();
        write(
            &t.0.join("plan.json"),
            &plan(vec![req("http://127.0.0.1:9")]),
        );
        let dir = t.0.join("run");
        let report = dir.join(filename);
        let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
            .current_dir(root())
            .arg("request-runner")
            .arg("--plan")
            .arg(t.0.join("plan.json"))
            .arg("--report-path")
            .arg(&report)
            .arg("--output-dir")
            .arg(&dir)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        if expected == 0 {
            assert!(report.is_file());
            let m = read(&dir.join("artifact_manifest.json"));
            assert_eq!(
                m["files"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|x| x["path"]
                        .as_str()
                        .unwrap_or("")
                        .ends_with("execution_report.json"))
                    .count(),
                1
            );
        } else {
            assert!(!dir.exists());
        }
    }
}
