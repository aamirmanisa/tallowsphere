use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut bytes = [0; 16];
        getrandom::getrandom(&mut bytes).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-queue-{:032x}", u128::from_ne_bytes(bytes)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn plan(&self, requests: Value) {
        fs::write(self.0.join("plan.json"),serde_json::to_vec_pretty(&json!({"schema_version":"tallow.request_plan.v1","manifest_id":"test","request_count":requests.as_array().unwrap().len(),"requests":requests})).unwrap()).unwrap();
    }
    fn run(&self, extra: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
            .current_dir(root())
            .args(["queue-scheduler", "--plan"])
            .arg(self.0.join("plan.json"))
            .arg("--output-dir")
            .arg(self.0.join("out"))
            .args(extra)
            .output()
            .unwrap()
    }
    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.0.join("out").join(name)).unwrap()).unwrap()
    }
    fn bytes(&self, name: &str) -> String {
        fs::read_to_string(self.0.join("out").join(name)).unwrap()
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
fn code(o: Output, n: i32) {
    assert_eq!(
        o.status.code(),
        Some(n),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}
fn hashes(t: &Tmp) {
    let m = t.read("artifact_manifest.json");
    assert_eq!(m["schema_version"], "tallow.artifact_manifest.v1");
    assert!(m["files"].as_array().unwrap().len() >= 3);
    for item in m["files"].as_array().unwrap() {
        let data = fs::read(root().join(item["path"].as_str().unwrap())).unwrap();
        assert_eq!(item["size_bytes"], data.len());
        assert_eq!(item["sha256"], format!("{:x}", Sha256::digest(&data)));
    }
}
struct Server {
    base: String,
    requests: Arc<Mutex<Vec<String>>>,
    quit: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new() -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let base = format!("http://{}", socket.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(vec![]));
        let r = Arc::clone(&requests);
        let quit = Arc::new(AtomicBool::new(false));
        let q = Arc::clone(&quit);
        let handle = thread::spawn(move || {
            while !q.load(Ordering::Relaxed) {
                let (mut s, _) = match socket.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut b = vec![];
                let mut buf = [0; 2048];
                let header_end = loop {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break b.len();
                    }
                    b.extend_from_slice(&buf[..n]);
                    if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let header = String::from_utf8_lossy(&b[..header_end]);
                let first = header.lines().next().unwrap_or("").to_owned();
                let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                let len = header
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                while b.len() < header_end + len {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    b.extend_from_slice(&buf[..n]);
                }
                let mut log = r.lock().unwrap();
                let prior = log
                    .iter()
                    .filter(|v: &&String| v.contains(&format!(" {path} ")))
                    .count();
                log.push(String::from_utf8_lossy(&b).into_owned());
                let status = if path.starts_with("/always500") || (path == "/retry" && prior == 0) {
                    "500 Internal Server Error"
                } else if path == "/throttle" && prior == 0 {
                    "429 Too Many Requests"
                } else if path == "/redirect" {
                    "302 Found"
                } else {
                    "200 OK"
                };
                let body = "redacted-response-canary";
                let response=format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nLocation: /forbidden\r\n\r\n{body}",body.len());
                let _ = s.write_all(response.as_bytes());
            }
        });
        Self {
            base,
            requests,
            quit,
            thread: Some(handle),
        }
    }
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.quit.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}
#[test]
fn help() {
    let out = Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
        .args(["queue-scheduler", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8(out.stdout).unwrap();
    assert!(s.contains("--plan") && s.contains("--network-scope"));
}
#[test]
fn dry_run() {
    let t = Tmp::new();
    t.plan(json!([{"url":"http://127.0.0.1:9/status"},{"url":"http://127.0.0.1:9/graphql","method":"POST"}]));
    code(t.run(&["--dry-run"]), 0);
    let s = t.read("queue_state.json");
    let r = t.read("queue_run_report.json");
    assert_eq!(s["schema_version"], "tallow.queue.scheduler_state.v1");
    assert_eq!(r["schema_version"], "tallow.queue.scheduler_run_report.v1");
    assert_eq!(s["status"], "planned");
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["summary"]["planned"], 2);
    assert_eq!(r["summary"]["executed"], 0);
    assert!(s["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|j| j["status"] == "planned"));
    hashes(&t);
}
#[test]
fn local_execution() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/status?x=1")},{"url":s.url("/graphql"),"method":"POST","body":{"kind":"json","value":{"query":"query Products","variables":{"limit":2}},"content_type":"application/json"},"graphql":{"variables":{"limit":2}}},{"url":s.url("/retry"),"retry":{"max_attempts":2,"retry_on_error_kinds":["http_5xx"]}}]));
    code(t.run(&[]), 0);
    assert_eq!(s.count(), 4);
    assert!(s
        .requests
        .lock()
        .unwrap()
        .iter()
        .any(|r| r.contains("POST /graphql") && r.contains("\"limit\": 2")));
    let r = t.read("queue_run_report.json");
    assert_eq!(r["summary"]["completed"], 3);
    assert_eq!(r["summary"]["attempts"], 4);
    assert_eq!(r["summary"]["dead_letter"], 0);
    assert_eq!(r["budgets"]["domains"]["127.0.0.1"]["successes"], 3);
    assert_eq!(r["budgets"]["domains"]["127.0.0.1"]["failures"], 1);
    hashes(&t);
}
#[test]
fn external_refused() {
    let t = Tmp::new();
    t.plan(json!([{"url":"https://example.com/status"}]));
    code(t.run(&[]), 2);
    assert!(t
        .bytes("queue_run_report.json")
        .contains("external_network_disabled"));
    assert_eq!(t.read("queue_run_report.json")["summary"]["executed"], 0);
}
#[test]
fn blocked_and_redacted() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/auth"),"auth_ref":"vault://secret-canary"},{"url":s.url("/browser"),"browser_fallback":{"mode":"reasoned"}},{"url":s.url("/har"),"artifact_policy":{"har":"always"}},{"url":s.url("/secret?k=secret-canary"),"headers":{"Authorization":"Bearer secret-canary"},"body":{"value":{"token":"secret-canary"}},"graphql":{"variables":{"secret":"secret-canary"}}}]));
    code(t.run(&[]), 2);
    assert_eq!(s.count(), 0);
    for file in [
        "queue_run_report.json",
        "queue_state.json",
        "blocked_targets.jsonl",
        "request_plan.v1.json",
    ] {
        assert!(!t.bytes(file).contains("secret-canary"), "{file}");
    }
    let r = t.bytes("queue_run_report.json");
    for reason in [
        "unsupported_auth_ref",
        "unsupported_browser_fallback",
        "unsupported_har_capture",
        "sensitive_header",
    ] {
        assert!(r.contains(reason));
    }
}
#[test]
fn resume() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/one")},{"url":s.url("/two")}]));
    code(t.run(&["--stop-after", "1"]), 3);
    assert_eq!(s.count(), 1);
    code(t.run(&["--resume"]), 0);
    assert_eq!(s.count(), 2);
    assert!(t.bytes("queue_state.json").contains("resume_loaded"));
    t.plan(json!([{"url":s.url("/mutated")} ]));
    let o = t.run(&["--resume"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("plan hash mismatch"));
    code(o, 2);
    assert_eq!(t.read("queue_state.json")["plan"]["request_count"], 2);
}
#[test]
fn retry_exhausted() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/always500"),"target_id":"always500","retry":{"max_attempts":2,"retry_on_error_kinds":["http_5xx"]}}]));
    code(t.run(&[]), 1);
    assert_eq!(s.count(), 2);
    assert_eq!(t.read("queue_run_report.json")["summary"]["dead_letter"], 1);
    let d = t.bytes("dead_letter.jsonl");
    assert!(d.contains("retry_exhausted") && d.contains("always500"));
}
#[test]
fn redirects_and_mock_scope() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":"https://example.com/redirect"}]));
    code(t.run(&["--mock-base-url", &s.base]), 1);
    assert_eq!(s.count(), 1);
    assert!(t.bytes("dead_letter.jsonl").contains("redirect_blocked"));
    let t = Tmp::new();
    t.plan(json!([{"url":"https://example.com/status"}]));
    code(t.run(&["--mock-base-url", "https://example.com"]), 2);
    code(
        t.run(&["--mock-base-url", &s.base, "--network-scope", "live"]),
        2,
    );
    assert_eq!(s.count(), 1);
}
#[test]
fn resume_policy_and_identity() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/one")},{"url":s.url("/two")}]));
    code(t.run(&["--stop-after", "1"]), 3);
    code(t.run(&["--resume", "--simulate"]), 2);
    assert_eq!(s.count(), 1);
    let mut state = t.read("queue_state.json");
    state["jobs"][1]["job_id"] = json!("../../elsewhere");
    fs::write(
        t.0.join("out/queue_state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    code(t.run(&["--resume"]), 2);
    assert_eq!(s.count(), 1);
}
#[test]
fn throttle_and_simulation() {
    let t = Tmp::new();
    let s = Server::new();
    t.plan(json!([{"url":s.url("/throttle")} ]));
    code(t.run(&[]), 0);
    let r = t.read("queue_run_report.json");
    assert_eq!(r["budgets"]["domains"]["127.0.0.1"]["throttles"], 1);
    assert_eq!(s.count(), 2);
    let t = Tmp::new();
    t.plan(json!([{"url":"http://127.0.0.1:9/retry"},{"url":"http://127.0.0.1:9/always500"}]));
    code(t.run(&["--simulate"]), 1);
    assert_eq!(t.read("queue_run_report.json")["summary"]["attempts"], 4);
}
#[cfg(unix)]
#[test]
fn reject_symlink() {
    let t = Tmp::new();
    t.plan(json!([{"url":"http://127.0.0.1:9/status"}]));
    std::os::unix::fs::symlink(t.0.join("plan.json"), t.0.join("out")).unwrap();
    code(t.run(&["--simulate"]), 2);
    assert!(t.0.join("plan.json").is_file());
}
#[test]
fn locks_are_exclusive_and_released_without_unlinking() {
    let t = Tmp::new();
    t.plan(json!([{"url":"http://127.0.0.1:9/status"}]));
    fs::create_dir(t.0.join("out")).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(t.0.join("out/.queue.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    code(t.run(&["--simulate"]), 2);
    assert!(!t.0.join("out/queue_state.json").exists());
    drop(lock);
    code(t.run(&["--simulate"]), 0);
    assert!(t.0.join("out/.queue.lock").exists());
    code(t.run(&["--resume", "--simulate"]), 0);
}
