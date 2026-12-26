//! Conformance suite, Rust runner.
//!
//! Replaces `conformance/run.py`. The suite's rule is unchanged: every case is a
//! `.tl` program plus a `.json` expectation, and a case passes only when BOTH
//! planes (interpreter and native) agree with the expectation. A plane that
//! silently diverges fails the suite instead of shipping.
//!
//!     cargo test --test conformance_runner
//!     TALLOW_BIN=target/debug/tallow cargo test --test conformance_runner
//!     TALLOW_REFRESH=1 cargo test --test conformance_runner -- --ignored
//!
//! The binary under test is `$TALLOW_BIN` when set, else `target/debug/tallow`
//! relative to the workspace root. There is deliberately no PATH fallback: a
//! `tallow` picked up from PATH is a different compiler than the one this tree
//! built, and proving the packaged binary (the suite's stated purpose) against
//! the wrong compiler proves nothing.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// One disagreement between an expectation and what a plane produced.
#[derive(Debug)]
struct Failure {
    case: String,
    plane: &'static str,
    why: String,
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

fn cases_dir() -> PathBuf {
    workspace_root().join("conformance/cases")
}

/// The compiler under test. Explicit override, else the debug build this tree
/// produces — never a `tallow` from PATH.
fn tallow_bin() -> PathBuf {
    match std::env::var_os("TALLOW_BIN") {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => workspace_root().join("target/debug/tallow"),
    }
}

#[derive(Debug, Clone)]
struct PlaneResult {
    stdout: String,
    stderr: String,
    exit: i32,
}

fn run_plane(tallow: &Path, program: &Path, plane_args: &[&str]) -> PlaneResult {
    let mut cmd = Command::new(tallow);
    if std::env::var_os("TALLOW_SCOPE_REGISTER").is_none() {
        if let Some(reg) = in_tree_scope_register() {
            cmd.env("TALLOW_SCOPE_REGISTER", reg);
        }
    }
    let out = cmd
        .arg("run")
        .args(plane_args)
        .arg(program)
        .env("TALLOW_ALLOW_DIRECT", "1")
        // PATH comes from the caller: a hard-coded "/usr/bin:/bin" hid any clang
        // installed elsewhere (Homebrew, /opt, a CI toolchain), so every native
        // case failed with "clang not found on PATH" although the caller had one.
        .env("PATH", std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()))
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", tallow.display()));
    PlaneResult {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        exit: out.status.code().unwrap_or(-1),
    }
}

const PLANES: [(&str, &[&str]); 2] = [
    ("interpret", &["--interpret"]),
    ("native", &["--require-native"]),
];

/// A `.json` expectation. `kind` is the only required field.
#[derive(Debug, Clone, PartialEq)]
enum Expect {
    Accept { stdout: String },
    Reject { code: Option<String> },
    Runtime { message: Option<String> },
}

impl Expect {
    fn parse(text: &str) -> Result<Self, String> {
        let v: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let kind = v
            .get("kind")
            .and_then(|k| k.as_str())
            .ok_or("missing `kind`")?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        match kind {
            "accept" => Ok(Expect::Accept {
                stdout: s("stdout").ok_or("accept needs `stdout`")?,
            }),
            "reject" => Ok(Expect::Reject { code: s("code") }),
            "runtime" => Ok(Expect::Runtime { message: s("message") }),
            other => Err(format!("unknown kind {other:?}")),
        }
    }

    fn to_json(&self, mut meta: serde_json::Value) -> String {
        let v = match self {
            Expect::Accept { stdout } => {
                serde_json::json!({ "kind": "accept", "stdout": stdout })
            }
            Expect::Reject { code } => serde_json::json!({
                "kind": "reject",
                "code": code.clone().unwrap_or_default(),
            }),
            Expect::Runtime { message } => match message {
                Some(m) => serde_json::json!({ "kind": "runtime", "message": m }),
                None => serde_json::json!({ "kind": "runtime" }),
            },
        };
        let fields = meta.as_object_mut().expect("validated metadata");
        for key in ["kind", "stdout", "code", "message"] {
            fields.remove(key);
        }
        fields.extend(v.as_object().unwrap().clone());
        format!("{}\n", serde_json::to_string_pretty(&meta).unwrap())
    }

    /// Does `got` satisfy this expectation? The error names the first mismatch.
    fn check(&self, got: &PlaneResult) -> Result<(), String> {
        match self {
            Expect::Accept { stdout } => {
                if got.exit != 0 {
                    return Err(format!(
                        "exit {}: {}",
                        got.exit,
                        first_line(&got.stderr)
                    ));
                }
                if &got.stdout != stdout {
                    return Err(format!(
                        "stdout {:?} != {:?}",
                        got.stdout, stdout
                    ));
                }
                Ok(())
            }
            Expect::Reject { code } => {
                if got.exit == 0 {
                    return Err("accepted, but the suite expects a diagnostic".to_string());
                }
                if let Some(c) = code {
                    if !c.is_empty() && !got.stderr.contains(c.as_str()) {
                        return Err(format!("missing {c} in diagnostics"));
                    }
                }
                Ok(())
            }
            Expect::Runtime { message } => {
                if got.exit == 0 {
                    return Err("ran, but the suite expects a runtime error".to_string());
                }
                if let Some(m) = message {
                    if !got.stderr.contains(m.as_str()) {
                        return Err(format!("missing {m:?} in stderr"));
                    }
                }
                Ok(())
            }
        }
    }

    /// Derive an expectation from what both planes produced. Fails when the
    /// planes disagree, because a diverging program cannot pin anything.
    fn refresh(interp: &PlaneResult, native: &PlaneResult) -> Result<Self, String> {
        if interp.exit < 0 || native.exit < 0 {
            return Err("abnormal termination".into());
        }
        if interp.exit != native.exit || interp.stdout != native.stdout {
            return Err(format!(
                "planes disagree (interp exit {}, native exit {})",
                interp.exit, native.exit
            ));
        }
        if interp.exit == 0 {
            return Ok(Expect::Accept {
                stdout: interp.stdout.clone(),
            });
        }
        if find_error_code(&interp.stderr) != find_error_code(&native.stderr)
            || interp.stderr.contains("non-exhaustive match") != native.stderr.contains("non-exhaustive match")
        {
            return Err("diagnostics disagree".into());
        }
        if interp.stderr.contains("non-exhaustive match") {
            return Ok(Expect::Runtime {
                message: Some("non-exhaustive match".to_string()),
            });
        }
        Ok(Expect::Reject {
            code: Some(find_error_code(&interp.stderr).ok_or("unrecognized failure")?),
        })
    }
}

fn first_line(s: &str) -> String {
    s.trim().lines().next().unwrap_or("").chars().take(200).collect()
}

/// The first `Exxxx` diagnostic code in a stderr, if any.
fn find_error_code(stderr: &str) -> Option<String> {
    let bytes: Vec<char> = stderr.chars().collect();
    for i in 0..bytes.len().saturating_sub(4) {
        if bytes[i] == 'E' && bytes[i + 1..i + 5].iter().all(|c| c.is_ascii_digit()) {
            return Some(bytes[i..i + 5].iter().collect());
        }
    }
    None
}

/// Engine features the binary under test was built with: `$TALLOW_FEATURES`
/// (comma-separated) when set — needed when `TALLOW_BIN` names a binary built
/// differently — else the features this test crate was compiled with.
fn available_features() -> Vec<String> {
    if let Some(v) = std::env::var_os("TALLOW_FEATURES") {
        return v
            .to_string_lossy()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    let mut f = Vec::new();
    if cfg!(feature = "zk") {
        f.push("zk".to_string());
    }
    if cfg!(feature = "fhe") {
        f.push("fhe".to_string());
    }
    f
}

/// Why a case is skipped, from the gating fields its `.json` shares with
/// `conformance/run.py`: `requires` (an engine feature), `requires_absent`
/// (asserts the refusal of a surface this binary lacks) and `requires_env`
/// (an environment variable the case needs, e.g. a scope register). Skips are
/// counted and printed — never silent.
fn skip_reason(meta: &serde_json::Value, features: &[String]) -> Option<String> {
    let s = |k: &str| meta.get(k).and_then(|x| x.as_str());
    if let Some(f) = s("requires") {
        if !features.iter().any(|x| x == f) {
            return Some(format!("needs feature {f}"));
        }
    }
    if let Some(f) = s("requires_absent") {
        if features.iter().any(|x| x == f) {
            return Some(format!("asserts feature {f} is absent"));
        }
    }
    if let Some(v) = s("requires_env") {
        let in_tree = v == "TALLOW_SCOPE_REGISTER" && in_tree_scope_register().is_some();
        if std::env::var_os(v).is_none() && !in_tree {
            return Some(format!("needs ${v}"));
        }
    }
    None
}

/// The scope register this tree ships (it authorizes the loopback hosts the
/// network cases use). Passed to both planes as `TALLOW_SCOPE_REGISTER` when
/// the caller did not set one, so the cases do not depend on the cwd.
fn in_tree_scope_register() -> Option<PathBuf> {
    let p = workspace_root().join("configs/tallow/scope/authorized-hosts.toml");
    p.is_file().then_some(p)
}

/// The planes a case runs on: `"planes"` in its `.json`, else both.
type Plane = (&'static str, &'static [&'static str]);

fn case_planes(meta: &serde_json::Value) -> Result<Vec<Plane>, String> {
    if !meta.is_object() {
        return Err("expected metadata object".into());
    }
    for field in ["requires", "requires_absent", "requires_env"] {
        if meta.get(field).is_some_and(|v| !v.is_string()) {
            return Err(format!("invalid {field}"));
        }
    }
    let Some(value) = meta.get("planes") else { return Ok(PLANES.to_vec()) };
    let wanted = value.as_array().ok_or("planes must be an array")?;
    let selected: Vec<_> = PLANES.iter().copied()
        .filter(|(name, _)| wanted.iter().any(|v| v.as_str() == Some(*name)))
        .collect();
    if selected.is_empty() || selected.len() != wanted.len() {
        return Err("empty, duplicate or unknown plane".into());
    }
    Ok(selected)
}

#[test]
fn selection_and_metadata_round_trip() {
    use serde_json::json;
    for bad in [json!([]), json!(null), json!("native"), json!(["native", "bad"]),
                json!(["native", "native"])] {
        assert!(case_planes(&json!({"planes": bad})).is_err());
    }
    let meta = json!({"planes":["native"],"requires":"zk","note":"keep","kind":"reject","code":"E0001"});
    assert_eq!(case_planes(&meta).unwrap()[0].0, "native");
    let text = Expect::Accept { stdout: "ok".into() }.to_json(meta);
    let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(saved, json!({"planes":["native"],"requires":"zk","note":"keep","kind":"accept","stdout":"ok"}));
}

fn run_suite(refresh: bool) -> Vec<Failure> {
    let tallow = tallow_bin();
    assert!(
        tallow.is_file(),
        "no compiler under test at {} — build it (`cargo build --bin tallow --lib`) \
         or set TALLOW_BIN",
        tallow.display()
    );
    let mut entries: Vec<PathBuf> = std::fs::read_dir(cases_dir())
        .expect("conformance/cases is unreadable")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "tl"))
        .collect();
    // The suite's order is the filename order; sorted() on PathBuf is by bytes,
    // which matches the Python runner's `sorted(CASES.glob("*.tl"))`.
    entries.sort();

    let mut failures = Vec::new();
    let mut executions = 0usize;
    let mut checked = 0usize;
    let mut skipped = 0usize;
    let features = available_features();
    for program in entries {
        let name = program
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let meta_path = program.with_extension("json");
        let read = match std::fs::read_to_string(&meta_path) {
            Err(e) if refresh && e.kind() == std::io::ErrorKind::NotFound => Ok("{}".to_string()),
            result => result,
        };
        let parsed = read.map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
            .and_then(|meta| case_planes(&meta).map(|planes| (meta, planes)));
        let (meta, planes) = match parsed {
            Ok(pair) => pair,
            Err(why) => {
                failures.push(Failure { case: name, plane: "metadata", why });
                continue;
            }
        };
        if let Some(why) = skip_reason(&meta, &features) {
            eprintln!("conformance: SKIP {name}: {why}");
            skipped += 1;
            continue;
        }
        let results: BTreeMap<&str, PlaneResult> = planes
            .iter()
            .map(|(plane, args)| (*plane, run_plane(&tallow, &program, args)))
            .collect();

        executions += results.len();
        checked += 1;
        if results.values().any(|r| r.exit < 0) {
            failures.push(Failure { case: name, plane: "process", why: "abnormal termination".into() });
            continue;
        }
        if refresh {
            let first = results.values().next().unwrap();
            let last = results.values().next_back().unwrap();
            let update = Expect::refresh(first, last).and_then(|expect| {
                let tmp = tempfile::NamedTempFile::new_in(meta_path.parent().unwrap())
                    .map_err(|e| e.to_string())?;
                std::fs::write(tmp.path(), expect.to_json(meta)).map_err(|e| e.to_string())?;
                tmp.persist(&meta_path).map_err(|e| e.to_string())?;
                Ok(())
            });
            if let Err(why) = update {
                failures.push(Failure { case: name, plane: "refresh", why });
            }
            continue;
        }
        let expect = match Expect::parse(&meta.to_string()) {
            Ok(e) => e,
            Err(why) => {
                failures.push(Failure { case: name, plane: "expectation", why });
                continue;
            }
        };
        for (plane, got) in &results {
            if let Err(why) = expect.check(got) {
                failures.push(Failure {
                    case: name.clone(),
                    plane,
                    why,
                });
                break;
            }
        }
    }
    if executions == 0 {
        failures.push(Failure { case: "suite".into(), plane: "selection", why: "zero executions".into() });
    }
    eprintln!("executions: {executions}");
    eprintln!(
        "conformance: {checked} case(s) checked, {skipped} skipped, against {}",
        tallow.display()
    );
    failures
}

#[test]
fn conformance_cases_agree_on_both_planes() {
    let failures = run_suite(false);
    // The release gate's summary step reads this line to cite a conformance
    // figure that came from the run that built the release. It must therefore be
    // emitted on a GREEN run too: previously it existed only inside the panic
    // below, so `scripts/test_summary.py` could only ever find a failure count
    // when conformance had failed, and a passing run made the summary step
    // refuse to publish. `cargo test -- --nocapture` is what puts this in the log.
    eprintln!("conformance: {} failure(s)", failures.len());
    if !failures.is_empty() {
        let mut report = String::new();
        for f in &failures {
            report.push_str(&format!(
                "FAIL     {} [{}] {}\n",
                f.case, f.plane, f.why
            ));
        }
        report.push_str(&format!("\n{} failure(s)", failures.len()));
        panic!("{report}");
    }
}

/// Rewrites expectations; ignored so a normal `cargo test` never mutates the
/// corpus.
#[test]
#[ignore = "mutates conformance/cases/*.json; run explicitly with TALLOW_REFRESH=1"]
fn conformance_refresh() {
    assert_eq!(std::env::var("TALLOW_REFRESH").as_deref(), Ok("1"));
    let failures = run_suite(true);
    assert!(
        failures.is_empty(),
        "{} case(s) refused (planes disagree)",
        failures.len()
    );
}
