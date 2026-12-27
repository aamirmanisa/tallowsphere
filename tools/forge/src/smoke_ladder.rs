//! Phase 1 offline Linux/CachyOS smoke ladder. Records every rung, even failures.
use crate::{cross_bench, observability, pgo_ab::Work, Res};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use wait_timeout::ChildExt;

struct Ladder {
    results: Vec<Value>,
    root: PathBuf,
}
pub(crate) struct Outcome {
    pub(crate) code: Option<i32>,
    pub(crate) output: String,
    pub(crate) message: String,
    duration: f64,
}
fn quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}
fn trim_output(text: &str) -> String {
    let text = text.trim();
    let mut result = text.chars().take(12000).collect::<String>();
    if result.chars().count() < text.chars().count() {
        result.push_str("\n... truncated ...");
    }
    result
}
pub(crate) fn execute(root: &Path, args: &[&str], timeout: u64) -> Res<Outcome> {
    let work = Work::new()?;
    let path = work.0.join("output");
    let file = File::create(&path)?;
    let mut cmd = Command::new(args[0]);
    cmd.args(&args[1..])
        .current_dir(root)
        .env("TALLOW_RUN_BROWSER_LIVE_TESTS", "0")
        .stdout(Stdio::from(file.try_clone()?))
        .stderr(Stdio::from(file));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let start = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(Outcome {
                code: None,
                output: String::new(),
                message: format!("could not start command: {e}"),
                duration: start.elapsed().as_secs_f64(),
            })
        }
    };
    let (code, message) = match child.wait_timeout(Duration::from_secs(timeout)) {
        Ok(Some(status)) => {
            let code = status.code().unwrap_or(-1);
            (
                Some(code),
                if status.success() {
                    "command completed".into()
                } else {
                    format!("command failed (exit {code})")
                },
            )
        }
        other => {
            #[cfg(unix)]
            {
                // SAFETY: process_group(0) isolates this child tree; negative PID targets that group only.
                if let Ok(pid) = i32::try_from(child.id()) {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            (
                None,
                if other.is_ok() {
                    format!("command timed out after {timeout}s")
                } else {
                    format!("could not wait for command: {other:?}")
                },
            )
        }
    };
    // Read a bounded prefix: no pipe deadlocks, and large compiler logs stay off the heap.
    let mut bytes = Vec::new();
    File::open(path)?.take(48_004).read_to_end(&mut bytes)?;
    let mut output = trim_output(&String::from_utf8_lossy(&bytes));
    if bytes.len() == 48_004 && !output.ends_with("... truncated ...") {
        output.push_str("\n... truncated ...");
    }
    Ok(Outcome {
        code,
        output,
        message,
        duration: start.elapsed().as_secs_f64(),
    })
}
impl Ladder {
    fn record(
        &mut self,
        name: &str,
        required: bool,
        blockers: &[&str],
        command: Option<String>,
        o: Outcome,
    ) {
        let status = if o.code == Some(0) {
            "pass"
        } else if required {
            "fail"
        } else {
            "warn"
        };
        let mut ids = if status == "pass" {
            vec![]
        } else {
            blockers.to_vec()
        };
        if status == "fail" && !ids.contains(&"BLK-006") {
            ids.push("BLK-006");
        }
        println!("[{}] {name}: {}", status.to_ascii_uppercase(), o.message);
        self.results.push(json!({"name":name,"status":status,"required":required,"message":o.message,"command":command,"exit_code":o.code,"duration_seconds":(o.duration*1000.).round()/1000.,"output":o.output,"blocker_ids":ids}));
    }
    fn run(
        &mut self,
        name: &str,
        args: &[&str],
        required: bool,
        blockers: &[&str],
        timeout: u64,
    ) -> Res<()> {
        let outcome = execute(&self.root, args, timeout)?;
        self.record(
            name,
            required,
            blockers,
            Some(args.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" ")),
            outcome,
        );
        Ok(())
    }
    fn tool(&mut self, name: &str, required: bool) -> Res<()> {
        self.run(
            &format!("tool:{name}"),
            &[name, "--version"],
            required,
            &["BLK-002"],
            60,
        )
    }
    fn report(&self, started: &str, binary: &Path, path: &Path) -> Res<Value> {
        let count = |status: &str| {
            self.results
                .iter()
                .filter(|r| r["status"] == status)
                .count()
        };
        let blockers: BTreeSet<_> = self
            .results
            .iter()
            .flat_map(|r| r["blocker_ids"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect();
        let env = |k: &str| std::env::var(k).unwrap_or_default();
        let report = json!({
            "schema_version":1,"name":"phase1_smoke_ladder","target":"linux-cachyos","started_at":started,"finished_at":observability::now()?,
            "repo_root":self.root,"tallow_binary":binary,"report_path":path,
            "fresh_shell_metadata":{"cwd_at_start":std::env::current_dir()?,"python":null,"runner":"rust","platform":cross_bench::first_line(&["uname","-a"]),
            "uname":{"system":cross_bench::first_line(&["uname","-s"]),"node":cross_bench::first_line(&["uname","-n"]),"release":cross_bench::first_line(&["uname","-r"]),"version":cross_bench::first_line(&["uname","-v"]),"machine":cross_bench::first_line(&["uname","-m"]),"processor":cross_bench::first_line(&["uname","-p"])},
            "shell":env("SHELL"),"user":env("USER"),"path":env("PATH")},
            "passed":count("fail")==0,"summary":{"pass":count("pass"),"warn":count("warn"),"fail":count("fail")},"active_blockers":blockers,"results":self.results
        });
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        // Write a unique sibling and rename atomically. Avoid fixed temporary path symlinks.
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("randomness: {e}"))?;
        let tmp = path.with_extension(format!("tmp-{:032x}", u128::from_ne_bytes(nonce)));
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let write_result = (|| -> Res<()> {
            file.write_all((serde_json::to_string_pretty(&report)? + "\n").as_bytes())?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, path)?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        write_result?;
        Ok(report)
    }
}
fn is_executable(p: &Path) -> bool {
    if !p.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}
fn resolve(root: &Path, p: &str) -> PathBuf {
    if let Some(tail) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(tail);
        }
    }
    root.join(p)
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = std::env::current_dir()?;
    // Forge commands are invoked from the repository root, not an arbitrary pwd.
    if !root.join("Cargo.toml").is_file() || !root.join("examples/hello_simple.tl").is_file() {
        return Err("run from the Tallowsphere root".into());
    }
    let (mut binary, mut path, mut skip_build, mut skip_tests) = (
        root.join("target/debug/tallow"),
        root.join("artifacts/phase1/phase1_smoke_ladder_report.json"),
        false,
        false,
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--tallow-binary" => binary = resolve(&root, it.next().ok_or("missing binary path")?),
            "--report-path" => path = resolve(&root, it.next().ok_or("missing report path")?),
            "--skip-build" => skip_build = true,
            "--skip-targeted-tests" => skip_tests = true,
            "--help" => {
                println!("cargo forge phase1-smoke [--tallow-binary PATH --report-path PATH --skip-build --skip-targeted-tests]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument: {a}").into()),
        }
    }
    let started = observability::now()?;
    let mut ladder = Ladder {
        root: root.clone(),
        results: Vec::new(),
    };
    println!(
        "Tallow Phase 1 smoke ladder — Linux/CachyOS\nRepo: {}\nBinary: {}",
        root.display(),
        binary.display()
    );
    ladder.run("platform:uname", &["uname", "-a"], true, &["BLK-002"], 30)?;
    for name in ["cargo", "rustc", "git"] {
        ladder.tool(name, true)?;
    }
    for name in ["node", "npm"] {
        ladder.tool(name, false)?;
    }
    ladder.run(
        "cargo-check",
        &["cargo", "check", "--locked"],
        true,
        &["BLK-020"],
        600,
    )?;
    if !skip_build {
        ladder.run(
            "cargo-build-tallow",
            &["cargo", "build", "--locked", "--bin", "tallow"],
            true,
            &["BLK-004"],
            600,
        )?;
    }
    let present = is_executable(&binary);
    ladder.record(
        "tallow-binary-present",
        true,
        &["BLK-004"],
        None,
        Outcome {
            code: if present { Some(0) } else { None },
            duration: 0.,
            output: String::new(),
            message: format!(
                "{}: {}",
                if present {
                    "found executable"
                } else {
                    "missing or not executable"
                },
                binary.display()
            ),
        },
    );
    if !skip_tests {
        ladder.run(
            "cargo-test-browser-codegen-fetch",
            &[
                "cargo",
                "test",
                "--locked",
                "--test",
                "browser_codegen_integration",
                "codegen_emits_fetch_declaration",
                "--",
                "--nocapture",
            ],
            true,
            &["BLK-020"],
            600,
        )?;
        ladder.run(
            "cargo-test-browser-flow-runtime",
            &[
                "cargo",
                "test",
                "--locked",
                "--test",
                "browser_flow_runtime_integration",
                "--",
                "--nocapture",
                "--test-threads=1",
            ],
            true,
            &["BLK-020", "BLK-005"],
            600,
        )?;
    }
    if present {
        let b = binary.to_str().ok_or("non-UTF8 binary path")?;
        let hello = root.join("examples/hello_simple.tl");
        let hello = hello.to_str().ok_or("non-UTF8 example path")?;
        for (name, args, blocker, timeout) in [
            ("tallow---version", vec![b, "--version"], "BLK-004", 60),
            ("tallow-version", vec![b, "version"], "BLK-004", 60),
            (
                "tallow-doctor",
                vec![b, "doctor", "--stdlib-scraper"],
                "BLK-004",
                120,
            ),
            (
                "tallow-doctor-stdlib-scraper",
                vec![b, "doctor", "--stdlib-scraper"],
                "BLK-006",
                120,
            ),
            (
                "tallow-check-hello",
                vec![b, "check", hello],
                "BLK-006",
                120,
            ),
            ("tallow-run-hello", vec![b, "run", hello], "BLK-006", 120),
            (
                "tallow-browser-path",
                vec![b, "browser", "path"],
                "BLK-005",
                120,
            ),
        ] {
            ladder.run(name, &args, true, &[blocker], timeout)?;
        }
    }
    let report = ladder.report(&started, &binary, &path)?;
    println!(
        "Summary: pass={} warn={} fail={}\nReport: {}",
        report["summary"]["pass"],
        report["summary"]["warn"],
        report["summary"]["fail"],
        path.display()
    );
    Ok(if report["passed"] == true { 0 } else { 1 })
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn reports_required_failures_and_optional_warnings_with_blockers() {
        let work = Work::new().unwrap();
        let mut ladder = Ladder {
            root: work.0.clone(),
            results: Vec::new(),
        };
        ladder
            .run(
                "offline",
                &[
                    "/bin/sh",
                    "-c",
                    "test \"$TALLOW_RUN_BROWSER_LIVE_TESTS\" = 0",
                ],
                true,
                &["BLK-002"],
                1,
            )
            .unwrap();
        ladder
            .run(
                "required-failure",
                &["/bin/sh", "-c", "echo failure; exit 7"],
                true,
                &["BLK-004"],
                1,
            )
            .unwrap();
        ladder
            .run(
                "optional-failure",
                &["/bin/sh", "-c", "exit 3"],
                false,
                &["BLK-002"],
                1,
            )
            .unwrap();
        ladder
            .run(
                "timeout",
                &["/bin/sh", "-c", "sleep 20"],
                true,
                &["BLK-020"],
                1,
            )
            .unwrap();
        let path = work.0.join("report.json");
        let report = ladder
            .report("2026-01-01T00:00:00Z", Path::new("tallow"), &path)
            .unwrap();
        assert_eq!(report["summary"], json!({"pass":1,"warn":1,"fail":2}));
        assert_eq!(report["passed"], false);
        assert_eq!(
            report["active_blockers"],
            json!(["BLK-002", "BLK-004", "BLK-006", "BLK-020"])
        );
        assert_eq!(report["results"][1]["exit_code"], 7);
        assert!(report["results"][1]["output"]
            .as_str()
            .unwrap()
            .contains("failure"));
        assert!(report["results"][3]["message"]
            .as_str()
            .unwrap()
            .contains("timed out"));
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap(),
            report
        );
    }
}
