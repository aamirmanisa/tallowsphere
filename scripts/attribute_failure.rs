// CI failure attribution by rerunning named tests at HEAD and the merge base.
use std::{
    collections::BTreeSet,
    env, fs,
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn classify(base: Option<bool>, here: Option<bool>) -> &'static str {
    match (base, here) {
        (Some(_), Some(true)) => "NOT-REPRODUCED",
        (Some(false), Some(false)) => "PRE-EXISTING",
        (Some(true), Some(false)) => "CAUSED",
        _ => "UNKNOWN",
    }
}
fn test_lines(text: &str, status: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("test")?;
            if !rest.starts_with(char::is_whitespace) {
                return None;
            }
            let mut parts = rest.split_whitespace();
            let name = parts.next()?;
            if parts.next()? == "..." && parts.next()? == status && parts.next().is_none() {
                Some(name.to_owned())
            } else {
                None
            }
        })
        .collect()
}
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let o = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_owned())
}
fn base(root: &Path, explicit: Option<&str>) -> Option<String> {
    if let Some(explicit) = explicit {
        return git(
            root,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{explicit}^{{commit}}"),
            ],
        );
    }
    for candidate in ["origin/main", "origin/master", "main", "master"] {
        if let Some(rev) = git(root, &["merge-base", "HEAD", candidate]).filter(|x| !x.is_empty()) {
            return Some(rev);
        }
    }
    git(root, &["rev-parse", "--verify", "HEAD~1"])
}
struct Scratch {
    root: PathBuf,
    dir: PathBuf,
    worktree: Option<PathBuf>,
}
impl Scratch {
    fn new(root: &Path) -> io::Result<Self> {
        let parent = env::temp_dir();
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let dir = parent.join(format!("tallow-attr-{}-{suffix}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
        Ok(Self {
            root: root.into(),
            dir,
            worktree: None,
        })
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Some(wt) = &self.worktree {
            if let Some(path) = wt.to_str() {
                if git(&self.root, &["worktree", "remove", "--force", path]).is_none() {
                    eprintln!(
                        "attribute-failure: could not remove detached worktree {}",
                        wt.display()
                    );
                    return;
                }
            } else {
                return;
            }
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}
fn run_test(
    runner: &[&str],
    name: &str,
    cwd: &Path,
    temp: &Path,
    target: Option<&Path>,
    timeout: Duration,
) -> Option<bool> {
    let (program, args) = runner.split_first()?;
    let mut stdout = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(temp.join("out.log"))
        .ok()?;
    let mut stderr = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(temp.join("err.log"))
        .ok()?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .args([name, "--", "--exact"])
        .current_dir(cwd)
        .stdout(Stdio::from(stdout.try_clone().ok()?))
        .stderr(Stdio::from(stderr.try_clone().ok()?));
    if let Some(target) = target {
        cmd.env("CARGO_TARGET_DIR", target);
    }
    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(100)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let mut output = Vec::new();
    stdout.rewind().ok()?;
    stderr.rewind().ok()?;
    stdout.read_to_end(&mut output).ok()?;
    stderr.read_to_end(&mut output).ok()?;
    let output = String::from_utf8_lossy(&output);
    // A compiler error or a missing/renamed test is not proof of a failed test.
    let passed = test_lines(&output, "ok").contains(name);
    let failed = test_lines(&output, "FAILED").contains(name);
    match (status.success(), passed, failed) {
        (true, true, false) => Some(true),
        (false, false, true) => Some(false),
        _ => None,
    }
}
fn self_test() -> i32 {
    let cases = [
        (
            "suite::pre_existing",
            Some(false),
            Some(false),
            "PRE-EXISTING",
        ),
        ("suite::caused", Some(true), Some(false), "CAUSED"),
        (
            "suite::not_reproduced",
            Some(true),
            Some(true),
            "NOT-REPRODUCED",
        ),
        (
            "suite::flaky_gone",
            Some(false),
            Some(true),
            "NOT-REPRODUCED",
        ),
        ("suite::unrunnable_base", None, Some(false), "UNKNOWN"),
        ("suite::unrunnable_here", Some(false), None, "UNKNOWN"),
    ];
    let state = |x| match x {
        Some(true) => "pass",
        Some(false) => "fail",
        None => "n/a",
    };
    let mut ok = true;
    println!("classification:");
    for (name, b, h, want) in cases {
        let got = classify(b, h);
        ok &= got == want;
        println!(
            "  {} {name:22} base={:4} here={:4} -> {got:14} (want {want})",
            if got == want { "ok " } else { "BAD" },
            state(b),
            state(h)
        );
    }
    println!("log parser:");
    let got = test_lines("running 3 tests\ntest suite::caused ... FAILED\ntest suite::fine ... ok\ntest suite::pre_existing ... FAILED\nunrelated line\n", "FAILED");
    let want = BTreeSet::from(["suite::caused".into(), "suite::pre_existing".into()]);
    ok &= got == want;
    println!(
        "  {} parsed ['suite::caused', 'suite::pre_existing']",
        if got == want { "ok " } else { "BAD" }
    );
    println!("self-test: {}", if ok { "PASS" } else { "FAIL" });
    i32::from(!ok)
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mut names = BTreeSet::new();
    let mut log = None;
    let mut explicit = None;
    let mut runner = "cargo test --locked --lib".to_owned();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--self-test" => return Ok(self_test()),
            "--log" => log = Some(args.next().ok_or("--log needs a path")?),
            "--test" => {
                names.insert(args.next().ok_or("--test needs a name")?);
            }
            "--base" => explicit = Some(args.next().ok_or("--base needs a revision")?),
            "--runner" => runner = args.next().ok_or("--runner needs a command")?,
            _ => return Err(format!("unknown argument: {a}").into()),
        }
    }
    if let Some(log) = log {
        if !Path::new(&log).is_file() {
            eprintln!("attribute-failure: no such log: {log}");
            return Ok(2);
        }
        names.extend(test_lines(
            &String::from_utf8_lossy(&fs::read(log)?),
            "FAILED",
        ));
    }
    if names.is_empty() {
        println!(
            "attribute-failure: no failing tests named or found in the log -- nothing to attribute"
        );
        return Ok(0);
    }
    let root = env::current_dir()?;
    let unknown = |message: &str| {
        eprintln!("{message}");
        for name in &names {
            println!("  {:12}  {name}", "UNKNOWN");
        }
        0
    };
    let Some(base) = base(&root, explicit.as_deref()) else {
        return Ok(unknown(
            "attribute-failure: cannot resolve a base revision; every test is UNKNOWN",
        ));
    };
    let runner: Vec<_> = runner.split_whitespace().collect();
    if runner.is_empty() {
        return Err("empty runner command".into());
    }
    println!(
        "attribute-failure: {} failing test(s); base = {}",
        names.len(),
        &base[..base.len().min(12)]
    );
    println!("  (base is run in a detached worktree with its own target dir; nothing in your tree is touched)");
    let mut temp = Scratch::new(&root)?;
    let wt = temp.dir.join("tree");
    let path = wt.to_str().ok_or("non-UTF8 temp path")?;
    if git(
        &root,
        &["worktree", "add", "--detach", "--quiet", path, &base],
    )
    .is_none()
    {
        return Ok(unknown(
            "  could not create a base worktree -- reporting UNKNOWN",
        ));
    }
    temp.worktree = Some(wt.clone());
    let mut caused = 0;
    for n in &names {
        let before = run_test(
            &runner,
            n,
            &wt,
            &temp.dir,
            Some(&temp.dir.join("target")),
            Duration::from_secs(1800),
        );
        let after = run_test(
            &runner,
            n,
            &root,
            &temp.dir,
            None,
            Duration::from_secs(1800),
        );
        let label = classify(before, after);
        caused += usize::from(label == "CAUSED");
        println!("  {label:14}  {n}");
    }
    println!(
        "\nATTRIBUTION: {caused} caused, {} pre-existing/unknown",
        names.len() - caused
    );
    Ok(i32::from(caused > 0))
}
fn main() {
    std::process::exit(match run() {
        Ok(rc) => rc,
        Err(e) => {
            eprintln!("attribute-failure: {e}");
            2
        }
    });
}

#[test]
fn classification_and_parser() {
    assert_eq!(self_test(), 0);
    assert!(test_lines(
        "test x ... FAILED\ntest x ... FAILED\n test y ... FAILED\ntest z ... ok\n",
        "FAILED"
    )
    .eq(&BTreeSet::from(["x".into()])));
}

#[cfg(all(unix, test))]
#[test]
fn build_failure_and_zero_tests_are_unknown() {
    let root = env::current_dir().unwrap();
    let temp = Scratch::new(&root).unwrap();
    let timeout = Duration::from_secs(2);
    let script = temp.dir.join("runner");
    use std::os::unix::fs::PermissionsExt;
    fs::write(
        &script,
        "#!/bin/sh\necho 'error: could not compile'\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    let args = [script.to_str().unwrap()];
    assert_eq!(
        run_test(&args, "sample", &root, &temp.dir, None, timeout),
        None
    );
    fs::write(&script, "#!/bin/sh\necho 'running 0 tests'\n").unwrap();
    assert_eq!(
        run_test(&args, "sample", &root, &temp.dir, None, timeout),
        None
    );
    fs::write(
        &script,
        "#!/bin/sh\necho 'test sample ... FAILED'\nexit 1\n",
    )
    .unwrap();
    assert_eq!(
        run_test(&args, "sample", &root, &temp.dir, None, timeout),
        Some(false)
    );
    fs::write(&script, "#!/bin/sh\necho 'test sample ... ok'\n").unwrap();
    assert_eq!(
        run_test(&args, "sample", &root, &temp.dir, None, timeout),
        Some(true)
    );
}
