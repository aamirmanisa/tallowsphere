//! Native PGO A/B harness. Correctness precedes all measurement.
use crate::{observability, Res};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use wait_timeout::ChildExt;

pub(crate) struct Work(pub(crate) PathBuf);
impl Work {
    pub(crate) fn new() -> Res<Self> {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("randomness: {e}"))?;
        let path =
            std::env::temp_dir().join(format!("tallow-pgo-ab-{:032x}", u128::from_ne_bytes(nonce)));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub(crate) fn sha(path: &Path) -> Res<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut bytes = vec![0; 1 << 20];
    loop {
        let n = file.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
fn execute(bin: &Path, args: &[&Path]) -> Res<(f64, Vec<u8>)> {
    let start = Instant::now();
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child.stdout.take().ok_or("no stdout")?;
    let mut stderr = child.stderr.take().ok_or("no stderr")?;
    let read = thread::spawn(move || {
        let mut b = Vec::new();
        stdout.read_to_end(&mut b).map(|_| b)
    });
    let err = thread::spawn(move || {
        let mut b = Vec::new();
        stderr.read_to_end(&mut b).map(|_| b)
    });
    let timeout = Duration::from_secs(600);
    let status = match child.wait_timeout(timeout) {
        Ok(Some(s)) => s,
        other => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{} failed to finish: {other:?}", bin.display()).into());
        }
    };
    while !(read.is_finished() && err.is_finished()) {
        if start.elapsed() >= timeout {
            return Err("engine output timed out".into());
        }
        thread::yield_now();
    }
    let out = read.join().map_err(|_| "stdout reader failed")??;
    let error = err.join().map_err(|_| "stderr reader failed")??;
    let elapsed = start.elapsed().as_secs_f64();
    if !status.success() {
        return Err(format!(
            "{} {args:?} failed: {status}: {}",
            bin.display(),
            String::from_utf8_lossy(&error)
        )
        .into());
    }
    Ok((elapsed, out))
}
fn checked_copy(bin: &Path, src: &Path, dst: &Path, expected: &str) -> Res<f64> {
    let (elapsed, _) = execute(bin, &[Path::new("copy"), src, dst])?;
    if sha(dst)? != expected {
        return Err(format!(
            "{} produced a WRONG copy; refusing to report timings",
            bin.display()
        )
        .into());
    }
    fs::remove_file(dst)?;
    Ok(elapsed)
}
fn loadavg() -> Vec<String> {
    fs::read_to_string("/proc/loadavg")
        .unwrap_or_default()
        .split_whitespace()
        .take(3)
        .map(str::to_owned)
        .collect()
}
fn rounded(x: f64, scale: f64) -> f64 {
    (x * scale).round() / scale
}
fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    let mid = samples.len() / 2;
    if samples.len().is_multiple_of(2) {
        (samples[mid - 1] + samples[mid]) / 2.
    } else {
        samples[mid]
    }
}
fn run_inner(args: &[&str]) -> Res<()> {
    let (mut base, mut pgo) = (None, None);
    let (mut iters, mut mb, mut funcs) = (5usize, 1024usize, 20000usize);
    let mut out = PathBuf::from("benchmarks/pgo-ab/results.json");
    for pair in args.chunks(2) {
        match pair {
            ["--base", v] => base = Some(fs::canonicalize(v)?),
            ["--pgo", v] => pgo = Some(fs::canonicalize(v)?),
            ["--iters", v] => iters = v.parse()?,
            ["--mb", v] => mb = v.parse()?,
            ["--fe-fns", v] => funcs = v.parse()?,
            ["--out", v] => out = v.into(),
            _ => return Err("usage: cargo forge pgo-ab --base PATH --pgo PATH [--iters N --mb N --fe-fns N --out PATH]".into()),
        }
    }
    if iters == 0 || mb == 0 || funcs == 0 {
        return Err("workload sizes and iterations must be positive".into());
    }
    let arms = [
        ("base", base.ok_or("missing --base")?),
        ("pgo", pgo.ok_or("missing --pgo")?),
    ];
    let work = Work::new()?;
    let fe = work.0.join(format!("fe-{funcs}.tl"));
    let mut f = File::create(&fe)?;
    writeln!(f, "// front-end corpus (generated)\n")?;
    for i in 0..funcs {
        writeln!(f, "fn f{i}(a: Int) -> Int {{\n    return a + {i}\n}}\n")?;
    }
    drop(f);
    let big = work.0.join("big.bin");
    let mut file = File::create(&big)?;
    let mut bytes = vec![0u8; 1 << 20];
    for _ in 0..mb {
        getrandom::getrandom(&mut bytes).map_err(|e| format!("randomness: {e}"))?;
        file.write_all(&bytes)?;
    }
    drop(file);
    let expected = sha(&big)?;
    let base_sha = sha(&arms[0].1)?;
    let pgo_sha = sha(&arms[1].1)?;
    let dst = work.0.join("out.bin");
    let mut preflight = Vec::new();
    println!("correctness gate (required before any timing):");
    for (label, bin) in &arms {
        checked_copy(bin, &big, &dst, &expected)?;
        preflight.push(execute(bin, &[Path::new("check"), &fe])?.1);
        println!("  {label}: copy byte-identical; check succeeded");
    }
    if preflight[0] != preflight[1] {
        return Err("check output DIFFERS; refusing to time".into());
    }
    let before = loadavg();
    let mut timings: [[Vec<f64>; 3]; 2] = Default::default();
    for i in 0..iters {
        for (j, (_, bin)) in arms.iter().enumerate() {
            timings[j][0].push(checked_copy(bin, &big, &dst, &expected)?);
            let (elapsed, got) = execute(bin, &[Path::new("check"), &fe])?;
            if got != preflight[j] {
                return Err("check output changed during measurement".into());
            }
            timings[j][1].push(elapsed);
            timings[j][2].push(execute(bin, &[Path::new("--version")])?.0);
        }
        println!("  iteration {}/{iters} done", i + 1);
    }
    let after = loadavg();
    let mut result = json!({
        "_meta": {
            "harness": "cargo forge pgo-ab",
            "item": "U-C11 (PGO half; BOLT absent on this box)",
            "base_binary": arms[0].1, "base_sha256": base_sha,
            "pgo_binary": arms[1].1, "pgo_sha256": pgo_sha,
            "iters": iters, "copy_mib": mb, "check_corpus": [fe.file_name().unwrap().to_string_lossy()],
            "loadavg_before": before, "loadavg_after": after,
            "date_utc": observability::now()?.replace('Z', "+00:00"),
            "correctness": "copy sha verified identical and check stdout verified identical before and during timing"
        }, "arms": {}
    });
    for (j, (label, _)) in arms.iter().enumerate() {
        let [copy, check, floor] = &mut timings[j];
        let (c, k, f) = (
            rounded(median(copy), 10000.),
            rounded(median(check), 10000.),
            rounded(median(floor), 10000.),
        );
        result["arms"][label] = json!({"median_s":{"copy":c,"check":k,"floor":f},"runs":{"copy":iters,"check":iters,"floor":iters}});
        println!("  {label:5} copy {c:.4}s  check {k:.4}s  floor {f:.4}s");
    }
    for workload in ["copy", "check"] {
        let b = result["arms"]["base"]["median_s"][workload]
            .as_f64()
            .unwrap();
        let p = result["arms"]["pgo"]["median_s"][workload]
            .as_f64()
            .unwrap();
        if b > 0. && p > 0. {
            result["arms"]["delta"][workload] = json!(rounded((b - p) / b * 100., 100.));
        }
    }
    observability::write(&out, &(serde_json::to_string_pretty(&result)? + "\n"))?;
    println!("wrote {}", out.display());
    Ok(())
}
pub fn run(args: &[&str]) -> i32 {
    if args == ["--help"] {
        println!(
            "cargo forge pgo-ab --base PATH --pgo PATH [--iters N --mb N --fe-fns N --out PATH]"
        );
        return 0;
    }
    match run_inner(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn stub(work: &Work, name: &str, body: &str) -> PathBuf {
        let p = work.0.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        p
    }
    #[test]
    fn success_and_failure_do_not_launder_incorrect_results() {
        let work = Work::new().unwrap();
        let good = stub(
            &work,
            "good",
            r#"case "$1" in copy) cp "$2" "$3";; check) echo OK;; --version) echo v1;; *) exit 1;; esac"#,
        );
        let bad = stub(
            &work,
            "bad",
            r#"case "$1" in copy) cp "$2" "$3";; check) exit 1;; *) exit 1;; esac"#,
        );
        let wrong = stub(
            &work,
            "wrong",
            r#"case "$1" in copy) echo wrong > "$3";; *) echo OK;; esac"#,
        );
        let out = work.0.join("result.json");
        let args = |other: &Path| {
            vec![
                "--base".to_string(),
                good.to_string_lossy().into_owned(),
                "--pgo".into(),
                other.to_string_lossy().into_owned(),
                "--iters".into(),
                "2".into(),
                "--mb".into(),
                "1".into(),
                "--fe-fns".into(),
                "3".into(),
                "--out".into(),
                out.to_string_lossy().into_owned(),
            ]
        };
        for other in [&bad, &wrong] {
            let a = args(other);
            assert_eq!(run(&a.iter().map(String::as_str).collect::<Vec<_>>()), 2);
            assert!(!out.exists());
        }
        let a = args(&good);
        assert_eq!(run(&a.iter().map(String::as_str).collect::<Vec<_>>()), 0);
        let report: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(report["arms"]["base"]["runs"]["copy"], 2);
        assert_eq!(report["arms"]["pgo"]["runs"]["check"], 2);
    }
}
