//! Cross-language baseline, native driver. Python is explicitly retired, not
//! represented by an unrelated Rust binary. Historical results are unchanged.
use crate::{observability, Res};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Instant,
};

const KERNELS: [&str; 5] = [
    "mandelbrot",
    "vec_sum",
    "alloc_churn",
    "str_build",
    "startup",
];
const COMPILED: [usize; 5] = [10_000_000, 50_000_000, 30_000_000, 6_000_000, 1];
const SCRIPTING: [usize; 5] = [400_000, 2_000_000, 2_000_000, 1_000_000, 1];
const SOURCES: [&str; 4] = ["bench.c", "bench.rs", "bench.go", "bench.rb"];
const VARIANTS: [(&str, &str, &str); 7] = [
    ("C -O3", "c", "bench_c"),
    ("C -O3 -mcpu=native", "c_native", "bench_c_native"),
    ("Rust opt3", "rust", "bench_rs"),
    ("Rust fat LTO", "rust_lto", "bench_rs_lto"),
    ("Rust PGO+LTO", "rust_pgo", "bench_rs_pgo"),
    ("Go", "go", "bench_go"),
    ("Ruby", "ruby", "ruby"),
];
fn output(cmd: &[String]) -> std::io::Result<Output> {
    Command::new(&cmd[0]).args(&cmd[1..]).output()
}
fn words(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}
pub(crate) fn first_line(cmd: &[&str]) -> String {
    output(&words(cmd))
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let out = if o.stdout.is_empty() {
                &o.stderr
            } else {
                &o.stdout
            };
            String::from_utf8_lossy(out)
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}
fn tail(s: &str, n: usize) -> String {
    let count = s.chars().count();
    s.chars().skip(count.saturating_sub(n)).collect()
}
fn check_sources(src: &Path) -> Res<()> {
    for name in SOURCES {
        let text = fs::read_to_string(src.join(name))?;
        for kernel in KERNELS {
            if !text.contains(kernel) {
                return Err(format!("SOURCE DRIFT — {name}: missing {kernel}").into());
            }
        }
    }
    // New benchmark sources must also implement the entire kernel set.
    for entry in fs::read_dir(src)? {
        let path = entry?.path();
        if path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| matches!(s, "c" | "rs" | "go" | "rb"))
        {
            let text = fs::read_to_string(&path)?;
            for kernel in KERNELS {
                if !text.contains(kernel) {
                    return Err(
                        format!("SOURCE DRIFT — {}: missing {kernel}", path.display()).into(),
                    );
                }
            }
        }
    }
    println!(
        "sources agree: all {} kernels present in every source",
        KERNELS.len()
    );
    Ok(())
}
fn pathstr(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}
fn build_one(
    name: &str,
    cmd: Vec<String>,
    log: &mut Vec<Value>,
    available: &mut BTreeSet<String>,
) -> bool {
    let (ok, err) = match output(&cmd) {
        Ok(out) if out.status.success() => (true, String::new()),
        Ok(out) => (false, tail(&String::from_utf8_lossy(&out.stderr), 300)),
        Err(e) => (false, e.to_string()),
    };
    log.push(json!({"name":name,"cmd":cmd.join(" "),"ok":ok,"err":err}));
    if ok {
        available.insert(name.into());
    }
    ok
}
fn compiler() -> String {
    let sysroot = first_line(&["rustc", "--print", "sysroot"]);
    let path = Path::new(&sysroot).join("bin/rustc");
    if !sysroot.is_empty() && path.is_file() {
        pathstr(&path)
    } else {
        "rustc".into()
    }
}
fn prof_tools(rc: &str) -> Vec<String> {
    let sysroot = first_line(&[rc, "--print", "sysroot"]);
    let mut result = Vec::new();
    if !sysroot.is_empty() {
        if let Ok(paths) = glob::glob(&format!("{sysroot}/lib/rustlib/*/bin/llvm-profdata")) {
            result.extend(paths.flatten().map(|p| pathstr(&p)));
        }
    }
    result.extend(words(&[
        "llvm-profdata",
        "llvm-profdata-18",
        "llvm-profdata-17",
    ]));
    result
}
fn build(src: &Path, bin: &Path) -> Res<(BTreeSet<String>, Vec<Value>)> {
    let mut available = BTreeSet::new();
    let mut log = Vec::new();
    for (key, dest, flags) in [
        ("c", "bench_c", vec!["-O3"]),
        ("c_native", "bench_c_native", vec!["-O3", "-mcpu=native"]),
    ] {
        let mut args = words(&["gcc"]);
        args.extend(words(&flags));
        args.extend([
            "-o".into(),
            pathstr(&bin.join(dest)),
            pathstr(&src.join("bench.c")),
        ]);
        build_one(key, args, &mut log, &mut available);
    }
    let rc = compiler();
    for (key, dest, flags) in [
        (
            "rust",
            "bench_rs",
            vec!["-C", "opt-level=3", "-C", "debuginfo=0"],
        ),
        (
            "rust_lto",
            "bench_rs_lto",
            vec![
                "-C",
                "opt-level=3",
                "-C",
                "lto=fat",
                "-C",
                "codegen-units=1",
                "-C",
                "debuginfo=0",
            ],
        ),
    ] {
        let mut args = vec![rc.clone()];
        args.extend(words(&flags));
        args.extend([
            "-o".into(),
            pathstr(&bin.join(dest)),
            pathstr(&src.join("bench.rs")),
        ]);
        build_one(key, args, &mut log, &mut available);
    }
    let pgo = bin.join("pgo");
    fs::create_dir(&pgo)?;
    let gen = bin.join("bench_rs_pgogen");
    let mut args = words(&[&rc, "-C", "opt-level=3", "-C"]);
    args.push(format!("profile-generate={}", pgo.display()));
    args.extend([
        "-C".into(),
        "debuginfo=0".into(),
        "-o".into(),
        pathstr(&gen),
        pathstr(&src.join("bench.rs")),
    ]);
    if build_one("rust_pgo_gen", args, &mut log, &mut available) {
        let mut seeded = true;
        for (kernel, units) in KERNELS.iter().zip(COMPILED).take(4) {
            let cmd = vec![
                pathstr(&gen),
                kernel.to_string(),
                (units / 5).max(1).to_string(),
            ];
            if !output(&cmd).is_ok_and(|o| o.status.success()) {
                seeded = false;
                break;
            }
        }
        let mut raw: Vec<_> = fs::read_dir(&pgo)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "profraw"))
            .collect();
        raw.sort();
        let prof = pgo.join("merged.profdata");
        let mut merged = None;
        let mut why = "profile generation failed or produced no raw evidence".to_owned();
        if seeded && !raw.is_empty() {
            for cand in prof_tools(&rc) {
                let _ = fs::remove_file(&prof);
                let mut args = vec![cand.clone(), "merge".into(), "-o".into(), pathstr(&prof)];
                args.extend(raw.iter().map(|p| pathstr(p)));
                match output(&args) {
                    Ok(o) if o.status.success() && prof.is_file() => {
                        merged = Some(cand);
                        break;
                    }
                    Ok(o) => why = tail(&String::from_utf8_lossy(&o.stderr), 200),
                    Err(e) => why = e.to_string(),
                }
            }
        }
        log.push(json!({"name":"rust_pgo_merge","cmd":format!("profdata={}",merged.as_deref().unwrap_or("NONE")),"ok":merged.is_some(),"err":if merged.is_some(){String::new()}else{why}}));
        if merged.is_some() {
            let mut args = words(&[&rc, "-C", "opt-level=3", "-C"]);
            args.push(format!("profile-use={}", prof.display()));
            args.extend(words(&[
                "-C",
                "lto=fat",
                "-C",
                "codegen-units=1",
                "-C",
                "debuginfo=0",
                "-o",
            ]));
            args.extend([
                pathstr(&bin.join("bench_rs_pgo")),
                pathstr(&src.join("bench.rs")),
            ]);
            build_one("rust_pgo", args, &mut log, &mut available);
        }
    }
    build_one(
        "go",
        vec![
            "go".into(),
            "build".into(),
            "-o".into(),
            pathstr(&bin.join("bench_go")),
            pathstr(&src.join("bench.go")),
        ],
        &mut log,
        &mut available,
    );
    build_one("ruby", words(&["ruby", "-v"]), &mut log, &mut available);
    Ok((available, log))
}
fn validate(stdout: &[u8], kernel: &str) -> Res<()> {
    let data = String::from_utf8_lossy(stdout);
    let fields: Vec<_> = data.trim().split('\t').collect();
    if fields.len() != 3
        || fields[0] != kernel
        || !fields[1..]
            .iter()
            .all(|n| n.parse::<f64>().is_ok_and(f64::is_finite))
    {
        return Err(format!("invalid workload output: {kernel}").into());
    }
    Ok(())
}
fn wall(cmd: &[String], iters: usize, kernel: Option<&str>) -> Res<(f64, f64)> {
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        let o = output(cmd)?;
        let elapsed = start.elapsed().as_secs_f64() * 1000.;
        if !o.status.success() {
            return Err(tail(&String::from_utf8_lossy(&o.stderr), 300).into());
        }
        if let Some(w) = kernel {
            validate(&o.stdout, w)?;
        }
        samples.push(elapsed);
    }
    samples.sort_by(f64::total_cmp);
    let mid = samples.len() / 2;
    let median = if samples.len().is_multiple_of(2) {
        (samples[mid - 1] + samples[mid]) / 2.
    } else {
        samples[mid]
    };
    Ok((median, samples[0]))
}
pub(crate) fn peak(cmd: &[String]) -> i64 {
    let mut args = words(&["/usr/bin/time", "-f", "%M"]);
    args.extend_from_slice(cmd);
    output(&args)
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stderr)
                .lines()
                .last()?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(-1)
}
pub(crate) fn cpu_model() -> String {
    fs::read_to_string("/proc/cpuinfo")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            matches!(
                key.trim().to_ascii_lowercase().as_str(),
                "model name" | "hardware" | "cpu part"
            )
            .then(|| value.trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".into())
}
fn round(v: f64, scale: f64) -> f64 {
    (v * scale).round() / scale
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = PathBuf::from("benchmarks/cross-language");
    let src = root.join("src");
    let mut out = root.join("results.json");
    let (mut iters, mut quick, mut check, mut show) = (None, false, false, false);
    let mut iter = args.iter().copied();
    while let Some(a) = iter.next() {
        match a {
            "--quick" => quick = true,
            "--check-sources" => check = true,
            "--json" => show = true,
            "--iters" => iters = Some(iter.next().ok_or("missing iterations")?.parse::<usize>()?),
            "--out" => out = iter.next().ok_or("missing output path")?.into(),
            "--help" => {
                println!("cargo forge cross-bench [--quick | --iters N | --check-sources | --json] [--out PATH]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument: {a}").into()),
        }
    }
    if show {
        println!("{}", fs::read_to_string(out)?);
        return Ok(0);
    }
    check_sources(&src)?;
    if check {
        return Ok(0);
    }
    let iters = iters.unwrap_or(if quick { 1 } else { 3 });
    if iters == 0 {
        return Err("iterations must be positive".into());
    }
    let work = crate::pgo_ab::Work::new()?;
    let bin = &work.0;
    let (available, log) = build(&src, bin)?;
    for e in &log {
        println!(
            "  {} {} {}",
            if e["ok"] == true { "OK" } else { "SKIP" },
            e["name"],
            e["err"]
        );
    }
    let (floor, _) = wall(&words(&["/bin/true"]), iters.max(5), None)?;
    let load = fs::read_to_string("/proc/loadavg").ok().map(|s| {
        s.split_whitespace()
            .take(3)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    });
    let mut result = json!({"_meta":{
        "harness":"cargo forge cross-bench",
        "machine":{"kernel":first_line(&["uname","-r"]),"cpu":cpu_model(),"vcpus":std::thread::available_parallelism()?.get(),"loadavg_1_5_15":load,"date_utc":observability::now()?.replace('Z',"+00:00"),"host":first_line(&["uname","-n"])},
        "versions":{"gcc":first_line(&["gcc","--version"]),"rustc":first_line(&["rustc","-V"]),"go":first_line(&["go","version"]),"python":null,"ruby":first_line(&["ruby","-v"])},
        "iters":iters,"spawn_floor_ms":round(floor,1000.),"timing":"median wall ms around a Rust subprocess (Instant); RSS via /usr/bin/time -f %M in a separate run; s_per_Munits normalises unequal unit budgets",
        "tallow_row":"absent by design; no measured Tallow kernels in this harness",
        "build_log":log
    },"Python":{"skipped":true,"reason":"retired by zero-Python migration; historical JSON remains in Git history"}});
    let mut measured = 0;
    for (label, key, binary) in VARIANTS {
        if !available.contains(key) {
            result[label] = json!({"skipped":true,"reason":"not built or not available"});
            continue;
        }
        let scripting = key == "ruby";
        result[label] = json!({"class":if scripting{"scripting"}else{"compiled"},"workloads":{}});
        for (w, u) in KERNELS
            .iter()
            .zip(if scripting { SCRIPTING } else { COMPILED })
        {
            let count = if *w == "startup" {
                iters.max(10)
            } else {
                iters
            };
            let mut cmd = if scripting {
                vec!["ruby".into(), pathstr(&src.join("bench.rb"))]
            } else {
                vec![pathstr(&bin.join(binary))]
            };
            cmd.extend([w.to_string(), u.to_string()]);
            match wall(&cmd, count, Some(w)) {
                Ok((m, min)) => {
                    let mut record = json!({"units":u,"median_ms":round(m,1000.),"min_ms":round(min,1000.),"n":count,"peak_rss_kb":peak(&cmd),"s_per_Munits":round(m*1000./u as f64,10000.)});
                    if *w == "startup" {
                        record["startup_corrected_ms"] = json!(round((m - floor).max(0.), 1000.));
                    }
                    result[label]["workloads"][w] = record;
                    measured += 1;
                    println!("  {label:22} {w:12} {m:9.3} ms");
                }
                Err(e) => {
                    result[label]["workloads"][w] = json!({"failed":true,"reason":e.to_string()});
                    eprintln!("  {label} {w}: FAILED {e}");
                }
            }
        }
    }
    if measured == 0 {
        return Err("nothing was measurable; refusing to write empty results".into());
    }
    observability::write(&out, &(serde_json::to_string_pretty(&result)? + "\n"))?;
    println!("wrote {} ({measured} measured cells)", out.display());
    Ok(0)
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            if args.contains(&"--check-sources") {
                1
            } else {
                2
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_drift_and_malformed_output_fail() {
        let tmp = crate::pgo_ab::Work::new().unwrap();
        for name in SOURCES {
            fs::write(tmp.0.join(name), KERNELS.join(" ")).unwrap();
        }
        assert!(check_sources(&tmp.0).is_ok());
        fs::write(tmp.0.join("bench.rb"), "mandelbrot").unwrap();
        assert!(check_sources(&tmp.0).is_err());
        assert!(validate(b"startup\t0.001\t1.0\n", "startup").is_ok());
        assert!(validate(b"startup\tNaN\t1.0\n", "startup").is_err());
        assert!(validate(b"wrong\t0.001\t1.0\n", "startup").is_err());
        assert!(validate(b"", "startup").is_err());
    }
}
