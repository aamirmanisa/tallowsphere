//! Measure real engine invocations and report rejection, crash and parity separately.
use crate::{cross_bench, observability, pgo_ab::sha, Res};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
    time::Instant,
};
struct Case {
    label: &'static str,
    path: &'static str,
    expected_stdout: Option<&'static str>,
    expected_return: Option<i64>,
    known_jit_issue: Option<&'static str>,
}
const CASES: &[Case] = &[
    Case {
        label: "hello (trivial)",
        path: "benchmarks/run-engines/programs/hello.tl",
        expected_stdout: Some("hello\n"),
        expected_return: None,
        known_jit_issue: None,
    },
    Case {
        label: "loop 200k (compute)",
        path: "benchmarks/run-engines/programs/loop.tl",
        expected_stdout: Some("sum 19999900000\n"),
        expected_return: None,
        known_jit_issue: None,
    },
    Case {
        label: "map .set() regression pin",
        path: "tests/parity/parity_programs/06_map_mut.tl",
        expected_stdout: Some("len 10\nk3 3\nMAP_MUT_OK\n"),
        expected_return: None,
        known_jit_issue: None,
    },
    Case {
        label: "compute 3M (JIT-capable)",
        path: "benchmarks/run-engines/programs/compute.tl",
        expected_stdout: Some(""),
        expected_return: Some(4_499_998_500_000),
        known_jit_issue: None,
    },
    Case {
        label: "compute 3M + print (JIT must reject)",
        path: "benchmarks/run-engines/programs/compute_print.tl",
        expected_stdout: Some("sum 4499998500000\n"),
        expected_return: Some(4_499_998_500_000),
        known_jit_issue: Some("builtin calls unsupported; explicit rejection expected"),
    },
    Case {
        label: "jit arithmetic (JIT works)",
        path: "benchmarks/run-engines/programs/jit_arith.tl",
        expected_stdout: Some(""),
        expected_return: Some(7),
        known_jit_issue: None,
    },
    Case {
        label: "jit function call (JIT ICEs)",
        path: "benchmarks/run-engines/programs/jit_fncall.tl",
        expected_stdout: Some(""),
        expected_return: Some(5),
        known_jit_issue: Some("historical JIT ICE; unexpected crashes elsewhere are failures"),
    },
];
fn flags(engine: &str) -> Option<&'static [&'static str]> {
    match engine {
        "native" => Some(&[]),
        "interpret" => Some(&["--interpret"]),
        "cranelift" => Some(&["--backend", "cranelift"]),
        _ => None,
    }
}
fn code(status: ExitStatus) -> i32 {
    if let Some(c) = status.code() {
        return c;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        -status.signal().unwrap_or(1)
    }
    #[cfg(not(unix))]
    {
        -1
    }
}
struct Samples {
    median: f64,
    min: f64,
    stdout: BTreeSet<String>,
    stderr: BTreeSet<String>,
    rc: BTreeSet<i32>,
}
fn collect(cmd: &[String], n: usize) -> Res<Samples> {
    let mut walls = Vec::with_capacity(n);
    let (mut stdout, mut stderr, mut rc) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for _ in 0..n {
        let start = Instant::now();
        let o = Command::new(&cmd[0]).args(&cmd[1..]).output()?;
        walls.push(start.elapsed().as_secs_f64() * 1000.);
        stdout.insert(String::from_utf8(o.stdout)?);
        stderr.insert(String::from_utf8_lossy(&o.stderr).into_owned());
        rc.insert(code(o.status));
    }
    walls.sort_by(f64::total_cmp);
    let mid = walls.len() / 2;
    Ok(Samples {
        median: if walls.len().is_multiple_of(2) {
            (walls[mid - 1] + walls[mid]) / 2.
        } else {
            walls[mid]
        },
        min: walls[0],
        stdout,
        stderr,
        rc,
    })
}
fn round(v: f64) -> f64 {
    (v * 100.).round() / 100.
}
#[derive(Debug, PartialEq, Eq)]
enum Status {
    Ran,
    Rejected,
    KnownCrash,
    Failure,
}
fn classify(s: &Samples, engine: &str, case: &Case, floor: f64, rss: i64) -> (Value, Status) {
    let err = s.stderr.iter().cloned().collect::<Vec<_>>().join("\n");
    let lower = err.to_ascii_lowercase();
    let ice = lower.contains("internal compiler error");
    let rejected = err.contains("cannot run this program")
        || err.contains("built WITHOUT the `jit` feature")
        || err.contains("unknown backend");
    let mut entry = json!({"median_ms":round(s.median),"min_ms":round(s.min),"median_ms_excl_process_floor":round(s.median-floor),"stdout":s.stdout,"rc":s.rc,"peak_rss_kb":rss});
    if s.rc.len() != 1 || s.stdout.len() != 1 {
        entry["failed"] = json!(true);
        entry["reason"] = json!("unstable exit code or stdout across iterations");
        return (entry, Status::Failure);
    }
    let rc = *s.rc.first().unwrap_or(&-1);
    if ice {
        entry["internal_compiler_error"] = json!(true);
        entry["reason"] = json!("ICE — crashed, did not refuse");
        return (
            entry,
            if engine == "cranelift" && case.path.ends_with("jit_fncall.tl") && rc != 0 {
                Status::KnownCrash
            } else {
                Status::Failure
            },
        );
    }
    if rejected && rc > 0 && engine == "cranelift" {
        entry["rejected"] = json!(true);
        entry["reason"] = json!(err
            .lines()
            .find(|l| l.contains("cannot run this program")
                || l.contains("WITHOUT")
                || l.contains("unknown backend"))
            .unwrap_or("rejected")
            .trim());
        // A missing feature is an unmeasured engine, not a successful numeric execution.
        // For the arithmetic pin a feature-enabled rejection is a regression.
        if case.path.ends_with("jit_arith.tl")
            && !err.contains("built WITHOUT the `jit` feature")
            && !err.contains("unknown backend")
        {
            entry["failed"] = json!(true);
            return (entry, Status::Failure);
        }
        return (entry, Status::Rejected);
    }
    if rc != 0 {
        entry["failed"] = json!(true);
        entry["reason"] = json!(format!(
            "unexpected engine exit {rc}: {}",
            err.lines().next().unwrap_or("no diagnostic")
        ));
        return (entry, Status::Failure);
    }
    let regex = Regex::new(r"main returned (-?\d+)").unwrap();
    let returns: BTreeSet<i64> = regex
        .captures_iter(&err)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    if returns.len() == 1 {
        let val = *returns.first().unwrap();
        entry["reported_main_return"] = json!(val);
        if let Some(expected) = case.expected_return {
            entry["value_correct"] = json!(val == expected);
        }
    }
    let stdout_correct = case
        .expected_stdout
        .is_none_or(|expected| s.stdout.first().is_some_and(|o| o == expected));
    let return_wrong = returns.len() > 1 || entry["value_correct"] == false;
    // Cranelift's numeric path must emit the actual main result; other planes
    // don't necessarily expose return values, so empty stdout alone is not proof.
    let return_missing =
        engine == "cranelift" && case.expected_return.is_some() && returns.is_empty();
    if !stdout_correct || return_wrong || return_missing {
        entry["failed"] = json!(true);
        entry["reason"] = json!("incorrect output or missing/incorrect main return");
        return (entry, Status::Failure);
    }
    (entry, Status::Ran)
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = Path::new("benchmarks/run-engines");
    let (mut binary, mut iters, mut engines, mut out, mut show) = (
        PathBuf::from("/usr/local/bin/tallow"),
        5usize,
        "native,interpret",
        root.join("results.json"),
        false,
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--binary" => binary = it.next().ok_or("missing binary")?.into(),
            "--iters" => iters = it.next().ok_or("missing iterations")?.parse()?,
            "--engines" => engines = it.next().ok_or("missing engines")?,
            "--out" => {
                let p = PathBuf::from(it.next().ok_or("missing output path")?);
                out = if p.is_absolute() || p.components().count() > 1 {
                    p
                } else {
                    root.join(p)
                };
            }
            "--json" => show = true,
            "--help" => {
                println!("cargo forge engine-bench [--binary PATH --iters N --engines native,interpret,cranelift --out PATH] [--json]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    if show {
        println!("{}", fs::read_to_string(out)?);
        return Ok(0);
    }
    let engines: Vec<_> = engines
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if iters == 0
        || engines.is_empty()
        || engines.iter().any(|e| flags(e).is_none())
        || engines.iter().collect::<BTreeSet<_>>().len() != engines.len()
    {
        return Err("invalid engine list or iterations".into());
    }
    let binary = fs::canonicalize(binary)?;
    let bin = binary.to_string_lossy().into_owned();
    let floor = collect(&[bin.clone(), "--version".into()], iters.max(7))?;
    if floor.rc != BTreeSet::from([0]) {
        return Err("binary version invocation failed".into());
    }
    let mut result = json!({"_meta":{
        "harness":"cargo forge engine-bench","binary":binary,"binary_sha256":sha(&binary)?,"engines":engines,
        "kernel":cross_bench::first_line(&["uname","-r"]),"cpu":cross_bench::cpu_model(),"vcpus":std::thread::available_parallelism()?.get(),
        "loadavg_1_5_15":fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().take(3).collect::<Vec<_>>(),
        "date_utc":observability::now()?.replace('Z',"+00:00"),"iters":iters,
        "timing":"median wall of entire tallow run invocation, including native compile/link",
        "floor":"tallow --version median","process_floor_ms":round(floor.median)
    },"cases":{}});
    let (mut measured, mut failed) = (0usize, 0usize);
    for case in CASES {
        let mut rec = json!({"program":case.path,"program_sha256":sha(Path::new(case.path))?,"known_divergence":case.known_jit_issue.is_some(),"expected_main_return":case.expected_return,"engines":{}});
        let mut outputs = BTreeSet::new();
        let mut ran = 0;
        let mut bad = false;
        let mut known = false;
        for engine in &engines {
            let mut cmd = vec![bin.clone(), "run".into()];
            cmd.extend(flags(engine).unwrap().iter().map(|s| s.to_string()));
            cmd.push(case.path.into());
            let samples = collect(&cmd, iters)?;
            let (entry, status) = classify(
                &samples,
                engine,
                case,
                floor.median,
                cross_bench::peak(&cmd),
            );
            match status {
                Status::Ran => {
                    ran += 1;
                    measured += 1;
                    outputs.insert(samples.stdout.first().cloned().unwrap_or_default());
                }
                Status::Rejected => {}
                Status::KnownCrash => {
                    known = true;
                }
                Status::Failure => {
                    bad = true;
                    failed += 1;
                    eprintln!("  {} [{engine}]: {}", case.label, entry["reason"]);
                }
            }
            println!("  {} [{engine}]: {status:?}", case.label);
            rec["engines"][*engine] = entry;
        }
        let agree = outputs.len() <= 1 && !bad;
        if !agree && !bad {
            failed += 1;
        }
        rec["engines_agree"] = json!(agree);
        rec["parity_observed"] = json!(ran >= 2 && agree);
        rec["divergence_status"] = json!(if !agree {
            "UNEXPECTED divergence or failure"
        } else if known {
            "KNOWN JIT ICE reproduced"
        } else if ran >= 2 {
            "engines agree"
        } else if ran == 1 {
            "single successful engine; parity unverified"
        } else {
            "no successful engine"
        });
        result["cases"][case.label] = rec;
    }
    observability::write(&out, &(serde_json::to_string_pretty(&result)? + "\n"))?;
    println!(
        "wrote {} ({measured} successful engine/case cells; {failed} failures)",
        out.display()
    );
    Ok(if failed > 0 {
        1
    } else if measured == 0 {
        2
    } else {
        0
    })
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
#[cfg(test)]
mod tests {
    use super::*;
    fn samples(rc: i32, stdout: &str, stderr: &str) -> Samples {
        Samples {
            median: 1.,
            min: 1.,
            stdout: BTreeSet::from([stdout.into()]),
            stderr: BTreeSet::from([stderr.into()]),
            rc: BTreeSet::from([rc]),
        }
    }
    #[test]
    fn engine_rejections_and_crashes_never_masquerade_as_success() {
        assert_eq!(
            classify(
                &samples(1, "", "cannot run this program"),
                "cranelift",
                &CASES[0],
                0.,
                -1
            )
            .1,
            Status::Rejected
        );
        assert_eq!(
            classify(&samples(1, "", "same failure"), "native", &CASES[0], 0., -1).1,
            Status::Failure
        );
        assert_eq!(
            classify(
                &samples(-6, "", "internal compiler error"),
                "cranelift",
                &CASES[6],
                0.,
                -1
            )
            .1,
            Status::KnownCrash
        );
        assert_eq!(
            classify(
                &samples(-6, "", "internal compiler error"),
                "native",
                &CASES[6],
                0.,
                -1
            )
            .1,
            Status::Failure
        );
        assert_eq!(
            classify(
                &samples(0, "", "main returned 7"),
                "cranelift",
                &CASES[5],
                0.,
                -1
            )
            .1,
            Status::Ran
        );
        assert_eq!(
            classify(
                &samples(0, "", "main returned 8"),
                "cranelift",
                &CASES[5],
                0.,
                -1
            )
            .1,
            Status::Failure
        );
        assert_eq!(
            classify(&samples(0, "", ""), "cranelift", &CASES[5], 0., -1).1,
            Status::Failure
        );
        assert_eq!(
            classify(&samples(0, "wrong", ""), "native", &CASES[0], 0., -1).1,
            Status::Failure
        );
    }
}
