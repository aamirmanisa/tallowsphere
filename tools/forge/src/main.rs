use serde_json::Value;
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};
type Res<T> = Result<T, Box<dyn std::error::Error>>;
mod bbs_vectors;
mod benchmark_compare;
mod benchmark_fixture;
#[path = "../../../src/gate/bom_cli.rs"]
mod bom_cli;
mod build_timings;
mod claims_ledger;
mod compliance;
mod conformance;
mod contracts;
mod copy_bench;
mod copy_dataset;
mod cross_bench;
#[path = "../../../src/gate/crypto_inventory.rs"]
mod crypto_inventory;
mod engine_bench;
mod extraction_rows;
mod fastpath_audit;
mod fixture_server;
mod inventory;
mod llm_matrix;
mod observability;
mod perf;
mod perf_gate;
mod pgo_ab;
mod phase7;
mod production_ci;
mod queue_scheduler;
mod release_fixture;
mod request_builder;
mod request_runner;
mod research_package;
mod rss_study;
#[path = "../../../src/gate/sbom.rs"]
mod sbom;
mod shell_evidence;
mod smoke_ladder;
mod stdlib_surface;
mod verify_assets;
fn engine() -> PathBuf {
    env::var_os("TALLOW_BIN").map_or_else(|| "target/debug/tallow".into(), PathBuf::from)
}
fn run(cmd: &mut Command) -> Res<()> {
    eprintln!("{cmd:?}");
    let start = Instant::now();
    let status = cmd.status()?;
    eprintln!("{status} in {:.2?}", start.elapsed());
    if !status.success() {
        return Err(format!("{cmd:?} failed").into());
    }
    Ok(())
}
fn capture(program: &str, args: &[&str]) -> Res<String> {
    let o = Command::new(program).args(args).output()?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).into_owned().into());
    }
    Ok(String::from_utf8(o.stdout)?)
}
fn jobs() -> Res<usize> {
    let cpu = std::thread::available_parallelism()?.get();
    let mem = fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map_or(cpu.min(4), |v| (v / 1_610_612_736).max(1));
    let n = env::var("FORGE_JOBS").map_or(Ok(cpu.min(mem)), |v| v.parse())?;
    if n == 0 {
        return Err("FORGE_JOBS must be positive".into());
    }
    Ok(n)
}
fn cargo(args: &[&str]) -> Res<()> {
    let n = jobs()?.to_string();
    let mut cmd = Command::new("cargo");
    cmd.args(args)
        .env("CARGO_BUILD_JOBS", &n)
        .env("RUST_TEST_THREADS", &n)
        .env("RAYON_NUM_THREADS", &n)
        .env("NEXTEST_TEST_THREADS", &n);
    if env::var_os("RUSTC_WRAPPER").is_none()
        && env::var_os("CARGO_BUILD_RUSTC_WRAPPER").is_none()
        && env::var_os("FORGE_SCCACHE").is_some_and(|s| s == "1")
    {
        cmd.env("RUSTC_WRAPPER", "sccache");
    }
    run(&mut cmd)
}
fn select(packages: &[Value], paths: &[&str]) -> Res<BTreeSet<String>> {
    let mut chosen = BTreeSet::new();
    for path in paths {
        let mut components = path.split("/");
        if components.next() != Some("crates") {
            return Ok(BTreeSet::new());
        }
        let Some(name) = components.next() else {
            return Ok(BTreeSet::new());
        };
        if components.next() != Some("src") || components.next().is_none() {
            return Ok(BTreeSet::new());
        }
        let dir = Path::new("crates").join(name);
        let Some(pkg) = packages.iter().find(|p| {
            p["manifest_path"]
                .as_str()
                .and_then(|s| Path::new(s).parent())
                .is_some_and(|d| d.ends_with(&dir))
        }) else {
            return Ok(BTreeSet::new());
        };
        chosen.insert(pkg["name"].as_str().ok_or("missing name")?.to_string());
    }
    loop {
        let before = chosen.len();
        for p in packages {
            if p["dependencies"]
                .as_array()
                .ok_or("missing dependencies")?
                .iter()
                .any(|d| d["name"].as_str().is_some_and(|s| chosen.contains(s)))
            {
                chosen.insert(p["name"].as_str().ok_or("missing name")?.into());
            }
        }
        if chosen.len() == before {
            return Ok(chosen);
        }
    }
}
fn affected() -> Res<BTreeSet<String>> {
    let base = env::var("FORGE_BASE").unwrap_or_else(|_| "HEAD".into());
    let rev = capture(
        "git",
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
    )?;
    let mut files = capture(
        "git",
        &[
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            rev.trim(),
            "--",
        ],
    )?;
    files += &capture("git", &["ls-files", "--others", "--exclude-standard", "-z"])?;
    let metadata: Value = serde_json::from_str(&capture(
        "cargo",
        &["metadata", "--no-deps", "--locked", "--format-version", "1"],
    )?)?;
    select(
        metadata["packages"].as_array().ok_or("missing packages")?,
        &files.split_terminator('\0').collect::<Vec<_>>(),
    )
}
fn test(mode: &str) -> Res<()> {
    let selected = if mode == "--affected" {
        affected()?
    } else {
        BTreeSet::new()
    };
    let mut scope = Vec::new();
    if selected.is_empty() {
        scope.push("--workspace")
    } else {
        for s in &selected {
            scope.extend(["-p", s])
        }
    }
    let mut args = if env::var_os("FORGE_NEXTEST").is_some_and(|s| s == "1") {
        vec!["nextest", "run"]
    } else {
        vec!["test"]
    };
    args.extend(["--locked", "--no-fail-fast", "--lib", "--bins"]);
    args.extend_from_slice(&scope);
    eprintln!("Native unit and doc tests only. Integration parity is pending migration.");
    cargo(&args)?;
    let mut doc = vec!["test", "--locked", "--doc", "--no-fail-fast"];
    doc.extend(scope);
    cargo(&doc)
}
fn audit() -> Res<()> {
    for args in [
        &["ffi-symbols"][..],
        &["capability-registry"],
        &["census-page-methods"],
        &["census-surface"],
        &["panic-policy"],
        &["docs-examples"],
        &["sbom", "--check", "scripts/sbom.snapshot.json"],
        &[
            "crypto-inventory",
            "--check",
            "scripts/crypto-inventory.json",
        ],
    ] {
        run(Command::new(engine()).arg("gate").args(args))?
    }
    Ok(())
}
fn sync() -> Res<()> {
    let spec: Value = serde_json::from_slice(&fs::read(
        PathBuf::from(env::var("TALLOW_LANGUAGE_DIR")?).join("spec/generated.json"),
    )?)?;
    let workflow = fs::read_to_string(
        PathBuf::from(env::var("TALLOW_COPY_DIR")?).join(".github/workflows/ci.yml"),
    )?;
    let copy = workflow
        .lines()
        .find_map(|l| l.trim().strip_prefix("TALLOW_ENGINE_SHA:"))
        .ok_or("missing copy pin")?
        .trim();
    let lang = spec["engine_sha"].as_str().ok_or("missing language pin")?;
    let head = capture("git", &["rev-parse", "HEAD"])?;
    println!("Language {lang}\nCopy {copy}\nEngine {head}");
    if lang != copy || head.trim() != lang {
        return Err("engine pins differ".into());
    }
    Ok(())
}
fn main() -> Res<()> {
    let a = env::args().skip(1).collect::<Vec<_>>();
    let args = a.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["bbs-extract-vectors", rest @ ..] => bbs_vectors::run(rest),
        ["pgo-ab", rest @ ..] => std::process::exit(pgo_ab::run(rest)),
        ["cross-bench", rest @ ..] => std::process::exit(cross_bench::run(rest)),
        ["engine-bench", rest @ ..] => std::process::exit(engine_bench::run(rest)),
        ["production-ci", rest @ ..] => std::process::exit(production_ci::run(rest)),
        ["phase1-smoke", rest @ ..] => std::process::exit(smoke_ladder::run(rest)),
        ["validate-contracts", rest @ ..] => std::process::exit(contracts::run(rest)),
        ["compliance-gate", rest @ ..] => std::process::exit(compliance::run(rest)),
        ["benchmark-compare", rest @ ..] => std::process::exit(benchmark_compare::run(rest)),
        ["benchmark-fixture", rest @ ..] => std::process::exit(benchmark_fixture::run(rest)),
        ["build-timings", rest @ ..] => build_timings::run(rest),
        ["rss-24h", rest @ ..] => std::process::exit(rss_study::run(rest)),
        ["build-request-plan", rest @ ..] => std::process::exit(request_builder::run(rest)),
        ["queue-scheduler", rest @ ..] => std::process::exit(queue_scheduler::run(rest)),
        ["claims-ledger", rest @ ..] => std::process::exit(claims_ledger::run(rest)),
        ["verify-assets", rest @ ..] => std::process::exit(verify_assets::run(rest)),
        ["egress-evidence", rest @ ..] => shell_evidence::egress_evidence(rest),
        ["validate-json", rest @ ..] => shell_evidence::validate_json(rest),
        ["request-runner", rest @ ..] => std::process::exit(request_runner::run(rest)),
        ["research-package", rest @ ..] => std::process::exit(research_package::run(rest)),
        ["validate-extraction-rows", rest @ ..] => std::process::exit(extraction_rows::run(rest)),
        ["stdlib-surface", rest @ ..] => std::process::exit(stdlib_surface::run(rest)),
        ["llm-verify-matrix", rest @ ..] => std::process::exit(llm_matrix::run(rest)),
        ["fastpath-audit", rest @ ..] => std::process::exit(fastpath_audit::run(rest)),
        ["release-fixture", rest @ ..] => release_fixture::run(rest, false),
        ["release-serve", rest @ ..] => release_fixture::run(rest, true),
        ["copy-dataset", rest @ ..] => std::process::exit(copy_dataset::run(rest)),
        ["copy-bench", rest @ ..] => std::process::exit(copy_bench::run(rest)),
        ["sbom", ..] => std::process::exit(bom_cli::run_sbom(&env::current_dir()?, &a[1..])),
        ["crypto-inventory", ..] => {
            std::process::exit(bom_cli::run_crypto_inventory(&env::current_dir()?, &a[1..]))
        }
        ["inventory", rest @ ..] => inventory::run(rest),
        ["perf", rest @ ..] => perf::run(rest),
        ["perf-gate", rest @ ..] => perf_gate::run(rest),
        [command @ ("metrics" | "dashboard"), rest @ ..] => observability::run(command, rest),
        ["mock-server", rest @ ..] => fixture_server::run(rest),
        ["replay", rest @ ..] => std::process::exit(phase7::replay(rest)?),
        ["bundle", rest @ ..] => std::process::exit(phase7::bundle(rest)?),
        ["check"] => cargo(&[
            "check",
            "--locked",
            "--workspace",
            "--all-targets",
            "--timings",
        ]),
        ["test"] | ["test", "--workspace"] => test("--workspace"),
        ["test", "--affected"] => test("--affected"),
        ["plan"] => {
            let s = affected()?;
            if s.is_empty() {
                println!("workspace")
            } else {
                println!("{s:?}")
            }
            Ok(())
        }
        ["benchmark"] => cargo(&["bench", "--locked", "--bench", "reliability_bench"]),
        ["release"] => cargo(&["build", "--locked", "--workspace", "--release", "--timings"]),
        ["audit"] => audit(),
        ["conformance"] => conformance::run(),
        ["sync"] => sync(),
        ["verify"] => {
            cargo(&["build", "--workspace", "--locked", "--timings"])?;
            test("--workspace")?;
            audit()?;
            conformance::run()?;
            sync()?;
            println!("Native checks complete. Legacy integration checks remain separate.");
            Ok(())
        }
        ["status"] => {
            println!(
                "Phase 00A open. {} workers. Native integration parity pending.",
                jobs()?
            );
            Ok(())
        }
        _ => Err("see tools/forge/README.md for cargo forge commands".into()),
    }
}
#[test]
fn closure() {
    use serde_json::json;
    let packages = [
        json!({"name":"a","manifest_path":"/r/crates/a/Cargo.toml","dependencies":[]}),
        json!({"name":"b","manifest_path":"/r/crates/b/Cargo.toml","dependencies":[{"name":"a"}]}),
        json!({"name":"c","manifest_path":"/r/Cargo.toml","dependencies":[{"name":"b"}]}),
    ];
    assert_eq!(
        select(&packages, &["crates/a/src/lib.rs"]).unwrap().len(),
        3
    );
    assert_eq!(
        select(&packages, &["crates/b/src/lib.rs"]).unwrap().len(),
        2
    );
    for path in [
        "Cargo.lock",
        "crates/a/build.rs",
        "crates/unknown/src/lib.rs",
    ] {
        assert!(select(&packages, &[path]).unwrap().is_empty())
    }
}
