//! P2-006 production gate matrix. Transitional Python regression commands remain
//! until their corresponding suites have native replacements.
use crate::Res;
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

struct Gate {
    id: &'static str,
    card: &'static str,
    command: &'static str,
}
const GATES: &[Gate] = &[
    Gate {
        id: "p2-006-cargo-check",
        card: "P2-006",
        command: "cargo check --locked",
    },
    Gate {
        id: "p2-006-browser-contracts",
        card: "P2-006",
        command: "cargo test --locked --test browser_contracts",
    },
    Gate {
        id: "p2-006-request-plan-cli",
        card: "P2-006",
        command: "cargo test --locked --test request_plan_cli -- --nocapture",
    },
    Gate {
        id: "p2-006-request-plan-builder",
        card: "P2-006",
        command:
            "cargo test --locked --manifest-path tools/forge/Cargo.toml --test request_builder",
    },
    Gate {
        id: "p2-006-request-plan-runner",
        card: "P2-006",
        command: "cargo test --locked --manifest-path tools/forge/Cargo.toml --test request_runner",
    },
    Gate {
        id: "p2-006-extraction-rows",
        card: "P2-006",
        command:
            "cargo test --locked --manifest-path tools/forge/Cargo.toml --test extraction_rows",
    },
    Gate {
        id: "p2-006-compliance-gate",
        card: "P2-006",
        command: "cargo test --locked --manifest-path tools/forge/Cargo.toml --test compliance",
    },
    Gate {
        id: "p2-006-phase1-smoke",
        card: "P2-006",
        command: "cargo forge phase1-smoke",
    },
    Gate {
        id: "p2-006-contract-validation",
        card: "P2-006",
        command: "cargo forge validate-contracts",
    },
    Gate {
        id: "p2-005-benchmark-protocol",
        card: "P2-005",
        command:
            "cargo test --locked --manifest-path tools/forge/Cargo.toml --test benchmark_compare",
    },
    Gate {
        id: "p2-005-benchmark-help",
        card: "P2-005",
        command: "cargo forge benchmark-fixture --help",
    },
];
const LIVE_FLAGS: &[&str] = &[
    "TALLOW_RUN_BROWSER_LIVE_TESTS",
    "TALLOW_RUN_LIVE_BENCHMARKS",
    "TALLOW_LIVE_BENCHMARK_APPROVAL",
    "TALLOW_ENABLE_PAID_APIS",
    "FIRECRAWL_API_KEY",
    "FIRECRAWL_TOKEN",
    "FIRECRAWL_BASE_URL",
];
const FORBIDDEN: &[&str] = &[
    "benchmark_all_sites",
    "run_baseline_benchmark_500",
    "run_scraping_benchmark_pack",
    "run_competitor_parity_benchmarks",
    "firecrawl-self-hosted",
    "--live",
    "--paid",
];
fn is_false(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "off"
    )
}
fn environment_errors() -> Vec<String> {
    let mut errors = Vec::new();
    for flag in LIVE_FLAGS {
        if std::env::var_os(flag).is_some_and(|value| !is_false(&value.to_string_lossy())) {
            errors.push(format!("{flag} must be unset/false for default CI gates"));
        }
    }
    for gate in GATES {
        for fragment in FORBIDDEN {
            if gate.command.to_ascii_lowercase().contains(fragment) {
                errors.push(format!(
                    "forbidden live/paid command fragment in {}: {fragment}",
                    gate.id
                ));
            }
        }
    }
    errors
}
fn root() -> Res<PathBuf> {
    let cwd = std::env::current_dir()?;
    for start in [&cwd, Path::new(env!("CARGO_MANIFEST_DIR"))] {
        if let Some(root) = start
            .ancestors()
            .find(|p| p.join("Cargo.toml").is_file() && p.join("scripts").is_dir())
        {
            return Ok(root.to_owned());
        }
    }
    Err("could not locate repo root".into())
}
fn check_workflow(path: &Path) -> Res<i32> {
    let content = std::fs::read_to_string(path)?;
    let commands: Vec<_> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.strip_prefix("run: ").unwrap_or(line))
        .collect();
    if !commands.contains(&"cargo forge production-ci --run") {
        let missing: Vec<_> = GATES
            .iter()
            .filter(|g| !commands.contains(&g.command))
            .collect();
        if !missing.is_empty() {
            eprintln!("CI workflow is missing required gates:");
            for gate in missing {
                eprintln!("- {}: {}", gate.id, gate.command);
            }
            return Ok(2);
        }
    }
    println!(
        "CI workflow gate check passed: {}\nrequired_gate_count={}",
        path.display(),
        GATES.len()
    );
    Ok(0)
}
fn run_inner(args: &[&str]) -> Res<i32> {
    match args {
        ["--list"] => {
            let list: Vec<_> = GATES
                .iter()
                .map(|g| json!({"gate_id":g.id,"card":g.card,"command":g.command,"live_safe":true}))
                .collect();
            println!("{}", serde_json::to_string_pretty(&list)?);
            Ok(0)
        }
        ["--check-workflow", path] => check_workflow(Path::new(path)),
        ["--run"] => {
            let errors = environment_errors();
            if !errors.is_empty() {
                for error in errors {
                    eprintln!("{error}");
                }
                return Ok(2);
            }
            let root = root()?;
            for gate in GATES {
                println!("::group::{}\n$ {}", gate.id, gate.command);
                let mut words = gate.command.split_whitespace();
                let status = Command::new(words.next().ok_or("empty gate")?)
                    .args(words)
                    .current_dir(&root)
                    .env("TALLOW_RUN_BROWSER_LIVE_TESTS", "0")
                    .env("TALLOW_RUN_LIVE_BENCHMARKS", "0")
                    .env("FIRECRAWL_DISABLED", "1")
                    .env(
                        "RUST_MIN_STACK",
                        std::env::var_os("RUST_MIN_STACK").unwrap_or_else(|| "8388608".into()),
                    )
                    .status();
                println!("::endgroup::");
                let status = status?;
                if !status.success() {
                    eprintln!("gate failed: {} ({status})", gate.id);
                    return Ok(status.code().unwrap_or(1));
                }
            }
            println!("all Tallow production CI gates passed");
            Ok(0)
        }
        _ => {
            println!("cargo forge production-ci --list | --check-workflow PATH | --run");
            Ok(if args == ["--help"] || args == ["-h"] {
                0
            } else {
                2
            })
        }
    }
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}
