use std::{collections::BTreeSet, path::Path, process::Command};

fn cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_tallow-forge"))
}
#[test]
fn production_ci_matrix_exactly_matches_required_offline_gates() {
    let out = cmd().args(["production-ci", "--list"]).output().unwrap();
    assert!(out.status.success());
    let gates: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    let ids: BTreeSet<_> = gates
        .iter()
        .map(|g| g["gate_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        BTreeSet::from([
            "p2-006-cargo-check",
            "p2-006-browser-contracts",
            "p2-006-request-plan-cli",
            "p2-006-request-plan-builder",
            "p2-006-request-plan-runner",
            "p2-006-extraction-rows",
            "p2-006-compliance-gate",
            "p2-006-phase1-smoke",
            "p2-006-contract-validation",
            "p2-005-benchmark-protocol",
            "p2-005-benchmark-help"
        ])
    );
    for g in gates {
        assert_eq!(g["live_safe"], true);
        for f in [
            "benchmark_all_sites",
            "run_baseline_benchmark_500",
            "run_scraping_benchmark_pack",
            "run_competitor_parity_benchmarks",
            "firecrawl-self-hosted",
            "--live",
            "--paid",
        ] {
            assert!(!g["command"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains(f));
        }
    }
}
#[test]
fn production_ci_checks_workflow_and_rejects_absent_matrix() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let workflow = root.join(".github/workflows/tallow-production-ci-gates.yml");
    let out = cmd()
        .args(["production-ci", "--check-workflow"])
        .arg(workflow)
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("required_gate_count=11"));
    // Existing non-workflow file; delegate mention in a comment cannot satisfy the gate.
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let path =
        std::env::temp_dir().join(format!("tallow-ci-{:032x}.yml", u128::from_ne_bytes(nonce)));
    std::fs::write(
        &path,
        "name: missing\njobs: {}\n# cargo forge production-ci --run\n",
    )
    .unwrap();
    let out = cmd()
        .args(["production-ci", "--check-workflow"])
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("CI workflow is missing required gates"));
    assert!(stderr.contains("p2-006-cargo-check"));
}
#[test]
fn production_ci_fails_closed_before_launching_any_command() {
    for flag in [
        "TALLOW_RUN_BROWSER_LIVE_TESTS",
        "TALLOW_RUN_LIVE_BENCHMARKS",
        "TALLOW_LIVE_BENCHMARK_APPROVAL",
        "TALLOW_ENABLE_PAID_APIS",
        "FIRECRAWL_API_KEY",
        "FIRECRAWL_TOKEN",
        "FIRECRAWL_BASE_URL",
    ] {
        let out = cmd()
            .args(["production-ci", "--run"])
            .env(flag, "present-for-fail-closed-test")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!("{flag} must be unset/false"))
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("::group::"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("present-for-fail-closed-test"));
    }
}
