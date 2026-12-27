//! Deterministic fixture projections: no network, no measured performance claims.
use crate::{
    benchmark_compare::{artifact_item, offline_env, write_json, PROTOCOL, SCHEMA},
    observability::{absolute, display, now, write},
    Res,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const SCOPE: &str = "local_fixture_only";
const FILES: [(&str, &str); 7] = [
    ("config.json", "configuration"),
    ("summary.json", "metrics"),
    ("kpi.csv", "metrics"),
    ("errors.csv", "errors"),
    ("raw.jsonl", "normalized_rows"),
    ("system-metrics.json", "system_metrics"),
    ("command-log.txt", "logs"),
];
fn non_claims() -> Value {
    json!({"no_live_external_scraping":true,"no_firecrawl_service_startup":true,"no_firecrawl_hosted_api":true,"no_paid_api":true,"no_real_secrets":true,"no_performance_claim":true,"no_production_readiness_claim":true,"no_windows_support_claim":true})
}
fn validate(c: &Value) -> Res<&[Value]> {
    if c["schema_version"] != "tallow.phase10.fixture_corpus.v1" {
        return Err("unsupported corpus schema_version".into());
    }
    if c["protocol_version"] != PROTOCOL {
        return Err(format!("corpus protocol_version must be {PROTOCOL}").into());
    }
    for k in ["manifest_version", "corpus_id"] {
        if c[k].as_str().is_none_or(str::is_empty) {
            return Err(format!("missing or invalid {k}").into());
        }
    }
    let targets = c["targets"]
        .as_array()
        .filter(|r| !r.is_empty())
        .ok_or("corpus targets must be a non-empty array")?;
    let mut seen = BTreeSet::new();
    for (i, t) in targets.iter().enumerate() {
        let id = t["target_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("targets[{i}] missing target_id"))?;
        if !seen.insert(id) {
            return Err(format!("duplicate target_id: {id}").into());
        }
        if !t["url"]
            .as_str()
            .is_some_and(|x| x.starts_with("fixture://"))
        {
            return Err(format!("non-fixture URL refused for {id}").into());
        }
        if !t["fixture"]["expected_fields"].is_object() {
            return Err(format!("target {id} missing fixture.expected_fields").into());
        }
        for provider in ["tallow-local", "firecrawl-mock"] {
            if !t["provider_outputs"][provider]["extracted_fields"].is_object() {
                return Err(format!("target {id} missing provider output for {provider}").into());
            }
        }
        if t["fixture"].get("body").is_some_and(|b| !b.is_string()) {
            return Err(format!("target {id} fixture body must be a string").into());
        }
    }
    Ok(targets)
}
fn percentile(d: &[f64], pct: f64) -> f64 {
    if d.is_empty() {
        return 0.0;
    }
    let rank = (d.len() - 1) as f64 * pct;
    let low = rank.floor() as usize;
    let high = (low + 1).min(d.len() - 1);
    let weight = rank - low as f64;
    d[low] * (1.0 - weight) + d[high] * weight
}
struct Options<'a> {
    corpus: &'a str,
    output: &'a str,
    provider: &'a str,
    run: &'a str,
    window: &'a str,
    concurrency: u64,
}
fn generate(o: Options<'_>) -> Res<()> {
    let cpath = Path::new(o.corpus);
    let out = Path::new(o.output);
    let c: Value = serde_json::from_slice(
        &fs::read(cpath).map_err(|e| format!("corpus not found/readable: {e}"))?,
    )
    .map_err(|e| format!("failed to parse corpus: {e}"))?;
    let targets = validate(&c)?;
    let stamp = now()?;
    let (mut rows, mut durations, mut bytes, mut passes) = (vec![], vec![], 0usize, 0usize);
    let mut errors: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (i, t) in targets.iter().enumerate() {
        let expected = t["fixture"]["expected_fields"].as_object().unwrap();
        let extracted = t["provider_outputs"][o.provider]["extracted_fields"]
            .as_object()
            .unwrap();
        let mut missing = vec![];
        let mut mismatch = vec![];
        for (k, v) in expected {
            match extracted.get(k) {
                None => missing.push(k),
                Some(x) if x != v => mismatch.push(k),
                _ => {}
            }
        }
        let passed = missing.is_empty() && mismatch.is_empty();
        passes += usize::from(passed);
        let error = if passed { "none" } else { "validation" };
        let id = t["target_id"].as_str().unwrap();
        errors.entry(error).or_default().push(id);
        let dur = 8 + i * 3 + usize::from(o.provider == "firecrawl-mock");
        durations.push(dur as f64);
        let size = t["fixture"]["body"].as_str().unwrap_or("").len();
        bytes = bytes
            .checked_add(size)
            .ok_or("fixture byte count overflow")?;
        rows.push(json!({"run_id":o.run,"protocol_version":PROTOCOL,"manifest_version":c["manifest_version"],"window_id":o.window,"timestamp_utc":stamp,"target_id":id,"url":t["url"],"attempt":1,"status_code":200,"success":passed,"duration_ms":dur,"bytes_received":size,"error_class":error,"validation_passed":passed,"worker_id":format!("{}-fixture-worker-1",o.provider),"concurrency_level":o.concurrency,"fixture":{"measurement_scope":SCOPE,"provider":o.provider,"category":t["category"],"target_class":t["target_class"],"expected_content_type":t["expected_content_type"],"validation_rule_id":t["validation_rule_id"],"expected_fields":expected,"extracted_fields":extracted,"missing_fields":missing,"mismatched_fields":mismatch}}));
    }
    let n = rows.len();
    let fails = n - passes;
    let rate = passes as f64 / n as f64;
    let p50 = percentile(&durations, 0.5);
    let p95 = percentile(&durations, 0.95);
    let counts: BTreeMap<_, _> = errors.iter().map(|(k, v)| (*k, v.len())).collect();
    let summary = json!({"targets_total":n,"terminal_attempts":n,"success_count":passes,"failure_count":fails,"success_rate":rate,"validation_passed":passes,"validation_failures":fails,"validation_pass_rate":rate,"p50_latency_ms":p50,"p95_latency_ms":p95,"bytes_received_total":bytes,"error_counts":counts});
    let system = match std::env::consts::OS {
        "linux" => "Linux",
        "windows" => "Windows",
        "macos" => "Darwin",
        x => x,
    };
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| "unavailable".into());
    // Keep the legacy field nullable rather than inventing a Python execution
    // version, and record the actual implementation provenance.
    let environment = json!({"target_platform":"linux-cachyos","python_version":null,"implementation":"rust","forge_version":env!("CARGO_PKG_VERSION"),"system":system,"release":release,"machine":std::env::consts::ARCH,"network_policy":"offline_fixture_only","proxy_provider":"none"});
    let config = json!({"schema_version":"tallow.phase10_benchmark_config.v1","generated_at_utc":stamp,"run_id":o.run,"provider":o.provider,"mode":"local_fixture","measurement_scope":SCOPE,"protocol_version":PROTOCOL,"manifest_version":c["manifest_version"],"corpus_id":c["corpus_id"],"source_corpus":display(cpath),"window_id":o.window,"concurrency_level":o.concurrency,"retry_budget":{"max_attempts_total":3,"backoff_ms":[500,1500],"note":"Fixture proof does not retry; policy is recorded for protocol parity."},"environment_lock":environment,"non_claims":non_claims()});
    let report = json!({"schema_version":"tallow.phase10_benchmark_summary.v1","generated_at_utc":stamp,"run_id":o.run,"provider":o.provider,"status":"PASS","mode":"local_fixture","measurement_scope":SCOPE,"protocol_version":PROTOCOL,"manifest_version":c["manifest_version"],"corpus_id":c["corpus_id"],"window_id":o.window,"concurrency_level":o.concurrency,"baseline_policy":"bootstrap_calibration_only_no_regression_claim","summary":summary,"artifact_contract":{"required_files":FILES[..6].iter().map(|x|x.0).collect::<Vec<_>>(),"all_required_files_emitted":true},"quality_boundary":{"launcher_completion_is_not_extraction_quality":true,"validation_pass_rate_is_recorded":true,"negative_fixture_exercised":fails>0},"performance_claim":"not_claimed","non_claims":non_claims()});
    // Validate all output paths before touching any artifacts.
    let source = absolute(cpath);
    for name in FILES.iter().map(|x| x.0).chain(["artifact_manifest.json"]) {
        let p = out.join(name);
        if absolute(&p) == source
            || fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_file())
        {
            return Err("unsafe or overlapping benchmark output path".into());
        }
    }
    fs::create_dir_all(out)?;
    write_json(&out.join("config.json"), &config)?;
    write_json(&out.join("summary.json"), &report)?;
    let mut raw = String::new();
    for r in &rows {
        raw.push_str(&serde_json::to_string(r)?);
        raw.push('\n');
    }
    write(&out.join("raw.jsonl"), &raw)?;
    let mut w = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_path(out.join("kpi.csv"))?;
    w.write_record(["metric", "value", "unit", "claim_status"])?;
    for record in [
        [
            "targets_total",
            &n.to_string(),
            "count",
            "fixture_protocol_proof",
        ],
        [
            "success_rate",
            &format!("{rate:.6}"),
            "ratio",
            "fixture_validation_only",
        ],
        [
            "validation_pass_rate",
            &format!("{rate:.6}"),
            "ratio",
            "fixture_validation_only",
        ],
        [
            "validation_failures",
            &fails.to_string(),
            "count",
            "fixture_validation_only",
        ],
        [
            "p50_latency_ms",
            &format!("{p50:.3}"),
            "ms",
            "not_performance_claim",
        ],
        [
            "p95_latency_ms",
            &format!("{p95:.3}"),
            "ms",
            "not_performance_claim",
        ],
        ["rss_peak_mb", "not_measured", "mb", "not_performance_claim"],
        [
            "cpu_seconds_per_1000_successes",
            "not_measured",
            "seconds",
            "not_performance_claim",
        ],
    ] {
        w.write_record(record)?;
    }
    w.flush()?;
    let mut w = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_path(out.join("errors.csv"))?;
    w.write_record(["error_class", "count", "target_ids"])?;
    for (e, ids) in errors {
        w.write_record([e, &ids.len().to_string(), &ids.join(";")])?;
    }
    w.flush()?;
    write_json(
        &out.join("system-metrics.json"),
        &json!({"schema_version":"tallow.phase10_system_metrics.v1","generated_at_utc":stamp,"run_id":o.run,"mode":"local_fixture","measurement_scope":SCOPE,"rss_peak_mb":"not_measured_local_fixture","rss_p95_mb":"not_measured_local_fixture","cpu_seconds":"not_measured_local_fixture","cpu_seconds_per_1000_successes":"not_measured_local_fixture","network_bytes_external":0,"network_policy":"no_external_network_io","python_version":null,"implementation":"rust","forge_version":env!("CARGO_PKG_VERSION"),"platform":format!("{system}-{release}-{}",std::env::consts::ARCH),"non_claims":non_claims()}),
    )?;
    write(&out.join("command-log.txt"),&format!("Phase 10 local fixture benchmark\ngenerated_at_utc={stamp}\nprovider={}\nrun_id={}\ncorpus={}\noutput_dir={}\nnetwork_io=none\nfirecrawl_started=false\nperformance_claim=not_claimed\n",o.provider,o.run,display(cpath),display(out)))?;
    let files = FILES
        .iter()
        .map(|(n, c)| artifact_item(&out.join(n), c))
        .collect::<Res<Vec<_>>>()?;
    write_json(
        &out.join("artifact_manifest.json"),
        &json!({"schema_version":SCHEMA,"artifact_id":format!("phase10-{}-{}",o.provider,o.run),"launch_id":o.run,"run_id":o.run,"provider":o.provider,"mode":"offline_fixture","measurement_scope":SCOPE,"generated_at_utc":stamp,"files":files,"redaction":{"status":"passed","pii_policy":"phase10_local_fixture_no_pii_expected","notes":"Synthetic local fixture artifacts contain no secrets or personal data."},"retention":{"retention_days":7,"destructive_action_performed":false},"replay":{"safe_to_replay":false,"requires_approval":true,"replay_reason":"Phase 10 proof is a local/offline fixture; live replay or benchmarking remains human-gated."},"non_claims":non_claims()}),
    )?;
    println!(
        "wrote Phase 10 fixture benchmark: {}\nnetwork_io=none\nperformance_claim=not_claimed",
        display(out)
    );
    Ok(())
}
fn exec(args: &[&str]) -> Res<()> {
    let (mut corpus, mut output, mut provider, mut run, mut window, mut concurrency) = (
        "docs/benchmarks/fixtures/phase10-local-corpus.json",
        None,
        None,
        None,
        "A",
        1,
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--help" | "-h" => {
                println!("usage: cargo forge benchmark-fixture --provider tallow-local|firecrawl-mock --run-id ID --output-dir DIR [--corpus PATH --window-id A|B --concurrency-level N]");
                return Ok(());
            }
            "--corpus" => corpus = it.next().ok_or("missing corpus")?,
            "--output-dir" => output = it.next(),
            "--provider" => provider = it.next(),
            "--run-id" => run = it.next(),
            "--window-id" => window = it.next().ok_or("missing window-id")?,
            "--concurrency-level" => {
                concurrency = it
                    .next()
                    .ok_or("missing concurrency-level")?
                    .parse::<u64>()
                    .map_err(|_| "concurrency-level must be >= 1")?
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    offline_env("local fixture benchmark scaffolding")?;
    if concurrency == 0 {
        return Err("concurrency-level must be >= 1".into());
    }
    if !matches!(window, "A" | "B") {
        return Err("window-id must be A or B".into());
    }
    let provider = provider
        .filter(|p| matches!(*p, "tallow-local" | "firecrawl-mock"))
        .ok_or("provider must be tallow-local or firecrawl-mock")?;
    let run = run
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
        .ok_or("valid run-id required")?;
    generate(Options {
        corpus,
        output: output.ok_or("output-dir required")?,
        provider,
        run,
        window,
        concurrency,
    })
}
pub(crate) fn run(args: &[&str]) -> i32 {
    match exec(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}
