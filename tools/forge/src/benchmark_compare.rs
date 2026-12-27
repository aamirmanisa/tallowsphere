//! Offline-only fixture comparison. No service, credentials or network I/O.
use crate::{
    observability::{absolute, display, now, truth, write},
    pgo_ab::sha,
    Res,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub(crate) const PROTOCOL: &str = "1.0-local-offline";
pub(crate) const SCHEMA: &str = "tallow.artifact_manifest.v1";
pub(crate) const LIVE_FLAGS: [&str; 6] = [
    "TALLOW_RUN_LIVE_BENCHMARKS",
    "TALLOW_LIVE_BENCHMARK_APPROVAL",
    "TALLOW_ENABLE_PAID_APIS",
    "FIRECRAWL_API_KEY",
    "FIRECRAWL_TOKEN",
    "FIRECRAWL_BASE_URL",
];
pub(crate) fn offline_env(purpose: &str) -> Res<()> {
    let mut errors = vec![];
    for flag in LIVE_FLAGS {
        if std::env::var_os(flag).is_some_and(|v| {
            !matches!(
                v.to_string_lossy().trim().to_ascii_lowercase().as_str(),
                "" | "0" | "false" | "no" | "off"
            )
        }) {
            errors.push(format!("{flag} must be unset/false for {purpose}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n").into())
    }
}
fn non_claims() -> Value {
    json!({"no_live_external_scraping":true,"no_live_firecrawl":true,"no_firecrawl_service_startup":true,"no_firecrawl_hosted_api":true,"no_paid_api":true,"no_real_secrets":true,"no_performance_claim":true,"no_provider_superiority_claim":true,"no_production_readiness_claim":true,"no_windows_support_claim":true})
}
pub(crate) fn write_json(path: &Path, v: &Value) -> Res<()> {
    write(path, &(serde_json::to_string_pretty(v)? + "\n"))
}
fn read_json(path: &Path) -> Res<Value> {
    let value: Value = serde_json::from_slice(&fs::read(path)?)?;
    if !value.is_object() {
        return Err(format!("expected object: {}", display(path)).into());
    }
    Ok(value)
}
pub(crate) fn artifact_item(path: &Path, class: &str) -> Res<Value> {
    Ok(
        json!({"path":display(path),"artifact_class":class,"exists":true,"size_bytes":fs::metadata(path)?.len(),"sha256":sha(path)?,"redaction_status":"no_sensitive_data_expected_local_fixture"}),
    )
}
// A fixture manifest must authenticate the exact local run files, not arbitrary
// referenced paths. This also prevents untrusted manifests opening secret files
// elsewhere on the machine.
fn verify_manifest(path: &Path) -> Res<BTreeSet<PathBuf>> {
    let m = read_json(path)?;
    if m["schema_version"] != SCHEMA {
        return Err("unexpected schema_version".into());
    }
    let files = m["files"]
        .as_array()
        .filter(|x| !x.is_empty())
        .ok_or("manifest files must be a non-empty array")?;
    let root = fs::canonicalize(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?;
    let mut seen = BTreeSet::new();
    for f in files {
        let raw = f["path"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("manifest file entry must have a path")?;
        let p = Path::new(raw);
        let canonical = fs::canonicalize(p).map_err(|_| format!("missing file: {raw}"))?;
        if !canonical.starts_with(&root) || !fs::symlink_metadata(p)?.file_type().is_file() {
            return Err(format!("manifest file outside run or not a regular file: {raw}").into());
        }
        if !seen.insert(canonical.clone()) {
            return Err(format!("duplicate manifest file: {raw}").into());
        }
        if f["size_bytes"] != fs::metadata(&canonical)?.len() {
            return Err(format!("size mismatch: {raw}").into());
        }
        if f["sha256"] != sha(&canonical)? {
            return Err(format!("sha256 mismatch: {raw}").into());
        }
    }
    Ok(seen)
}
struct Run {
    dir: PathBuf,
    config: Value,
    rows: BTreeMap<String, Value>,
}
fn load_run(dir: &Path, expected: &str) -> Res<Run> {
    let files = verify_manifest(&dir.join("artifact_manifest.json")).map_err(|e| {
        format!(
            "input artifact manifest failed verification for {}: {e}",
            display(dir)
        )
    })?;
    for name in ["config.json", "summary.json", "raw.jsonl"] {
        if !files.contains(&fs::canonicalize(dir.join(name))?) {
            return Err(format!("required input file not covered by manifest: {name}").into());
        }
    }
    let config = read_json(&dir.join("config.json"))?;
    let summary = read_json(&dir.join("summary.json"))?;
    if config["provider"] != expected {
        return Err(format!("expected provider {expected} in {}", display(dir)).into());
    }
    if config["mode"] != "local_fixture" || summary["mode"] != "local_fixture" {
        return Err("input run is not local_fixture mode".into());
    }
    if config["protocol_version"] != PROTOCOL || summary["protocol_version"] != PROTOCOL {
        return Err(format!("input run is not protocol {PROTOCOL}").into());
    }
    for key in ["corpus_id", "manifest_version", "run_id"] {
        if config[key].as_str().is_none_or(str::is_empty) {
            return Err(format!("missing or invalid config {key}").into());
        }
    }
    let mut rows = BTreeMap::new();
    for (i, l) in fs::read_to_string(dir.join("raw.jsonl"))?
        .lines()
        .enumerate()
    {
        if l.trim().is_empty() {
            continue;
        }
        let row: Value = serde_json::from_str(l)
            .map_err(|e| format!("invalid JSONL in {}:{}: {e}", display(dir), i + 1))?;
        if !row["url"]
            .as_str()
            .is_some_and(|s| s.starts_with("fixture://"))
        {
            return Err(format!("input run contains non-fixture URL: {}", display(dir)).into());
        }
        let id = row["target_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("missing target_id")?
            .to_owned();
        if rows.insert(id, row).is_some() {
            return Err("duplicate target_id in fixture run".into());
        }
    }
    if rows.is_empty() {
        return Err("empty fixture run".into());
    }
    Ok(Run {
        dir: dir.to_owned(),
        config,
        rows,
    })
}
fn compare(t: &Run, f: &Run, out: &Path) -> Res<()> {
    if t.config["corpus_id"] != f.config["corpus_id"] {
        return Err("corpus mismatch".into());
    }
    if t.config["manifest_version"] != f.config["manifest_version"] {
        return Err("manifest mismatch".into());
    }
    if t.rows.keys().ne(f.rows.keys()) {
        return Err("target coverage mismatch between tallow-local and firecrawl-mock runs".into());
    }
    let (mut v, mut p, mut e) = (0, 0, 0);
    let mut rows = vec![];
    for (id, a) in &t.rows {
        let b = &f.rows[id];
        let (av, bv) = (
            truth(&a["validation_passed"]),
            truth(&b["validation_passed"]),
        );
        let empty = json!({});
        let af = a["fixture"].get("extracted_fields").unwrap_or(&empty);
        let bf = b["fixture"].get("extracted_fields").unwrap_or(&empty);
        let (vp, fp, ep) = (av == bv, af == bf, a["error_class"] == b["error_class"]);
        v += usize::from(vp);
        p += usize::from(fp);
        e += usize::from(ep);
        rows.push(json!({"target_id":id,"category":a["fixture"]["category"],"expected_fields":a["fixture"].get("expected_fields").unwrap_or(&empty),"tallow_validation_passed":av,"firecrawl_validation_passed":bv,"validation_parity":vp,"field_parity":fp,"error_class_parity":ep,"tallow_error_class":a["error_class"],"firecrawl_error_class":b["error_class"]}));
    }
    let n = rows.len();
    let status = if v == n && p == n && e == n {
        "PASS"
    } else {
        "WARN"
    };
    let stamp = now()?;
    let corpus = &t.config["corpus_id"];
    let parity =
        |count: usize| json!({"matching_targets":count,"target_count":n,"all_match":count==n});
    let payload = json!({"schema_version":"tallow.phase10_firecrawl_comparison.v1","generated_at_utc":stamp,"status":status,"comparison_mode":"offline_fixture","tallow_mode":"local_fixture","firecrawl_mode":"mock_fixture_projection","protocol_version":PROTOCOL,"manifest_version":t.config["manifest_version"],"corpus_id":corpus,"inputs":{"tallow_run_dir":display(&t.dir),"firecrawl_run_dir":display(&f.dir),"tallow_run_id":t.config["run_id"],"firecrawl_run_id":f.config["run_id"]},"target_coverage":{"target_count":n,"all_target_ids_match":true},"validation_parity":parity(v),"field_parity":parity(p),"error_class_parity":parity(e),"speed_cost_claim":"not_claimed","performance_claim":"not_claimed","rows":rows,"non_claims":non_claims()});
    let abs = absolute(out);
    if [absolute(&t.dir), absolute(&f.dir)]
        .iter()
        .any(|p| abs.starts_with(p) || p.starts_with(&abs))
    {
        return Err("output directory overlaps input run".into());
    }
    fs::create_dir_all(out)?;
    for name in [
        "comparison.json",
        "comparison.csv",
        "comparison.md",
        "artifact_manifest.json",
    ] {
        if fs::symlink_metadata(out.join(name)).is_ok_and(|m| !m.file_type().is_file()) {
            return Err("unsafe comparison output path".into());
        }
    }
    write_json(&out.join("comparison.json"), &payload)?;
    let cols = [
        "target_id",
        "tallow_validation_passed",
        "firecrawl_validation_passed",
        "validation_parity",
        "field_parity",
        "error_class_parity",
    ];
    let mut w = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_path(out.join("comparison.csv"))?;
    w.write_record(cols)?;
    for r in &rows {
        w.write_record(cols.iter().map(|&c| {
            if c == "target_id" {
                r[c].as_str().unwrap_or("")
            } else if r[c] == true {
                "True"
            } else {
                "False"
            }
        }))?;
    }
    w.flush()?;
    write(&out.join("comparison.md"),&format!("# Phase 10 Offline Tallow vs Firecrawl Fixture Comparison\n\nStatus: `{status}`\n\nComparison mode: `offline_fixture`\nFirecrawl mode: `mock_fixture_projection`\nProtocol version: `{PROTOCOL}`\nCorpus: `{}`\n\n## Results\n\n- Targets compared: {n}\n- Validation parity: {v}/{n}\n- Extracted-field parity: {p}/{n}\n- Error-class parity: {e}/{n}\n\n## Non-claims\n\n- Firecrawl service was not started.\n- Firecrawl hosted/cloud API was not called.\n- No live external scraping or crawling was performed.\n- No paid API, proxy, credential, or secret was used.\n- No throughput, latency, cost, vendor superiority, or production readiness claim is made.\n- This comparison is a fixture-schema and validation-parity proof only.\n",corpus.as_str().unwrap_or_default()))?;
    let files = [
        artifact_item(&out.join("comparison.json"), "comparison_report")?,
        artifact_item(&out.join("comparison.csv"), "comparison_rows")?,
        artifact_item(&out.join("comparison.md"), "comparison_summary")?,
    ];
    write_json(
        &out.join("artifact_manifest.json"),
        &json!({"schema_version":SCHEMA,"artifact_id":"phase10-offline-firecrawl-comparison","launch_id":"phase10-offline-firecrawl-comparison","run_id":"phase10-offline-firecrawl-comparison","mode":"offline_fixture","measurement_scope":"local_fixture_only","generated_at_utc":stamp,"files":files,"input_manifests":[display(&t.dir.join("artifact_manifest.json")),display(&f.dir.join("artifact_manifest.json"))],"redaction":{"status":"passed","pii_policy":"phase10_local_fixture_no_pii_expected","notes":"Offline fixture comparison contains only synthetic benchmark rows."},"retention":{"retention_days":7,"destructive_action_performed":false},"replay":{"safe_to_replay":false,"requires_approval":true,"replay_reason":"Live Firecrawl or Tallow benchmarking remains human-gated."},"non_claims":non_claims()}),
    )?;
    println!("wrote Phase 10 offline comparison: {}\ncomparison_mode=offline_fixture\nperformance_claim=not_claimed",display(out));
    Ok(())
}
fn execute(args: &[&str]) -> Res<()> {
    let (mut t, mut f, mut o, mut verify) = (None, None, None, None);
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        let slot = match a {
            "--tallow-run-dir" => &mut t,
            "--firecrawl-run-dir" => &mut f,
            "--output-dir" => &mut o,
            "--verify-manifest" => &mut verify,
            "--help" | "-h" => {
                println!("usage: cargo forge benchmark-compare [--tallow-run-dir DIR --firecrawl-run-dir DIR --output-dir DIR] [--verify-manifest PATH]");
                return Ok(());
            }
            _ => return Err(format!("unknown argument {a}").into()),
        };
        *slot = Some(it.next().ok_or("missing argument value")?);
    }
    offline_env("offline benchmark comparison")?;
    if let Some(p) = verify {
        verify_manifest(Path::new(p))?;
        println!("artifact manifest verified: {p}");
        return Ok(());
    }
    let (Some(t), Some(f), Some(o)) = (t, f, o) else {
        return Err("--tallow-run-dir, --firecrawl-run-dir, and --output-dir are required unless --verify-manifest is used".into());
    };
    compare(
        &load_run(Path::new(t), "tallow-local")?,
        &load_run(Path::new(f), "firecrawl-mock")?,
        Path::new(o),
    )
}
pub(crate) fn run(args: &[&str]) -> i32 {
    match execute(args) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}
