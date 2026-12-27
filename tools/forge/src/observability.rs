// Local, read-only report aggregation; never executes the requests.
use super::Res;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
type Counts = BTreeMap<String, u64>;

fn increment(counts: &mut Counts, label: String) {
    *counts.entry(label).or_default() += 1;
}
pub(crate) fn text(v: &Value, default: &str) -> String {
    match v {
        Value::Null => default.into(),
        Value::String(s) if s.is_empty() => default.into(),
        Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}
fn count(v: &Value) -> Res<u64> {
    match v {
        Value::Null => Ok(0),
        Value::Number(n) => n
            .as_u64()
            .ok_or("count must be a nonnegative integer".into()),
        Value::String(s) if s.is_empty() => Ok(0),
        Value::String(s) => Ok(s.parse()?),
        _ => Err("count must be a nonnegative integer".into()),
    }
}
pub(crate) fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(x) => *x,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}
fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        a as f64 / b as f64
    }
}
pub(crate) fn requests(report: &Value) -> Res<Vec<&Value>> {
    if report["schema_version"] != "tallow.request_plan_run_report.v1" {
        return Err(format!(
            "unsupported execution report schema_version: {}",
            report["schema_version"]
        )
        .into());
    }
    match &report["requests"] {
        Value::Null => Ok(vec![]),
        Value::Array(a) => Ok(a.iter().filter(|v| v.is_object()).collect()),
        _ => Err("requests must be an array".into()),
    }
}
// Gregorian civil date conversion from UTC epoch seconds; no platform clock command.
pub(crate) fn timestamp(secs: u64) -> String {
    let z = (secs / 86400) as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600 % 24,
        secs / 60 % 60,
        secs % 60
    )
}
pub(crate) fn now() -> Res<String> {
    Ok(timestamp(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    ))
}
pub(crate) fn absolute(path: &Path) -> std::path::PathBuf {
    let joined = std::env::current_dir().unwrap_or_default().join(path);
    let mut normalized = std::path::PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            _ => {
                normalized.push(part);
                if let Ok(real) = normalized.canonicalize() {
                    normalized = real;
                }
            }
        }
    }
    normalized
}
pub(crate) fn display(path: &Path) -> String {
    let abs = absolute(path);
    let root = std::env::current_dir().unwrap_or_default();
    abs.strip_prefix(&root)
        .unwrap_or(&abs)
        .to_string_lossy()
        .into_owned()
}
fn sum_attempts(req: &[&Value]) -> Res<u64> {
    req.iter().try_fold(0u64, |a, r| {
        a.checked_add(count(&r["attempts"])?)
            .ok_or("attempt count overflow".into())
    })
}
fn summary_count(report: &Value, key: &str, fallback: u64) -> Res<u64> {
    let n = count(&report["summary"][key])?;
    Ok(if n == 0 { fallback } else { n })
}
fn metrics(report: &Value, source: &str, generated: &str) -> Res<Value> {
    let req = requests(report)?;
    let by = |s: &str| req.iter().filter(|r| r["status"] == s).count() as u64;
    let planned = summary_count(report, "planned", req.len() as u64)?;
    let executed = summary_count(
        report,
        "executed",
        req.iter()
            .filter(|r| r["status"] != "planned" && r["status"] != "blocked")
            .count() as u64,
    )?;
    let succeeded = summary_count(report, "succeeded", by("succeeded"))?;
    let failed = summary_count(report, "failed", by("failed"))?;
    let blocked = summary_count(report, "blocked", by("blocked"))?;
    let attempts = summary_count(report, "attempts", sum_attempts(&req)?)?;
    let unsupported = count(&report["summary"]["unsupported"])?;
    let retries = attempts.saturating_sub(executed);
    let mut methods = Counts::new();
    let mut statuses = Counts::new();
    let mut errors = Counts::new();
    let mut samples: Vec<Value> = vec![];
    let mut graphql = 0;
    for r in req {
        increment(&mut methods, text(&r["method"], "UNKNOWN").to_uppercase());
        increment(&mut statuses, text(&r["http_status"], "none"));
        increment(&mut errors, text(&r["error_kind"], "none"));
        graphql += u64::from(truth(&r["is_graphql"]));
        if let Some(records) = r["attempt_records"].as_array() {
            samples.extend(
                records
                    .iter()
                    .filter(|a| a["duration_ms"].is_number())
                    .map(|a| a["duration_ms"].clone()),
            );
        }
    }
    samples.sort_by(|a, b| a.as_f64().unwrap().total_cmp(&b.as_f64().unwrap()));
    let p95 = if samples.is_empty() {
        Value::Null
    } else {
        samples[(samples.len() * 95).div_ceil(100) - 1].clone()
    };
    Ok(json!({
        "schema_version":"tallow.run_metrics.v1","generated_at_utc":generated,
        "source":{"execution_report_path":source,"execution_report_schema_version":report["schema_version"],"manifest_id":report["plan"]["manifest_id"]},
        "summary":{"planned":planned,"executed":executed,"succeeded":succeeded,"failed":failed,"blocked":blocked,"unsupported":unsupported,"attempts":attempts,"retry_attempts":retries,"graphql_requests":graphql},
        "quality":{"success_rate":ratio(succeeded,planned),"retry_rate":ratio(retries,attempts),"method_counts":methods,"http_status_counts":statuses,"error_kind_counts":errors},
        "latency":{"status":if samples.is_empty(){"unavailable"}else{"available"},"sample_count":samples.len(),"p95_ms":p95,"reason":if samples.is_empty(){json!("no duration_ms values found in attempt_records")}else{Value::Null}},
        "non_claims":{"no_live_replay_performed":true,"no_external_scraping_performed":true,"not_a_benchmark_or_production_slo":true}
    }))
}
fn markdown(p: &Value) -> String {
    let s = &p["summary"];
    let q = &p["quality"];
    format!("# Phase 7 Run Metrics\n\nSchema: `tallow.run_metrics.v1`\nGenerated: `{}`\n\n## Summary\n\n- Planned: {}\n- Executed: {}\n- Succeeded: {}\n- Failed: {}\n- Attempts: {}\n- Retry attempts: {}\n- Success rate: {:.6}\n- Retry rate: {:.6}\n- P95 latency ms: {}\n\n## Non-claims\n\n- No live replay was performed.\n- No external scraping/crawling was performed.\n- This is not a production SLO or benchmark claim.\n",
      p["generated_at_utc"].as_str().unwrap_or_default(),s["planned"],s["executed"],s["succeeded"],s["failed"],s["attempts"],s["retry_attempts"],q["success_rate"].as_f64().unwrap_or(0.0),q["retry_rate"].as_f64().unwrap_or(0.0),if p["latency"]["p95_ms"].is_null(){"None".into()}else{p["latency"]["p95_ms"].to_string()})
}
// Preserve the historical last-two-label grouping (not a Public Suffix List).
// Only authority is examined; URLs are never fetched.
fn domain(url: &str) -> String {
    let authority = if let Some((_, a)) = url.split_once("://") {
        a
    } else if let Some(a) = url.strip_prefix("//") {
        a
    } else {
        return "unknown".into();
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(ip) = host.strip_prefix('[') {
        ip.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    }
    .to_lowercase();
    if host.is_empty() {
        return "unknown".into();
    }
    if host == "localhost"
        || host == "unknown"
        || host
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return host;
    }
    let labels: Vec<_> = host.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() >= 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        host
    }
}
#[derive(Default)]
struct Domain {
    attempts: u64,
    success: u64,
    fail: u64,
    unresolved: u64,
    statuses: Counts,
    errors: Counts,
    graphql: u64,
    targets: Vec<String>,
}
fn spaced_json(c: &Counts) -> String {
    format!(
        "{{{}}}",
        c.iter()
            .map(|(k, v)| format!("{}: {v}", json!(k)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}
fn dashboard(report: &Value, source: &str, output: &str, csv: &str, generated: &str) -> Res<Value> {
    let req = requests(report)?;
    let mut per = BTreeMap::<String, Domain>::new();
    for r in &req {
        let orig = text(&r["original_url"], "");
        let host = domain(if orig.is_empty() {
            r["executed_url"].as_str().unwrap_or("")
        } else {
            &orig
        });
        let row = per.entry(host).or_default();
        row.attempts = row
            .attempts
            .checked_add(count(&r["attempts"])?)
            .ok_or("attempt count overflow")?;
        if r["status"] == "succeeded"
            || r["http_status"]
                .as_u64()
                .is_some_and(|n| (200..300).contains(&n))
        {
            row.success += 1
        } else if r["status"] == "planned" {
            row.unresolved += 1
        } else {
            row.fail += 1
        }
        increment(&mut row.statuses, text(&r["http_status"], "none"));
        increment(&mut row.errors, text(&r["error_kind"], "none"));
        row.graphql += u64::from(truth(&r["is_graphql"]));
        if !r["target_id"].is_null() {
            row.targets.push(text(&r["target_id"], ""));
        }
    }
    let domains:Vec<_>=per.into_iter().map(|(name,mut row)|{
        row.targets.sort();
        json!({"domain":name,"attempts_total":row.attempts,"success_count":row.success,"fail_count":row.fail,"unresolved_count":row.unresolved,"success_rate":ratio(row.success,row.success+row.fail),"status_distribution_json":spaced_json(&row.statuses),"status_distribution":row.statuses,"error_kind_distribution":row.errors,"graphql_count":row.graphql,"target_ids":row.targets})
    }).collect();
    Ok(
        json!({"schema_version":"tallow.domain_dashboard.v1","generated_at_utc":generated,"source":{"execution_report_path":source},"outputs":{"json":output,"csv":csv},"runs_total":1,"runs_processed":1,"rows_total":req.len(),"domains_total":domains.len(),"domains":domains,"non_claims":{"no_live_replay_performed":true,"no_external_scraping_performed":true,"not_a_production_dashboard":true}}),
    )
}
fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_owned()
    }
}
fn csv(p: &Value) -> String {
    const HEAD: &[&str] = &[
        "domain",
        "attempts_total",
        "success_count",
        "fail_count",
        "unresolved_count",
        "success_rate",
        "status_distribution_json",
    ];
    let mut result = format!("{}\r\n", HEAD.join(","));
    for row in p["domains"].as_array().into_iter().flatten() {
        result.push_str(
            &HEAD
                .iter()
                .map(|key| csv_escape(&text(&row[*key], "")))
                .collect::<Vec<_>>()
                .join(","),
        );
        result.push_str("\r\n");
    }
    result
}
pub(crate) fn write(path: &Path, data: &str) -> Res<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, data)?;
    Ok(())
}
pub fn run(command: &str, args: &[&str]) -> Res<()> {
    let tail = if command == "metrics" {
        "--output-markdown"
    } else {
        "--output-csv"
    };
    if args == ["--help"] {
        println!(
            "usage: cargo forge {command} --execution-report PATH --output-json PATH {tail} PATH"
        );
        return Ok(());
    }
    let mut opts = BTreeMap::new();
    for pair in args.chunks(2) {
        if pair.len() != 2
            || !["--execution-report", "--output-json", tail].contains(&pair[0])
            || opts.insert(pair[0], pair[1]).is_some()
        {
            return Err("invalid or duplicate report argument; use --help".into());
        }
    }
    let get = |key| {
        opts.get(key)
            .map(Path::new)
            .ok_or_else(|| format!("missing {key}"))
    };
    let src = get("--execution-report")?;
    let out = get("--output-json")?;
    let extra = get(tail)?;
    if absolute(src) == absolute(out)
        || absolute(src) == absolute(extra)
        || absolute(out) == absolute(extra)
    {
        return Err("report input and outputs must be distinct".into());
    }
    let report: Value = serde_json::from_slice(&fs::read(src)?)?;
    let generated = now()?;
    let payload = if command == "metrics" {
        metrics(&report, &display(src), &generated)?
    } else {
        dashboard(
            &report,
            &display(src),
            &display(out),
            &display(extra),
            &generated,
        )?
    };
    write(
        out,
        &format!("{}\n", serde_json::to_string_pretty(&payload)?),
    )?;
    write(
        extra,
        &if command == "metrics" {
            markdown(&payload)
        } else {
            csv(&payload)
        },
    )?;
    if command == "metrics" {
        println!(
            "wrote metrics json: {}\nwrote metrics markdown: {}",
            display(out),
            display(extra)
        );
    } else {
        println!(
            "wrote domain dashboard json: {}\nwrote domain dashboard csv: {}",
            display(out),
            display(extra)
        );
    }
    Ok(())
}
#[test]
fn date_and_domain() {
    assert_eq!(timestamp(0), "1970-01-01T00:00:00Z");
    assert_eq!(timestamp(951782400), "2000-02-29T00:00:00Z");
    assert_eq!(
        domain("https://user:pass@shop.Example.com:443/path"),
        "example.com"
    );
    assert_eq!(domain("http://[::1]:80"), "::1");
    assert_eq!(domain("http://127.0.0.1"), "127.0.0.1");
}
#[test]
fn metrics_and_dashboard() {
    let r = json!({"schema_version":"tallow.request_plan_run_report.v1","requests":[{"status":"succeeded","attempts":1,"method":"get","original_url":"https://shop.example.com","http_status":200,"attempt_records":[{"duration_ms":10}]},{"status":"failed","attempts":2,"method":"POST","original_url":"https://example.com","http_status":500,"is_graphql":true,"attempt_records":[{"duration_ms":20},{"duration_ms":40}]}]});
    let p = metrics(&r, "x", "2026-01-01T00:00:00Z").unwrap();
    assert_eq!(p["summary"]["retry_attempts"], 1);
    assert_eq!(p["latency"]["p95_ms"], 40);
    assert_eq!(p["quality"]["success_rate"], 0.5);
    let d = dashboard(&r, "x", "y", "z", "now").unwrap();
    assert_eq!(d["domains_total"], 1);
    assert_eq!(d["domains"][0]["success_count"], 1);
    assert_eq!(
        d["domains"][0]["status_distribution_json"],
        "{\"200\": 1, \"500\": 1}"
    );
    assert!(csv(&d).contains("\"{\"\"200\"\": 1, \"\"500\"\": 1}\""));
    assert!(metrics(&json!({}), "x", "now").is_err());
}
#[test]
fn empty_report_is_not_a_measurement() {
    let r = json!({"schema_version":"tallow.request_plan_run_report.v1","requests":[]});
    let p = metrics(&r, "x", "now").unwrap();
    assert_eq!(p["latency"]["status"], "unavailable");
    assert!(p["latency"]["p95_ms"].is_null());
    assert_eq!(p["quality"]["success_rate"], 0.0);
    assert_eq!(p["non_claims"]["not_a_benchmark_or_production_slo"], true);
    let d = dashboard(&r, "x", "y", "z", "now").unwrap();
    assert_eq!(d["domains_total"], 0);
    assert_eq!(d["non_claims"]["not_a_production_dashboard"], true);
}
