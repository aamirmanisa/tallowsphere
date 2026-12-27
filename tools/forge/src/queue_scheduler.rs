// Phase 6 local/mock proof scheduler. Deliberately no external network, proxies,
// redirects, credential resolution, destructive operations or distributed workers.
use crate::{
    observability::{absolute, display, now, text, truth},
    Res,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use url::{Host, Url};

const VERSION: &str = "phase6-adaptive-scheduler-v0";
const STATE: &str = "tallow.queue.scheduler_state.v1";
const ARTIFACT: &str = "tallow.artifact_manifest.v1";
const LIMIT: u64 = 64 * 1024 * 1024;
const MAX_ATTEMPTS: u64 = 1000;
fn hash(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn redacted(bytes: &[u8]) -> String {
    format!("<redacted:sha256:{}:bytes:{}>", hash(bytes), bytes.len())
}
fn pretty(v: &Value) -> String {
    format!(
        "{}\n",
        serde_json::to_string_pretty(v).expect("JSON value serializes")
    )
}
fn spaced(v: &Value) -> String {
    match v {
        Value::Array(a) => format!("[{}]", a.iter().map(spaced).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}: {}", spaced(&json!(k)), spaced(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::String(_) => v
            .to_string()
            .chars()
            .map(|c| {
                if c.is_ascii() {
                    c.to_string()
                } else {
                    let mut buf = [0; 2];
                    c.encode_utf16(&mut buf)
                        .iter()
                        .map(|x| format!("\\u{x:04x}"))
                        .collect::<String>()
                }
            })
            .collect(),
        _ => v.to_string(),
    }
}
fn no_claims() -> Value {
    json!({"live_external_scraping":false,"production_queue_ready":false,"distributed_workers":false,"destructive_purge_supported":false,"vault_or_secret_resolution":false,"browser_fallback_execution":false,"windows_support":false,"benchmark_or_performance_claim":false})
}
fn reason(code: &str, field: &str, action: &str) -> Value {
    json!({"reason_code":code,"field":field,"retryable":false,"human_action":action})
}
fn arr(v: &Value) -> Res<&Vec<Value>> {
    v.as_array().ok_or("expected array".into())
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_default()
}
fn sensitive(k: &str, v: &Value) -> bool {
    let name = k.to_ascii_lowercase();
    [
        "authorization",
        "cookie",
        "token",
        "api-key",
        "apikey",
        "secret",
        "password",
        "proxy",
        "host",
    ]
    .iter()
    .any(|part| name.contains(part))
        || text(v, "").to_ascii_lowercase().contains("bearer ")
}
fn parse_url(s: &str) -> Option<Url> {
    if s.contains('\\') || s.chars().any(char::is_whitespace) {
        return None;
    }
    let u = Url::parse(s).ok()?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return None;
    }
    Some(u)
}
fn loopback(u: &Url) -> bool {
    match u.host() {
        Some(Host::Domain("localhost")) => true,
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        _ => false,
    }
}
fn domain(r: &Value) -> String {
    parse_url(&text(&r["url"], ""))
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid".into())
}
fn method(r: &Value) -> String {
    text(&r["method"], "GET").to_ascii_uppercase()
}
fn classify(r: &Value, c: &Config) -> Vec<Value> {
    let mut reasons = vec![];
    let url = parse_url(&text(&r["url"], ""));
    if url.is_none() {
        reasons.push(reason("invalid_url_scheme", "url", "fix_target_url"));
    }
    if !matches!(method(r).as_str(), "GET" | "POST") {
        reasons.push(reason(
            "unsupported_method",
            "method",
            "use_supported_method",
        ));
    }
    if c.scope == "live" {
        reasons.push(reason(
            "live_execution_human_gate",
            "network_scope",
            "request_explicit_live_approval",
        ));
    } else if url.as_ref().is_some_and(|u| !loopback(u)) && c.mock.is_none() {
        reasons.push(reason(
            "external_network_disabled",
            "url",
            "use_mock_base_url_or_live_policy_gate",
        ));
    }
    for (key, code, action) in [
        (
            "auth_ref",
            "unsupported_auth_ref",
            "defer_to_phase9_vault_gate",
        ),
        (
            "extraction_schema_ref",
            "unsupported_extraction_schema",
            "defer_to_live_extraction_gate",
        ),
    ] {
        if truth(&r[key]) {
            reasons.push(reason(code, key, action));
        }
    }
    if text(&r["browser_fallback"]["mode"], "never") != "never" {
        reasons.push(reason(
            "unsupported_browser_fallback",
            "browser_fallback.mode",
            "defer_to_browser_fallback_phase",
        ));
    }
    for (key, code) in [
        ("har", "unsupported_har_capture"),
        ("screenshots", "unsupported_screenshot_capture"),
    ] {
        if text(&r["artifact_policy"][key], "never") != "never" {
            reasons.push(reason(
                code,
                &format!("artifact_policy.{key}"),
                "defer_to_live_artifact_capture_gate",
            ));
        }
    }
    if truth(&r["compliance"]["requires_approval"]) {
        reasons.push(reason(
            "requires_human_approval",
            "compliance.requires_approval",
            "obtain_explicit_approval",
        ));
    }
    if let Some(h) = r["headers"].as_object() {
        for (k, v) in h {
            if sensitive(k, v) {
                reasons.push(reason(
                    "sensitive_header",
                    &format!("headers.{k}"),
                    "replace_literal_secret_with_safe_ref",
                ));
            }
        }
    }
    if !r["headers"].is_null() && !r["headers"].is_object() {
        reasons.push(reason("invalid_headers", "headers", "fix_request_headers"));
    }
    reasons
}
fn snapshot(plan: &Value) -> Value {
    let mut p = plan.clone();
    if let Some(a) = p["requests"].as_array_mut() {
        for r in a {
            if let Some(headers) = r["headers"].as_object_mut() {
                for (k, v) in headers {
                    if sensitive(k, v) {
                        *v = json!(redacted(text(v, "").as_bytes()));
                    }
                }
            }
            for k in ["auth_ref", "extraction_schema_ref"] {
                if truth(&r[k]) {
                    r[k] = json!(redacted(text(&r[k], "").as_bytes()));
                }
            }
            if !r["body"]["value"].is_null() {
                r["body"]["value"] = json!(redacted(spaced(&r["body"]["value"]).as_bytes()));
            }
            if !r["graphql"]["variables"].is_null() {
                r["graphql"]["variables"] =
                    json!(redacted(spaced(&r["graphql"]["variables"]).as_bytes()));
            }
            let s = text(&r["url"], "");
            if parse_url(&s).is_none_or(|u| u.query().is_some() || u.fragment().is_some()) {
                r["url"] = json!(redacted(s.as_bytes()));
            }
        }
    }
    // Legacy batch may contain the same URLs and secret headers.
    if p["legacy_http_batch"].is_object() {
        for k in ["target_urls", "headers"] {
            if p["legacy_http_batch"][k].is_object() || p["legacy_http_batch"][k].is_array() {
                p["legacy_http_batch"][k] =
                    json!(redacted(spaced(&p["legacy_http_batch"][k]).as_bytes()));
            }
        }
    }
    p
}
fn abs(s: &str) -> Res<PathBuf> {
    secure(&std::env::current_dir()?.join(s))?;
    Ok(absolute(Path::new(s)))
}
fn show(p: &Path) -> String {
    display(p)
}
fn secure(p: &Path) -> Res<()> {
    for a in p.ancestors() {
        if fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err("symlink paths are not supported".into());
        }
    }
    Ok(())
}
fn atomic(p: &Path, bytes: &[u8]) -> Res<()> {
    secure(p)?;
    let dir = p.parent().ok_or("invalid output path")?;
    fs::create_dir_all(dir)?;
    let tmp = p.with_extension(format!("tmp.{}", std::process::id()));
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = (|| -> Res<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, p)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn write_json(p: &Path, v: &Value) -> Res<()> {
    atomic(p, pretty(v).as_bytes())
}
fn checkpoint(s: &mut Value, event: &str, extra: Value) -> Res<()> {
    let ts = now()?;
    let a = s["checkpoints"]
        .as_array_mut()
        .ok_or("invalid checkpoints")?;
    let mut e = json!({"sequence":a.len()+1,"event":event,"written_at_utc":ts});
    if let Some(o) = extra.as_object() {
        for (k, v) in o {
            e[k] = v.clone();
        }
    }
    a.push(e);
    s["updated_at_utc"] = json!(ts);
    Ok(())
}
struct Config {
    plan: PathBuf,
    out: PathBuf,
    state: PathBuf,
    scope: String,
    mock: Option<Url>,
    dry: bool,
    resume: bool,
    force: bool,
    attempts: u64,
    global: u64,
    domain: u64,
    stop: Option<u64>,
    simulate: bool,
}
const HELP: &str = "Phase 6 Linux-native local/mock adaptive queue scheduler\nUsage: cargo forge queue-scheduler --plan PLAN --output-dir DIR [--state PATH] [--network-scope local|live] [--mock-base-url URL] [--dry-run] [--resume] [--force] [--max-attempts N] [--global-concurrency N] [--default-domain-concurrency N] [--stop-after N] [--simulate]";
impl Config {
    fn parse(args: &[&str]) -> Res<Self> {
        let (mut plan, mut out, mut state, mut mock) = (None, None, None, None);
        let (
            mut scope,
            mut dry,
            mut resume,
            mut force,
            mut attempts,
            mut global,
            mut domain,
            mut stop,
            mut simulate,
        ) = (
            "local".to_owned(),
            false,
            false,
            false,
            2,
            2,
            1,
            None,
            false,
        );
        let mut it = args.iter().copied();
        while let Some(arg) = it.next() {
            match arg {
                "--dry-run" => dry = true,
                "--resume" => resume = true,
                "--force" => force = true,
                "--simulate" => simulate = true,
                "--plan"
                | "--output-dir"
                | "--state"
                | "--mock-base-url"
                | "--network-scope"
                | "--max-attempts"
                | "--global-concurrency"
                | "--default-domain-concurrency"
                | "--stop-after" => {
                    let v = it.next().ok_or("missing option value")?;
                    match arg {
                        "--plan" => plan = Some(abs(v)?),
                        "--output-dir" => out = Some(abs(v)?),
                        "--state" => state = Some(abs(v)?),
                        "--mock-base-url" => {
                            let u = parse_url(v)
                                .filter(loopback)
                                .ok_or("mock base must be a loopback URL")?;
                            if u.query().is_some() || u.fragment().is_some() {
                                return Err("mock base must not include query or fragment".into());
                            }
                            mock = Some(u)
                        }
                        "--network-scope" => scope = v.into(),
                        "--max-attempts" => attempts = v.parse()?,
                        "--global-concurrency" => global = v.parse()?,
                        "--default-domain-concurrency" => domain = v.parse()?,
                        "--stop-after" => stop = Some(v.parse()?),
                        _ => unreachable!(),
                    }
                }
                _ => return Err("unknown queue scheduler option".into()),
            }
        }
        if !matches!(scope.as_str(), "local" | "live")
            || attempts == 0
            || attempts > MAX_ATTEMPTS
            || global == 0
            || domain == 0
        {
            return Err("invalid network scope or numeric limits".into());
        }
        let out = out.ok_or("--output-dir required")?;
        let state = state.unwrap_or_else(|| out.join("queue_state.json"));
        let plan = plan.ok_or("--plan required")?;
        for p in [&plan, &out, &state] {
            secure(p)?;
        }
        if plan == state
            || [
                "request_plan.v1.json",
                "queue_run_report.json",
                "blocked_targets.jsonl",
                "dead_letter.jsonl",
                "command_log.txt",
                "artifact_manifest.json",
                ".queue.lock",
            ]
            .iter()
            .any(|p| out.join(p) == plan || out.join(p) == state)
            || plan.starts_with(out.join("jobs"))
            || state.starts_with(out.join("jobs"))
        {
            return Err("input/output paths alias".into());
        }
        Ok(Self {
            plan,
            out,
            state,
            scope,
            mock,
            dry,
            resume,
            force,
            attempts,
            global,
            domain,
            stop,
            simulate,
        })
    }
    fn policy(&self, sha: &str) -> Value {
        json!({"plan_sha256":sha,"scheduler_version":VERSION,"network_scope":self.scope,"mock_base_url":self.mock.as_ref().map(|u|hash(u.as_str().as_bytes())),"global_concurrency":self.global,"default_domain_concurrency":self.domain,"max_attempts_default":self.attempts,"simulate":self.simulate,"output_dir":show(&self.out),"state_path":show(&self.state)})
    }
}
fn initial(c: &Config, plan: &Value, sha: &str) -> Res<Value> {
    let mut domains = json!({});
    let mut jobs = vec![];
    let cap = c.global.min(c.domain);
    for (i, r) in arr(&plan["requests"])?.iter().enumerate() {
        if !r.is_object() {
            return Err("request must be an object".into());
        }
        let domain = domain(r);
        if domains[&domain].is_null() {
            domains[&domain] = json!({"cap":cap,"current":cap,"successes":0,"failures":0,"throttles":0,"next_allowed_at_utc":null,"policy_source":"phase6_default_local_budget"});
        }
        let target = text(&r["target_id"], &format!("target_{i}"));
        let u = text(&r["url"], "");
        let digest = hash(format!("{i}\0{target}\0{u}").as_bytes());
        let safe: String = target
            .chars()
            .map(|ch| {
                if ch.is_alphanumeric() || matches!(ch, '-' | '_') {
                    ch
                } else {
                    '_'
                }
            })
            .take(32)
            .collect();
        let blocked = classify(r, c);
        let max = if r["retry"]["max_attempts"].is_null() || r["retry"]["max_attempts"] == 0 {
            c.attempts
        } else {
            r["retry"]["max_attempts"]
                .as_u64()
                .ok_or("invalid retry.max_attempts")?
        };
        if max == 0 || max > MAX_ATTEMPTS {
            return Err("invalid retry.max_attempts".into());
        }
        jobs.push(json!({"job_id":format!("job_{i:04}_{safe}_{}",&digest[..12]),"request_index":i,"target_id":target,"domain":domain,"method":method(r),"url_sha256":hash(u.as_bytes()),"status":if blocked.is_empty(){"pending"}else{"blocked"},"attempts":0,"max_attempts":max,"blocked_reasons":blocked,"last_error_kind":null,"last_error_code":null,"http_status":null,"execution_report_path":null,"artifact_manifest_path":null,"lease_owner":null,"lease_acquired_at_utc":null,"lease_expires_at_utc":null}));
    }
    let queue_id = format!(
        "queue_{}",
        &hash(format!("{sha}\0{}\0{}\0{}", c.scope, c.global, c.domain).as_bytes())[..16]
    );
    let ts = now()?;
    let mut s = json!({"schema_version":STATE,"scheduler_version":VERSION,"queue_id":queue_id,"status":"pending","created_at_utc":ts,"updated_at_utc":ts,"network_scope":c.scope,"execution_backend":"local_mock","plan":{"path":show(&c.plan),"sha256":sha,"schema_version":plan["schema_version"],"manifest_id":plan["manifest_id"],"request_count":jobs.len()},"output":{"output_dir":show(&c.out),"state_path":show(&c.state),"run_report_path":show(&c.out.join("queue_run_report.json")),"blocked_targets_path":show(&c.out.join("blocked_targets.jsonl")),"dead_letter_path":show(&c.out.join("dead_letter.jsonl")),"artifact_manifest_path":show(&c.out.join("artifact_manifest.json"))},"resume_fingerprint":hash(pretty(&c.policy(sha)).as_bytes()),"budgets":{"global_concurrency":c.global,"domains":domains},"jobs":jobs,"checkpoints":[],"non_claims":no_claims()});
    checkpoint(&mut s, "state_initialized", json!({}))?;
    Ok(s)
}
fn resume(c: &Config, expected: &Value) -> Res<Value> {
    let mut s: Value = serde_json::from_slice(&fs::read(&c.state)?)?;
    if s["schema_version"] != STATE {
        return Err("resume state schema mismatch".into());
    }
    if s["plan"]["sha256"] != expected["plan"]["sha256"] {
        return Err("plan hash mismatch for resume state".into());
    }
    for k in [
        "resume_fingerprint",
        "queue_id",
        "output",
        "plan",
        "network_scope",
        "scheduler_version",
    ] {
        if s[k] != expected[k] {
            return Err("resume policy mismatch".into());
        }
    }
    let saved = arr(&s["jobs"])?;
    let orig = arr(&expected["jobs"])?;
    if saved.len() != orig.len() {
        return Err("resume job count mismatch".into());
    }
    for (a, b) in saved.iter().zip(orig) {
        for k in [
            "job_id",
            "request_index",
            "target_id",
            "domain",
            "method",
            "url_sha256",
            "max_attempts",
            "blocked_reasons",
        ] {
            if a[k] != b[k] {
                return Err("resume job identity mismatch".into());
            }
        }
        if (a["status"] == "blocked") != (b["status"] == "blocked")
            || a["attempts"]
                .as_u64()
                .is_none_or(|n| n > num(&b["max_attempts"]))
        {
            return Err("resume job policy mismatch".into());
        }
        for (k, name) in [
            ("execution_report_path", "execution_report.json"),
            ("artifact_manifest_path", "artifact_manifest.json"),
        ] {
            if !a[k].is_null()
                && a[k] != show(&c.out.join("jobs").join(text(&b["job_id"], "")).join(name))
            {
                return Err("resume artifact path mismatch".into());
            }
        }
    }
    let budget = expected["budgets"]["domains"]
        .as_object()
        .ok_or("invalid budgets")?;
    let old = s["budgets"]["domains"]
        .as_object()
        .ok_or("invalid resumed budgets")?;
    if budget.len() != old.len()
        || s["budgets"]["global_concurrency"] != expected["budgets"]["global_concurrency"]
    {
        return Err("resume budget mismatch".into());
    }
    for (k, b) in budget {
        let a = &s["budgets"]["domains"][k];
        if a["cap"] != b["cap"]
            || a["current"]
                .as_u64()
                .is_none_or(|n| n == 0 || n > num(&b["cap"]))
            || ["successes", "failures", "throttles"]
                .iter()
                .any(|k| a[k].as_u64().is_none())
        {
            return Err("invalid resume budget".into());
        }
    }
    for j in s["jobs"].as_array_mut().ok_or("invalid jobs")? {
        if !matches!(
            j["status"].as_str(),
            Some("completed" | "dead_letter" | "blocked")
        ) {
            j["status"] = json!("pending");
            for k in [
                "lease_owner",
                "lease_acquired_at_utc",
                "lease_expires_at_utc",
            ] {
                j[k] = Value::Null;
            }
        }
    }
    s["non_claims"] = no_claims();
    checkpoint(&mut s, "resume_loaded", json!({}))?;
    Ok(s)
}
fn client() -> Res<reqwest::blocking::Client> {
    Ok(reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .resolve_to_addrs(
            "localhost",
            &[
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            ],
        )
        .build()?)
}
fn request(
    r: &Value,
    c: &Config,
    client: &reqwest::blocking::Client,
    attempt: u64,
) -> Res<(Option<u16>, Vec<u8>, Option<&'static str>)> {
    let mut u = parse_url(&text(&r["url"], "")).ok_or("invalid request URL")?;
    if let Some(mock) = &c.mock {
        let mut base = mock.clone();
        base.set_path(u.path());
        base.set_query(u.query());
        base.set_fragment(None);
        u = base;
    }
    if !loopback(&u) || c.scope != "local" {
        return Err("local execution boundary violated".into());
    }
    let method = method(r);
    let body =
        (method == "POST" && r["body"]["kind"] == "json").then(|| spaced(&r["body"]["value"]));
    if c.simulate {
        let status = if u.path().starts_with("/always500")
            || (u.path().starts_with("/retry") && attempt == 1)
        {
            500
        } else {
            200
        };
        let mut payload = json!({"ok":status==200,"method":method,"path":u.path(),"attempt":attempt,"synthetic_local":true});
        if let Some(b) = body {
            payload["request_body_sha256"] = json!(hash(b.as_bytes()));
        }
        return Ok((Some(status), pretty(&payload).into_bytes(), None));
    }
    let mut builder = if method == "POST" {
        client.post(u)
    } else {
        client.get(u)
    };
    let mut content_type = false;
    if let Some(headers) = r["headers"].as_object() {
        for (k, v) in headers {
            if !sensitive(k, v) {
                content_type |= k.eq_ignore_ascii_case("content-type");
                builder = builder.header(k.as_str(), text(v, ""));
            }
        }
    }
    if let Some(b) = body {
        if !content_type {
            builder = builder.header(
                "Content-Type",
                text(&r["body"]["content_type"], "application/json"),
            );
        }
        builder = builder.body(b);
    }
    let response = match builder.send() {
        Ok(r) => r,
        Err(_) => return Ok((None, b"network_error".to_vec(), Some("network_error"))),
    };
    let status = response.status().as_u16();
    let mut bytes = vec![];
    if response.take(LIMIT + 1).read_to_end(&mut bytes).is_err() {
        return Ok((None, b"network_error".to_vec(), Some("network_error")));
    }
    if bytes.len() as u64 > LIMIT {
        return Ok((
            Some(status),
            b"response_too_large".to_vec(),
            Some("response_too_large"),
        ));
    }
    Ok((Some(status), bytes, None))
}
fn error_kind(status: Option<u16>, err: Option<&'static str>) -> Option<&'static str> {
    err.or(match status {
        None => Some("network_error"),
        Some(429) => Some("http_429"),
        Some(500..=599) => Some("http_5xx"),
        Some(400..=499) => Some("http_4xx"),
        Some(300..=399) => Some("redirect_blocked"),
        _ => None,
    })
}
fn retry(r: &Value, kind: Option<&str>, n: u64, max: u64) -> bool {
    n < max
        && kind.is_some_and(|k| {
            r["retry"]["retry_on_error_kinds"]
                .as_array()
                .filter(|a| !a.is_empty())
                .map_or(
                    matches!(k, "http_5xx" | "http_429" | "network_error"),
                    |a| a.iter().any(|v| v == k),
                )
        })
}
fn file_item(p: &Path, class: &str, redaction: &str) -> Res<Value> {
    secure(p)?;
    let data = fs::read(p)?;
    Ok(
        json!({"path":show(p),"artifact_class":class,"exists":true,"size_bytes":data.len(),"sha256":hash(&data),"redaction_status":redaction}),
    )
}
fn persist(c: &Config, s: &Value) -> Res<()> {
    write_json(&c.state, s)
}
fn execute(
    c: &Config,
    s: &mut Value,
    i: usize,
    r: &Value,
    client: &reqwest::blocking::Client,
) -> Res<()> {
    let mut j = s["jobs"][i].clone();
    let jid = text(&j["job_id"], "");
    let domain = text(&j["domain"], "");
    let dir = c.out.join("jobs").join(&jid);
    j["status"] = json!("running");
    j["lease_owner"] = json!("phase6-local-scheduler");
    j["lease_acquired_at_utc"] = json!(now()?);
    s["jobs"][i] = j.clone();
    checkpoint(s, "job_started", json!({"job_id":jid}))?;
    persist(c, s)?;
    let mut attempts = vec![];
    let mut files = vec![];
    let max = num(&j["max_attempts"]);
    let mut final_kind = None;
    let mut final_status = None;
    let mut final_path = Value::Null;
    // Recover prior attempt artifacts without reading raw bodies.
    for n in 1..=num(&j["attempts"]) {
        let p = dir.join(format!("response_body_attempt_{n:03}.redacted.json"));
        if p.is_file() {
            files.push(file_item(&p, "raw_response", "redacted")?);
            final_path = json!(show(&p));
        }
        if let Some(e) = arr(&s["checkpoints"])?.iter().find(|e| {
            e["event"] == "job_attempt_recorded" && e["job_id"] == jid && e["attempt"] == n
        }) {
            attempts.push(json!({"attempt":n,"http_status":e["status"],"error_kind":e["error_kind"],"response_body_path":show(&p)}));
        }
    }
    if num(&j["attempts"]) > 0 {
        final_kind = j["last_error_kind"].as_str().map(str::to_owned);
        final_status = j["http_status"].as_u64().map(|x| x as u16);
    }
    let start =
        if num(&j["attempts"]) > 0 && !retry(r, final_kind.as_deref(), num(&j["attempts"]), max) {
            max + 1
        } else {
            num(&j["attempts"]) + 1
        };
    for n in start..=max {
        let (status, raw, err) = request(r, c, client, n)?;
        let kind = error_kind(status, err);
        let p = dir.join(format!("response_body_attempt_{n:03}.redacted.json"));
        write_json(
            &p,
            &json!({"redacted":true,"sha256":hash(&raw),"size_bytes":raw.len(),"body":redacted(&raw)}),
        )?;
        files.push(file_item(&p, "raw_response", "redacted")?);
        final_path = json!(show(&p));
        final_status = status;
        final_kind = kind.map(str::to_owned);
        j["attempts"] = json!(n);
        j["http_status"] = json!(status);
        j["last_error_code"] = json!(status);
        j["last_error_kind"] = json!(kind);
        let b = &mut s["budgets"]["domains"][&domain];
        if kind == Some("http_429") {
            b["throttles"] = json!(num(&b["throttles"]).saturating_add(1));
            b["current"] = json!(1);
            b["next_allowed_at_utc"] = json!(now()?);
        } else if kind.is_some() {
            b["failures"] = json!(num(&b["failures"]).saturating_add(1));
            b["current"] = json!(num(&b["current"]).saturating_sub(1).max(1));
        } else {
            b["successes"] = json!(num(&b["successes"]).saturating_add(1));
            b["current"] = json!(num(&b["current"]).saturating_add(1).min(num(&b["cap"])));
        }
        attempts.push(json!({"attempt":n,"http_status":status,"error_kind":kind,"response_body_path":final_path}));
        s["jobs"][i] = j.clone();
        checkpoint(
            s,
            "job_attempt_recorded",
            json!({"job_id":jid,"attempt":n,"status":status,"error_kind":kind}),
        )?;
        persist(c, s)?;
        if !retry(r, kind, n, max) {
            break;
        }
    }
    j["status"] = json!(if final_kind.is_some() {
        "dead_letter"
    } else {
        "completed"
    });
    j["last_error_kind"] = json!(final_kind.as_deref().map(|k| {
        if matches!(k, "http_5xx" | "http_429" | "network_error") {
            "retry_exhausted"
        } else {
            k
        }
    }));
    j["lease_owner"] = Value::Null;
    j["lease_acquired_at_utc"] = Value::Null;
    let report = dir.join("execution_report.json");
    let manifest = dir.join("artifact_manifest.json");
    write_json(
        &report,
        &json!({"schema_version":"tallow.queue.scheduler_job_report.v1","job_id":jid,"target_id":j["target_id"],"status":j["status"],"attempts":attempts,"final_http_status":final_status,"final_error_kind":j["last_error_kind"],"response_body_path":final_path,"redaction":{"response_body":"sha256_only","request_body":"hash_only"}}),
    )?;
    files.insert(0, file_item(&report, "logs", "not_applicable")?);
    write_json(
        &manifest,
        &json!({"schema_version":ARTIFACT,"artifact_id":format!("{jid}-artifacts"),"launch_id":"phase6-adaptive-scheduler-local","run_id":jid,"generated_at_utc":now()?,"files":files,"request":{"target_id":j["target_id"],"headers_redacted":true,"body_redacted":true},"response":{"status":num(&j["http_status"]),"headers_redacted":true,"body_capture":"redacted","error_kind":text(&j["last_error_kind"],"none")},"redaction":{"status":"passed","pii_policy":"no_pii_expected","notes":"Phase 6 job artifacts redact bodies by hash."},"retention":{"retention_days":7},"replay":{"safe_to_replay":false,"replay_reason":"local/mock proof artifact","requires_approval":true}}),
    )?;
    j["execution_report_path"] = json!(show(&report));
    j["artifact_manifest_path"] = json!(show(&manifest));
    s["jobs"][i] = j;
    checkpoint(
        s,
        "job_finished",
        json!({"job_id":jid,"status":s["jobs"][i]["status"]}),
    )?;
    persist(c, s)
}
fn select(v: &Value, keys: &[&str]) -> Value {
    Value::Object(
        keys.iter()
            .map(|k| ((*k).to_owned(), v[*k].clone()))
            .collect(),
    )
}
fn rows(c: &Config, s: &Value) -> Res<Vec<PathBuf>> {
    let mut blocked = String::new();
    let mut dlq = String::new();
    for j in arr(&s["jobs"])? {
        let mut v = select(j, &["job_id", "target_id", "request_index", "domain"]);
        v["queue_id"] = s["queue_id"].clone();
        v["retryable"] = json!(false);
        if j["status"] == "blocked" {
            v["schema_version"] = json!("tallow.queue.blocked_target.v1");
            v["classification"] = json!("blocked");
            v["blocked_reasons"] = j["blocked_reasons"].clone();
            blocked += &format!("{}\n", spaced(&v));
        } else if j["status"] == "dead_letter" {
            v["schema_version"] = json!("tallow.queue.dead_letter.v1");
            v["classification"] = json!("dead_letter");
            v["reason_code"] = json!("retry_exhausted");
            for k in [
                "attempts",
                "max_attempts",
                "last_error_kind",
                "last_error_code",
                "execution_report_path",
                "artifact_manifest_path",
            ] {
                v[k] = j[k].clone();
            }
            dlq += &format!("{}\n", spaced(&v));
        }
    }
    let bp = c.out.join("blocked_targets.jsonl");
    let dp = c.out.join("dead_letter.jsonl");
    atomic(&bp, blocked.as_bytes())?;
    atomic(&dp, dlq.as_bytes())?;
    Ok(vec![bp, dp])
}
fn summarize(s: &Value, dry: bool) -> Res<Value> {
    let a = arr(&s["jobs"])?;
    let count = |status: &str| a.iter().filter(|j| j["status"] == status).count();
    Ok(
        json!({"planned":a.len(),"executed":if dry{0}else{a.iter().filter(|j|num(&j["attempts"])>0).count()},"completed":count("completed"),"blocked":count("blocked"),"dead_letter":count("dead_letter"),"deferred":count("deferred"),"attempts":a.iter().map(|j|num(&j["attempts"])).sum::<u64>()}),
    )
}
// A persistent lock file is intentional: unlinking a locked inode would permit
// another process to lock a replacement. The OS releases the lock on crash.
fn lock(p: PathBuf) -> Res<fs::File> {
    secure(&p)?;
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(p)?;
    f.try_lock()
        .map_err(|_| "queue lock held by another scheduler")?;
    Ok(f)
}
fn schedule(args: &[&str]) -> Res<i32> {
    let c = Config::parse(args)?;
    let data = fs::read(&c.plan)?;
    let sha = hash(&data);
    let plan: Value = serde_json::from_slice(&data)?;
    if plan["schema_version"] != "tallow.request_plan.v1" {
        return Err("request plan schema_version must be tallow.request_plan.v1".into());
    }
    let count = arr(&plan["requests"])?.len();
    if plan["request_count"] != count {
        return Err("request_count does not match requests length".into());
    }
    let expected = initial(&c, &plan, &sha)?;
    fs::create_dir_all(&c.out)?;
    let _lock = lock(c.out.join(".queue.lock"))?;
    let state_parent = c.state.parent().ok_or("invalid state path")?;
    fs::create_dir_all(state_parent)?;
    let _state_lock = lock(state_parent.join(format!(
        ".queue-state-{}.lock",
        hash(c.state.as_os_str().as_encoded_bytes())
    )))?;
    let mut s = if c.resume {
        resume(&c, &expected)?
    } else {
        if c.state.exists() && !c.force {
            return Err("state already exists; use --resume or --force".into());
        }
        expected
    };
    // Never include untrusted URL values in command provenance.
    let mut command = vec![
        "cargo".to_owned(),
        "forge".to_owned(),
        "queue-scheduler".to_owned(),
    ];
    let mut redact_next = false;
    for a in args {
        if redact_next {
            command.push(redacted(a.as_bytes()));
            redact_next = false;
        } else {
            command.push((*a).to_owned());
            redact_next = *a == "--mock-base-url";
        }
    }
    let log = c.out.join("command_log.txt");
    atomic(&log, format!("{}\n", command.join(" ")).as_bytes())?;
    let snap = c.out.join("request_plan.v1.json");
    write_json(&snap, &snapshot(&plan))?;
    let blocked = c.scope != "local" || arr(&s["jobs"])?.iter().any(|j| j["status"] == "blocked");
    let code;
    if c.dry {
        for j in s["jobs"].as_array_mut().ok_or("invalid jobs")? {
            if j["status"] == "pending" {
                j["status"] = json!("planned");
            }
        }
        s["status"] = json!(if blocked { "blocked" } else { "planned" });
        code = if blocked { 2 } else { 0 };
    } else if blocked || c.scope != "local" {
        s["status"] = json!("blocked");
        code = 2;
    } else {
        persist(&c, &s)?;
        let client = client()?;
        let mut completed = 0;
        for i in 0..count {
            if s["jobs"][i]["status"] == "completed" || s["jobs"][i]["status"] == "dead_letter" {
                continue;
            }
            if c.stop.is_some_and(|n| completed >= n) {
                s["jobs"][i]["status"] = json!("deferred");
                continue;
            }
            execute(&c, &mut s, i, &plan["requests"][i], &client)?;
            if s["jobs"][i]["status"] == "completed" {
                completed += 1;
            }
        }
        if arr(&s["jobs"])?.iter().any(|j| j["status"] == "deferred") {
            s["status"] = json!("stopped");
            checkpoint(&mut s, "stop_after_reached", json!({"stop_after":c.stop}))?;
            code = 3;
        } else if arr(&s["jobs"])?
            .iter()
            .any(|j| j["status"] == "dead_letter")
        {
            s["status"] = json!("completed_with_dlq");
            code = 1;
        } else {
            s["status"] = json!("completed");
            code = 0;
        }
    }
    let classification = rows(&c, &s)?;
    let status = s["status"].clone();
    checkpoint(&mut s, "final_state_recorded", json!({"status":status}))?;
    persist(&c, &s)?;
    let summary = summarize(&s, c.dry)?;
    let mut report = select(
        &s["output"],
        &[
            "state_path",
            "blocked_targets_path",
            "dead_letter_path",
            "artifact_manifest_path",
        ],
    );
    for k in ["queue_id", "status", "budgets", "non_claims"] {
        report[k] = s[k].clone();
    }
    for (k,v) in json!({"schema_version":"tallow.queue.scheduler_run_report.v1","passed":code==0,"exit_code":code,"dry_run":c.dry,"generated_at_utc":now()?,"scheduler":{"version":VERSION,"platform":"linux-cachyos-local"},"summary":summary,"jobs":arr(&s["jobs"])?.iter().map(|j|select(j,&["job_id","target_id","request_index","domain","status","attempts","http_status","last_error_kind","blocked_reasons","execution_report_path","artifact_manifest_path"])).collect::<Vec<_>>(),"command":command,"safety_boundary":"Phase 6 local/mock scheduler proof only; no live external scraping, secrets, destructive purges, deploys, benchmarks, or Windows support."}).as_object().ok_or("invalid report")?{report[k]=v.clone();}
    let rp = c.out.join("queue_run_report.json");
    write_json(&rp, &report)?;
    let mut files = vec![
        file_item(&snap, "manifest", "redacted")?,
        file_item(&c.state, "metrics", "not_applicable")?,
        file_item(&rp, "metrics", "not_applicable")?,
        file_item(&classification[0], "quarantine", "not_applicable")?,
        file_item(&classification[1], "quarantine", "not_applicable")?,
        file_item(&log, "logs", "not_applicable")?,
    ];
    for j in arr(&s["jobs"])? {
        let dir = c.out.join("jobs").join(text(&j["job_id"], ""));
        for (k, name, class) in [
            ("execution_report_path", "execution_report.json", "metrics"),
            (
                "artifact_manifest_path",
                "artifact_manifest.json",
                "manifest",
            ),
        ] {
            if !j[k].is_null() {
                files.push(file_item(&dir.join(name), class, "not_applicable")?);
            }
        }
    }
    write_json(
        &c.out.join("artifact_manifest.json"),
        &json!({"schema_version":ARTIFACT,"artifact_id":"phase6-adaptive-scheduler-local","launch_id":"phase6-adaptive-scheduler-local","run_id":"phase6-local-proof","generated_at_utc":now()?,"files":files,"request":{"headers_redacted":true,"body_redacted":true},"response":{"status":0,"headers_redacted":true,"body_capture":"redacted","error_kind":"not_applicable"},"redaction":{"status":"passed","pii_policy":"no_pii_expected","notes":"Phase 6 top-level proof files contain no raw secrets."},"retention":{"retention_days":7},"replay":{"safe_to_replay":false,"replay_reason":"local/mock proof; no live replay by default","requires_approval":true},"non_claims":no_claims()}),
    )?;
    print!(
        "{}",
        pretty(
            &json!({"exit_code":code,"status":status,"summary":summary,"report_path":show(&rp)})
        )
    );
    Ok(code)
}
pub(crate) fn run(args: &[&str]) -> i32 {
    if args.iter().any(|a| matches!(*a, "--help" | "-h")) {
        println!("{HELP}");
        return 0;
    }
    match schedule(args) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}
