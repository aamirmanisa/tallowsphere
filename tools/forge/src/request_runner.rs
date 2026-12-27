//! Bounded, loopback-only request-plan compatibility runner.
use crate::{
    observability::{display, timestamp},
    Res,
};
use serde_json::{json, Value as V};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use url::Url;
const CONTRACT: &str = "schemas/tallow/request-plan-execution-contract.v1.json";
const LIMIT: usize = 64 * 1024 * 1024;
const LEGAL: [&str; 6] = [
    "source_authority",
    "purpose",
    "legal_basis",
    "pii_policy",
    "retention_days",
    "robots_mode",
];
fn s(v: &V) -> &str {
    v.as_str().unwrap_or("")
}
fn a(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn marker(v: &V) -> V {
    json!(format!(
        "<redacted:sha256:{}>",
        sha(&serde_json::to_vec(v).unwrap_or_default())
    ))
}
fn write(p: &Path, v: &V) -> Res<()> {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(p, format!("{}\n", serde_json::to_string_pretty(v)?))?;
    Ok(())
}
fn jsonl(p: &Path, rows: &[V]) -> Res<()> {
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut w = String::new();
    for row in rows {
        w.push_str(&serde_json::to_string(row)?);
        w.push('\n');
    }
    fs::write(p, w)?;
    Ok(())
}
fn read(p: &Path) -> Res<V> {
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
fn safe_id(t: &str) -> String {
    let x = regex::Regex::new("[^A-Za-z0-9_.:-]+")
        .unwrap()
        .replace_all(t, "_");
    let x = x.trim_matches('_');
    if x.is_empty() {
        "request".into()
    } else {
        x.chars().take(96).collect()
    }
}
fn secret_name(t: &str) -> bool {
    let t = t.to_ascii_lowercase();
    matches!(
        t.as_str(),
        "cookie" | "set-cookie" | "key" | "password" | "query"
    ) || [
        "token",
        "secret",
        "credential",
        "auth",
        "api-key",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|x| t.contains(x))
        || t.ends_with("-key")
        || t.ends_with("_key")
}
fn secret_value(t: &str) -> bool {
    let t = t.to_ascii_lowercase();
    ["{{", "}}", "vault://", "secret://", "bearer ", "basic "]
        .iter()
        .any(|x| t.contains(x))
}
fn safe_url(t: &str) -> String {
    match Url::parse(t) {
        Ok(mut u) => {
            if !u.username().is_empty() || u.password().is_some() {
                let _ = u.set_username("");
                let _ = u.set_password(None);
            }
            u.set_fragment(None);
            let pairs = u
                .query_pairs()
                .map(|(k, v)| {
                    let x = if (k != "query" && secret_name(&k)) || secret_value(&v) {
                        "<redacted>".into()
                    } else {
                        v.into_owned()
                    };
                    (k.into_owned(), x)
                })
                .collect::<Vec<_>>();
            if !pairs.is_empty() && pairs.iter().any(|(_, v)| v == "<redacted>") {
                u.query_pairs_mut().clear().extend_pairs(&pairs);
            }
            u.to_string()
        }
        Err(_) => "<invalid URL>".into(),
    }
}
fn redact(v: &V, parent: &str, snapshot: bool) -> V {
    match v {
        V::Object(o) => V::Object(
            o.iter()
                .map(|(k, x)| {
                    let key = k.to_ascii_lowercase();
                    let r = if (snapshot
                        && (key == "auth_ref"
                            || parent == "headers"
                            || parent == "body" && key == "value"
                            || parent == "graphql" && key == "variables"
                            || (!matches!(key.as_str(), "query" | "source_authority")
                                && secret_name(k))))
                        || (!snapshot && secret_name(k))
                        || x.as_str().is_some_and(secret_value)
                    {
                        marker(x)
                    } else {
                        redact(x, &key, snapshot)
                    };
                    (k.clone(), r)
                })
                .collect(),
        ),
        V::Array(xs) => V::Array(xs.iter().map(|x| redact(x, parent, snapshot)).collect()),
        V::String(t) if secret_value(t) => marker(v),
        V::String(t) if t.starts_with("http://") || t.starts_with("https://") => json!(safe_url(t)),
        _ => v.clone(),
    }
}
fn parse_url(t: &str) -> Res<Url> {
    let u = Url::parse(t)?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host().is_none()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return Err("url must be HTTP(S) without inline credentials".into());
    }
    Ok(u)
}
fn local(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Domain(x)) => x == "localhost",
        Some(url::Host::Ipv4(x)) => x.is_loopback(),
        Some(url::Host::Ipv6(x)) => x.is_loopback(),
        None => false,
    }
}
fn rewrite(t: &str, mock: Option<&str>) -> Res<Url> {
    let u = parse_url(t)?;
    if let Some(b) = mock {
        let mut b = parse_url(b)?;
        b.set_path(&format!("{}{}", b.path().trim_end_matches('/'), u.path()));
        b.set_query(u.query());
        b.set_fragment(None);
        Ok(b)
    } else {
        Ok(u)
    }
}
#[derive(Clone)]
struct Req {
    index: usize,
    id: String,
    method: String,
    original: String,
    url: Option<Url>,
    headers: BTreeMap<String, String>,
    body: Option<Vec<u8>>,
    body_meta: V,
    graph: V,
    vault: V,
    raw: V,
    schema: Option<(PathBuf, V)>,
}
impl Req {
    fn reason(&self, field: &str, code: &str, message: &str, value: V) -> V {
        json!({"index":self.index,"target_id":self.id,"field":field,"value":value,"reason":message,"code":code,"severity":"fatal"})
    }
    fn dir(&self) -> String {
        format!("requests/{:04}-{}", self.index, safe_id(&self.id))
    }
    fn public_url(&self) -> String {
        safe_url(&self.original)
    }
    fn executed_url(&self) -> V {
        self.url
            .as_ref()
            .map(|x| json!(safe_url(x.as_str())))
            .unwrap_or(V::Null)
    }
    fn error(&self, kind: &str, msg: &str, retry: bool, blocked: bool, phase: &str) -> V {
        json!({"kind":kind,"message":msg,"retryable":retry,"policy_blocked":blocked,"source_target_id":self.id,"url":self.public_url(),"phase":phase})
    }
    fn row(&self, status: &str, reasons: &[V]) -> V {
        let rr: Vec<_> = reasons
            .iter()
            .filter(|x| x["index"] == self.index)
            .cloned()
            .collect();
        let kind = rr
            .first()
            .map(|x| canonical(s(&x["code"])))
            .unwrap_or("none");
        let msg = rr
            .iter()
            .map(|x| s(&x["reason"]))
            .collect::<Vec<_>>()
            .join("; ");
        let blocked = rr.iter().any(|x| {
            matches!(
                canonical(s(&x["code"])),
                "robots_policy" | "auth" | "browser"
            )
        });
        json!({"index":self.index,"target_id":self.id,"method":self.method,"original_url":self.public_url(),"executed_url":if status=="planned"{self.executed_url()}else{V::Null},"status":status,"attempts":0,"http_status":null,"body_len":0,"response_sha256":null,"content_type":null,"is_graphql":!self.graph.is_null(),"graphql":self.graph,"auth_ref_present":!self.vault.is_null(),"vault_reference":self.vault,"error_kind":kind,"error_message":if msg.is_empty(){V::Null}else{json!(msg)},"error":self.error(kind,if msg.is_empty(){"no error"}else{&msg},false,blocked,if status=="blocked"{"request_policy"}else{"request_planning"}),"artifacts":{"response_metadata":null,"response_body":null},"blocked_reasons":rr})
    }
}
fn canonical(code: &str) -> &str {
    match code {
        "network_error" => return "transport",
        "http_429" => return "rate_limited",
        "server" => return "http_5xx",
        "unsupported_provider_fail_closed" => return "auth",
        _ => {}
    }
    if code.starts_with("policy_")
        || code.starts_with("source_manifest_")
        || code.starts_with("compliance_gate_")
        || matches!(
            code,
            "external_network_disabled"
                | "live_execution_disabled"
                | "sensitive_header"
                | "sensitive_url"
        )
    {
        "robots_policy"
    } else if code.contains("browser") {
        "browser"
    } else if matches!(
        code,
        "inline_auth_ref" | "unsupported_vault_provider" | "unresolved_header_secret"
    ) {
        "auth"
    } else if code.starts_with("invalid_")
        || code.starts_with("unsupported_")
        || code.contains("extraction_schema")
    {
        "validation"
    } else {
        code
    }
}
fn prepare(i: usize, v: &V, mock: Option<&str>, scope: &str, methods: &[V]) -> (Req, Vec<V>) {
    let mut r = Req {
        index: i,
        id: s(&v["target_id"]).into(),
        method: s(&v["method"]).to_ascii_uppercase(),
        original: s(&v["url"]).into(),
        url: None,
        headers: BTreeMap::new(),
        body: None,
        body_meta: json!({"present":!v["body"].is_null(),"kind":v["body"]["kind"],"content_type":null,"sha256":null,"size_bytes":0}),
        graph: V::Null,
        vault: V::Null,
        raw: v.clone(),
        schema: None,
    };
    let mut rs = Vec::new();
    macro_rules! deny {
        ($field:expr,$code:expr,$msg:expr,$val:expr) => {
            rs.push(r.reason($field, $code, $msg, $val))
        };
    }
    if !methods.iter().any(|x| x == &r.method) {
        deny!(
            "method",
            "unsupported_method",
            "method is not supported by execution contract",
            json!(r.method)
        );
    }
    match rewrite(&r.original, mock) {
        Ok(u) => {
            if scope == "local" && !local(&u) {
                deny!(
                    "url",
                    "external_network_disabled",
                    "external_network_disabled: only loopback URLs are allowed",
                    json!(r.public_url())
                );
            }
            if u.query_pairs()
                .any(|(key, value)| (key != "query" && secret_name(&key)) || secret_value(&value))
            {
                deny!(
                    "url",
                    "sensitive_url",
                    "literal URL credentials are unsupported",
                    json!("<redacted>")
                );
            }
            r.url = Some(u)
        }
        Err(_) => deny!(
            "url",
            "invalid_url",
            "url must be HTTP(S) without inline credentials",
            json!("<redacted>")
        ),
    }
    if let Some(h) = v["headers"].as_object() {
        for (k, x) in h {
            let l = k.to_ascii_lowercase();
            let f = format!("headers.{k}");
            if secret_name(k) {
                deny!(
                    &f,
                    "sensitive_header",
                    "literal sensitive header values are unsupported",
                    json!("<redacted>")
                );
            } else if matches!(
                l.as_str(),
                "connection"
                    | "host"
                    | "content-length"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
            ) {
                deny!(
                    &f,
                    "unsupported_header",
                    "transport-controlled header",
                    json!("<redacted>")
                );
            } else if !x.is_string() {
                deny!(
                    &f,
                    "invalid_headers",
                    "header must be a string",
                    json!("<redacted>")
                );
            } else if secret_value(s(x)) {
                deny!(
                    &f,
                    "unresolved_header_secret",
                    "unresolved secret or credential value",
                    json!("<redacted>")
                );
            } else if reqwest::header::HeaderName::from_bytes(k.as_bytes()).is_err()
                || reqwest::header::HeaderValue::from_str(s(x)).is_err()
            {
                deny!(
                    &f,
                    "invalid_headers",
                    "invalid HTTP header",
                    json!("<redacted>")
                );
            } else {
                r.headers.insert(k.clone(), s(x).into());
            }
        }
    }
    let b = &v["body"];
    let kind = s(&b["kind"]);
    if b.is_null() || kind == "none" || kind.is_empty() {
        if r.method == "POST" {
            deny!(
                "body",
                "unsupported_body",
                "POST requires JSON body",
                V::Null
            );
        } else if !b.is_null() && !b.is_object() {
            deny!("body", "invalid_body", "body must be object", V::Null);
        }
    } else if kind != "json" || r.method != "POST" {
        deny!(
            "body.kind",
            "unsupported_body",
            "only POST JSON body is supported",
            json!(kind)
        );
    } else if b["value"].is_null() {
        deny!(
            "body.value",
            "invalid_body",
            "JSON body requires value",
            V::Null
        );
    } else {
        let ct = b["content_type"].as_str().unwrap_or("application/json");
        if !ct.to_ascii_lowercase().contains("application/json") {
            deny!(
                "body.content_type",
                "unsupported_body",
                "JSON body requires application/json",
                V::Null
            );
        } else {
            let bytes = serde_json::to_vec(&b["value"]).unwrap();
            r.body_meta = json!({"present":true,"kind":"json","content_type":ct,"sha256":sha(&bytes),"size_bytes":bytes.len()});
            r.body = Some(bytes);
        }
    }
    let g = &v["graphql"];
    if g.is_null()
        && b["value"]["query"].as_str().is_some_and(|q| {
            regex::Regex::new(r"\b(mutation|subscription)\b")
                .unwrap()
                .is_match(q)
        })
    {
        deny!(
            "graphql",
            "unsupported_graphql",
            "non-query GraphQL operations are forbidden",
            V::Null
        );
    }
    if !g.is_null() {
        let q = s(&b["value"]["query"]);
        if !g.is_object() {
            deny!(
                "graphql",
                "invalid_graphql",
                "graphql must be an object",
                V::Null
            );
        } else if !g["query_ref"].is_null()
            || g["operation_type"] != "query"
            || r.method != "POST"
            || r.body.is_none()
            || q.is_empty()
            || g.get("operation_name").is_some_and(|x| {
                !x.is_null()
                    && !x.as_str().is_some_and(|name| {
                        regex::Regex::new(r"^[_A-Za-z][_0-9A-Za-z]*$")
                            .unwrap()
                            .is_match(name)
                    })
            })
            || regex::Regex::new(r"\b(mutation|subscription)\b")
                .unwrap()
                .is_match(q)
        {
            deny!(
                "graphql",
                "unsupported_graphql",
                "only inline POST GraphQL query operations supported",
                V::Null
            );
        }
        r.graph = json!({"operation_type":if g["operation_type"]=="query"{json!("query")}else{V::Null},"operation_name":g["operation_name"].as_str().filter(|name| regex::Regex::new(r"^[_A-Za-z][_0-9A-Za-z]*$").unwrap().is_match(name)),"variables_sha256":if g["variables"].is_null(){V::Null}else{json!(sha(&serde_json::to_vec(&g["variables"]).unwrap()))}});
    }
    let auth = &v["auth_ref"];
    if !auth.is_null() {
        let raw = s(auth);
        let (scheme, provider) = if let Some((scheme, tail)) = raw.split_once("://") {
            (
                scheme,
                if scheme == "vault" {
                    tail.split('/').next().unwrap_or("unknown")
                } else {
                    scheme
                },
            )
        } else {
            ("inline", "inline")
        };
        let provider = provider.to_ascii_lowercase();
        let parsed_label = regex::Regex::new(r"^[a-zA-Z][a-zA-Z0-9_-]{0,63}$").unwrap();
        let safe_provider = if parsed_label.is_match(&provider) {
            provider.as_str()
        } else {
            "unknown"
        };
        let safe_scheme = if parsed_label.is_match(scheme) {
            scheme
        } else {
            "unknown"
        };
        let status = if matches!(scheme, "vault" | "local" | "fake")
            && matches!(provider.as_str(), "local" | "fake")
        {
            "accepted_local_reference"
        } else if scheme == "inline" {
            deny!(
                "auth_ref",
                "inline_auth_ref",
                "inline authentication is unsupported",
                json!("<redacted>")
            );
            "inline_auth_ref_rejected"
        } else {
            deny!(
                "auth_ref",
                "unsupported_vault_provider",
                "real vault providers are fail-closed",
                json!("<redacted>")
            );
            "unsupported_provider_fail_closed"
        };
        r.vault = json!({"index":i,"target_id":r.id,"scheme":safe_scheme,"provider_id":safe_provider,"reference_hash":sha(raw.as_bytes()),"status":status,"resolution_status":status,"secret_material_resolved":false,"secret_material_serialized":false,"auth_ref_serialized":false,"real_vault_contacted":false});
    }
    let fb = &v["browser_fallback"];
    if !fb.is_null() {
        if !fb.is_object() {
            deny!(
                "browser_fallback",
                "invalid_browser_fallback",
                "browser fallback must be object",
                V::Null
            );
        } else if let Some(m) = fb.get("mode") {
            if m != "never" {
                deny!(
                    "browser_fallback.mode",
                    if m == "reasoned" {
                        "live_browser_fallback_not_enabled"
                    } else if m.is_string() {
                        "unsupported_browser_fallback"
                    } else {
                        "invalid_browser_fallback"
                    },
                    "browser fallback is fail-closed",
                    m.clone()
                );
            }
        }
    }
    let p = &v["artifact_policy"];
    if !p.is_null() {
        if !p.is_object() {
            deny!(
                "artifact_policy",
                "invalid_artifact_policy",
                "artifact policy must be object",
                V::Null
            );
        } else {
            if p.get("capture_body")
                .is_some_and(|x| x != "none" && x != "redacted")
            {
                deny!(
                    "artifact_policy.capture_body",
                    "unsupported_artifact_policy",
                    "only none/redacted capture supported",
                    V::Null
                );
            }
            for k in ["screenshots", "har", "dom"] {
                if p.get(k).is_some_and(|x| x != "never") {
                    deny!(
                        &format!("artifact_policy.{k}"),
                        "browser_artifact_capture_not_enabled",
                        "browser artifacts fail closed",
                        V::Null
                    );
                }
            }
            if p.get("response_snippet_bytes")
                .is_some_and(|x| !x.is_null() && x.as_u64().is_none())
            {
                deny!(
                    "artifact_policy.response_snippet_bytes",
                    "invalid_artifact_policy",
                    "snippet size must be nonnegative",
                    V::Null
                );
            }
        }
    }
    let retry = &v["retry"];
    if !retry.is_null()
        && (!retry.is_object()
            || retry
                .get("max_attempts")
                .is_some_and(|x| !x.as_u64().is_some_and(|n| (1..=10).contains(&n)))
            || ["backoff_ms", "retry_on_error_kinds"]
                .iter()
                .any(|k| retry.get(*k).is_some_and(|x| !x.is_null() && !x.is_array())))
    {
        deny!(
            "retry",
            "invalid_retry",
            "invalid retry configuration",
            V::Null
        );
    }
    if !v["extraction_schema_ref"].is_null() {
        match load_schema(&v["extraction_schema_ref"]) {
            Ok(schema) => r.schema = Some(schema),
            Err(_) => deny!(
                "extraction_schema_ref",
                "extraction_schema_invalid",
                "extraction schema could not be loaded",
                V::Null
            ),
        }
    }
    (r, rs)
}
fn load_schema(v: &V) -> Res<(PathBuf, V)> {
    let root = std::env::current_dir()?.canonicalize()?;
    let p = root.join(s(v)).canonicalize()?;
    if !p.starts_with(&root) || !p.is_file() {
        return Err("schema outside registry".into());
    }
    let x = read(&p)?;
    if x["schema_version"] != "tallow.extraction_schema.v1"
        || s(&x["schema_id"]).is_empty()
        || s(&x["entity"]).is_empty()
        || a(&x["fields"]).is_empty()
    {
        return Err("invalid schema".into());
    }
    Ok((p, x))
}
fn all_reasons(reqs: &[Req], field: &str, code: &str, msg: &str) -> Vec<V> {
    reqs.iter()
        .map(|r| r.reason(field, code, msg, V::Null))
        .collect()
}
fn domains(host: &str, v: &V) -> bool {
    a(v).iter().any(|x| {
        let d = s(x).trim_start_matches('.').to_ascii_lowercase();
        !d.is_empty() && (host == d || host.ends_with(&format!(".{d}")))
    })
}
fn patterns(url: &str, v: &V) -> bool {
    a(v).iter()
        .any(|x| glob::Pattern::new(s(x)).is_ok_and(|p| p.matches(url)))
}
fn policy(plan: &V, reqs: &[Req], required: bool) -> (Vec<V>, bool) {
    let src = &plan["source_manifest"];
    let fail = |f, c, m| (all_reasons(reqs, f, c, m), true);
    if plan.get("source_manifest").is_none() && !required {
        return (vec![], false);
    }
    if !src.is_object() {
        return fail(
            "source_manifest",
            if src.is_null() {
                "source_manifest_missing"
            } else {
                "source_manifest_invalid"
            },
            "source manifest reference required",
        );
    }
    let p = Path::new(s(&src["path"]));
    if !p.exists() {
        return fail(
            "source_manifest.path",
            "source_manifest_missing",
            "source manifest file does not exist",
        );
    }
    if !p.is_file() {
        return fail(
            "source_manifest.path",
            "source_manifest_invalid",
            "source manifest must be a readable JSON file",
        );
    }
    let raw = match fs::read(p) {
        Ok(x) => x,
        Err(_) => {
            return fail(
                "source_manifest.path",
                "source_manifest_invalid",
                "source manifest could not be read",
            )
        }
    };
    if src["sha256"] != sha(&raw) {
        return fail(
            "source_manifest.sha256",
            "source_manifest_sha256",
            "source manifest sha256 does not match request plan",
        );
    }
    let m: V = match serde_json::from_slice::<V>(&raw) {
        Ok(x) if x.is_object() => x,
        _ => {
            return fail(
                "source_manifest",
                "source_manifest_invalid",
                "source manifest must be valid JSON object",
            )
        }
    };
    let p = &m["policy"];
    if !p.is_object() {
        return fail(
            "policy",
            "policy_missing",
            "source manifest policy required",
        );
    }
    let mut rs = vec![];
    for r in reqs {
        let u = match parse_url(&r.original) {
            Ok(u) => u,
            Err(_) => {
                rs.push(r.reason("url", "invalid_url", "invalid URL", V::Null));
                continue;
            }
        };
        let host = u.host_str().unwrap_or("").trim_matches(['[', ']']);
        let deny = &p["denylist"];
        let allow = &p["allowlist"];
        if domains(host, &deny["domains"]) || patterns(&r.original, &deny["url_patterns"]) {
            rs.push(r.reason(
                "policy.denylist",
                "policy_denylist",
                "target is blocked by source manifest denylist",
                json!(r.public_url()),
            ));
        }
        if !domains(host, &allow["domains"]) && !patterns(&r.original, &allow["url_patterns"]) {
            rs.push(r.reason(
                "policy.allowlist",
                "policy_allowlist",
                "target is not covered by source manifest allowlist",
                json!(r.public_url()),
            ));
        }
        let robot = p["robots"]["mode"]
            .as_str()
            .unwrap_or(s(&r.raw["compliance"]["robots_mode"]));
        if !matches!(robot, "strict" | "advisory") {
            rs.push(r.reason(
                "policy.robots.mode",
                if robot == "off" {
                    "policy_robots_off_requires_approval"
                } else {
                    "policy_robots"
                },
                "robots policy not approved",
                json!(robot),
            ));
        }
        let limit = &p["rate_limits"]["per_domain"][host];
        if ["requests_per_minute", "concurrent"]
            .iter()
            .any(|k| limit[*k].as_u64().unwrap_or(0) == 0)
        {
            rs.push(r.reason(
                "policy.rate_limits.per_domain",
                "policy_rate_limit",
                "positive per-domain rate limits required",
                json!(host),
            ));
        }
        let target = a(&m["targets"]).iter().find(|t| t["id"] == r.id);
        let c = target
            .map(|x| &x["compliance"])
            .filter(|x| x.is_object())
            .unwrap_or(&r.raw["compliance"]);
        if LEGAL.iter().any(|k| c.get(*k).is_none()) || c["requires_approval"] == true {
            rs.push(r.reason(
                "compliance",
                "policy_compliance",
                "complete approval-free compliance metadata required",
                V::Null,
            ));
        }
    }
    (rs, true)
}
fn compliance(plan: &V, reqs: &[Req], path: Option<&str>) -> Vec<V> {
    let fail = |f, c, m| all_reasons(reqs, f, c, m);
    let Some(path) = path else {
        return fail(
            "compliance_gate_report",
            "compliance_gate_report_required",
            "live preflight requires compliance gate report",
        );
    };
    let g = match read(Path::new(path)) {
        Ok(x) => x,
        Err(_) => {
            return fail(
                "compliance_gate_report",
                "compliance_gate_report_invalid",
                "compliance gate report unreadable",
            )
        }
    };
    if g["schema_version"] != "tallow.compliance_gate_report.v1" || g["passed"] != true {
        return fail(
            "compliance_gate_report",
            "compliance_gate_report_invalid",
            "passing compliance gate required",
        );
    }
    let p = &g["production_gate"];
    let l = &g["legal"]["targets"];
    if !p.is_object() || !l.is_array() || p["legal_metadata_status"] != "complete" {
        return fail(
            "compliance_gate_report.legal",
            "compliance_gate_legal_metadata_missing",
            "complete legal metadata required",
        );
    }
    if p["redaction_status"] != "passed"
        || p["retention_status"] != "dry_run_only"
        || p["network_io_performed"] != false
        || p["destructive_retention_performed"] != false
        || p["accepted_for_live_preflight"] != true
    {
        return fail(
            "compliance_gate_report.production_gate",
            "compliance_gate_report_invalid",
            "invalid production gate proof",
        );
    }
    if !plan["source_manifest"]["sha256"].is_null()
        && g["target_manifest"]["sha256"] != plan["source_manifest"]["sha256"]
    {
        return fail(
            "compliance_gate_report.target_manifest.sha256",
            "compliance_gate_report_invalid",
            "target manifest sha256 must be present and match",
        );
    }
    for r in reqs {
        if !a(l).iter().any(|x| {
            x["target_id"] == r.id && LEGAL.iter().all(|k| !x[*k].is_null() && x[*k] != "")
        }) {
            return fail(
                "compliance_gate_report.legal.targets",
                "compliance_gate_legal_metadata_missing",
                "complete legal target metadata required",
            );
        }
    }
    if g["vault"]["real_vault_contacted"] != false
        || g["vault"]["secret_material_serialized"] != false
        || g["redaction"]["raw_values_emitted"] != false
        || g["retention"]["destructive_action_performed"] != false
    {
        return fail(
            "compliance_gate_report",
            "compliance_gate_report_invalid",
            "unsafe compliance proof",
        );
    }
    vec![]
}
struct Attempt {
    status: Option<u16>,
    kind: &'static str,
    body: Vec<u8>,
    ct: Option<String>,
    headers: Vec<String>,
    ms: u128,
    success: bool,
    retryable: bool,
}
fn attempt(r: &Req, client: &reqwest::blocking::Client, max: usize) -> Attempt {
    let now = Instant::now();
    let mut f = Attempt {
        status: None,
        kind: "transport",
        body: vec![],
        ct: None,
        headers: vec![],
        ms: 0,
        success: false,
        retryable: true,
    };
    let mut q = client.request(
        reqwest::Method::from_bytes(r.method.as_bytes()).unwrap(),
        r.url.clone().unwrap(),
    );
    for (k, v) in &r.headers {
        q = q.header(k, v);
    }
    if let Some(b) = &r.body {
        if !r
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            q = q.header("Content-Type", s(&r.body_meta["content_type"]));
        }
        q = q.body(b.clone());
    }
    match q.send() {
        Ok(mut x) => {
            let status = x.status().as_u16();
            f.status = Some(status);
            f.ct = x
                .headers()
                .get("content-type")
                .and_then(|h| h.to_str().ok())
                .map(str::to_owned);
            f.headers = x.headers().keys().map(|k| k.to_string()).collect();
            f.headers.sort();
            let read = (&mut x).take(max as u64 + 1).read_to_end(&mut f.body);
            f.kind = if read.is_err() {
                "transport"
            } else if f.body.len() > max {
                "body_too_large"
            } else {
                match status {
                    200..=299 => "none",
                    300..=399 => "robots_policy",
                    401 | 403 => "auth",
                    429 => "rate_limited",
                    400..=499 => "http_4xx",
                    500..=599 => "http_5xx",
                    _ => "unknown",
                }
            };
            f.body.truncate(max);
            f.success = f.kind == "none";
            f.retryable = matches!(
                f.kind,
                "transport" | "timeout" | "rate_limited" | "http_5xx"
            );
        }
        Err(e) => {
            f.kind = if e.is_timeout() {
                "timeout"
            } else {
                "transport"
            };
        }
    }
    f.ms = now.elapsed().as_millis();
    f
}
fn execute(
    r: &Req,
    out: &Path,
    client: &reqwest::blocking::Client,
    max: usize,
) -> Res<(V, Attempt)> {
    let dir = r.dir();
    let req_art = json!({"schema_version":"tallow.request_plan_request_artifact.v1","index":r.index,"target_id":r.id,"method":r.method,"original_url":r.public_url(),"executed_url":r.executed_url(),"headers_redacted":true,"header_names":r.headers.keys().collect::<Vec<_>>(),"body":r.body_meta,"graphql":r.graph,"auth_ref_present":!r.vault.is_null(),"vault_reference":r.vault,"compliance":redact(&r.raw["compliance"],"",true)});
    write(&out.join(&dir).join("request.redacted.json"), &req_art)?;
    let retry = &r.raw["retry"];
    let n = retry["max_attempts"].as_u64().unwrap_or(1);
    let mut records = vec![];
    let f = loop {
        let f = attempt(r, client, max);
        records.push(json!({"attempt":records.len()+1,"http_status":f.status,"duration_ms":f.ms,"error_kind":f.kind,"success":f.success}));
        if f.success
            || records.len() as u64 >= n
            || !f.retryable
            || !a(&retry["retry_on_error_kinds"])
                .iter()
                .any(|x| x == f.kind)
        {
            break f;
        }
        let back = a(&retry["backoff_ms"]);
        if !back.is_empty() {
            let ms = back[(records.len() - 1).min(back.len() - 1)]
                .as_u64()
                .unwrap_or(0)
                .min(2000);
            std::thread::sleep(Duration::from_millis(ms));
        }
    };
    let mut body_art = V::Null;
    let mut red_sha = V::Null;
    let mut capture = "none";
    if r.raw["artifact_policy"]["capture_body"] == "redacted" {
        capture = "redacted";
        let mut red = if let Ok(v) = serde_json::from_slice::<V>(&f.body) {
            serde_json::to_vec(&redact(&v, "", false))?
        } else {
            serde_json::to_vec(&marker(&json!(String::from_utf8_lossy(&f.body))))?
        };
        let n = r.raw["artifact_policy"]["response_snippet_bytes"]
            .as_u64()
            .filter(|n| *n > 0)
            .unwrap_or(4096);
        red.truncate(max.min(n as usize));
        let rel = format!("{dir}/response.body.redacted.txt");
        fs::write(out.join(&rel), &red)?;
        body_art = json!(rel);
        red_sha = json!(sha(&red));
    }
    let meta_rel = format!("{dir}/response.metadata.json");
    write(
        &out.join(&meta_rel),
        &json!({"schema_version":"tallow.request_plan_response_artifact.v1","index":r.index,"target_id":r.id,"attempt_index":records.len(),"status_code":f.status.unwrap_or(0),"final_url":r.executed_url(),"headers_redacted":true,"response_header_names":f.headers,"body_size":f.body.len(),"body_sha256":sha(&f.body),"redacted_body_sha256":red_sha,"body_capture":capture,"content_type":f.ct,"duration_ms":f.ms,"error_kind":f.kind,"retryable":f.retryable,"body_artifact":body_art}),
    )?;
    let mut row = r.row(if f.success { "succeeded" } else { "failed" }, &[]);
    let obj = row.as_object_mut().unwrap();
    obj.extend(json!({"executed_url":r.executed_url(),"attempts":records.len(),"attempt_records":records,"http_status":f.status,"body_len":f.body.len(),"response_sha256":if f.body.is_empty(){V::Null}else{json!(sha(&f.body))},"content_type":f.ct,"error_kind":f.kind,"error":r.error(f.kind,if f.success{"no error"}else{"request failed"},f.retryable,f.kind=="robots_policy","request_execution"),"retryable":f.retryable,"artifacts":{"response_metadata":meta_rel,"response_body":body_art}}).as_object().unwrap().clone());
    Ok((row, f))
}
fn select_values(payload: &V, text: &str, sel: &V) -> Vec<V> {
    let val = s(&sel["value"]);
    match s(&sel["kind"]) {
        "json_path" => {
            let Some(path) = val.strip_prefix("$.") else {
                return vec![];
            };
            let mut xs = vec![payload];
            for part in path.split('.') {
                let array = part.ends_with("[*]");
                let key = part.strip_suffix("[*]").unwrap_or(part);
                let mut next = vec![];
                for x in xs {
                    let elements = if x.is_array() {
                        a(x).iter().collect::<Vec<_>>()
                    } else {
                        vec![x]
                    };
                    for e in elements {
                        if let Some(v) = e.get(key) {
                            if array {
                                next.extend(a(v));
                            } else {
                                next.push(v);
                            }
                        }
                    }
                }
                xs = next;
            }
            xs.into_iter().cloned().collect()
        }
        "css" => {
            let doc = scraper::Html::parse_document(text);
            let Ok(selector) = scraper::Selector::parse(val) else {
                return vec![];
            };
            doc.select(&selector)
                .filter_map(|node| {
                    if let Some(attr) = sel["attribute"].as_str() {
                        node.value().attr(attr).map(|v| json!(v))
                    } else {
                        Some(json!(node
                            .text()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")))
                    }
                })
                .collect()
        }
        "meta" => {
            let doc = scraper::Html::parse_document(text);
            doc.select(&scraper::Selector::parse("meta").unwrap())
                .filter(|node| {
                    node.value().attr("name") == Some(val)
                        || node.value().attr("property") == Some(val)
                })
                .filter_map(|node| node.value().attr("content").map(|v| json!(v)))
                .collect()
        }
        "regex" => regex::Regex::new(val)
            .map(|re| {
                re.captures_iter(text)
                    .filter_map(|c| c.get(1).or_else(|| c.get(0)).map(|m| json!(m.as_str())))
                    .collect()
            })
            .unwrap_or_default(),
        _ => vec![],
    }
}
fn extract(r: &Req, f: &Attempt, at: &str) -> Vec<V> {
    let Some((_, schema)) = &r.schema else {
        return vec![];
    };
    if !f.success {
        return vec![];
    }
    let text = String::from_utf8_lossy(&f.body);
    let payload: V = serde_json::from_slice(&f.body).unwrap_or(V::Null);
    let fields = a(&schema["fields"]);
    let mut prepared = vec![];
    let mut n = 1;
    for field in fields {
        let mut selectors = a(&field["selectors"]).to_vec();
        selectors.sort_by_key(|s| s["priority"].as_i64().unwrap_or(0));
        let sv: Vec<_> = selectors
            .into_iter()
            .map(|s| {
                let vals = select_values(&payload, &text, &s);
                n = n.max(vals.len());
                (s, vals)
            })
            .collect();
        prepared.push((field, sv));
    }
    let mut rows = vec![];
    for i in 0..n {
        let mut cells = serde_json::Map::new();
        let mut reasons = BTreeSet::new();
        let mut nulls = 0;
        let mut confidence = 1.0_f64;
        let mut hits = 0;
        for (field, sv) in &prepared {
            let name = s(&field["name"]);
            let ty = s(&field["type"]);
            let required = field["required"] == true;
            let mut val = V::Null;
            let mut kind = V::Null;
            let mut selector = V::Null;
            let mut conf = 0.0;
            let coercions = a(&field["coercion"]);
            let has = |step: &str| coercions.iter().any(|x| x == step);
            for (sel, values) in sv {
                if let Some(v) = values.get(i) {
                    val = v.clone();
                    kind = sel["kind"].clone();
                    selector = sel["value"].clone();
                    conf = sel["confidence_hint"].as_f64().unwrap_or(0.9);
                    break;
                }
            }
            if let Some(t) = val.as_str() {
                let mut t = t.to_owned();
                if has("trim") {
                    t = t.trim().into();
                }
                if has("normalize_whitespace") {
                    t = t.split_whitespace().collect::<Vec<_>>().join(" ");
                }
                val = json!(t);
                if ty == "money" && has("parse_money") {
                    if let Ok(amount) = t.replace(['$', ','], "").trim().parse::<f64>() {
                        if amount.is_finite() {
                            val = json!({"amount":amount,"cents":(amount*100.0).round() as i64});
                        }
                    }
                }
            }
            if (val.is_null() || val == "") && ty == "url" && has("parse_url") {
                val = json!(r.public_url());
                kind = json!("literal");
                selector = json!("source_url");
                conf = 0.75;
            }
            let found = !val.is_null() && val != "";
            let evidence = if found {
                hits += 1;
                confidence = confidence.min(conf);
                format!("method:{};selector:{}", s(&kind), s(&selector))
            } else {
                val = V::Null;
                conf = 0.0;
                reasons.insert(format!("selector_miss:{name}"));
                if required {
                    nulls += 1;
                    reasons.insert(format!("required_field_null:{name}"));
                }
                "selector_miss".into()
            };
            cells.insert(name.into(),json!({"value":val,"type":ty,"required":required,"confidence":conf,"null_reason":if found{V::Null}else{json!("missing")},"selector_kind":kind,"selector":selector,"degraded":!found,"source_evidence":evidence.chars().take(256).collect::<String>()}));
        }
        if hits == 0 {
            confidence = 0.0;
        }
        let min = schema["quality"]["min_row_confidence"]
            .as_f64()
            .unwrap_or(0.0);
        if confidence < min {
            reasons.insert("row_confidence_below_min".into());
        }
        let quarantine = nulls
            > schema["quality"]["max_null_required_fields"]
                .as_u64()
                .unwrap_or(0)
            || confidence < min;
        rows.push(json!({"schema_version":"tallow.extraction_row.v1","row_id":safe_id(&format!("{}-{}-{i}",r.id,s(&schema["schema_id"]))),"run_id":"request_plan_runner","target_id":r.id,"source_url":r.public_url(),"extraction_schema_id":schema["schema_id"],"extraction_schema_version":schema["schema_version"],"entity":schema["entity"],"row_index":i,"extracted_at_utc":at,"mode":"local_mock","status":if quarantine{"quarantined"}else{"accepted"},"row_confidence":confidence,"fields":cells,"quality":{"required_null_count":nulls,"selector_health":hits as f64/fields.len().max(1) as f64,"drift_detected":!reasons.is_empty(),"quarantine_reasons":if quarantine{reasons}else{BTreeSet::new()}},"non_claims":{"live_scraping":false,"external_dataset":false,"production_ready":false}}));
    }
    rows
}
fn gate(report: &mut V, name: &str, pass: bool, details: &str) {
    report["gates"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name":name,"status":if pass{"pass"}else{"fail"},"details":details}));
}
fn block(report: &mut V, reqs: &[Req], rs: Vec<V>, name: &str) {
    report["requests"] = json!(reqs
        .iter()
        .map(|r| r.row("blocked", &rs))
        .collect::<Vec<_>>());
    report["summary"]["blocked"] = json!(a(&report["requests"])
        .iter()
        .filter(|r| !a(&r["blocked_reasons"]).is_empty())
        .count());
    report["summary"]["unsupported"] = json!(rs.len());
    report["unsupported"] = json!(rs);
    gate(report, name, false, "request plan refused");
    for x in a(&report["unsupported"]) {
        eprintln!("request plan refused: {}", s(&x["reason"]));
    }
}
fn finish(
    report: &mut V,
    code: i32,
    started: Instant,
    at: u64,
    out: &Path,
    report_path: &Path,
) -> Res<i32> {
    report["passed"] = json!(code == 0);
    report["exit_code"] = json!(code);
    report["summary"]["duration_ms"] = json!(started.elapsed().as_millis());
    let vault = out.join("vault_resolution_report.json");
    write(&vault, &report["vault_resolution"])?;
    report["output"]["vault_resolution_report"] = json!({"path":display(&vault),"schema_version":"tallow.vault_resolution_report.v1","sha256":sha(&fs::read(&vault)?)});
    let manifest = out.join("artifact_manifest.json");
    report["output"]["artifact_manifest"] = json!({"path":display(&manifest),"schema_version":"tallow.artifact_manifest.v1","sha256":null});
    jsonl(&out.join("requests.jsonl"), a(&report["requests"]))?;
    write(report_path, report)?;
    fn entry(p: &Path, name: &str, cls: &str) -> Res<V> {
        let b = fs::read(p)?;
        Ok(
            json!({"path":name,"artifact_class":cls,"exists":true,"redaction_status":"redacted","size_bytes":b.len(),"sha256":sha(&b)}),
        )
    }
    fn walk(out: &Path, dir: &Path, report_path: &Path, files: &mut Vec<V>) -> Res<()> {
        for node in fs::read_dir(dir)? {
            let node = node?;
            let p = node.path();
            if node.file_type()?.is_dir() {
                walk(out, &p, report_path, files)?;
            } else if node.file_type()?.is_file() {
                let rel = p.strip_prefix(out)?.to_string_lossy();
                if rel != "artifact_manifest.json"
                    && crate::observability::absolute(&p) != report_path
                {
                    files.push(entry(
                        &p,
                        &rel,
                        if rel.ends_with(".jsonl") {
                            "normalized_rows"
                        } else if rel.ends_with("response.metadata.json")
                            || rel.ends_with("response.body.redacted.txt")
                        {
                            "raw_response"
                        } else if rel.ends_with("request.redacted.json") {
                            "other"
                        } else if rel == "extraction/validation_report.json" {
                            "metrics"
                        } else {
                            "manifest"
                        },
                    )?);
                }
            }
        }
        Ok(())
    }
    let mut files = vec![entry(report_path, &display(report_path), "metrics")?];
    walk(
        out,
        out,
        &crate::observability::absolute(report_path),
        &mut files,
    )?;
    files.sort_by(|x, y| s(&x["path"]).cmp(s(&y["path"])));
    write(
        &manifest,
        &json!({"schema_version":"tallow.artifact_manifest.v1","artifact_id":out.file_name().unwrap_or_default().to_string_lossy(),"launch_id":out.file_name().unwrap_or_default().to_string_lossy(),"run_id":"request_plan_runner","generated_at_utc":timestamp(at),"files":files,"redaction":{"status":"passed","pii_policy":"runner_local_mock_redacted","notes":"raw request bodies are not embedded"},"retention":{"retention_days":7,"delete_after_utc":timestamp(at+7*86400)},"replay":{"safe_to_replay":false,"requires_approval":true,"replay_reason":"request-level review required"}}),
    )?;
    Ok(code)
}
fn inner(args: &[&str]) -> Res<i32> {
    let start = Instant::now();
    let at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let ts = timestamp(at);
    let mut opts = BTreeMap::new();
    let mut flags = BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        let k = args[i];
        if matches!(k, "--dry-run" | "--live-policy-preflight") {
            flags.insert(k);
            i += 1;
        } else if matches!(
            k,
            "--plan"
                | "--report"
                | "--report-path"
                | "--output-dir"
                | "--mock-base-url"
                | "--network-scope"
                | "--concurrency"
                | "--timeout-seconds"
                | "--max-response-bytes"
                | "--compliance-gate-report"
        ) {
            let val = *args.get(i + 1).ok_or("missing argument value")?;
            opts.insert(if k == "--report" { "--report-path" } else { k }, val);
            i += 2;
        } else {
            return Err(format!("unknown argument {k}").into());
        }
    }
    let plan_path = Path::new(*opts.get("--plan").ok_or("--plan required")?);
    let report_path = Path::new(*opts.get("--report-path").ok_or("--report-path required")?);
    let out = opts
        .get("--output-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            report_path.with_file_name(format!(
                "{}-artifacts",
                report_path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
            ))
        });
    let contract_raw = fs::read(CONTRACT)?;
    let contract: V = serde_json::from_slice(&contract_raw)?;
    let max: usize = opts
        .get("--max-response-bytes")
        .map(|x| x.parse())
        .transpose()?
        .unwrap_or(
            contract["body_limits"]["max_response_bytes_default"]
                .as_u64()
                .unwrap_or(1048576) as usize,
        );
    let timeout: f64 = opts.get("--timeout-seconds").unwrap_or(&"5").parse()?;
    let concurrency: u64 = opts.get("--concurrency").unwrap_or(&"1").parse()?;
    let scope = *opts.get("--network-scope").unwrap_or(&"local");
    if max == 0
        || max > LIMIT
        || !timeout.is_finite()
        || timeout <= 0.0
        || timeout > 3600.0
        || concurrency == 0
        || !matches!(scope, "local" | "live" | "live-preflight")
    {
        return Err("invalid execution limits or network scope".into());
    }
    let mock = opts.get("--mock-base-url").copied();
    let dry = flags.contains("--dry-run");
    let preflight =
        scope == "live-preflight" || scope == "live" && flags.contains("--live-policy-preflight");
    let raw = fs::read(plan_path)?;
    let plan: V = serde_json::from_slice(&raw)?;
    let out_abs = crate::observability::absolute(&out);
    let report_abs = crate::observability::absolute(report_path);
    let plan_abs = crate::observability::absolute(plan_path);
    if report_abs == plan_abs
        || (report_abs.starts_with(&out_abs) && report_abs != out_abs.join("execution_report.json"))
        || plan_abs.starts_with(&out_abs)
        || out
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        || out.symlink_metadata().is_ok() && (!out.is_dir() || fs::read_dir(&out)?.next().is_some())
        || report_path.symlink_metadata().is_ok()
    {
        return Err("output must not alias inputs or pre-existing data".into());
    }
    fs::create_dir_all(&out)?;
    let mut snapshot = redact(&plan, "", true);
    if snapshot.is_object() {
        snapshot["artifact_snapshot_redacted"] = json!(true);
    }
    write(&out.join("request_plan.v1.json"), &snapshot)?;
    let mut report = json!({"schema_version":"tallow.request_plan_run_report.v1","passed":false,"exit_code":null,"dry_run":dry,"generated_at_utc":ts,"runner":{"name":"tallow-forge request-runner","version":"phase2-request-plan-runner-v1","platform":std::env::consts::OS},"execution_core":{"schema_version":contract["schema_version"],"version":contract["version"],"source":CONTRACT,"role":"rust_native_runner","sha256":sha(&contract_raw),"supported_methods":contract["supported_methods"],"max_response_bytes_default":contract["body_limits"]["max_response_bytes_default"]},"plan":{"path":display(plan_path),"sha256":sha(&raw),"schema_version":plan["schema_version"],"manifest_id":plan["manifest_id"],"request_count":plan["request_count"],"source_manifest":snapshot["source_manifest"]},"mode":{"network_scope":scope,"mock_base_url":mock.map(safe_url),"concurrency":concurrency,"timeout_seconds":timeout,"max_response_bytes":max,"fail_on_unsupported":true,"compliance_gate_report":opts.get("--compliance-gate-report").map(|x|display(Path::new(x)))},"browser_fallback":{"implemented":false,"default_mode":"never","recognized_modes":["never","reasoned"],"enabled_modes":["never"],"reasoned_mode":"fail_closed_until_websocket_cdp_artifact_gate","websocket_cdp":"not_implemented","pipe_transport":"fail_closed","artifact_capture":"blocked_until_browser_runtime_proof","challenge_policy":"classify_and_stop_no_stealth_or_captcha_bypass"},"non_claims":{"browser_execution":false,"vault_secret_resolution":false,"production_compliance":false,"benchmark_or_performance_claim":false,"live_external_scraping":false},"output":{"output_dir":display(&out),"artifact_manifest":null,"vault_resolution_report":null,"extraction":null},"summary":{"planned":a(&plan["requests"]).len(),"executed":0,"succeeded":0,"failed":0,"blocked":0,"unsupported":0,"attempts":0,"extraction_rows":0,"extraction_quarantined":0,"duration_ms":0},"gates":[],"unsupported":[],"requests":[],"vault_resolution":{"schema_version":"tallow.vault_resolution_report.v1","generated_at_utc":ts,"resolver":"fake_local_reference_only","references_total":0,"references":[],"no_secret_material_resolved":true,"secret_material_serialized":false,"real_vault_contacted":false,"non_claims":{"no_real_vault_configuration":true,"no_real_secret_material":true,"no_live_secret_resolution":true}}});
    let shape = plan["schema_version"] == "tallow.request_plan.v1"
        && plan["requests"].is_array()
        && plan["request_count"] == a(&plan["requests"]).len()
        && a(&plan["requests"]).iter().all(|x| {
            x.is_object()
                && !s(&x["target_id"]).is_empty()
                && !s(&x["url"]).is_empty()
                && x["method"].is_string()
                && x["headers"].is_object()
                && x["compliance"].is_object()
        });
    gate(
        &mut report,
        "plan_shape",
        shape,
        if shape {
            "request plan shape accepted"
        } else {
            "invalid request plan shape"
        },
    );
    if !shape {
        return finish(&mut report, 1, start, at, &out, report_path);
    }
    let mut reqs = vec![];
    let mut reasons = vec![];
    for (i, v) in a(&plan["requests"]).iter().enumerate() {
        let (r, rs) = prepare(i, v, mock, scope, a(&contract["supported_methods"]));
        reqs.push(r);
        reasons.extend(rs);
    }
    let refs = reqs
        .iter()
        .filter(|r| !r.vault.is_null())
        .map(|r| r.vault.clone())
        .collect::<Vec<_>>();
    report["vault_resolution"]["references_total"] = json!(refs.len());
    report["vault_resolution"]["references"] = json!(refs);
    let schemas: BTreeSet<_> = reqs
        .iter()
        .filter_map(|r| r.schema.as_ref().map(|x| x.0.clone()))
        .collect();
    if schemas.len() > 1 {
        for r in &reqs {
            if r.schema.is_some() {
                reasons.push(r.reason(
                    "extraction_schema_ref",
                    "multiple_extraction_schemas",
                    "only one extraction schema per run",
                    V::Null,
                ));
            }
        }
    }
    if !reasons.is_empty() {
        block(&mut report, &reqs, reasons, "unsupported_semantics");
        return finish(&mut report, 2, start, at, &out, report_path);
    }
    gate(
        &mut report,
        "unsupported_semantics",
        true,
        "all requests supported",
    );
    let (rs, evaluated) = policy(&plan, &reqs, false);
    if !rs.is_empty() {
        block(&mut report, &reqs, rs, "request_policy");
        return finish(&mut report, 2, start, at, &out, report_path);
    }
    if evaluated {
        gate(
            &mut report,
            "request_policy",
            true,
            "source manifest policy passed",
        );
    }
    if preflight {
        let rs = compliance(&plan, &reqs, opts.get("--compliance-gate-report").copied());
        if !rs.is_empty() {
            block(&mut report, &reqs, rs, "production_compliance_gate");
            return finish(&mut report, 2, start, at, &out, report_path);
        }
        gate(
            &mut report,
            "production_compliance_gate",
            true,
            "compliance report accepted",
        );
        let (rs, _) = policy(&plan, &reqs, true);
        if !rs.is_empty() {
            block(&mut report, &reqs, rs, "live_policy_preflight");
            return finish(&mut report, 2, start, at, &out, report_path);
        }
        gate(
            &mut report,
            "live_policy_preflight",
            true,
            "no network requests executed",
        );
        report["requests"] = json!(reqs
            .iter()
            .map(|r| r.row("policy_preflight_passed", &[]))
            .collect::<Vec<_>>());
        return finish(&mut report, 0, start, at, &out, report_path);
    }
    if scope == "live" {
        block(
            &mut report,
            &reqs,
            all_reasons(
                &reqs,
                "network_scope",
                "live_execution_disabled",
                "live execution disabled",
            ),
            "live_execution",
        );
        return finish(&mut report, 2, start, at, &out, report_path);
    }
    if dry {
        report["requests"] = json!(reqs
            .iter()
            .map(|r| r.row("planned", &[]))
            .collect::<Vec<_>>());
        return finish(&mut report, 0, start, at, &out, report_path);
    }
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs_f64(timeout))
        .resolve("localhost", "127.0.0.1:0".parse()?)
        .http1_title_case_headers()
        .build()?;
    let mut rows = vec![];
    let mut extraction = vec![];
    let mut succeeded = 0;
    let mut attempts = 0u64;
    for r in &reqs {
        let (row, f) = execute(r, &out, &client, max)?;
        if f.success {
            succeeded += 1;
        }
        attempts += row["attempts"].as_u64().unwrap_or(0);
        extraction.extend(extract(r, &f, &ts));
        rows.push(row);
    }
    if !extraction.is_empty() {
        let quarantine: Vec<_> = extraction
            .iter()
            .filter(|x| x["status"] == "quarantined")
            .cloned()
            .collect();
        let rows = out.join("extraction/rows.jsonl");
        let q = out.join("extraction/quarantine.jsonl");
        let validation = out.join("extraction/validation_report.json");
        jsonl(&rows, &extraction)?;
        jsonl(&q, &quarantine)?;
        let schema = schemas.iter().next().unwrap();
        let argv = [
            "--schema",
            schema.to_str().ok_or("invalid schema path")?,
            "--row-schema",
            "schemas/tallow/extraction-row.schema.json",
            "--rows",
            rows.to_str().ok_or("invalid rows path")?,
            "--quarantine-path",
            q.to_str().ok_or("invalid quarantine path")?,
            "--report-path",
            validation.to_str().ok_or("invalid validation path")?,
        ];
        if crate::extraction_rows::run(&argv) != 0 {
            return Err("extraction validation failed".into());
        }
        report["output"]["extraction"] = json!({"schema":display(schema),"rows":"extraction/rows.jsonl","quarantine":"extraction/quarantine.jsonl","validation_report":"extraction/validation_report.json"});
        report["summary"]["extraction_rows"] = json!(extraction.len());
        report["summary"]["extraction_quarantined"] = json!(quarantine.len());
    }
    report["summary"]["executed"] = json!(rows.len());
    report["summary"]["succeeded"] = json!(succeeded);
    report["summary"]["failed"] = json!(rows.len() - succeeded);
    report["summary"]["attempts"] = json!(attempts);
    let code = if succeeded == rows.len() { 0 } else { 3 };
    report["requests"] = json!(rows);
    finish(&mut report, code, start, at, &out, report_path)
}
pub(crate) fn run(args: &[&str]) -> i32 {
    match inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("request plan runner failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::canonical;
    #[test]
    fn canonical_taxonomy_legacy_mappings() {
        for (code, kind) in [
            ("inline_auth_ref", "auth"),
            ("unsupported_vault_provider", "auth"),
            ("unresolved_header_secret", "auth"),
            ("unsupported_header", "validation"),
            ("unsupported_body", "validation"),
            ("unsupported_graphql", "validation"),
            ("policy_compliance", "robots_policy"),
            ("live_execution_disabled", "robots_policy"),
            ("compliance_gate_legal_metadata_missing", "robots_policy"),
            ("extraction_schema_invalid", "validation"),
            ("multiple_extraction_schemas", "validation"),
            ("network_error", "transport"),
            ("http_429", "rate_limited"),
            ("server", "http_5xx"),
            ("unsupported_provider_fail_closed", "auth"),
        ] {
            assert_eq!(canonical(code), kind, "{code}");
        }
    }
}
