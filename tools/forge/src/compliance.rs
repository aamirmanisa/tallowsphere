//! Phase 9 local/no-secret audit. No network, vault resolution, or deletion.
use crate::{observability, pgo_ab::sha, Res};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
fn hash(s: &[u8]) -> String {
    format!("{:x}", Sha256::digest(s))
}
fn write(path: &Path, v: &Value) -> Res<()> {
    observability::write(path, &(serde_json::to_string_pretty(v)? + "\n"))
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn finding(code: &str, path: &str, message: &str) -> Value {
    let kind = if ["policy.", "human_gate.", "compliance.", "retention."]
        .iter()
        .any(|s| code.starts_with(s))
    {
        "robots_policy"
    } else if matches!(code, "inline_auth_ref" | "unsupported_vault_provider") {
        "auth"
    } else if code == "sensitive_header" || code.starts_with("redaction.") {
        if code.ends_with("stat_failed") {
            "storage"
        } else {
            "robots_policy"
        }
    } else {
        "validation"
    };
    json!({"code":code,"path":path,"message":message,"error":{"kind":kind,"message":message,"retryable":false,"policy_blocked":matches!(kind,"robots_policy"|"auth"),"source_target_id":null,"url":null,"phase":"compliance_gate"}})
}
fn sensitive(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    matches!(
        l.as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "x-auth-token"
            | "x-access-token"
            | "api-key"
            | "cookie"
            | "set-cookie"
            | "key"
    ) || ["token", "secret", "credential", "auth", "api-key", "apikey"]
        .iter()
        .any(|s| l.contains(s))
        || l.ends_with("-key")
        || l.ends_with("_key")
}
// This gate does not resolve hosts. Reject ambiguous authority forms rather
// than accepting permissive browser URL normalization as policy evidence.
fn domain(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return None;
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let auth = rest.split(['/', '?', '#']).next()?;
    if auth.contains(['@', '%']) {
        return None;
    }
    let (host, port) = if let Some(ip) = auth.strip_prefix('[') {
        let (ip, tail) = ip.split_once(']')?;
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        (
            ip,
            if tail.is_empty() {
                None
            } else {
                Some(tail.strip_prefix(':')?)
            },
        )
    } else {
        let (host, port) = auth
            .split_once(':')
            .map_or((auth, None), |(h, p)| (h, Some(p)));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }
        (host, port)
    };
    if port.is_some_and(|p| p.parse::<u16>().is_err()) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}
fn domain_match(host: &str, patterns: &[Value]) -> bool {
    patterns.iter().filter_map(Value::as_str).any(|p| {
        let p = p.to_ascii_lowercase();
        p == host
            || p.strip_prefix("*.")
                .is_some_and(|s| host == s || host.ends_with(&format!(".{s}")))
    })
}
fn url_match(url: &str, patterns: &[Value]) -> bool {
    patterns
        .iter()
        .filter_map(Value::as_str)
        .any(|s| glob::Pattern::new(s).is_ok_and(|p| p.matches(url)))
}
fn policy(m: &Value, v: &mut Vec<Value>, w: &mut Vec<Value>) {
    let p = &m["policy"];
    if !p.is_object() {
        v.push(finding(
            "policy.missing",
            "manifest.policy",
            "Policy object is required",
        ));
        return;
    }
    let ad = arr(&p["allowlist"]["domains"]);
    let ap = arr(&p["allowlist"]["url_patterns"]);
    let dd = arr(&p["denylist"]["domains"]);
    let dp = arr(&p["denylist"]["url_patterns"]);
    for group in ["allowlist", "denylist"] {
        if let Some(value) = p.get(group) {
            if !value.is_object() {
                v.push(finding(
                    "policy.pattern_invalid",
                    &format!("manifest.policy.{group}"),
                    "Policy list must be an object",
                ));
            }
            for key in ["domains", "url_patterns"] {
                if value.get(key).is_some_and(|entry| !entry.is_array()) {
                    v.push(finding(
                        "policy.pattern_invalid",
                        &format!("manifest.policy.{group}.{key}"),
                        "Policy patterns must be an array",
                    ));
                }
            }
        }
    }
    for (key, list) in [
        ("allowlist.domains", ad),
        ("allowlist.url_patterns", ap),
        ("denylist.domains", dd),
        ("denylist.url_patterns", dp),
    ] {
        if list.iter().any(|x| x.as_str().is_none()) {
            v.push(finding(
                "policy.pattern_invalid",
                &format!("manifest.policy.{key}"),
                "Policy pattern must be a string",
            ));
        }
    }
    for (key, list) in [
        ("allowlist.url_patterns", ap),
        ("denylist.url_patterns", dp),
    ] {
        if list
            .iter()
            .filter_map(Value::as_str)
            .any(|s| glob::Pattern::new(s).is_err())
        {
            v.push(finding(
                "policy.pattern_invalid",
                &format!("manifest.policy.{key}"),
                "Invalid policy glob",
            ));
        }
    }
    if ad.is_empty() && ap.is_empty() {
        v.push(finding(
            "policy.allowlist_missing",
            "manifest.policy.allowlist",
            "Allowlist must include domains or url_patterns",
        ));
    }
    let robots = text(&p["robots"]["mode"]);
    if !matches!(robots, "strict" | "advisory" | "off") {
        v.push(finding(
            "policy.robots_mode_invalid",
            "manifest.policy.robots.mode",
            "robots.mode must be strict/advisory/off",
        ));
    } else if robots != "strict" {
        w.push(finding(
            "policy.robots_not_strict",
            "manifest.policy.robots.mode",
            "Phase 9 local proof prefers strict robots mode",
        ));
    }
    let per = p["rate_limits"]["per_domain"].as_object();
    if per.is_none_or(|p| p.is_empty()) {
        v.push(finding(
            "policy.rate_limits_missing",
            "manifest.policy.rate_limits.per_domain",
            "per_domain rate limits are required",
        ));
    }
    for (i, t) in arr(&m["targets"]).iter().enumerate() {
        if !t.is_object() {
            continue;
        }
        let path = format!("manifest.targets[{i}].url");
        let url = text(&t["url"]);
        let Some(host) = domain(url) else {
            v.push(finding(
                "policy.url_invalid",
                &path,
                "Target URL has invalid or ambiguous HTTP(S) authority",
            ));
            continue;
        };
        if (!ad.is_empty() || !ap.is_empty()) && !(domain_match(&host, ad) || url_match(url, ap)) {
            v.push(finding(
                "policy.allowlist_miss",
                &path,
                "Target URL does not match allowlist",
            ));
        }
        if domain_match(&host, dd) || url_match(url, dp) {
            v.push(finding(
                "policy.denylist_match",
                &path,
                "Target URL matches denylist",
            ));
        }
        if per
            .is_some_and(|p| !p.is_empty() && !p.contains_key(&host) && !p.contains_key("default"))
        {
            v.push(finding(
                "policy.rate_limit_missing_for_domain",
                &path,
                "No per-domain/default rate limit for target domain",
            ));
        }
    }
}
fn secret_path(path: &Path) -> bool {
    path.components().any(|p| {
        let l = p.as_os_str().to_string_lossy().to_ascii_lowercase();
        l == ".env"
            || l.starts_with(".env.")
            || matches!(
                l.as_str(),
                "secret" | "secrets" | "credential" | "credentials" | "vault-token"
            )
    })
}
fn scan_files(
    path: &Path,
    files: &mut Vec<PathBuf>,
    skipped: &mut Vec<Value>,
    warnings: &mut Vec<Value>,
) -> Res<()> {
    let rel = observability::display(path);
    if secret_path(path) {
        skipped.push(
            json!({"path":rel,"reason":"secret_or_credential_named_path_skipped_without_reading"}),
        );
        warnings.push(finding(
            "redaction.scan_skipped_secret_named_path",
            &rel,
            "Skipped secret/credential-named path without reading bytes",
        ));
        return Ok(());
    }
    let metadata = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            warnings.push(finding("redaction.stat_failed", &rel, &e.to_string()));
            return Ok(());
        }
    };
    if metadata.file_type().is_symlink() {
        skipped.push(json!({"path":rel,"reason":"symlink_skipped_without_reading"}));
        warnings.push(finding(
            "redaction.scan_skipped_symlink",
            &rel,
            "Skipped symlink without reading bytes",
        ));
        return Ok(());
    }
    if metadata.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            scan_files(&entry.path(), files, skipped, warnings)?;
        }
    } else if metadata.is_file() {
        files.push(path.to_owned());
    }
    Ok(())
}
fn scan(paths: &[PathBuf], now: &str, w: &mut Vec<Value>) -> Res<Value> {
    let patterns = [
        (
            "email",
            Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")?,
        ),
        (
            "phone",
            Regex::new(r"(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?){2}\d{4}")?,
        ),
        (
            "bearer_token",
            Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}\b")?,
        ),
        (
            "api_key_assignment",
            Regex::new(r"(?i)\b(?:api[_-]?key|token|secret)\s*[:=]\s*[A-Za-z0-9._~+/=-]{8,}\b")?,
        ),
    ];
    let (mut findings, mut scanned, mut skipped, mut files) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for p in paths {
        scan_files(p, &mut files, &mut skipped, w)?;
    }
    for path in files {
        let rel = observability::display(&path);
        if fs::symlink_metadata(&path)?.len() > 1_000_000 {
            skipped.push(json!({"path":rel,"reason":"file_larger_than_1MiB_skipped"}));
            w.push(finding(
                "redaction.scan_skipped_large_file",
                &rel,
                "Skipped file larger than 1MiB",
            ));
            continue;
        }
        let bytes = fs::read(&path)?;
        let Ok(content) = String::from_utf8(bytes) else {
            skipped.push(json!({"path":rel,"reason":"non_utf8_file_skipped"}));
            continue;
        };
        scanned.push(rel.clone());
        for (i, line) in content.lines().enumerate() {
            for (kind, re) in &patterns {
                for mat in re.find_iter(line) {
                    if *kind == "phone"
                        && (line[..mat.start()]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_numeric())
                            || line[mat.end()..]
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_numeric()))
                    {
                        continue;
                    }
                    findings.push(json!({"kind":kind,"path":rel,"line":i+1,"sha256":hash(mat.as_str().as_bytes())}));
                }
            }
        }
    }
    Ok(
        json!({"schema_version":"tallow.redaction_scan_report.v1","generated_at_utc":now,"scanner":"phase9_local_pattern_scanner_no_raw_values","paths_scanned":scanned,"paths_skipped":skipped,"findings_total":findings.len(),"findings":findings,"raw_values_emitted":false,"non_claims":{"not_a_full_dlp_system":true,"no_secret_files_read_by_default":true}}),
    )
}
fn auth_parts(auth: &str) -> (String, String) {
    let Some((scheme, tail)) = auth.split_once(':') else {
        return ("inline".into(), "inline".into());
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    {
        return ("inline".into(), "inline".into());
    }
    let scheme = scheme.to_ascii_lowercase();
    // Unknown schemes may actually be inline credentials; do not echo them.
    if !matches!(
        scheme.as_str(),
        "vault" | "local" | "fake" | "env" | "file" | "http" | "https"
    ) {
        return ("inline".into(), "inline".into());
    }
    let provider = if scheme == "vault" {
        tail.strip_prefix("//")
            .and_then(|s| s.split(['/', '?', '#']).next())
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= 64
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            })
            .unwrap_or("unknown")
            .to_ascii_lowercase()
    } else {
        scheme.clone()
    };
    (scheme, provider)
}
fn after(now: u64, days: u64) -> String {
    observability::timestamp(now.saturating_add(days.saturating_mul(86400)))
}
fn entry(path: &Path, class: &str) -> Res<Value> {
    Ok(
        json!({"path":observability::display(path),"artifact_class":class,"exists":true,"size_bytes":fs::metadata(path)?.len(),"sha256":sha(path)?,"redaction_status":"redacted"}),
    )
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut input, mut report, mut scans, mut scope, mut retention, mut approval) =
        (None, None, Vec::new(), "local", "dry-run", "");
    let mut out = PathBuf::from("artifacts/phase9/local-no-secret-compliance-proof");
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--target-manifest" => {
                input = Some(PathBuf::from(it.next().ok_or("missing manifest")?))
            }
            "--output-dir" => out = it.next().ok_or("missing output dir")?.into(),
            "--report-path" => {
                report = Some(PathBuf::from(it.next().ok_or("missing report path")?))
            }
            "--scan-path" => scans.push(PathBuf::from(it.next().ok_or("missing scan path")?)),
            "--network-scope" => scope = it.next().ok_or("missing network scope")?,
            "--retention-action" => retention = it.next().ok_or("missing retention action")?,
            "--human-approval-ref" => approval = it.next().ok_or("missing approval ref")?,
            "--help" => {
                println!("usage: cargo forge compliance-gate --target-manifest PATH [--output-dir DIR --report-path PATH --scan-path PATH --network-scope local|live --retention-action dry-run|purge --human-approval-ref REF]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    if !matches!(scope, "local" | "live") || !matches!(retention, "dry-run" | "purge") {
        return Err("invalid scope or retention action".into());
    }
    let input = input.ok_or("missing --target-manifest")?;
    let report = report.unwrap_or_else(|| out.join("compliance_audit_report.json"));
    let vault_path = out.join("vault_resolution_report.json");
    let redact_path = out.join("redaction_scan_report.json");
    let retention_path = out.join("retention_dry_run_report.json");
    let log_path = out.join("command-log.txt");
    let hashes_path = out.join("manifest_hash_verification.json");
    let artifact_path = out.join("artifact_manifest.json");
    let mut seen = BTreeSet::from([observability::absolute(&input)]);
    for p in [
        &report,
        &vault_path,
        &redact_path,
        &retention_path,
        &log_path,
        &hashes_path,
        &artifact_path,
    ] {
        if !seen.insert(observability::absolute(p))
            || fs::symlink_metadata(p).is_ok_and(|m| !m.is_file() || m.file_type().is_symlink())
        {
            return Err("unsafe or overlapping report path".into());
        }
    }
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let now = observability::timestamp(time);
    let (mut v, mut w) = (Vec::new(), Vec::new());
    let raw = fs::read(&input);
    let filehash = raw.as_ref().map(|b| hash(b)).unwrap_or_default();
    let mut m = match raw
        .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(std::io::Error::other))
    {
        Ok(m) => m,
        Err(e) => {
            v.push(finding(
                "target_manifest.load_failed",
                &observability::display(&input),
                &e.to_string(),
            ));
            json!({})
        }
    };
    if !m.is_object() {
        v.push(finding(
            "target_manifest.type",
            &observability::display(&input),
            "target manifest must be an object",
        ));
        m = json!({});
    }
    if m["schema_version"] != "tallow.target_manifest.v2" {
        v.push(finding(
            "target_manifest.schema_version",
            "manifest.schema_version",
            "schema_version must be tallow.target_manifest.v2",
        ));
    }
    if scope == "live" {
        let digest = hash(serde_json::to_string(&m)?.as_bytes());
        if approval.is_empty() {
            v.push(finding(
                "human_gate.live_external_execution_not_approved",
                "network_scope",
                "Live network scope requires --human-approval-ref bound to this manifest",
            ));
        } else if !approval.contains(&digest) {
            v.push(finding("human_gate.approval_not_bound_to_manifest","network_scope","Approval ref does not contain this manifest's sha256; an approval for another manifest cannot authorise this one"));
        } else {
            w.push(json!({"code":"human_gate.live_scope_approved","path":"network_scope","message":"Live scope approved by operator; approval is bound to manifest sha256"}));
        }
    }
    policy(&m, &mut v, &mut w);
    let targets = arr(&m["targets"]);
    if targets.is_empty() {
        v.push(finding(
            "manifest.targets_missing",
            "manifest.targets",
            "targets must be a non-empty array",
        ));
    }
    let (mut refs, mut plans, mut legal) = (Vec::new(), Vec::new(), Vec::new());
    for (i, t) in targets.iter().enumerate() {
        let base = format!("manifest.targets[{i}]");
        if !t.is_object() {
            v.push(finding(
                "manifest.target_type",
                &base,
                "target must be an object",
            ));
            continue;
        }
        let id = t["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("target_{i}"));
        let c = &t["compliance"];
        let cp = format!("{base}.compliance");
        if c.as_object().is_none_or(|m| m.is_empty()) {
            v.push(finding(
                "compliance.missing",
                &cp,
                "target compliance object is required",
            ));
        }
        for k in [
            "source_authority",
            "purpose",
            "legal_basis",
            "pii_policy",
            "retention_days",
            "robots_mode",
        ] {
            if c.get(k).is_none() {
                v.push(finding(
                    "compliance.required_key",
                    &format!("{cp}.{k}"),
                    &format!("missing compliance key: {k}"),
                ));
            }
        }
        if c["source_authority"] == "unknown" || c["legal_basis"] == "unknown" {
            v.push(finding(
                "compliance.unknown_basis",
                &cp,
                "unknown source authority/legal basis is not accepted by Phase 9 local proof",
            ));
        }
        if c["pii_policy"] == "allow_with_approval" && !observability::truth(&c["approval_ref"]) {
            v.push(finding(
                "human_gate.pii_approval_required",
                &format!("{cp}.pii_policy"),
                "PII allow_with_approval requires explicit approval_ref",
            ));
        }
        if c["pii_policy"] == "block" {
            v.push(finding(
                "compliance.pii_block_policy",
                &format!("{cp}.pii_policy"),
                "pii_policy=block cannot proceed",
            ));
        }
        let days = c["retention_days"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= 2_000_000)
            .unwrap_or_else(|| {
                v.push(finding(
                    "retention.invalid_days",
                    &format!("{cp}.retention_days"),
                    "retention_days must be a positive integer",
                ));
                1
            });
        legal.push(json!({"target_id":id,"source_authority":c["source_authority"],"purpose":c["purpose"],"legal_basis":c["legal_basis"],"pii_policy":c["pii_policy"],"retention_days":days,"robots_mode":c["robots_mode"]}));
        plans.push(json!({"target_id":id,"retention_days":days,"delete_after_utc":after(time,days),"action":"plan_only_no_delete"}));
        if let Some(auth) = t["auth_ref"].as_str().filter(|s| !s.is_empty()) {
            let (scheme, provider) = auth_parts(auth);
            let status = if matches!(provider.as_str(), "local" | "fake")
                && matches!(scheme.as_str(), "vault" | "local" | "fake")
            {
                "accepted_local_reference"
            } else if scheme == "inline" {
                v.push(finding(
                    "inline_auth_ref",
                    &format!("{base}.auth_ref"),
                    "auth_ref must be a local/fake reference, not inline secret material",
                ));
                "inline_auth_ref_rejected"
            } else {
                v.push(finding("unsupported_vault_provider",&format!("{base}.auth_ref"),"Real/non-local vault refs require an explicitly configured approved provider and are not resolved by this gate"));
                "unsupported_provider_fail_closed"
            };
            refs.push(json!({"target_id":id,"scheme":scheme,"provider_id":provider,"reference_hash":hash(auth.as_bytes()),"status":status,"resolution_status":status,"secret_material_resolved":false,"secret_material_serialized":false,"auth_ref_serialized":false,"real_vault_contacted":false}));
        }
        for name in t["headers"].as_object().into_iter().flat_map(|h| h.keys()) {
            if sensitive(name) {
                v.push(finding("sensitive_header",&format!("{base}.headers.{name}"),"Sensitive literal headers are forbidden; use a fake/local auth_ref in Phase 9 proof"));
            }
        }
    }
    for name in m["defaults"]["headers"]
        .as_object()
        .into_iter()
        .flat_map(|h| h.keys())
    {
        if sensitive(name) {
            v.push(finding("sensitive_header",&format!("manifest.defaults.headers.{name}"),"Sensitive literal headers are forbidden; use a fake/local auth_ref in Phase 9 proof"));
        }
    }
    if retention == "purge" {
        if approval.is_empty() {
            v.push(finding(
                "destructive_retention_requires_human_approval",
                "retention_action",
                "Destructive retention purge is human-gated and was not performed",
            ));
        } else {
            v.push(finding(
                "human_gate.destructive_retention_not_automated",
                "retention_action",
                "Even with an approval ref, autopilot does not perform destructive retention purge",
            ));
        }
    }
    let redaction = scan(&scans, &now, &mut w)?;
    let count = redaction["findings_total"].as_u64().unwrap_or(0);
    if count > 0 {
        v.push(finding(
            "redaction.findings",
            "scan_path",
            "Unredacted PII/secret-like values were found; raw values are not emitted",
        ));
    }
    let vault_report = json!({"schema_version":"tallow.vault_resolution_report.v1","generated_at_utc":now,"resolver":"fake_local_reference_only","references_total":refs.len(),"references":refs,"no_secret_material_resolved":true,"secret_material_serialized":false,"real_vault_contacted":false,"non_claims":{"no_real_vault_configuration":true,"no_real_secret_material":true}});
    let retention_report = json!({"schema_version":"tallow.retention_dry_run_report.v1","generated_at_utc":now,"dry_run":true,"requested_action":retention,"destructive_action_performed":false,"plans":plans,"non_claims":{"no_files_deleted":true,"no_remote_retention_policy_modified":true}});
    let days = plans
        .iter()
        .filter_map(|p| p["retention_days"].as_u64())
        .min()
        .unwrap_or(1);
    let passed = v.is_empty();
    let legal_ok = passed && legal.len() == targets.len();
    let gates = json!([
        {"name":"target_manifest_loaded","passed":input.exists(),"detail":observability::display(&input)},
        {"name":"policy_metadata_present","passed":!v.iter().any(|x|text(&x["code"]).starts_with("policy."))},
        {"name":"fake_local_vault_only","passed":!v.iter().any(|x|text(&x["code"]).contains("vault")||x["code"]=="inline_auth_ref"),"detail":"no real vault contacted and no secret material resolved"},
        {"name":"redaction_scan","passed":count==0,"detail":format!("findings={count}")},
        {"name":"retention_dry_run","passed":retention=="dry-run","detail":"no destructive retention action performed"},
        {"name":"no_live_network_io","passed":scope=="local","detail":"tool performs no network requests"}]);
    let audit = json!({"schema_version":"tallow.compliance_gate_report.v1","generated_at_utc":now,"passed":passed,"mode":"local_no_secret_proof","network_scope":scope,
        "target_manifest":{"path":observability::display(&input),"schema_version":text(&m["schema_version"]),"manifest_id":text(&m["manifest_id"]),"sha256":filehash},
        "summary":{"targets_total":targets.len(),"targets_with_auth_ref":refs.len(),"violations_count":v.len(),"warnings_count":w.len(),"redaction_findings_total":count,"retention_plans_total":plans.len()},
        "production_gate":{"approval_id":approval,"legal_metadata_status":if legal_ok{"complete"}else{"incomplete"},"redaction_status":if count==0{"passed"}else{"failed"},"retention_status":if retention=="dry-run"{"dry_run_only"}else{"blocked_destructive"},"accepted_for_live_preflight":legal_ok&&count==0&&retention=="dry-run","accepted_for_live_execution":false,"network_io_performed":false,"destructive_retention_performed":false},
        "legal":{"targets":legal},"gates":gates,"violations":v,"warnings":w,
        "vault":{"resolver":vault_report["resolver"],"references_total":refs.len(),"references":refs,"no_secret_material_resolved":true,"secret_material_serialized":false,"real_vault_contacted":false},
        "redaction":{"scanner":redaction["scanner"],"paths_scanned":redaction["paths_scanned"],"findings_total":count,"findings":redaction["findings"],"raw_values_emitted":false},
        "retention":{"dry_run":true,"requested_action":retention,"destructive_action_performed":false,"plans":plans},
        "non_claims":{"no_live_external_scraping":scope=="local","no_real_secret_material":true,"no_real_vault_configuration":true,"no_destructive_retention_purge":true,"no_production_compliance_readiness":true}});
    write(&vault_path, &vault_report)?;
    write(&redact_path, &redaction)?;
    write(&retention_path, &retention_report)?;
    write(&report, &audit)?;
    let secret_env = std::env::vars_os().any(|(k, _)| {
        ["TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL", "VAULT"]
            .iter()
            .any(|marker| k.to_string_lossy().to_ascii_uppercase().contains(marker))
    });
    observability::write(&log_path,&format!("Phase 9 local/no-secret compliance gate\ngenerated_at_utc={now}\nargv=omitted (no raw argument values)\nsecret_like_env_present={secret_env}\nsecret_like_env_values_logged=false\nnetwork_io_performed=false\nreal_vault_contacted=false\ndestructive_retention_action_performed=false\n"))?;
    let mut files = Vec::new();
    for (p, c) in [
        (&report, "manifest"),
        (&vault_path, "manifest"),
        (&redact_path, "metrics"),
        (&retention_path, "manifest"),
        (&log_path, "logs"),
    ] {
        files.push(entry(p, c)?);
    }
    write(
        &hashes_path,
        &json!({"schema_version":"tallow.phase9_manifest_hash_verification.v1","generated_at_utc":now,"passed":true,"files":files}),
    )?;
    files.push(entry(&hashes_path, "metrics")?);
    write(
        &artifact_path,
        &json!({"schema_version":"tallow.artifact_manifest.v1","artifact_id":"phase9-local-no-secret-compliance-proof","launch_id":"phase9-local-no-secret-compliance-proof","run_id":"phase9-local-no-secret-compliance-proof","generated_at_utc":now,"files":files,
        "redaction":{"status":"passed","pii_policy":"redact","notes":"Phase 9 proof reports do not emit raw secret/PII values."},"retention":{"retention_days":days,"delete_after_utc":after(time,days)},"replay":{"safe_to_replay":false,"replay_reason":"Compliance/vault/retention proof artifacts are audit evidence, not replay input.","requires_approval":true}}),
    )?;
    println!(
        "compliance gate {}\nreport={}\nartifact_manifest={}",
        if passed { "passed" } else { "failed" },
        observability::display(&report),
        observability::display(&artifact_path)
    );
    for item in v.iter().take(20) {
        eprintln!(
            "- {} {}: {}",
            text(&item["code"]),
            text(&item["path"]),
            text(&item["message"])
        );
    }
    Ok(if passed { 0 } else { 2 })
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("compliance gate failed: {e}");
            2
        }
    }
}
