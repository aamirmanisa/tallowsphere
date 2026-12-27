// Local-only Phase 7 replay planning and hash-checked artifact packaging.
use super::{
    observability::{absolute, display, now, requests, text, timestamp, truth, write},
    Res,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

fn loopback(url: &str) -> bool {
    let Some((_, authority)) = url.split_once("://") else {
        return false;
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(ip) = host.strip_prefix('[') {
        ip.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}
pub fn replay(args: &[&str]) -> Res<i32> {
    if args == ["--help"] {
        println!("usage: cargo forge replay --execution-report PATH --report-path PATH [--max-replay N] [--execute] [--network-scope local|live]");
        return Ok(0);
    }
    let mut options = BTreeMap::new();
    let mut execute = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if *arg == "--execute" {
            execute = true;
            continue;
        }
        if ![
            "--execution-report",
            "--report-path",
            "--max-replay",
            "--network-scope",
        ]
        .contains(arg)
            || options
                .insert(*arg, *iter.next().ok_or("missing replay argument value")?)
                .is_some()
        {
            return Err("invalid replay arguments".into());
        }
    }
    let src = Path::new(
        *options
            .get("--execution-report")
            .ok_or("missing --execution-report")?,
    );
    let out = Path::new(
        *options
            .get("--report-path")
            .ok_or("missing --report-path")?,
    );
    if absolute(src) == absolute(out) {
        return Err("replay output must not overwrite execution report".into());
    }
    let max: usize = options.get("--max-replay").unwrap_or(&"1000").parse()?;
    let scope = *options.get("--network-scope").unwrap_or(&"local");
    if !["local", "live"].contains(&scope) {
        return Err("invalid network scope".into());
    }
    let input: Value = serde_json::from_slice(&fs::read(src)?)?;
    let mut candidates = vec![];
    for item in requests(&input)? {
        let status = text(&item["status"], "");
        let error = text(&item["error_kind"], "none");
        let retryable = truth(&item["retryable"]);
        if retryable || status == "failed" || !["none", ""].contains(&error.as_str()) {
            candidates.push(json!({"index":item["index"],"target_id":item["target_id"],"method":item["method"],"original_url":item["original_url"],"executed_url":item["executed_url"],"original_status":status,"original_http_status":item["http_status"],"original_error_kind":error,"original_retryable":retryable,"attempts":item["attempts"],"replay_status":"planned","replay_error_kind":null,"resolved":false}));
        }
    }
    // No execution path exists: every --execute call remains refused.
    let refusal = if !execute {
        None
    } else if scope == "live" {
        Some("live replay requires explicit human approval and is outside Phase 7 automation")
    } else if candidates
        .iter()
        .any(|r| !loopback(r["executed_url"].as_str().unwrap_or("")))
    {
        Some("local replay requires loopback executed_url values only")
    } else {
        Some("local execute replay is intentionally not performed by the Phase 7 proof; use dry-run candidate reports")
    };
    candidates.truncate(max);
    let result = json!({"schema_version":"tallow.failure_replay.v1","generated_at_utc":now()?,"input":{"execution_report_path":display(src),"execution_report_schema_version":input["schema_version"]},"dry_run":!execute,"network_scope":scope,"max_replay":max,"counts":{"candidates_total":candidates.len(),"replay_attempted":0,"replay_success_status":0,"replay_transport_error":0,"replay_still_retryable":0,"replay_resolved":0,"refused":usize::from(refusal.is_some())},"replay_items":candidates,"refusal":refusal,"non_claims":{"no_network_io_performed":true,"no_live_replay_performed":true,"not_production_incident_automation":true}});
    write(
        out,
        &format!("{}\n", serde_json::to_string_pretty(&result)?),
    )?;
    if let Some(reason) = refusal {
        eprintln!("{reason}")
    }
    println!("wrote failure replay report: {}", display(out));
    Ok(if refusal.is_some() { 2 } else { 0 })
}
fn hash(path: &Path) -> Res<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        bytes = bytes.checked_add(n as u64).ok_or("file size overflow")?;
    }
    Ok((bytes, format!("{:x}", hasher.finalize())))
}
fn regular(path: &Path) -> Res<()> {
    let t = fs::symlink_metadata(path)?.file_type();
    if !t.is_file() || t.is_symlink() {
        return Err(format!("not a regular non-symlink file: {}", path.display()).into());
    }
    Ok(())
}
fn classify(path: &Path, artifact: bool) -> &'static str {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let suffix = path
        .extension()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    if name.contains("manifest") || (!artifact && name.ends_with("report.json")) {
        "manifest"
    } else if artifact
        && (name.contains("metric")
            || name.contains("dashboard")
            || name.contains("replay")
            || suffix == "md")
    {
        "metrics"
    } else if ["csv", "jsonl", "ndjson"].contains(&suffix.as_str()) {
        "normalized_rows"
    } else if !artifact
        && (name.contains("metric") || name.contains("dashboard") || name.contains("summary"))
    {
        "metrics"
    } else if suffix == "log" || name.contains("log") {
        "logs"
    } else if !artifact && (name.contains("response") || name.contains("body")) {
        "raw_response"
    } else {
        "other"
    }
}
fn walk(root: &Path, files: &mut Vec<PathBuf>) -> Res<()> {
    for item in fs::read_dir(root)? {
        let item = item?;
        let ty = item.file_type()?;
        if ty.is_symlink() {
            return Err(format!("bundle refuses symlink: {}", item.path().display()).into());
        }
        if ty.is_dir() {
            walk(&item.path(), files)?
        } else if ty.is_file() {
            files.push(item.path())
        } else {
            return Err(format!(
                "bundle refuses non-regular entry: {}",
                item.path().display()
            )
            .into());
        }
    }
    Ok(())
}
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scratch(parent: &Path) -> Res<Scratch> {
    let p = parent.join(format!(
        ".tallow-bundle-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    let mut d = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        d.mode(0o700);
    }
    d.create(&p)?;
    Ok(Scratch(p))
}
fn item(path: &Path, class: &str, redaction: &str) -> Res<Value> {
    regular(path)?;
    let (size, sha) = hash(path)?;
    Ok(
        json!({"path":display(path),"artifact_class":class,"exists":true,"size_bytes":size,"sha256":sha,"redaction_status":redaction}),
    )
}
pub fn bundle(args: &[&str]) -> Res<i32> {
    if args == ["--help"] {
        println!("usage: cargo forge bundle --source-dir PATH --output-root PATH --bundle-name NAME [--include-file PATH] [--artifact-manifest-output PATH] [--artifact-id ID] [--force]");
        return Ok(0);
    }
    let mut opts = BTreeMap::new();
    let mut include = vec![];
    let mut force = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if *arg == "--force" {
            force = true;
            continue;
        }
        let v = *iter.next().ok_or("missing bundle argument value")?;
        if *arg == "--include-file" {
            include.push(PathBuf::from(v));
            continue;
        }
        if ![
            "--source-dir",
            "--output-root",
            "--bundle-name",
            "--artifact-manifest-output",
            "--artifact-id",
        ]
        .contains(arg)
            || opts.insert(*arg, v).is_some()
        {
            return Err("invalid bundle arguments".into());
        }
    }
    let source_arg = Path::new(*opts.get("--source-dir").ok_or("missing --source-dir")?);
    if !source_arg.is_dir() || fs::symlink_metadata(source_arg)?.file_type().is_symlink() {
        return Err("source directory must be a real directory".into());
    }
    let source = absolute(source_arg);
    let output = absolute(Path::new(
        *opts.get("--output-root").ok_or("missing --output-root")?,
    ));
    let name = *opts.get("--bundle-name").ok_or("missing --bundle-name")?;
    if name.is_empty() || name.contains(['/', '\\', ':']) || name == "." || name == ".." {
        return Err("bundle name must be one ordinary path component".into());
    }
    let dest = output.join(name);
    if dest.starts_with(&source) || source.starts_with(&dest) {
        return Err("source and bundle must not overlap".into());
    }
    let existing = match fs::symlink_metadata(&dest) {
        Ok(m) => {
            if !m.is_dir() || m.file_type().is_symlink() {
                return Err("bundle destination is not a real directory".into());
            }
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    if existing && !force {
        eprintln!(
            "bundle directory already exists: {}; pass --force to overwrite",
            dest.display()
        );
        return Ok(2);
    }
    if existing {
        let marker = dest.join("bundle_manifest.json");
        regular(&marker)?;
        let prior: Value = serde_json::from_slice(&fs::read(marker)?)?;
        if prior["schema_version"] != "tallow.artifact_bundle.v1"
            || prior["bundle"]["bundle_name"] != name
        {
            return Err(
                "--force refuses to replace a directory without a matching bundle manifest".into(),
            );
        }
    }
    let mut inputs = vec![];
    walk(&source, &mut inputs)?;
    inputs.sort();
    if inputs
        .iter()
        .any(|p| p.strip_prefix(&source).ok() == Some(Path::new("bundle_manifest.json")))
    {
        return Err("source contains reserved bundle_manifest.json".into());
    }
    for i in &include {
        regular(i)?;
        if absolute(i).starts_with(&dest) {
            return Err("included file is inside bundle destination".into());
        }
    }
    let manifest = opts
        .get("--artifact-manifest-output")
        .map(|p| absolute(Path::new(p)));
    if let Some(m) = &manifest {
        if m.starts_with(&dest)
            || m.starts_with(&source)
            || include.iter().any(|p| absolute(p) == *m)
        {
            return Err("artifact manifest output overlaps input or bundle".into());
        }
    }
    fs::create_dir_all(&output)?;
    let stage = scratch(&output)?;
    let tree = stage.0.join("bundle");
    fs::create_dir(&tree)?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let generated = timestamp(stamp);
    let mut files = vec![];
    let mut counts = BTreeMap::<String, u64>::new();
    let mut sizes = BTreeMap::<String, u64>::new();
    let mut total = 0u64;
    for path in inputs {
        let rel = path.strip_prefix(&source)?;
        let copy = tree.join(rel);
        fs::create_dir_all(copy.parent().ok_or("missing parent")?)?;
        regular(&path)?;
        let (size, sha) = hash(&path)?;
        fs::copy(&path, &copy)?;
        let (copied, copy_sha) = hash(&copy)?;
        if size != copied || sha != copy_sha {
            return Err("hash mismatch after copy".into());
        }
        let class = classify(&path, false);
        *counts.entry(class.into()).or_default() += 1;
        let entry = sizes.entry(class.into()).or_default();
        *entry = entry.checked_add(size).ok_or("bundle size overflow")?;
        total = total.checked_add(size).ok_or("bundle size overflow")?;
        files.push(json!({"relative_path":rel.to_string_lossy().replace('\\',"/"),"artifact_class":class,"source":{"path":path,"size_bytes":size,"sha256":sha},"bundled":{"path":dest.join(rel),"size_bytes":copied,"sha256":copy_sha}}));
    }
    let launch = source.join("launch_report.json");
    let bundle_manifest = dest.join("bundle_manifest.json");
    let payload = json!({"schema_version":"tallow.artifact_bundle.v1","generated_at_utc":generated,"bundle":{"bundle_name":name,"bundle_dir":dest,"manifest_path":bundle_manifest},"source":{"launch_id":source.file_name().map(|n|n.to_string_lossy().into_owned()).unwrap_or_default(),"launch_dir":source,"has_launch_report":launch.is_file(),"launch_report_path":if launch.is_file(){json!(launch)}else{Value::Null}},"summary":{"files_total":files.len(),"classes":{"counts":counts,"bytes":sizes},"bytes_source_total":total,"bytes_bundled_total":total},"compression":{"enabled":false,"zip_path":null,"size_bytes":null,"sha256":null},"files":files});
    write(
        &tree.join("bundle_manifest.json"),
        &format!("{}\n", serde_json::to_string_pretty(&payload)?),
    )?;
    // Replace only a verified ordinary bundle directory, after staging is complete.
    // A failed final rename restores the previous bundle.
    let backup = stage.0.join("previous");
    if existing {
        fs::rename(&dest, &backup)?
    }
    if let Err(error) = fs::rename(&tree, &dest) {
        if existing {
            if let Err(restore) = fs::rename(&backup, &dest) {
                let path = backup.display().to_string();
                std::mem::forget(stage);
                return Err(format!("rename failed: {error}; restore failed: {restore}; old bundle retained at {path}").into());
            }
        }
        return Err(error.into());
    }
    println!("wrote bundle manifest: {}", display(&bundle_manifest));
    if let Some(path) = manifest {
        let id = *opts
            .get("--artifact-id")
            .unwrap_or(&"phase7-local-artifact-bundle");
        let mut entries = vec![item(&bundle_manifest, "manifest", "not_applicable")?];
        for f in &include {
            entries.push(item(f, classify(f, true), "unknown")?)
        }
        // Hashing/copying is not redaction. Do not certify unknown content.
        let artifact = json!({"schema_version":"tallow.artifact_manifest.v1","artifact_id":id,"launch_id":id,"run_id":"phase7-local-artifacts-replay-observability","generated_at_utc":generated,"files":entries,"redaction":{"status":"unknown","pii_policy":"phase7_local_no_pii_expected_redacted_artifacts","notes":"Hash-checked local artifacts only; this packaging tool does not verify content redaction."},"retention":{"retention_days":7,"delete_after_utc":timestamp(stamp.checked_add(7*86400).ok_or("retention timestamp overflow")?)},"replay":{"safe_to_replay":false,"requires_approval":true,"replay_reason":"Phase 7 proof defaults to dry-run replay; live replay remains human-gated."}});
        write(
            &path,
            &format!("{}\n", serde_json::to_string_pretty(&artifact)?),
        )?;
        println!("wrote artifact manifest: {}", display(&path));
    }
    Ok(0)
}

#[test]
fn all_phase7_commands_and_contracts() {
    let tmp = scratch(&std::env::temp_dir()).unwrap();
    let root = &tmp.0;
    let source = root.join("source");
    fs::create_dir(&source).unwrap();
    let report = source.join("execution_report.json");
    let fixture = json!({
        "schema_version":"tallow.request_plan_run_report.v1",
        "plan":{"manifest_id":"phase7-test-fixture","request_count":3},
        "summary":{"planned":3,"executed":3,"succeeded":2,"failed":1,"attempts":4,"blocked":0,"unsupported":0},
        "requests":[
            {"index":0,"target_id":"ok_get","method":"GET","original_url":"https://shop.example.com/status","executed_url":"http://127.0.0.1:9/status","status":"succeeded","http_status":200,"error_kind":"none","retryable":false,"attempts":1,"attempt_records":[{"duration_ms":10}],"is_graphql":false},
            {"index":1,"target_id":"ok_graphql","method":"POST","original_url":"https://api.example.com/graphql","executed_url":"http://127.0.0.1:9/graphql","status":"succeeded","http_status":200,"error_kind":"none","retryable":false,"attempts":1,"attempt_records":[{"duration_ms":20}],"is_graphql":true},
            {"index":2,"target_id":"retryable_failure","method":"GET","original_url":"https://other.test/retry","executed_url":"http://127.0.0.1:9/retry","status":"failed","http_status":500,"error_kind":"http_5xx","retryable":true,"attempts":2,"attempt_records":[{"duration_ms":30},{"duration_ms":40}],"is_graphql":false}
        ]
    });
    write(&report, &fixture.to_string()).unwrap();
    write(
        &source.join("requests.jsonl"),
        "{\"target_id\":\"ok_get\"}\n",
    )
    .unwrap();
    let metrics = root.join("run_metrics.json");
    let md = root.join("run_metrics.md");
    let dash = root.join("domain_dashboard.json");
    let csv = root.join("domain_dashboard.csv");
    let replay_path = root.join("failure_replay_report.json");
    let live = root.join("live_replay_report.json");
    let out = root.join("bundles");
    let manifest = root.join("artifact_manifest.json");
    let read = |path: &Path| serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
    let p = |path: &PathBuf| path.to_str().unwrap().to_owned();
    let (report_s, metrics_s, md_s, dash_s, csv_s, replay_s, live_s, out_s, manifest_s, source_s) = (
        p(&report),
        p(&metrics),
        p(&md),
        p(&dash),
        p(&csv),
        p(&replay_path),
        p(&live),
        p(&out),
        p(&manifest),
        p(&source),
    );
    // Help stays available for every migrated entry point.
    for c in ["metrics", "dashboard"] {
        super::observability::run(c, &["--help"]).unwrap();
    }
    assert_eq!(replay(&["--help"]).unwrap(), 0);
    assert_eq!(bundle(&["--help"]).unwrap(), 0);
    super::observability::run(
        "metrics",
        &[
            "--execution-report",
            &report_s,
            "--output-json",
            &metrics_s,
            "--output-markdown",
            &md_s,
        ],
    )
    .unwrap();
    super::observability::run(
        "dashboard",
        &[
            "--execution-report",
            &report_s,
            "--output-json",
            &dash_s,
            "--output-csv",
            &csv_s,
        ],
    )
    .unwrap();
    let m = read(&metrics);
    let d = read(&dash);
    assert_eq!(m["schema_version"], "tallow.run_metrics.v1");
    assert_eq!(m["summary"]["planned"], 3);
    assert_eq!(m["summary"]["attempts"], 4);
    assert_eq!(m["quality"]["success_rate"], 2.0 / 3.0);
    assert_eq!(m["quality"]["retry_rate"], 0.25);
    assert_eq!(m["latency"]["p95_ms"], 40);
    assert!(fs::read_to_string(&md)
        .unwrap()
        .contains("tallow.run_metrics.v1"));
    assert_eq!(d["schema_version"], "tallow.domain_dashboard.v1");
    assert_eq!(d["domains_total"], 2);
    assert_eq!(d["domains"][0]["domain"], "example.com");
    assert_eq!(d["domains"][0]["success_count"], 2);
    assert_eq!(d["domains"][1]["domain"], "other.test");
    assert_eq!(d["domains"][1]["fail_count"], 1);
    assert!(fs::read_to_string(&csv)
        .unwrap()
        .contains("domain,attempts_total,success_count"));
    assert_eq!(
        replay(&["--execution-report", &report_s, "--report-path", &replay_s]).unwrap(),
        0
    );
    let r = read(&replay_path);
    assert_eq!(r["schema_version"], "tallow.failure_replay.v1");
    assert_eq!(r["dry_run"], true);
    assert_eq!(r["counts"]["candidates_total"], 1);
    assert_eq!(r["counts"]["replay_attempted"], 0);
    assert_eq!(r["non_claims"]["no_network_io_performed"], true);
    assert_eq!(
        replay(&[
            "--execution-report",
            &report_s,
            "--report-path",
            &live_s,
            "--execute",
            "--network-scope",
            "live"
        ])
        .unwrap(),
        2
    );
    assert!(read(&live)["refusal"]
        .as_str()
        .unwrap()
        .contains("live replay requires explicit human approval"));
    assert_eq!(
        replay(&[
            "--execution-report",
            &report_s,
            "--report-path",
            &live_s,
            "--execute"
        ])
        .unwrap(),
        2
    );
    assert_eq!(read(&live)["counts"]["replay_attempted"], 0);
    assert!(!loopback("http://127.evil.example"));
    assert!(loopback("http://127.1.2.3:80"));
    assert!(loopback("http://[::1]:80"));
    let args = [
        "--source-dir",
        &source_s,
        "--output-root",
        &out_s,
        "--bundle-name",
        "phase7-test-bundle",
        "--include-file",
        &metrics_s,
        "--include-file",
        &replay_s,
        "--artifact-manifest-output",
        &manifest_s,
        "--artifact-id",
        "phase7-test-artifacts",
    ];
    assert_eq!(bundle(&args).unwrap(), 0);
    let bundle_path = out.join("phase7-test-bundle/bundle_manifest.json");
    let b = read(&bundle_path);
    assert_eq!(b["schema_version"], "tallow.artifact_bundle.v1");
    assert_eq!(b["summary"]["files_total"], 2);
    assert_eq!(b["source"]["launch_id"], "source");
    for f in b["files"].as_array().unwrap() {
        let path = Path::new(f["bundled"]["path"].as_str().unwrap());
        assert!(path.is_file());
        assert_eq!(f["source"]["sha256"], f["bundled"]["sha256"]);
        assert_eq!(f["bundled"]["sha256"], hash(path).unwrap().1);
    }
    let a = read(&manifest);
    assert_eq!(a["schema_version"], "tallow.artifact_manifest.v1");
    assert_eq!(a["replay"]["safe_to_replay"], false);
    assert_eq!(a["replay"]["requires_approval"], true);
    // Packaging is not proof of PII redaction; ensure it cannot certify an unchecked report.
    assert_eq!(a["redaction"]["status"], "unknown");
    assert!(a["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["path"] == display(&bundle_path)));
    for f in a["files"].as_array().unwrap() {
        let path = Path::new(f["path"].as_str().unwrap());
        let (size, sha) = hash(path).unwrap();
        assert_eq!(f["size_bytes"], size);
        assert_eq!(f["sha256"], sha);
    }
    assert_eq!(bundle(&args).unwrap(), 2);
    let unrelated = out.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    write(&unrelated.join("keep.txt"), "keep").unwrap();
    assert!(bundle(&[
        "--source-dir",
        &source_s,
        "--output-root",
        &out_s,
        "--bundle-name",
        "unrelated",
        "--force"
    ])
    .is_err());
    assert_eq!(
        fs::read_to_string(unrelated.join("keep.txt")).unwrap(),
        "keep"
    );
    let mut force = args.to_vec();
    force.push("--force");
    assert_eq!(bundle(&force).unwrap(), 0);
    assert!(bundle(&[
        "--source-dir",
        &source_s,
        "--output-root",
        &out_s,
        "--bundle-name",
        "../escape"
    ])
    .is_err());
    assert!(bundle(&[
        "--source-dir",
        &source_s,
        "--output-root",
        &source_s,
        "--bundle-name",
        "nested"
    ])
    .is_err());
}
