//! Public/authorized source package scaffolding. Does not perform live requests.
use crate::{observability, Res};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
struct Entity {
    name: String,
    kind: String,
}
fn slugify(s: &str) -> String {
    let mut slug = String::new();
    let mut separator = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            if separator && !slug.is_empty() {
                slug.push('_');
            }
            separator = false;
            slug.push(c.to_ascii_lowercase());
        } else {
            separator = true;
        }
    }
    if slug.is_empty() {
        "research_package".into()
    } else {
        slug
    }
}
fn entities(path: &Path) -> Res<Vec<Entity>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_path(path)?;
    let mut records = reader.records();
    let first = records
        .next()
        .ok_or("entities file must contain at least one entity name")??;
    // Deterministic header detection for supported columns; no heuristic that
    // silently consumes the first entity in a headerless file.
    let header = first
        .iter()
        .position(|s| matches!(s.trim(), "name" | "entity"));
    let kind_col = if header.is_some() {
        first.iter().position(|s| s.trim() == "type")
    } else {
        Some(1)
    };
    let mut result = Vec::new();
    let mut add = |r: &csv::StringRecord| {
        let name = r.get(header.unwrap_or(0)).unwrap_or("").trim();
        let kind = kind_col.and_then(|i| r.get(i)).unwrap_or("").trim();
        if !name.is_empty() {
            result.push(Entity {
                name: name.into(),
                kind: if kind.is_empty() {
                    "entity".into()
                } else {
                    kind.into()
                },
            });
        }
    };
    if header.is_none() {
        add(&first);
    }
    for record in records {
        add(&record?);
    }
    if result.is_empty() {
        return Err("entities file must contain at least one entity name".into());
    }
    Ok(result)
}
fn queries(path: &Path, entities: &[Entity]) -> Res<Vec<String>> {
    let regex = Regex::new(r"`([^`]+)`")?;
    let mut result = Vec::new();
    for line in fs::read_to_string(path)?.lines() {
        let s = line.trim();
        if !s.starts_with(['-', '*']) {
            continue;
        }
        let hits: Vec<_> = regex
            .captures_iter(s)
            .map(|c| c[1].trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        if !hits.is_empty() {
            result.extend(hits);
        } else {
            let q = s.trim_start_matches(['-', '*', ' ']).trim();
            if !q.is_empty() {
                result.push(q.into());
            }
        }
    }
    if result.is_empty() {
        result = entities
            .iter()
            .map(|e| format!("{} official public records", e.name))
            .collect();
    }
    let mut seen = BTreeSet::new();
    result.retain(|s| seen.insert(s.clone()));
    Ok(result)
}
fn quote_plus(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
fn manifest(slug: &str, queries: &[String], host: &str) -> Value {
    let targets:Vec<_>=queries.iter().enumerate().map(|(i,q)|json!({
        "id":format!("{slug}_{i:03}_{}",slugify(q).chars().take(48).collect::<String>()),"method":"GET","url":format!("https://{host}/search?q={}",quote_plus(q)),
        "tags":["public-source","research-package","search-discovery"],
        "compliance":{"source_authority":"public_web","purpose":"source-backed public research package discovery; no contact and no private-data harvesting","legal_basis":"public_data","pii_policy":"business/public-record context only; minimize and redact personal-looking data","retention_days":30,"robots_mode":"strict"}
    })).collect();
    json!({"schema_version":"tallow.target_manifest.v2","manifest_id":format!("{slug}_public_sources"),
        "defaults":{"headers":{"Accept":"text/html,application/xhtml+xml,application/xml,text/plain,*/*;q=0.8","User-Agent":"TallowBot/research-package-init public-data no-login contact-none"},"browser_fallback":{"mode":"never"}},
        "policy":{"allowlist":{"domains":[host],"url_patterns":[format!("https://{host}/search*")]},
        "denylist":{"domains":[],"url_patterns":["*/login*","*/signin*","*/account*","*/captcha*"]},
        "rate_limits":{"per_domain":{(host):{"concurrent":1,"requests_per_minute":30}},"per_ip_pool":{"default":{"concurrent":1,"requests_per_minute":30}}},
        "robots":{"mode":"strict"}},"targets":targets})
}
fn inquiry(slug: &str, entities: &[Entity], queries: &[String]) -> Res<String> {
    let title = slug
        .split('_')
        .map(|s| {
            let mut c = s.chars();
            c.next()
                .map(|x| x.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut text=format!("# {title} Research Inquiry\n\nGenerated: {}\n\n## Scope\n\nPublic/authorized-source research only. No login-gated scraping, no CAPTCHA/paywall bypass, no contact, no private personal-data harvesting, and no speculation as fact.\n\n## Entities\n\n",observability::now()?);
    for e in entities {
        text.push_str(&format!("- {} ({})\n", e.name, e.kind));
    }
    text.push_str("\n## Queries\n\n");
    for q in queries {
        text.push_str(&format!("- `{q}`\n"));
    }
    text.push_str("\n## Evidence workflow\n\n1. Validate `sources_manifest.json`.\n2. Build `*.request-plan.v1.json`.\n3. Run dry-run/preflight locally before any live approval.\n4. Store artifacts and cite only source-backed facts.\n");
    Ok(text)
}
fn readme(slug: &str) -> String {
    let upper = slug.to_ascii_uppercase();
    format!(
        r#"# {slug} canonical source-backed research package

Generated by `cargo forge research-package`.

## Boundary

Canonical source-backed research package. No login-gated scraping, no CAPTCHA/paywall bypass, no private API reverse engineering, no contact, and no private personal-data harvesting.

## Files

- `{upper}.md` — research inquiry scaffold.
- `entities.csv` — input entities.
- `queries.md` — input query plan.
- `sources_manifest.json` — `tallow.target_manifest.v2` public-source manifest.
- `{slug}.request-plan.v1.json` — generated request plan.
- `{slug}.request-plan-report.json` — request-plan build report.
- `{slug}.legacy-http-batch.tl` — legacy-safe TL transport when representable.
- `tallow_contract_validation_report.json` — contract validation report.
- `request_plan_dry_run_report.json` — no-network dry-run report.
- `request_plan_dry_run_artifacts/` — dry-run artifact folder.
- `run_notes.md` and `tallow_run_report.md` — command log and package status.

## Next safe command

Run from the repository root, substituting the package directory:

```bash
cargo forge request-runner \
  --plan PATH/{slug}.request-plan.v1.json \
  --report-path PATH/request_plan_dry_run_report.json \
  --output-dir PATH/request_plan_dry_run_artifacts \
  --mock-base-url http://127.0.0.1:9 \
  --dry-run
```
"#
    )
}
fn notes(log: &[(Vec<String>, i32)]) -> Res<String> {
    let mut text = format!(
        "# Run notes\n\nGenerated: {}\n\n## Commands\n\n",
        observability::now()?
    );
    for (cmd, code) in log {
        text.push_str(&format!(
            "```bash\n{}\n```\nReturn code: `{code}`\n\n",
            cmd.join(" ")
        ));
    }
    Ok(text)
}
fn step(cmd: Vec<String>, dir: &Path, log: &mut Vec<(Vec<String>, i32)>) -> Res<()> {
    let result = crate::smoke_ladder::execute(
        &std::env::current_dir()?,
        &cmd.iter().map(String::as_str).collect::<Vec<_>>(),
        120,
    )?;
    let code = result.code.unwrap_or(1);
    log.push((cmd, code));
    if code != 0 {
        fs::write(dir.join("run_notes.md"), notes(log)?)?;
        return Err(format!(
            "command failed ({code}): {}\n{}",
            result.message, result.output
        )
        .into());
    }
    Ok(())
}
fn p(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut slug, mut ent, mut query, mut out, mut public, mut host, mut mock) = (
        None,
        None,
        None,
        None,
        false,
        "www.bing.com",
        "http://127.0.0.1:9",
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--slug" => slug = Some(slugify(it.next().ok_or("missing slug")?)),
            "--entities" => ent = Some(PathBuf::from(it.next().ok_or("missing entities path")?)),
            "--queries" => query = Some(PathBuf::from(it.next().ok_or("missing queries path")?)),
            "--output" => out = Some(PathBuf::from(it.next().ok_or("missing output")?)),
            "--public-only" => public = true,
            "--search-host" => host = it.next().ok_or("missing search host")?,
            "--mock-base-url" => mock = it.next().ok_or("missing mock base URL")?,
            "--help" => {
                println!("cargo forge research-package --slug NAME --entities CSV --queries MD --public-only --output DIR [--search-host HOST --mock-base-url LOOPBACK_URL]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    if !public {
        return Err("--public-only is required; authorized/live packages need a separate approval-gated workflow".into());
    }
    if host.len() > 253
        || host.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !host.contains('.')
    {
        return Err("search host must be a DNS hostname, not a URL or credential".into());
    }
    let mock_re = Regex::new(r"^http://(?:127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/?$")?;
    if !mock_re
        .captures(mock)
        .is_some_and(|c| c[1].parse::<u16>().is_ok_and(|n| n > 0))
    {
        return Err("mock base URL must be explicit HTTP loopback with a valid port".into());
    }
    let slug = slug.ok_or("missing --slug")?;
    let ent = ent.ok_or("missing --entities")?;
    let query = query.ok_or("missing --queries")?;
    let out = observability::absolute(&out.ok_or("missing --output")?);
    let es = entities(&ent)?;
    let qs = queries(&query, &es)?;
    // Refuse nonempty destinations; don't overwrite user input or prior evidence.
    if out.exists() && (!out.is_dir() || fs::read_dir(&out)?.next().is_some()) {
        return Err("output directory must be new or empty".into());
    }
    fs::create_dir_all(&out)?;
    fs::copy(ent, out.join("entities.csv"))?;
    fs::copy(query, out.join("queries.md"))?;
    fs::write(
        out.join(format!("{}.md", slug.to_ascii_uppercase())),
        inquiry(&slug, &es, &qs)?,
    )?;
    let manifest_path = out.join("sources_manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest(&slug, &qs, host))? + "\n",
    )?;
    fs::write(out.join("README.md"), readme(&slug))?;
    let plan = out.join(format!("{slug}.request-plan.v1.json"));
    let builder = out.join(format!("{slug}.request-plan-report.json"));
    let legacy = out.join(format!("{slug}.legacy-http-batch.tl"));
    let contract = out.join("tallow_contract_validation_report.json");
    let dry = out.join("request_plan_dry_run_report.json");
    let artifacts = out.join("request_plan_dry_run_artifacts");
    let exe = p(&std::env::current_exe()?);
    let mut log = Vec::new();
    step(
        vec![
            exe.clone(),
            "validate-contracts".into(),
            "--target-manifest".into(),
            p(&manifest_path),
            "--report-path".into(),
            p(&contract),
        ],
        &out,
        &mut log,
    )?;
    step(
        vec![
            exe,
            "build-request-plan".into(),
            "--manifest".into(),
            p(&manifest_path),
            "--output".into(),
            p(&plan),
            "--report-path".into(),
            p(&builder),
            "--legacy-tl-output".into(),
            p(&legacy),
        ],
        &out,
        &mut log,
    )?;
    // Native runner is always invoked in dry-run/no-network mode.
    step(
        vec![
            std::env::current_exe()?.to_string_lossy().into_owned(),
            "request-runner".into(),
            "--plan".into(),
            p(&plan),
            "--report-path".into(),
            p(&dry),
            "--output-dir".into(),
            p(&artifacts),
            "--mock-base-url".into(),
            mock.into(),
            "--dry-run".into(),
        ],
        &out,
        &mut log,
    )?;
    let report: Value = serde_json::from_slice(&fs::read(&dry)?)?;
    fs::write(out.join("run_notes.md"), notes(&log)?)?;
    if report["passed"] != true
        || report["dry_run"] != true
        || report["summary"]["executed"] != 0
        || report["summary"]["planned"] != qs.len()
    {
        return Err("dry-run report failed no-network boundary".into());
    }
    let mut run_report=format!("# {slug} Tallow run report\n\nGenerated: {}\n\n## Status\n\n- Contract/dry-run passed: `True`\n- Planned requests: `{}`\n- Executed requests: `0`\n- Network mode: dry-run/no-network with mock loopback base URL.\n\n## Commands run\n\n",observability::now()?,qs.len());
    for (cmd, code) in log {
        run_report.push_str(&format!("- `{}` -> `{code}`\n", cmd.join(" ")));
    }
    fs::write(out.join("tallow_run_report.md"), run_report)?;
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"passed":true,"package_dir":observability::display(&out),"request_count":qs.len(),"dry_run_report":observability::display(&dry)})
        )?
    );
    Ok(0)
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("research package init failed: {e}");
            1
        }
    }
}
#[test]
fn encodes_query_without_changing_unicode_or_reserved_bytes() {
    assert_eq!(quote_plus("a b+c/é"), "a+b%2Bc%2F%C3%A9");
    assert_eq!(slugify("  Example--Business  "), "example_business");
}
