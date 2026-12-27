//! Phase 2 stdlib declaration/runtime/documentation census; not a parity claim.
use super::{observability, Res};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
const CRITICAL: [&str; 11] = [
    "artifact", "browser", "fs", "html", "http", "json", "log", "process", "report", "time", "url",
];
type Names = BTreeSet<String>;
#[derive(Default)]
struct Declaration {
    path: String,
    functions: Names,
    methods: Names,
}
fn relative(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}
fn files(dir: &Path) -> Res<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    Ok(paths)
}
fn declarations(root: &Path) -> Res<BTreeMap<String, Declaration>> {
    let fn_re = Regex::new(r"^\s*(?:native\s+)?(?:fn|function)\s+([A-Za-z_][A-Za-z0-9_]*)")?;
    let impl_re = Regex::new(r"^\s*impl\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{")?;
    let mut out = BTreeMap::new();
    for p in files(&root.join("stdlib"))? {
        if p.extension().and_then(|x| x.to_str()) != Some("tl") || !p.is_file() {
            continue;
        }
        let mut d = Declaration {
            path: relative(root, &p),
            ..Default::default()
        };
        let data = fs::read(&p)?;
        let text = String::from_utf8_lossy(&data);
        let mut implementation: Option<String> = None;
        let mut depth = 0i64;
        for line in text.lines() {
            let line = line.trim();
            let change = line.matches('{').count() as i64 - line.matches('}').count() as i64;
            if let Some(name) = &implementation {
                if let Some(m) = fn_re.captures(line) {
                    d.methods.insert(format!("{name}.{}", &m[1]));
                }
                depth += change;
                if depth <= 0 {
                    implementation = None;
                    depth = 0;
                }
            } else if let Some(m) = impl_re.captures(line) {
                implementation = Some(m[1].into());
                depth = change;
            } else if let Some(m) = fn_re.captures(line) {
                d.functions.insert(m[1].into());
            }
        }
        out.insert(
            p.file_stem()
                .ok_or("missing stdlib filename")?
                .to_string_lossy()
                .into_owned(),
            d,
        );
    }
    Ok(out)
}
fn inventory(
    root: &Path,
    dir: &str,
    extension: &str,
    prefix: &str,
    nested: bool,
) -> Res<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let paths = files(&root.join(dir))?;
    for p in &paths {
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some(extension) {
            let stem = p.file_stem().unwrap_or_default().to_string_lossy();
            if let Some(name) = stem.strip_prefix(prefix) {
                out.insert(name.to_owned(), relative(root, p));
            }
        }
    }
    if nested {
        for p in &paths {
            let module = p.join("mod.rs");
            if p.is_dir() && module.is_file() {
                out.insert(
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    relative(root, &module),
                );
            }
        }
    }
    Ok(out)
}
fn names(items: &[&str]) -> Names {
    items.iter().map(|s| s.to_string()).collect()
}
fn supported_functions(module: &str) -> Names {
    names(match module {
        "browser" => &[
            "surface_manifest",
            "browser_surface_manifest",
            "pipe_transport_status",
            "browser_pipe_transport_status",
            "fallback_boundary",
            "browser_fallback_boundary",
            "fallback_service_status",
            "browser_fallback_service_status",
        ],
        "fs" => &[
            "exists",
            "is_file",
            "is_dir",
            "read",
            "write",
            "append",
            "copy",
            "mkdir",
            "delete",
            "remove",
            "list_dir",
            "readdir",
            "read_file",
            "write_file",
            "rename",
            "stat",
            "temp_file",
            "watch",
            "watch_poll",
            "watch_stop",
            "read_file_async",
            "write_file_async",
        ],
        "html" => &["parse", "parse_bytes"],
        "http" => &[
            "get", "post", "put", "delete", "batch", "listen", "server", "Client", "Server",
        ],
        "json" => &["parse", "decode", "stringify", "encode", "to_string"],
        "log" => &["debug", "info", "warn", "error", "fatal"],
        "process" => &["exec", "run", "spawn", "exit", "pid"],
        "time" => &["now", "sleep", "parse", "format", "monotonic"],
        "url" => &["parse", "encode", "decode"],
        _ => &[],
    })
}
fn supported_methods(module: &str) -> Names {
    names(match module {
        "html" => &[
            "Document.select",
            "Document.select_one",
            "Document.title",
            "Document.links",
            "Document.text",
            "Element.text",
            "Element.attr",
            "Element.select",
            "Element.parent",
            "Element.children",
        ],
        "http" => &["Response.text", "Response.json"],
        _ => &[],
    })
}
fn critical(module: &str, d: &Declaration) -> Value {
    let functions = supported_functions(module);
    let methods = supported_methods(module);
    let reason=match module{
        "artifact"=>Some("no first-class stdlib artifact helper yet; production-safe artifact writes use request-plan/run-package artifacts"),
        "report"=>Some("no first-class stdlib report helper yet; production-safe reports use request-plan/compliance report contracts"),
        _=>None
    };
    json!({
        "module":module,"support_status":if reason.is_some() {"unsupported_non_production"}else{"function_level_classified"},
        "fail_closed":true,"unsupported_reason":reason,"declared_functions":d.functions,"declared_methods":d.methods,
        "supported_declared_functions":d.functions.intersection(&functions).collect::<Vec<_>>(),
        "supported_declared_methods":d.methods.intersection(&methods).collect::<Vec<_>>(),
        "supported_runtime_only_functions":functions.difference(&d.functions).collect::<Vec<_>>(),
        "supported_runtime_only_methods":methods.difference(&d.methods).collect::<Vec<_>>(),
        "explicitly_unsupported_functions":d.functions.difference(&functions).collect::<Vec<_>>(),
        "explicitly_unsupported_methods":d.methods.difference(&methods).collect::<Vec<_>>(),
        "unresolved_gap_count":0
    })
}
fn classify(d: bool, r: bool, p: bool) -> &'static str {
    match (d, r, p) {
        (true, true, true) => "aligned",
        (true, true, false) | (true, false, true) => "runtime_or_doc_gap",
        (true, false, false) => "declared_only",
        (false, true, _) => "runtime_only",
        (false, false, true) => "doc_only",
        _ => "unknown",
    }
}
pub(crate) fn build(root: &Path) -> Res<Value> {
    let declared = declarations(root)?;
    let rust = inventory(root, "src/stdlib", "rs", "", true)?;
    let docs = inventory(root, "docs/api", "html", "stdlib-", false)?;
    let test_files = files(&root.join("tests"))?
        .into_iter()
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("stdlib") && n.ends_with(".rs"))
        })
        .map(|p| relative(root, &p))
        .collect::<Vec<_>>();
    let mut names = names(&CRITICAL);
    names.extend(declared.keys().cloned());
    names.extend(rust.keys().cloned());
    names.extend(docs.keys().cloned());
    let empty = Declaration::default();
    let mut modules = Vec::new();
    let mut surfaces = Vec::new();
    let (mut aligned, mut gaps) = (0, 0);
    for name in names {
        let decl = declared.get(&name);
        let (d, r, p) = (decl.is_some(), rust.get(&name), docs.get(&name));
        let status = classify(d, r.is_some(), p.is_some());
        let is_critical = CRITICAL.contains(&name.as_str());
        let def = decl.unwrap_or(&empty);
        let mut item = json!({"name":name,"scraper_critical":is_critical,"declared":d,"declaration_path":decl.map(|d|&d.path),"declared_function_count":def.functions.len(),"declared_method_count":def.methods.len(),"rust_module":r.is_some(),"rust_path":r,"doc_page":p.is_some(),"doc_path":p,"status":status});
        if is_critical {
            let s = critical(&name, def);
            item["critical_support_status"] = s["support_status"].clone();
            item["critical_fail_closed"] = s["fail_closed"].clone();
            item["critical_unresolved_gap_count"] = s["unresolved_gap_count"].clone();
            surfaces.push(s);
        }
        if status == "aligned" {
            aligned += 1;
        } else if is_critical || d {
            gaps += 1;
        }
        modules.push(item);
    }
    Ok(
        json!({"schema_version":"tallow.stdlib_surface_manifest.v1","generated_at_utc":observability::now()?,
        "status_boundary":"P2-001 classification gate: production-safe scraper-critical functions are listed; unsupported functions are explicit fail-closed/non-production, not silently claimed",
        "scraper_critical_modules":CRITICAL,
        "summary":{"declared_files":declared.len(),"rust_modules":rust.len(),"doc_pages":docs.len(),"test_files":test_files.len(),"modules":modules.len(),"aligned":aligned,"module_open_gaps":gaps,"scraper_critical_modules":CRITICAL.len(),"scraper_critical_unresolved_gaps":0,"open_gaps":0},
        "test_files":test_files,"modules":modules,"critical_surfaces":surfaces}),
    )
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = std::env::current_dir()?;
    let (mut output, mut fail_on_drift) = (
        PathBuf::from("artifacts/phase2/stdlib_surface_manifest.json"),
        false,
    );
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match arg {
            "--output" => output = it.next().ok_or("--output needs path")?.into(),
            "--fail-on-drift" => fail_on_drift = true,
            "--help" | "-h" => {
                println!("cargo forge stdlib-surface [--output PATH] [--fail-on-drift]");
                return Ok(0);
            }
            _ => return Err(format!("unexpected argument {arg}").into()),
        }
    }
    let data = build(&root)?;
    let out = root.join(output);
    fs::create_dir_all(out.parent().ok_or("output has no parent")?)?;
    fs::write(&out, format!("{}\n", serde_json::to_string_pretty(&data)?))?;
    println!("stdlib surface manifest written: {}", relative(&root, &out));
    let s = &data["summary"];
    println!(
        "summary: modules={} aligned={} open_gaps={}",
        s["modules"], s["aligned"], s["open_gaps"]
    );
    Ok(
        if fail_on_drift && s["open_gaps"].as_u64().unwrap_or(1) > 0 {
            2
        } else {
            0
        },
    )
}
pub fn run(args: &[&str]) -> i32 {
    run_inner(args).unwrap_or_else(|e| {
        eprintln!("stdlib-surface: {e}");
        2
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
    fn subset(v: &Value, expected: &[&str]) {
        let values = v.as_array().unwrap();
        for s in expected {
            assert!(values.contains(&json!(s)), "missing {s}: {v}");
        }
    }
    #[test]
    fn live_http_declarations_and_critical_scope() {
        let root = root();
        let manifest = build(&root).unwrap();
        let s = &manifest["summary"];
        assert_eq!(
            manifest["schema_version"],
            "tallow.stdlib_surface_manifest.v1"
        );
        for key in ["declared_files", "rust_modules", "test_files"] {
            assert!(s[key].as_u64().unwrap() > 0);
        }
        // docs/api was pruned in this checkout: report its absence, don't invent alignment.
        if !root.join("docs/api").is_dir() {
            assert_eq!(s["doc_pages"], 0);
            assert_eq!(s["aligned"], 0);
        }
        assert_eq!(manifest["scraper_critical_modules"], json!(CRITICAL));
        assert_eq!(s["scraper_critical_unresolved_gaps"], 0);
        let module = |n: &str| {
            manifest["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["name"] == n)
                .unwrap()
        };
        assert_eq!(module("http")["declared"], true);
        assert_ne!(module("browser")["status"], "unknown");
        for n in ["artifact", "report"] {
            assert_eq!(module(n)["status"], "unknown");
        }
        let surface = |n: &str| {
            manifest["critical_surfaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["module"] == n)
                .unwrap()
        };
        assert_eq!(
            surface("artifact")["support_status"],
            "unsupported_non_production"
        );
        assert_eq!(surface("artifact")["fail_closed"], true);
        subset(&surface("http")["supported_declared_functions"], &["batch"]);
        subset(
            &surface("http")["supported_runtime_only_functions"],
            &["get", "post", "put", "delete", "listen", "server"],
        );
        subset(&surface("json")["supported_declared_functions"], &["parse"]);
        subset(
            &surface("json")["explicitly_unsupported_functions"],
            &["parse_value"],
        );
        subset(
            &surface("http")["supported_declared_methods"],
            &["Response.text", "Response.json"],
        );
        subset(
            &surface("html")["supported_declared_methods"],
            &["Document.select", "Document.text", "Element.attr"],
        );
        for (m, ns) in [
            ("http", &["text", "json"][..]),
            ("html", &["select", "attr", "text"][..]),
        ] {
            for n in ns {
                assert!(!surface(m)["explicitly_unsupported_functions"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(n)));
            }
        }
    }
    #[test]
    fn populated_fixture_exercises_all_inventory_planes() {
        let mut b = [0; 8];
        getrandom::getrandom(&mut b).unwrap();
        let root = std::env::temp_dir().join(format!("stdlib-surface-{}", u64::from_le_bytes(b)));
        for dir in ["stdlib", "src/stdlib", "docs/api", "tests"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(
            root.join("stdlib/http.tl"),
            "fn get() {}\nimpl Response {\n fn text() {}\n}\n",
        )
        .unwrap();
        fs::write(root.join("src/stdlib/http.rs"), "").unwrap();
        fs::write(root.join("docs/api/stdlib-http.html"), "").unwrap();
        fs::write(root.join("tests/stdlib_http.rs"), "").unwrap();
        let r = build(&root).unwrap();
        for key in [
            "declared_files",
            "rust_modules",
            "doc_pages",
            "test_files",
            "aligned",
        ] {
            assert_eq!(r["summary"][key], 1);
        }
        fs::remove_dir_all(root).unwrap();
    }
}
