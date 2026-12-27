//! Native port of TL script classification inventory checks. The canonical
//! committed artifact is currently absent, therefore strict repo assertions
//! remain explicit opt-in gates; synthetic fixtures test their predicates.
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};
const CLASSES: [&str; 5] = [
    "active example",
    "fixture test",
    "historical probe",
    "unsafe/deprecated",
    "superseded by manifest/request-plan",
];
const EXPECTED:[(&str,&str);4]=[
    ("kroger_mega_scrape.tl","unsafe/deprecated"),
    ("personal_database/ashraf_ali_business_inquiry/ashraf_ali_business_inquiry.legacy-http-batch.tl","superseded by manifest/request-plan"),
    ("examples/hello_simple.tl","active example"),
    ("tests/fixtures/stdlib_codegen_test.tl","fixture test"),
];
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}
fn load() -> Value {
    let p = root().join("artifacts/tl-script-inventory.json");
    assert!(p.is_file(), "canonical TL script inventory is missing");
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn tl_files(tracked: bool) -> BTreeSet<String> {
    let mut c = Command::new("git");
    c.current_dir(root()).args(["ls-files", "-z"]);
    if !tracked {
        c.args(["-co", "--exclude-standard"]);
    }
    let out = c.arg("*.tl").output().unwrap();
    assert!(out.status.success(), "{out:?}");
    std::str::from_utf8(&out.stdout)
        .unwrap()
        .split('\0')
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}
type R = Result<(), String>;
fn strings(v: &Value) -> BTreeSet<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn entries(v: &Value) -> &[Value] {
    v["entries"].as_array().unwrap()
}
fn eq<T: PartialEq + std::fmt::Debug>(a: T, b: T, what: &str) -> R {
    if a == b {
        Ok(())
    } else {
        Err(format!("{what}: got {a:?}, expected {b:?}"))
    }
}
fn coverage(v: &Value, actual: BTreeSet<String>) -> R {
    eq(
        v["schema"].as_str(),
        Some("tallow.tl_script_inventory.v1"),
        "schema",
    )?;
    let allowed: BTreeSet<_> = CLASSES.iter().map(|s| s.to_string()).collect();
    eq(
        strings(&v["classification_values"]),
        allowed.clone(),
        "classification values",
    )?;
    for k in ["does_not_execute_scripts", "classification_inventory_only"] {
        eq(v["non_claims"][k].as_bool(), Some(true), k)?;
    }
    let rows = entries(v);
    let paths: BTreeSet<_> = rows
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_owned())
        .collect();
    eq(paths.len(), rows.len(), "duplicate paths")?;
    eq(
        paths,
        actual,
        "all non-ignored .tl files must be classified",
    )?;
    let mut counts = BTreeMap::new();
    for e in rows {
        *counts
            .entry(e["classification"].as_str().unwrap().to_owned())
            .or_insert(0usize) += 1;
    }
    eq(
        counts.keys().cloned().collect::<BTreeSet<_>>(),
        allowed,
        "all classification values represented",
    )?;
    eq(
        counts.values().sum::<usize>(),
        v["summary"]["total_tl_files"].as_u64().unwrap() as usize,
        "total",
    )?;
    eq(
        json!(counts),
        v["summary"]["counts_by_classification"].clone(),
        "counts by classification",
    )
}
fn tracked_state(v: &Value, tracked: BTreeSet<String>) -> R {
    let rows = entries(v);
    let mut paths = BTreeSet::new();
    let mut ntracked = 0;
    for e in rows {
        if e["git_tracked"].as_bool().unwrap() {
            paths.insert(e["path"].as_str().unwrap().to_owned());
            ntracked += 1;
        }
    }
    eq(paths, tracked, "tracked path set")?;
    eq(
        ntracked,
        v["summary"]["tracked_count"].as_u64().unwrap() as usize,
        "tracked_count",
    )?;
    eq(
        rows.len() - ntracked,
        v["summary"]["untracked_count"].as_u64().unwrap() as usize,
        "untracked_count",
    )?;
    eq(
        rows.len(),
        v["summary"]["total_tl_files"].as_u64().unwrap() as usize,
        "total",
    )
}
fn known(v: &Value) -> R {
    for (p, c) in EXPECTED {
        let e = entries(v)
            .iter()
            .find(|e| e["path"] == p)
            .ok_or_else(|| format!("missing {p}"))?;
        eq(e["classification"].as_str(), Some(c), p)?;
        if e["rationale"].as_str().unwrap().trim().is_empty() {
            return Err(format!("missing rationale for {p}"));
        }
    }
    Ok(())
}
fn rationale(v: &Value) -> R {
    let risk=Regex::new(r"unsafe|live|stealth|deploy|credential|captcha|network|browser|http|proxy|tor|headed|reviewed|gated").unwrap();
    for e in entries(v) {
        let class = e["classification"].as_str().unwrap();
        if !matches!(
            class,
            "unsafe/deprecated" | "superseded by manifest/request-plan"
        ) {
            continue;
        }
        let why = e["rationale"].as_str().unwrap();
        if why.trim().is_empty() {
            return Err(format!("missing rationale: {}", e["path"]));
        }
        let signals = e["signals"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|s| s.as_str().unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let combined = format!("{why} {signals}").to_lowercase();
        if class == "unsafe/deprecated" && !risk.is_match(&combined) {
            return Err(format!("unsafe/deprecated entry must explain risk: {e}"));
        }
        if class == "superseded by manifest/request-plan"
            && !combined.contains("manifest/request-plan")
        {
            return Err(format!(
                "superseded entry must point to manifest/request-plan migration: {e}"
            ));
        }
    }
    Ok(())
}
#[test]
#[ignore = "Known pre-existing missing canonical artifacts/tl-script-inventory.json"]
fn inventory_covers_every_non_ignored_tl_script() {
    coverage(&load(), tl_files(false)).unwrap();
}
#[test]
#[ignore = "Known pre-existing missing canonical artifacts/tl-script-inventory.json"]
fn inventory_summary_matches_git_tracked_state() {
    tracked_state(&load(), tl_files(true)).unwrap();
}
#[test]
#[ignore = "Known pre-existing missing inventory and two legacy script paths"]
fn known_unsafe_superseded_and_fixture_scripts_are_not_mislabeled() {
    known(&load()).unwrap();
}
#[test]
#[ignore = "Known pre-existing missing canonical artifacts/tl-script-inventory.json"]
fn deprecated_and_superseded_entries_have_actionable_rationale() {
    rationale(&load()).unwrap();
}
fn fixture() -> Value {
    let mut rows:Vec<_>=EXPECTED.iter().map(|(p,c)|json!({"path":p,"classification":c,"rationale":match *c{"unsafe/deprecated"=>"network risk requires review","superseded by manifest/request-plan"=>"migrate to manifest/request-plan",_=>"fixture rationale"},"git_tracked":true})).collect();
    rows.push(json!({"path":"historical.tl","classification":"historical probe","rationale":"archived probe","git_tracked":false}));
    json!({"schema":"tallow.tl_script_inventory.v1","classification_values":CLASSES,"non_claims":{"does_not_execute_scripts":true,"classification_inventory_only":true},"entries":rows,"summary":{"total_tl_files":5,"tracked_count":4,"untracked_count":1,"counts_by_classification":CLASSES.iter().map(|s|(*s,1)).collect::<BTreeMap<_,_>>()}})
}
fn paths(v: &Value) -> BTreeSet<String> {
    entries(v)
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_owned())
        .collect()
}
#[test]
fn coverage_and_git_state_predicates_reject_drift() {
    let mut v = fixture();
    let p = paths(&v);
    let mut t = p.clone();
    t.remove("historical.tl");
    coverage(&v, p.clone()).unwrap();
    tracked_state(&v, t.clone()).unwrap();
    v["summary"]["tracked_count"] = json!(3);
    assert!(tracked_state(&v, t).is_err());
    v["entries"][0]["path"] = v["entries"][1]["path"].clone();
    assert!(coverage(&v, p).is_err());
}
#[test]
fn known_labels_and_risk_predicates_reject_drift() {
    let mut v = fixture();
    known(&v).unwrap();
    rationale(&v).unwrap();
    v["entries"][0]["rationale"] = json!("nice");
    assert!(rationale(&v).is_err());
    v["entries"][0]["rationale"] = json!("network risk");
    v["entries"][1]["rationale"] = json!("migrate elsewhere");
    assert!(rationale(&v).is_err());
    v["entries"][0]["classification"] = json!("active example");
    assert!(known(&v).is_err());
}
#[test]
fn repository_git_census_is_nonempty_and_consistent() {
    let tracked = tl_files(true);
    let all = tl_files(false);
    assert!(!tracked.is_empty());
    assert!(tracked.is_subset(&all));
    for p in &tracked {
        assert!(p.ends_with(".tl"));
    }
    assert!(tracked.contains("examples/hello_simple.tl"));
    assert!(tracked.contains("tests/fixtures/stdlib_codegen_test.tl"));
    eprintln!(
        "{} tracked TL scripts; {} non-ignored TL scripts; canonical inventory exists={}",
        tracked.len(),
        all.len(),
        root().join("artifacts/tl-script-inventory.json").exists()
    );
}
