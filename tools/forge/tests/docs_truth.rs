//! Independent P2-009 documentation truth maintenance regressions.
use regex::Regex;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
const TRUTH_DOCS: &[&str] = &[
    "docs/mega/tallow-1000x-blocker-register.md",
    "docs/mega/tallow-1000x-capability-matrix.md",
    "docs/mega/tallow-1000x-docs-contract-map.md",
    "docs/tallow-scraper-full-task-list.md",
    "docs/operations/tallow-request-plan-runner.md",
    "docs/operations/compliance-gate.md",
    "docs/benchmarks/benchmark-protocol.md",
];
const CLAIM_MOCKUPS: &[&str] = &[
    "docs/mockups/v1-editorial.html",
    "docs/mockups/v2-cinematic.html",
    "docs/mockups/v3-stripe.html",
    "docs/mockups/v4-spatial.html",
    "docs/mockups/v5-brutalist.html",
    "docs/mockups/tallow-copy-premium.html",
    "docs/mockups/tallow-presets.html",
    "docs/mockups/tallow-search-final.html",
    "docs/mockups/tallow-luxury.html",
];
const OPS_DOCS: &[&str] = &[
    "docs/operations/quickstart.md",
    "docs/operations/operator-checklist.md",
    "docs/operations/tallow-runtime-bootstrap.md",
    "docs/operations/phase1-smoke-ladder.md",
    "docs/operations/target-policy.md",
    "docs/operations/phase11-proving-grounds.md",
];
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn read(rel: &str) -> Option<String> {
    let p = root().join(rel);
    match fs::read_to_string(&p) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("coverage gap: {rel} is not shipped");
            None
        }
        Err(e) => panic!("cannot read {}: {e}", p.display()),
    }
}
fn contains(text: &str, phrase: &str, rel: &str) {
    assert!(text.contains(phrase), "{rel}: missing {phrase}");
}
fn absent(text: &str, phrase: &str, rel: &str) {
    assert!(
        !text.contains(phrase),
        "{rel}: stale or misleading {phrase}"
    );
}
fn mockups() -> Vec<PathBuf> {
    let dir = root().join("docs/mockups");
    if !dir.exists() {
        eprintln!("coverage gap: no mockups ship");
        return vec![];
    }
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|s| s == "html"))
        .collect();
    paths.sort();
    paths
}
#[test]
fn high_risk_docs_have_visible_truth_labels() {
    for rel in TRUTH_DOCS {
        if let Some(text) = read(rel) {
            contains(
                &text.lines().take(8).collect::<Vec<_>>().join("\n"),
                "Docs truth label:",
                rel,
            );
        }
    }
}
#[test]
fn current_contract_docs_reflect_p2_008_error_object() {
    for (rel, phrase) in [
        (TRUTH_DOCS[1], "P2-008 canonical emitted error object"),
        (TRUTH_DOCS[0], "P2-008 canonical emitted error object"),
        (TRUTH_DOCS[2], "tallow.error_object.v1"),
        (TRUTH_DOCS[4], "canonical error object"),
    ] {
        if let Some(text) = read(rel) {
            contains(&text, phrase, rel);
        }
    }
    if let Some(text) = read(TRUTH_DOCS[2]) {
        absent(&text,"Current rows/scripts still use legacy category names outside the Phase 5 local/mock row validator",TRUTH_DOCS[2]);
    }
}
#[test]
fn truth_docs_preserve_required_non_claims() {
    let documents: Vec<_> = TRUTH_DOCS[..3].iter().filter_map(|rel| read(rel)).collect();
    if documents.len() < 3 {
        eprintln!("coverage gap: incomplete truth-document set");
        return;
    }
    let combined = documents.join("\n").to_lowercase();
    for phrase in [
        "live scraping",
        "production browser fallback",
        "real vault",
        "destructive retention",
        "paid/live benchmark",
        "Windows support",
    ] {
        contains(&combined, &phrase.to_lowercase(), "truth documents");
    }
}
#[test]
fn section_3_5_sites_aligned_no_comptime_drift() {
    let rel = "docs/tallow-complete-reference.html";
    if let Some(text) = read(rel) {
        for phrase in ["Constant folding in codegen (no <code>comptime</code> language feature)","Policy/safety passes (@legal validation, privacy flow, agent boundaries)","Term used in older docs; not a Tallow language feature. Compile-time work is limited to constant folding in codegen."]{contains(&text,phrase,rel);}
        let low = text.to_lowercase();
        for phrase in [
            "comptime execution",
            "zero runtime cost",
            "borrow/lifetime analysis",
        ] {
            absent(&low, phrase, rel);
        }
    }
    let rel = "docs/TALLOW-CAPABILITIES.md";
    if let Some(text) = read(rel) {
        contains(
            &text,
            "Constant Folding (codegen; no comptime feature)",
            rel,
        );
        absent(&text, "Comptime Execution", rel);
    }
    let rel = "docs/TALLOW-LANGUAGE-COMPARISON-2026-09-12.md";
    if let Some(text) = read(rel) {
        contains(&text, "31 compiler passes", rel);
        absent(&text, "29 compiler passes", rel);
        absent(&text, "comptime", rel);
    }
}
#[test]
fn compiler_pass_count_no_stale_29_claims() {
    for rel in [
        "docs/TALLOW-CAPABILITIES.md",
        "docs/TALLOW-LANGUAGE-COMPARISON-2026-09-12.md",
        "docs/TALLOW-330-TOOLS.md",
        "docs/MEGA_SCRAPER_ENGINE_RESEARCH.md",
    ] {
        if let Some(text) = read(rel) {
            absent(&text, "29 compiler passes", rel);
            absent(&text, "29 Compiler Passes", rel);
            if rel.ends_with("MEGA_SCRAPER_ENGINE_RESEARCH.md") {
                absent(&text, "29 passes", rel);
            }
        }
    }
}
#[test]
fn delta_sync_flag_count_relabeled() {
    let rel = "docs/TALLOW-CAPABILITIES.md";
    if let Some(text) = read(rel) {
        contains(&text, "Delta-Sync Flags (23)", rel);
        absent(&text, "Delta-Sync Flags (22)", rel);
    }
}
#[test]
fn operations_docs_have_no_stale_workspace_paths() {
    for rel in OPS_DOCS {
        if let Some(text) = read(rel) {
            absent(&text, "/mnt/Personal", rel);
        }
    }
}
#[test]
fn mockups_carry_truth_banners() {
    let paths = mockups();
    if paths.is_empty() {
        return;
    }
    assert!(paths.len() >= 9, "mockup set shrank unexpectedly");
    for path in paths {
        let text = fs::read_to_string(&path).unwrap();
        contains(
            &text.lines().take(8).collect::<Vec<_>>().join("\n"),
            "Docs truth label",
            &path.display().to_string(),
        );
    }
}
#[test]
fn mockup_claim_sites_are_labeled() {
    for rel in CLAIM_MOCKUPS {
        if let Some(text) = read(rel) {
            contains(&text, "claim label:", rel);
        }
    }
    for path in mockups() {
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !line.to_ascii_lowercase().contains("undetectable")
                || line.contains("claim label")
                || line.trim().starts_with("<!--")
            {
                continue;
            }
            let window = lines[i + 1..(i + 3).min(lines.len())].join("\n");
            contains(
                &window,
                "claim label:",
                &format!("{}:{}", path.display(), i + 1),
            );
        }
    }
}
#[test]
fn stub_register_rows_are_complete() {
    let Some(text) = read("docs/operations/stub-register.md") else {
        return;
    };
    let row = Regex::new(r"^\|\s*(\d{1,3})\s*\|").unwrap();
    let mut rows = BTreeSet::new();
    for line in text.lines() {
        let Some(c) = row.captures(line) else {
            continue;
        };
        let n: usize = c[1].parse().unwrap();
        absent(line, "[truncated]", &format!("row {n}"));
        // Legacy negative lookbehind: escaped Markdown pipe is not a delimiter.
        let separators = line
            .trim()
            .as_bytes()
            .iter()
            .enumerate()
            .filter(|(i, b)| **b == b'|' && (*i == 0 || line.trim().as_bytes()[i - 1] != b'\\'))
            .count();
        assert_eq!(
            separators.checked_sub(1),
            Some(5),
            "row {n} is not five cells"
        );
        assert!(rows.insert(n), "row {n} appears twice");
    }
    let highest = *rows.last().expect("no audit rows");
    assert_eq!(rows, (1..=highest).collect());
}
