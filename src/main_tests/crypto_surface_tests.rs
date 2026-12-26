// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    fn corpora(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(p, s)| ((*p).to_string(), (*s).to_string()))
            .collect()
    }

    // Synthetic fixture: one decl covered by qualified dispatch evidence, one
    // by bare evidence + a literal body is NOT (mock body needs annotation),
    // one annotated @unimplemented, one offender with no evidence at all.
    #[test]
    fn mock_guard_classifies_dispatch_annotation_and_flags_offenders() {
        let tl = r#"
// tallow.crypto — test fixture
struct KeyPair {}

impl KeyPair {
    fn generate() -> KeyPair {
        panic("crypto.tl is dispatch-only; this body must never execute")
    }

    fn sign(self) -> Bytes {
        panic("crypto.tl is dispatch-only; this body must never execute")
    }
}

// @unimplemented: no dispatch under this name — experimental impl is dispatched
// as `bbs_issue_experimental` (fixture rationale).
fn bbs_issue(attributes: []String) -> BbsCredential {
    panic("crypto.tl is dispatch-only; this body must never execute")
}

fn frost_dkg(threshold: i64) -> []FrostKeyPackage {
    panic("crypto.tl is dispatch-only; this body must never execute")
}
"#;
        let corpus = corpora(&[(
            "src/interp.rs",
            r#"
            "KeyPair.generate" => Some(x),
            "sign" => Some(generic_fallback),
            "#,
        )]);
        let report = build_crypto_surface_report(tl, &corpus);
        assert_eq!(report["decls_total"], 4, "report: {report}");
        assert_eq!(report["offender_count"], 1, "report: {report}");
        let off = &report["offenders"][0];
        assert_eq!(off["decl"], "frost_dkg");
        assert!(
            off["reason"]
                .as_str()
                .unwrap()
                .contains("no dispatch evidence"),
            "reason: {off}"
        );
        // The annotated declaration is covered without dispatch evidence.
        assert_eq!(report["annotated_only"], 1, "report: {report}");
        // `KeyPair.sign` is covered via bare evidence only → labeled bare.
        assert_eq!(report["bare_evidence"], 1, "report: {report}");
    }

    #[test]
    fn mock_guard_body_shape_flags_single_literals() {
        let tl = r#"
fn a() -> bool {
    true
}
fn b() -> String {
    ""
}
fn c() -> Map {
    {}
}
fn d() -> Bytes {
    Bytes{}
}
fn e() -> u64 {
    0
}
fn f() -> String {
    data
}
fn g() -> bool {
    panic("crypto.tl is dispatch-only; this body must never execute")
}
fn h() -> i32 {
    let x = 1
    x + 1
}
fn i() {}
"#;
        let decls = parse_tl_crypto_decls(tl);
        let shapes: Vec<(&str, &str)> = decls
            .iter()
            .map(|d| (d.name.as_str(), d.body_shape.as_str()))
            .collect();
        assert_eq!(
            shapes,
            vec![
                ("a", "literal_mock"),
                ("b", "literal_mock"),
                ("c", "literal_mock"),
                ("d", "literal_mock"),
                ("e", "literal_mock"),
                ("f", "literal_mock"),
                ("g", "panic_stub"),
                ("h", "code"),
                ("i", "empty"),
            ]
        );
    }

    #[test]
    fn mock_guard_annotation_requires_rationale() {
        let tl = r#"
// @mock:
fn a() -> bool {
    panic("x")
}
// @unimplemented: short
fn b() -> bool {
    panic("x")
}
// @unimplemented: no dispatch under this name — experimental impl ships as `x_experimental` (fixture)
fn c() -> bool {
    panic("x")
}
"#;
        let report = build_crypto_surface_report(tl, &corpora(&[]));
        assert_eq!(report["decls_total"], 3, "report: {report}");
        assert_eq!(report["offender_count"], 2, "report: {report}");
        let reasons: Vec<String> = report["offenders"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["reason"].as_str().unwrap().to_string())
            .collect();
        assert!(
            reasons.iter().all(|r| r.contains("carries no rationale")),
            "reasons: {reasons:?}"
        );
        assert_eq!(report["annotated_only"], 1, "report: {report}");
    }

    // [measured] Live pin: the repo's real stdlib/crypto.tl must be fully
    // covered against the real dispatch corpora — this is the regression guard
    // for both the D5-L2 disposal and the E-1-02 neutralization.
    #[test]
    fn mock_guard_repo_crypto_surface_is_covered() {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let tl = std::fs::read_to_string(manifest.join("stdlib/crypto.tl"))
            .expect("stdlib/crypto.tl readable");
        let interp_src = std::fs::read_to_string(manifest.join("src/interp.rs"))
            .expect("src/interp.rs readable");
        let crypto_src = std::fs::read_to_string(manifest.join("src/stdlib/crypto.rs"))
            .expect("src/stdlib/crypto.rs readable");
        let corpus = corpora(&[
            ("src/interp.rs", interp_src.as_str()),
            ("src/stdlib/crypto.rs", crypto_src.as_str()),
        ]);
        let report = build_crypto_surface_report(&tl, &corpus);
        assert_eq!(
            report["offender_count"], 0,
            "crypto-surface offenders: {}",
            report["offenders"]
        );
        assert!(
            report["decls_total"].as_u64().unwrap() >= 132,
            "decls_total: {}",
            report["decls_total"]
        );
        // Every shipped declaration now has dispatch evidence. Exercise the
        // annotation path against the same corpus without requiring a stub
        // in the production library.
        assert_eq!(report["annotated_only"], 0, "report: {report}");
        let mut probe = tl.clone();
        probe.push_str(r#"
// @unimplemented: test-only declaration intentionally absent from both dispatch corpora
fn crypto_guard_annotation_probe() -> bool {
    panic("crypto.tl is dispatch-only; this body must never execute")
}
"#);
        let checked = build_crypto_surface_report(&probe, &corpus);
        assert_eq!(checked["annotated_only"], 1, "annotation path must be live");
        assert_eq!(checked["offender_count"], 0, "probe: {checked}");
        assert_eq!(
            checked["decls_total"].as_u64().unwrap(),
            report["decls_total"].as_u64().unwrap() + 1
        );
        for row in report["decls"].as_array().unwrap() {
            assert!(row["dispatch"].is_object(), "missing dispatch: {row}");
            if row["body_shape"] == "literal_mock" {
                assert_eq!(
                    row["status"], "covered",
                    "literal mock body must carry an annotation: {row}"
                );
            }
        }
    }
