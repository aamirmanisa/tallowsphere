mod support;
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs, time::Duration};
use support::{assert_code, bounded, forge, read, root, write, Temp};
const FIELDS: [&str; 7] = [
    "kind",
    "message",
    "retryable",
    "policy_blocked",
    "source_target_id",
    "url",
    "phase",
];
fn envelope(e: &Value, kind: &str, blocked: bool, phase: &str) {
    assert_eq!(
        e.as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(FIELDS)
    );
    assert_eq!(e["kind"], kind);
    assert_eq!(e["policy_blocked"], blocked);
    assert_eq!(e["phase"], phase);
    assert!(e["retryable"].is_boolean());
    assert!(e["message"].as_str().is_some_and(|s| !s.is_empty()));
    for k in ["source_target_id", "url"] {
        assert!(e[k].is_null() || e[k].is_string());
    }
}
#[test]
fn taxonomy_contract() {
    let t = read(&root().join("schemas/tallow/error-taxonomy.v1.json"));
    let s = read(&root().join("schemas/tallow/error-taxonomy.schema.json"));
    assert_eq!(
        t["error_object"]["schema_version"],
        "tallow.error_object.v1"
    );
    assert_eq!(t["error_object"]["required_fields"], json!(FIELDS));
    assert_eq!(s["$defs"]["emittedErrorObject"]["required"], json!(FIELDS));
    let kinds = t["error_kinds"].as_array().unwrap();
    for k in ["auth", "robots_policy", "body_too_large"] {
        assert!(kinds.iter().any(|x| x["kind"] == k));
    }
}
#[test]
fn unsupported_method_emits_canonical_error() {
    let t = Temp::new("taxonomy-plan");
    let plan = t.0.join("plan.json");
    let report = t.0.join("report.json");
    write(
        &plan,
        &json!({"schema_version":"tallow.request_plan.v1","generated_at_utc":"2026-06-22T00:00:00Z","request_count":1,"requests":[{"target_id":"bad_method","method":"DELETE","url":"http://127.0.0.1:9/status","headers":{},"compliance":{"source_authority":"owned_system","purpose":"error taxonomy local test","legal_basis":"legitimate_interest","pii_policy":"no_pii_expected","retention_days":1,"robots_mode":"strict"}}]}),
    );
    assert_code(
        bounded(
            forge()
                .args(["request-runner", "--plan"])
                .arg(plan)
                .arg("--report-path")
                .arg(&report)
                .args(["--dry-run", "--network-scope", "local"]),
            Duration::from_secs(30),
        ),
        2,
    );
    let data = read(&report);
    let e = &data["requests"][0]["error"];
    envelope(e, "validation", false, "request_policy");
    assert_eq!(e["source_target_id"], "bad_method");
    assert_eq!(e["url"], "http://127.0.0.1:9/status");
}
#[test]
fn extraction_violation_emits_canonical_envelope() {
    let t = Temp::new("taxonomy-extraction");
    let rows = t.0.join("rows.jsonl");
    let quarantine = t.0.join("quarantine.jsonl");
    let report = t.0.join("report.json");
    fs::write(&rows,format!("{}\n",json!({"row_id":"row-1","fields":{"price":{"value":["wrong"],"type":"money","required":false}}}))).unwrap();
    fs::write(&quarantine, "").unwrap();
    assert_code(
        bounded(
            forge()
                .args([
                    "validate-extraction-rows",
                    "--schema",
                    "schemas/tallow/examples/product-listing.extraction.schema.json",
                    "--rows",
                ])
                .arg(rows)
                .arg("--quarantine-path")
                .arg(quarantine)
                .arg("--report-path")
                .arg(&report),
            Duration::from_secs(30),
        ),
        1,
    );
    let r = read(&report);
    let v = r["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["code"] == "field_value_type")
        .unwrap();
    assert_eq!(r["error_counts"]["field_value_type"], 1);
    envelope(&v["error"], "extraction", false, "extraction_validation");
    assert_eq!(v["error"]["source_target_id"], "row-1");
}
