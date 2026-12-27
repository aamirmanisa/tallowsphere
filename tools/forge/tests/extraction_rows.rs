use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
const SCHEMA: &str = "schemas/tallow/examples/product-listing.extraction.schema.json";
const ROW_SCHEMA: &str = "schemas/tallow/extraction-row.schema.json";
const REPORT_SCHEMA: &str = "schemas/tallow/extraction-row-validation-report.schema.json";
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::getrandom(&mut n).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-extraction-{:032x}", u128::from_ne_bytes(n)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
fn base() -> Value {
    json!({"schema_version":"tallow.extraction_row.v1","row_id":"phase5-local-mock-valid-0","run_id":"phase5-local-mock-proof","target_id":"local-mock-product","source_url":"https://mock.local/products/granola","extraction_schema_id":"example.product_listing.v1","extraction_schema_version":"tallow.extraction_schema.v1","entity":"product_listing","row_index":0,"extracted_at_utc":"2026-06-13T00:00:00Z","mode":"local_mock","status":"accepted","row_confidence":0.95,
        "fields":{
            "name":{"value":"Local Mock Granola","type":"string","required":true,"confidence":0.95,"null_reason":null,"selector_kind":"ld_json","selector":"schema.org/Product.name","degraded":false,"source_evidence":"method:json_ld"},
            "price":{"value":{"amount":4.99,"currency":"USD","cents":499},"type":"money","required":false,"confidence":0.95,"null_reason":null,"selector_kind":"ld_json","selector":"schema.org/Product.offers.price","degraded":false,"source_evidence":"method:json_ld"},
            "url":{"value":"https://mock.local/products/granola","type":"url","required":false,"confidence":0.95,"null_reason":null,"selector_kind":"literal","selector":"source_url","degraded":false,"source_evidence":"source_url"}
        },"quality":{"required_null_count":0,"selector_health":1.0,"drift_detected":false,"quarantine_reasons":[]},"non_claims":{"live_scraping":false,"external_dataset":false,"production_ready":false}})
}
fn invoke(rows: &str, quarantine: &str, fail: bool) -> (i32, Value) {
    let tmp = Temp::new();
    let r = tmp.0.join("rows.jsonl");
    let q = tmp.0.join("quarantine.jsonl");
    let report = tmp.0.join("report.json");
    fs::write(&r, rows).unwrap();
    fs::write(&q, quarantine).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    cmd.current_dir(root())
        .args([
            "validate-extraction-rows",
            "--schema",
            SCHEMA,
            "--row-schema",
            ROW_SCHEMA,
            "--rows",
        ])
        .arg(r)
        .arg("--quarantine-path")
        .arg(q)
        .arg("--report-path")
        .arg(&report);
    if fail {
        cmd.arg("--fail-on-invalid");
    }
    let output = cmd.output().unwrap();
    assert!(report.is_file(), "{:?}", output);
    (output.status.code().unwrap(), read(&report))
}
#[test]
fn row_contracts_are_indexed() {
    for p in [ROW_SCHEMA, REPORT_SCHEMA] {
        assert_eq!(
            read(&root().join(p))["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }
    let row = read(&root().join(ROW_SCHEMA));
    assert_eq!(
        row["properties"]["schema_version"]["const"],
        "tallow.extraction_row.v1"
    );
    assert!(row["required"]
        .as_array()
        .unwrap()
        .contains(&json!("fields")));
    assert!(row["required"]
        .as_array()
        .unwrap()
        .contains(&json!("quality")));
    assert_eq!(
        read(&root().join(REPORT_SCHEMA))["properties"]["schema_version"]["const"],
        "tallow.extraction_row_validation_report.v1"
    );
    let index = read(&root().join("schemas/tallow/contract-index.json"));
    for (name, path) in [
        ("extraction_row", ROW_SCHEMA),
        ("extraction_row_validation_report", REPORT_SCHEMA),
    ] {
        assert!(index["contracts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == name && e["path"] == path));
    }
}
#[test]
fn valid_local_mock_rows_pass_and_write_report() {
    let (code, r) = invoke(&base().to_string(), "", true);
    assert_eq!(code, 0);
    assert_eq!(r["passed"], true);
    assert_eq!(r["rows_total"], 1);
    assert_eq!(r["rows_valid"], 1);
    assert_eq!(r["rows_quarantined"], 0);
    assert_eq!(r["non_claims"]["live_scraping"], false);
}
#[test]
fn missing_required_field_is_quarantined_and_fails_when_requested() {
    let mut row = base();
    row["row_id"] = json!("phase5-local-mock-invalid-0");
    row["status"] = json!("quarantined");
    row["row_confidence"] = json!(0.4);
    row["fields"]["name"]["value"] = Value::Null;
    row["fields"]["name"]["confidence"] = json!(0.0);
    row["fields"]["name"]["null_reason"] = json!("missing");
    row["quality"] = json!({"required_null_count":1,"selector_health":0.5,"drift_detected":true,"quarantine_reasons":["required_field_null:name","row_confidence_below_min"]});
    let line = row.to_string();
    let (code, r) = invoke(&line, &line, true);
    assert_eq!(code, 1);
    assert_eq!(r["passed"], false);
    assert_eq!(r["rows_total"], 1);
    assert_eq!(r["rows_quarantined"], 1);
    assert_eq!(r["error_counts"]["required_field_null"], 1);
    let (code, r) = invoke(&line, &line, false);
    assert_eq!(code, 0);
    assert_eq!(r["hard_error_count"], 0);
}
#[test]
fn malformed_row_missing_confidence_fails_closed() {
    let mut row = base();
    row["fields"]["name"]
        .as_object_mut()
        .unwrap()
        .remove("confidence");
    let (code, r) = invoke(&row.to_string(), "", true);
    assert_eq!(code, 1);
    assert_eq!(r["passed"], false);
    assert!(
        r["error_counts"]["field_confidence_missing"]
            .as_u64()
            .unwrap()
            > 0
    );
}
#[test]
fn malformed_jsonl_nonclaims_and_error_envelope_are_fail_closed() {
    let mut row = base();
    row["mode"] = json!("live");
    row["non_claims"]["production_ready"] = json!(true);
    row["fields"]["price"]["value"] = json!(["wrong"]);
    let (code, r) = invoke(&format!("{}\ninvalid-json\n", row), "false\n", false);
    assert_eq!(code, 1);
    for key in [
        "row_mode_not_local_mock",
        "row_non_claim_production_ready",
        "field_value_type",
        "jsonl_parse_error",
        "quarantine_jsonl_parse_error",
    ] {
        assert_eq!(r["error_counts"][key], 1);
    }
    let v = r["violations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["code"] == "field_value_type")
        .unwrap();
    assert_eq!(
        v["error"],
        json!({"kind":"extraction","message":"field price value does not match money","retryable":false,"policy_blocked":false,"source_target_id":"phase5-local-mock-valid-0","url":null,"phase":"extraction_validation"})
    );
}
