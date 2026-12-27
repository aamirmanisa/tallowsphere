//! Phase 5 local/mock extraction row validator. No network or secret access.
use crate::{observability, Res};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

const NULL_REASONS: &[&str] = &[
    "missing",
    "not_applicable",
    "blocked",
    "parse_failed",
    "policy_redacted",
    "unknown",
];
const SELECTOR_KINDS: &[&str] = &[
    "css",
    "xpath",
    "json_path",
    "regex",
    "meta",
    "ld_json",
    "literal",
];
const FIELD_TYPES: &[&str] = &[
    "string", "number", "integer", "boolean", "url", "email", "phone", "date", "datetime", "money",
    "array", "object",
];
const TOP: &[&str] = &[
    "entity",
    "extracted_at_utc",
    "extraction_schema_id",
    "extraction_schema_version",
    "fields",
    "mode",
    "non_claims",
    "quality",
    "row_confidence",
    "row_id",
    "row_index",
    "run_id",
    "schema_version",
    "source_url",
    "status",
    "target_id",
];
const CELL: &[&str] = &[
    "confidence",
    "degraded",
    "null_reason",
    "required",
    "selector",
    "selector_kind",
    "source_evidence",
    "type",
    "value",
];

fn string(v: &Value, default: &str) -> String {
    v.as_str().map(str::to_owned).unwrap_or_else(|| {
        if v.is_null() {
            default.into()
        } else {
            v.to_string()
        }
    })
}
fn enum_value(v: &Value, allowed: &[&str]) -> bool {
    v.as_str().is_some_and(|s| allowed.contains(&s))
}
fn num(v: &Value) -> Option<f64> {
    v.as_f64().filter(|n| n.is_finite())
}
fn unit(v: &Value) -> Option<f64> {
    num(v).filter(|n| (0. ..=1.).contains(n))
}
fn load_json(path: &Path) -> Res<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn load_jsonl(path: &Path) -> Res<Vec<Value>> {
    let mut rows = Vec::new();
    for (i, line) in fs::read_to_string(path)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        rows.push(match serde_json::from_str::<Value>(line) {
            Ok(v) if v.is_object() => v,
            Ok(_) => json!({"__parse_error__":"JSONL entry must be an object","__line__":i+1}),
            Err(e) => json!({"__parse_error__":e.to_string(),"__line__":i+1}),
        });
    }
    Ok(rows)
}
fn type_matches(kind: &str, v: &Value) -> bool {
    if v.is_null() {
        return true;
    }
    match kind {
        "string" | "email" | "phone" | "date" | "datetime" => v.is_string(),
        "url" => v
            .as_str()
            .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://")),
        "number" => num(v).is_some(),
        "integer" => v.is_i64() || v.is_u64(),
        "boolean" => v.is_boolean(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "money" => {
            num(v).is_some()
                || v.as_str().is_some_and(|s| {
                    s.replace(['$', ','], "")
                        .trim()
                        .parse::<f64>()
                        .is_ok_and(f64::is_finite)
                })
                || v.as_object()
                    .is_some_and(|o| o.contains_key("amount") || o.contains_key("cents"))
        }
        _ => false,
    }
}
fn summarize(values: &[f64]) -> Value {
    if values.is_empty() {
        json!({"min":null,"max":null,"mean":null})
    } else {
        json!({"min":values.iter().copied().reduce(f64::min),"max":values.iter().copied().reduce(f64::max),"mean":values.iter().sum::<f64>()/values.len() as f64})
    }
}
#[derive(Default)]
struct State {
    violations: Vec<Value>,
    counts: BTreeMap<String, usize>,
    null_counts: BTreeMap<String, usize>,
    confidence: Vec<f64>,
    selector_health: Vec<f64>,
    hard: usize,
}
impl State {
    fn add(&mut self, code: &str, id: &str, message: &str, hard: bool, field: Option<&str>) {
        *self.counts.entry(code.into()).or_default() += 1;
        self.hard += usize::from(hard);
        let kind = if ["field_", "quality_", "row_", "quarantine_", "jsonl_"]
            .iter()
            .any(|p| code.starts_with(p))
        {
            "extraction"
        } else {
            "validation"
        };
        let mut v = json!({"code":code,"row_id":id,"message":message,"hard":hard,
            "error":{"kind":kind,"message":message,"retryable":false,"policy_blocked":false,"source_target_id":id,"url":null,"phase":"extraction_validation"}});
        if let Some(name) = field {
            v["field"] = json!(name);
        }
        self.violations.push(v);
    }
}
fn schema_fields(schema: &Value) -> Res<Vec<(&str, &Value)>> {
    if schema["schema_version"] != "tallow.extraction_schema.v1"
        || schema["schema_id"].as_str().is_none_or(str::is_empty)
        || schema["entity"].as_str().is_none_or(str::is_empty)
    {
        return Err("invalid extraction schema identity".into());
    }
    let mut fields = Vec::new();
    let mut seen = BTreeSet::new();
    for spec in schema["fields"]
        .as_array()
        .ok_or("schema fields must be an array")?
    {
        let name = spec["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("invalid field name")?;
        if !seen.insert(name)
            || !enum_value(&spec["type"], FIELD_TYPES)
            || !spec["required"].is_boolean()
        {
            return Err(format!("invalid or duplicate extraction field {name}").into());
        }
        if !spec["min_confidence"].is_null() && unit(&spec["min_confidence"]).is_none() {
            return Err("invalid field minimum confidence".into());
        }
        fields.push((name, spec));
    }
    if fields.is_empty() {
        return Err("extraction schema has no fields".into());
    }
    let q = &schema["quality"];
    if !q["min_row_confidence"].is_null() && unit(&q["min_row_confidence"]).is_none() {
        return Err("invalid minimum row confidence".into());
    }
    if !q["max_null_required_fields"].is_null() && q["max_null_required_fields"].as_u64().is_none()
    {
        return Err("invalid maximum required null fields".into());
    }
    Ok(fields)
}
fn validate_row(
    row: &Value,
    idx: usize,
    schema: &Value,
    specs: &[(&str, &Value)],
    quarantine: &BTreeSet<String>,
    s: &mut State,
) -> (bool, bool) {
    let id = string(&row["row_id"], &format!("row[{idx}]"));
    let before = s.hard;
    macro_rules! hard {
        ($code:expr,$msg:expr) => {
            s.add($code, &id, $msg, true, None)
        };
    }
    if !row["__parse_error__"].is_null() {
        hard!(
            "jsonl_parse_error",
            &string(&row["__parse_error__"], "parse error")
        );
        return (false, false);
    }
    for key in TOP {
        if !row.as_object().is_some_and(|o| o.contains_key(*key)) {
            hard!(
                &format!("row_{key}_missing"),
                &format!("missing required row key {key}")
            );
        }
    }
    if row["schema_version"] != "tallow.extraction_row.v1" {
        hard!(
            "row_schema_version",
            "schema_version must be tallow.extraction_row.v1"
        );
    }
    for (key, schema_key) in [
        ("extraction_schema_id", "schema_id"),
        ("extraction_schema_version", "schema_version"),
        ("entity", "entity"),
    ] {
        if row[key] != schema[schema_key] {
            hard!(
                &format!("row_{key}"),
                &format!("{key} must match extraction schema")
            );
        }
    }
    if row["mode"] != "local_mock" {
        hard!(
            "row_mode_not_local_mock",
            "Phase 5 validator only accepts mode=local_mock"
        );
    }
    if !enum_value(&row["status"], &["accepted", "quarantined"]) {
        hard!("row_status", "status must be accepted or quarantined");
    }
    if let Some(c) = unit(&row["row_confidence"]) {
        s.confidence.push(c);
    } else {
        hard!(
            "row_confidence_invalid",
            "row_confidence must be a number in [0,1]"
        );
    }
    if !row["non_claims"].is_object() {
        hard!("row_non_claims_missing", "non_claims object is required");
    } else {
        for key in ["live_scraping", "external_dataset", "production_ready"] {
            if row["non_claims"][key] != false {
                hard!(
                    &format!("row_non_claim_{key}"),
                    &format!("non_claims.{key} must be false")
                );
            }
        }
    }
    let fields = &row["fields"];
    if let Some(map) = fields.as_object() {
        for name in map.keys() {
            if !specs.iter().any(|(n, _)| n == name) {
                s.add(
                    "field_unknown",
                    &id,
                    &format!("field {name} is not declared in extraction schema"),
                    true,
                    Some(name),
                );
            }
        }
    } else {
        hard!("row_fields_type", "fields must be an object");
    }
    let mut required_null = 0u64;
    for (name, spec) in specs {
        let name = *name;
        let cell = &fields[name];
        let kind = spec["type"].as_str().unwrap_or("");
        let required = spec["required"] == true;
        macro_rules! field {
            ($code:expr,$msg:expr,$hard:expr) => {
                s.add(
                    $code,
                    &id,
                    &format!("field {name} {}", $msg),
                    $hard,
                    Some(name),
                )
            };
        }
        let Some(map) = cell.as_object() else {
            field!("field_cell_missing", "cell is missing", true);
            required_null += u64::from(required);
            continue;
        };
        for key in CELL {
            if !map.contains_key(*key) {
                field!(
                    &format!("field_{key}_missing"),
                    format!("missing {key}"),
                    true
                );
            }
        }
        if cell["type"] != spec["type"] {
            field!("field_type_mismatch", format!("type must be {kind}"), true);
        }
        if cell["required"] != spec["required"] {
            field!("field_required_mismatch", "required flag mismatch", true);
        }
        let value = &cell["value"];
        let null = &cell["null_reason"];
        let confidence = unit(&cell["confidence"]);
        if confidence.is_none() {
            field!(
                if map.contains_key("confidence") {
                    "field_confidence_invalid"
                } else {
                    "field_confidence_missing"
                },
                "confidence must be a number in [0,1]",
                true
            );
        }
        if !null.is_null() && !enum_value(null, NULL_REASONS) {
            field!(
                "field_null_reason_invalid",
                "null_reason is not allowed",
                true
            );
        }
        if value.is_null() {
            if null.is_null() {
                field!(
                    "field_null_reason_missing",
                    "null value needs a null_reason",
                    true
                );
            } else {
                *s.null_counts.entry(string(null, "null")).or_default() += 1;
            }
            if required {
                required_null += 1;
                s.add(
                    "required_field_null",
                    &id,
                    &format!("required field {name} is null"),
                    false,
                    Some(name),
                );
            }
        } else {
            if !null.is_null() {
                field!(
                    "field_null_reason_on_value",
                    "has value and null_reason",
                    true
                );
            }
            if !type_matches(kind, value) {
                field!(
                    "field_value_type",
                    format!("value does not match {kind}"),
                    true
                );
            }
            if let (Some(c), Some(min)) = (confidence, num(&spec["min_confidence"])) {
                if c < min {
                    field!(
                        "field_confidence_below_min",
                        "confidence below min_confidence",
                        false
                    );
                }
            }
        }
        if !cell["selector_kind"].is_null() && !enum_value(&cell["selector_kind"], SELECTOR_KINDS) {
            field!("field_selector_kind", "selector_kind is invalid", true);
        }
        if !cell["degraded"].is_boolean() {
            field!("field_degraded_type", "degraded must be boolean", true);
        }
    }
    let q = &row["quality"];
    if !q.is_object() {
        hard!("row_quality_missing", "quality object is required");
    }
    if q["required_null_count"].as_u64() != Some(required_null) {
        hard!(
            "quality_required_null_count",
            "quality.required_null_count must match required null count"
        );
    }
    if let Some(c) = unit(&q["selector_health"]) {
        s.selector_health.push(c);
    } else {
        hard!(
            "quality_selector_health",
            "quality.selector_health must be in [0,1]"
        );
    }
    if !q["drift_detected"].is_boolean() {
        hard!(
            "quality_drift_detected",
            "quality.drift_detected must be boolean"
        );
    }
    let empty = Vec::new();
    let reasons = if let Some(a) = q["quarantine_reasons"].as_array() {
        a
    } else {
        hard!(
            "quality_quarantine_reasons",
            "quality.quarantine_reasons must be an array"
        );
        &empty
    };
    let sq = &schema["quality"];
    let low = unit(&row["row_confidence"])
        .is_some_and(|c| c < num(&sq["min_row_confidence"]).unwrap_or(0.));
    let too_many = required_null > sq["max_null_required_fields"].as_u64().unwrap_or(0);
    if too_many
        && !reasons.iter().any(|r| {
            r.as_str()
                .is_some_and(|s| s.starts_with("required_field_null"))
        })
    {
        hard!(
            "quality_missing_required_null_reason",
            "quarantined required-null row needs required_field_null reason"
        );
    }
    if low {
        s.add(
            "row_confidence_below_min",
            &id,
            "row confidence below schema minimum",
            false,
            None,
        );
        if !reasons.iter().any(|r| r == "row_confidence_below_min") {
            hard!(
                "quality_missing_confidence_reason",
                "low-confidence row needs row_confidence_below_min reason"
            );
        }
    }
    if (too_many || low) && row["status"] != "quarantined" {
        hard!("row_status_should_quarantine", "row should be quarantined");
    }
    if !(too_many || low) && row["status"] != "accepted" {
        hard!("row_status_should_accept", "row should be accepted");
    }
    if row["status"] == "quarantined" && !quarantine.contains(&id) {
        hard!(
            "quarantine_row_missing",
            "quarantined row missing from quarantine file"
        );
    }
    if row["status"] == "accepted" && quarantine.contains(&id) {
        hard!(
            "quarantine_accepted_row_present",
            "accepted row must not appear in quarantine file"
        );
    }
    let valid = s.hard == before;
    (
        row["status"] == "accepted" && valid,
        row["status"] == "quarantined" && valid,
    )
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut schema, mut rows, mut quarantine, mut report, mut fail) =
        (None, None, None, None, false);
    let mut row_schema = PathBuf::from("schemas/tallow/extraction-row.schema.json");
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--schema" => schema = Some(PathBuf::from(it.next().ok_or("missing schema path")?)),
            "--row-schema" => row_schema = it.next().ok_or("missing row schema path")?.into(),
            "--rows" => rows = Some(PathBuf::from(it.next().ok_or("missing rows path")?)),
            "--quarantine-path" => {
                quarantine = Some(PathBuf::from(it.next().ok_or("missing quarantine path")?))
            }
            "--report-path" => {
                report = Some(PathBuf::from(it.next().ok_or("missing report path")?))
            }
            "--fail-on-invalid" => fail = true,
            "--help" => {
                println!("cargo forge validate-extraction-rows --schema PATH --rows PATH --quarantine-path PATH --report-path PATH [--row-schema PATH --fail-on-invalid]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    let schema_path = schema.ok_or("missing --schema")?;
    let rows_path = rows.ok_or("missing --rows")?;
    let quarantine_path = quarantine.ok_or("missing --quarantine-path")?;
    let report_path = report.ok_or("missing --report-path")?;
    // Refuse output aliases of inputs.
    let out = observability::absolute(&report_path);
    for input in [&schema_path, &row_schema, &rows_path, &quarantine_path] {
        if observability::absolute(input) == out {
            return Err("report path overlaps input".into());
        }
    }
    let schema = load_json(&schema_path)?;
    let specs = schema_fields(&schema)?;
    let rs = load_json(&row_schema)?;
    let mut s = State::default();
    if rs["properties"]["schema_version"]["const"] != "tallow.extraction_row.v1" {
        s.add(
            "row_schema_contract_invalid",
            "__schema__",
            "row schema does not define tallow.extraction_row.v1",
            true,
            None,
        );
    }
    let rows = load_jsonl(&rows_path)?;
    let qs = load_jsonl(&quarantine_path)?;
    let qids: BTreeSet<_> = qs
        .iter()
        .filter_map(|q| {
            q["row_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
        })
        .collect();
    let (mut valid, mut quarantined) = (0usize, 0usize);
    for (i, row) in rows.iter().enumerate() {
        let (v, q) = validate_row(row, i, &schema, &specs, &qids, &mut s);
        valid += usize::from(v);
        quarantined += usize::from(q);
    }
    for q in &qs {
        if !q["__parse_error__"].is_null() {
            s.add(
                "quarantine_jsonl_parse_error",
                &format!("quarantine[{}]", q["__line__"]),
                &string(&q["__parse_error__"], "parse error"),
                true,
                None,
            );
        } else if q["status"] != "quarantined" {
            s.add(
                "quarantine_status",
                &string(&q["row_id"], "unknown"),
                "quarantine file may contain only quarantined rows",
                true,
                None,
            );
        }
    }
    let passed = s.hard == 0
        && !(fail
            && (quarantined > 0
                || s.counts.contains_key("required_field_null")
                || s.counts.contains_key("row_confidence_below_min")));
    let data = json!({"schema_version":"tallow.extraction_row_validation_report.v1","generated_at_utc":observability::now()?,
        "passed":passed,"rows_total":rows.len(),"rows_valid":valid,"rows_quarantined":quarantined,"hard_error_count":s.hard,
        "error_counts":s.counts,"null_reason_counts":s.null_counts,"confidence_summary":summarize(&s.confidence),"selector_health_summary":summarize(&s.selector_health),
        "drift_summary":{"rows_with_drift":rows.iter().filter(|r|r["quality"]["drift_detected"]==true).count()},
        "checked_paths":{"schema":observability::display(&schema_path),"row_schema":observability::display(&row_schema),"rows":observability::display(&rows_path),"quarantine":observability::display(&quarantine_path)},
        "non_claims":{"live_scraping":false,"external_dataset":false,"production_ready":false},"violations":s.violations});
    observability::write(&report_path, &(serde_json::to_string_pretty(&data)? + "\n"))?;
    println!("extraction row validation {}: rows={} valid={valid} quarantined={quarantined} hard_errors={}",if passed{"passed"}else{"failed"},rows.len(),s.hard);
    if !passed {
        for (code, count) in s.counts.iter().take(20) {
            println!("- {code}: {count}");
        }
    }
    Ok(if passed { 0 } else { 1 })
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("extraction row validation failed: {e}");
            2
        }
    }
}
