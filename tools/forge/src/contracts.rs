//! Phase 2 contract-spine invariants; not a general JSON Schema validator.
use super::{observability, Res};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
const INDEX: &str = "schemas/tallow/contract-index.json";
const TAX: &str = "schemas/tallow/error-taxonomy.v1.json";
const TARGET: &str = "configs/tallow/targets.v2.example.json";
const EXTRACTION: &str = "schemas/tallow/examples/product-listing.extraction.schema.json";
const ROW: &str = "schemas/tallow/extraction-row.schema.json";
const ROW_REPORT: &str = "schemas/tallow/extraction-row-validation-report.schema.json";
const ARTIFACT: &str = "schemas/tallow/artifact-manifest.schema.json";
const COMPLIANCE: &str = "schemas/tallow/compliance-gate-report.schema.json";
const REQUIRED: [&str; 11] = [
    "schemas/tallow/error-taxonomy.schema.json",
    TAX,
    "schemas/tallow/extraction-schema.schema.json",
    ROW,
    ROW_REPORT,
    "schemas/tallow/target-manifest-v2.schema.json",
    ARTIFACT,
    COMPLIANCE,
    INDEX,
    TARGET,
    EXTRACTION,
];
const ERROR_KINDS: [&str; 17] = [
    "none",
    "transport",
    "dns",
    "tls",
    "timeout",
    "http_4xx",
    "auth",
    "rate_limited",
    "http_5xx",
    "robots_policy",
    "browser",
    "extraction",
    "validation",
    "body_too_large",
    "storage",
    "internal",
    "unknown",
];
const ERROR_FIELDS: [&str; 7] = [
    "kind",
    "message",
    "retryable",
    "policy_blocked",
    "source_target_id",
    "url",
    "phase",
];
const TARGET_KEYS: [&str; 13] = [
    "id",
    "url",
    "method",
    "headers",
    "body",
    "graphql",
    "auth_ref",
    "extraction_schema_ref",
    "browser_fallback",
    "artifact_policy",
    "compliance",
    "retry",
    "tags",
];
const LEGAL: [&str; 6] = [
    "source_authority",
    "purpose",
    "legal_basis",
    "pii_policy",
    "retention_days",
    "robots_mode",
];
const POLICY: [&str; 4] = ["allowlist", "denylist", "robots", "rate_limits"];
const NON_CLAIMS: [&str; 5] = [
    "no_live_external_scraping",
    "no_real_secret_material",
    "no_real_vault_configuration",
    "no_destructive_retention_purge",
    "no_production_compliance_readiness",
];
type Violations = Vec<Value>;
fn require(ok: bool, v: &mut Violations, code: &str, path: &str, msg: impl AsRef<str>) {
    if !ok {
        v.push(json!({"code":code,"path":path,"message":msg.as_ref()}));
    }
}
fn load(root: &Path, rel: &str, v: &mut Violations) -> Value {
    let path = root.join(rel);
    match fs::read_to_string(path) {
        Ok(s) => match serde_json::from_str::<Value>(&s) {
            Ok(x) => x,
            Err(e) => {
                require(false, v, "json.invalid", rel, e.to_string());
                Value::Null
            }
        },
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                require(
                    false,
                    v,
                    "file.missing",
                    rel,
                    "Required JSON file is missing",
                );
            } else {
                require(false, v, "json.invalid", rel, e.to_string());
            }
            Value::Null
        }
    }
}
fn obj(x: &Value) -> bool {
    x.is_object()
}
fn string(x: &Value) -> bool {
    x.as_str().is_some_and(|s| !s.is_empty())
}
fn array(x: &Value) -> bool {
    x.as_array().is_some_and(|a| !a.is_empty())
}
fn vals(x: &Value) -> &[Value] {
    x.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn enum_ok(x: &Value, allowed: &[&str]) -> bool {
    x.as_str().is_some_and(|s| allowed.contains(&s))
}
fn keys(x: &Value) -> BTreeSet<&str> {
    x.as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default()
}
fn strings(x: &Value) -> BTreeSet<&str> {
    vals(x).iter().filter_map(Value::as_str).collect()
}
fn missing(expected: &[&str], found: BTreeSet<&str>) -> String {
    expected
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .difference(&found)
        .copied()
        .collect::<Vec<_>>()
        .join(", ")
}
fn unique<'a>(x: &'a Value, names: &mut BTreeSet<&'a str>) -> bool {
    x.as_str().is_none_or(|s| names.insert(s))
}
fn version(x: &Value, v: &mut Violations, code: &str, p: &str, expected: &str) {
    require(
        x["schema_version"] == expected,
        v,
        code,
        p,
        format!("schema_version must be {expected}"),
    );
}
fn index(root: &Path, v: &mut Violations) {
    let x = load(root, INDEX, v);
    if !obj(&x) {
        require(
            false,
            v,
            "contract_index.type",
            INDEX,
            "index must be an object",
        );
        return;
    }
    require(
        array(&x["contracts"]),
        v,
        "contract_index.contracts",
        INDEX,
        "contracts must be a non-empty array",
    );
    let mut names = BTreeSet::new();
    for (i, e) in vals(&x["contracts"]).iter().enumerate() {
        let p = format!("{INDEX}:contracts[{i}]");
        require(
            obj(e),
            v,
            "contract_index.entry_type",
            &p,
            "contract entry must be an object",
        );
        if !obj(e) {
            continue;
        }
        require(
            string(&e["name"]),
            v,
            "contract_index.name",
            &p,
            "contract name is required",
        );
        require(
            unique(&e["name"], &mut names),
            v,
            "contract_index.name_unique",
            &p,
            "contract names must be unique",
        );
        require(
            string(&e["path"]),
            v,
            "contract_index.path",
            &p,
            "contract path is required",
        );
        if let Some(rel) = e["path"].as_str() {
            require(
                root.join(rel).exists(),
                v,
                "contract_index.path_exists",
                &p,
                format!("contract path does not exist: {rel}"),
            );
            load(root, rel, v);
        }
    }
}
fn taxonomy(root: &Path, v: &mut Violations) {
    let x = load(root, TAX, v);
    if !obj(&x) {
        require(
            false,
            v,
            "error_taxonomy.type",
            TAX,
            "taxonomy must be an object",
        );
        return;
    }
    version(
        &x,
        v,
        "error_taxonomy.schema_version",
        TAX,
        "tallow.error_taxonomy.v1",
    );
    require(
        array(&x["error_kinds"]),
        v,
        "error_taxonomy.kinds",
        TAX,
        "error_kinds must be a non-empty array",
    );
    let mut seen = BTreeSet::new();
    for (i, e) in vals(&x["error_kinds"]).iter().enumerate() {
        let p = format!("{TAX}:error_kinds[{i}]");
        require(
            obj(e),
            v,
            "error_taxonomy.entry_type",
            &p,
            "entry must be object",
        );
        if !obj(e) {
            continue;
        }
        require(
            string(&e["kind"]),
            v,
            "error_taxonomy.kind",
            &p,
            "kind is required",
        );
        require(
            unique(&e["kind"], &mut seen),
            v,
            "error_taxonomy.kind_unique",
            &p,
            "kind values must be unique",
        );
        for flag in ["retryable", "replayable", "policy_escalation"] {
            require(
                e[flag].is_boolean(),
                v,
                "error_taxonomy.flag",
                &format!("{p}.{flag}"),
                format!("{flag} must be boolean"),
            );
        }
    }
    let miss = missing(&ERROR_KINDS, seen);
    require(
        miss.is_empty(),
        v,
        "error_taxonomy.required_kinds",
        TAX,
        format!("missing required kinds: {miss}"),
    );
    let e = &x["error_object"];
    require(
        obj(e),
        v,
        "error_taxonomy.error_object",
        TAX,
        "error_object contract is required",
    );
    if obj(e) {
        version(
            e,
            v,
            "error_taxonomy.error_object.schema_version",
            &format!("{TAX}:error_object"),
            "tallow.error_object.v1",
        );
        require(
            e["required_fields"] == json!(ERROR_FIELDS),
            v,
            "error_taxonomy.error_object.required_fields",
            &format!("{TAX}:error_object.required_fields"),
            format!("required_fields must be {:?}", ERROR_FIELDS),
        );
    }
}
fn target(x: &Value, p: &str, v: &mut Violations) {
    require(
        obj(x),
        v,
        "target_manifest.type",
        p,
        "manifest must be an object",
    );
    if !obj(x) {
        return;
    }
    version(
        x,
        v,
        "target_manifest.schema_version",
        p,
        "tallow.target_manifest.v2",
    );
    require(
        string(&x["manifest_id"]),
        v,
        "target_manifest.manifest_id",
        p,
        "manifest_id is required",
    );
    require(
        array(&x["targets"]),
        v,
        "target_manifest.targets",
        p,
        "targets must be a non-empty array",
    );
    let mut ids = BTreeSet::new();
    for (i, t) in vals(&x["targets"]).iter().enumerate() {
        let base = format!("{p}:targets[{i}]");
        require(
            obj(t),
            v,
            "target_manifest.target_type",
            &base,
            "target must be object",
        );
        if !obj(t) {
            continue;
        }
        let extra = keys(t)
            .into_iter()
            .filter(|k| !TARGET_KEYS.contains(k))
            .collect::<Vec<_>>()
            .join(", ");
        require(
            extra.is_empty(),
            v,
            "target_manifest.target_keys",
            &base,
            format!("target has keys outside v2 contract: {extra}"),
        );
        require(
            string(&t["id"]),
            v,
            "target_manifest.target_id",
            &base,
            "target id is required",
        );
        require(
            unique(&t["id"], &mut ids),
            v,
            "target_manifest.target_id_unique",
            &base,
            "target ids must be unique",
        );
        require(
            t["url"]
                .as_str()
                .is_some_and(|s| s.starts_with("http://") || s.starts_with("https://")),
            v,
            "target_manifest.url",
            &base,
            "target url must be HTTP(S)",
        );
        require(
            enum_ok(
                &t["method"],
                &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
            ),
            v,
            "target_manifest.method",
            &base,
            "target method is invalid",
        );
        let c = &t["compliance"];
        require(
            obj(c),
            v,
            "target_manifest.compliance",
            &base,
            "target compliance object is required",
        );
        if obj(c) {
            let m = missing(&LEGAL, keys(c));
            require(
                m.is_empty(),
                v,
                "target_manifest.compliance_key",
                &format!("{base}.compliance"),
                format!("missing compliance keys: {m}"),
            );
        }
    }
    let policy = &x["policy"];
    require(
        obj(policy),
        v,
        "target_manifest.policy",
        p,
        "policy is required",
    );
    if obj(policy) {
        let m = missing(&POLICY, keys(policy));
        require(
            m.is_empty(),
            v,
            "target_manifest.policy_key",
            &format!("{p}:policy"),
            format!("missing policy keys: {m}"),
        );
    }
}
fn extraction(root: &Path, v: &mut Violations) {
    let x = load(root, EXTRACTION, v);
    if !obj(&x) {
        require(
            false,
            v,
            "extraction.type",
            EXTRACTION,
            "schema must be an object",
        );
        return;
    }
    version(
        &x,
        v,
        "extraction.schema_version",
        EXTRACTION,
        "tallow.extraction_schema.v1",
    );
    require(
        array(&x["fields"]),
        v,
        "extraction.fields",
        EXTRACTION,
        "fields must be a non-empty array",
    );
    let mut names = BTreeSet::new();
    for (i, e) in vals(&x["fields"]).iter().enumerate() {
        let p = format!("{EXTRACTION}:fields[{i}]");
        require(
            obj(e),
            v,
            "extraction.field_type",
            &p,
            "field must be object",
        );
        if !obj(e) {
            continue;
        }
        require(
            string(&e["name"]),
            v,
            "extraction.field_name",
            &p,
            "field name is required",
        );
        require(
            unique(&e["name"], &mut names),
            v,
            "extraction.field_name_unique",
            &p,
            "field names must be unique",
        );
        require(
            string(&e["type"]),
            v,
            "extraction.field_type_value",
            &p,
            "field type is required",
        );
        require(
            e["required"].is_boolean(),
            v,
            "extraction.required",
            &p,
            "field required must be boolean",
        );
        require(
            array(&e["selectors"]),
            v,
            "extraction.selectors",
            &p,
            "field selectors must be non-empty",
        );
    }
}
fn required(x: &Value, v: &mut Violations, code: &str, p: &str, expected: &[&str], prefix: &str) {
    let m = missing(expected, strings(&x["required"]));
    require(m.is_empty(), v, code, p, format!("{prefix}: {m}"));
}
fn schemas(root: &Path, v: &mut Violations) {
    let row = load(root, ROW, v);
    require(
        row["properties"]["schema_version"]["const"] == "tallow.extraction_row.v1",
        v,
        "extraction_row.schema_version",
        ROW,
        "row schema must define schema_version const tallow.extraction_row.v1",
    );
    required(
        &row,
        v,
        "extraction_row.required",
        ROW,
        &[
            "schema_version",
            "row_id",
            "run_id",
            "target_id",
            "source_url",
            "extraction_schema_id",
            "fields",
            "quality",
            "non_claims",
        ],
        "missing required row keys",
    );
    required(
        &row["$defs"]["field_cell"],
        v,
        "extraction_row.field_cell_required",
        &format!("{ROW}:$defs.field_cell"),
        &[
            "value",
            "type",
            "required",
            "confidence",
            "null_reason",
            "selector_kind",
            "selector",
            "degraded",
            "source_evidence",
        ],
        "missing required field-cell keys",
    );
    let r = load(root, ROW_REPORT, v);
    require(
        r["properties"]["schema_version"]["const"] == "tallow.extraction_row_validation_report.v1",
        v,
        "extraction_row_report.schema_version",
        ROW_REPORT,
        "report schema must define schema_version const tallow.extraction_row_validation_report.v1",
    );
    required(
        &r,
        v,
        "extraction_row_report.required",
        ROW_REPORT,
        &[
            "schema_version",
            "passed",
            "rows_total",
            "rows_valid",
            "rows_quarantined",
            "error_counts",
            "checked_paths",
            "non_claims",
        ],
        "missing required report keys",
    );
    let a = load(root, ARTIFACT, v);
    required(
        &a,
        v,
        "artifact_manifest.required",
        ARTIFACT,
        &[
            "schema_version",
            "artifact_id",
            "launch_id",
            "run_id",
            "generated_at_utc",
            "files",
            "redaction",
            "retention",
            "replay",
        ],
        "missing required keys",
    );
    let c = load(root, COMPLIANCE, v);
    require(c["properties"]["schema_version"]["const"]=="tallow.compliance_gate_report.v1",v,"compliance_gate_report.schema_version",COMPLIANCE,"compliance gate report schema must define schema_version const tallow.compliance_gate_report.v1");
    required(
        &c,
        v,
        "compliance_gate_report.required",
        COMPLIANCE,
        &[
            "schema_version",
            "generated_at_utc",
            "passed",
            "mode",
            "network_scope",
            "target_manifest",
            "summary",
            "production_gate",
            "legal",
            "gates",
            "violations",
            "warnings",
            "vault",
            "redaction",
            "retention",
            "non_claims",
        ],
        "missing required report keys",
    );
}
fn summary(x: &Value, v: &mut Violations, code: &str, p: &str, list: &[&str]) {
    if obj(x) {
        for k in list {
            require(
                x[k].as_u64().is_some(),
                v,
                code,
                &format!("{p}:summary.{k}"),
                format!("{k} must be a non-negative integer"),
            );
        }
    }
}
fn compliance(x: &Value, p: &str, v: &mut Violations) {
    let prefix = "compliance_gate_report";
    let check = |ok, v: &mut Violations, k: &str, path: &str, msg: &str| {
        require(ok, v, &format!("{prefix}.{k}"), path, msg)
    };
    check(
        obj(x),
        v,
        "type",
        p,
        "compliance gate report must be an object",
    );
    if !obj(x) {
        return;
    }
    version(
        x,
        v,
        "compliance_gate_report.schema_version",
        p,
        "tallow.compliance_gate_report.v1",
    );
    check(
        x["mode"] == "local_no_secret_proof",
        v,
        "mode",
        p,
        "mode must be local_no_secret_proof",
    );
    check(
        enum_ok(&x["network_scope"], &["local", "live"]),
        v,
        "network_scope",
        p,
        "network_scope must be local or live",
    );
    check(obj(&x["summary"]), v, "summary", p, "summary is required");
    summary(
        &x["summary"],
        v,
        "compliance_gate_report.summary_count",
        p,
        &[
            "targets_total",
            "targets_with_auth_ref",
            "violations_count",
            "warnings_count",
            "redaction_findings_total",
            "retention_plans_total",
        ],
    );
    let g = &x["production_gate"];
    check(
        obj(g),
        v,
        "production_gate",
        p,
        "production_gate section is required",
    );
    if obj(g) {
        let base = format!("{p}:production_gate");
        check(
            g["approval_id"].is_string(),
            v,
            "approval_id",
            &format!("{base}.approval_id"),
            "approval_id must be a string",
        );
        for (k, allowed, msg) in [
            (
                "legal_metadata_status",
                &["complete", "incomplete"][..],
                "legal_metadata_status must be complete or incomplete",
            ),
            (
                "redaction_status",
                &["passed", "failed"][..],
                "redaction_status must be passed or failed",
            ),
            (
                "retention_status",
                &["dry_run_only", "blocked_destructive"][..],
                "retention_status must be dry_run_only or blocked_destructive",
            ),
        ] {
            check(enum_ok(&g[k], allowed), v, k, &format!("{base}.{k}"), msg);
        }
        check(
            g["network_io_performed"] == false,
            v,
            "network_io",
            &format!("{base}.network_io_performed"),
            "compliance gate proof must not perform network I/O",
        );
        check(
            g["destructive_retention_performed"] == false,
            v,
            "retention_destructive",
            &format!("{base}.destructive_retention_performed"),
            "compliance gate proof must not perform destructive retention",
        );
    }
    let l = &x["legal"];
    check(obj(l), v, "legal", p, "legal section is required");
    check(
        l["targets"].is_array(),
        v,
        "legal_targets",
        &format!("{p}:legal.targets"),
        "legal.targets must be an array",
    );
    for (i, t) in vals(&l["targets"]).iter().enumerate() {
        let base = format!("{p}:legal.targets[{i}]");
        check(
            obj(t),
            v,
            "legal_target",
            &base,
            "legal target must be object",
        );
        if obj(t) {
            for k in [
                "target_id",
                "source_authority",
                "purpose",
                "legal_basis",
                "pii_policy",
                "robots_mode",
            ] {
                check(
                    string(&t[k]),
                    v,
                    "legal_target_key",
                    &format!("{base}.{k}"),
                    &format!("{k} must be a non-empty string"),
                );
            }
            check(
                t["retention_days"].as_u64().is_some_and(|n| n > 0),
                v,
                "legal_retention_days",
                &format!("{base}.retention_days"),
                "retention_days must be a positive integer",
            );
        }
    }
    let vault = &x["vault"];
    check(obj(vault), v, "vault", p, "vault section is required");
    if obj(vault) {
        check(
            vault["resolver"] == "fake_local_reference_only",
            v,
            "vault_resolver",
            &format!("{p}:vault.resolver"),
            "vault resolver must be fake_local_reference_only",
        );
        check(
            vault["real_vault_contacted"] == false,
            v,
            "real_vault",
            &format!("{p}:vault.real_vault_contacted"),
            "real vault must not be contacted by Phase 9 local proof",
        );
        check(
            vault["secret_material_serialized"] == false,
            v,
            "vault_serialized",
            &format!("{p}:vault.secret_material_serialized"),
            "secret material must not be serialized by Phase 9 local proof",
        );
    }
    let r = &x["retention"];
    check(obj(r), v, "retention", p, "retention section is required");
    if obj(r) {
        check(
            r["destructive_action_performed"] == false,
            v,
            "retention_destructive",
            &format!("{p}:retention.destructive_action_performed"),
            "destructive retention action must not be performed",
        );
    }
    let n = &x["non_claims"];
    check(obj(n), v, "non_claims", p, "non_claims section is required");
    if obj(n) {
        for k in NON_CLAIMS {
            check(
                n[k] == true,
                v,
                "non_claim",
                &format!("{p}:non_claims.{k}"),
                &format!("{k} must be true"),
            );
        }
    }
}
pub(crate) fn surface(x: &Value, p: &str, v: &mut Violations) {
    require(
        obj(x),
        v,
        "stdlib_surface.type",
        p,
        "stdlib surface manifest must be an object",
    );
    if !obj(x) {
        return;
    }
    version(
        x,
        v,
        "stdlib_surface.schema_version",
        p,
        "tallow.stdlib_surface_manifest.v1",
    );
    require(
        obj(&x["summary"]),
        v,
        "stdlib_surface.summary",
        p,
        "summary is required",
    );
    require(
        array(&x["modules"]),
        v,
        "stdlib_surface.modules",
        p,
        "modules must be a non-empty array",
    );
    summary(
        &x["summary"],
        v,
        "stdlib_surface.summary_count",
        p,
        &[
            "declared_files",
            "rust_modules",
            "doc_pages",
            "test_files",
            "modules",
            "aligned",
            "open_gaps",
            "module_open_gaps",
            "scraper_critical_modules",
            "scraper_critical_unresolved_gaps",
        ],
    );
    let mut names = BTreeSet::new();
    for (i, m) in vals(&x["modules"]).iter().enumerate() {
        let base = format!("{p}:modules[{i}]");
        require(
            obj(m),
            v,
            "stdlib_surface.module_type",
            &base,
            "module must be an object",
        );
        if !obj(m) {
            continue;
        }
        require(
            string(&m["name"]),
            v,
            "stdlib_surface.module_name",
            &base,
            "module name is required",
        );
        require(
            unique(&m["name"], &mut names),
            v,
            "stdlib_surface.module_name_unique",
            &base,
            "module names must be unique",
        );
        require(
            enum_ok(
                &m["status"],
                &[
                    "aligned",
                    "runtime_or_doc_gap",
                    "declared_only",
                    "runtime_only",
                    "doc_only",
                    "unknown",
                ],
            ),
            v,
            "stdlib_surface.status",
            &base,
            "module status is invalid",
        );
        for k in ["declared", "rust_module", "doc_page", "scraper_critical"] {
            require(
                m[k].is_boolean(),
                v,
                "stdlib_surface.module_flag",
                &format!("{base}.{k}"),
                format!("{k} must be boolean"),
            );
        }
    }
    require(
        array(&x["critical_surfaces"]),
        v,
        "stdlib_surface.critical_surfaces",
        p,
        "critical_surfaces must be a non-empty array",
    );
    let mut names = BTreeSet::new();
    for (i, m) in vals(&x["critical_surfaces"]).iter().enumerate() {
        let base = format!("{p}:critical_surfaces[{i}]");
        require(
            obj(m),
            v,
            "stdlib_surface.critical_surface_type",
            &base,
            "critical surface must be object",
        );
        if !obj(m) {
            continue;
        }
        require(
            string(&m["module"]),
            v,
            "stdlib_surface.critical_surface_module",
            &base,
            "critical surface module is required",
        );
        require(
            unique(&m["module"], &mut names),
            v,
            "stdlib_surface.critical_surface_unique",
            &base,
            "critical surface modules must be unique",
        );
        require(
            enum_ok(
                &m["support_status"],
                &["function_level_classified", "unsupported_non_production"],
            ),
            v,
            "stdlib_surface.critical_support_status",
            &base,
            "critical support status is invalid",
        );
        require(
            m["fail_closed"] == true,
            v,
            "stdlib_surface.critical_fail_closed",
            &base,
            "critical surface must be fail-closed",
        );
        require(
            m["unresolved_gap_count"].as_u64() == Some(0),
            v,
            "stdlib_surface.critical_unresolved",
            &base,
            "critical unresolved gaps must be zero",
        );
    }
}
fn validate(
    root: &Path,
    targets: &[String],
    surfaces: &[String],
    compliances: &[String],
) -> Violations {
    let mut v = Vec::new();
    for p in REQUIRED {
        let before = v.len();
        let x = load(root, p, &mut v);
        if v.len() == before && !x.is_object() {
            require(
                false,
                &mut v,
                "json.type",
                p,
                "required JSON must be an object",
            );
        }
    }
    index(root, &mut v);
    taxonomy(root, &mut v);
    target(&load(root, TARGET, &mut v), TARGET, &mut v);
    extraction(root, &mut v);
    schemas(root, &mut v);
    for p in targets {
        target(&load(root, p, &mut v), p, &mut v);
    }
    for p in surfaces {
        surface(&load(root, p, &mut v), p, &mut v);
    }
    for p in compliances {
        compliance(&load(root, p, &mut v), p, &mut v);
    }
    v
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = std::env::current_dir()?;
    let (mut report, mut targets, mut surfaces, mut compliances) =
        (None, Vec::new(), Vec::new(), Vec::new());
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--report-path" => {
                report = Some(PathBuf::from(
                    it.next().ok_or("--report-path requires value")?,
                ))
            }
            "--target-manifest" => {
                targets.push(it.next().ok_or("--target-manifest requires value")?.into())
            }
            "--stdlib-surface-manifest" => surfaces.push(
                it.next()
                    .ok_or("--stdlib-surface-manifest requires value")?
                    .into(),
            ),
            "--compliance-gate-report" => compliances.push(
                it.next()
                    .ok_or("--compliance-gate-report requires value")?
                    .into(),
            ),
            "--help" | "-h" => {
                println!("cargo forge validate-contracts [--report-path PATH] [--target-manifest PATH] [--stdlib-surface-manifest PATH] [--compliance-gate-report PATH]");
                return Ok(0);
            }
            _ => return Err(format!("unexpected argument {a}").into()),
        }
    }
    let v = validate(&root, &targets, &surfaces, &compliances);
    if let Some(path) = report {
        let out = root.join(path);
        fs::create_dir_all(out.parent().ok_or("report has no parent")?)?;
        let data = json!({"schema_version":"tallow.contract_validation.v1","generated_at_utc":observability::now()?.replace('Z',"+00:00"),"passed":v.is_empty(),"violations_count":v.len(),"violations":v,"checked_files":REQUIRED,"checked_target_manifests":targets,"checked_stdlib_surface_manifests":surfaces,"checked_compliance_gate_reports":compliances});
        fs::write(out, format!("{}\n", serde_json::to_string_pretty(&data)?))?;
    }
    if v.is_empty() {
        println!("contract validation passed");
        return Ok(0);
    }
    println!("contract validation failed: {} violation(s)", v.len());
    for x in v.iter().take(20) {
        println!(
            "- {} {}: {}",
            x["code"].as_str().unwrap_or(""),
            x["path"].as_str().unwrap_or(""),
            x["message"].as_str().unwrap_or("")
        );
    }
    Ok(1)
}
pub fn run(args: &[&str]) -> i32 {
    run_inner(args).unwrap_or_else(|e| {
        eprintln!("validate-contracts: {e}");
        2
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_contracts_and_surface_pass() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let v = validate(&root, &[], &[], &[]);
        assert!(v.is_empty(), "{v:?}");
        let x = crate::stdlib_surface::build(&root).unwrap();
        let mut v = Vec::new();
        surface(&x, "manifest", &mut v);
        assert!(v.is_empty(), "{v:?}");
        let mut x = x;
        x["critical_surfaces"][0]["fail_closed"] = json!(false);
        surface(&x, "manifest", &mut v);
        assert!(v
            .iter()
            .any(|r| r["code"] == "stdlib_surface.critical_fail_closed"));
    }
    #[test]
    fn malformed_or_live_contracts_fail_closed() {
        let mut v = Vec::new();
        target(
            &json!({"schema_version":"tallow.target_manifest.v2","manifest_id":"test","targets":[{"id":"one","url":"file:///a","method":"GET","extra":true},{"id":"one","url":"https://example.invalid","method":"BOGUS","compliance":{}}],"policy":{}}),
            "target",
            &mut v,
        );
        let codes = v
            .iter()
            .map(|r| r["code"].as_str().unwrap())
            .collect::<BTreeSet<_>>();
        for k in [
            "target_manifest.target_keys",
            "target_manifest.url",
            "target_manifest.target_id_unique",
            "target_manifest.compliance",
            "target_manifest.compliance_key",
            "target_manifest.policy_key",
            "target_manifest.method",
        ] {
            assert!(codes.contains(k), "{k}");
        }
        v.clear();
        compliance(
            &json!({"schema_version":"tallow.compliance_gate_report.v1","mode":"local_no_secret_proof","network_scope":"local","production_gate":{"network_io_performed":true,"destructive_retention_performed":true},"vault":{"real_vault_contacted":true,"secret_material_serialized":true},"retention":{"destructive_action_performed":true},"non_claims":{}}),
            "report",
            &mut v,
        );
        for k in [
            "compliance_gate_report.network_io",
            "compliance_gate_report.retention_destructive",
            "compliance_gate_report.real_vault",
            "compliance_gate_report.vault_serialized",
            "compliance_gate_report.non_claim",
        ] {
            assert!(v.iter().any(|x| x["code"] == k), "{k}");
        }
    }
}
