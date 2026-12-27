//! Claims ledger R1–R6. Read-only, bounded YAML import and deterministic findings.
#[path = "claims_ledger/yaml_vendor/mod.rs"]
mod yaml_vendor;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};
use yaml_vendor::{
    parser::{Event, Parser},
    scanner::{Scanner, TScalarStyle, TokenType},
};

const BUCKETS: &[&str] = &["A", "B", "C", "D", "S"];
const LABELS: &[&str] = &["shipped", "partial", "target-only"];
const ACTIONS: &[&str] = &["keep", "edit", "rewrite", "retire"];
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const MAX_TOKENS: usize = 1_000_000;
const MAX_NODES: usize = 250_000;
const DISPLAY_CAP: usize = 40;
type R<T> = Result<T, String>;

fn event(p: &mut Parser<std::str::Chars<'_>>) -> R<Event> {
    p.next().map(|(e, _)| e).map_err(|e| e.to_string())
}
fn scalar(s: String, style: TScalarStyle) -> Value {
    if style != TScalarStyle::Plain {
        return Value::String(s);
    }
    match s.to_ascii_lowercase().as_str() {
        "~" | "null" | "" => return Value::Null,
        "true" | "yes" | "on" => return json!(true),
        "false" | "no" | "off" => return json!(false),
        _ => {}
    }
    if let Ok(i) = s.parse::<i64>() {
        return json!(i);
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() {
            return json!(f);
        }
    }
    Value::String(s)
}
fn decode_node(
    p: &mut Parser<std::str::Chars<'_>>,
    e: Event,
    depth: usize,
    nodes: &mut usize,
) -> R<Value> {
    *nodes += 1;
    if depth > 32 || *nodes > MAX_NODES {
        return Err("YAML nesting/node limit exceeded".into());
    }
    match e {
        Event::Scalar(s, style, 0, None) => Ok(scalar(s, style)),
        Event::SequenceStart(0) => {
            let mut arr = Vec::new();
            loop {
                let e = event(p)?;
                if e == Event::SequenceEnd {
                    break;
                }
                arr.push(decode_node(p, e, depth + 1, nodes)?);
            }
            Ok(Value::Array(arr))
        }
        Event::MappingStart(0) => {
            let mut obj = Map::new();
            loop {
                let e = event(p)?;
                if e == Event::MappingEnd {
                    break;
                }
                let k = decode_node(p, e, depth + 1, nodes)?;
                let k = k
                    .as_str()
                    .ok_or("YAML mapping key must be a string")?
                    .to_owned();
                if k == "<<" || obj.contains_key(&k) {
                    return Err(format!("duplicate or merge key: {k}"));
                }
                let e = event(p)?;
                obj.insert(k, decode_node(p, e, depth + 1, nodes)?);
            }
            Ok(Value::Object(obj))
        }
        other => Err(format!("unexpected YAML event: {other:?}")),
    }
}
fn decode(text: &str) -> R<Value> {
    if text.len() as u64 > MAX_BYTES {
        return Err("YAML byte limit exceeded".into());
    }
    // Reject aliases, tags, anchors before parser anchor handling; scanner is iterative.
    let mut sc = Scanner::new(text.chars());
    let mut count = 0;
    loop {
        let token = sc
            .next_token()
            .map_err(|e| e.to_string())?
            .ok_or("missing YAML stream end")?;
        count += 1;
        if count > MAX_TOKENS {
            return Err("YAML token limit exceeded".into());
        }
        match token.1 {
            TokenType::Alias(_)
            | TokenType::Anchor(_)
            | TokenType::Tag(_, _)
            | TokenType::TagDirective(_, _) => {
                return Err("YAML aliases, anchors and explicit tags unsupported".into())
            }
            TokenType::StreamEnd => break,
            _ => {}
        }
    }
    let mut p = Parser::new(text.chars());
    if event(&mut p)? != Event::StreamStart || event(&mut p)? != Event::DocumentStart {
        return Err("expected one YAML document".into());
    }
    let first = event(&mut p)?;
    let v = decode_node(&mut p, first, 0, &mut 0)?;
    if event(&mut p)? != Event::DocumentEnd || event(&mut p)? != Event::StreamEnd {
        return Err("expected exactly one YAML document".into());
    }
    Ok(v)
}
fn load(path: &Path) -> R<Vec<Value>> {
    let f = fs::File::open(path).map_err(|e| format!("ledger load error: {e}"))?;
    let mut buf = Vec::new();
    f.take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_BYTES {
        return Err("ledger load error: YAML byte limit exceeded".into());
    }
    let text = std::str::from_utf8(&buf).map_err(|_| "ledger load error: invalid UTF-8")?;
    let mut v = decode(text).map_err(|e| format!("ledger load error: {e}"))?;
    if v.is_object() {
        if let Some(entries) = v.as_object_mut().unwrap().remove("entries") {
            v = entries;
        }
    }
    match v {
        Value::Array(a) => Ok(a),
        _ => Err("ledger root is not a list of entries".into()),
    }
}
fn norm(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}
fn repr(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == q => {
                out.push('\\');
                out.push(q);
            }
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push(q);
    out
}
fn pyrepr(v: &Value) -> String {
    match v {
        Value::String(s) => repr(s),
        Value::Array(a) => format!("[{}]", a.iter().map(pyrepr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}: {}", repr(k), pyrepr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        v => v.to_string(),
    }
}
fn pystr(v: &Value) -> String {
    v.as_str().map(str::to_owned).unwrap_or_else(|| pyrepr(v))
}
fn present(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => true,
    }
}
fn confined(root: &Path, path: &str) -> Option<PathBuf> {
    let rel = Path::new(path);
    if rel
        .components()
        .any(|p| !matches!(p, Component::Normal(_) | Component::CurDir))
    {
        return None;
    }
    let p = root.join(rel).canonicalize().ok()?;
    p.starts_with(root).then_some(p)
}
fn read_text(p: &Path) -> R<String> {
    if !p.is_file() {
        return Err("not a regular file".into());
    }
    let f = fs::File::open(p).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() > 64 * 1024 * 1024 {
        return Err("source too large".into());
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
fn check_method(root: &Path, method: &str) -> R<()> {
    let m = method.trim().trim_matches('`');
    if m.is_empty() {
        return Err("method is empty".into());
    }
    let (rel, name) = m
        .split_once("::")
        .or_else(|| m.split_once('#'))
        .unwrap_or((m, ""));
    let rel = rel.trim();
    if rel.starts_with("tests/") && rel.ends_with(".rs") {
        let p = confined(root, rel)
            .filter(|p| p.is_file())
            .ok_or_else(|| format!("test file missing: {rel}"))?;
        if name.is_empty() {
            return Err(format!("test method needs '::<test_fn>' form: {rel}"));
        }
        if !read_text(&p)?.contains(name) {
            return Err(format!("test fn '{name}' not found in {rel}"));
        }
    } else if rel.starts_with("benches/") {
        confined(root, rel).ok_or_else(|| format!("bench path missing: {rel}"))?;
    } else if rel.starts_with("docs/benchmarks/") && rel.ends_with(".md") {
        let p = confined(root, rel)
            .filter(|p| p.is_file())
            .ok_or_else(|| format!("protocol doc missing: {rel}"))?;
        if !name.is_empty() && !norm(&read_text(&p)?).contains(&norm(name)) {
            return Err(format!("row text '{name}' not found in {rel}"));
        }
    } else {
        return Err(format!("unresolvable method form (allowed: tests/*.rs::name, benches/*, docs/benchmarks/*.md): {rel}"));
    }
    Ok(())
}
fn date(s: &str) -> Option<i64> {
    if s.len() != 10
        || !s.is_ascii()
        || &s[4..5] != "-"
        || &s[7..8] != "-"
        || s.bytes()
            .enumerate()
            .any(|(i, b)| i != 4 && i != 7 && !b.is_ascii_digit())
    {
        return None;
    }
    let mut y = s[..4].parse::<i64>().ok()?;
    let m = s[5..7].parse::<i64>().ok()?;
    let d = s[8..].parse::<i64>().ok()?;
    if y < 1 || !(1..=12).contains(&m) {
        return None;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let max = match m {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d < 1 || d > max {
        return None;
    }
    y -= i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    Some(era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy)
}
fn finding(id: &str, rule: &str, msg: impl Into<String>) -> Value {
    json!({"id":id,"rule":rule,"msg":msg.into()})
}
fn counts(entries: &[Value], key: &str, order: &[&str]) -> BTreeMap<String, usize> {
    order
        .iter()
        .map(|k| {
            (
                k.to_string(),
                entries
                    .iter()
                    .filter(|e| e[key].as_str() == Some(k))
                    .count(),
            )
        })
        .collect()
}
fn validate(
    root: &Path,
    ledger: &Path,
    entries: &[Value],
    today: i64,
    generated_at: &str,
    warn_only: bool,
) -> Value {
    let mut hard = Vec::new();
    let mut warn = Vec::new();
    let mut ids = BTreeSet::new();
    let mut anchors: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut blobs = Vec::new();
    let anchor =
        Regex::new(r"^(?P<path>.+?)(?::(?P<start>[0-9]+)(?:\s*[-–]\s*(?P<end>[0-9]+))?)?$")
            .unwrap();
    for e in entries {
        if !e.is_object() {
            hard.push(finding(
                "<entry>",
                "R1",
                format!("entry is not a mapping: {}", pyrepr(e)),
            ));
            continue;
        }
        let rid = e["id"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("<missing-id>");
        if rid == "<missing-id>" {
            hard.push(finding(rid, "R1", "entry id must be a nonempty string"));
        }
        if !ids.insert(rid) {
            hard.push(finding(rid, "R1", format!("duplicate id: {rid}")));
        }
        blobs.push(norm(
            &[
                "id", "claim", "sources", "method", "reason", "action", "owner",
            ]
            .iter()
            .map(|k| {
                if present(&e[*k]) {
                    pystr(&e[*k])
                } else {
                    String::new()
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
        ));
        let bucket = &e["bucket"];
        let label = &e["label"];
        let action = &e["action"];
        for (key, val, allowed) in [
            ("bucket", bucket, BUCKETS),
            ("label", label, LABELS),
            ("action", action, ACTIONS),
        ] {
            if !val.as_str().is_some_and(|s| allowed.contains(&s)) {
                hard.push(finding(
                    rid,
                    "R1",
                    format!(
                        "{key} '{}' not in [{}]",
                        pystr(val),
                        allowed
                            .iter()
                            .map(|s| repr(s))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
        }
        if let Some(srcs) = e["sources"].as_array() {
            if srcs.is_empty() {
                hard.push(finding(rid, "R1", "no sources"));
            }
            for s in srcs {
                let Some(raw) = s.as_str() else {
                    hard.push(finding(
                        rid,
                        "R1",
                        format!("unparsable source anchor: {}", pyrepr(s)),
                    ));
                    continue;
                };
                let Some(c) = anchor.captures(raw.trim().trim_matches('`')) else {
                    hard.push(finding(
                        rid,
                        "R1",
                        format!("unparsable source anchor: {}", repr(raw)),
                    ));
                    continue;
                };
                let path = &c["path"];
                let Some(p) = confined(root, path).filter(|p| p.is_file()) else {
                    hard.push(finding(rid, "R1", format!("missing source file: {path}")));
                    continue;
                };
                let text = match read_text(&p) {
                    Ok(t) => t,
                    Err(err) => {
                        hard.push(finding(
                            rid,
                            "R1",
                            format!("source read error: {path}: {err}"),
                        ));
                        continue;
                    }
                };
                let nlines = text.lines().count();
                if let Some(a) = c.name("start") {
                    let start = a.as_str().parse::<usize>().unwrap_or(usize::MAX);
                    let end = c
                        .name("end")
                        .map(|b| b.as_str().parse::<usize>().unwrap_or(usize::MAX))
                        .unwrap_or(start);
                    if start < 1 || start > nlines || end > nlines || end < start {
                        hard.push(finding(
                            rid,
                            "R1",
                            format!("{raw} out of range (file has {nlines} lines)"),
                        ));
                    } else {
                        anchors.entry(path.into()).or_default().push((start, end));
                    }
                }
            }
        } else {
            hard.push(finding(
                rid,
                "R1",
                if e["sources"].is_null() {
                    "no sources"
                } else {
                    "sources must be a list"
                },
            ));
        }
        if !e["last_verified"].is_null() {
            let lv = &e["last_verified"];
            match date(&pystr(lv)) {
                Some(d) if today - d > 90 => warn.push(finding(
                    rid,
                    "R5",
                    format!("last_verified {}d old (>90d)", today - d),
                )),
                None => warn.push(finding(
                    rid,
                    "R5",
                    format!("unparsable last_verified: {}", pyrepr(lv)),
                )),
                _ => {}
            }
        }
        if label == "shipped" {
            if !present(&e["method"]) {
                hard.push(finding(
                    rid,
                    "R2",
                    "label=shipped without method (no test/bench/protocol mapping)",
                ));
            } else if let Err(why) = check_method(root, &pystr(&e["method"])) {
                hard.push(finding(
                    rid,
                    "R2",
                    format!("label=shipped, method not resolvable — {why}"),
                ));
            }
        }
        if bucket == "D" {
            if label != "target-only" {
                hard.push(finding(
                    rid,
                    "R3",
                    format!("bucket=D but label={} (requires target-only)", pystr(label)),
                ));
            }
            if action != "rewrite" && action != "retire" {
                hard.push(finding(
                    rid,
                    "R3",
                    format!(
                        "bucket=D but action={} (requires rewrite|retire)",
                        pystr(action)
                    ),
                ));
            }
        }
    }
    let pats=[
        ("numeric",Regex::new(r"[0-9][0-9,.]*\+?\s?(?:K concurrent|M concurrent|x faster|GB/s|MB/s|µs|us|ms|s|×)").unwrap()),
        ("absolute",Regex::new(r"(?i)undetect|unblockable|military[- ]grade|quantum|guarantee|zero[ -]simulation|fastest|100K|10M\+|DPDK|io_uring").unwrap()),
        ("jurisdiction",Regex::new(r"\b(?:CCPA|LGPD|PIPEDA|APPI|PIPL|HIPAA|SOX|PCI-DSS)\b").unwrap())];
    let mut scanned = 0;
    for (rel, ranges) in &anchors {
        let Some(p) = confined(root, rel) else {
            continue;
        };
        let Ok(text) = read_text(&p) else {
            continue;
        };
        scanned += 1;
        for (i, line) in text.lines().enumerate() {
            let lineno = i + 1;
            if ranges.iter().any(|&(a, b)| a <= lineno && lineno <= b) {
                continue;
            }
            for (name, pat) in &pats {
                for m in pat.find_iter(line) {
                    if *name == "numeric" {
                        let bytes = line.as_bytes();
                        if m.start() > 0
                            && (bytes[m.start() - 1].is_ascii_alphanumeric()
                                || bytes[m.start() - 1] == b'_')
                        {
                            continue;
                        }
                        if m.end() < bytes.len()
                            && (bytes[m.end()].is_ascii_alphanumeric() || bytes[m.end()] == b'/')
                        {
                            continue;
                        }
                    }
                    let tok = m.as_str().trim().trim_matches(|c| "`\"'[]()".contains(c));
                    let ntok = tok.to_lowercase();
                    if !ntok.is_empty() && blobs.iter().any(|b| b.contains(&ntok)) {
                        continue;
                    }
                    warn.push(json!({"id":null,"rule":"R4","msg":format!("unregistered match {} ({name})",repr(tok)),"file":rel,"line":lineno,"pattern":name,"match":tok}));
                }
            }
        }
    }
    let hard_rows = hard
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect::<BTreeSet<_>>()
        .len();
    let total = warn.len();
    warn.truncate(DISPLAY_CAP);
    let code = if warn_only {
        0
    } else if !hard.is_empty() {
        1
    } else if total > 0 {
        2
    } else {
        0
    };
    json!({"tool":"claims_ledger_check","version":"0.1.0-E-3-06","root":root,"ledger":ledger,"generated_at":generated_at,
        "ok":hard.is_empty(),"exit_code":code,"summary":{"entries":entries.len(),"by_label":counts(entries,"label",LABELS),"by_bucket":counts(entries,"bucket",BUCKETS),"hard_rows":hard_rows,"hard_findings":hard.len(),"warnings_total":total,"warnings_shown":warn.len(),"sweep_files":scanned},"hard":hard,"warnings":warn,"warnings_truncated":total>DISPLAY_CAP,"warn_only":warn_only})
}
fn text_report(v: &Value) {
    let s = &v["summary"];
    let render = |key: &str, order: &[&str]| {
        order
            .iter()
            .map(|k| format!("{k}={}", s[key][*k]))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "claims-ledger check · root={}\nledger: {}\nentries: {} (by label: {}) (by bucket: {})",
        pystr(&v["root"]),
        pystr(&v["ledger"]),
        s["entries"],
        render("by_label", LABELS),
        render("by_bucket", BUCKETS)
    );
    let hard = v["hard"].as_array().unwrap();
    let warn = v["warnings"].as_array().unwrap();
    if hard.is_empty() {
        println!("\nHARD findings: none");
    } else {
        println!(
            "\nHARD findings ({} rows / {} findings):",
            s["hard_rows"],
            hard.len()
        );
        for f in hard {
            println!(
                "  [FAIL {}] {}: {}",
                pystr(&f["rule"]),
                pystr(&f["id"]),
                pystr(&f["msg"])
            );
        }
    }
    if warn.is_empty() {
        println!("\nWARN: none");
    } else {
        println!(
            "\nWARN ({}; showing first {}):",
            s["warnings_total"],
            warn.len()
        );
        for w in warn {
            let loc = if w["file"].is_null() {
                "-".into()
            } else {
                format!("{}:{}", pystr(&w["file"]), w["line"])
            };
            println!(
                "  [WARN {}] {} {}: {}",
                pystr(&w["rule"]),
                loc,
                w["id"].as_str().unwrap_or(""),
                pystr(&w["msg"])
            );
        }
        if v["warnings_truncated"] == true {
            println!(
                "  ... {} more warnings (display capped at {})",
                s["warnings_total"].as_u64().unwrap() - warn.len() as u64,
                DISPLAY_CAP
            );
        }
    }
    let verdict = if !hard.is_empty() {
        "FAIL"
    } else if !warn.is_empty() {
        "WARN-ONLY"
    } else {
        "PASS"
    };
    let forced = if v["warn_only"] == true && verdict != "PASS" {
        " (exit forced to 0 by --warn-only)"
    } else {
        ""
    };
    println!("\nRESULT: {verdict} — exit {}{forced}", v["exit_code"]);
}
const USAGE:&str="claims-ledger [--root DIR] [--ledger PATH] [--format text|json] [--now YYYY-MM-DD] [--warn-only] [--no-cargo]";
fn execute(args: &[&str]) -> R<Value> {
    let mut root = PathBuf::from(".");
    let mut ledger = PathBuf::from("docs/claims-ledger.yaml");
    let mut now = None;
    let mut warn_only = false;
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match arg {
            "--root" => root = PathBuf::from(it.next().ok_or("missing --root value")?),
            "--ledger" => ledger = PathBuf::from(it.next().ok_or("missing --ledger value")?),
            "--format" => {
                if !matches!(it.next(), Some("text" | "json")) {
                    return Err("invalid --format (expected text or json)".into());
                }
            }
            "--now" => now = Some(it.next().ok_or("missing --now value")?),
            "--warn-only" => warn_only = true,
            "--no-cargo" => {}
            _ => return Err(format!("unknown option: {arg}")),
        }
    }
    let root = root
        .canonicalize()
        .map_err(|e| format!("invalid root: {e}"))?;
    let ledger = root.join(ledger);
    let generated = crate::observability::now().map_err(|e| e.to_string())?;
    let today = date(now.unwrap_or(generated.get(..10).ok_or("invalid generated date")?))
        .ok_or("invalid --now date (YYYY-MM-DD)")?;
    let entries = load(&ledger)?;
    Ok(validate(
        &root,
        &ledger,
        &entries,
        today,
        &generated.replace('Z', "+00:00"),
        warn_only,
    ))
}
pub fn run(args: &[&str]) -> i32 {
    if args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return 0;
    }
    let json_output = args.windows(2).any(|p| p == ["--format", "json"]);
    match execute(args) {
        Ok(v) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                text_report(&v);
            }
            v["exit_code"].as_i64().unwrap() as i32
        }
        Err(e) => {
            if json_output {
                println!("{}", json!({"ok":false,"error":e}));
            } else {
                eprintln!("ERROR: {e}\n{USAGE}");
            }
            3
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_yaml() {
        let good="entries:\n - id: A\n   claim: >-\n     a folded\n     claim\n   sources: ['a:1', b]\n   method: null\n";
        assert_eq!(
            decode(good).unwrap()["entries"][0]["claim"],
            "a folded claim"
        );
        for bad in [
            "a: 1\na: 2",
            "a: &a [*a]",
            "a: !!str 1",
            "a: {<<: b}",
            "a: [x",
            "a: 1\n---\nb: 2",
            "[1, 2]]",
        ] {
            assert!(decode(bad).is_err(), "{bad}");
        }
        assert!(decode(&format!("{}a{}", "[".repeat(40), "]".repeat(40))).is_err());
    }
    #[test]
    fn calendar() {
        assert_eq!(date("2024-03-01").unwrap() - date("2024-02-28").unwrap(), 2);
        for invalid in [
            "2023-02-29",
            "2024-02-30",
            "0000-01-01",
            "2026-1-01",
            "2026-+1-01",
        ] {
            assert!(date(invalid).is_none());
        }
    }
}
