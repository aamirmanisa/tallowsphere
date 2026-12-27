use super::*;
use serde::de::{Error, MapAccess, Visitor};
use serde::Deserializer;
use std::collections::BTreeMap;

struct Unique;
impl<'de> Visitor<'de> for Unique {
    type Value = BTreeMap<String, Value>;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("case object")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut fields = BTreeMap::new();
        while let Some((k, v)) = map.next_entry()? {
            if fields.insert(k, v).is_some() {
                return Err(M::Error::custom("duplicate field"));
            }
        }
        Ok(fields)
    }
}
fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let v = d.deserialize_map(Unique)?;
    d.end()?;
    Ok(Value::Object(v.into_iter().collect()))
}
fn agrees(m: &Value, exit: i32, out: &str, err: &str) -> bool {
    match m["kind"].as_str() {
        Some("accept") => exit == 0 && m["stdout"] == out,
        Some("reject") => {
            exit != 0
                && m["code"].as_str().is_some_and(|c| {
                    c.len() == 5
                        && c.starts_with('E')
                        && c[1..].bytes().all(|b| b.is_ascii_digit())
                        && err
                            .split(|ch: char| !ch.is_alphanumeric() && ch != '_')
                            .any(|s| s == c)
                })
        }
        Some("runtime") => {
            exit != 0
                && m["message"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty() && err.contains(s))
        }
        _ => false,
    }
}
fn case(path: &Path, bin: &Path, features: &str) -> Res<usize> {
    let m = parse(&fs::read(path.with_extension("json"))?)?;
    let planes = m
        .get("planes")
        .cloned()
        .unwrap_or_else(|| serde_json::json!(["interpret", "native"]));
    let names = planes.as_array().ok_or("expected planes array")?;
    if names.is_empty()
        || names.len()
            != usize::from(names.contains(&"native".into()))
                + usize::from(names.contains(&"interpret".into()))
    {
        return Err("invalid planes".into());
    }
    for k in ["requires", "requires_absent", "requires_env"] {
        if m.get(k).is_some_and(|v| !v.is_string()) {
            return Err(format!("invalid {k}").into());
        }
    }
    let has = |s: &str| !s.is_empty() && features.split(',').any(|f| f.trim() == s);
    if m["requires"]
        .as_str()
        .is_some_and(|s| !s.is_empty() && !has(s))
        || m["requires_absent"].as_str().is_some_and(has)
        || m["requires_env"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && env::var_os(s).is_none_or(|v| v.is_empty()))
    {
        return Ok(0);
    }
    for (name, arg) in [("interpret", "--interpret"), ("native", "--require-native")] {
        if !names.contains(&name.into()) {
            continue;
        }
        let mut cmd = Command::new("timeout");
        cmd.env_clear()
            .env("PATH", env::var_os("PATH").ok_or("PATH missing")?)
            .env("TALLOW_ALLOW_DIRECT", "1");
        if let Some(v) = env::var_os("TALLOW_SCOPE_REGISTER") {
            cmd.env("TALLOW_SCOPE_REGISTER", v);
        }
        let res = cmd
            .args(["-k", "5", "120"])
            .arg(bin)
            .args(["run", arg])
            .arg(path)
            .output()?;
        let exit = res.status.code().ok_or("signal")?;
        let err = std::str::from_utf8(&res.stderr)?;
        if exit >= 124 || !agrees(&m, exit, std::str::from_utf8(&res.stdout)?, err) {
            return Err(format!(
                "{name} exit {exit}: {}",
                err.chars().take(240).collect::<String>()
            )
            .into());
        }
    }
    Ok(names.len())
}
pub fn run() -> Res<()> {
    let dir = PathBuf::from(env::var("TALLOW_LANGUAGE_DIR")?)
        .join("conformance/cases")
        .canonicalize()?;
    let bin = engine().canonicalize()?;
    let features = env::var("TALLOW_FEATURES").unwrap_or_default();
    let mut paths = fs::read_dir(dir)?
        .map(|e| e.map(|v| v.path()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    let (mut executions, mut failed, mut skipped) = (0, 0, 0);
    paths.retain(|p| p.extension().is_some_and(|s| s == "tl"));
    let workers = jobs()?.min(paths.len().max(1));
    let results = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for group in paths.chunks(paths.len().div_ceil(workers).max(1)) {
            let (b, f) = (&bin, &features);
            handles.push(scope.spawn(move || {
                group
                    .iter()
                    .map(|p| (p, case(p, b, f).map_err(|e| e.to_string())))
                    .collect::<Vec<_>>()
            }));
        }
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("case worker panicked"))
            .collect::<Vec<_>>()
    });
    for (p, result) in results {
        match result {
            Ok(0) => {
                skipped += 1;
                println!("skip {}", p.display())
            }
            Ok(n) => executions += n,
            Err(e) => {
                failed += 1;
                eprintln!("{} {e}", p.display())
            }
        }
    }
    println!("{executions} executions, {failed} failures, {skipped} skipped");
    if executions == 0 || failed > 0 {
        return Err("conformance failed".into());
    }
    Ok(())
}
#[test]
fn strict() {
    assert!(parse(br#"{"kind":1,"kind":2}"#).is_err());
    let m = serde_json::json!({"kind":"reject","code":"E1234"});
    assert!(agrees(&m, 1, "", "error[E1234]"));
    assert!(!agrees(&m, 1, "", "E12345"));
    assert!(!agrees(&m, 0, "", "E1234"));
    assert!(!agrees(
        &serde_json::json!({"kind":"runtime","message":" "}),
        1,
        "",
        " "
    ));
    assert!(agrees(
        &serde_json::json!({"kind":"accept","stdout":"x"}),
        0,
        "x",
        ""
    ));
}
