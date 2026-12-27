use super::Res;
use serde_json::{json, Value};
use std::{fs, path::Path};
fn load(path: &Path) -> Res<Value> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn identity(d: &Value) -> (String, String) {
    let get = |v: &Value| v.as_str().unwrap_or("").trim().to_ascii_lowercase();
    (get(&d["environment"]["arch"]), get(&d["binary"]["profile"]))
}
fn timing(a: &Value, b: &Value) -> bool {
    let (arch, profile) = identity(a);
    !arch.is_empty()
        && arch != "unknown"
        && !profile.is_empty()
        && profile != "unknown"
        && (arch, profile) == identity(b)
}
fn corpus(d: &Value) -> Option<&str> {
    d["corpus"]["sha256"].as_str().filter(|s| !s.is_empty())
}
fn metrics(d: &Value) -> Res<&serde_json::Map<String, Value>> {
    d["metrics"]
        .as_object()
        .ok_or_else(|| "missing metrics object".into())
}
fn compare(a: &Value, b: &Value, notes: &mut Vec<String>) -> Res<Vec<String>> {
    let mut fail = vec![];
    if corpus(a).is_none() || corpus(a) != corpus(b) {
        fail.push("corpus mismatch or missing identity".into())
    }
    let (a_m, b_m) = (metrics(a)?, metrics(b)?);
    for (name, budget) in [("success_rate", 0.01), ("unresolved", 0.)] {
        let av = a_m
            .get(name)
            .and_then(Value::as_f64)
            .ok_or("missing baseline correctness metric")?;
        let bv = b_m
            .get(name)
            .and_then(Value::as_f64)
            .ok_or("missing current correctness metric")?;
        if (if name == "success_rate" {
            av - bv
        } else {
            bv - av
        }) > budget
        {
            fail.push(format!("{name} regressed: {av} -> {bv}"))
        }
    }
    if timing(a, b) {
        for (name, budget, up) in [
            ("check_ms_median", 0.15, true),
            ("throughput_files_per_s", 0.15, false),
            ("peak_rss_mb", 0.20, true),
        ] {
            match (
                a_m.get(name).and_then(Value::as_f64),
                b_m.get(name).and_then(Value::as_f64),
            ) {
                (Some(av), Some(bv)) if av > 0. => {
                    if (if up { bv - av } else { av - bv }) / av > budget {
                        fail.push(format!("{name} regressed: {av} -> {bv}"))
                    }
                }
                _ => notes.push(format!("{name} unavailable for comparison")),
            }
        }
    } else {
        notes.push("environment-dependent metrics not compared: architecture or build profile differs or is unknown".into())
    }
    Ok(fail)
}
fn choose<'a>(docs: &'a [(String, Value)], current: &Value) -> Option<&'a (String, Value)> {
    docs.iter()
        .filter(|(_, v)| corpus(current).is_some() && corpus(v) == corpus(current))
        .max_by_key(|(_, v)| (timing(v, current), v["generated_at"].as_str().unwrap_or("")))
}
fn ranges(target: &Value, current: &Value) -> Res<Vec<String>> {
    let current = metrics(current)?;
    let mut failures = vec![];
    for (key, spec) in metrics(target)? {
        let range = spec["range"]
            .as_array()
            .filter(|a| a.len() == 2)
            .ok_or("invalid target range")?;
        let (lo, hi) = (
            range[0].as_f64().ok_or("invalid min")?,
            range[1].as_f64().ok_or("invalid max")?,
        );
        match current.get(key).and_then(Value::as_f64) {
            Some(v) if lo <= v && v <= hi => {}
            Some(v) => failures.push(format!("{key}={v} outside range [{lo}, {hi}]")),
            None => failures.push(format!("{key} missing or unavailable")),
        }
    }
    Ok(failures)
}
fn checks() -> Res<()> {
    let base = json!({"corpus":{"sha256":"a"},"environment":{"arch":"aarch64"},"binary":{"profile":"release"},"generated_at":"2026-12-26","metrics":{"success_rate":0.88,"unresolved":7,"check_ms_median":13.0,"throughput_files_per_s":10.8,"peak_rss_mb":23.3}});
    let cmp = |a: &Value, b: &Value| compare(a, b, &mut vec![]);
    assert!(cmp(&base, &base)?.is_empty());
    for (key, v) in [
        ("success_rate", 0.86),
        ("unresolved", 8.),
        ("check_ms_median", 20.),
        ("throughput_files_per_s", 5.),
        ("peak_rss_mb", 30.),
    ] {
        let mut d = base.clone();
        d["metrics"][key] = json!(v);
        assert!(!cmp(&base, &d)?.is_empty(), "{key}")
    }
    let mut d = base.clone();
    d["metrics"]["check_ms_median"] = json!(20.);
    for (section, key, val) in [
        ("environment", "arch", "x86_64"),
        ("environment", "arch", ""),
        ("binary", "profile", "debug"),
        ("binary", "profile", "unknown"),
    ] {
        let mut other = d.clone();
        other[section][key] = json!(val);
        assert!(cmp(&base, &other)?.is_empty())
    }
    let mut other = base.clone();
    other["corpus"]["sha256"] = json!("different");
    assert!(!cmp(&base, &other)?.is_empty());
    assert!(choose(&[("other".into(), other)], &base).is_none());
    let mut newer = d.clone();
    newer["generated_at"] = json!("2027-01-01");
    newer["binary"]["profile"] = json!("debug");
    let docs = [("newer".into(), newer), ("base".into(), base.clone())];
    assert_eq!(choose(&docs, &base).unwrap().0, "base");
    let target = json!({"metrics":{"success_rate":{"range":[0.85,1.0]}}});
    assert!(ranges(&target, &base)?.is_empty());
    d["metrics"]["success_rate"] = json!(0.8);
    assert!(!ranges(&target, &d)?.is_empty());
    d["metrics"]["success_rate"] = Value::Null;
    assert!(!ranges(&target, &d)?.is_empty());
    Ok(())
}
pub fn run(args: &[&str]) -> Res<()> {
    if args == ["--self-test"] {
        checks()?;
        println!("PERF GATE SELF-TEST PASS");
        return Ok(());
    }
    let (mut base, mut target, mut current, mut manifest, mut report) =
        (None, None, None, None, None);
    let mut i = args.iter();
    while let Some(a) = i.next() {
        let v = Some(*i.next().ok_or("missing value")?);
        match *a {
            "--baseline" => base = v,
            "--targets" => target = v,
            "--current" => current = v,
            "--corpus-manifest" => manifest = v,
            "--report" => report = v,
            _ => return Err("unknown perf gate option".into()),
        }
    }
    if base.is_none() && target.is_none() {
        return Err("--baseline and/or --targets required".into());
    }
    let current = load(Path::new(current.ok_or("--current required")?))?;
    let (mut failures, mut notes, mut label) = (vec![], vec![], None);
    if let Some(base) = base {
        let path = Path::new(base);
        if path.is_dir() {
            let mut files = fs::read_dir(path)?
                .map(|e| e.map(|v| v.path()))
                .collect::<Result<Vec<_>, _>>()?;
            files.sort();
            let mut docs = vec![];
            for file in files {
                if file.extension().is_some_and(|s| s == "json") {
                    docs.push((
                        file.file_name().unwrap().to_string_lossy().into_owned(),
                        load(&file)?,
                    ))
                }
            }
            if let Some((name, doc)) = choose(&docs, &current) {
                label = Some(name.clone());
                failures.extend(compare(doc, &current, &mut notes)?)
            } else {
                failures.push("no baseline for current corpus".into())
            }
        } else {
            label = path.file_name().map(|s| s.to_string_lossy().into_owned());
            failures.extend(compare(&load(path)?, &current, &mut notes)?)
        }
    }
    if let Some(man) = manifest {
        let doc = load(Path::new(man))?;
        if corpus(&current).is_none() || doc["sha256"].as_str() != corpus(&current) {
            failures.push("current measurement does not match corpus pin".into())
        }
    }
    if let Some(target) = target {
        failures.extend(ranges(&load(Path::new(target))?, &current)?)
    }
    let verdict = json!({"pass":failures.is_empty(),"findings":failures,"baseline":label,"not_compared":notes,"current_metrics":current["metrics"]});
    if let Some(path) = report {
        super::perf::write(Path::new(path), &verdict)?
    }
    for n in &notes {
        println!("note: {n}")
    }
    for f in &failures {
        eprintln!("{f}")
    }
    if failures.is_empty() {
        println!("PERF GATE: PASS");
        Ok(())
    } else {
        Err("PERF GATE: FAIL".into())
    }
}
#[test]
fn regression_cases() {
    checks().unwrap()
}
