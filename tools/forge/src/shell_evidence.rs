// Native, offline-only replacements for small JSON shell-script helpers.
use crate::{observability::now, Res};
use serde_json::{json, Value};
use std::{env, fs, io::BufReader, path::Path};

fn env_text(key: &str) -> String {
    env::var(key).unwrap_or_default()
}
fn env_num(key: &str) -> Res<i64> {
    Ok(env::var(key)?.parse()?)
}
pub(crate) fn egress_evidence(args: &[&str]) -> Res<()> {
    let [path] = args else {
        return Err("usage: cargo forge egress-evidence OUTPUT.json".into());
    };
    let exits: Vec<String> = env_text("EXITS_JSON")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    let s1 = env_text("S1");
    let s2 = env_text("S2");
    let doc = json!({
        "schema": "tallow.egress_diversity.v1",
        "generated_at_utc": now()?,
        "runs": env_num("N")?,
        "ok_runs": env_num("OKRUNS")?,
        "distinct_exits": env_num("DISTINCT")?,
        "min_required": env_num("MIN")?,
        "box_ip": env::var("BOX")?,
        "exits": exits,
        "sticky": {"stream_id": env::var("SID")?, "first": &s1, "second": &s2,
                   "held": !s1.is_empty() && s1 == s2},
    });
    fs::write(path, serde_json::to_string_pretty(&doc)? + "\n")?;
    println!("       exit-set recorded: {path}");
    Ok(())
}
pub(crate) fn validate_json(args: &[&str]) -> Res<()> {
    let [path] = args else {
        return Err("usage: cargo forge validate-json INPUT.json".into());
    };
    let _: Value = serde_json::from_reader(BufReader::new(fs::File::open(Path::new(path))?))?;
    Ok(())
}
