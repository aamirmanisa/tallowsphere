//! Summarize Cargo's local timing reports without an interpreter dependency.
use crate::Res;
use serde_json::Value;
use std::{fs, path::Path};
fn summarize(source: &str) -> Res<String> {
    let data = source
        .split_once("UNIT_DATA = [")
        .ok_or("timing report missing UNIT_DATA")?
        .1;
    let end = data
        .find("\n];")
        .ok_or("timing report missing UNIT_DATA terminator")?;
    let units: Vec<Value> = serde_json::from_str(&format!("[{}\n]", &data[..end]))?;
    let mut sorted = Vec::with_capacity(units.len());
    let mut total = 0.0;
    for u in &units {
        let d = u["duration"].as_f64().unwrap_or(0.0);
        if !d.is_finite() || d < 0.0 {
            return Err("invalid timing duration".into());
        }
        total += d;
        sorted.push((d, u));
    }
    sorted.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut out = format!("units: {}  total unit time: {total:.1}s\n", units.len());
    for (d, u) in sorted.into_iter().take(12) {
        out.push_str(&format!(
            "  {d:8.1}s  {:10} {}\n",
            u["mode"].as_str().unwrap_or("?"),
            u["name"].as_str().unwrap_or("?")
        ));
    }
    Ok(out)
}
pub fn run(args: &[&str]) -> Res<()> {
    let dir = match args {
        [] => Path::new("target/cargo-timings"),
        ["--dir", p] => Path::new(p),
        ["--help"] => {
            println!("usage: cargo forge build-timings [--dir PATH]");
            return Ok(());
        }
        _ => return Err("unknown build-timings argument".into()),
    };
    if !dir.exists() {
        println!("no timings report");
        return Ok(());
    }
    let mut paths = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if e.file_type()?.is_file()
            && p.file_name()
                .and_then(|x| x.to_str())
                .is_some_and(|s| s.starts_with("cargo-timing-") && s.ends_with(".html"))
        {
            paths.push(p);
        }
    }
    paths.sort();
    if let Some(p) = paths.last() {
        print!("{}", summarize(&fs::read_to_string(p)?)?);
    } else {
        println!("no timings report");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sorting_and_total() {
        let s=summarize("prefix UNIT_DATA = [\n{ \"name\": \"a\", \"duration\": 1.0, \"mode\": \"build\" },\n{ \"name\": \"b\", \"duration\": 2.5, \"mode\": \"run\" }\n]; suffix").unwrap();
        assert!(s.contains("units: 2  total unit time: 3.5s"));
        assert!(s.find("run").unwrap() < s.find("build").unwrap());
        assert!(summarize("missing report").is_err());
    }
}
