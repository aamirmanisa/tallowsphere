//! Verified copy measurements. Only complete, byte-correct dataset iterations count.
use crate::{
    copy_dataset, cross_bench, observability,
    pgo_ab::{sha, Work},
    Res,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
    process::Command,
    time::Instant,
};

fn verified_dataset(root: &Path) -> Res<(Vec<copy_dataset::Entry>, String, u64)> {
    let man: Value = serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
    let mut declared = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in man["entries"]
        .as_array()
        .ok_or("manifest entries must be an array")?
    {
        let name = entry["name"].as_str().ok_or("missing entry name")?;
        let path = Path::new(name);
        if path.components().count() != 1
            || !matches!(path.components().next(), Some(Component::Normal(_)))
            || path.extension().is_none_or(|s| s != "bin")
            || !seen.insert(name)
        {
            return Err(format!("unsafe or duplicate dataset filename: {name}").into());
        }
        declared.push((
            name.to_owned(),
            entry["bytes"].as_u64().ok_or("missing byte count")?,
            entry["sha256"].as_str().ok_or("missing sha256")?.to_owned(),
        ));
    }
    let mut actual = Vec::new();
    copy_dataset::scan(root, root, &mut actual)?;
    actual.sort();
    declared.sort();
    if declared.is_empty() || actual != declared {
        return Err("dataset files differ from manifest; refusing to measure".into());
    }
    let digest = copy_dataset::dataset_sha(&actual);
    let total = actual.iter().try_fold(0u64, |acc, e| {
        acc.checked_add(e.1).ok_or("dataset size overflow")
    })?;
    if total == 0 || man["dataset_sha256"] != digest || man["total_bytes"] != total {
        return Err("dataset SHA-256 or total size mismatch".into());
    }
    Ok((actual, digest, total))
}
#[cfg(target_os = "linux")]
fn evict(file: &File) -> bool {
    use std::os::fd::AsRawFd;
    // Advisory only, not proof that the storage device is cold.
    // SAFETY: the file is open for the duration; offset and length zero mean whole file.
    unsafe { libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) == 0 }
}
#[cfg(not(target_os = "linux"))]
fn evict(_: &File) -> bool {
    false
}
fn prepare(path: &Path, cold: bool) -> Res<bool> {
    let mut file = File::open(path)?;
    if cold {
        Ok(evict(&file))
    } else {
        io::copy(&mut file, &mut io::sink())?;
        Ok(true)
    }
}
fn timed(cmd: &[String]) -> Res<(f64, bool)> {
    let start = Instant::now();
    let out = Command::new(&cmd[0]).args(&cmd[1..]).output()?;
    Ok((start.elapsed().as_secs_f64(), out.status.success()))
}
fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    let n = samples.len() / 2;
    if samples.len().is_multiple_of(2) {
        (samples[n - 1] + samples[n]) / 2.
    } else {
        samples[n]
    }
}
fn floor(program: &str) -> Option<f64> {
    let cmd = [program.to_owned(), "--version".into()];
    let mut samples = Vec::new();
    for _ in 0..15 {
        let (s, ok) = timed(&cmd).ok()?;
        if !ok {
            return None;
        }
        samples.push(s);
    }
    Some(median(&mut samples))
}
fn round(v: f64, scale: f64) -> f64 {
    (v * scale).round() / scale
}
#[derive(Default)]
struct Runs {
    whole: Vec<f64>,
    wrong: usize,
    failed: usize,
    rss: i64,
    eviction_ok: bool,
}
fn measure(
    root: &Path,
    entries: &[copy_dataset::Entry],
    prefix: &[String],
    dst: &Path,
    cold: bool,
    run: &mut Runs,
) -> Res<()> {
    let mut elapsed = 0.;
    let mut complete = true;
    let biggest = entries.iter().max_by_key(|e| e.1).ok_or("empty corpus")?;
    for (name, _, expected) in entries {
        let source = root.join(name);
        run.eviction_ok &= prepare(&source, cold)?;
        let mut cmd = prefix.to_vec();
        cmd.extend([
            source.to_string_lossy().into_owned(),
            dst.to_string_lossy().into_owned(),
        ]);
        let (t, ok) = timed(&cmd)?;
        if !ok || !dst.is_file() {
            run.failed += 1;
            complete = false;
        } else if sha(dst)? != *expected {
            eprintln!("COPY VERIFIED INCORRECT: {name}");
            run.wrong += 1;
            complete = false;
        } else {
            elapsed += t;
        }
        if dst.exists() {
            // Ensure pending writes are flushed outside the timed interval, not system-wide.
            File::open(dst)?.sync_all()?;
            fs::remove_file(dst)?;
        }
        if complete && name == &biggest.0 {
            run.eviction_ok &= prepare(&source, cold)?;
            let rss = cross_bench::peak(&cmd);
            if dst.is_file() {
                if sha(dst)? != *expected {
                    run.wrong += 1;
                    complete = false;
                }
                File::open(dst)?.sync_all()?;
                fs::remove_file(dst)?;
            }
            run.rss = run.rss.max(rss);
        }
    }
    if complete {
        run.whole.push(elapsed);
    }
    Ok(())
}
fn find_binary() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join("tallow"))
            .find(|p| p.is_file())
    })
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut root, mut binary, mut iters, mut cache, mut show) =
        (None, None, 3usize, "both", false);
    let mut out = PathBuf::from("benchmarks/copy-engine/results.json");
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--dataset" => root = Some(PathBuf::from(it.next().ok_or("missing dataset")?)),
            "--binary" => binary = Some(PathBuf::from(it.next().ok_or("missing binary")?)),
            "--iters" => iters = it.next().ok_or("missing iterations")?.parse()?,
            "--cache" => cache = it.next().ok_or("missing cache mode")?,
            "--out" => out = it.next().ok_or("missing output path")?.into(),
            "--json" => show = true,
            "--help" => {
                println!("cargo forge copy-bench --dataset DIR [--binary PATH --iters N --cache warm|cold|both --out PATH] [--json]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    if show {
        println!("{}", fs::read_to_string(out)?);
        return Ok(0);
    }
    if iters == 0 || !matches!(cache, "warm" | "cold" | "both") {
        return Err("invalid iterations or cache mode".into());
    }
    let root = fs::canonicalize(root.ok_or("missing --dataset")?)?;
    let (entries, digest, total) = verified_dataset(&root)?;
    let binary = fs::canonicalize(binary.or_else(find_binary).ok_or("no tallow binary")?)?;
    let binary_sha = sha(&binary)?;
    let binary_str = binary.to_string_lossy().into_owned();
    let candidates = [
        (
            "tallow copy (shipped)",
            vec![binary_str.clone(), "copy".into()],
        ),
        ("coreutils cp", vec!["cp".into()]),
    ];
    let work = Work::new()?;
    let dst = work.0.join("copy.bin");
    let mut acc = BTreeMap::new();
    let modes = if cache == "both" {
        vec!["warm", "cold"]
    } else {
        vec![cache]
    };
    for mode in modes {
        for i in 0..iters {
            let order = if i.is_multiple_of(2) { [0, 1] } else { [1, 0] };
            for j in order {
                let (label, prefix) = &candidates[j];
                let key = format!("{label} [{mode}]");
                let run = acc.entry(key).or_insert_with(|| Runs {
                    rss: -1,
                    eviction_ok: true,
                    ..Runs::default()
                });
                measure(&root, &entries, prefix, &dst, mode == "cold", run)?;
            }
        }
    }
    let floors: BTreeMap<_, _> = candidates
        .iter()
        .map(|(label, prefix)| (*label, floor(&prefix[0])))
        .collect();
    let mut result = json!({"_meta":{
        "harness":"cargo forge copy-bench","binary":binary_str,"binary_sha256":binary_sha,"dataset":root,"dataset_sha256":digest,"dataset_matches_manifest":true,"dataset_bytes":total,
        "kernel":cross_bench::first_line(&["uname","-r"]),"cpu":cross_bench::cpu_model(),"vcpus":std::thread::available_parallelism()?.get(),"loadavg_1_5_15":fs::read_to_string("/proc/loadavg").unwrap_or_default().split_whitespace().take(3).collect::<Vec<_>>(),
        "date_utc":observability::now()?.replace('Z',"+00:00"),"iters":iters,
        "timing":"median wall of complete dataset iterations; peak RSS separate GNU time run (-1 unavailable)",
        "cache_modes":"warm = source read before copy; cold = POSIX_FADV_DONTNEED advisory only, not proof of cold device or physical disk throughput",
        "correctness":"actual source hashes verified before timing; each destination SHA-256 verified; incomplete iterations discarded"
    },"variants":{}});
    let (mut measured, mut wrong) = (false, false);
    for (key, mut run) in acc {
        let (label, mode) = key.rsplit_once(" [").ok_or("invalid variant key")?;
        let cache = mode.trim_end_matches(']');
        if cache == "cold" && !run.eviction_ok {
            result["_meta"]["cold_eviction_failed"] = json!(true);
        }
        wrong |= run.wrong > 0;
        if run.whole.is_empty() {
            result["variants"][&key] = json!({"skipped":true,"cache":cache,"reason":"no complete correct iteration","incorrect_copies":run.wrong,"failed_copies":run.failed});
            continue;
        }
        measured = true;
        let med = median(&mut run.whole);
        let rate = total as f64 / med / 1e9;
        let floor = floors[label];
        let mut record = json!({"runs":run.whole.len(),"median_s":round(med,10000.),"min_s":round(run.whole[0],10000.),"gbps":round(rate,1000.),"peak_rss_kb":run.rss,"incorrect_copies":run.wrong,"failed_copies":run.failed,"bytes_per_run":total,"cache":cache,"cache_advice_succeeded":run.eviction_ok,"spawn_floor_ms_per_process":floor.map(|f|round(f*1000.,1000.)),"processes_per_iteration":entries.len()});
        if let Some(f) = floor {
            let corrected = med - entries.len() as f64 * f;
            if corrected > 0. {
                record["gbps_excluding_spawn"] =
                    json!(round(total as f64 / corrected / 1e9, 1000.));
            }
        }
        result["variants"][&key] = record;
        println!(
            "  {key}: {med:.4}s {rate:.3} GB/s ({} correct iterations)",
            run.whole.len()
        );
    }
    if measured || wrong {
        observability::write(&out, &(serde_json::to_string_pretty(&result)? + "\n"))?;
    }
    Ok(if wrong {
        1
    } else if measured {
        0
    } else {
        2
    })
}
pub fn run(args: &[&str]) -> i32 {
    match run_inner(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn correct_partial_and_corrupt_datasets() {
        let work = Work::new().unwrap();
        let root = work.0.join("data");
        assert_eq!(
            copy_dataset::run(&[
                "--out",
                root.to_str().unwrap(),
                "--total-mb",
                "1",
                "--files",
                "2"
            ]),
            0
        );
        let (entries, _, _) = verified_dataset(&root).unwrap();
        let dst = work.0.join("dst");
        for (body, correct, wrong) in [
            (r#"cp "$1" "$2""#, true, 0),
            (
                r#"case "$1" in *part-001.bin) exit 1;; *) cp "$1" "$2";; esac"#,
                false,
                0,
            ),
            (r#"printf corrupt > "$2""#, false, 2),
        ] {
            let bin = work.0.join("stub");
            fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o700)).unwrap();
            let mut run = Runs {
                rss: -1,
                eviction_ok: true,
                ..Runs::default()
            };
            measure(
                &root,
                &entries,
                &[bin.to_string_lossy().into_owned()],
                &dst,
                false,
                &mut run,
            )
            .unwrap();
            assert_eq!(!run.whole.is_empty(), correct);
            assert_eq!(run.wrong, wrong);
        }
        fs::write(root.join("part-001.bin"), b"tampered").unwrap();
        assert!(verified_dataset(&root).is_err());
    }
}
