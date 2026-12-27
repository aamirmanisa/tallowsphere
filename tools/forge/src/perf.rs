use super::{capture, Res};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

fn hash(path: &Path) -> Res<String> {
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
fn relative(path: &Path) -> Res<String> {
    if path
        .components()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!("expected repository-relative path: {}", path.display()).into());
    }
    Ok(path.to_str().ok_or("non-UTF8 path")?.replace('\\', "/"))
}
fn members(files: &[PathBuf]) -> Res<BTreeMap<String, String>> {
    let root = env::current_dir()?.canonicalize()?;
    let mut out = BTreeMap::new();
    for p in files {
        let key = relative(p)?;
        if !p.is_file() || !p.canonicalize()?.starts_with(&root) {
            return Err(format!("invalid corpus member {key}").into());
        }
        out.insert(key, hash(p)?);
    }
    if out.is_empty() {
        return Err("empty corpus".into());
    }
    Ok(out)
}
fn aggregate(m: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    for (p, d) in m {
        h.update(p.as_bytes());
        h.update(b"\0");
        h.update(d.as_bytes());
        h.update(b"\n")
    }
    format!("{:x}", h.finalize())
}
fn pinned(path: &str) -> Res<Vec<PathBuf>> {
    let doc: Value = serde_json::from_slice(&fs::read(path)?)?;
    let expected = doc["members"]
        .as_object()
        .ok_or("manifest has no members")?;
    let files = expected.keys().map(PathBuf::from).collect::<Vec<_>>();
    let actual = members(&files)?;
    if serde_json::to_value(&actual)? != doc["members"]
        || doc["sha256"] != aggregate(&actual)
        || doc["files"] != files.len()
        || doc["schema"] != "tallow-bench-corpus/1"
    {
        return Err("pinned corpus drift; re-pin deliberately".into());
    }
    Ok(files)
}
fn file_glob(pattern: &str) -> Res<Vec<PathBuf>> {
    let mut files = glob::glob(pattern)?.collect::<Result<Vec<_>, _>>()?;
    files.sort();
    if files.is_empty() {
        return Err(format!("no files match {pattern}").into());
    }
    Ok(files)
}
fn now() -> Res<String> {
    Ok(capture("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"])?
        .trim()
        .to_owned())
}
pub(super) fn write(path: &Path, doc: &Value) -> Res<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?
    }
    fs::write(path, format!("{}\n", serde_json::to_string_pretty(doc)?))?;
    Ok(())
}
fn pin(args: &[&str]) -> Res<()> {
    let (mut source, mut dest, mut check) = ("examples/*.tl", "benchmarks/corpus", false);
    let mut i = args.iter();
    while let Some(a) = i.next() {
        match *a {
            "--check" => check = true,
            "--from-glob" => source = i.next().ok_or("missing glob")?,
            "--dest" => dest = i.next().ok_or("missing destination")?,
            _ => return Err("invalid pin option".into()),
        }
    }
    let dir = Path::new(dest);
    relative(dir)?;
    let path = dir.join("manifest.json");
    if check {
        let f = pinned(path.to_str().ok_or("non-UTF8 manifest")?)?;
        println!("{} pinned files verified", f.len());
        return Ok(());
    }
    if path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err("symlink manifest destination".into());
    }
    let sources = file_glob(source)?;
    members(&sources)?;
    if !dir.starts_with("benchmarks") || dir == Path::new("benchmarks") {
        return Err("destination must be a directory within benchmarks".into());
    }
    let mut names = BTreeSet::new();
    for s in &sources {
        if s.extension().is_none_or(|e| e != "tl")
            || s.starts_with(dir)
            || !names.insert(s.file_name().ok_or("missing name")?.to_owned())
        {
            return Err("pin requires distinct .tl sources outside the destination".into());
        }
    }
    fs::create_dir_all(dir)?;
    if !dir
        .canonicalize()?
        .starts_with(env::current_dir()?.join("benchmarks").canonicalize()?)
    {
        return Err("destination outside benchmarks".into());
    }
    for s in &sources {
        let p = dir.join(s.file_name().unwrap());
        if p.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err("symlink in destination".into());
        }
    }
    for e in fs::read_dir(dir)? {
        let e = e?;
        if e.path().extension().is_some_and(|s| s == "tl") && !names.contains(&e.file_name()) {
            fs::remove_file(e.path())?
        }
    }
    for s in sources {
        fs::copy(&s, dir.join(s.file_name().unwrap()))?;
    }
    let files = names.into_iter().map(|n| dir.join(n)).collect::<Vec<_>>();
    let m = members(&files)?;
    write(
        &path,
        &json!({"schema":"tallow-bench-corpus/1","pinned_at":now()?,"source_glob":source,"files":m.len(),"sha256":aggregate(&m),"members":m}),
    )?;
    println!("Pinned {} files", files.len());
    Ok(())
}
fn profile(bin: &Path, explicit: Option<&str>) -> String {
    if let Some(s) = explicit {
        return s.to_owned();
    }
    let canonical = bin.canonicalize().unwrap_or_else(|_| bin.to_path_buf());
    for p in ["release", "debug", "max"] {
        if canonical.components().any(|c| c.as_os_str() == p) {
            return p.into();
        }
    }
    "unknown".into()
}
fn check(bin: &Path, file: &Path, mode: &str) -> Res<(f64, bool)> {
    let start = Instant::now();
    let status = Command::new("timeout")
        .args(["-k", "5", "120"])
        .arg(bin)
        .args(["check", "--format", "json", "-q", "--parser-mode", mode])
        .arg(file)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    let ms = start.elapsed().as_secs_f64() * 1000.;
    if status.code().is_none_or(|c| c >= 124) {
        return Err(format!(
            "compiler infrastructure failure {status} for {}",
            file.display()
        )
        .into());
    }
    Ok((ms, status.success()))
}
fn rounded(n: f64, d: f64) -> f64 {
    (n * d).round() / d
}
fn median(samples: &mut [f64]) -> f64 {
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    if n.is_multiple_of(2) {
        (samples[n / 2 - 1] + samples[n / 2]) / 2.
    } else {
        samples[n / 2]
    }
}
fn rss(bin: &Path, file: &Path) -> Option<f64> {
    let o = Command::new("timeout")
        .args(["-k", "5", "120", "/usr/bin/time", "-f", "%M"])
        .arg(bin)
        .args(["check", "-q"])
        .arg(file)
        .output()
        .ok()?;
    if o.status.code().is_none_or(|c| c >= 124) {
        return None;
    }
    let s = String::from_utf8_lossy(&o.stderr);
    s.lines()
        .rev()
        .find_map(|l| l.trim().parse::<u64>().ok())
        .map(|n| rounded(n as f64 / 1024., 10.))
}
fn environment() -> Res<Value> {
    let cpu = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpu
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            let k = k.trim().to_ascii_lowercase();
            matches!(k.as_str(), "model name" | "hardware" | "model" | "cpu part")
                .then_some(v.trim())
        })
        .unwrap_or("unknown");
    let load = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let load = load
        .split_whitespace()
        .take(3)
        .filter_map(|s| s.parse::<f64>().ok())
        .map(|n| rounded(n, 100.))
        .collect::<Vec<_>>();
    Ok(
        json!({"kernel":capture("uname",&["-r"])?.trim(),"arch":capture("uname",&["-m"])?.trim(),"cpu":model,"cpus":std::thread::available_parallelism()?.get(),"loadavg":load}),
    )
}
struct Measure<'a> {
    bin: &'a Path,
    files: &'a [PathBuf],
    source: &'a str,
    mode: &'a str,
    iters: usize,
    warmup: usize,
    profile: Option<&'a str>,
}
fn measure(m: Measure<'_>) -> Res<Value> {
    if m.iters == 0 || m.files.is_empty() {
        return Err("no measurement iterations or files".into());
    }
    let hashes = members(m.files)?;
    for file in m.files {
        for _ in 0..m.warmup {
            check(m.bin, file, m.mode)?;
        }
    }
    let (mut all, mut per, mut ok, mut total) = (vec![], BTreeMap::new(), 0, 0.);
    for file in m.files {
        let mut times = vec![];
        let mut good = true;
        for _ in 0..m.iters {
            let (ms, success) = check(m.bin, file, m.mode)?;
            times.push(ms);
            good &= success;
        }
        let med = median(&mut times);
        let med = rounded(med, 1000.);
        ok += usize::from(good);
        total += med;
        all.extend(times);
        per.insert(relative(file)?, json!({"ok":good,"median_ms":med}));
    }
    let med = median(&mut all);
    let n = all.len();
    let metrics = json!({"files_total":m.files.len(),"files_ok":ok,"success_rate":rounded(ok as f64/m.files.len() as f64,10000.),"unresolved":m.files.len()-ok,"check_ms_median":rounded(med,1000.),"check_ms_min":rounded(all[0],1000.),"check_ms_p95":rounded(all[(0.95*(n-1)as f64).round_ties_even() as usize],1000.),"check_ms_max":rounded(all[n-1],1000.),"throughput_files_per_s":rounded(m.files.len()as f64/(total/1000.),1000.),"peak_rss_mb":rss(m.bin,&m.files[0])});
    if members(m.files)? != hashes {
        return Err("corpus changed during measurement".into());
    }
    let version = Command::new("timeout")
        .args(["30"])
        .arg(m.bin)
        .arg("--version")
        .output()?;
    if !version.status.success() {
        return Err("cannot read version".into());
    }
    let version = String::from_utf8(if version.stdout.is_empty() {
        version.stderr
    } else {
        version.stdout
    })?;
    Ok(
        json!({"schema":"tallow-bench/1","generated_at":now()?,"binary":{"path":m.bin,"sha256":hash(m.bin)?,"profile":profile(m.bin,m.profile),"version_raw":version.lines().next().unwrap_or("")},"corpus":{"glob":m.source,"files":m.files.len(),"sha256":aggregate(&hashes)},"environment":environment()?,"params":{"iters":m.iters,"warmup":m.warmup,"parser_mode":m.mode},"metrics":metrics,"per_file":per}),
    )
}
fn compiler(args: &[&str]) -> Res<()> {
    let (mut bin, mut glob, mut manifest, mut explicit, mut iters, mut warmup, mut mode, mut out) = (
        None,
        "examples/*.tl",
        None,
        None,
        5,
        2,
        "recover",
        "benchmarks/out/current.json",
    );
    let mut args = args.iter();
    while let Some(a) = args.next() {
        let v = *args.next().ok_or("missing option value")?;
        match *a {
            "--tallow" => bin = Some(PathBuf::from(v)),
            "--corpus-glob" => glob = v,
            "--corpus-manifest" => manifest = Some(v),
            "--build-profile" => explicit = Some(v),
            "--iters" => iters = v.parse()?,
            "--warmup" => warmup = v.parse()?,
            "--parser-mode" => mode = v,
            "--out" => out = v,
            _ => return Err("unknown compiler option".into()),
        }
    }
    if !matches!(mode, "recover" | "fast")
        || explicit.is_some_and(|s| !matches!(s, "release" | "debug" | "max"))
    {
        return Err("invalid mode/profile".into());
    }
    let bin = bin
        .or_else(|| env::var_os("TALLOW_BIN").map(PathBuf::from))
        .or_else(|| {
            [
                "target/release/tallow",
                "target/debug/tallow",
                "/usr/local/bin/tallow",
            ]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
        })
        .ok_or("build tallow or pass --tallow")?;
    let bin = bin.canonicalize()?;
    let files = if let Some(path) = manifest {
        pinned(path)?
    } else {
        file_glob(glob)?
    };
    let result = measure(Measure {
        bin: &bin,
        files: &files,
        source: manifest.unwrap_or(glob),
        mode,
        iters,
        warmup,
        profile: explicit,
    })?;
    write(Path::new(out), &result)?;
    println!("{}", serde_json::to_string_pretty(&result["metrics"])?);
    Ok(())
}
pub fn run(args: &[&str]) -> Res<()> {
    match args {
        ["pin", rest @ ..] => pin(rest),
        ["compiler", rest @ ..] => compiler(rest),
        ["profile-ab"] => profile_ab(),
        _ => Err("cargo forge perf pin|compiler".into()),
    }
}
#[test]
fn statistics() {
    assert_eq!(median(&mut [3., 1., 2.]), 2.);
    assert_eq!(median(&mut [4., 1.]), 2.5);
    assert!(relative(Path::new("../bad")).is_err());
}
#[test]
fn pinned_corpus_matches() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest: Value =
        serde_json::from_slice(&fs::read(base.join("benchmarks/corpus/manifest.json")).unwrap())
            .unwrap();
    let m = manifest["members"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(p, v)| (p.clone(), v.as_str().unwrap().to_owned()))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(aggregate(&m), manifest["sha256"].as_str().unwrap());
    for (p, d) in m {
        assert_eq!(hash(&base.join(p)).unwrap(), d)
    }
}

fn profile_ab() -> Res<()> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let version = Command::new(&cargo).arg("--version").output()?;
    if !version.status.success() {
        return Err("cargo unavailable".into());
    }
    let version = String::from_utf8(version.stdout)?;
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "target".into());
    let files = file_glob("examples/*.tl")?;
    let mut profiles = BTreeMap::new();
    let mut all_good = true;
    for prof in ["release", "max"] {
        let start = Instant::now();
        let status = Command::new(&cargo)
            .args(["build", "--locked", "--profile", prof, "--bin", "tallow"])
            .status()?;
        let wall = rounded(start.elapsed().as_secs_f64(), 10.);
        if !status.success() {
            all_good = false;
            profiles.insert(prof, json!({"build_ok":false,"build_wall_s":wall}));
            continue;
        }
        let bin = target.join(prof).join("tallow");
        let size = bin.metadata()?.len();
        let mut entry = json!({"build_ok":true,"build_wall_s":wall,"binary":bin,"binary_bytes":size,"binary_mb":rounded(size as f64/1e6,10.)});
        match measure(Measure {
            bin: &bin,
            files: &files,
            source: "examples/*.tl",
            mode: "recover",
            iters: 3,
            warmup: 1,
            profile: Some(prof),
        }) {
            Ok(doc) => {
                write(
                    &PathBuf::from(format!("benchmarks/out/ab-{prof}.json")),
                    &doc,
                )?;
                entry["metrics"] = doc["metrics"].clone()
            }
            Err(e) => {
                entry["metrics"] = Value::Null;
                entry["harness_error"] = json!(e.to_string());
                all_good = false
            }
        }
        println!("{prof}: {wall}s, {size} bytes");
        profiles.insert(prof, entry);
    }
    write(
        Path::new("benchmarks/out/profile-ab.json"),
        &json!({"schema":"tallow-profile-ab/1","generated_at":now()?,"cargo":version.trim(),"profiles":profiles}),
    )?;
    if all_good {
        Ok(())
    } else {
        Err("profile A/B incomplete".into())
    }
}
