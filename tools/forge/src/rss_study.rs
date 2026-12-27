//! Read-only Linux RSS trajectories, with explicit owned-child lifecycle.
use crate::{observability::timestamp, Res};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn read(p: impl AsRef<Path>) -> Option<String> {
    fs::read(p)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}
fn fields(text: &str) -> BTreeMap<&str, &str> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect()
}
fn number(s: Option<&&str>) -> Option<u64> {
    s?.split_whitespace().next()?.parse().ok()
}
fn stat(pid: u32) -> Option<Vec<String>> {
    let s = read(format!("/proc/{pid}/stat"))?;
    Some(
        s.rsplit_once(')')?
            .1
            .split_whitespace()
            .map(str::to_owned)
            .collect(),
    )
}
#[cfg(unix)]
fn cpu(pid: u32) -> Option<f64> {
    let s = stat(pid)?;
    let user = s.get(11)?.parse::<u64>().ok()?;
    let sys = s.get(12)?.parse::<u64>().ok()?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    Some(user.checked_add(sys)? as f64 / hz as f64)
}
#[cfg(not(unix))]
fn cpu(_pid: u32) -> Option<f64> {
    None
}
fn sample(pid: u32) -> Value {
    let Some(s) = read(format!("/proc/{pid}/status")) else {
        return json!({"alive":false});
    };
    let f = fields(&s);
    let fds = fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()
        .map(|d| d.filter_map(Result::ok).count());
    let mut r = json!({"alive":true,"vm_rss_kb":number(f.get("VmRSS")),"vm_size_kb":number(f.get("VmSize")),"threads":number(f.get("Threads")),"cpu_s":cpu(pid),"fds":fds});
    if let Some(sm) = read(format!("/proc/{pid}/smaps_rollup")) {
        let m = fields(&sm);
        for k in ["Rss", "Pss", "Anonymous", "Private_Dirty", "Swap"] {
            if let Some(v) = m
                .get(k)
                .filter(|s| s.split_whitespace().last() == Some("kB"))
                .and_then(|s| number(Some(s)))
            {
                r[format!("{}_kb", k.to_lowercase())] = json!(v);
            }
        }
    }
    r
}
fn system() -> Value {
    let mut r = json!({});
    if let Some(n) =
        read("/proc/loadavg").and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
    {
        r["load1"] = json!(n);
    }
    if let Some(m) = read("/proc/meminfo") {
        if let Some(n) = number(fields(&m).get("MemAvailable")) {
            r["mem_available_mb"] = json!((n as f64 / 1024.0).round_ties_even() as u64);
        }
    }
    r
}
fn skip_pids() -> BTreeSet<u32> {
    let mut p = std::process::id();
    let mut skip = BTreeSet::new();
    for _ in 0..25 {
        if p <= 1 || !skip.insert(p) {
            break;
        }
        let Some(parent) = stat(p).and_then(|s| s.get(1)?.parse().ok()) else {
            break;
        };
        p = parent;
    }
    skip
}
fn resolve(re: Option<&Regex>, skip: &BTreeSet<u32>) -> Res<Vec<(u32, String)>> {
    let Some(re) = re else { return Ok(vec![]) };
    let mut found = vec![];
    for item in fs::read_dir("/proc")? {
        let Ok(item) = item else {
            continue;
        };
        let Some(pid) = item
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if skip.contains(&pid) {
            continue;
        }
        let Some(line) =
            read(item.path().join("cmdline")).map(|s| s.replace('\0', " ").trim().to_owned())
        else {
            continue;
        };
        if line.is_empty() || line.contains("rss_24h.py") || line.contains("rss-24h") {
            continue;
        }
        if re.is_match(&line) {
            found.push((pid, line));
        }
    }
    found.sort_by_key(|x| x.0);
    Ok(found)
}
fn epoch() -> Res<f64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64())
}
fn iso(e: f64) -> String {
    timestamp(e as u64).trim_end_matches('Z').to_owned() + "+00:00"
}
fn merge(target: &mut Value, v: Value) {
    if let Value::Object(m) = v {
        for (k, v) in m {
            target[k] = v;
        }
    }
}
fn row(e: f64, subject: &str, pid: Option<u32>, sys: &Value) -> Value {
    let mut r = json!({"ts":iso(e),"epoch":e,"subject":subject,"pid":pid});
    merge(&mut r, pid.map(sample).unwrap_or(json!({"alive":false})));
    merge(&mut r, sys.clone());
    r
}
fn round(x: f64, places: i32) -> f64 {
    let scale = 10f64.powi(places);
    (x * scale).round_ties_even() / scale
}
fn median(mut a: Vec<u64>) -> Option<u64> {
    a.sort_unstable();
    let n = a.len();
    if n == 0 {
        return None;
    }
    let mid = n / 2;
    Some(if n % 2 == 1 {
        a[mid]
    } else {
        ((a[mid - 1] as u128 + a[mid] as u128) / 2) as u64
    })
}
fn summarise(rows: &[Value]) -> Value {
    let mut groups: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for r in rows {
        groups
            .entry(r["subject"].as_str().unwrap_or("?"))
            .or_default()
            .push(r);
    }
    let mut subs = BTreeMap::new();
    for (s, rs) in groups {
        let pids: BTreeSet<_> = rs
            .iter()
            .filter_map(|r| r["pid"].as_u64().filter(|p| *p > 0))
            .collect();
        let live: Vec<_> = rs
            .iter()
            .filter_map(|r| {
                let rss = r["vm_rss_kb"].as_u64().filter(|n| *n > 0)?;
                let t = r["epoch"].as_f64().filter(|n| n.is_finite())?;
                (r["alive"] == true).then_some((*r, t, rss))
            })
            .collect();
        let mut e = json!({"ticks":rs.len(),"observed":live.len(),"distinct_pids":pids.len(),"restarts_or_replacements":pids.len().saturating_sub(1)});
        if let (Some(first), Some(last)) = (live.first(), live.last()) {
            let rss: Vec<_> = live.iter().map(|x| x.2).collect();
            let span = (last.1 - first.1) / 3600.0;
            let a = median(
                live.iter()
                    .filter(|r| r.1 - first.1 <= 3600.0)
                    .map(|r| r.2)
                    .collect(),
            );
            let b = median(
                live.iter()
                    .filter(|r| last.1 - r.1 <= 3600.0)
                    .map(|r| r.2)
                    .collect(),
            );
            merge(
                &mut e,
                json!({"peak_rss_kb":rss.iter().max(),"min_rss_kb":rss.iter().min(),"last_rss_kb":last.2,"span_hours":round(span,3),"first_hour_median_kb":a,"last_hour_median_kb":b,"verdict":"TOO-SHORT-TO-TREND"}),
            );
            if span >= 2.0 {
                if let (Some(a), Some(b)) = (a.filter(|n| *n > 0), b.filter(|n| *n > 0)) {
                    let delta = b as f64 - a as f64;
                    let pct = delta / a as f64 * 100.0;
                    merge(
                        &mut e,
                        json!({"growth_pct":round(pct,2),"growth_mb_per_h":round(delta/1024.0/span,3),"verdict":if pct.abs()>=5.0{"GROWING"}else{"STABLE"}}),
                    );
                }
            }
            for k in ["anonymous_kb", "pss_kb"] {
                if let Some(v) = last.0.get(k) {
                    e[format!("{k}_last")] = v.clone();
                }
            }
        } else {
            e["verdict"] = json!("NEVER-OBSERVED");
        }
        subs.insert(s, e);
    }
    json!({"samples":rows.len(),"subjects":subs})
}
fn load(path: &Path) -> Res<Vec<Value>> {
    let mut rows = vec![];
    for l in BufReader::new(fs::File::open(path)?).split(b'\n') {
        let l = l?;
        if let Ok(r) = serde_json::from_slice::<Value>(&l) {
            if r.is_object() {
                rows.push(r);
            }
        }
    }
    Ok(rows)
}
fn kb(v: &Value) -> String {
    v.as_u64()
        .map(|n| format!("{:.1} MB", n as f64 / 1024.0))
        .unwrap_or_else(|| "n/a".into())
}
fn report(path: &Path) -> Res<i32> {
    if !path.is_file() {
        return Err(format!("no such file: {}", path.display()).into());
    }
    let r = summarise(&load(path)?);
    if r["samples"] == 0 {
        println!("rss-24h: the file has no samples -- nothing measured, nothing claimed");
        return Ok(2);
    }
    println!("samples: {}", r["samples"]);
    let mut seen = false;
    for (s, e) in r["subjects"].as_object().unwrap() {
        println!(
            "\n{s}\n  ticks {}, observed {}, distinct pids {} (replacements {})",
            e["ticks"], e["observed"], e["distinct_pids"], e["restarts_or_replacements"]
        );
        if e["verdict"] == "NEVER-OBSERVED" {
            println!("  verdict: NEVER-OBSERVED -- the subject was never seen alive");
            continue;
        }
        seen = true;
        println!(
            "  peak RSS {}   min {}   last {}\n  first-hour median {}  ->  last-hour median {}",
            kb(&e["peak_rss_kb"]),
            kb(&e["min_rss_kb"]),
            kb(&e["last_rss_kb"]),
            kb(&e["first_hour_median_kb"]),
            kb(&e["last_hour_median_kb"])
        );
        if let Some(p) = e["growth_pct"].as_f64() {
            println!(
                "  growth {p:+.2}%  ({:+.3} MB/h)",
                e["growth_mb_per_h"].as_f64().unwrap_or(0.0)
            );
        }
        println!("  verdict: {}", e["verdict"].as_str().unwrap_or("?"));
    }
    Ok(if seen { 0 } else { 2 })
}
static STOP: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
extern "C" fn stop_handler(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
#[cfg(unix)]
fn install_signals() -> Res<()> {
    // Signal handlers only perform a lock-free atomic store; no I/O or allocation.
    for sig in [libc::SIGTERM, libc::SIGINT] {
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        act.sa_sigaction = stop_handler as *const () as usize;
        unsafe {
            libc::sigemptyset(&mut act.sa_mask);
            if libc::sigaction(sig, &act, std::ptr::null_mut()) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn install_signals() -> Res<()> {
    Err("RSS sampling requires Linux /proc".into())
}
struct Owned(Child);
impl Drop for Owned {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        // Only the Child we spawned is ever signaled. While unreaped its PID
        // cannot be reassigned to another process.
        #[cfg(unix)]
        unsafe {
            libc::kill(self.0.id() as libc::pid_t, libc::SIGTERM);
        }
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if self.0.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn study(
    out: &Path,
    re: Option<&Regex>,
    duration: Duration,
    interval: Duration,
    spawn: &[(String, Vec<String>)],
    label: Option<&str>,
) -> Res<i32> {
    if !cfg!(target_os = "linux") {
        return Err("RSS sampling requires Linux /proc".into());
    }
    if let Some(p) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(p)?;
    }
    if fs::symlink_metadata(out).is_ok_and(|m| !m.file_type().is_file()) {
        return Err("output must be a regular file".into());
    }
    STOP.store(false, Ordering::Relaxed);
    install_signals()?;
    let mut f = OpenOptions::new().create(true).append(true).open(out)?;
    let mut procs = vec![];
    for (name, args) in spawn {
        let c = Command::new(&args[0])
            .args(&args[1..])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        println!("spawned subject '{name}' as pid {}", c.id());
        procs.push((name, Owned(c)));
    }
    let skip = skip_pids();
    let start = Instant::now();
    let mut ticks = 0usize;
    let mut observed = false;
    while !STOP.load(Ordering::Relaxed) && start.elapsed() < duration {
        let e = epoch()?;
        let sys = system();
        let mut seen = 0;
        let matched = resolve(re, &skip)?;
        let owned_ids: BTreeSet<_> = procs.iter().map(|(_, c)| c.0.id()).collect();
        let mut emit = |r: Value| -> Res<()> {
            if r["alive"] == true && r["vm_rss_kb"].as_u64().is_some_and(|n| n > 0) {
                observed = true;
                seen += 1;
            }
            writeln!(f, "{}", serde_json::to_string(&r)?)?;
            Ok(())
        };
        for (pid, line) in matched {
            if owned_ids.contains(&pid) {
                continue;
            }
            let short: String = line.chars().take(120).collect();
            emit(row(e, label.unwrap_or(&short), Some(pid), &sys))?;
        }
        for (name, c) in &mut procs {
            let pid = c.0.id();
            if let Some(status) = c.0.try_wait()? {
                emit(
                    json!({"ts":iso(e),"epoch":e,"subject":name,"pid":pid,"alive":false,"exit_code":status.code()}),
                )?;
            } else {
                emit(row(e, name, Some(pid), &sys))?;
            }
        }
        f.flush()?;
        ticks += 1;
        if ticks % 10 == 1 {
            println!(
                "  tick {ticks}: {seen} live subject(s), t+{:.1} min",
                start.elapsed().as_secs_f64() / 60.0
            );
            std::io::stdout().flush()?;
        }
        let wake = Instant::now() + interval.min(duration.saturating_sub(start.elapsed()));
        while Instant::now() < wake && !STOP.load(Ordering::Relaxed) {
            thread::sleep(
                Duration::from_secs(1).min(wake.saturating_duration_since(Instant::now())),
            );
        }
    }
    drop(procs);
    println!("study finished after {ticks} tick(s) at {}", iso(epoch()?));
    Ok(if observed {
        0
    } else {
        println!("rss-24h: no subject observed -- nothing measured, nothing claimed");
        2
    })
}
fn self_test() -> Res<i32> {
    let mut entropy = [0; 16];
    getrandom::getrandom(&mut entropy).map_err(|e| e.to_string())?;
    let path =
        std::env::temp_dir().join(format!("tallow-rss-{:032x}", u128::from_ne_bytes(entropy)));
    fs::create_dir(&path)?;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(path.clone());
    let a = Owned(Command::new("sleep").arg("20").spawn()?);
    let b = Owned(Command::new("sleep").arg("21").spawn()?);
    let ap = a.0.id();
    let bp = b.0.id();
    let out = path.join("probe.jsonl");
    let code = study(
        &out,
        Some(&Regex::new(r"sleep 20$")?),
        Duration::from_secs(6),
        Duration::from_secs(2),
        &[],
        Some("self-test"),
    )?;
    let rows = load(&out)?;
    let pids: BTreeSet<_> = rows.iter().filter_map(|r| r["pid"].as_u64()).collect();
    let live: Vec<_> = rows.iter().filter(|r| r["alive"] == true).collect();
    println!(
        "sampler: {} tick row(s), {} live row(s), pids={pids:?}",
        rows.len(),
        live.len()
    );
    let mut ok = code == 0
        && pids.contains(&(ap as u64))
        && !pids.contains(&(bp as u64))
        && live
            .iter()
            .all(|r| r["vm_rss_kb"].as_u64().is_some_and(|n| n > 0))
        && live.iter().any(|r| r.get("pss_kb").is_some());
    drop(a);
    drop(b);
    let t = epoch()?;
    let mut synth = vec![];
    for i in 0..240 {
        for (name, pid, rss) in [
            ("flat", 1, 10240),
            (
                "climb",
                2,
                ((10.0 + 10.0 * i as f64 / 239.0) * 1024.0) as u64,
            ),
        ] {
            synth.push(json!({"epoch":t+i as f64*60.0,"subject":name,"pid":pid,"alive":true,"vm_rss_kb":rss}));
        }
    }
    for i in 0..8 {
        synth.push(json!({"epoch":t+i as f64*10.0,"subject":"brief","pid":3,"alive":true,"vm_rss_kb":5120}));
    }
    synth.push(json!({"epoch":t,"subject":"ghost","pid":null,"alive":false}));
    let r = summarise(&synth);
    for (name, expected) in [
        ("flat", "STABLE"),
        ("climb", "GROWING"),
        ("brief", "TOO-SHORT-TO-TREND"),
        ("ghost", "NEVER-OBSERVED"),
    ] {
        println!("report: {name} verdict {}", r["subjects"][name]["verdict"]);
        ok &= r["subjects"][name]["verdict"] == expected;
    }
    ok &= r["subjects"]["climb"]["peak_rss_kb"] == 20480;
    println!("self-test: {}", if ok { "PASS" } else { "FAIL" });
    Ok(if ok { 0 } else { 1 })
}
fn exec(args: &[&str]) -> Res<i32> {
    let (
        mut pats,
        mut spawn,
        mut out,
        mut rep,
        mut duration,
        mut interval,
        mut label,
        mut selftest,
    ) = (vec![], vec![], None, None, 24.0f64, 60.0f64, None, false);
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--help" | "-h" => {
                println!("usage: cargo forge rss-24h [--match REGEX --spawn LABEL::COMMAND --out FILE --duration HOURS --interval SECONDS --label NAME] [--report FILE] [--self-test]");
                return Ok(0);
            }
            "--match" => {
                let p = it.next().ok_or("missing match expression")?;
                if !p.is_empty() {
                    pats.push(format!("(?:{p})"));
                }
            }
            "--spawn" => {
                let s = it.next().ok_or("missing spawn specification")?;
                let (l, c) = s.split_once("::").ok_or("--spawn wants label::command")?;
                let a: Vec<String> = c.split_whitespace().map(str::to_owned).collect();
                if l.is_empty() || a.is_empty() {
                    return Err("--spawn wants nonempty label and command".into());
                }
                spawn.push((l.to_owned(), a));
            }
            "--out" => out = Some(it.next().ok_or("missing out")?),
            "--report" => rep = Some(it.next().ok_or("missing report")?),
            "--duration" => duration = it.next().ok_or("missing duration")?.parse()?,
            "--interval" => interval = it.next().ok_or("missing interval")?.parse()?,
            "--label" => label = it.next(),
            "--self-test" => selftest = true,
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    if selftest {
        return self_test();
    }
    if let Some(p) = rep {
        return report(Path::new(p));
    }
    let out = out.ok_or("--out is required for a study")?;
    if pats.is_empty() && spawn.is_empty() {
        return Err("give at least one --match or --spawn".into());
    }
    if !duration.is_finite() || !interval.is_finite() || duration <= 0.0 || interval <= 0.0 {
        return Err("duration and interval must be positive finite numbers".into());
    }
    let duration = Duration::try_from_secs_f64(duration * 3600.0)?;
    let interval = Duration::try_from_secs_f64(interval)?;
    let re = if pats.is_empty() {
        None
    } else {
        Some(Regex::new(&pats.join("|"))?)
    };
    study(
        Path::new(out),
        re.as_ref(),
        duration,
        interval,
        &spawn,
        label.filter(|s| !s.is_empty()),
    )
}
pub(crate) fn run(args: &[&str]) -> i32 {
    match exec(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rss-24h: {e}");
            3
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn trajectory_verdicts_and_replacements() {
        let mut rows = vec![];
        for i in 0..240 {
            for (s, rss) in [
                ("flat", 10240),
                ("growing", 10240 + i * 43),
                ("shrinking", 20480 - i * 43),
            ] {
                rows.push(json!({"epoch":i*60,"subject":s,"pid":if i<120{10}else{11},"alive":true,"vm_rss_kb":rss,"pss_kb":100,"anonymous_kb":200}));
            }
        }
        rows.extend([
            json!({"epoch":0,"subject":"short","pid":20,"alive":true,"vm_rss_kb":123}),
            json!({"epoch":1,"subject":"ghost","pid":null,"alive":false}),
        ]);
        let r = summarise(&rows);
        assert_eq!(r["samples"], 722);
        let s = &r["subjects"];
        assert_eq!(s["flat"]["verdict"], "STABLE");
        assert_eq!(s["growing"]["verdict"], "GROWING");
        assert_eq!(s["shrinking"]["verdict"], "GROWING");
        assert_eq!(s["short"]["verdict"], "TOO-SHORT-TO-TREND");
        assert_eq!(s["ghost"]["verdict"], "NEVER-OBSERVED");
        assert_eq!(s["flat"]["restarts_or_replacements"], 1);
        assert_eq!(s["flat"]["peak_rss_kb"], 10240);
        assert_eq!(s["flat"]["pss_kb_last"], 100);
        assert_eq!(s["flat"]["anonymous_kb_last"], 200);
    }
    #[test]
    fn median_even_and_odd() {
        assert_eq!(median(vec![9, 2, 3]), Some(3));
        assert_eq!(median(vec![2, 5]), Some(3));
        assert_eq!(median(vec![]), None);
    }
}
