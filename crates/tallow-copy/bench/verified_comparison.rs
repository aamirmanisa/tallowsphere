// Verified-vs-verified comparison: the table in docs/PERFORMANCE-ANALYSIS.md.
//
// `bench.rs` compares each tool to the others without saying whether they
// verify, which measures the guarantee rather than the copy. `cp -a` and
// `rsync -a` do not read the bytes back; a verified tool does. This harness
// labels every row.
//
//   rustc --edition 2021 -O bench/verified_comparison.rs -o /tmp/verified-comparison
//   TALLOW=/path/to/tallow \
//   TALLOWX=/path/to/tallowx.tl \
//   NATIVE=/path/to/built/tallowx \
//   BENCH_DIR=/path/with/big.bin/and/tree \
//   /tmp/verified-comparison
//
// `BENCH_DIR` must contain `big.bin` (one large file) and `tree/` (a
// directory of small files); `bench.rs` generates both if you point it at
// the same directory.

use std::path::PathBuf;
use std::process::{exit, Command, Stdio};
use std::time::Instant;

enum Cmd {
    Argv(Vec<String>),
    Shell(String),
}

fn timed(cmd: &Cmd) -> Result<f64, String> {
    let t0 = Instant::now();
    let status = match cmd {
        Cmd::Argv(v) => Command::new(&v[0])
            .args(&v[1..])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        Cmd::Shell(s) => Command::new("bash")
            .arg("-c")
            .arg(s)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    }
    .map_err(|e| format!("spawn: {e}"))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !status.success() {
        let shown = match cmd {
            Cmd::Argv(v) => v.join(" "),
            Cmd::Shell(s) => s.clone(),
        };
        return Err(format!(
            "failed ({}): {}",
            status.code().unwrap_or(-1),
            shown.chars().take(120).collect::<String>()
        ));
    }
    Ok(ms)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn bench(runs: usize, cases: Vec<(&str, bool, Box<dyn Fn()>, Cmd)>) {
    let mut rows: Vec<(&str, bool, f64)> = Vec::new();
    for (label, verifies, setup, cmd) in &cases {
        let mut times = Vec::new();
        for _ in 0..runs {
            setup();
            match timed(cmd) {
                Ok(ms) => times.push(ms),
                Err(e) => {
                    println!("  {label}: {e}");
                    break;
                }
            }
        }
        if !times.is_empty() {
            rows.push((label, *verifies, median(times)));
        }
    }
    if rows.is_empty() {
        return;
    }
    let base = rows.iter().map(|r| r.2).fold(f64::INFINITY, f64::min);
    rows.sort_by(|a, b| a.2.partial_cmp(&b.2).unwrap());
    for (label, verifies, med) in rows {
        let flag = if verifies { "verified  " } else { "unverified" };
        println!("  {label:<32} {flag} {med:8.1} ms   x{:5.2}", med / base);
    }
}

fn main() {
    let work = PathBuf::from(std::env::var("BENCH_DIR").unwrap_or_else(|_| "/tmp/txbench".into()));
    let big = work.join("big.bin").to_string_lossy().to_string();
    let tree = work.join("tree").to_string_lossy().to_string();
    let out = work.join("out.bin");
    let outtree = work.join("outtree");
    let out_s = out.to_string_lossy().to_string();
    let outtree_s = outtree.to_string_lossy().to_string();
    let tallow = std::env::var("TALLOW").unwrap_or_else(|_| "tallow".into());
    let tallowx = std::env::var("TALLOWX").unwrap_or_else(|_| "tallowx.tl".into());
    let native = match std::env::var("NATIVE") {
        Ok(n) if !n.is_empty() => n,
        _ => {
            eprintln!("set NATIVE to a tallowx binary built with scripts/build-native.sh");
            exit(1);
        }
    };
    let runs: usize = std::env::var("RUNS").ok().and_then(|v| v.parse().ok()).unwrap_or(3);

    let rm_bin = {
        let out = out.clone();
        move || {
            let _ = std::fs::remove_file(&out);
        }
    };
    let rm_tree = {
        let outtree = outtree.clone();
        move || {
            let _ = std::fs::remove_dir_all(&outtree);
        }
    };
    // Each case needs its own setup closure; rebuild per case.
    let mk_rm_bin = || {
        let out = out.clone();
        Box::new(move || {
            let _ = std::fs::remove_file(&out);
        }) as Box<dyn Fn()>
    };
    let mk_rm_tree = || {
        let outtree = outtree.clone();
        Box::new(move || {
            let _ = std::fs::remove_dir_all(&outtree);
        }) as Box<dyn Fn()>
    };
    let _ = (rm_bin, rm_tree);

    println!("== A: one large file (all verified except cp/rsync plain)");
    bench(
        runs,
        vec![
            ("cp -a", false, mk_rm_bin(), Cmd::Argv(vec!["cp".into(), "-a".into(), big.clone(), out_s.clone()])),
            (
                "cp -a + sha256sum both",
                true,
                mk_rm_bin(),
                Cmd::Shell(format!("cp -a {big} {out_s} && sha256sum {big} {out_s}")),
            ),
            (
                "rsync -a --checksum",
                true,
                mk_rm_bin(),
                Cmd::Argv(vec!["rsync".into(), "-a".into(), "--checksum".into(), big.clone(), out_s.clone()]),
            ),
            (
                "tallowx native",
                true,
                mk_rm_bin(),
                Cmd::Argv(vec![native.clone(), "copy".into(), big.clone(), out_s.clone()]),
            ),
            (
                "tallowx interpret",
                true,
                mk_rm_bin(),
                Cmd::Argv(vec![
                    tallow.clone(),
                    "run".into(),
                    "--interpret".into(),
                    tallowx.clone(),
                    "--".into(),
                    "copy".into(),
                    big.clone(),
                    out_s.clone(),
                ]),
            ),
        ],
    );

    println!("\n== B: many small files (all verified except cp/rsync plain)");
    bench(
        runs,
        vec![
            ("cp -a", false, mk_rm_tree(), Cmd::Argv(vec!["cp".into(), "-a".into(), tree.clone(), outtree_s.clone()])),
            (
                "rsync -a --checksum",
                true,
                mk_rm_tree(),
                Cmd::Argv(vec![
                    "rsync".into(),
                    "-a".into(),
                    "--checksum".into(),
                    format!("{tree}/"),
                    format!("{outtree_s}/"),
                ]),
            ),
            (
                "tallowx native",
                true,
                mk_rm_tree(),
                Cmd::Argv(vec![native.clone(), "copy".into(), tree.clone(), outtree_s.clone()]),
            ),
            (
                "tallowx interpret",
                true,
                mk_rm_tree(),
                Cmd::Argv(vec![
                    tallow.clone(),
                    "run".into(),
                    "--interpret".into(),
                    tallowx.clone(),
                    "--".into(),
                    "copy".into(),
                    tree.clone(),
                    outtree_s.clone(),
                ]),
            ),
        ],
    );
}
