// Benchmark tallowx against cp and rsync.
//
// Two datasets, both generated if missing:
//
//   A. one 256 MiB file              — bulk throughput
//   B. 2,000 small files / 40 dirs   — per-file and metadata cost
//
// Every command copies into a freshly removed destination. Three runs each;
// the median is reported. Integrity is checked once per tool, after the last
// run (sha256 for A, recursive diff for B), so a fast number from a broken
// copy cannot reach the table.
//
//   rustc --edition 2021 -O bench/bench.rs -o /tmp/tallowx-bench && /tmp/tallowx-bench
//   TALLOWX_BENCH_DIR=/mnt/nas/bench /tmp/tallowx-bench
//
// Point TALLOWX_BENCH_DIR at the filesystem you care about (a NAS mount,
// say); the default is a fresh temp directory on the current filesystem.
// Paths (tallowx.tl, results.json) resolve relative to the repo root,
// found from the current directory or TALLOWX_REPO.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::time::Instant;

const RUNS: usize = 3;
const BIG_MIB: u64 = 256;
const SMALL_DIRS: usize = 40;
const SMALL_FILES: usize = 50;

fn repo_root() -> PathBuf {
    if let Ok(r) = std::env::var("TALLOWX_REPO") {
        return PathBuf::from(r);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("tallowx.tl").is_file() {
        return cwd;
    }
    if cwd.join("../tallowx.tl").is_file() {
        return cwd.join("..");
    }
    cwd
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join(name))
        .find(|p| p.is_file())
}

fn timed(cmd: &[String]) -> Result<f64, String> {
    let t0 = Instant::now();
    let status = Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("{}: {e}", cmd.join(" ")))?;
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !status.success() {
        return Err(format!(
            "{} exited {}",
            cmd.join(" "),
            status.code().unwrap_or(-1)
        ));
    }
    Ok(ms)
}

fn urandom(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut v = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut v);
    }
    v
}

fn make_big(path: &Path) {
    if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) == BIG_MIB << 20 {
        return;
    }
    let mut fh = std::fs::File::create(path).expect("create big.bin");
    for _ in 0..BIG_MIB {
        fh.write_all(&urandom(1 << 20)).expect("write big.bin");
    }
}

/// Deterministic PRNG matching the old harness's intent (seeded sizes);
/// exact sequence need not match Python's random.Random(7).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

fn count_files(root: &Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                n += count_files(&p);
            } else {
                n += 1;
            }
        }
    }
    n
}

fn make_tree(root: &Path) {
    if root.is_dir() && count_files(root) == SMALL_DIRS * SMALL_FILES {
        return;
    }
    let _ = std::fs::remove_dir_all(root);
    let mut rnd = Rng(7);
    let sizes = [1024usize, 2048, 4096, 8192];
    for d in 0..SMALL_DIRS {
        let sub = root.join(format!("dir{d:02}"));
        std::fs::create_dir_all(&sub).expect("mkdir tree");
        for f in 0..SMALL_FILES {
            let size = sizes[(rnd.next() % 4) as usize];
            std::fs::write(sub.join(format!("f{f:03}.bin")), urandom(size)).expect("write small");
        }
    }
}

fn remove_any(p: &Path) {
    if p.is_dir() {
        let _ = std::fs::remove_dir_all(p);
    } else if p.exists() {
        let _ = std::fs::remove_file(p);
    }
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

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

fn fmt_num(x: f64) -> String {
    // Match json.dump of round(t, 1): shortest form, .0 kept for integers.
    let s = format!("{x:.1}");
    s
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

struct Row {
    tool: String,
    runs_ms: Vec<f64>,
    median_ms: f64,
    integrity_ok: bool,
}

fn bench(
    label: &str,
    src: &Path,
    dst: &Path,
    cmds: &[(&str, Box<dyn Fn(&str, &str) -> Vec<String>>)],
    integrity: &dyn Fn(&Path, &Path) -> bool,
) -> (String, Vec<Row>) {
    let mut rows = Vec::new();
    for (name, mk) in cmds {
        let mut times = Vec::new();
        for _ in 0..RUNS {
            remove_any(dst);
            match timed(&mk(&src.to_string_lossy(), &dst.to_string_lossy())) {
                Ok(ms) => times.push(ms),
                Err(e) => {
                    eprintln!("{e}");
                    exit(1);
                }
            }
        }
        let ok = integrity(src, dst);
        rows.push(Row {
            tool: name.to_string(),
            median_ms: round1(median(times.clone())),
            runs_ms: times.iter().map(|t| round1(*t)).collect(),
            integrity_ok: ok,
        });
        remove_any(dst);
    }
    (label.to_string(), rows)
}

fn dataset_json(label: &str, rows: &[Row], indent: &str) -> String {
    let mut s = format!("{indent}{{\n{indent}  \"dataset\": \"{}\",\n{indent}  \"rows\": [", json_escape(label));
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let runs: Vec<String> = r.runs_ms.iter().map(|t| fmt_num(*t)).collect();
        s.push_str(&format!(
            "\n{indent}    {{\n{indent}      \"tool\": \"{}\",\n{indent}      \"runs_ms\": [\n{indent}        {}\n{indent}      ],\n{indent}      \"median_ms\": {},\n{indent}      \"integrity_ok\": {}\n{indent}    }}",
            json_escape(&r.tool),
            runs.join(&format!(",\n{indent}        ")),
            fmt_num(r.median_ms),
            r.integrity_ok
        ));
    }
    s.push_str(&format!("\n{indent}  ]\n{indent}}}"));
    s
}

fn main() {
    let tallow = match which("tallow") {
        Some(t) => t.to_string_lossy().to_string(),
        None => {
            eprintln!("tallow not on PATH (install the engine first)");
            exit(1);
        }
    };
    let root = repo_root();
    let tallowx = root.join("tallowx.tl").to_string_lossy().to_string();
    let out_path = root.join("bench/results.json");

    let work = match std::env::var("TALLOWX_BENCH_DIR") {
        Ok(w) => PathBuf::from(w),
        Err(_) => {
            let base = std::env::temp_dir();
            let mut p = base.join(format!("tallowx-bench.{}", std::process::id()));
            let mut i = 0;
            while p.exists() {
                i += 1;
                p = base.join(format!("tallowx-bench.{}-{i}", std::process::id()));
            }
            p
        }
    };
    std::fs::create_dir_all(&work).expect("mkdir workdir");
    let big = work.join("big.bin");
    let tree = work.join("tree");
    make_big(&big);
    make_tree(&tree);

    let cmd = |args: &[&str]| -> Box<dyn Fn(&str, &str) -> Vec<String>> {
        let tallow = tallow.clone();
        let tallowx = tallowx.clone();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Box::new(move |s, d| {
            let mut v = vec![tallow.clone(), "run".into(), tallowx.clone(), "--".into()];
            v.extend(args.iter().cloned());
            v.push(s.to_string());
            v.push(d.to_string());
            v
        })
    };
    let plain = |prog: &str, args: &[&str]| -> Box<dyn Fn(&str, &str) -> Vec<String>> {
        let prog = prog.to_string();
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        Box::new(move |s, d| {
            let mut v = vec![prog.clone()];
            v.extend(args.iter().cloned());
            v.push(s.to_string());
            v.push(d.to_string());
            v
        })
    };

    let copy_cmds: Vec<(&str, Box<dyn Fn(&str, &str) -> Vec<String>>)> = vec![
        ("cp -a", plain("cp", &["-a"])),
        ("rsync -a", plain("rsync", &["-a"])),
        ("tallowx (verify)", cmd(&["copy"])),
        ("tallowx --no-verify", cmd(&["copy", "--no-verify"])),
    ];
    let rsync_tree: Box<dyn Fn(&str, &str) -> Vec<String>> =
        Box::new(|s, d| vec!["rsync".into(), "-a".into(), format!("{s}/"), format!("{d}/")]);
    let tree_cmds: Vec<(&str, Box<dyn Fn(&str, &str) -> Vec<String>>)> = vec![
        ("cp -a", plain("cp", &["-a"])),
        ("rsync -a", rsync_tree),
        ("tallowx (verify)", cmd(&["copy"])),
        ("tallowx --no-verify", cmd(&["copy", "--no-verify"])),
    ];

    let engine = Command::new(&tallow)
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    let host = Command::new("uname")
        .arg("-m")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();

    let (label_a, rows_a) = bench(
        &format!("A: one {BIG_MIB} MiB file"),
        &big,
        &work.join("out.bin"),
        &copy_cmds,
        &|s, d| {
            d.exists()
                && sha256_file(s).unwrap_or_default() == sha256_file(d).unwrap_or_default()
        },
    );
    let (label_b, rows_b) = bench(
        &format!("B: {} files / {SMALL_DIRS} dirs", {
            let n = SMALL_DIRS * SMALL_FILES;
            // thousands separator like Python's :, formatting
            format!("{},{}", n / 1000, format!("{:03}", n % 1000))
        }),
        &tree,
        &work.join("out-tree"),
        &tree_cmds,
        &|s, d| {
            Command::new("diff")
                .arg("-r")
                .arg(s)
                .arg(d)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        },
    );

    let noop = work.join("noop.tl");
    std::fs::write(&noop, "fn main() { }\n").expect("write noop");
    let startup: Vec<f64> = (0..RUNS)
        .map(|_| {
            timed(&[tallow.clone(), "run".into(), noop.to_string_lossy().to_string()])
                .unwrap_or_else(|e| {
                    eprintln!("{e}");
                    exit(1);
                })
        })
        .collect();

    let json = format!(
        "{{\n  \"engine\": \"{}\",\n  \"host\": \"{}\",\n  \"workdir\": \"{}\",\n  \"runs\": {RUNS},\n  \"datasets\": [\n{},\n{}\n  ],\n  \"interpreter_startup_ms\": {{\n    \"runs\": [\n      {}\n    ],\n    \"median\": {}\n  }}\n}}",
        json_escape(&engine),
        json_escape(&host),
        json_escape(&work.to_string_lossy()),
        dataset_json(&label_a, &rows_a, "    "),
        dataset_json(&label_b, &rows_b, "    "),
        startup
            .iter()
            .map(|x| fmt_num(round1(*x)))
            .collect::<Vec<_>>()
            .join(",\n      "),
        fmt_num(round1(median(startup)))
    );
    std::fs::write(&out_path, &json).expect("write results.json");
    println!("{json}");
}
// Minimal SHA-256 (FIPS 180-4), std only — integrity checks for the harness.
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn hexdigest(mut self) -> String {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total.
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        self.state.iter().map(|v| format!("{v:08x}")).collect()
    }
}

fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.hexdigest())
}
