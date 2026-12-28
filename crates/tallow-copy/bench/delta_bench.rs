// Incremental-update benchmark: what each tool actually moves when 1 MiB of
// a 256 MiB file changes at offset 100 MiB.
//
// The bulk harness (bench.rs) copies into an empty destination every time,
// so it measures a full transfer. Re-running against an *existing*
// destination is the case where rsync's delta algorithm and xdelta3's
// binary patch are supposed to win, and where a whole-file copier cannot.
//
//   rustc --edition 2021 -O bench/delta_bench.rs -o /tmp/delta-bench && /tmp/delta-bench
//
// Measures, per tool: wall time of the incremental update, and the final
// destination's sha256 against the changed source. A fast number from a
// wrong copy cannot reach the table.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};
use std::time::Instant;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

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

fn urandom(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut v);
    }
    v
}

fn run(cmd: &[String]) -> Result<String, String> {
    let out = Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .map_err(|e| format!("{}: {e}", cmd.join(" ")))?;
    if !out.status.success() {
        return Err(format!(
            "{} exited {}: {}",
            cmd.join(" "),
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).chars().take(300).collect::<String>()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn make_dataset(work: &Path, size_mib: usize, offset_mib: usize, patch_mib: usize) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(work).expect("mkdir work");
    let src = work.join("src.bin");
    if std::fs::metadata(&src).map(|m| m.len()).unwrap_or(0) != (size_mib as u64) << 20 {
        let mut fh = std::fs::File::create(&src).expect("create src");
        let block = urandom(1 << 20);
        for _ in 0..size_mib {
            fh.write_all(&block).expect("write src");
        }
    }
    let old = work.join("old.bin");
    std::fs::copy(&src, &old).expect("copy old");
    // Change patch_mib at offset_mib: the old copy is what each tool starts
    // from, so this is a genuine partial change, not a new file.
    let mut fh = std::fs::OpenOptions::new()
        .write(true)
        .open(&src)
        .expect("open src");
    fh.seek(SeekFrom::Start((offset_mib as u64) << 20)).expect("seek");
    fh.write_all(&urandom(patch_mib << 20)).expect("patch src");
    (src, old)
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

fn main() {
    let runs = env_usize("DELTA_RUNS", 3);
    let size_mib = env_usize("DELTA_SIZE_MIB", 256);
    let offset_mib = env_usize("DELTA_OFFSET_MIB", 100);
    let patch_mib = env_usize("DELTA_PATCH_MIB", 1);
    let root = repo_root();
    let tallowx = root.join("tallowx.tl").to_string_lossy().to_string();
    let work = PathBuf::from(
        std::env::var("TALLOWX_BENCH_DIR").unwrap_or_else(|_| "/tmp/tallowx-delta".to_string()),
    );
    let tallow = match which("tallow") {
        Some(t) => t.to_string_lossy().to_string(),
        None => {
            eprintln!("tallow not on PATH");
            exit(1);
        }
    };

    let (src, old) = make_dataset(&work, size_mib, offset_mib, patch_mib);
    let want = sha256_file(&src).unwrap_or_default();
    let src_s = src.to_string_lossy().to_string();
    let old_s = old.to_string_lossy().to_string();
    let patch_path = work.join("update.vcdiff");

    let tools: Vec<(&str, Box<dyn Fn(&str) -> Result<(), String>>)> = vec![
        (
            "tallowx copy",
            Box::new({
                let (tallow, tallowx, src_s) = (tallow.clone(), tallowx.clone(), src_s.clone());
                move |dst: &str| {
                    run(&[tallow.clone(), "run".into(), tallowx.clone(), "--".into(), "copy".into(), src_s.clone(), dst.to_string()]).map(|_| ())
                }
            }),
        ),
        (
            "rsync -a --no-whole-file",
            Box::new({
                let src_s = src_s.clone();
                move |dst: &str| {
                    run(&["rsync".into(), "-a".into(), "--no-whole-file".into(), src_s.clone(), dst.to_string()]).map(|_| ())
                }
            }),
        ),
        (
            "xdelta3 patch+apply",
            Box::new({
                let (old_s, src_s, patch) = (
                    old_s.clone(),
                    src_s.clone(),
                    patch_path.to_string_lossy().to_string(),
                );
                move |dst: &str| {
                    run(&["xdelta3".into(), "-f".into(), "-e".into(), "-s".into(), old_s.clone(), src_s.clone(), patch.clone()])?;
                    run(&["xdelta3".into(), "-f".into(), "-d".into(), "-s".into(), old_s.clone(), patch.clone(), dst.to_string()]).map(|_| ())
                }
            }),
        ),
    ];

    struct Row {
        tool: String,
        runs_ms: Vec<f64>,
        median_ms: f64,
        integrity_ok: bool,
    }
    let mut rows: Vec<Row> = Vec::new();
    for (name, f) in &tools {
        let mut times = Vec::new();
        let mut ok = true;
        for i in 0..runs {
            let dst = work.join(format!("dst-{i}.bin"));
            std::fs::copy(&old, &dst).expect("seed dst");
            // Seed with old's mtime too: a fresh mtime + same size makes
            // size+mtime skip logic in rsync/tallowx skip the update entirely.
            if let Ok(m) = std::fs::metadata(&old) {
                if let Ok(t) = m.modified() {
                    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&dst) {
                        let _ = f.set_times(std::fs::FileTimes::new().set_modified(t - std::time::Duration::from_secs(2)));
                    }
                }
            }
            let t0 = Instant::now();
            match f(&dst.to_string_lossy()) {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("  {name}: FAILED {e}");
                    ok = false;
                    break;
                }
            }
            times.push(t0.elapsed().as_secs_f64() * 1000.0);
            ok = ok && sha256_file(&dst).unwrap_or_default() == want;
            let _ = std::fs::remove_file(&dst);
        }
        if !times.is_empty() {
            rows.push(Row {
                tool: name.to_string(),
                median_ms: round1(median(times.clone())),
                runs_ms: times.iter().map(|t| round1(*t)).collect(),
                integrity_ok: ok,
            });
        }
    }
    rows.sort_by(|a, b| a.median_ms.partial_cmp(&b.median_ms).unwrap());
    let patch_bytes = std::fs::metadata(&patch_path).map(|m| m.len().to_string()).unwrap_or_else(|_| "null".to_string());

    let mut rows_json = String::new();
    for (i, r) in rows.iter().enumerate() {
        if i > 0 {
            rows_json.push(',');
        }
        rows_json.push_str(&format!(
            "\n    {{\n      \"tool\": \"{}\",\n      \"runs_ms\": [\n        {}\n      ],\n      \"median_ms\": {:.1},\n      \"integrity_ok\": {}\n    }}",
            r.tool,
            r.runs_ms.iter().map(|t| format!("{t:.1}")).collect::<Vec<_>>().join(",\n        "),
            r.median_ms,
            r.integrity_ok
        ));
    }
    let out = format!(
        "{{\n  \"dataset\": \"{size_mib} MiB file, {patch_mib} MiB changed at offset {offset_mib} MiB\",\n  \"runs\": {runs},\n  \"xdelta_patch_bytes\": {patch_bytes},\n  \"rows\": [{rows_json}\n  ]\n}}"
    );
    println!("{out}");
    std::fs::write(root.join("bench/delta-results.json"), &out).expect("write delta-results.json");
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
