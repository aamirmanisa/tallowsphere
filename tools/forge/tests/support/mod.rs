#![allow(dead_code)]
use serde_json::Value;
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};
use wait_timeout::ChildExt;
pub struct Temp(pub PathBuf);
impl Temp {
    pub fn new(label: &str) -> Self {
        let mut b = [0; 16];
        getrandom::getrandom(&mut b).unwrap();
        let p =
            std::env::temp_dir().join(format!("tallow-{label}-{:032x}", u128::from_ne_bytes(b)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}
pub fn forge() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
    c.current_dir(root()).env("NO_PROXY", "127.0.0.1,localhost");
    c
}
pub fn read(p: &Path) -> Value {
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}
pub fn write(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_vec_pretty(v).unwrap()).unwrap()
}
pub fn bounded(c: &mut Command, t: Duration) -> Output {
    let mut p = c
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut a = p.stdout.take().unwrap();
    let mut b = p.stderr.take().unwrap();
    let a = thread::spawn(move || {
        let mut v = vec![];
        a.read_to_end(&mut v).unwrap();
        v
    });
    let b = thread::spawn(move || {
        let mut v = vec![];
        b.read_to_end(&mut v).unwrap();
        v
    });
    let Some(status) = p.wait_timeout(t).unwrap() else {
        let _ = p.kill();
        let _ = p.wait();
        panic!("subprocess timed out: {c:?}")
    };
    Output {
        status,
        stdout: a.join().unwrap(),
        stderr: b.join().unwrap(),
    }
}
pub fn assert_code(o: Output, n: i32) -> String {
    let s = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(
        o.status.code(),
        Some(n),
        "stdout={s}\nstderr={}",
        String::from_utf8_lossy(&o.stderr)
    );
    s
}
pub struct Mock {
    child: Child,
    pub base: String,
}
impl Mock {
    pub fn start() -> Self {
        let mut child = forge()
            .args(["mock-server", "--port", "0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stream = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut l = String::new();
            let _ = BufReader::new(stream).read_line(&mut l);
            let _ = tx.send(l);
        });
        let b = rx
            .recv_timeout(Duration::from_secs(5))
            .ok()
            .and_then(|l| l.split_whitespace().last().map(str::to_owned))
            .filter(|s| s.starts_with("http://127.0.0.1:"));
        if let Some(base) = b {
            Self { child, base }
        } else {
            let _ = child.kill();
            let _ = child.wait();
            panic!("mock startup failure")
        }
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
