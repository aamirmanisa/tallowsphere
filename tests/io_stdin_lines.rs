//! `io.read_stdin_lines()` — cross-platform standard input (issue #102).
//!
//! `fs.read_lines("/dev/stdin")` needs a Unix device path; `io.read_stdin_lines()`
//! reads the process's own standard input instead, so it works on every
//! platform. These tests drive the real CLI with a piped stdin and compare the
//! interpreter and native planes.

use std::io::Write;
use std::process::{Command, Stdio};

fn run(flag: &str, program: &str, stdin_data: &str, tag: &str) -> Vec<String> {
    let path = std::env::temp_dir().join(format!(
        "tallow-io-stdin-{tag}-{}-{flag}.tl",
        std::process::id()
    ));
    std::fs::write(&path, program).expect("write program");
    let mut child = Command::new(env!("CARGO_BIN_EXE_tallow"))
        .arg("run")
        .arg(flag)
        .arg(&path)
        .env("TALLOW_ALLOW_DIRECT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tallow");
    {
        // Close stdin after writing so the child sees EOF and does not block.
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin
            .write_all(stdin_data.as_bytes())
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait tallow");
    let _ = std::fs::remove_file(&path);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "{flag} {tag} failed:\n{stdout}\n{stderr}"
    );
    stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("* running in the interpreter"))
        .map(str::to_string)
        .collect()
}

const BOUND_PROG: &str = r#"
fn main() {
    let lines = io.read_stdin_lines()
    print(lines.len)
    for l in lines {
        print(l)
    }
    // stdin is at EOF now: a second call is an empty array, not an error.
    print(io.read_stdin_lines().len)
}
"#;

const CHAINED_PROG: &str = r#"
fn main() {
    print(io.read_stdin_lines().len)
}
"#;

#[test]
fn reads_stdin_lines_on_both_planes() {
    let native = run("--require-native", BOUND_PROG, "alpha\nbeta\ngamma\n", "three");
    let interp = run("--interpret", BOUND_PROG, "alpha\nbeta\ngamma\n", "three");
    assert_eq!(
        native, interp,
        "planes disagree:\nnative={native:?}\ninterp={interp:?}"
    );
    assert_eq!(native, vec!["3", "alpha", "beta", "gamma", "0"]);
}

#[test]
fn single_line_without_trailing_newline_is_one_line() {
    let native = run("--require-native", BOUND_PROG, "only one", "one");
    let interp = run("--interpret", BOUND_PROG, "only one", "one");
    assert_eq!(native, interp);
    assert_eq!(native, vec!["1", "only one", "0"]);
}

#[test]
fn empty_stdin_is_zero_lines() {
    let native = run("--require-native", BOUND_PROG, "", "empty");
    let interp = run("--interpret", BOUND_PROG, "", "empty");
    assert_eq!(native, interp);
    assert_eq!(native, vec!["0", "0"]);
}

#[test]
fn crlf_lines_lose_the_carriage_return() {
    // Same splitting as fs.read_lines: str::lines() strips the \r of CRLF.
    let native = run("--require-native", BOUND_PROG, "a\r\nb\r\n", "crlf");
    let interp = run("--interpret", BOUND_PROG, "a\r\nb\r\n", "crlf");
    assert_eq!(native, interp);
    assert_eq!(native, vec!["2", "a", "b", "0"]);
}

#[test]
fn chained_len_reads_the_native_count_not_strlen() {
    // `io.read_stdin_lines().len` without binding: the result is a native
    // string array, so `.len` must be its count slot (2), not strlen.
    let native = run("--require-native", CHAINED_PROG, "x\ny\n", "chained");
    let interp = run("--interpret", CHAINED_PROG, "x\ny\n", "chained");
    assert_eq!(native, interp);
    assert_eq!(native, vec!["2"]);
}
