//! PAR-5: `TALLOW_REQUIRE_NATIVE=1` makes `--require-native` the default.
//!
//! A program the native backend refuses (here: printing a data-carrying enum,
//! a documented refusal) used to fall back to the interpreter and exit 0 under
//! plain `tallow run`, with the notice on stderr only. With the variable set,
//! the same run must exit non-zero and say why; `--interpret` still wins.

use std::path::PathBuf;
use std::process::Command;

fn tallow_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("TALLOW_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_tallow"))
}

const PROGRAM: &str = "enum Shape {\n    Circle(r: f64)\n    Square(s: f64)\n}\nfn main() {\n    let s = Shape.Circle(1.5)\n    print(s)\n}\n";

fn write_prog() -> PathBuf {
    let path = std::env::temp_dir().join(format!("require_native_env_{}.tl", std::process::id()));
    std::fs::write(&path, PROGRAM).expect("write program");
    path
}

fn run(env: Option<&str>, extra: &[&str]) -> (i32, String) {
    let prog = write_prog();
    let mut cmd = Command::new(tallow_bin());
    cmd.arg("run").args(extra).arg(&prog).env("TALLOW_ALLOW_DIRECT", "1");
    match env {
        Some(v) => {
            cmd.env("TALLOW_REQUIRE_NATIVE", v);
        }
        None => {
            cmd.env_remove("TALLOW_REQUIRE_NATIVE");
        }
    }
    let out = cmd.output().expect("run tallow");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn env_var_refuses_the_interpreter_fallback() {
    let (code, stderr) = run(Some("1"), &[]);
    assert_ne!(code, 0, "fell back and exited 0:\n{stderr}");
    assert!(stderr.contains("--require-native refuses the interpreter fallback"), "{stderr}");
}

#[test]
fn without_the_env_var_the_documented_fallback_still_runs() {
    let (code, stderr) = run(None, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("running in the interpreter"), "{stderr}");
}

#[test]
fn explicit_interpret_wins_over_the_env_var() {
    let (code, stderr) = run(Some("1"), &["--interpret"]);
    assert_eq!(code, 0, "{stderr}");
}
