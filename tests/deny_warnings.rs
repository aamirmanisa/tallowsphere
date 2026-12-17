//! COE-2 strict mode: `--deny-warnings` / `TALLOW_DENY_WARNINGS=1` /
//! `[check] deny_warnings = true` in tallow.toml promote every warning to an
//! error, in the shared front end, so both planes refuse the same program the
//! same way. Without any of them a non-bool condition is still only W0103.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tallow_bin() -> PathBuf {
    if let Some(p) = std::env::var_os("TALLOW_BIN") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_BIN_EXE_tallow"))
}

const PROGRAM: &str = "fn main() {\n    if 1 {\n        print(\"one is truthy\")\n    }\n}\n";

fn scratch(tag: &str, manifest: Option<&str>) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("deny_warnings_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("prog.tl"), PROGRAM).expect("write program");
    if let Some(m) = manifest {
        std::fs::write(dir.join("tallow.toml"), m).expect("write manifest");
    }
    dir.join("prog.tl")
}

fn tallow(args: &[&str], prog: &Path, env: Option<(&str, &str)>) -> Output {
    let mut cmd = Command::new(tallow_bin());
    cmd.args(args).arg(prog).env("TALLOW_ALLOW_DIRECT", "1").env_remove("TALLOW_DENY_WARNINGS");
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    cmd.output().expect("run tallow")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn default_is_a_warning_on_both_planes() {
    let prog = scratch("default", None);
    let check = tallow(&["check"], &prog, None);
    assert!(check.status.success(), "{}", stderr(&check));
    assert!(stderr(&check).contains("W0103"), "{}", stderr(&check));
    for plane in ["--interpret", "--require-native"] {
        let out = tallow(&["run", plane], &prog, None);
        assert!(out.status.success(), "{plane}: {}", stderr(&out));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "one is truthy\n", "{plane}");
    }
}

#[test]
fn flag_refuses_on_check_build_and_both_planes() {
    let prog = scratch("flag", None);
    let runs: [&[&str]; 4] = [
        &["check", "--deny-warnings"],
        &["build", "--deny-warnings"],
        &["run", "--interpret", "--deny-warnings"],
        &["run", "--require-native", "--deny-warnings"],
    ];
    for args in runs {
        let out = tallow(args, &prog, None);
        assert!(!out.status.success(), "{args:?} succeeded:\n{}", stderr(&out));
        let err = stderr(&out);
        assert!(err.contains("error[W0103]"), "{args:?}: {err}");
        assert!(err.contains("promoted to an error by --deny-warnings"), "{args:?}: {err}");
        assert!(out.stdout.is_empty() || !String::from_utf8_lossy(&out.stdout).contains("truthy"),
            "{args:?} ran the program");
    }
}

#[test]
fn env_var_refuses_on_both_planes() {
    let prog = scratch("env", None);
    for plane in ["--interpret", "--require-native"] {
        let out = tallow(&["run", plane], &prog, Some(("TALLOW_DENY_WARNINGS", "1")));
        assert!(!out.status.success(), "{plane}: {}", stderr(&out));
        assert!(stderr(&out).contains("by TALLOW_DENY_WARNINGS"), "{plane}: {}", stderr(&out));
    }
}

#[test]
fn manifest_option_refuses() {
    let prog = scratch("manifest", Some("[check]\ndeny_warnings = true\n"));
    let out = tallow(&["check"], &prog, None);
    assert!(!out.status.success(), "{}", stderr(&out));
    assert!(stderr(&out).contains("tallow.toml [check] deny_warnings"), "{}", stderr(&out));
    let off = scratch("manifest_off", Some("[check]\ndeny_warnings = false\n"));
    assert!(tallow(&["check"], &off, None).status.success());
}
