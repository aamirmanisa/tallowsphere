#[cfg(unix)]
#[test]
fn phase1_cli_runs_complete_matrix_and_reports_failures() {
    use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "phase1-smoke-test-{:032x}",
        u128::from_ne_bytes(nonce)
    ));
    fs::create_dir(&dir).unwrap();
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Guard(dir.clone());
    for tool in ["cargo", "rustc", "git", "node", "npm", "uname", "tallow"] {
        let p = dir.join(tool);
        fs::write(&p,"#!/bin/sh\n[ \"$TALLOW_RUN_BROWSER_LIVE_TESTS\" = 0 ] || [ \"$0\" = \"/bin/uname\" ] || exit 9\necho ok\n").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let report = dir.join("report.json");
    let run = |skip: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tallow-forge"));
        cmd.current_dir(&root)
            .env("PATH", &dir)
            .env("TALLOW_RUN_BROWSER_LIVE_TESTS", "1")
            .args(["phase1-smoke", "--tallow-binary"])
            .arg(dir.join("tallow"))
            .arg("--report-path")
            .arg(&report);
        if skip {
            cmd.args(["--skip-build", "--skip-targeted-tests"]);
        }
        cmd.output().unwrap()
    };
    let out = run(false);
    assert!(out.status.success(), "{:?}", out);
    let r: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(
        r["summary"],
        serde_json::json!({"pass":18,"warn":0,"fail":0})
    );
    let out = run(true);
    assert!(out.status.success(), "{:?}", out);
    let r: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(r["summary"]["pass"], 15);
    fs::remove_file(dir.join("tallow")).unwrap();
    let out = run(true);
    assert_eq!(out.status.code(), Some(1));
    let r: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(r["passed"], false);
    assert_eq!(
        r["active_blockers"],
        serde_json::json!(["BLK-004", "BLK-006"])
    );
}
