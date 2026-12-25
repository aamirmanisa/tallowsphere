//! Result-declared fs functions return Err values on the native plane
//! (not fatal exit / unwrapped Nil), and for-in iterates a
//! Result<[]i64> payload (fs.cdc_offsets). Both planes, value assertions.

use std::path::PathBuf;
use std::process::Command;

fn tallow_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tallow"))
}

fn run(tag: &str, src: &str, plane: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("tallow-fsparity-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let prog = dir.join("p.tl");
    std::fs::write(&prog, src).expect("write");
    let out = Command::new(tallow_bin())
        .args(["run", plane, prog.to_str().expect("utf-8")])
        .current_dir(&dir)
        .output()
        .expect("spawn tallow");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn fs_link_chmod_result_and_cdc_for_in_match_on_both_planes() {
    let src = r#"
fn main() {
    fs.write_file("src.txt", "data")?
    match fs.link("src.txt", "dst.txt") {
        Ok(v) -> { print("ok") }
        Err(e) -> { print("err") }
    }
    match fs.link("src.txt", "dst.txt") {
        Ok(v) -> { print("ok2") }
        Err(e) -> { print("err2") }
    }
    match fs.chmod("missing.txt", 420) {
        Ok(v) -> { print("ok3") }
        Err(e) -> { print("err3") }
    }
    let offsets = fs.cdc_offsets("src.txt", 2, 4, 8)?
    var last: i64 = 0
    for x in offsets {
        last = x
    }
    print(last.to_string())
}
"#;
    for plane in ["--interpret", "--require-native"] {
        let (rc, stdout) = run(plane.trim_start_matches('-'), src, plane);
        assert_eq!(rc, 0, "{plane} rc");
        assert_eq!(stdout, "ok\nerr2\nerr3\n4\n", "{plane} stdout");
    }
}
