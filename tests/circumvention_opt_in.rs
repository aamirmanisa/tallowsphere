//! The circumvention opt-in, end to end through the real binary.
//!
//! CAPTCHA-solving / bot-challenge / paywall-bypass surfaces are refused until
//! the run opts in, print a legal warning when they do run, and `tallow check`
//! warns (W0960) at the call site. The probe is `cxense.reset_meter()`: a
//! gated module (paywall bypass) whose function is pure, so no request is ever
//! made and no third-party site is touched.

use std::process::Command;

const PROGRAM: &str = r#"@legal(basis: .research, purpose: "circumvention gate test", personal_data: false)
fn main() {
    let m = cxense.reset_meter()
    print("RAN")
}
"#;

const ACK_PROGRAM: &str = r#"@legal(basis: .research, purpose: "circumvention gate test", personal_data: false)
fn main() {
    let w = legal.allow_circumvention("I accept responsibility")
    let m = cxense.reset_meter()
    print("RAN")
}
"#;

fn write(tag: &str, src: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("tallow-circumvention-{}-{tag}.tl", std::process::id()));
    std::fs::write(&path, src).expect("write program");
    path
}

fn tallow(args: &[&str], path: &std::path::Path, opt_in_env: bool) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tallow"));
    cmd.args(args).arg(path).env_remove("TALLOW_ALLOW_CIRCUMVENTION");
    if opt_in_env {
        cmd.env("TALLOW_ALLOW_CIRCUMVENTION", "1");
    }
    let out = cmd.output().expect("run tallow");
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn refused_by_default_with_the_legal_warning() {
    let p = write("default", PROGRAM);
    let (_ok, text) = tallow(&["run", "--interpret"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(!text.contains("RAN"), "a gated call ran without an opt-in:\n{text}");
    assert!(text.contains("cxense.reset_meter") && text.contains("OFF by default"), "{text}");
    assert!(text.contains("Reddit v. SerpApi") && text.contains("CFAA"), "{text}");
    assert!(text.contains("TALLOW_ALLOW_CIRCUMVENTION"), "refusal must say how to opt in:\n{text}");

    // Whatever plane a plain "tallow run" picks, it must not run either.
    let p = write("default-plane", PROGRAM);
    let (_ok, text) = tallow(&["run"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(!text.contains("RAN"), "a gated call ran without an opt-in (default plane):\n{text}");
}

#[test]
fn every_opt_in_route_runs_it_and_warns() {
    let p = write("env", PROGRAM);
    let (ok, text) = tallow(&["run", "--interpret"], &p, true);
    assert!(ok && text.contains("RAN"), "env opt-in did not run:\n{text}");
    assert!(text.contains("WARNING") && text.contains("DMCA"), "no runtime warning:\n{text}");

    let (ok, text) = tallow(&["run", "--allow-circumvention", "--interpret"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(ok && text.contains("RAN"), "--allow-circumvention did not run:\n{text}");
    assert!(text.contains("WARNING"), "{text}");

    let p = write("ack", ACK_PROGRAM);
    let (ok, text) = tallow(&["run", "--interpret"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(ok && text.contains("RAN"), "legal.allow_circumvention did not opt in:\n{text}");
    assert!(text.contains("WARNING"), "{text}");
}

#[test]
fn check_warns_w0960_at_the_call_site() {
    let p = write("check", PROGRAM);
    let (_ok, text) = tallow(&["check"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(text.contains("W0960") && text.contains("cxense.reset_meter"), "{text}");
}

/// The narrowing: plain-read helpers in the same modules run with no opt-in and
/// no W0960. The probe is the pure `cxense.referrer_map()` (no request).
#[test]
fn plain_read_helpers_run_without_opt_in_or_warning() {
    let src = r#"@legal(basis: .research, purpose: "circumvention gate test", personal_data: false)
fn main() {
    let m = cxense.referrer_map()
    print("RAN")
}
"#;
    let p = write("helper", src);
    let (ok, text) = tallow(&["run", "--interpret"], &p, false);
    assert!(ok && text.contains("RAN"), "an ungated helper was refused:\n{text}");
    assert!(!text.contains("W0960") && !text.contains("WARNING"), "an ungated helper warned:\n{text}");
    let (_ok, text) = tallow(&["check"], &p, false);
    let _ = std::fs::remove_file(&p);
    assert!(!text.contains("W0960"), "tallow check warned on an ungated helper:\n{text}");
}
