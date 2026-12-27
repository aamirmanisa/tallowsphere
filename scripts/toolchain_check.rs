// Run from the repo root: rustc --edition=2021 scripts/toolchain_check.rs -o /tmp/toolchain-check
use std::{
    fs, io,
    process::{Command, ExitCode, Output},
};
fn channel(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .filter_map(|s| s.split_once('='))
        .filter(|(k, _)| k.trim() == "channel")
        .find_map(|(_, v)| {
            v.trim()
                .strip_prefix('"')?
                .split_once('"')
                .map(|(ch, _)| ch)
                .filter(|ch| !ch.is_empty())
        })
}
fn command(seconds: &str, program: &str, args: &[&str], scrub: bool) -> io::Result<Output> {
    let mut cmd = Command::new("timeout");
    cmd.args(["-k", "5", seconds, program]).args(args);
    if scrub {
        cmd.env_remove("RUSTUP_TOOLCHAIN").env_remove("HOME");
    }
    cmd.output()
}
fn main() -> ExitCode {
    let mut rc = 0;
    match fs::read_to_string("rust-toolchain.toml")
        .ok()
        .as_deref()
        .and_then(channel)
    {
        Some(ch) => println!("toolchain-pin pass {ch}"),
        None => {
            println!("toolchain-pin GAP missing pinned channel");
            rc = 1
        }
    }
    match command(
        "180",
        "cargo",
        &["metadata", "--locked", "--no-deps", "--format-version", "1"],
        true,
    ) {
        Ok(o) if o.status.success() => {
            println!("bare-cargo pass metadata resolves without HOME or RUSTUP_TOOLCHAIN")
        }
        Ok(o) if o.status.code().is_some_and(|c| c >= 124) => {
            println!("bare-cargo could-not-evaluate {}", o.status);
            if rc == 0 {
                rc = 2
            }
        }
        Ok(o) => {
            println!(
                "bare-cargo GAP {}",
                String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .next()
                    .unwrap_or("no stderr")
            );
            rc = 1
        }
        Err(e) => {
            println!("bare-cargo could-not-evaluate {e}");
            if rc == 0 {
                rc = 2
            }
        }
    }
    match command("60", "rustup", &["show", "active-toolchain"], false) {
        Ok(o) if o.status.success() => println!(
            "rustup-default note {}",
            String::from_utf8_lossy(&o.stdout).trim()
        ),
        _ => println!("rustup-default note unable to query active toolchain"),
    }
    println!(
        "TOOLCHAIN GATE: {}",
        ["PASS", "FAIL", "INCOMPLETE"][rc as usize]
    );
    ExitCode::from(rc)
}
#[test]
fn pinned_channel() {
    assert_eq!(channel("[toolchain]\nchannel = \"1.98.1\""), Some("1.98.1"));
    assert_eq!(channel("# channel = \"stable\""), None);
    assert_eq!(channel("channel = \"\""), None);
}
