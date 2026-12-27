//! Independent regression goldens captured from the retired Python gates.
//! Compare exact output bytes, error messages and status, without skipping
//! when an interpreter isn't installed. Changelog hashes pin historical entries.
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::{Command, Output};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}
fn run(gate: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tallow"))
        .arg("gate")
        .arg(gate)
        .args(args)
        .current_dir(root())
        .output()
        .expect("tallow must run")
}
fn assert_stdout(out: &Output, code: i32, expected: &str) {
    assert_eq!(out.status.code(), Some(code));
    assert_eq!(out.stdout, expected.as_bytes());
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn assert_error(out: &Output, code: i32, expected: &str) {
    assert_eq!(out.status.code(), Some(code));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, expected.as_bytes());
}

#[test]
fn release_body_goldens() {
    for (version, expected) in [
        (
            "v1.5.8",
            "76442b906107a7ae1f8fbaef15cabdd602926c32f9ffc202b354fb007418d7b2",
        ),
        (
            "v1.5.7",
            "325397ba12e820e28fea72f5d4ca188362fee53cb1e7f317709cc7efbcc130b4",
        ),
        (
            "v1.5.3",
            "eabae3f599ac248889b6024264890cfe8ef3b38873e7314dd93e1f9477a8fa63",
        ),
        (
            "v1.5.0",
            "ac80aed1bffa37fb2c28dd1247f29e413932ceebde0980976400cf775497b4d7",
        ),
        (
            "v1.4.0",
            "1dc4964455a1eb7f92c77b1e5c1f2e6b74b70fb0a9f170442c565f7250296efa",
        ),
    ] {
        let result = run("release-body", &[version]);
        assert!(result.status.success(), "{version}");
        assert!(result.stderr.is_empty());
        assert_eq!(
            format!("{:x}", Sha256::digest(&result.stdout)),
            expected,
            "{version}"
        );
    }
}
#[test]
fn release_body_refusals() {
    assert_stdout(
        &run("release-body", &["v1.5.8", "--check"]),
        0,
        "release_body: v1.5.8 OK (1925 chars)\n",
    );
    assert_error(&run("release-body", &["v9.9.9"]), 1,
        "release_body: no CHANGELOG section for v9.9.9; every release must record what was added and what was fixed\n");
    assert_eq!(run("release-body", &[]).status.code(), Some(64));
    assert_error(
        &run("release-body", &["v1.5.8", "--verified"]),
        64,
        "release_body: --verified needs a path\n",
    );
}

#[test]
fn verified_summary_is_measured_and_required() {
    let tmp = tempfile::tempdir().unwrap();
    let verified = tmp.path().join("verified.md");
    let file = verified.to_str().unwrap();
    let missing = run("release-body", &["v1.5.8", "--verified", file]);
    assert_eq!(missing.status.code(), Some(1));
    std::fs::write(&verified, "## Verified\n\nFixture measurement.\n").unwrap();
    let result = run("release-body", &["v1.5.8", "--verified", file]);
    assert!(result.status.success());
    assert!(result.stderr.is_empty());
    assert_eq!(
        format!("{:x}", Sha256::digest(&result.stdout)),
        "606f843df7f0b053c36806ac4196efb2224d1e3a35e3e5ebb841cb229923df89"
    );
}

#[test]
fn test_summary_goldens_and_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let lib = tmp.path().join("lib.log");
    let conf = tmp.path().join("conf.log");
    let cases = tmp.path().join("cases");
    std::fs::create_dir(&cases).unwrap();
    std::fs::write(cases.join("one.tl"), "").unwrap();
    std::fs::write(cases.join("two.tl"), "").unwrap();
    std::fs::write(cases.join("not-a-case.txt"), "").unwrap();
    std::fs::write(&lib, "test result: ok. 9000 passed; 0 failed; 2 ignored; 0 measured\ntest result: ok. 529 passed; 0 failed; 1 ignored; 0 measured\n").unwrap();
    std::fs::write(&conf, "ran 2 cases; 0 failure(s)\n").unwrap();
    let args = [
        "--lib",
        lib.to_str().unwrap(),
        "--conformance",
        conf.to_str().unwrap(),
        "--sha",
        "deadbeefcafe",
        "--cases-dir",
        cases.to_str().unwrap(),
    ];
    assert_stdout(&run("test-summary", &args), 0, concat!(
        "## Verified\n\n",
        "Measured in the run that produced this release (commit `deadbee`):\n\n",
        "- Library suite: **9,529 passed / 0 failed / 3 ignored**\n",
        "- Conformance corpus: **2 programs, 0 failure(s)** on both the interpreter and native planes\n\n",
        "A release is only published when both numbers come from this run; the step that writes this section fails rather than printing a stale figure.\n"));
    std::fs::write(&conf, "no measurement\n").unwrap();
    assert_error(&run("test-summary", &args), 1,
        "test_summary: no failure count in the conformance log — refusing to claim a conformance result\n");
    std::fs::write(&lib, "running 0 tests\n").unwrap();
    assert_error(&run("test-summary", &args), 1,
        "test_summary: no `test result:` line in the library log — refusing to claim a suite result\n");
}
