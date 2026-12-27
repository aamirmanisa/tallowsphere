// Standalone-vs-engine parity on the real tree, plus independent goldens
// captured from the retired Python implementation on an injected bad tree.
use std::path::Path;
use std::process::Command;

pub fn run(gate: &str, fixture: &[(&str, &str)], expected: &str, code: i32) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sandbox = tempfile::tempdir().unwrap();
    let tool = sandbox
        .path()
        .join(format!("static-gates{}", std::env::consts::EXE_SUFFIX));
    let compile = Command::new("rustc")
        .arg("--edition=2024")
        .arg(root.join("scripts/static_gates.rs"))
        .arg("-o")
        .arg(&tool)
        .env("CARGO_MANIFEST_DIR", root)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let standalone = Command::new(&tool)
        .arg(gate)
        .current_dir(root)
        .output()
        .unwrap();
    let engine = Command::new(env!("CARGO_BIN_EXE_tallow"))
        .args(["gate", gate])
        .current_dir(root)
        .output()
        .unwrap();
    assert!(
        standalone.status.success(),
        "{}",
        String::from_utf8_lossy(&standalone.stdout)
    );
    assert_eq!(engine.status.code(), standalone.status.code());
    assert_eq!(engine.stdout, standalone.stdout);
    assert_eq!(engine.stderr, standalone.stderr);

    for (path, body) in fixture {
        let path = sandbox.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }
    let bad = Command::new(&tool)
        .arg(gate)
        .current_dir(sandbox.path())
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(code));
    assert_eq!(bad.stdout, expected.as_bytes());
    assert!(bad.stderr.is_empty());
}
