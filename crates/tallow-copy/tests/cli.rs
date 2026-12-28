//! The contract between the executable and the Tallow program inside it:
//! arguments, environment, exit status, output and the wire helper. What the
//! program does with files is covered by `tests/smoke.sh` and `tests/native.sh`.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn tallowx(plane: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tallowx"));
    command.env("TALLOWX_PLANE", plane);
    command
}

/// Every plane this build has.
fn planes() -> &'static [&'static str] {
    if cfg!(feature = "native") {
        &["interpret", "native", "auto"]
    } else {
        &["interpret", "auto"]
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn make_tree(root: &Path) {
    fs::create_dir_all(root.join("sub/empty")).unwrap();
    fs::write(root.join("plain.txt"), "hello\n").unwrap();
    fs::write(root.join("sub/zero.bin"), "").unwrap();
    fs::write(root.join("sub/with space.txt"), "space\n").unwrap();
    fs::write(root.join("sub/--dashes"), "dashes\n").unwrap();
    fs::write(root.join("sub/big.bin"), vec![7u8; 3_000_000]).unwrap();
}

#[test]
fn version_goes_to_stdout_alone() {
    for plane in planes() {
        let output = tallowx(plane).arg("--version").output().unwrap();
        assert_eq!(output.status.code(), Some(0), "{plane}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "tallowx 0.9.0\n",
            "{plane}"
        );
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{plane}");
    }
    assert_eq!(
        env!("CARGO_PKG_VERSION"),
        "0.9.0",
        "tallowx.tl prints its own version"
    );
}

#[test]
fn exit_status_is_the_programs() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let copy = dir.path().join("a copy");
    make_tree(&source);
    for plane in planes() {
        let _ = fs::remove_dir_all(&copy);
        let run = |command: &str| {
            tallowx(plane)
                .arg(command)
                .arg(&source)
                .arg(&copy)
                .output()
                .unwrap()
        };

        let output = run("copy");
        assert_eq!(output.status.code(), Some(0), "{plane}: {}", text(&output));
        assert_eq!(
            fs::read(copy.join("sub/with space.txt")).unwrap(),
            b"space\n"
        );
        assert_eq!(fs::read(copy.join("sub/--dashes")).unwrap(), b"dashes\n");
        assert_eq!(
            fs::metadata(copy.join("sub/big.bin")).unwrap().len(),
            3_000_000
        );
        assert_eq!(run("verify").status.code(), Some(0), "{plane}");

        fs::write(copy.join("plain.txt"), "jello\n").unwrap();
        let output = run("verify");
        assert_eq!(output.status.code(), Some(1), "{plane}: {}", text(&output));

        assert_eq!(
            tallowx(plane).output().unwrap().status.code(),
            Some(2),
            "{plane}"
        );
        let unknown = tallowx(plane).arg("frobnicate").output().unwrap();
        assert_eq!(unknown.status.code(), Some(2), "{plane}");
    }
}

/// Each directory level is a call in the program, so this is also the check on
/// the stack the program runs with. `tallowx.tl` refuses trees deeper than 32.
#[test]
fn deep_trees_do_not_overflow_the_stack() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("deep");
    let mut leaf = source.clone();
    for _ in 0..30 {
        leaf.push("d");
    }
    fs::create_dir_all(&leaf).unwrap();
    fs::write(leaf.join("leaf.txt"), "bottom\n").unwrap();
    for plane in planes() {
        let copy = dir.path().join(format!("copy-{plane}"));
        let output = tallowx(plane)
            .arg("copy")
            .arg(&source)
            .arg(&copy)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{plane}: {}", text(&output));
        let relative = leaf.strip_prefix(&source).unwrap().join("leaf.txt");
        assert_eq!(
            fs::read(copy.join(relative)).unwrap(),
            b"bottom\n",
            "{plane}"
        );
    }
}

#[test]
fn unknown_or_missing_planes_are_refused() {
    let output = tallowx("jit").arg("--version").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(text(&output).contains("unknown TALLOWX_PLANE='jit'"));

    if !cfg!(feature = "native") {
        let output = tallowx("native").arg("--version").output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(text(&output).contains("without the `native` feature"));
    }
}

#[cfg(unix)]
#[test]
fn arguments_that_are_not_utf8_are_refused_before_anything_runs() {
    use std::os::unix::ffi::OsStrExt;
    let bad = std::ffi::OsStr::from_bytes(b"caf\xe9");
    for plane in planes() {
        let output = tallowx(plane)
            .arg("copy")
            .arg(bad)
            .arg("anywhere")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{plane}");
        assert!(text(&output).contains("not valid UTF-8"), "{plane}");
    }
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_ends_the_program_quietly() {
    use std::os::unix::process::ExitStatusExt;
    for plane in planes() {
        // Closed before the program starts, so its first write must fail.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = tallowx(plane)
            .arg("--help")
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert_eq!(output.status.signal(), Some(13), "{plane}: {output:?}");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{plane}");
    }
}

/// `tallowx-net.tl` starts with a copy of `tallowx.tl`, made by
/// `scripts/sync-net.sh`. A stale copy would give `send` old copy semantics.
#[test]
fn the_network_program_is_in_sync() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &str| {
        fs::read_to_string(root.join(path))
            .unwrap()
            .replace("\r\n", "\n")
    };
    let tool = read("tallowx.tl");
    let shared = &tool[..tool.find("\nfn main() {").unwrap() + 1];
    let expected = [
        shared,
        &read("scripts/protocol-v2.tl.inc"),
        &read("scripts/net-commands.tl.inc"),
        &read("scripts/net-main.tl.inc"),
    ]
    .concat();
    let generated = read("tallowx-net.tl");
    let body = &generated[generated.find("\n\n").unwrap() + 2..];
    assert!(
        body == expected,
        "run scripts/sync-net.sh and commit the result"
    );
}

/// Protocol v1 end to end: two processes, the helper beside the executable, and
/// nothing taken from the caller's environment.
#[test]
fn cleartext_transfer_uses_the_helper_beside_the_executable() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let inbox = dir.path().join("inbox");
    make_tree(&source);
    // Packing an empty file fails with "transfer.tree_hash: empty hash array".
    // Tallow-Copy PR 13 fixes that; drop this line when it lands.
    fs::remove_file(source.join("sub/zero.bin")).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();

    let mut receiver = tallowx("auto")
        .env("TALLOWX_NET_HELPER", "/nonexistent/helper")
        .args([
            "receive",
            inbox.to_str().unwrap(),
            &port.to_string(),
            "--tcp",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(receiver.stdout.take().unwrap()).lines();
    lines
        .find(|line| line.as_ref().unwrap().contains("listening on port"))
        .expect("the receiver announces its port")
        .unwrap();
    // The announcement comes just before the helper binds the port.
    std::thread::sleep(std::time::Duration::from_secs(1));

    let sent = tallowx("auto")
        .args([
            "send",
            source.to_str().unwrap(),
            &format!("127.0.0.1:{port}"),
            "--tcp",
        ])
        .output()
        .unwrap();
    if !sent.status.success() {
        let _ = receiver.kill();
    }
    assert_eq!(sent.status.code(), Some(0), "{}", text(&sent));
    let rest: Vec<String> = lines.map_while(Result::ok).collect();
    assert_eq!(receiver.wait().unwrap().code(), Some(0), "{rest:?}");
    assert_eq!(
        fs::read(inbox.join("sub/big.bin")).unwrap(),
        vec![7u8; 3_000_000]
    );
    assert_eq!(
        fs::read(inbox.join("sub/with space.txt")).unwrap(),
        b"space\n"
    );
}
