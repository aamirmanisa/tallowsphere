//! `io.read_stdin_lines` / `io.read_stdin` through the CLI, on both engines.
//!
//! Every program runs in the interpreter and as a compiled program with the
//! same bytes piped in, and the two must print the same thing. The reader's own
//! tests, which also run on Windows, are in `src/stdlib/io.rs`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

struct Run {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

/// A program on disk, removed with everything built from it.
struct Program {
    dir: tempfile::TempDir,
}

impl Program {
    fn new(source: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::write(dir.path().join("prog.tl"), source).expect("write program");
        Program { dir }
    }

    fn source(&self) -> PathBuf {
        self.dir.path().join("prog.tl")
    }

    fn tallow_run(&self, flags: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tallow"));
        cmd.arg("run").args(flags).arg(self.source());
        cmd
    }

    /// Compile once, so that each input costs a run and not another link.
    fn build(&self) -> PathBuf {
        let out = Command::new(env!("CARGO_BIN_EXE_tallow"))
            .args(["build", "prog.tl"])
            .current_dir(self.dir.path())
            .output()
            .expect("tallow build");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        self.dir.path().join("prog").with_extension(std::env::consts::EXE_EXTENSION)
    }

    /// Both engines, one after the other, with each input.
    fn check(&self, inputs: &[&[u8]], check: impl Fn(usize, &str, Run)) {
        let binary = self.build();
        for (i, input) in inputs.iter().enumerate() {
            check(i, "interpreter", feed(&mut self.tallow_run(&["--interpret"]), input));
            check(i, "native", feed(&mut Command::new(&binary), input));
        }
    }

    fn prints(&self, cases: &[(&[u8], &str)]) {
        let inputs: Vec<&[u8]> = cases.iter().map(|(input, _)| *input).collect();
        self.check(&inputs, |i, engine, run| {
            assert_eq!(run.code, Some(0), "input {i}, {engine}: {}", run.stderr);
            assert_eq!(run.stdout, cases[i].1, "input {i}, {engine}");
        });
    }
}

fn start(cmd: &mut Command) -> Child {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the program")
}

fn feed(cmd: &mut Command, input: &[u8]) -> Run {
    let mut child = start(cmd);
    // A program that never reads can end first, which closes the pipe.
    let _ = child.stdin.take().expect("piped stdin").write_all(input);
    let out = child.wait_with_output().expect("program output");
    Run {
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
    }
}

#[test]
fn lines_are_an_ordinary_string_array() {
    // The import, a call from a helper with a declared return type, a loop and
    // an index: each reaches the array another way.
    Program::new(
        r#"import tallow.io
fn load() -> []String { return io.read_stdin_lines() }
fn count(xs: []String) -> Int { return xs.len() }
fn main() {
    let lines = load()
    print(count(lines))
    for line in lines { print("[{line}]") }
    if lines.len() > 0 { print(lines[0].split(",")[0]) }
    print(lines)
    print(io.read_stdin_lines().len())
}
"#,
    )
    .prints(&[
        (
            "a,b\r\n\ngäm 日本".as_bytes(),
            "3\n[a,b]\n[]\n[gäm 日本]\na\n[\"a,b\", \"\", \"gäm 日本\"]\n0\n",
        ),
        (b"", "0\n[]\n0\n"),
        (b"\n", "1\n[]\n\n[\"\"]\n0\n"),
    ]);
}

#[test]
fn text_is_a_string_with_its_line_endings() {
    Program::new(
        r#"fn main() {
    let text = io.read_stdin()
    print(text.len())
    print("<{text}>")
    if text { print("some") } else { print("none") }
    if io.read_stdin() { print("more") } else { print("end") }
}
"#,
    )
    .prints(&[(b"x\r\ny\n", "5\n<x\r\ny\n>\nsome\nend\n"), (b"", "0\n<>\nnone\nend\n")]);
}

#[test]
fn question_mark_gives_the_value_back() {
    // Both calls return a bare value, so `?` has nothing to unwrap. Reading a
    // Result tag there would take the line count for one: a single line of
    // input would count as a failure. `other` has a local named like the module.
    Program::new(
        r#"struct Box { a: Int }
fn other() {
    let io = Box { a: 3 }
    print(io.a)
}
fn main() {
    let lines = io.read_stdin_lines()?
    print(lines.len())
    print(lines[0])
    let rest = io.read_stdin()?
    print(rest.len())
    other()
}
"#,
    )
    .prints(&[(b"only\n", "1\nonly\n0\n3\n"), (b"one\ntwo\n", "2\none\n0\n3\n")]);
}

#[test]
fn input_that_is_not_text_stops_both_engines_with_one_message() {
    let messages = [
        "io.read_stdin_lines: the input is not UTF-8 text (invalid byte at offset 3)",
        "io.read_stdin_lines: the input is not text (NUL byte at offset 3)",
    ];
    Program::new("fn main() {\n    print(io.read_stdin_lines().len())\n}\n").check(
        &[b"ok\n\xff\xfe", b"a\nb\0c\n"],
        |i, engine, run| {
            assert_eq!(run.code, Some(1), "{engine}: {}", run.stderr);
            assert_eq!(run.stdout, "", "{engine}");
            assert!(run.stderr.contains(messages[i]), "{engine}: {}", run.stderr);
        },
    );
}

/// Endless recursion ends the compiled run with a signal, and `tallow run` then
/// starts the interpreter. The input is gone by then: it must say so, and not
/// carry on as if there had been none.
#[cfg(unix)]
#[test]
fn a_native_crash_does_not_turn_piped_input_into_empty_input() {
    let program = Program::new(
        r#"fn deep(n: Int) -> Int { return deep(n + 1) + deep(n + 2) + 1 }
fn main() {
    let lines = io.read_stdin_lines()
    if lines.len() > 0 { print(deep(0)) }
    print("no input")
}
"#,
    );
    let run = feed(&mut program.tallow_run(&[]), b"a\n");
    assert!(run.stderr.contains("native run crashed"), "{}", run.stderr);
    assert!(run.stderr.contains("the compiled run crashed"), "{}", run.stderr);
    assert_eq!(run.stdout, "");
    assert_eq!(run.code, Some(1));
}

/// Ctrl-C while a program waits for input ends it on both engines. Without
/// `--interpret` the compiled run is the one that waits: its end must not count
/// as a crash and start the program again in the interpreter.
#[cfg(unix)]
#[test]
fn ctrl_c_ends_a_program_that_waits_for_input() {
    use std::os::unix::process::CommandExt;
    use std::time::{Duration, Instant};

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let limit = Instant::now() + Duration::from_secs(120);
        while !done() {
            assert!(Instant::now() < limit, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    for flags in [&["--interpret"][..], &[]] {
        let program = Program::new("fn main() {}");
        let ready = program.dir.path().join("ready");
        std::fs::write(
            program.source(),
            format!(
                "fn main() {{\n    fs.write_file(\"{}\", \"x\")\n    print(io.read_stdin_lines().len())\n}}\n",
                Path::display(&ready)
            ),
        )
        .expect("write program");
        // A process group of its own: the signal then reaches what a terminal's
        // Ctrl-C would reach, and not this test. The pipe stays open and empty.
        let mut child = start(program.tallow_run(flags).process_group(0));
        wait_until("the program starts", || ready.exists());
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(unsafe { libc::kill(-(child.id() as i32), libc::SIGINT) }, 0);
        wait_until("Ctrl-C ends the program", || child.try_wait().expect("wait").is_some());
        let out = child.wait_with_output().expect("program output");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(130), "{flags:?}: {stderr}");
        assert!(!stderr.contains("crashed"), "{flags:?}: {stderr}");
        assert_eq!(out.stdout, b"", "{flags:?}");
    }
}
