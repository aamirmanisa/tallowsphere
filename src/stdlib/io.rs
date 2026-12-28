//! Standard library: `tallow.io` -- standard input.
//!
//! One reader serves both engines: the interpreter through [`dispatch`], and
//! compiled programs through `src/runtime/io_ffi.rs`. What counts as text, how
//! it splits into lines and what a failure says therefore cannot differ.

use std::io::{IsTerminal, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use super::StdlibResult;
use crate::interp::Value;

/// True while a read of standard input is waiting for data.
static READING: AtomicBool = AtomicBool::new(false);

/// True once a compiled run of this program died and the interpreter took over.
static LOST_TO_NATIVE_RUN: AtomicBool = AtomicBool::new(false);

/// Dispatch a `tallow.io.*` function call.
///
/// Both functions are declared with bare return types, so a failure is a
/// runtime error on both engines, like `fs.read_file`, and not an `Err` value.
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    let build: fn(String) -> Value = match function {
        "read_stdin_lines" => |text| {
            Value::Array(text.lines().map(|line| Value::String(line.to_string())).collect())
        },
        "read_stdin" => Value::String,
        _ => return None,
    };
    if !args.is_empty() {
        return Some(Err(format!("io.{function}: takes no arguments, got {}", args.len())));
    }
    Some(read_stdin_text().map(build).map_err(|e| format!("io.{function}: {e}")))
}

/// Read standard input to its end as text.
pub(crate) fn read_stdin_text() -> Result<String, String> {
    let stdin = std::io::stdin();
    // A pipe can be read only once. If the compiled run died after reading it,
    // the interpreter would see an empty or shortened input and finish as if
    // that were all of it. A terminal can simply be asked again.
    if LOST_TO_NATIVE_RUN.load(Ordering::SeqCst) && !stdin.is_terminal() {
        return Err("the compiled run crashed and may already have read the input, which can be \
                    read only once; run again with --interpret"
            .to_string());
    }
    let mut bytes = Vec::new();
    // Marked while holding the lock, so a second thread waiting for its turn
    // cannot be left unmarked when the first one finishes.
    let mut input = stdin.lock();
    READING.store(true, Ordering::SeqCst);
    let read = input.read_to_end(&mut bytes);
    READING.store(false, Ordering::SeqCst);
    drop(input);
    read.map_err(|e| e.to_string())?;
    decode_text(bytes)
}

/// Accept `bytes` only if both engines can carry them unchanged as a String.
///
/// A compiled program holds a String as a NUL-terminated C string, so text with
/// a NUL inside would be cut there. Refusing it on both engines keeps them equal
/// and names the usual cause, UTF-16 or binary input, instead of losing data.
fn decode_text(bytes: Vec<u8>) -> Result<String, String> {
    let text = String::from_utf8(bytes).map_err(|e| {
        format!(
            "the input is not UTF-8 text (invalid byte at offset {})",
            e.utf8_error().valid_up_to()
        )
    })?;
    match text.find('\0') {
        Some(offset) => Err(format!("the input is not text (NUL byte at offset {offset})")),
        None => Ok(text),
    }
}

/// Is a read of standard input waiting right now?
///
/// The interpreter cannot act on Ctrl-C while it is blocked in that read, so
/// the CLI's handler asks this and ends the process itself.
pub fn is_reading() -> bool {
    READING.load(Ordering::SeqCst)
}

/// Record that a compiled run of this program crashed, before the interpreter
/// runs it again: standard input that is not a terminal may be gone.
pub fn mark_lost_to_native_run() {
    LOST_TO_NATIVE_RUN.store(true, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// Set for the child process that runs [`child_reads_its_standard_input`].
    const CHILD: &str = "TALLOW_TEST_IO_CHILD";

    #[test]
    fn decode_keeps_text_and_names_the_first_bad_byte() {
        assert_eq!(decode_text(b"".to_vec()), Ok(String::new()));
        assert_eq!(decode_text("gäm 日本\r\n".into()), Ok("gäm 日本\r\n".to_string()));
        assert_eq!(
            decode_text(b"ok\n\xff\xfe".to_vec()),
            Err("the input is not UTF-8 text (invalid byte at offset 3)".to_string())
        );
        // UTF-16 without a byte order mark is valid UTF-8 with NULs in it.
        assert_eq!(
            decode_text(b"h\0i\0".to_vec()),
            Err("the input is not text (NUL byte at offset 1)".to_string())
        );
    }

    #[test]
    fn arguments_and_unknown_names_are_refused() {
        let Some(Err(message)) = dispatch("read_stdin_lines", vec![Value::Int(1)]) else {
            panic!("an argument must be refused before anything is read");
        };
        assert_eq!(message, "io.read_stdin_lines: takes no arguments, got 1");
        assert!(dispatch("read_line", vec![]).is_none());
    }

    /// Not a check of its own: the tests below start this test binary again, to
    /// get a process with a standard input of its own. It runs in `--lib`, the
    /// one suite that CI executes on Linux, macOS and Windows.
    #[test]
    fn child_reads_its_standard_input() {
        let Ok(what) = std::env::var(CHILD) else {
            return;
        };
        if what == "after a native crash" {
            mark_lost_to_native_run();
        }
        let source = if what == "text" {
            "fn main() { print(io.read_stdin()) }"
        } else {
            "fn main() { for line in io.read_stdin_lines() { print(line) } }"
        };
        let (tokens, errors) = crate::lexer::tokenize(source);
        assert!(errors.is_empty(), "{errors:?}");
        let program = crate::parser::Parser::parse(tokens).expect("the program parses");
        let mut interp = crate::interp::Interpreter::new();
        match interp.run(&program) {
            Ok(_) => eprintln!("RESULT {:?}", interp.output),
            Err(e) => eprintln!("RESULT error: {e}"),
        }
    }

    fn run_child(what: &str, input: &[u8]) -> String {
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", "--nocapture", "stdlib::io::tests::child_reads_its_standard_input"])
            .env(CHILD, what)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the test binary again");
        let mut pipe = child.stdin.take().expect("piped stdin");
        // The refused case ends without reading, so the pipe may already be closed.
        let _ = pipe.write_all(input);
        drop(pipe);
        let out = child.wait_with_output().expect("child output");
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        stderr
            .lines()
            .find_map(|line| line.strip_prefix("RESULT "))
            .unwrap_or_else(|| panic!("no result from the child:\n{stderr}"))
            .to_string()
    }

    #[test]
    fn piped_input_reaches_a_program() {
        assert_eq!(run_child("lines", b"a\r\n\nlast"), r#"["a", "", "last"]"#);
        assert_eq!(run_child("lines", b""), "[]");
        assert_eq!(run_child("text", b"a\r\nb\n"), r#"["a\r\nb\n"]"#);
        assert_eq!(run_child("text", b""), r#"[""]"#);
    }

    #[test]
    fn input_larger_than_any_pipe_buffer_arrives_whole() {
        let line = "0123456789abcde\n";
        let expected = format!("{:?}", vec!["0123456789abcde"; 100_000]);
        // Not `assert_eq!`: a failure would print both sides.
        assert!(run_child("lines", line.repeat(100_000).as_bytes()) == expected);
    }

    #[test]
    fn input_that_is_not_text_stops_the_program() {
        let result = run_child("lines", b"\xff\xfeh\0i\0");
        assert!(
            result.starts_with(
                "error: io.read_stdin_lines: the input is not UTF-8 text (invalid byte at offset 0)"
            ),
            "{result}"
        );
    }

    /// The interpreter must not mistake a pipe that a crashed compiled run has
    /// already emptied for empty input.
    #[test]
    fn a_pipe_is_not_read_again_after_a_native_crash() {
        let result = run_child("after a native crash", b"a\n");
        assert!(
            result.starts_with("error: io.read_stdin_lines: the compiled run crashed"),
            "{result}"
        );
    }
}
