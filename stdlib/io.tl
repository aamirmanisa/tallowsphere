// tallow.io — standard input/output streams
//
// Cross-platform standard input. `io.read_stdin_lines() -> []String` reads the
// process's own standard input rather than opening a device path, so it works
// on every platform. It is the portable replacement for the Unix-only
// `fs.read_lines("/dev/stdin")` idiom, which fails where `/dev/stdin` does not
// exist (e.g. Windows).

/// Read all of standard input and return its lines, one string per line.
///
/// Reads until EOF and takes no arguments. Splitting matches `fs.read_lines`:
/// a final newline does not produce a trailing empty element and CRLF is
/// handled. A read failure is a runtime error, never an empty array.
// native: reads stdin to EOF, splits on newlines
native fn read_stdin_lines() -> []String
