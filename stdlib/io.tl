// tallow.io — Standard input
//
// Reads the text another program pipes in, or a file redirected with `<`.
// Works the same on Linux, macOS and Windows; `/dev/stdin` is Unix only.
//
// Both functions read to the end of the input before they return, so the input
// can be read once: a second call gets whatever is left, which is normally
// nothing. At a terminal they wait until the user ends the input (Ctrl-D, or
// Ctrl-Z then Enter on Windows).
//
// The input must be UTF-8 text. Input that is not (invalid UTF-8, or a NUL
// byte, as in UTF-16 text or a binary file) stops the program with an error on
// both engines, the same contract as `fs.read_file`. It is never cut short or
// replaced, and it is not an `Err` value.

/// Read all of standard input and return its lines, without line endings.
///
/// Splits as `fs.read_lines` does: at `\n` or `\r\n`, and a final line ending
/// adds no empty last line. Empty input returns an empty array.
// native: reads standard input to the end, splits it into lines
native fn read_stdin_lines() -> []String

/// Read all of standard input and return it as one String, unchanged.
///
/// Line endings are kept as they arrived. Empty input returns "".
// native: reads standard input to the end
native fn read_stdin() -> String
