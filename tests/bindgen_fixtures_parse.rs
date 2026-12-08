//! Every `tallow-bindgen` fixture must be a program the parser accepts.
//!
//! This lives in the ROOT crate because that is where the parser is: the
//! generator cannot depend on `tallow` (the root already depends on the
//! generator), so the check has to run from above.
//!
//! It exists because CI failed on it. The fixtures used `@handle` on a struct and
//! `ssn: secret String` — syntax the parser rejects — while the generator's own
//! scanner read them happily, so `cargo test -p tallow-bindgen` was green and the
//! `abi-interop` job died at its first real parse. A fixture the language does
//! not accept can never be evidence about the compiler.

use std::path::PathBuf;

#[test]
fn every_bindgen_fixture_parses_with_the_real_parser() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("crates/tallow-bindgen/tests/fixtures");
    let mut checked = 0;
    let mut failures: Vec<String> = Vec::new();
    let entries = std::fs::read_dir(&dir).expect("fixtures dir");
    for entry in entries {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("tl") {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read fixture");
        let (tokens, lex_errors) = tallow::lexer::tokenize(&src);
        if !lex_errors.is_empty() {
            failures.push(format!("{}: lex errors: {lex_errors:?}", path.display()));
            continue;
        }
        if let Err(e) = tallow::parser::Parser::parse(tokens) {
            failures.push(format!("{}: parse error: {e}", path.display()));
        }
        checked += 1;
    }
    assert!(
        failures.is_empty(),
        "fixtures the parser rejects cannot be evidence about the compiler:\n{}",
        failures.join("\n")
    );
    assert!(checked >= 3, "expected at least three fixtures, saw {checked}");
}
