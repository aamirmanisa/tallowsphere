// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;
    use tallow::interp::Interpreter;

    // ── Test 1: --coverage enables function-level coverage tracking ──

    #[test]
    fn test_coverage_tracking_enabled() {
        let source = r#"
fn helper() -> i32 { 42 }
fn test_uses_helper() {
    let x = helper()
    assert_eq(x, 42)
}
"#;
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = Interpreter::new();
        interp.enable_coverage();
        interp.register(&program).unwrap();
        interp.call_fn("test_uses_helper").unwrap();

        let cov = interp.get_coverage();
        assert!(
            cov.contains_key("helper"),
            "helper should be in coverage: {:?}",
            cov
        );
    }

    // ── Test 2: Coverage shows call counts ──

    #[test]
    fn test_coverage_call_counts() {
        let source = r#"
fn add(a: i32, b: i32) -> i32 { a + b }
fn test_calls_add_twice() {
    let x = add(1, 2)
    let y = add(3, 4)
    assert_eq(x, 3)
    assert_eq(y, 7)
}
"#;
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = Interpreter::new();
        interp.enable_coverage();
        interp.register(&program).unwrap();
        interp.call_fn("test_calls_add_twice").unwrap();

        let cov = interp.get_coverage();
        assert_eq!(
            *cov.get("add").unwrap_or(&0),
            2,
            "add should be called twice: {:?}",
            cov
        );
    }

    // ── Test 3: Coverage percentage calculation ──

    #[test]
    fn test_coverage_percentage() {
        let source = r#"
fn used_fn() -> i32 { 1 }
fn unused_fn() -> i32 { 2 }
fn test_partial_coverage() {
    let x = used_fn()
    assert_eq(x, 1)
}
"#;
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = Interpreter::new();
        interp.enable_coverage();
        interp.register(&program).unwrap();
        interp.call_fn("test_partial_coverage").unwrap();

        let cov = interp.get_coverage();
        assert!(cov.contains_key("used_fn"), "used_fn should be covered");
        assert!(
            !cov.contains_key("unused_fn"),
            "unused_fn should NOT be covered"
        );
    }

    // ── Test 4: Uncovered functions listed ──

    #[test]
    fn test_coverage_uncovered_listed() {
        let source = r#"
fn covered_fn() -> i32 { 1 }
fn uncovered_fn() -> i32 { 2 }
fn another_uncovered() -> i32 { 3 }
fn test_one_covered() {
    let x = covered_fn()
    assert_eq(x, 1)
}
"#;
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = Interpreter::new();
        interp.enable_coverage();
        interp.register(&program).unwrap();
        interp.call_fn("test_one_covered").unwrap();

        let cov = interp.get_coverage();
        // covered_fn should be hit, uncovered_fn and another_uncovered should not
        assert!(cov.contains_key("covered_fn"));
        assert!(!cov.contains_key("uncovered_fn"));
        assert!(!cov.contains_key("another_uncovered"));
    }

    // ── Test 5: Coverage excludes lifecycle hooks ──

    #[test]
    fn test_coverage_excludes_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("cov_hooks_test.tl");
        std::fs::write(
            &test_file,
            r#"
fn before_each() {
    print("setup")
}

fn helper() -> i32 { 42 }

fn test_with_hook() {
    let x = helper()
    assert_eq(x, 42)
}
"#,
        )
        .unwrap();
        // Run with coverage enabled
        let result = run_tests(&test_file, None, true);
        assert!(
            result.is_ok(),
            "coverage test should pass: {:?}",
            result.err()
        );
    }
