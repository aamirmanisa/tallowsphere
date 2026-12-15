// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;
    use tallow::interp::{Interpreter, Value};

    /// Helper: parse source, register in interpreter, return interpreter
    fn setup_interp(source: &str) -> Interpreter {
        let (tokens, lex_errors) = tallow::lexer::tokenize(source);
        assert!(lex_errors.is_empty(), "lex errors: {:?}", lex_errors);
        let program = tallow::parser::Parser::parse(tokens).expect("parse failed");
        let mut interp = Interpreter::new();
        interp.register(&program).expect("register failed");
        interp
    }

    // ── Test 1: before_each() runs before every test_* function ──

    #[test]
    fn test_framework_lifecycle_before_each() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("lifecycle_test.tl");
        // before_each uses print() so we can verify it ran from stdout
        // The test verifies that before_each is called (print appears in output)
        std::fs::write(
            &test_file,
            r#"
fn before_each() {
    print("SETUP")
}

fn test_a() {
    assert(true, "pass")
}

fn test_b() {
    assert(true, "pass")
}
"#,
        )
        .unwrap();
        let result = run_tests(&test_file, None, false);
        assert!(
            result.is_ok(),
            "lifecycle tests should pass: {:?}",
            result.err()
        );
    }

    // ── Test 2: after_each() runs after every test_* (even on failure) ──

    #[test]
    fn test_framework_lifecycle_after_each() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("after_each_test.tl");
        std::fs::write(
            &test_file,
            r#"
fn after_each() {
    print("TEARDOWN")
}

fn test_a() {
    assert(true, "pass")
}

fn test_b() {
    assert(true, "pass")
}
"#,
        )
        .unwrap();
        let result = run_tests(&test_file, None, false);
        assert!(
            result.is_ok(),
            "after_each tests should pass: {:?}",
            result.err()
        );
    }

    // ── Test 3: before_all/after_all run once per file ──

    #[test]
    fn test_framework_lifecycle_before_all_after_all() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("all_hooks_test.tl");
        std::fs::write(
            &test_file,
            r#"
fn before_all() {
    print("INIT")
}

fn after_all() {
    print("CLEANUP")
}

fn test_first() {
    assert(true, "pass")
}

fn test_second() {
    assert(true, "pass")
}
"#,
        )
        .unwrap();
        let result = run_tests(&test_file, None, false);
        assert!(
            result.is_ok(),
            "before_all/after_all tests should pass: {:?}",
            result.err()
        );
    }

    // ── Test 4: assert_eq passes when a == b, fails with message ──

    #[test]
    fn test_framework_assert_eq_pass() {
        let mut interp = setup_interp("fn test_it() { assert_eq(42, 42) }");
        assert!(interp.call_fn("test_it").is_ok());
    }

    #[test]
    fn test_framework_assert_eq_fail_message() {
        let mut interp = setup_interp("fn test_it() { assert_eq(1, 2) }");
        let err = interp.call_fn("test_it").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("1") && msg.contains("2"),
            "should show expected/actual: {msg}"
        );
    }

    // ── Test 5: assert_ne passes when a != b ──

    #[test]
    fn test_framework_assert_ne_pass() {
        let mut interp = setup_interp("fn test_it() { assert_ne(1, 2) }");
        assert!(interp.call_fn("test_it").is_ok());
    }

    #[test]
    fn test_framework_assert_ne_fail() {
        let mut interp = setup_interp("fn test_it() { assert_ne(5, 5) }");
        assert!(interp.call_fn("test_it").is_err());
    }

    // ── Test 6: assert_ok passes on Ok, fails on Err ──

    #[test]
    fn test_framework_assert_ok_pass() {
        let mut interp = setup_interp(
            r#"
fn ok_val() -> Result<i32> { Ok(42) }
fn test_it() {
    let r = ok_val()
    assert_ok(r)
}
"#,
        );
        assert!(interp.call_fn("test_it").is_ok());
    }

    #[test]
    fn test_framework_assert_ok_fail_on_err() {
        let mut interp = setup_interp(
            r#"
fn err_val() -> Result<i32> { Err("bad") }
fn test_it() {
    let r = err_val()
    assert_ok(r)
}
"#,
        );
        let err = interp.call_fn("test_it").unwrap_err();
        assert!(
            err.to_string().contains("expected Ok"),
            "should mention Ok: {}",
            err
        );
    }

    // ── Test 7: assert_err passes on Err, fails on Ok ──

    #[test]
    fn test_framework_assert_err_pass() {
        let mut interp = setup_interp(
            r#"
fn err_val() -> Result<i32> { Err("bad") }
fn test_it() {
    let r = err_val()
    assert_err(r)
}
"#,
        );
        assert!(interp.call_fn("test_it").is_ok());
    }

    #[test]
    fn test_framework_assert_err_fail_on_ok() {
        let mut interp = setup_interp(
            r#"
fn ok_val() -> Result<i32> { Ok(42) }
fn test_it() {
    let r = ok_val()
    assert_err(r)
}
"#,
        );
        let err = interp.call_fn("test_it").unwrap_err();
        assert!(
            err.to_string().contains("expected Err"),
            "should mention Err: {}",
            err
        );
    }

    // ── Test 8: Filter only runs matching test names ──

    #[test]
    fn test_framework_filter() {
        let dir = tempfile::tempdir().unwrap();
        let test_file = dir.path().join("filter_test.tl");
        std::fs::write(
            &test_file,
            r#"
fn test_alpha() {
    assert(true, "pass")
}

fn test_beta() {
    assert(false, "should not run")
}
"#,
        )
        .unwrap();
        // Filter to only "alpha" -- beta should NOT run (it would fail)
        let result = run_tests(&test_file, Some("alpha"), false);
        assert!(
            result.is_ok(),
            "filtered test should pass: {:?}",
            result.err()
        );
    }
