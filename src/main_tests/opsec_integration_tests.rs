// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    fn run_check(source: &str) -> tallow::error::Diagnostics {
        let (tokens, _) = tallow::lexer::tokenize(source);
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let (env, _) = tallow::typeck::TypeChecker::new(&program).check();
        tallow::opsec_pass::OpsecPass::new(&program, &env).check()
    }

    #[test]
    fn opsec_valid_fixture_no_errors() {
        let source = std::fs::read_to_string("tests/fixtures/opsec_valid.tl")
            .expect("opsec_valid.tl fixture missing");
        let diags = run_check(&source);
        assert!(
            !diags.has_errors(),
            "opsec_valid.tl should produce no errors, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn opsec_invalid_fixture_emits_e0900() {
        let source = std::fs::read_to_string("tests/fixtures/opsec_invalid.tl")
            .expect("opsec_invalid.tl fixture missing");
        let diags = run_check(&source);
        assert!(diags.has_errors(), "opsec_invalid.tl should emit errors");
        assert!(
            diags.items.iter().any(|d| d.code == "E0900"),
            "expected E0900 cross-profile error"
        );
    }
