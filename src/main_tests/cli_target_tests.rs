// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use tallow::codegen::TargetConfig;

    #[test]
    fn cli_target_arm64_linux_parsed() {
        // Simulates: tallow build --target arm64-linux file.tl
        let target_str = "arm64-linux";
        let tc = TargetConfig::from_target_str(target_str).unwrap();
        assert_eq!(tc.triple, "aarch64-unknown-linux-gnu");
    }

    #[test]
    fn cli_target_default_uses_host() {
        // When no --target is provided, TargetConfig::host() is used
        let tc = TargetConfig::host();
        // On Windows test machine:
        if cfg!(target_os = "windows") {
            assert_eq!(tc.triple, "x86_64-pc-windows-msvc");
        } else if cfg!(target_os = "macos") {
            assert!(tc.triple.contains("apple"));
        } else {
            assert!(tc.triple.contains("linux"));
        }
    }

    #[test]
    fn cli_target_cross_compile_run_warning() {
        // tallow run --target arm64-linux should detect cross-compilation
        let host = TargetConfig::host();
        let cross = TargetConfig::from_target_str("arm64-linux").unwrap();
        // On a non-ARM64 Linux machine, these triples differ
        if host.triple != "aarch64-unknown-linux-gnu" {
            assert_ne!(host.triple, cross.triple);
        }
    }

    #[test]
    fn cli_target_list_targets() {
        let output = TargetConfig::list_targets();
        assert!(output.contains("x86_64-linux"));
        assert!(output.contains("arm64-linux"));
        assert!(output.contains("wasm"));
        assert!(output.contains("x86_64-macos"));
        assert!(output.contains("arm64-macos"));
        assert!(output.contains("x86_64-windows"));
        assert!(output.contains("aarch64-unknown-linux-gnu"));
        assert!(output.contains("wasm32-wasi"));
    }

    #[test]
    fn cli_target_invalid_shows_error() {
        let result = TargetConfig::from_target_str("invalid-target");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("Supported targets"),
            "Error should list targets: {err}"
        );
        assert!(err.contains("x86_64-linux"));
        assert!(err.contains("wasm"));
    }

    #[test]
    fn cli_target_wasm_output_extension() {
        // WASM target should produce .wasm file
        let tc = TargetConfig::from_target_str("wasm").unwrap();
        assert!(tc.is_wasm);
        let path = std::path::PathBuf::from("test.tl");
        let output = if tc.is_wasm {
            path.with_extension("wasm")
        } else if tc.is_windows {
            path.with_extension("exe")
        } else {
            path.with_extension("")
        };
        assert_eq!(output.extension().unwrap(), "wasm");
    }

    #[test]
    fn cli_target_build_ir_uses_specified_target() {
        // Full integration test: parse source, codegen with specific target, check IR
        let source = r#"fn main() { print("hello") }"#;
        let (tokens, errors) = tallow::lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let (env, _) = tallow::typeck::TypeChecker::new(&program).check();

        let target = TargetConfig::from_target_str("arm64-linux").unwrap();
        let mut cg = tallow::codegen::CodeGen::new_with_target(&program, &env, target);
        let ir = cg.emit_module().unwrap();

        assert!(
            ir.contains("aarch64-unknown-linux-gnu"),
            "IR triple should be aarch64"
        );
        assert!(
            !ir.contains("x86_64"),
            "IR should not contain x86_64 for arm64 target"
        );
    }
