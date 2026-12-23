// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    // ── Test 1: Exit codes have correct values ──
    #[test]
    fn test_exit_codes_values() {
        assert_eq!(exit_codes::SUCCESS, 0);
        assert_eq!(exit_codes::COMPILE_ERROR, 1);
        assert_eq!(exit_codes::LEGAL_VIOLATION, 2);
        assert_eq!(exit_codes::PRIVACY_VIOLATION, 3);
        assert_eq!(exit_codes::PERMISSION_VIOLATION, 4);
        assert_eq!(exit_codes::IO_ERROR, 5);
        assert_eq!(exit_codes::DEPENDENCY_ERROR, 6);
        assert_eq!(exit_codes::NETWORK_ERROR, 7);
        assert_eq!(exit_codes::ICE, 8);
        assert_eq!(exit_codes::USAGE_ERROR, 64);
        assert_eq!(exit_codes::INTERRUPTED, 130);
    }

    // ── Test 2: Exit codes are distinct ──
    #[test]
    fn test_exit_codes_distinct() {
        let codes = [
            exit_codes::SUCCESS,
            exit_codes::COMPILE_ERROR,
            exit_codes::LEGAL_VIOLATION,
            exit_codes::PRIVACY_VIOLATION,
            exit_codes::PERMISSION_VIOLATION,
            exit_codes::IO_ERROR,
            exit_codes::DEPENDENCY_ERROR,
            exit_codes::NETWORK_ERROR,
            exit_codes::ICE,
            exit_codes::USAGE_ERROR,
            exit_codes::INTERRUPTED,
        ];
        let mut unique = std::collections::HashSet::new();
        for code in &codes {
            assert!(unique.insert(code), "duplicate exit code: {code}");
        }
    }

    // ── Test 3: Version output includes platform info ──
    #[test]
    fn test_version_output_fields() {
        // Verify the environment variables exist at compile time
        let version = env!("CARGO_PKG_VERSION");
        assert!(!version.is_empty(), "CARGO_PKG_VERSION should be set");
        let platform = std::env::consts::OS;
        assert!(!platform.is_empty(), "OS const should be set");
        let arch = std::env::consts::ARCH;
        assert!(!arch.is_empty(), "ARCH const should be set");
    }

    // ── Test 4: Config path uses dirs crate ──
    #[test]
    fn test_config_path() {
        let config_dir = dirs::config_dir()
            .unwrap_or_else(|| std::path::PathBuf::from("."))
            .join("tallow");
        let config_path = config_dir.join("config.toml");
        let path_str = config_path.display().to_string();
        assert!(
            path_str.contains("tallow"),
            "config path should contain 'tallow': {path_str}"
        );
        assert!(
            path_str.ends_with("config.toml"),
            "config path should end with config.toml: {path_str}"
        );
    }

    // ── Test 5: Shell completions enum has all expected shells ──
    #[test]
    fn test_completions_shells_exist() {
        // Verify all expected shells are valid enum variants
        let shells = vec![
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
            clap_complete::Shell::Elvish,
        ];
        assert_eq!(shells.len(), 5, "should have 5 shell variants");
    }

    // ── Test 6: CLI struct parses with global flags ──
    #[test]
    fn test_cli_global_flags_definition() {
        // Verify the CLI struct can be constructed with global flags
        // (this tests that the derive macro generates valid code)
        use clap::CommandFactory;
        let cmd = Cli::command();
        // Check global args exist
        let quiet_arg = cmd.get_arguments().find(|a| a.get_id() == "quiet");
        assert!(quiet_arg.is_some(), "CLI should have --quiet flag");
        let verbose_arg = cmd.get_arguments().find(|a| a.get_id() == "verbose");
        assert!(verbose_arg.is_some(), "CLI should have --verbose flag");
        let no_color_arg = cmd.get_arguments().find(|a| a.get_id() == "no_color");
        assert!(no_color_arg.is_some(), "CLI should have --no-color flag");
    }

    // ── Test 7: Check command JSON output format ──
    #[test]
    fn test_check_json_output_format() {
        let source = r#"
fn main() {
    let x: i32 = 42
    print(x)
}
"#;
        let (tokens, lex_errors) = tallow::lexer::tokenize(source);
        assert!(lex_errors.is_empty());
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let (env, typeck_diags) = tallow::typeck::TypeChecker::new(&program).check();
        let _ = &env; // used for compilation

        // Simulate JSON diagnostic output
        let filename = "test.tl";
        let errors = typeck_diags.error_count();
        let warnings = typeck_diags.warning_count();
        let diag_json: Vec<serde_json::Value> = typeck_diags
            .items
            .iter()
            .map(|d| {
                let (line, col) = d.span.line_col(source);
                serde_json::json!({
                    "code": d.code,
                    "severity": match d.severity {
                        tallow::error::Severity::Error => "error",
                        tallow::error::Severity::Warning => "warning",
                    },
                    "message": d.msg,
                    "file": filename,
                    "line": line,
                    "column": col,
                })
            })
            .collect();
        let output = serde_json::json!({
            "file": filename,
            "errors": errors,
            "warnings": warnings,
            "items": program.items.len(),
            "diagnostics": diag_json,
        });
        let json_str = serde_json::to_string_pretty(&output).unwrap();
        // Must be valid JSON
        let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed["file"], "test.tl");
        assert!(parsed["items"].as_u64().unwrap() > 0);
        assert!(parsed["diagnostics"].is_array());
    }

    // ── Test 8: ExitCode interpreter sentinel ──
    #[test]
    fn test_exit_code_sentinel() {
        let source = r#"
fn main() {
    let codes = ExitCode
    print(codes.SUCCESS)
    print(codes.COMPILE_ERROR)
    print(codes.ICE)
}
"#;
        let (tokens, lex_errors) = tallow::lexer::tokenize(source);
        assert!(lex_errors.is_empty());
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = tallow::interp::Interpreter::new();
        let result = interp.run(&program);
        assert!(
            result.is_ok(),
            "ExitCode sentinel should be accessible: {:?}",
            result.err()
        );
    }

    // ── Test 9: DiagnosticOutput interpreter sentinel ──
    #[test]
    fn test_diagnostic_output_sentinel() {
        let source = r#"
fn main() {
    let diag = DiagnosticOutput
    print(diag.format)
    print(diag.errors)
}
"#;
        let (tokens, lex_errors) = tallow::lexer::tokenize(source);
        assert!(lex_errors.is_empty());
        let program = tallow::parser::Parser::parse(tokens).unwrap();
        let mut interp = tallow::interp::Interpreter::new();
        let result = interp.run(&program);
        assert!(
            result.is_ok(),
            "DiagnosticOutput sentinel should be accessible: {:?}",
            result.err()
        );
    }

    // ── Test 10: Completions subcommand exists in CLI ──
    #[test]
    fn test_completions_subcommand_registered() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let subcommands: Vec<&str> = cmd.get_subcommands().map(|s| s.get_name()).collect();
        assert!(
            subcommands.contains(&"completions"),
            "CLI should have 'completions' subcommand"
        );
    }

    // ── Test 11: Config subcommand exists in CLI ──
    #[test]
    fn test_config_subcommand_registered() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let subcommands: Vec<&str> = cmd.get_subcommands().map(|s| s.get_name()).collect();
        assert!(
            subcommands.contains(&"config"),
            "CLI should have 'config' subcommand"
        );
    }

    // ── Test 12: Check command has --format flag ──
    #[test]
    fn test_check_has_format_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let check_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "check")
            .unwrap();
        let format_arg = check_cmd.get_arguments().find(|a| a.get_id() == "format");
        assert!(
            format_arg.is_some(),
            "check command should have --format flag"
        );
    }

    // ── Test 13: Build command has --format flag ──
    #[test]
    fn test_build_has_format_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let build_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "build")
            .unwrap();
        let format_arg = build_cmd.get_arguments().find(|a| a.get_id() == "format");
        assert!(
            format_arg.is_some(),
            "build command should have --format flag"
        );
    }

    // ── Test 14: Lint command has --format flag ──
    #[test]
    fn test_lint_has_format_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let lint_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "lint")
            .unwrap();
        let format_arg = lint_cmd.get_arguments().find(|a| a.get_id() == "format");
        assert!(
            format_arg.is_some(),
            "lint command should have --format flag"
        );
    }

    // ── Test 15: Install has --dry-run flag ──
    #[test]
    fn test_install_has_dry_run_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let install_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "install")
            .unwrap();
        let dry_run_arg = install_cmd
            .get_arguments()
            .find(|a| a.get_id() == "dry_run");
        assert!(
            dry_run_arg.is_some(),
            "install command should have --dry-run flag"
        );
    }

    // ── Test 16: Remove has --dry-run flag ──
    #[test]
    fn test_remove_has_dry_run_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let remove_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "remove")
            .unwrap();
        let dry_run_arg = remove_cmd.get_arguments().find(|a| a.get_id() == "dry_run");
        assert!(
            dry_run_arg.is_some(),
            "remove command should have --dry-run flag"
        );
    }

    // ── Test 17: Update has --dry-run flag ──
    #[test]
    fn test_update_has_dry_run_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let update_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "update")
            .unwrap();
        let dry_run_arg = update_cmd.get_arguments().find(|a| a.get_id() == "dry_run");
        assert!(
            dry_run_arg.is_some(),
            "update command should have --dry-run flag"
        );
    }

    // —— Test 18: Parser throughput mode global flag exists ——
    #[test]
    fn test_cli_has_parser_mode_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let parser_mode = cmd.get_arguments().find(|a| a.get_id() == "parser_mode");
        assert!(parser_mode.is_some(), "CLI should expose --parser-mode");
    }

    // —— Test 19: Throughput thread count global flag exists ——
    #[test]
    fn test_cli_has_throughput_threads_flag() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let threads = cmd
            .get_arguments()
            .find(|a| a.get_id() == "throughput_threads");
        assert!(threads.is_some(), "CLI should expose --throughput-threads");
    }

    // —— Test 20: Throughput flags are bound to env toggles ——
    #[test]
    fn test_cli_throughput_flags_have_env_bindings() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let parser_mode = cmd
            .get_arguments()
            .find(|a| a.get_id() == "parser_mode")
            .expect("parser_mode arg should exist");
        let threads = cmd
            .get_arguments()
            .find(|a| a.get_id() == "throughput_threads")
            .expect("throughput_threads arg should exist");
        assert!(
            parser_mode.get_env().is_some(),
            "parser_mode should have an env binding"
        );
        assert!(
            threads.get_env().is_some(),
            "throughput_threads should have an env binding"
        );
    }

    /// Public-IP detection is a bootstrap probe: it must stay ungated so
    /// `tallow signal` cannot fail closed on an empty register.
    #[test]
    fn detect_public_ip_is_ungated_bootstrap() {
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
            .expect("read src/main.rs");
        let start = src
            .find("fn detect_public_ip()")
            .expect("detect_public_ip must exist");
        let next = src[start + 1..]
            .find("\nfn ")
            .map(|i| start + 1 + i)
            .unwrap_or(src.len());
        let body = &src[start..next];
        assert!(
            body.contains("TcpStream::connect(\"8.8.8.8:80\")"),
            "probe target is the hardcoded public resolver"
        );
        assert!(
            !body.contains("scope::require"),
            "bootstrap probe must not consult the register"
        );
    }

    /// Non-loopback relay dials consult the register, verb CONNECT, before
    /// each `TcpStream::connect`. Refusal is fatal because the three sites
    /// swallow `Err`.
    #[test]
    fn run_relay_chat_gates_non_loopback_dials() {
        let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"))
            .expect("read src/main.rs");
        let start = src
            .find("fn run_relay_chat(")
            .expect("run_relay_chat must exist");
        let next = src[start + 1..]
            .find("\nfn ")
            .map(|i| start + 1 + i)
            .unwrap_or(src.len());
        let body = &src[start..next];
        let connects = body.matches("TcpStream::connect").count();
        let gates = body.matches("gate_relay_dial(").count();
        assert_eq!(connects, 3, "run_relay_chat has three dials");
        assert_eq!(gates, 3, "each dial is preceded by gate_relay_dial");
        let helper = src
            .find("fn gate_relay_dial(")
            .expect("gate_relay_dial must exist");
        let helper_end = src[helper + 1..]
            .find("\nfn ")
            .map(|i| helper + 1 + i)
            .unwrap_or(src.len());
        let helper_body = &src[helper..helper_end];
        assert!(
            helper_body.contains("scope::require(relay_addr, \"CONNECT\")"),
            "gate uses CONNECT on the address actually dialled"
        );
        assert!(
            helper_body.contains("std::process::exit(1)"),
            "swallowed connect Err — refusal is fatal"
        );
        assert!(
            helper_body.contains("relay_addr_is_loopback"),
            "loopback relay is a local control socket"
        );
    }
