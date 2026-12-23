// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    fn declared(names: &[&str]) -> Vec<DeclFn> {
        names
            .iter()
            .enumerate()
            .map(|(i, n)| DeclFn {
                name: n.to_string(),
                prefix: None,
                line: i + 1,
            })
            .collect()
    }

    // REAL: fs-like — declared fns routable, real arm keys, non-gate Err on
    // zero-arg probes (missing-arg style).
    #[test]
    fn classifier_marks_real_module() {
        let mut s = ModuleSignals::new("fs");
        s.declared = declared(&["read_file", "write_file", "exists", "delete"]);
        s.declared_dispatch_reachable = vec![
            "read_file (dispatch fs.read_file)".into(),
            "write_file (dispatch fs.write_file)".into(),
        ];
        s.arm_keys = vec![
            "read_file".into(),
            "write_file".into(),
            "rename".into(),
            "stat".into(),
        ];
        s.other_probes = 4; // zero-arg probes Err with "missing argument"
        assert_eq!(classify_cap(&s), CapStatus::Real);
        assert_eq!(cap_summary(&s, CapStatus::Real).contains("real"), true);
    }

    // FACADE: browser-like — self-describing facade/contract-boundary header
    // even though some metadata fns return Ok.
    #[test]
    fn classifier_marks_facade_module() {
        let mut s = ModuleSignals::new("browser");
        s.declared = declared(&["surface_manifest", "goto", "fill_form"]);
        s.facade_header = true;
        s.arm_keys = vec!["surface_manifest".into(), "new_context".into()];
        s.ok_probes = 1;
        assert_eq!(classify_cap(&s), CapStatus::Facade);
    }

    // GATED: db/ml-embeddings-like — routable but only honest gate Err.
    #[test]
    fn classifier_marks_gated_module() {
        let mut s = ModuleSignals::new("db");
        s.declared = declared(&["sqlite", "sqlite_memory", "connect"]);
        s.declared_gated = vec!["sqlite".into(), "sqlite_memory".into()];
        s.gate_probes = 2; // "db bridge requires interp support"
        s.arm_keys = vec!["sqlite".into(), "sqlite_memory".into()];
        assert_eq!(classify_cap(&s), CapStatus::Gated);
    }

    // FACADE-GAP: CAPITAL-spelled declarations that nothing answers.
    #[test]
    fn classifier_marks_facade_gap_module() {
        let mut s = ModuleSignals::new("gapmod");
        s.declared = declared(&["old_api_call"]);
        // No reachable dispatch, no inline interp, no arms.
        assert_eq!(classify_cap(&s), CapStatus::FacadeGap);
        assert!(
            cap_summary(&s, CapStatus::FacadeGap).contains("unreachable from .tl"),
            "summary should say unreachable: {}",
            cap_summary(&s, CapStatus::FacadeGap)
        );
    }

    // TYPE_ONLY: cloud-like sentinel struct module (dispatch_method routes
    // type field reads, dispatch has no arms, no declarations).
    #[test]
    fn classifier_marks_type_only_module() {
        let mut s = ModuleSignals::new("cloud");
        s.method_arm_count = 4;
        assert_eq!(classify_cap(&s), CapStatus::TypeOnly);
    }

    // UNVERIFIED fallback.
    #[test]
    fn classifier_unverified_when_no_evidence() {
        let s = ModuleSignals::new("nothing_here");
        assert_eq!(classify_cap(&s), CapStatus::Unverified);
    }

    #[test]
    fn tl_decl_parser_handles_dot_prefixes_and_impls() {
        let src = r#"
// tallow.extract — structured extraction
fn Extract.schema(html: String, schema_name: String) -> Map
fn Extract.pattern(html: String, pattern: String) -> [String]

struct Browser {}
impl Browser {
    fn launch(headless: bool = true) -> Result<Browser> {
        // Runtime: spawns Chrome
    }
    fn close(self) {}
}

native fn read_file(path: String) -> Result<String> {
    // native
}
"#;
        let decls = parse_tl_decls(src);
        let names: Vec<(&str, Option<&str>)> = decls
            .iter()
            .map(|d| (d.name.as_str(), d.prefix.as_deref()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("schema", Some("Extract")),
                ("pattern", Some("Extract")),
                ("read_file", None),
            ]
        );
    }

    #[test]
    fn arm_key_parser_skips_none_arms_and_keeps_aliases() {
        let body = r#"
    match function {
        "read_file" | "read" => Some(do_read_file(args)),
        "write_file" => Some(do_write_file(args)),
        "delete" | "remove" => None,
        "exists" => {
            let p = match args.first() { _ => return Some(Err("x".into())) };
            Some(Ok(Value::Bool(false)))
        }
        _ => None,
    }
"#;
        let (keys, arms) = dispatch_arm_keys(body);
        assert_eq!(arms, 3); // read_file|read, write_file, exists (delete/remove are None arms)
        assert_eq!(
            keys,
            vec!["read_file", "read", "write_file", "exists"]
        );
    }

    #[test]
    fn fn_body_range_is_brace_aware() {
        let src = r#"
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "a" => Some(do_a(args)),
        "b" => {
            let s = format!("{{{}}}", "x");
            Some(do_b(args))
        }
        _ => None,
    }
}

pub fn other() {}
"#;
        let san = sanitize_source(src);
        let (s0, e0) = fn_body_range(&san, "pub fn dispatch(").unwrap();
        let body = &src[s0..e0];
        assert!(body.contains("do_a"));
        assert!(body.contains("do_b"));
        assert!(!body.contains("pub fn other"));
    }

    #[test]
    fn inline_interp_fns_extracts_quoted_module_fns() {
        let interp = r#"
            "math.abs" => match positional.first() {
            "math.sqrt" => ...
            "math.max" => ...
        "#;
        let fns = inline_interp_fns(interp, "math");
        assert!(fns.contains(&"abs".to_string()));
        assert!(fns.contains(&"sqrt".to_string()));
        assert!(fns.contains(&"max".to_string()));
    }

    #[test]
    fn sanitize_removes_string_braces() {
        let src = r#"fn x() { let s = "} {"; // trailing }
        "x" => Some(1),
    }"#;
        let san = sanitize_source(src);
        // Braces in the string literal and the comment are blanked.
        assert!(san.contains("fn x() {"));
        assert!(!san.contains('"'));
    }

    #[test]
    fn sanitize_keeps_code_after_char_literal_with_quote() {
        // A char literal '"' must not desync the string-state tracker and
        // blank out everything that follows (captcha.rs regression).
        let src = r#"fn find(start: usize) -> usize {
        let end = html[start..].find('"').unwrap_or(0);
        pub fn dispatch(function: &str) -> Option<u8> {
            match function { "a" => Some(1), _ => None }
        }
    }"#;
        let san = sanitize_source(src);
        assert!(san.contains("pub fn dispatch(function: &str)"));
        assert!(san.contains("=> Some(1)")); // arm skeleton survives (key string blanked)
    }

    #[test]
    fn sanitize_handles_raw_strings_with_quotes() {
        // Raw strings embed quotes; they must be blanked as one unit so the
        // following code (including the dispatch signature) survives.
        let src = r##"let re = r#"<img[^>]*src="([^"]*)"[^>]*>"#;
pub fn dispatch(f: &str) { let _ = f; }"##;
        let san = sanitize_source(src);
        assert!(san.contains("pub fn dispatch(f: &str)"));
    }

    #[test]
    fn probe_gate_message_detection() {
        assert!(is_gate_msg("db bridge requires interp support (db.rs)"));
        assert!(is_gate_msg("browser.new_context: not yet implemented for live runs"));
        assert!(!is_gate_msg("missing argument 1 (path)"));
        assert!(!is_gate_msg("fs.read_file: No such file"));
    }

    #[test]
    fn parse_dispatch_table_maps_aliases_to_canonical() {
        let mod_rs = r#"
pub fn dispatch(module: &str, function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match module {
        "fs" => fs::dispatch(function, args),
        "osint" => osint::dispatch(function, args),
        "Target" | "TechStack" | "ASNIntel" => {
            osint::dispatch(&format!("{module}.{function}"), args)
        }
        "secrets" | "secretstore" => secrets::dispatch(function, args),
        "mesh" => mesh::dispatch(function, args),
        "MeshNode" => mesh::dispatch(function, args),
        _ => None,
    }
}
"#;
        let (table, all_keys) = parse_dispatch_table(mod_rs);
        assert_eq!(table["osint"], vec!["osint", "Target", "TechStack", "ASNIntel"]);
        assert_eq!(table["secrets"], vec!["secrets", "secretstore"]);
        assert_eq!(table["mesh"], vec!["mesh", "MeshNode"]);
        assert!(all_keys.contains("Target"));
        assert!(all_keys.contains("secretstore"));
        assert!(!all_keys.contains("fs_bogus"));
    }

    // ── Probe containment (layer 2): a probe that panics or hangs must never
    // crash or stall the report — thread + catch_unwind + hard timeout. ──
    //
    // NOTE (docs/PANIC-POLICY.md): this test passes because the TEST profile
    // unwinds. Release profiles set `panic = "abort"`, where the panic half of
    // run_guarded_probe cannot fire — a test running under a profile the artifact
    // is not built with does not test the artifact.

    #[test]
    fn guarded_probe_contains_panics() {
        let r = run_guarded_probe(|| panic!("boom"));
        assert_eq!(r, ProbeOutcome::Panicked);
    }

    #[test]
    fn guarded_probe_times_out_hanging_work() {
        let start = std::time::Instant::now();
        let r = run_guarded_probe(|| {
            std::thread::sleep(std::time::Duration::from_secs(30));
            ProbeOutcome::OkValue
        });
        assert_eq!(r, ProbeOutcome::TimedOut);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(15),
            "hard timeout must bound the probe"
        );
    }

    #[test]
    fn guarded_probe_returns_value() {
        assert_eq!(run_guarded_probe(|| ProbeOutcome::OkValue), ProbeOutcome::OkValue);
        assert_eq!(
            run_guarded_probe(|| ProbeOutcome::ErrText("nope".into())),
            ProbeOutcome::ErrText("nope".into())
        );
    }

    // Cross-layer honesty: after the algos empty-input guard, a zero-arg
    // probe of a real algos handler returns an Err — never a panic — so the
    // guarded probe reports ErrText, and the whole probe path cannot ICE.
    #[test]
    fn probe_of_algos_zero_arg_is_err_not_panic() {
        match probe_dispatch("algos", "pairs_trading") {
            ProbeOutcome::ErrText(msg) => {
                assert!(msg.contains("requires input"), "got: {msg}")
            }
            other => panic!("zero-arg algos probe must ErrText, got {other:?}"),
        }
        assert_eq!(
            probe_dispatch("no_such_module_xyz", "whatever"),
            ProbeOutcome::None
        );
    }

    // ── Static arm parsing + classification (layer 2 default path) ──

    #[test]
    fn parse_dispatch_arms_handles_blocks_and_comment_noise() {
        // Comments between arms quote words that must NOT become arm keys;
        // the exists arm is a multi-line block with an inner match.
        let src = r#"
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        // "not_a_key" is deliberately absent (see docs)
        "sqlite" | "sqlite_memory" => Some(Err("db bridge requires interp support".into())),
        "exists" => {
            let p = match args.first() { _ => return Some(Err("x".into())) };
            Some(Ok(Value::Bool(false)))
        }
        // "also_not_a_key"
        _ => None,
    }
}
"#;
        let san = sanitize_source(src);
        let (s0, e0) = fn_body_range(&san, "pub fn dispatch(").unwrap();
        let arms = parse_dispatch_arms(&src[s0..e0]);
        // Three arms total: sqlite|sqlite_memory, exists, wildcard.
        assert_eq!(arms.len(), 3, "arms: {arms:?}");
        assert_eq!(arms[0].keys, vec!["sqlite", "sqlite_memory"]);
        assert_eq!(arms[1].keys, vec!["exists"]);
        assert!(arms[1].rhs.contains("Ok("), "block RHS captured: {}", arms[1].rhs);
        assert!(arm_is_none(&arms[2]), "wildcard arm must be None");
        // Comment pollution must not appear in any keys.
        for arm in &arms {
            for k in &arm.keys {
                assert!(!k.contains("not_a_key"), "comment leaked into keys: {k}");
            }
        }
    }

    #[test]
    fn static_arm_kind_detects_gate_real_and_argerr_without_execution() {
        let src = r#"
const G_MSG: &str = "db bridge requires interp support: not wired";
pub fn dispatch(f: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match f {
        "sqlite" => Some(Err(G_MSG.to_string())),
        "read_file" => Some(do_read(args)),
        "meta" => Some(Ok(Value::String("x".into()))),
        "touch" => Some(Err("missing argument 1".into())),
        _ => None,
    }
}
fn do_read(_: Vec<Value>) -> StdlibResult {
    let path = "/etc/hostname";
    Ok(Value::String(path.into()))
}
"#;
        let san = sanitize_source(src);
        let (s0, e0) = fn_body_range(&san, "pub fn dispatch(").unwrap();
        let arms = parse_dispatch_arms(&src[s0..e0]);
        assert_eq!(arms.len(), 5); // sqlite, read_file, meta, touch, wildcard
        // Err-only const with gate wording → Gate.
        assert_eq!(static_arm_kind(&arms[0], src, &san), StaticArmKind::Gate);
        // Helper body returns Ok (a string containing braces/commas must not
        // confuse the analysis) → Real.
        assert_eq!(static_arm_kind(&arms[1], src, &san), StaticArmKind::Real);
        // Direct Some(Ok(...)) → Real.
        assert_eq!(static_arm_kind(&arms[2], src, &san), StaticArmKind::Real);
        // Plain Err-only message (missing-argument style) → ArgErr, not Gate.
        assert_eq!(static_arm_kind(&arms[3], src, &san), StaticArmKind::ArgErr);
        // Wildcard None arm → no signal.
        assert_eq!(static_arm_kind(&arms[4], src, &san), StaticArmKind::NoneArm);
    }

    #[test]
    fn decl_key_matches_dotted_namespace_keys() {
        let plain = DeclFn { name: "schema".into(), prefix: None, line: 1 };
        let dotted = DeclFn { name: "schema".into(), prefix: Some("Extract".into()), line: 1 };
        assert!(decl_key_matches("schema", &plain, "extract"));
        assert!(!decl_key_matches("other", &plain, "extract"));
        // Composed "Prefix.name" routing matches by prefix case-insensitively.
        assert!(decl_key_matches("Extract.schema", &dotted, "extract"));
        assert!(decl_key_matches("extract.schema", &dotted, "extract"));
        assert!(!decl_key_matches("Other.schema", &dotted, "extract"));
    }

    #[test]
    fn static_decl_resolution_maps_decl_to_gate_arm() {
        let src = r#"
const BRIDGE_MSG: &str = "db bridge requires interp support";
pub fn dispatch(function: &str, _args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "sqlite" | "sqlite_memory" => Some(Err(BRIDGE_MSG.to_string())),
        _ => None,
    }
}
"#;
        let san = sanitize_source(src);
        let (s0, e0) = fn_body_range(&san, "pub fn dispatch(").unwrap();
        let cm = CachedModule {
            rs_src: src.to_string(),
            rs_san: san.clone(),
            arms: parse_dispatch_arms(&src[s0..e0]),
        };
        let mut cache: ModuleSourceCache = ModuleSourceCache::new();
        cache.insert("db".to_string(), cm.clone());
        cache.insert("sqlite".to_string(), cm.clone());
        cache.insert("SQLite".to_string(), cm);
        let decl = DeclFn { name: "sqlite".into(), prefix: Some("SQLite".into()), line: 2 };
        let r = static_decl_resolution(&decl, &["db".to_string()], "db", &cache);
        assert_eq!(r, Some(("db".to_string(), StaticArmKind::Gate)));
        // An unknown declaration resolves to nothing (no arms match).
        let unknown = DeclFn { name: "nope".into(), prefix: None, line: 9 };
        assert_eq!(
            static_decl_resolution(&unknown, &["db".to_string()], "db", &cache),
            None
        );
    }

    #[test]
    fn comment_free_strips_comments_but_keeps_string_literals() {
        let s = r#"// "fake_key"
        "real_key" /* "block_fake" */ => 1 // "trailing"
        "#;
        let clean = comment_free(s);
        assert!(!clean.contains("fake_key"));
        assert!(!clean.contains("block_fake"));
        assert!(!clean.contains("trailing"));
        assert!(clean.contains("\"real_key\""));
    }

    // A process-terminating arm (process.exit calls std::process::exit) must
    // never be executed by a probe — no thread/timeout guard can survive it.
    #[test]
    fn arm_exits_process_detects_process_terminating_arms() {
        let src = r#"
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "exit" => {
            let code = match args.first() {
                Some(Value::Int(n)) => *n as i32,
                _ => 0,
            };
            std::process::exit(code);
        }
        "pid" => Some(Ok(Value::Int(1))),
        _ => None,
    }
}
"#;
        let san = sanitize_source(src);
        let (s0, e0) = fn_body_range(&san, "pub fn dispatch(").unwrap();
        let arms = parse_dispatch_arms(&src[s0..e0]);
        assert_eq!(arms.len(), 3);
        assert!(arm_exits_process(&arms[0], src, &san), "exit arm must be flagged");
        assert!(!arm_exits_process(&arms[1], src, &san), "pid arm is safe");
        assert!(!arm_exits_process(&arms[2], src, &san), "None arm is safe");
        // The exit arm's key is still parsed normally.
        assert_eq!(arms[0].keys, vec!["exit"]);
    }
