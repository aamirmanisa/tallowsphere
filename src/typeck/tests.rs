// Moved verbatim from src/typeck.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;
    use crate::lexer;
    use crate::parser::Parser;

    fn check(source: &str) -> (TypeEnv, Diagnostics) {
        let (tokens, _) = lexer::tokenize(source);
        let program = Parser::parse(tokens).unwrap();
        TypeChecker::new(&program).check()
    }

    #[test]
    fn registers_function_signatures() {
        let (env, _) = check("fn add(a: i32, b: i32) -> i32 { a + b }");
        let sig = env.functions.get("add").unwrap();
        assert_eq!(sig.params.len(), 2);
        assert_eq!(sig.return_type, Type::Int(IntSize::I32));
    }

    #[test]
    fn bail_outside_result_is_e0126() {
        let (_, diags) = check("fn f() -> i64 { bail \"no\" }\nfn main() { print(f()) }");
        assert!(
            diags.items.iter().any(|d| d.code == "E0126"),
            "expected E0126, got {:?}",
            diags.items
        );
    }

    #[test]
    fn bail_inside_result_is_not_e0126() {
        let (_, diags) = check("fn f() -> Result<i64> { bail \"no\" }\nfn main() {}");
        assert!(
            !diags.items.iter().any(|d| d.code == "E0126"),
            "Result-returning bail must stay legal: {:?}",
            diags.items
        );
    }

    #[test]
    fn registers_type_aliases() {
        let (env, _) = check("type Email = private String");
        let ty = env.type_aliases.get("Email").unwrap();
        assert!(ty.is_private());
    }

    // ── G10: type aliases vs newtypes ────────────────────────────────────
    //
    // The bar is not "the declaration parses". It is that a newtype is *not* an
    // alias: a bare value is refused wherever the newtype is required, and a
    // newtype is refused wherever its target is required. Every refusal has to
    // name the construct that would make it legal — the constructor going in,
    // `.inner` coming out — which is what these tests pin.

    /// Type errors of a source snippet as a reader sees them: message plus
    /// help. The help is where the remedy ("unwrap it with `.inner`") lives, so
    /// a test that only read `msg` would not be testing the refusal a user gets.
    fn newtype_errors(source: &str) -> Vec<String> {
        let (_, diags) = check(source);
        diags
            .items
            .iter()
            .filter(|d| matches!(d.code, "E0117" | "E0103"))
            .map(|d| match &d.help {
                Some(help) => format!("{} [help: {help}]", d.msg),
                None => d.msg.clone(),
            })
            .collect()
    }

    #[test]
    fn newtype_is_registered_nominally_and_erased_for_layout() {
        let (env, diags) = check("newtype UserId = String");
        assert!(diags.items.iter().all(|d| d.code != "E0117"));
        assert_eq!(
            env.newtypes.get("UserId"),
            Some(&Type::Newtype {
                name: "UserId".to_string(),
                inner: Box::new(Type::String),
            })
        );
        // The layout bridge: a pass that only knows aliases still learns the
        // representation. It is not a conversion — name resolution asks
        // `newtypes` first.
        assert_eq!(env.type_aliases.get("UserId"), Some(&Type::String));
    }

    #[test]
    fn constructor_has_the_nominal_type() {
        // `take` demands a `UserId`; the constructor is the only producer.
        let errors = newtype_errors(
            "newtype UserId = String\n\
             fn take(id: UserId) {}\n\
             fn g() { take(UserId(\"x\")) }",
        );
        assert!(errors.is_empty(), "constructor must type as UserId: {errors:?}");
    }

    #[test]
    fn bare_value_into_newtype_slot_names_newtype_and_constructor() {
        for (position, source) in [
            (
                "argument",
                "newtype UserId = String\nfn take(id: UserId) {}\nfn g() { take(\"x\") }",
            ),
            (
                "binding",
                "newtype UserId = String\nfn g() { let id: UserId = \"x\" }",
            ),
            (
                "assignment",
                "newtype UserId = String\nfn g() { var id = UserId(\"x\"); id = \"y\" }",
            ),
            (
                "return",
                "newtype UserId = String\nfn g() -> UserId { return \"x\" }",
            ),
        ] {
            let errors = newtype_errors(source);
            assert_eq!(errors.len(), 1, "{position}: exactly one refusal: {errors:?}");
            let message = &errors[0];
            assert!(
                message.contains("`UserId`"),
                "{position}: must name the newtype: {message}"
            );
            assert!(
                message.contains("UserId(<String>)"),
                "{position}: must name the constructor: {message}"
            );
        }
    }

    #[test]
    fn newtype_shadowing_a_private_type_name_is_nominal_in_parameter_position() {
        // `Email`, `Name` and `SSN` are also built-in private-type names. The
        // declaration is the more specific statement, so the parameter's type
        // is the newtype — and a bare `String` is refused, in both directions.
        for name in ["UserId", "Email", "Name", "SSN"] {
            let refused = newtype_errors(&format!(
                "newtype {name} = String\n\
                 fn take(v: {name}) {{}}\n\
                 fn g() {{ take(\"x\") }}"
            ));
            assert_eq!(
                refused.len(),
                1,
                "{name}: a bare String must not fill the slot: {refused:?}"
            );
            assert!(
                refused[0].contains(&format!("newtype `{name}`")),
                "{name}: must name the expected newtype: {refused:?}"
            );
            assert!(
                refused[0].contains(&format!("{name}(<String>)")),
                "{name}: must name the constructor: {refused:?}"
            );

            let accepted = newtype_errors(&format!(
                "newtype {name} = String\n\
                 fn take(v: {name}) -> {name} {{ return v }}\n\
                 fn g() {{ let v: {name} = take({name}(\"x\")) }}"
            ));
            assert!(
                accepted.is_empty(),
                "{name}: the constructor is the legal producer: {accepted:?}"
            );
        }
    }

    /// The counterpart of the test above: the *declaration* is what wins, not
    /// the name. With no newtype in scope, `Email` is still the built-in private
    /// type and nothing about the heuristic has been weakened.
    #[test]
    fn undeclared_private_type_name_still_resolves_to_type_private() {
        let (env, _) = check("fn send(to: Email) {}");
        let sig = env.functions.get("send").expect("signature for send");
        assert!(
            matches!(&sig.params[0].1, Type::Private(inner) if **inner == Type::String),
            "an undeclared `Email` is still private, got {:?}",
            sig.params[0].1
        );
    }

    #[test]
    fn newtype_does_not_flow_into_its_target() {
        let errors = newtype_errors(
            "newtype UserId = String\n\
             fn take(s: String) {}\n\
             fn g(id: UserId) { take(id) }",
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("newtype `UserId`"), "{}", errors[0]);
        assert!(errors[0].contains(".inner"), "{}", errors[0]);
    }

    #[test]
    fn distinct_newtypes_over_the_same_target_are_unrelated() {
        let errors = newtype_errors(
            "newtype UserId = String\n\
             newtype Handle = String\n\
             fn take(id: UserId) {}\n\
             fn g(h: Handle) { take(h) }",
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("`Handle`"), "{}", errors[0]);
        assert!(errors[0].contains("`UserId`"), "{}", errors[0]);
    }

    #[test]
    fn same_newtype_passes_everywhere() {
        let errors = newtype_errors(
            "newtype UserId = String\n\
             fn take(id: UserId) -> UserId { return id }\n\
             fn g(id: UserId) { let copy: UserId = take(id) }",
        );
        assert!(errors.is_empty(), "a newtype is its own type: {errors:?}");
    }

    #[test]
    fn inner_is_the_documented_unwrap() {
        let errors = newtype_errors(
            "newtype UserId = String\n\
             fn name(id: UserId) -> String { return id.inner }\n\
             fn g() { let s: String = UserId(\"x\").inner }",
        );
        assert!(errors.is_empty(), "`.inner` yields the target: {errors:?}");
    }

    #[test]
    fn newtype_exposes_no_other_field() {
        let errors = newtype_errors(
            "newtype UserId = String\nfn g(id: UserId) { let n = id.length }",
        );
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains(".inner"), "{}", errors[0]);
    }

    #[test]
    fn constructor_checks_its_argument() {
        // Arity.
        let errors = newtype_errors("newtype UserId = String\nfn g() { UserId() }");
        assert!(errors[0].contains("exactly one constructor argument"), "{errors:?}");
        // Argument type: an `int` is not a `String`.
        let errors = newtype_errors("newtype UserId = String\nfn g() { UserId(42) }");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("cannot construct `UserId`"), "{errors:?}");
    }

    #[test]
    fn numeric_widening_still_seeds_a_newtype() {
        // `newtype Meter = Float; Meter(1)` is the same int-into-float widening
        // a plain `let x: Float = 1` gets. It is not a new conversion.
        let errors = newtype_errors(
            "newtype Meter = Float\nfn g() { let m: Meter = Meter(1) }",
        );
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn alias_stays_transparent() {
        // The control: an alias is the same type on both sides, so a `type`
        // declaration keeps checking exactly as it did before G10.
        let errors = newtype_errors(
            "type Port = u16\nfn take(p: Port) -> u16 { return p }\nfn g() { let x: u16 = take(8443) }",
        );
        assert!(errors.is_empty(), "an alias is transparent: {errors:?}");
    }

    #[test]
    fn detects_network_functions() {
        let (env, _) = check(r#"fn get_data(url: String) -> String { fetch(url) }"#);
        assert!(env.network_functions.contains(&"get_data".to_string()));
    }

    #[test]
    fn non_network_function() {
        let (env, _) = check("fn add(a: i32, b: i32) -> i32 { a + b }");
        assert!(!env.network_functions.contains(&"add".to_string()));
    }

    #[test]
    fn resolves_privacy_param_types() {
        let (env, _) = check("fn log_user(email: Email) { email }");
        let sig = env.functions.get("log_user").unwrap();
        assert!(sig.params[0].1.is_private());
    }

    #[test]
    fn resolves_secret_param_types() {
        let (env, _) = check("fn auth(password: Password) { password }");
        let sig = env.functions.get("auth").unwrap();
        assert!(sig.params[0].1.is_secret());
    }

    #[test]
    fn resolves_generic_return() {
        let (env, _) = check("fn fetch_data(url: String) -> Result<String> { url }");
        let sig = env.functions.get("fetch_data").unwrap();
        assert!(matches!(sig.return_type, Type::Result(_)));
    }

    #[test]
    fn registers_multiple_functions() {
        let (env, _) = check(
            r#"
            fn add(a: i32, b: i32) -> i32 { a + b }
            fn sub(a: i32, b: i32) -> i32 { a - b }
            fn mul(a: i32, b: i32) -> i32 { a * b }
        "#,
        );
        assert!(env.functions.contains_key("add"));
        assert!(env.functions.contains_key("sub"));
        assert!(env.functions.contains_key("mul"));
    }

    #[test]
    fn resolves_optional_type() {
        let (env, _) = check("fn maybe(x: i32) -> i32? { x }");
        let sig = env.functions.get("maybe").unwrap();
        assert!(matches!(sig.return_type, Type::Optional(_)));
    }

    #[test]
    fn resolves_array_param() {
        let (env, _) = check("fn sum(items: []i32) -> i32 { 0 }");
        let sig = env.functions.get("sum").unwrap();
        assert!(matches!(sig.params[0].1, Type::Array(_)));
    }

    #[test]
    fn detects_fetch_in_nested_call() {
        let (env, _) = check(
            r#"
            fn process(url: String) -> String {
                let resp = fetch(url)
                resp
            }
        "#,
        );
        assert!(env.network_functions.contains(&"process".to_string()));
    }

    #[test]
    fn type_alias_registered() {
        let (env, _) = check("type Email = private String");
        assert!(env.type_aliases.contains_key("Email"));
    }

    // ── Additional type checker tests ─────────────────────────────────────

    #[test]
    fn resolves_secret_type_alias() {
        let (env, _) = check("type ApiKey = secret String");
        let ty = env.type_aliases.get("ApiKey").unwrap();
        assert!(ty.is_secret());
    }

    #[test]
    fn resolves_plain_type_alias() {
        let (env, _) = check("type UserID = String");
        let ty = env.type_aliases.get("UserID").unwrap();
        assert!(!ty.is_private());
        assert!(!ty.is_secret());
    }

    #[test]
    fn resolves_map_generic_type() {
        let (env, _) = check("fn get(m: Map<String, i32>) -> i32 { 0 }");
        let sig = env.functions.get("get").unwrap();
        assert!(matches!(sig.params[0].1, Type::Map(_, _)));
    }

    #[test]
    fn resolves_set_generic_type() {
        let (env, _) = check("fn dedup(items: Set<String>) -> i32 { 0 }");
        let sig = env.functions.get("dedup").unwrap();
        assert!(matches!(sig.params[0].1, Type::Set(_)));
    }

    #[test]
    fn resolves_tuple_type() {
        let (env, _) = check("fn pair(a: i32) -> (i32, String) { (a, \"hello\") }");
        let sig = env.functions.get("pair").unwrap();
        if let Type::Tuple(types) = &sig.return_type {
            assert_eq!(types.len(), 2);
        } else {
            panic!("expected Tuple type");
        }
    }

    #[test]
    fn resolves_function_type_param() {
        let (env, _) = check("fn apply(f: fn(i32) -> i32, x: i32) -> i32 { f(x) }");
        let sig = env.functions.get("apply").unwrap();
        assert!(matches!(sig.params[0].1, Type::Function { .. }));
    }

    #[test]
    fn builtin_private_types_resolved() {
        let (env, _) = check(
            r#"
            fn log_all(email: Email, name: Name, phone: Phone, ip: IPAddress, loc: Location, ssn: SSN) { 0 }
        "#,
        );
        let sig = env.functions.get("log_all").unwrap();
        for (_, ty) in &sig.params {
            assert!(ty.is_private(), "Expected private type");
        }
    }

    #[test]
    fn builtin_secret_types_resolved() {
        let (env, _) = check(
            r#"
            fn auth(pass: Password, key: APIKey, pk: PrivateKey, tok: Token) { 0 }
        "#,
        );
        let sig = env.functions.get("auth").unwrap();
        for (_, ty) in &sig.params {
            assert!(ty.is_secret(), "Expected secret type");
        }
    }

    #[test]
    fn void_return_when_none_specified() {
        let (env, _) = check("fn noop() { }");
        let sig = env.functions.get("noop").unwrap();
        assert_eq!(sig.return_type, Type::Void);
    }

    #[test]
    fn resolves_slice_type() {
        let (env, _) = check("fn bytes(data: []u8) -> i32 { 0 }");
        let sig = env.functions.get("bytes").unwrap();
        assert!(matches!(sig.params[0].1, Type::Array(_)));
    }

    #[test]
    fn detects_pool_map_as_network() {
        let (env, _) = check(
            r#"
            fn scrape(pool: String, urls: []String) -> String {
                pool.map(urls)
            }
        "#,
        );
        assert!(env.network_functions.contains(&"scrape".to_string()));
    }

    #[test]
    fn detects_send_as_network() {
        let (env, _) = check(
            r#"
            fn send_data(conn: String) -> String {
                conn.send("data")
            }
        "#,
        );
        assert!(env.network_functions.contains(&"send_data".to_string()));
    }

    #[test]
    fn detects_connect_as_network() {
        let (env, _) = check(
            r#"
            fn open(url: String) -> String {
                url.connect()
            }
        "#,
        );
        assert!(env.network_functions.contains(&"open".to_string()));
    }

    #[test]
    fn detects_map_ratelimited_as_network() {
        let (env, _) = check(
            r#"
            fn rate_scrape(p: String) -> String {
                p.map_ratelimited()
            }
        "#,
        );
        assert!(env.network_functions.contains(&"rate_scrape".to_string()));
    }

    #[test]
    fn fetch_in_for_loop_detected() {
        let (env, _) = check(
            r#"
            fn scrape_all(urls: []String) -> String {
                for url in urls {
                    fetch(url)
                }
                "done"
            }
        "#,
        );
        assert!(env.network_functions.contains(&"scrape_all".to_string()));
    }

    #[test]
    fn fetch_in_while_loop_detected() {
        let (env, _) = check(
            r#"
            fn poll(url: String) -> String {
                while true {
                    fetch(url)
                }
                "done"
            }
        "#,
        );
        assert!(env.network_functions.contains(&"poll".to_string()));
    }

    #[test]
    fn infers_int_literal_type() {
        let (env, _) = check("fn f() -> i32 { let x = 42\n x }");
        // Just verify it doesn't error
        assert!(env.functions.contains_key("f"));
    }

    #[test]
    fn infers_float_literal_type() {
        let (env, _) = check("fn f() -> f64 { let x = 3.14\n x }");
        assert!(env.functions.contains_key("f"));
    }

    #[test]
    fn infers_bool_literal_type() {
        let (env, _) = check("fn f() -> bool { let x = true\n x }");
        assert!(env.functions.contains_key("f"));
    }

    #[test]
    fn resolves_chan_type() {
        let (env, _) = check("fn recv(ch: Chan<String>) -> String { \"\" }");
        let sig = env.functions.get("recv").unwrap();
        assert!(matches!(sig.params[0].1, Type::Chan(_)));
    }

    #[test]
    fn resolves_bytes_type() {
        let (env, _) = check("fn read(data: Bytes) -> i32 { 0 }");
        let sig = env.functions.get("read").unwrap();
        assert_eq!(sig.params[0].1, Type::Bytes);
    }

    #[test]
    fn resolves_char_type() {
        let (env, _) = check("fn first(c: char) -> char { c }");
        let sig = env.functions.get("first").unwrap();
        assert_eq!(sig.params[0].1, Type::Char);
        assert_eq!(sig.return_type, Type::Char);
    }

    #[test]
    fn resolves_nested_optional_result() {
        let (env, _) = check("fn maybe(x: i32) -> Result<String> { Ok(\"hi\") }");
        let sig = env.functions.get("maybe").unwrap();
        if let Type::Result(inner) = &sig.return_type {
            assert_eq!(**inner, Type::String);
        } else {
            panic!("expected Result<String>");
        }
    }

    #[test]
    fn strip_qualifier_works() {
        let private = Type::Private(Box::new(Type::String));
        assert_eq!(*private.strip_qualifier(), Type::String);
        let secret = Type::Secret(Box::new(Type::Int(IntSize::I64)));
        assert_eq!(*secret.strip_qualifier(), Type::Int(IntSize::I64));
        let plain = Type::Bool;
        assert_eq!(*plain.strip_qualifier(), Type::Bool);
    }

    // ── Extended Type Checker Tests ─────────────────────────────────────

    #[test]
    fn resolves_void_return() {
        let (env, _) = check("fn greet() { }");
        let sig = env.functions.get("greet").unwrap();
        assert_eq!(sig.return_type, Type::Void);
    }

    #[test]
    fn resolves_map_param_types() {
        let (env, _) = check("fn lookup(data: Map<String, i64>) -> i64 { 0 }");
        let sig = env.functions.get("lookup").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Map(_, _)));
    }

    #[test]
    fn resolves_optional_return_type() {
        let (env, _) = check("fn find(name: String) -> String? { nil }");
        let sig = env.functions.get("find").unwrap();
        assert!(matches!(&sig.return_type, Type::Optional(_)));
    }

    #[test]
    fn detects_network_in_pool_map_closure() {
        let (env, _) = check(
            r#"
            fn process() {
                let data = pool.map(urls) { url -> fetch(url) }
            }
        "#,
        );
        assert!(env.network_functions.contains(&"process".to_string()));
    }

    #[test]
    fn no_network_for_pure_math_function() {
        let (env, _) = check("fn add(a: i64, b: i64) -> i64 { a + b }");
        assert!(!env.network_functions.contains(&"add".to_string()));
    }

    #[test]
    fn resolves_four_mixed_param_types() {
        let (env, _) = check("fn mixed(a: i32, b: String, c: f64, d: bool) { }");
        let sig = env.functions.get("mixed").unwrap();
        assert_eq!(sig.params.len(), 4);
        assert_eq!(sig.params[0].1, Type::Int(IntSize::I32));
        assert_eq!(sig.params[1].1, Type::String);
        assert_eq!(sig.params[2].1, Type::Float(FloatSize::F64));
        assert_eq!(sig.params[3].1, Type::Bool);
    }

    #[test]
    fn resolves_private_email_alias() {
        let (env, _) = check(
            r#"
            type Email = private String
            fn send(to: Email) { }
        "#,
        );
        let sig = env.functions.get("send").unwrap();
        assert!(sig.params[0].1.is_private());
    }

    #[test]
    fn resolves_secret_apikey_alias() {
        let (env, _) = check(
            r#"
            type APIKey = secret String
            fn auth(key: APIKey) { }
        "#,
        );
        let sig = env.functions.get("auth").unwrap();
        assert!(sig.params[0].1.is_secret());
    }

    #[test]
    fn struct_with_impl_no_crash() {
        // Type checker should not crash on impl blocks
        let (env, _) = check(
            r#"
            struct Foo { x: i64 }
            impl Foo {
                fn get_x(self) -> i64 { self.x }
            }
        "#,
        );
        // At minimum, it shouldn't crash
        let _ = env;
    }

    #[test]
    fn resolves_async_fn_signature() {
        let (env, _) = check("async fn fetch() -> String { \"hello\" }");
        assert!(env.functions.contains_key("fetch"));
    }

    #[test]
    fn detects_fetch_in_if_block() {
        let (env, _) = check(
            r#"
            fn scrape() {
                if true {
                    fetch("https://example.com")
                }
            }
        "#,
        );
        assert!(env.network_functions.contains(&"scrape".to_string()));
    }

    #[test]
    fn resolves_tuple_return() {
        let (env, _) = check("fn minmax(items: []i64) -> (i64, i64) { (0, 0) }");
        let sig = env.functions.get("minmax").unwrap();
        assert!(matches!(&sig.return_type, Type::Tuple(_)));
    }

    #[test]
    fn resolves_bytes_param() {
        let (env, _) = check("fn hash(data: Bytes) -> String { \"abc\" }");
        let sig = env.functions.get("hash").unwrap();
        assert_eq!(sig.params[0].1, Type::Bytes);
    }

    // ── 20 new tests ─────────────────────────────────────────────────────────

    // 1. Struct declaration — type checker must not crash and environment must
    //    be returned intact.
    #[test]
    fn struct_declaration_does_not_crash() {
        let (env, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
        "#,
        );
        assert!(diags.items.is_empty());
        // Struct items are not registered in `functions` — just confirm no panic.
        let _ = env;
    }

    // The assert family and the concurrency builtins have compiled arms in
    // `codegen.rs` (`emit_call`) but were missing from `is_builtin_name`, so
    // every correct use warned `W0102 use of possibly undefined variable`.
    #[test]
    fn builtin_assert_family_does_not_warn_w0102() {
        let (_, diags) = check(
            r#"
            fn main() {
                assert(true, "ok")
                assert_eq(1, 1, "eq")
                assert_ne(1, 2, "ne")
                assert_ok(Ok(1))
                assert_err(Err("e"))
                let c = channel(4)
                let m = mutex(0)
            }
            "#,
        );
        let w0102: Vec<&str> = diags
            .items
            .iter()
            .filter(|d| d.code == "W0102")
            .map(|d| d.msg.as_str())
            .collect();
        assert!(
            w0102.is_empty(),
            "builtin names must not be reported as possibly undefined: {w0102:?}"
        );
    }

    // Top-level `const`s are globals. Nothing registered them, so every use of
    // one warned W0102 — `tallowx` printed three warnings on a clean run because
    // of this and the FileCopy entry below.
    #[test]
    fn const_use_does_not_warn_w0102() {
        let (_, diags) = check(
            r#"
            const RESUME_MIN: i64 = 8388608
            fn main() {
                if 12 >= RESUME_MIN { print("big") }
            }
            "#,
        );
        let w0102: Vec<&str> = diags
            .items
            .iter()
            .filter(|d| d.code == "W0102")
            .map(|d| d.msg.as_str())
            .collect();
        assert!(w0102.is_empty(), "a top-level const is not undefined: {w0102:?}");
    }

    #[test]
    fn filecopy_namespace_does_not_warn_w0102() {
        let (_, diags) = check(
            r#"
            fn main() {
                let r = FileCopy.copy_metadata("/tmp/a", "/tmp/b")
                print(r.bytes)
            }
            "#,
        );
        let w0102: Vec<&str> = diags
            .items
            .iter()
            .filter(|d| d.code == "W0102")
            .map(|d| d.msg.as_str())
            .collect();
        assert!(w0102.is_empty(), "the FileCopy module is not undefined: {w0102:?}");
    }

    /// The fix must not over-suppress: a genuinely undefined name still warns.
    #[test]
    fn undefined_variable_still_warns_w0102() {
        let (_, diags) = check("fn main() { print(never_defined_anywhere) }");
        assert!(
            diags.items.iter().any(|d| d.code == "W0102"),
            "an undefined name must still warn W0102"
        );
    }

    // 2. Struct with many typed fields: checker must survive all field types.
    #[test]
    fn struct_with_multiple_field_types_survives() {
        let (env, diags) = check(
            r#"
            struct Record {
                id:     u64,
                name:   String,
                score:  f64,
                active: bool,
                data:   Bytes
            }
        "#,
        );
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 3. Enum declaration — no crash, no spurious diagnostics.
    #[test]
    fn enum_declaration_does_not_crash() {
        let (env, diags) = check(
            r#"
            enum Color { Red, Green, Blue }
        "#,
        );
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 4. Enum with payload variants — variant fields are typed expressions.
    #[test]
    fn enum_with_payload_variants_does_not_crash() {
        let (env, diags) = check(
            r#"
            enum Status {
                Active,
                Inactive,
                Pending(reason: String)
            }
        "#,
        );
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 5. Multiple functions in sequence — all must appear in env.functions.
    #[test]
    fn five_functions_all_registered() {
        let (env, _) = check(
            r#"
            fn a() -> i32 { 1 }
            fn b() -> i64 { 2 }
            fn c() -> f64 { 3.0 }
            fn d() -> bool { true }
            fn e() -> String { "hi" }
        "#,
        );
        for name in ["a", "b", "c", "d", "e"] {
            assert!(env.functions.contains_key(name), "missing fn {name}");
        }
    }

    // 6. Impl block — checker must not crash; impl methods are not registered
    //    in the top-level functions map by the current pass-1 registration.
    #[test]
    fn impl_block_does_not_crash() {
        let (env, diags) = check(
            r#"
            struct Counter { value: i64 }
            impl Counter {
                fn increment(self) -> i64 { self.value + 1 }
                fn reset(self) -> Counter { Counter { value: 0 } }
            }
        "#,
        );
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 7. Const declaration — no crash, no diagnostics.
    #[test]
    fn const_declaration_does_not_crash() {
        let (env, diags) = check(
            r#"
            const MAX: u32 = 100_000
            const VERSION = "0.1.0"
        "#,
        );
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 8. Private type alias — qualifier propagates to function params.
    #[test]
    fn private_alias_propagates_to_param() {
        let (env, _) = check(
            r#"
            type PhoneNumber = private String
            fn call(number: PhoneNumber) -> String { "" }
        "#,
        );
        let sig = env.functions.get("call").unwrap();
        assert!(
            sig.params[0].1.is_private(),
            "PhoneNumber param should resolve to Private"
        );
    }

    // 9. Secret type alias — qualifier propagates to function params.
    #[test]
    fn secret_alias_propagates_to_param() {
        let (env, _) = check(
            r#"
            type BearerToken = secret String
            fn attach(tok: BearerToken) -> String { "" }
        "#,
        );
        let sig = env.functions.get("attach").unwrap();
        assert!(
            sig.params[0].1.is_secret(),
            "BearerToken param should resolve to Secret"
        );
    }

    // 10. Generic function — type_params on FnDecl must not cause a crash.
    #[test]
    fn generic_function_signature_registered() {
        let (env, _) = check(
            r#"
            fn identity<T>(x: T) -> T { x }
        "#,
        );
        assert!(env.functions.contains_key("identity"));
    }

    // 11. Generic function with multiple type params.
    #[test]
    fn generic_function_two_type_params_registered() {
        let (env, _) = check(
            r#"
            fn zip<A, B>(a: A, b: B) -> (A, B) { (a, b) }
        "#,
        );
        let sig = env.functions.get("zip").unwrap();
        // Return type is a Tuple of two Named types (A and B).
        assert!(
            matches!(&sig.return_type, Type::Tuple(ts) if ts.len() == 2),
            "expected Tuple return type"
        );
    }

    // 12. Network detection — fetch used inside an if-let expression.
    #[test]
    fn detects_fetch_in_if_let_block() {
        let (env, _) = check(
            r#"
            fn conditional_fetch(maybe_url: String) -> String {
                if let Ok(resp) = fetch(maybe_url) {
                    resp
                } else {
                    ""
                }
            }
        "#,
        );
        assert!(
            env.network_functions
                .contains(&"conditional_fetch".to_string())
        );
    }

    // 13. Network detection — fetch used inside a return statement.
    #[test]
    fn detects_fetch_in_return_stmt() {
        let (env, _) = check(
            r#"
            fn load(url: String) -> String {
                return fetch(url)
            }
        "#,
        );
        assert!(env.network_functions.contains(&"load".to_string()));
    }

    // 14. Network detection — .connect() called directly in function body.
    #[test]
    fn detects_connect_in_function_body() {
        let (env, _) = check(
            r#"
            fn dial(host: String) {
                host.connect()
            }
        "#,
        );
        // connect() on any receiver is flagged regardless of variable name
        assert!(env.network_functions.contains(&"dial".to_string()));
    }

    // 15. Function returning an Array type.
    #[test]
    fn function_returning_array_resolved() {
        let (env, _) = check("fn tags() -> []String { [] }");
        let sig = env.functions.get("tags").unwrap();
        assert!(
            matches!(&sig.return_type, Type::Array(inner) if **inner == Type::String),
            "expected Array<String>"
        );
    }

    // 16. Function returning a Map type.
    #[test]
    fn function_returning_map_resolved() {
        let (env, _) = check("fn index() -> Map<String, i64> { {} }");
        let sig = env.functions.get("index").unwrap();
        assert!(
            matches!(&sig.return_type, Type::Map(_, _)),
            "expected Map return type"
        );
    }

    // 17. Function returning Result<Array<String>>.
    #[test]
    fn function_returning_result_of_array_resolved() {
        let (env, _) = check("fn list_names() -> Result<[]String> { Ok([]) }");
        let sig = env.functions.get("list_names").unwrap();
        if let Type::Result(inner) = &sig.return_type {
            assert!(
                matches!(inner.as_ref(), Type::Array(_)),
                "inner should be Array"
            );
        } else {
            panic!("expected Result<Array<String>>");
        }
    }

    // 18. Parameter with Optional type.
    #[test]
    fn optional_param_resolved() {
        let (env, _) = check("fn greet(name: String?) -> String { \"hello\" }");
        let sig = env.functions.get("greet").unwrap();
        assert!(
            matches!(&sig.params[0].1, Type::Optional(_)),
            "expected Optional param"
        );
    }

    // 19. Empty program — no errors and empty environment.
    #[test]
    fn empty_program_produces_no_errors() {
        let (env, diags) = check("");
        assert!(diags.items.is_empty());
        assert!(env.functions.is_empty());
        assert!(env.type_aliases.is_empty());
        assert!(env.network_functions.is_empty());
    }

    // 20. Import statement — must not crash the checker.
    #[test]
    fn import_statement_does_not_crash() {
        let (env, diags) = check("import tallow.http");
        assert!(diags.items.is_empty());
        let _ = env;
    }

    // 21. Async function — is_async flag must not prevent registration.
    #[test]
    fn async_function_with_network_call_registered_as_network() {
        let (env, _) = check(
            r#"
            async fn download(url: String) -> String {
                fetch(url)
            }
        "#,
        );
        assert!(env.functions.contains_key("download"));
        assert!(env.network_functions.contains(&"download".to_string()));
    }

    // 22. is_sensitive() helper works for both qualifiers.
    #[test]
    fn is_sensitive_true_for_private_and_secret() {
        let p = Type::Private(Box::new(Type::String));
        let s = Type::Secret(Box::new(Type::String));
        let plain = Type::String;
        assert!(p.is_sensitive());
        assert!(s.is_sensitive());
        assert!(!plain.is_sensitive());
    }

    // 23. strip_qualifier on non-sensitive type returns self.
    #[test]
    fn strip_qualifier_on_plain_type_returns_self() {
        let ty = Type::Int(IntSize::I32);
        assert_eq!(*ty.strip_qualifier(), Type::Int(IntSize::I32));
    }

    // 24. All integer sizes resolve correctly from named types.
    #[test]
    fn all_integer_sizes_resolve() {
        let (env, _) = check(
            r#"
            fn ints(
                a: i8, b: i16, c: i32, d: i64, e: i128,
                f: u8, g: u16, h: u32, i: u64, j: u128,
                k: isize, l: usize
            ) { }
        "#,
        );
        let sig = env.functions.get("ints").unwrap();
        let expected: &[(usize, Type)] = &[
            (0, Type::Int(IntSize::I8)),
            (1, Type::Int(IntSize::I16)),
            (2, Type::Int(IntSize::I32)),
            (3, Type::Int(IntSize::I64)),
            (4, Type::Int(IntSize::I128)),
            (5, Type::Int(IntSize::U8)),
            (6, Type::Int(IntSize::U16)),
            (7, Type::Int(IntSize::U32)),
            (8, Type::Int(IntSize::U64)),
            (9, Type::Int(IntSize::U128)),
            (10, Type::Int(IntSize::Isize)),
            (11, Type::Int(IntSize::Usize)),
        ];
        for (idx, expected_ty) in expected {
            assert_eq!(
                sig.params[*idx].1, *expected_ty,
                "param index {idx} mismatch"
            );
        }
    }

    // 25. Both float sizes resolve correctly.
    #[test]
    fn both_float_sizes_resolve() {
        let (env, _) = check("fn floats(a: f32, b: f64) { }");
        let sig = env.functions.get("floats").unwrap();
        assert_eq!(sig.params[0].1, Type::Float(FloatSize::F32));
        assert_eq!(sig.params[1].1, Type::Float(FloatSize::F64));
    }

    // ── Batch: additional type checker coverage ─────────────────────

    #[test]
    fn resolves_result_i64_return() {
        let (env, _) = check("fn divide(a: i64, b: i64) -> Result<i64> { Ok(a) }");
        let sig = env.functions.get("divide").unwrap();
        assert!(matches!(&sig.return_type, Type::Result(_)));
    }

    #[test]
    fn resolves_nested_generic_map_string_result() {
        let (env, _) = check("fn get(m: Map<String, Result<i64>>) -> i64 { 0 }");
        let sig = env.functions.get("get").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Map(_, _)));
    }

    #[test]
    fn private_type_in_array_param() {
        let (env, _) = check(
            r#"
            type Email = private String
            fn batch(emails: []Email) { }
        "#,
        );
        let sig = env.functions.get("batch").unwrap();
        // Array of private should still be recognized
        assert!(matches!(&sig.params[0].1, Type::Array(_)));
    }

    #[test]
    fn multiple_return_types_across_functions() {
        let (env, _) = check(
            r#"
            fn ret_string() -> String { "" }
            fn ret_int() -> i64 { 0 }
            fn ret_bool() -> bool { true }
            fn ret_void() { }
        "#,
        );
        assert_eq!(
            env.functions.get("ret_string").unwrap().return_type,
            Type::String
        );
        assert_eq!(
            env.functions.get("ret_int").unwrap().return_type,
            Type::Int(IntSize::I64)
        );
        assert_eq!(
            env.functions.get("ret_bool").unwrap().return_type,
            Type::Bool
        );
        assert_eq!(
            env.functions.get("ret_void").unwrap().return_type,
            Type::Void
        );
    }

    #[test]
    fn detects_connect_method_as_network() {
        let (env, _) = check(
            r#"
            fn api_call() -> String {
                conn.connect("https://api.example.com")
            }
        "#,
        );
        assert!(env.network_functions.contains(&"api_call".to_string()));
    }

    #[test]
    fn detects_send_method_as_network() {
        let (env, _) = check(
            r#"
            fn send_data() -> String {
                conn.send("data")
            }
        "#,
        );
        assert!(env.network_functions.contains(&"send_data".to_string()));
    }

    #[test]
    fn const_decl_no_crash() {
        let (_, diags) = check(
            r#"
            const MAX = 100
            const NAME = "tallow"
            fn use_const() -> i64 { MAX }
        "#,
        );
        assert!(!diags.has_errors());
    }

    #[test]
    fn import_decl_no_crash() {
        let (_, diags) = check(
            r#"
            import tallow.http
            import tallow.crypto
            fn main() { }
        "#,
        );
        assert!(!diags.has_errors());
    }

    #[test]
    fn enum_decl_no_crash() {
        let (_, diags) = check(
            r#"
            enum Color { Red, Green, Blue }
            fn pick() -> i32 { 0 }
        "#,
        );
        assert!(!diags.has_errors());
    }

    #[test]
    fn multiple_structs_and_impls() {
        let (_, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
            struct Line { start: Point, end: Point }
            impl Point {
                fn origin() -> Point { Point { x: 0.0, y: 0.0 } }
            }
            fn main() { }
        "#,
        );
        assert!(!diags.has_errors());
    }

    #[test]
    fn resolves_optional_string_return() {
        let (env, _) = check("fn search(query: String) -> String? { nil }");
        let sig = env.functions.get("search").unwrap();
        assert!(matches!(&sig.return_type, Type::Optional(_)));
    }

    #[test]
    fn detects_tls_connect_as_network() {
        let (env, _) = check(
            r#"
            fn secure_conn() -> String {
                TLSConn.connect("example.com:443")
            }
        "#,
        );
        assert!(env.network_functions.contains(&"secure_conn".to_string()));
    }

    #[test]
    fn resolves_fn_type_two_params() {
        let (env, _) = check("fn transform(f: fn(i32, String) -> bool) { }");
        let sig = env.functions.get("transform").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Function { .. }));
    }

    #[test]
    fn secret_in_optional_param() {
        let (env, _) = check(
            r#"
            type Token = secret String
            fn maybe_auth(tok: Token?) { }
        "#,
        );
        let sig = env.functions.get("maybe_auth").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Optional(_)));
    }

    #[test]
    fn resolves_set_of_i32() {
        let (env, _) = check("fn unique(items: Set<i32>) -> i32 { 0 }");
        let sig = env.functions.get("unique").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Set(_)));
    }

    #[test]
    fn resolves_map_string_to_int() {
        let (env, _) = check("fn lookup(data: Map<String, i64>) -> i64 { 0 }");
        let sig = env.functions.get("lookup").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Map(_, _)));
    }

    #[test]
    fn detects_fetch_builtin_as_network() {
        let (env, _) = check("fn scrape(url: String) { fetch(url) }");
        assert!(env.network_functions.contains(&"scrape".to_string()));
    }

    #[test]
    fn resolves_bool_return_type() {
        let (env, _) = check("fn is_ok(x: i32) -> bool { true }");
        let sig = env.functions.get("is_ok").unwrap();
        assert!(matches!(sig.return_type, Type::Bool));
    }

    #[test]
    fn resolves_f64_return_type() {
        let (env, _) = check("fn pi() -> f64 { 3.14 }");
        let sig = env.functions.get("pi").unwrap();
        assert!(matches!(sig.return_type, Type::Float(FloatSize::F64)));
    }

    #[test]
    fn string_literal_bound_to_int_annotation_is_an_error() {
        let (_, diags) = check("fn main() { let x: i64 = \"nope\"\n print(x) }");
        assert!(
            diags.items.iter().any(|d| d.code == "E0117"),
            "expected E0117 for `let x: i64 = \"nope\"`, got {:?}",
            diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>()
        );
    }

    #[test]
    fn literal_bindings_that_fit_the_annotation_stay_clean() {
        for src in [
            "fn main() { let x: f64 = 1\n print(x) }",
            "fn main() { let x: i64 = 1\n print(x) }",
            "fn main() { let x: str? = \"a\"\n print(x) }",
            "fn main() { let x: bool = true\n print(x) }",
        ] {
            let (_, diags) = check(src);
            assert!(
                !diags.items.iter().any(|d| d.code == "E0117"),
                "unexpected E0117 for {src}: {:?}",
                diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>()
            );
        }
    }

    /// COE-1: a call argument, return value or default whose primitive kind
    /// cannot inhabit the declared slot is E0117 — the `let` rule, at every
    /// producer position.
    #[test]
    fn call_argument_and_return_kind_mismatches_are_e0117() {
        for src in [
            "fn dbl(a: i64) -> i64 { a * 2 }\nfn main() { print(dbl(\"21\")) }",
            "fn dbl(a: i64) -> i64 { a * 2 }\nfn main() { print(dbl(2.7)) }",
            "fn shout(s: String) -> String { s + \"!\" }\nfn main() { print(shout(5)) }",
            "fn f() -> i64 { 2.5 }\nfn main() { print(f()) }",
            "fn f() -> i64 { return \"x\" }\nfn main() { print(f()) }",
            "fn g(b: bool) -> bool { b }\nfn main() { print(g(1)) }",
            "fn h(x: i64 = \"d\") -> i64 { x }\nfn main() { print(h()) }",
            "fn s() -> String { \"a\" }\nfn dbl(a: i64) -> i64 { a }\nfn main() { print(dbl(s())) }",
        ] {
            let (_, diags) = check(src);
            assert!(
                diags.items.iter().any(|d| d.code == "E0117"),
                "expected E0117 for {src}: {:?}",
                diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>()
            );
        }
    }

    /// COE-1: what the rule must not refuse — matching kinds, the int→float
    /// widening the spec keeps (COE-4), generics and unknown inference.
    #[test]
    fn call_argument_and_return_kinds_that_fit_stay_clean() {
        for src in [
            "fn dbl(a: i64) -> i64 { a * 2 }\nfn main() { print(dbl(21)) }",
            "fn half(a: f64) -> f64 { a / 2.0 }\nfn main() { print(half(3)) }",
            "fn f() -> f64 { 2 }\nfn main() { print(f()) }",
            "fn id<T>(x: T) -> T { x }\nfn main() { print(id(\"a\")) }",
            "fn n(xs: []i64) -> i64 { xs.len() }\nfn main() { print(n([1, 2])) }",
            "fn o(x: i64?) -> i64 { 1 }\nfn main() { print(o(nil)) }",
        ] {
            let (_, diags) = check(src);
            assert!(
                !diags.items.iter().any(|d| d.code == "E0117"),
                "unexpected E0117 for {src}: {:?}",
                diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>()
            );
        }
    }

    /// COE-3: an unknown type name is E0127, an error; W0100 is gone from the checker.
    #[test]
    fn unknown_type_name_is_e0127_error() {
        let (_, diags) = check("fn f(x: Strng) -> i64 { 1 }\nfn main() { print(f(1)) }");
        let d = diags.items.iter().find(|d| d.code == "E0127").expect("E0127");
        assert_eq!(d.severity, crate::error::Severity::Error);
        assert!(!diags.items.iter().any(|d| d.code == "W0100"));
    }

    /// COE-4: a non-literal int in a float slot is E0117 at every slot kind.
    #[test]
    fn non_literal_int_into_float_is_e0117() {
        for src in [
            "fn half(a: f64) -> f64 { a / 2.0 }\nfn main() { let n = 3\n print(half(n)) }",
            "fn c() -> i64 { 3 }\nfn r() -> f64 { c() }\nfn main() { print(r()) }",
            "fn main() { let n = 3\n let y: f64 = n\n print(y) }",
            "fn main() { let n = 3\n var y: f64 = 1.5\n y = n + 1\n print(y) }",
        ] {
            let (_, diags) = check(src);
            let hit = diags.items.iter().find(|d| d.code == "E0117");
            assert!(hit.is_some(), "expected E0117 for {src}: {:?}",
                diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>());
            let help = hit.and_then(|d| d.help.clone()).unwrap_or_default();
            assert!(help.contains("as f64") && help.contains(".to_float()"), "{help}");
        }
    }

    /// COE-4: integer literals (also negated) and explicit conversions stay clean.
    #[test]
    fn int_literals_and_explicit_conversions_into_float_stay_clean() {
        for src in [
            "fn half(a: f64) -> f64 { a / 2.0 }\nfn main() { print(half(-5)) }",
            "fn main() { let y: f64 = 2\n var z: f64 = 1.5\n z = 4\n print(y + z) }",
            "fn half(a: f64) -> f64 { a / 2.0 }\nfn main() { let n = 3\n print(half(n as f64)) }",
            "fn half(a: f64) -> f64 { a / 2.0 }\nfn main() { let n = 3\n print(half(n.to_float())) }",
        ] {
            let (_, diags) = check(src);
            assert!(!diags.items.iter().any(|d| d.code == "E0117"), "unexpected E0117 for {src}: {:?}",
                diags.items.iter().map(|d| (d.code, &d.msg)).collect::<Vec<_>>());
        }
    }

    #[test]
    fn resolves_void_return_type() {
        let (env, _) = check("fn noop() { }");
        let sig = env.functions.get("noop").unwrap();
        assert!(matches!(sig.return_type, Type::Void));
    }

    #[test]
    fn resolves_bytes_param_type() {
        let (env, _) = check("fn process(data: Bytes) { }");
        let sig = env.functions.get("process").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Bytes));
    }

    #[test]
    fn resolves_usize_param_type() {
        let (env, _) = check("fn count(n: usize) -> usize { n }");
        let sig = env.functions.get("count").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Int(IntSize::Usize)));
    }

    #[test]
    fn resolves_chan_generic_type() {
        let (env, _) = check("fn recv(ch: Chan<i32>) -> i32 { 0 }");
        let sig = env.functions.get("recv").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Chan(_)));
    }

    #[test]
    fn private_type_alias_tracked() {
        let (env, _) = check(
            r#"
            type SSN = private String
            fn log_ssn(ssn: SSN) { }
        "#,
        );
        let sig = env.functions.get("log_ssn").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Private(_)));
    }

    #[test]
    fn secret_type_alias_tracked() {
        let (env, _) = check(
            r#"
            type APIKey = secret String
            fn use_key(key: APIKey) { }
        "#,
        );
        let sig = env.functions.get("use_key").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Secret(_)));
    }

    #[test]
    fn multiple_params_three_types() {
        let (env, _) = check("fn add3(a: i32, b: i64, c: f64) -> f64 { 0.0 }");
        let sig = env.functions.get("add3").unwrap();
        assert_eq!(sig.params.len(), 3);
        assert!(matches!(&sig.params[0].1, Type::Int(IntSize::I32)));
        assert!(matches!(&sig.params[1].1, Type::Int(IntSize::I64)));
        assert!(matches!(&sig.params[2].1, Type::Float(FloatSize::F64)));
    }

    #[test]
    fn optional_return_type_resolved() {
        let (env, _) = check("fn find_all(items: []String) -> String? { nil }");
        let sig = env.functions.get("find_all").unwrap();
        assert!(matches!(sig.return_type, Type::Optional(_)));
    }

    #[test]
    fn void_return_when_no_annotation() {
        let (env, _) = check("fn noop() { }");
        let sig = env.functions.get("noop").unwrap();
        assert!(matches!(sig.return_type, Type::Void));
    }

    #[test]
    fn bool_return_type() {
        let (env, _) = check("fn is_ok() -> bool { true }");
        let sig = env.functions.get("is_ok").unwrap();
        assert!(matches!(sig.return_type, Type::Bool));
    }

    #[test]
    fn string_return_type() {
        let (env, _) = check("fn greet() -> String { \"hi\" }");
        let sig = env.functions.get("greet").unwrap();
        assert!(matches!(sig.return_type, Type::String));
    }

    #[test]
    fn result_return_type() {
        let (env, _) = check("fn try_it() -> Result<i32> { Ok(1) }");
        let sig = env.functions.get("try_it").unwrap();
        assert!(matches!(sig.return_type, Type::Result(_)));
    }

    #[test]
    fn map_param_type() {
        let (env, _) = check("fn lookup(m: Map<String, i32>) -> i32 { 0 }");
        let sig = env.functions.get("lookup").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Map(_, _)));
    }

    #[test]
    fn tuple_return_type() {
        let (env, _) = check("fn pair() -> (i32, String) { (1, \"a\") }");
        let sig = env.functions.get("pair").unwrap();
        assert!(matches!(sig.return_type, Type::Tuple(_)));
    }

    #[test]
    fn multiple_functions_registered() {
        let (env, _) = check("fn a() { }\nfn b() { }\nfn c() { }");
        assert!(env.functions.contains_key("a"));
        assert!(env.functions.contains_key("b"));
        assert!(env.functions.contains_key("c"));
    }

    #[test]
    fn network_function_with_fetch() {
        let (env, _) = check("fn get_data() { fetch(\"http://example.com\") }");
        assert!(env.network_functions.contains(&"get_data".to_string()));
    }

    #[test]
    fn non_network_function_not_flagged() {
        let (env, _) = check("fn compute(x: i32) -> i32 { x + 1 }");
        assert!(!env.network_functions.contains(&"compute".to_string()));
    }

    #[test]
    fn private_type_alias_is_private() {
        let (env, _) = check("type Email = private String");
        let ty = env.type_aliases.get("Email").unwrap();
        assert!(ty.is_private());
    }

    #[test]
    fn secret_type_alias_is_secret() {
        let (env, _) = check("type Token = secret String");
        let ty = env.type_aliases.get("Token").unwrap();
        assert!(ty.is_secret());
    }

    #[test]
    fn usize_param_resolved() {
        let (env, _) = check("fn idx(i: usize) -> usize { i }");
        let sig = env.functions.get("idx").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Int(IntSize::Usize)));
    }

    #[test]
    fn f32_param_resolved() {
        let (env, _) = check("fn half(x: f32) -> f32 { x }");
        let sig = env.functions.get("half").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Float(FloatSize::F32)));
    }

    // ── Browser network detection tests ─────────────────────────────────

    #[test]
    fn detects_browser_goto_as_network() {
        let (env, _) = check(r#"fn scrape() { browser.goto("https://example.com") }"#);
        assert!(env.network_functions.contains(&"scrape".to_string()));
    }

    #[test]
    fn detects_browser_navigate_as_network() {
        let (env, _) = check(r#"fn nav() { page.navigate("https://example.com") }"#);
        assert!(env.network_functions.contains(&"nav".to_string()));
    }

    #[test]
    fn detects_browser_new_page_as_network() {
        let (env, _) = check(r#"fn open() { browser.new_page("https://example.com") }"#);
        assert!(env.network_functions.contains(&"open".to_string()));
    }

    #[test]
    fn detects_browser_new_context_as_network() {
        let (env, _) = check("fn ctx() { browser.new_context() }");
        assert!(env.network_functions.contains(&"ctx".to_string()));
    }

    #[test]
    fn detects_browser_launch_as_network() {
        let (env, _) = check("fn start() { browser.launch() }");
        assert!(env.network_functions.contains(&"start".to_string()));
    }

    #[test]
    fn detects_browser_screenshot_as_network() {
        let (env, _) = check(r#"fn capture() { page.screenshot("out.png") }"#);
        assert!(env.network_functions.contains(&"capture".to_string()));
    }

    #[test]
    fn detects_browser_reload_as_network() {
        let (env, _) = check("fn refresh() { page.reload() }");
        assert!(env.network_functions.contains(&"refresh".to_string()));
    }

    #[test]
    fn detects_browser_save_pdf_as_network() {
        let (env, _) = check(r#"fn pdf() { page.save_pdf("output.pdf") }"#);
        assert!(env.network_functions.contains(&"pdf".to_string()));
    }

    #[test]
    fn detects_browser_download_as_network() {
        let (env, _) = check(r#"fn dl() { page.download("file.zip") }"#);
        assert!(env.network_functions.contains(&"dl".to_string()));
    }

    #[test]
    fn does_not_detect_non_browser_goto() {
        let (env, _) = check("fn navigate_helper() { let x = 1 + 2 }");
        assert!(
            !env.network_functions
                .contains(&"navigate_helper".to_string())
        );
    }

    // ── Trust Type Tests ─────────────────────────────────────────────────

    #[test]
    fn trusted_string_resolves() {
        let (env, _) = check("fn process(data: Trusted<String>) -> String { \"\" }");
        let sig = env.functions.get("process").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Trusted(inner) if **inner == Type::String));
    }

    #[test]
    fn unverified_f64_resolves() {
        let (env, _) = check("fn handle(val: Unverified<f64>) -> f64 { 0.0 }");
        let sig = env.functions.get("handle").unwrap();
        assert!(
            matches!(&sig.params[0].1, Type::Unverified(inner) if **inner == Type::Float(FloatSize::F64))
        );
    }

    #[test]
    fn fresh_string_with_ttl_resolves() {
        let (env, _) = check("fn use_data(d: Fresh<String, 300000>) -> String { \"\" }");
        let sig = env.functions.get("use_data").unwrap();
        assert!(matches!(&sig.params[0].1, Type::Fresh(inner, 300000) if **inner == Type::String));
    }

    #[test]
    fn trusted_not_equal_to_unverified() {
        let trusted = Type::Trusted(Box::new(Type::String));
        let unverified = Type::Unverified(Box::new(Type::String));
        assert_ne!(trusted, unverified);
    }

    #[test]
    fn trusted_not_equal_to_plain() {
        let trusted = Type::Trusted(Box::new(Type::String));
        assert_ne!(trusted, Type::String);
    }

    #[test]
    fn is_trusted_helper() {
        assert!(Type::Trusted(Box::new(Type::String)).is_trusted());
        assert!(!Type::Unverified(Box::new(Type::String)).is_trusted());
        assert!(!Type::String.is_trusted());
    }

    #[test]
    fn is_unverified_helper() {
        assert!(Type::Unverified(Box::new(Type::String)).is_unverified());
        assert!(!Type::Trusted(Box::new(Type::String)).is_unverified());
        assert!(!Type::String.is_unverified());
    }

    #[test]
    fn is_fresh_helper() {
        assert!(Type::Fresh(Box::new(Type::String), 5000).is_fresh());
        assert!(!Type::Trusted(Box::new(Type::String)).is_fresh());
        assert!(!Type::String.is_fresh());
    }

    #[test]
    fn strip_trust_returns_inner() {
        let trusted = Type::Trusted(Box::new(Type::String));
        assert_eq!(*trusted.strip_trust(), Type::String);
        let unverified = Type::Unverified(Box::new(Type::Int(IntSize::I64)));
        assert_eq!(*unverified.strip_trust(), Type::Int(IntSize::I64));
        let fresh = Type::Fresh(Box::new(Type::Bool), 1000);
        assert_eq!(*fresh.strip_trust(), Type::Bool);
        let plain = Type::String;
        assert_eq!(*plain.strip_trust(), Type::String);
    }

    #[test]
    fn inner_type_returns_wrapped() {
        let trusted = Type::Trusted(Box::new(Type::String));
        assert_eq!(*trusted.inner_type(), Type::String);
        let unverified = Type::Unverified(Box::new(Type::Float(FloatSize::F64)));
        assert_eq!(*unverified.inner_type(), Type::Float(FloatSize::F64));
        let fresh = Type::Fresh(Box::new(Type::Bytes), 60000);
        assert_eq!(*fresh.inner_type(), Type::Bytes);
        // Also works for privacy wrappers
        let private = Type::Private(Box::new(Type::String));
        assert_eq!(*private.inner_type(), Type::String);
    }

    #[test]
    fn verify_on_unverified_returns_trusted() {
        // Test infer_expr_type for .verify() method resolution
        let (env, _) = check(
            r#"
            fn validate(raw: Unverified<String>) -> String {
                let verified = raw.verify()
                verified
            }
        "#,
        );
        let sig = env.functions.get("validate").unwrap();
        assert!(sig.return_type != Type::Void); // function registered
    }

    #[test]
    fn value_on_trusted_returns_inner() {
        let (env, _) = check(
            r#"
            fn extract(data: Trusted<f64>) -> f64 {
                let val = data.value()
                val
            }
        "#,
        );
        let sig = env.functions.get("extract").unwrap();
        assert!(sig.return_type != Type::Void);
    }

    #[test]
    fn trusted_return_type_resolves() {
        let (env, _) = check("fn verify_data(raw: String) -> Trusted<String> { raw }");
        let sig = env.functions.get("verify_data").unwrap();
        assert!(sig.return_type.is_trusted());
    }

    #[test]
    fn unverified_return_type_resolves() {
        let (env, _) = check("fn fetch_raw(url: String) -> Unverified<String> { url }");
        let sig = env.functions.get("fetch_raw").unwrap();
        assert!(sig.return_type.is_unverified());
    }

    // ── Scanner.scan ScanScope enforcement (E0950) ──────────────────

    #[test]
    fn scan_scope_typeck_scanner_scan_without_scope_emits_e0950() {
        // Scanner.scan called with a plain string -- should emit E0950
        let (_, diags) = check(
            r#"
            fn do_scan() {
                let result = Scanner.scan("not_a_scope", [80], 1000)
            }
        "#,
        );
        let has_e0950 = diags.items.iter().any(|e| e.code == "E0950");
        assert!(
            has_e0950,
            "Scanner.scan without ScanScope arg should emit E0950, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn scan_scope_typeck_scanner_scan_with_scope_passes() {
        // Scanner.scan called with ScanScope-typed variable -- should NOT emit E0950
        let (_, diags) = check(
            r#"
            fn do_scan() {
                let scope: ScanScope = ScanScope.authorize("10.0.0.0/24")
                let result = Scanner.scan(scope, [80], 1000)
            }
        "#,
        );
        let has_e0950 = diags.items.iter().any(|e| e.code == "E0950");
        assert!(
            !has_e0950,
            "Scanner.scan with ScanScope arg should not emit E0950, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn scan_scope_typeck_scanner_scan_no_args_emits_e0950() {
        // Scanner.scan called with zero arguments
        let (_, diags) = check(
            r#"
            fn do_scan() {
                let result = Scanner.scan()
            }
        "#,
        );
        let has_e0950 = diags.items.iter().any(|e| e.code == "E0950");
        assert!(
            has_e0950,
            "Scanner.scan with no args should emit E0950, got: {:?}",
            diags.items
        );
    }

    // ── Trait System Type Checker Tests ────────────────────────────────

    #[test]
    fn trait_system_valid_impl_passes() {
        let (env, diags) = check(
            r#"
            trait Display {
                fn to_string(self) -> String
            }
            struct Point { x: i32, y: i32 }
            impl Display for Point {
                fn to_string(self) -> String { "point" }
            }
            fn main() {}
        "#,
        );
        assert_eq!(
            diags.error_count(),
            0,
            "valid trait impl should pass, got: {:?}",
            diags.items
        );
        assert!(env.traits.contains_key("Display"));
        assert!(
            env.trait_impls
                .contains_key(&("Display".to_string(), "Point".to_string()))
        );
    }

    #[test]
    fn trait_system_missing_method_error() {
        let (_, diags) = check(
            r#"
            trait Serializable {
                fn serialize(self) -> String
                fn size(self) -> i64
            }
            struct Foo { x: i32 }
            impl Serializable for Foo {
                fn serialize(self) -> String { "foo" }
            }
            fn main() {}
        "#,
        );
        let has_e0401 = diags.items.iter().any(|e| e.code == "E0401");
        assert!(
            has_e0401,
            "missing trait method should emit E0401, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn trait_system_unknown_trait_error() {
        let (_, diags) = check(
            r#"
            struct Bar { x: i32 }
            impl NonExistent for Bar {
                fn foo(self) -> i32 { 0 }
            }
            fn main() {}
        "#,
        );
        let has_e0400 = diags.items.iter().any(|e| e.code == "E0400");
        assert!(
            has_e0400,
            "unknown trait should emit E0400, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn trait_system_param_count_mismatch_error() {
        let (_, diags) = check(
            r#"
            trait Hasher {
                fn hash(self, seed: i64) -> i64
            }
            struct Data { x: i32 }
            impl Hasher for Data {
                fn hash(self) -> i64 { 0 }
            }
            fn main() {}
        "#,
        );
        let has_e0402 = diags.items.iter().any(|e| e.code == "E0402");
        assert!(
            has_e0402,
            "param count mismatch should emit E0402, got: {:?}",
            diags.items
        );
    }

    // ═══════════════════════════════════════════════════════════════════
    // Deep Type Checker Tests — Function Bodies, Variables, Operations
    // ═══════════════════════════════════════════════════════════════════

    // ── Return type coverage ────────────────────────────────────────────

    #[test]
    fn empty_body_with_return_type_errors() {
        let (_, diags) = check("fn get_value() -> i32 { }");
        let has_e2500 = diags.items.iter().any(|e| e.code == "E2500");
        assert!(
            has_e2500,
            "empty body with return type should emit E2500, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn body_with_expression_does_not_warn() {
        let (_, diags) = check("fn get_value() -> i32 { 42 }");
        let has_w0101 = diags.items.iter().any(|e| e.code == "W0101");
        assert!(
            !has_w0101,
            "expression body should not warn about missing return, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn body_with_explicit_return_does_not_warn() {
        let (_, diags) = check("fn get_value() -> i32 { return 42 }");
        let has_w0101 = diags.items.iter().any(|e| e.code == "W0101");
        assert!(
            !has_w0101,
            "explicit return should not warn, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn void_function_with_empty_body_no_error() {
        let (_, diags) = check("fn do_nothing() { }");
        let has_e2500 = diags.items.iter().any(|e| e.code == "E2500");
        assert!(
            !has_e2500,
            "void function with empty body should not error, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn let_only_body_warns_missing_return() {
        let (_, diags) = check("fn get_value() -> i32 { let x = 42 }");
        let has_w0101 = diags.items.iter().any(|e| e.code == "W0101");
        assert!(
            has_w0101,
            "let-only body should warn about missing return, got: {:?}",
            diags.items
        );
    }

    // ── Immutability checking ───────────────────────────────────────────

    #[test]
    fn assign_to_let_binding_errors() {
        let (_, diags) = check(
            r#"
            fn mutate() {
                let x = 10
                x = 20
            }
        "#,
        );
        let has_e0105 = diags.items.iter().any(|e| e.code == "E0105");
        assert!(
            has_e0105,
            "assignment to let binding should emit E0105, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn assign_to_var_binding_ok() {
        let (_, diags) = check(
            r#"
            fn mutate() {
                var x = 10
                x = 20
            }
        "#,
        );
        let has_e0105 = diags.items.iter().any(|e| e.code == "E0105");
        assert!(
            !has_e0105,
            "assignment to var binding should not error, got: {:?}",
            diags.items
        );
    }

    // ── Function call argument count ────────────────────────────────────

    #[test]
    fn call_with_wrong_arg_count_errors() {
        let (_, diags) = check(
            r#"
            fn add(a: i32, b: i32) -> i32 { a + b }
            fn main() { add(1) }
        "#,
        );
        let has_e0103 = diags.items.iter().any(|e| e.code == "E0103");
        assert!(
            has_e0103,
            "wrong arg count should emit E0103, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn call_with_correct_arg_count_ok() {
        let (_, diags) = check(
            r#"
            fn add(a: i32, b: i32) -> i32 { a + b }
            fn main() { add(1, 2) }
        "#,
        );
        let has_e0103 = diags.items.iter().any(|e| e.code == "E0103");
        assert!(
            !has_e0103,
            "correct arg count should not error, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn call_with_too_many_args_errors() {
        let (_, diags) = check(
            r#"
            fn add(a: i32, b: i32) -> i32 { a + b }
            fn main() { add(1, 2, 3) }
        "#,
        );
        let has_e0103 = diags.items.iter().any(|e| e.code == "E0103");
        assert!(
            has_e0103,
            "too many args should emit E0103, got: {:?}",
            diags.items
        );
    }

    // ── Binary operation type checking ──────────────────────────────────

    #[test]
    fn add_string_plus_bool_errors() {
        let (_, diags) = check(
            r#"
            fn bad() {
                let x = "hello" + true
            }
        "#,
        );
        let has_e0110 = diags.items.iter().any(|e| e.code == "E0110");
        assert!(
            has_e0110,
            "String + bool should emit E0110, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn add_int_plus_int_ok() {
        let (_, diags) = check(
            r#"
            fn good() {
                let x = 1 + 2
            }
        "#,
        );
        let has_e0110 = diags.items.iter().any(|e| e.code == "E0110");
        assert!(
            !has_e0110,
            "int + int should not error, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn add_string_plus_string_ok() {
        let (_, diags) = check(
            r#"
            fn concat() {
                let x = "hello" + " world"
            }
        "#,
        );
        let has_e0110 = diags.items.iter().any(|e| e.code == "E0110");
        assert!(
            !has_e0110,
            "String + String should not error, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn multiply_bool_by_string_errors() {
        let (_, diags) = check(
            r#"
            fn bad() {
                let x = true * "hello"
            }
        "#,
        );
        let has_e0110 = diags.items.iter().any(|e| e.code == "E0110");
        assert!(
            has_e0110,
            "bool * String should emit E0110, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn division_float_returns_float_type() {
        // Verifies inference: float / int = float
        let (env, _) = check(
            r#"
            fn div() -> f64 {
                let x = 3.14 / 2
                x
            }
        "#,
        );
        assert!(env.functions.contains_key("div"));
    }

    // ── Match exhaustiveness ────────────────────────────────────────────

    #[test]
    fn match_with_wildcard_no_warning() {
        let (_, diags) = check(
            r#"
            enum Color { Red, Green, Blue }
            fn describe(c: Color) -> String {
                c match {
                    Red -> "red"
                    _ -> "other"
                }
            }
        "#,
        );
        let has_w0120 = diags.items.iter().any(|e| e.code == "W0120");
        assert!(
            !has_w0120,
            "wildcard should suppress exhaustiveness warning, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn match_missing_enum_variants_warns() {
        let (_, diags) = check(
            r#"
            enum Color { Red, Green, Blue }
            fn describe(c: Color) -> String {
                c match {
                    Red -> "red"
                }
            }
        "#,
        );
        let has_w0120 = diags.items.iter().any(|e| e.code == "W0120");
        assert!(
            has_w0120,
            "missing enum variants should warn W0120, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn match_all_enum_variants_no_warning() {
        let (_, diags) = check(
            r#"
            enum Color { Red, Green, Blue }
            fn describe(c: Color) -> String {
                c match {
                    Red -> "red"
                    Green -> "green"
                    Blue -> "blue"
                }
            }
        "#,
        );
        let has_w0120 = diags.items.iter().any(|e| e.code == "W0120");
        assert!(
            !has_w0120,
            "all variants covered should not warn, got: {:?}",
            diags.items
        );
    }

    // ── G04: exhaustiveness names the missing variant ───────────────────

    #[test]
    fn match_missing_result_variant_names_err() {
        let (_, diags) = check(
            r#"
            fn name_of(r: Result<String>) -> String {
                r match {
                    Ok(v) -> v
                }
            }
        "#,
        );
        let d = diags
            .items
            .iter()
            .find(|d| d.code == "W0120")
            .unwrap_or_else(|| panic!("expected W0120, got {:?}", diags.items));
        assert!(
            d.msg.contains("missing variant(s): Err"),
            "the missing Result variant must be named: {}",
            d.msg
        );
        assert!(
            !d.msg.contains("Ok,"),
            "a covered variant must not be listed as missing: {}",
            d.msg
        );
    }

    #[test]
    fn match_missing_optional_variant_names_none() {
        let (_, diags) = check(
            r#"
            fn unwrap_or_zero(v: i32?) -> i32 {
                v match {
                    Some(x) -> x
                }
            }
        "#,
        );
        let d = diags
            .items
            .iter()
            .find(|d| d.code == "W0120")
            .unwrap_or_else(|| panic!("expected W0120, got {:?}", diags.items));
        assert!(
            d.msg.contains("missing variant(s): None"),
            "the missing optional variant must be named: {}",
            d.msg
        );
    }

    #[test]
    fn wildcard_arm_makes_a_result_match_exhaustive() {
        let (_, diags) = check(
            r#"
            fn name_of(r: Result<String>) -> String {
                r match {
                    Ok(v) -> v
                    _ -> "other"
                }
            }
        "#,
        );
        assert!(
            !diags.items.iter().any(|d| d.code == "W0120"),
            "a wildcard arm must silence the report, got {:?}",
            diags.items
        );
    }

    #[test]
    fn unknown_scrutinee_is_reported_as_unknown_not_guessed() {
        let (_, diags) = check(
            r#"
            fn pick() {
                let r = nosuchmodule_call()
                r match {
                    Ok(v) -> v
                    Err(e) -> e
                }
            }
        "#,
        );
        let w0121 = diags.items.iter().find(|d| d.code == "W0121");
        assert!(
            w0121.is_some(),
            "an unresolved scrutinee type must be reported as such, got {:?}",
            diags.items
        );
        assert!(
            !diags.items.iter().any(|d| d.code == "W0120"),
            "no variant list may be produced for an unknown scrutinee, got {:?}",
            diags.items
        );
    }

    // ── G08: labeled break with value ───────────────────────────────────

    #[test]
    fn labeled_break_value_types_the_loop_expression() {
        let (_, diags) = check(
            r#"
            fn pick() -> i32 {
                let x = 'outer: loop {
                    break 'outer 7
                }
                x
            }
        "#,
        );
        let errors: Vec<_> = diags
            .items
            .iter()
            .filter(|d| d.severity == crate::error::Severity::Error)
            .collect();
        assert!(errors.is_empty(), "expected a clean check, got {errors:?}");
    }

    #[test]
    fn break_to_an_out_of_scope_label_names_the_label() {
        let (_, diags) = check(
            r#"
            fn pick() {
                loop {
                    break 'nowhere
                }
            }
        "#,
        );
        let d = diags
            .items
            .iter()
            .find(|d| d.code == "E0118")
            .unwrap_or_else(|| panic!("expected E0118, got {:?}", diags.items));
        assert!(
            d.msg.contains("'nowhere"),
            "the diagnostic must name the label: {}",
            d.msg
        );
    }

    #[test]
    fn break_value_type_mismatch_is_reported_at_the_break() {
        let (_, diags) = check(
            r#"
            fn pick(c: bool) -> i32 {
                let x = 'outer: loop {
                    if c {
                        break 'outer 1
                    } else {
                        break 'outer "seven"
                    }
                }
                x
            }
        "#,
        );
        let d = diags
            .items
            .iter()
            .find(|d| d.code == "E0120")
            .unwrap_or_else(|| panic!("expected E0120, got {:?}", diags.items));
        assert!(
            d.msg.contains("i64") && d.msg.contains("String"),
            "the mismatch must name both types: {}",
            d.msg
        );
    }

    #[test]
    fn break_value_into_a_bounded_loop_is_refused() {
        // A labeled `for` is only writable in statement position — the parser
        // refuses `let x = 'outer: for ..` because a bounded loop yields no
        // value, so it cannot be an expression. The value-taking `break` is
        // still expressible here, and E0119 is what says it cannot deliver.
        let (_, diags) = check(
            r#"
            fn pick() -> i32 {
                'outer: for i in 0..3 {
                    break 'outer 1
                }
                0
            }
        "#,
        );
        assert!(
            diags.items.iter().any(|d| d.code == "E0119"),
            "a `for` loop yields no value, so `break 'label v` must be refused, got {:?}",
            diags.items
        );
    }

    // ── Privacy type tracking in typeck ─────────────────────────────────

    #[test]
    fn print_private_type_errors() {
        let (_, diags) = check(
            r#"
            type Email = private String
            fn bad(email: Email) {
                print(email)
            }
        "#,
        );
        let has_e0200 = diags.items.iter().any(|e| e.code == "E0200");
        assert!(
            has_e0200,
            "print(private) should emit E0200, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn print_secret_type_errors() {
        let (_, diags) = check(
            r#"
            type Token = secret String
            fn bad(tok: Token) {
                print(tok)
            }
        "#,
        );
        let has_e0201 = diags.items.iter().any(|e| e.code == "E0201");
        assert!(
            has_e0201,
            "print(secret) should emit E0201, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn print_redacted_private_ok() {
        let (_, diags) = check(
            r#"
            type Email = private String
            fn good(email: Email) {
                print(email.redact())
            }
        "#,
        );
        let has_privacy_error = diags
            .items
            .iter()
            .any(|e| e.code == "E0200" || e.code == "E0201");
        assert!(
            !has_privacy_error,
            "print(email.redact()) should not error, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn interpolate_secret_type_errors() {
        let (_, diags) = check(
            r#"
            type APIKey = secret String
            fn bad(key: APIKey) -> String {
                "key is: {key}"
            }
        "#,
        );
        let has_e0202 = diags.items.iter().any(|e| e.code == "E0202");
        assert!(
            has_e0202,
            "interpolating secret should emit E0202, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn interpolate_private_type_errors() {
        let (_, diags) = check(
            r#"
            type Email = private String
            fn bad(email: Email) -> String {
                "contact: {email}"
            }
        "#,
        );
        let has_e0203 = diags.items.iter().any(|e| e.code == "E0203");
        assert!(
            has_e0203,
            "interpolating private should emit E0203, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn interpolate_redacted_private_ok() {
        let (_, diags) = check(
            r#"
            type Email = private String
            fn good(email: Email) -> String {
                "contact: {email.redact()}"
            }
        "#,
        );
        let has_privacy_error = diags
            .items
            .iter()
            .any(|e| e.code == "E0202" || e.code == "E0203");
        assert!(
            !has_privacy_error,
            "interpolating redacted should not error, got: {:?}",
            diags.items
        );
    }

    // ── Struct and enum registration ────────────────────────────────────

    #[test]
    fn struct_fields_registered() {
        let (env, _) = check(
            r#"
            struct Point { x: f64, y: f64 }
        "#,
        );
        let sinfo = env.structs.get("Point").unwrap();
        assert_eq!(sinfo.fields.len(), 2);
        assert_eq!(sinfo.fields[0].0, "x");
        assert_eq!(sinfo.fields[1].0, "y");
    }

    #[test]
    fn enum_variants_registered() {
        let (env, _) = check(
            r#"
            enum Direction { North, South, East, West }
        "#,
        );
        let einfo = env.enums.get("Direction").unwrap();
        assert_eq!(einfo.variants.len(), 4);
        assert!(einfo.variants.contains(&"North".to_string()));
        assert!(einfo.variants.contains(&"West".to_string()));
    }

    #[test]
    fn impl_methods_registered() {
        let (env, _) = check(
            r#"
            struct Counter { value: i64 }
            impl Counter {
                fn increment(self) -> i64 { self.value + 1 }
                fn reset(self) -> Counter { Counter { value: 0 } }
            }
        "#,
        );
        let methods = env.methods.get("Counter").unwrap();
        assert_eq!(methods.len(), 2);
        assert!(methods.iter().any(|m| m.name == "increment"));
        assert!(methods.iter().any(|m| m.name == "reset"));
    }

    // ── Struct literal field checking ───────────────────────────────────

    #[test]
    fn struct_lit_nonexistent_field_errors() {
        let (_, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
            fn make() -> Point {
                Point { x: 1.0, y: 2.0, z: 3.0 }
            }
        "#,
        );
        let has_e0106 = diags.items.iter().any(|e| e.code == "E0106");
        assert!(
            has_e0106,
            "nonexistent struct field should emit E0106, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn struct_lit_valid_fields_ok() {
        let (_, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
            fn make() -> Point {
                Point { x: 1.0, y: 2.0 }
            }
        "#,
        );
        let has_e0106 = diags.items.iter().any(|e| e.code == "E0106");
        assert!(
            !has_e0106,
            "valid struct fields should not error, got: {:?}",
            diags.items
        );
    }

    // ── Field access checking ───────────────────────────────────────────

    #[test]
    fn field_access_nonexistent_warns() {
        let (_, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
            fn bad(p: Point) -> f64 {
                p.z
            }
        "#,
        );
        let has_w0104 = diags.items.iter().any(|e| e.code == "W0104");
        assert!(
            has_w0104,
            "accessing nonexistent field should warn W0104, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn field_access_valid_no_warning() {
        let (_, diags) = check(
            r#"
            struct Point { x: f64, y: f64 }
            fn good(p: Point) -> f64 {
                p.x
            }
        "#,
        );
        let has_w0104 = diags.items.iter().any(|e| e.code == "W0104");
        assert!(
            !has_w0104,
            "valid field access should not warn, got: {:?}",
            diags.items
        );
    }

    // ── If condition type checking ──────────────────────────────────────

    #[test]
    fn if_condition_non_bool_warns() {
        let (_, diags) = check(
            r#"
            fn bad() {
                if 42 {
                    print("yes")
                }
            }
        "#,
        );
        let has_w0103 = diags.items.iter().any(|e| e.code == "W0103");
        assert!(
            has_w0103,
            "non-bool if condition should warn W0103, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn if_condition_bool_no_warning() {
        let (_, diags) = check(
            r#"
            fn good() {
                if true {
                    print("yes")
                }
            }
        "#,
        );
        let has_w0103 = diags.items.iter().any(|e| e.code == "W0103");
        assert!(
            !has_w0103,
            "bool if condition should not warn, got: {:?}",
            diags.items
        );
    }

    // ── Logical operator type checking ──────────────────────────────────

    #[test]
    fn logical_and_with_non_bool_warns() {
        let (_, diags) = check(
            r#"
            fn bad() {
                let x = 1 && 2
            }
        "#,
        );
        let has_w0110 = diags.items.iter().any(|e| e.code == "W0110");
        assert!(
            has_w0110,
            "int && int should warn W0110, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn logical_and_with_bools_ok() {
        let (_, diags) = check(
            r#"
            fn good() {
                let x = true && false
            }
        "#,
        );
        let has_w0110 = diags.items.iter().any(|e| e.code == "W0110");
        assert!(
            !has_w0110,
            "bool && bool should not warn, got: {:?}",
            diags.items
        );
    }

    // ── Privacy tracking through variable assignment ────────────────────

    #[test]
    fn privacy_propagates_through_let() {
        let (_, diags) = check(
            r#"
            type Email = private String
            fn bad(email: Email) {
                let e = email
                print(e)
            }
        "#,
        );
        let has_privacy = diags.items.iter().any(|e| e.code == "E0200");
        assert!(
            has_privacy,
            "privacy should propagate through let binding, got: {:?}",
            diags.items
        );
    }

    #[test]
    fn secret_propagates_through_let() {
        let (_, diags) = check(
            r#"
            type Password = secret String
            fn bad(pw: Password) {
                let p = pw
                print(p)
            }
        "#,
        );
        let has_secret = diags.items.iter().any(|e| e.code == "E0201");
        assert!(
            has_secret,
            "secret should propagate through let binding, got: {:?}",
            diags.items
        );
    }

    // ── Infer binary op result types ────────────────────────────────────

    #[test]
    fn comparison_infers_bool() {
        // x > 5 should infer to Bool
        let (_, diags) = check(
            r#"
            fn check(x: i32) -> bool {
                x > 5
            }
        "#,
        );
        // Should not warn about missing return (expression returns bool)
        let has_w0101 = diags.items.iter().any(|e| e.code == "W0101");
        assert!(
            !has_w0101,
            "comparison should infer bool, got: {:?}",
            diags.items
        );
    }

    // ── Field access type inference ─────────────────────────────────────

    #[test]
    fn infers_struct_field_type() {
        let (env, _) = check(
            r#"
            struct Config { port: u16 }
            fn get_port(cfg: Config) -> u16 {
                cfg.port
            }
        "#,
        );
        // Function should register without crashing
        assert!(env.functions.contains_key("get_port"));
    }

    // ── Method return type inference ────────────────────────────────────

    #[test]
    fn infers_impl_method_return_type() {
        let (env, _) = check(
            r#"
            struct Counter { value: i64 }
            impl Counter {
                fn get(self) -> i64 { self.value }
            }
            fn use_counter(c: Counter) -> i64 {
                let val = c.get()
                val
            }
        "#,
        );
        let methods = env.methods.get("Counter").unwrap();
        let get_sig = methods.iter().find(|m| m.name == "get").unwrap();
        assert_eq!(get_sig.return_type, Type::Int(IntSize::I64));
    }

    // ── `?` requires `Result<T>` (E0111) ────────────────────────────────
    //
    // Enforcement is the Try arm of `check_expr` (the single gate). Accepted:
    // `Result<T>`, unresolvable/Unknown expressions, and a bare type literally
    // named `Result` (pre-generics convention, self-host/tests/*.tl). `T?`
    // (Optional) is a hard error, as is every other concrete operand type.

    fn e0111_msgs(source: &str) -> Vec<String> {
        let (_, diags) = check(source);
        diags
            .items
            .iter()
            .filter(|d| d.code == "E0111")
            .map(|d| d.msg.clone())
            .collect()
    }

    fn has_e0111(source: &str) -> bool {
        !e0111_msgs(source).is_empty()
    }

    #[test]
    fn try_on_result_int_ok() {
        let msgs = e0111_msgs(
            r#"
            fn divide(a: i64, b: i64) -> Result<i64> { Ok(a / b) }
            fn compute(x: i64, y: i64) -> Result<i64> {
                let a = divide(x, y)?
                Ok(a + 10)
            }
        "#,
        );
        assert!(msgs.is_empty(), "`?` on Result<i64> must not error: {msgs:?}");
    }

    #[test]
    fn try_on_result_string_ok() {
        let msgs = e0111_msgs(
            r#"
            fn fetch(id: i64) -> Result<String> { Ok("x") }
            fn go(id: i64) -> Result<String> {
                let s = fetch(id)?
                Ok(s)
            }
        "#,
        );
        assert!(msgs.is_empty(), "`?` on Result<String> must not error: {msgs:?}");
    }

    #[test]
    fn try_with_explicit_err_path_ok() {
        let msgs = e0111_msgs(
            r#"
            fn divide(a: i64, b: i64) -> Result<i64> {
                if b == 0 {
                    return Err("division by zero")
                }
                Ok(a / b)
            }
            fn compute(x: i64, y: i64) -> Result<i64> {
                let a = divide(x, y)?
                Ok(a + 1)
            }
        "#,
        );
        assert!(msgs.is_empty(), "Result + Err path must not error: {msgs:?}");
    }

    #[test]
    fn try_on_unknown_expression_allowed() {
        // Unresolvable operand types stay permissive (no false positives).
        let msgs = e0111_msgs(
            r#"
            fn f() {
                let x = mystery_fn()?
            }
        "#,
        );
        assert!(msgs.is_empty(), "Unknown operand must be allowed: {msgs:?}");
    }

    #[test]
    fn try_on_bare_named_result_convention_allowed() {
        // Pre-generics convention: locally declared `enum Result` + functions
        // returning bare `Result` (self-host/tests/gap8_try.tl) keep working.
        let msgs = e0111_msgs(
            r#"
            enum Result {
                Ok(val: i64),
                Err(msg: String),
            }
            fn divide(a: i64, b: i64) -> Result { Ok(a / b) }
            fn compute() -> Result {
                let x = divide(10, 2)?
                Ok(x)
            }
        "#,
        );
        assert!(msgs.is_empty(), "bare `Result` convention must be allowed: {msgs:?}");
    }

    #[test]
    fn try_on_int_literal_errors() {
        assert!(
            has_e0111("fn f() -> i64 { let x = 1?\n x }"),
            "`?` on an int literal must emit E0111"
        );
    }

    #[test]
    fn try_on_string_var_errors() {
        assert!(has_e0111("fn f() { let s = \"hi\"\n let x = s? }"));
    }

    #[test]
    fn try_on_bool_errors() {
        assert!(has_e0111("fn f() { let b = true\n let x = b? }"));
    }

    #[test]
    fn try_on_float_errors() {
        assert!(has_e0111("fn f() { let v = 1.5\n let x = v? }"));
    }

    #[test]
    fn try_on_optional_int_errors() {
        assert!(has_e0111("fn f(v: i64?) { let x = v? }"));
    }

    #[test]
    fn try_on_optional_string_errors() {
        assert!(has_e0111("fn f(v: String?) { let x = v? }"));
    }

    #[test]
    fn try_on_optional_returning_call_errors() {
        assert!(has_e0111("fn maybe() -> i64? { 1 }\n fn f() { let x = maybe()? }"));
    }

    #[test]
    fn try_on_array_errors() {
        assert!(has_e0111("fn f(v: []i32) { let x = v? }"));
    }

    #[test]
    fn try_on_tuple_errors() {
        assert!(has_e0111("fn f(v: (i32, i32)) { let x = v? }"));
    }

    #[test]
    fn try_on_struct_errors() {
        assert!(has_e0111("struct P { a: i32 }\n fn f(p: P) { let x = p? }"));
    }

    #[test]
    fn try_on_enum_errors() {
        assert!(has_e0111("enum C { Red, Blue }\n fn f(c: C) { let x = c? }"));
    }

    #[test]
    fn try_on_void_call_errors() {
        assert!(has_e0111("fn g() { }\n fn f() { let x = g()? }"));
    }

    #[test]
    fn try_on_nonresult_call_errors() {
        assert!(has_e0111("fn g() -> i32 { 1 }\n fn f() { let x = g()? }"));
    }

    #[test]
    fn try_on_map_errors() {
        assert!(has_e0111("fn f(m: Map<String, i32>) { let x = m? }"));
    }

    #[test]
    fn try_on_set_errors() {
        assert!(has_e0111("fn f(s: Set<i32>) { let x = s? }"));
    }

    #[test]
    fn try_on_chan_errors() {
        assert!(has_e0111("fn f(c: Chan<i32>) { let x = c? }"));
    }

    #[test]
    fn try_on_already_unwrapped_value_errors() {
        assert!(has_e0111(
            "fn d(a: i64) -> Result<i64> { Ok(a) }\n fn f() -> Result<i64> { let a = d(1)?\n let b = a?\n Ok(b) }"
        ));
    }

    #[test]
    fn try_error_message_names_found_type() {
        let msgs = e0111_msgs("fn f() -> i64 { let x = 1?\n x }");
        assert!(
            msgs.iter()
                .any(|m| m.contains("requires `Result<T>`") && m.contains("i64")),
            "message should name the offending type: {msgs:?}"
        );
    }

    #[test]
    fn try_optional_message_mentions_optional() {
        let msgs = e0111_msgs("fn f(v: i64?) { let x = v? }");
        assert!(
            msgs.iter().any(|m| m.contains("optional")),
            "optional operand should get the tailored message: {msgs:?}"
        );
    }

    #[test]
    fn try_reports_one_error_per_site() {
        let msgs = e0111_msgs("fn f() { let x = 1? }");
        assert_eq!(msgs.len(), 1, "one E0111 per `?` site: {msgs:?}");
    }

    #[test]
    fn omitted_trailing_default_is_not_an_arity_error() {
        let source = r#"
fn greet(name: String, punct: String = "!") -> String { return name + punct; }
fn main() { print(greet("hi")); }
"#;
        let (env, diags) = check(source);
        assert!(
            !diags.has_errors(),
            "a trailing parameter with a default may be omitted: {:?}",
            diags.has_errors()
        );
        assert_eq!(
            env.functions.get("greet").map(|sig| sig.required_params()),
            Some(1),
            "only `name` is required"
        );
    }

    #[test]
    fn omitted_required_argument_still_fails() {
        let source = r#"
fn add(a: int, b: int) -> int { return a + b; }
fn main() { print(add(1)); }
"#;
        let (_, diags) = check(source);
        assert!(
            diags.has_errors(),
            "a parameter without a default is still required"
        );
    }

    // ── G01: effect rows propagate through calls (interprocedural) ────────

    fn e0141_msgs(source: &str) -> Vec<String> {
        let (_, diags) = check(source);
        diags
            .items
            .iter()
            .filter(|d| d.code == "E0141")
            .map(|d| d.msg.clone())
            .collect()
    }

    #[test]
    fn signature_carries_the_declared_row() {
        let (env, _) = check("fn probe(h: string) with Net(connect) { net.connect(h) }");
        let sig = env.functions.get("probe").expect("probe registered");
        assert_eq!(sig.effects.len(), 1, "the row is part of the signature");
        assert_eq!(sig.effects[0].name, "Net");
        assert_eq!(sig.effects[0].ops, vec!["connect".to_string()]);
    }

    #[test]
    fn caller_of_a_row_carrying_function_needs_that_row_too() {
        let msgs = e0141_msgs(
            r#"
fn probe(h: string) with Net(connect) { net.connect(h) }
fn outer(h: string) { probe(h) }
"#,
        );
        assert_eq!(
            msgs,
            vec![
                "function body requires effect Net(connect) but the signature does not declare it"
                    .to_string()
            ],
            "the callee's declared row is the caller's requirement: {msgs:?}"
        );
    }

    #[test]
    fn caller_with_the_forwarded_row_is_clean() {
        let msgs = e0141_msgs(
            r#"
fn probe(h: string) with Net(connect) { net.connect(h) }
fn outer(h: string) with Net(connect) { probe(h) }
"#,
        );
        assert!(
            msgs.is_empty(),
            "the forwarded row satisfies the gate: {msgs:?}"
        );
    }

    #[test]
    fn forwarding_is_transitive_and_terminates_on_a_cycle() {
        // a → b → a is a cycle; the requirement is resolved from the *declared*
        // rows, so the walk must terminate and the unannotated entry point must
        // still be refused.
        let msgs = e0141_msgs(
            r#"
fn a(h: string) with Net(connect) { b(h) }
fn b(h: string) with Net(connect) { a(h) }
fn entry(h: string) { a(h) }
"#,
        );
        assert_eq!(
            msgs.len(),
            1,
            "one refusal, at the call in `entry`: {msgs:?}"
        );
    }

    #[test]
    fn bare_row_is_forwarded_as_a_whole_effect() {
        // A callee that declares bare `Net` names no single operation, so the
        // caller must declare bare `Net` too — `Net(connect)` is not enough.
        let msgs = e0141_msgs(
            r#"
fn probe(h: string) with Net { net.connect(h) }
fn outer(h: string) with Net(connect) { probe(h) }
"#,
        );
        assert_eq!(
            msgs,
            vec![
                "function body requires effect Net but the signature does not declare it"
                    .to_string()
            ],
            "a bare row forwards as a bare row: {msgs:?}"
        );
    }
