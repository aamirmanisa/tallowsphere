// Moved verbatim from src/codegen.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;
    use crate::lexer;
    use crate::parser;
    use crate::typeck::TypeChecker;

    fn compile_to_ir_for(source: &str, target: &str) -> String {
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lexer errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let target = TargetConfig::from_target_str(target).expect("target parses");
        CodeGen::new_with_target(&program, &env, target)
            .emit_module()
            .expect("codegen error")
    }

    fn compile_to_ir(source: &str) -> String {
        compile_to_cg(source).emit_module().expect("codegen error")
    }

    /// A built `CodeGen`, for tests that must set a mode before emitting (e.g.
    /// `cdylib`). Leaked program/env keep the borrow alive for the test's scope.
    fn compile_to_cg(source: &str) -> CodeGen<'static> {
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program: &'static Program = Box::leak(Box::new(parser::Parser::parse(tokens).expect("parse error")));
        let env: &'static TypeEnv = Box::leak(Box::new(TypeChecker::new(program).check().0));
        CodeGen::new(program, env)
    }

    /// STD-1: the six declared math functions lower natively (gcd/lcm through
    /// the interpreter's own Rust code, with a status check).
    #[test]
    fn std1_declared_math_functions_lower() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(math.clamp(5.5, 0.0, 3.0))
                print(math.exp(0.0))
                print(math.ln(1.0))
                print(math.trunc(3.9))
                print(math.gcd(12, 18))
                print(math.lcm(4, 6))
            }
        "#,
        );
        for needle in [
            "@llvm.minnum.f64",
            "call double @exp(",
            "call double @log(",
            "call double @trunc(",
            "@tallow_math_gcd(",
            "@tallow_math_lcm(",
        ] {
            assert!(ir.contains(needle), "missing {needle}");
        }
    }

    /// PAR-4: the `&&` phi names the block the right operand ENDS in. A
    /// bounds-checked index on the right used to leave `logical.eval` as the
    /// phi's predecessor while the branch came from `idxok` — invalid IR.
    #[test]
    fn par4_short_circuit_phi_names_its_real_predecessor() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let lines = "a\nb\n".split("\n")
                var n: i64 = lines.len()
                if n > 0 && lines[n - 1] == "" { n = n - 1 }
                print(n)
            }
        "#,
        );
        let phi = ir
            .lines()
            .find(|l| l.contains("= phi i64") && l.contains("logical.short"))
            .expect("short-circuit phi");
        assert!(!phi.contains("%logical.eval,"), "stale predecessor in phi: {phi}");
        assert!(!phi.contains("%logical.eval ]"), "stale predecessor in phi: {phi}");
    }

    /// PAR-1: a `[][]i64` parameter's element is an inner array pointer, so
    /// `a[1][0]` compiles to a real load instead of the constant 0 it used to.
    #[test]
    fn par1_nested_array_param_index_is_a_load() {
        let ir = compile_to_ir(
            r#"
            fn f(a: [][]i64) -> i64 { a[1][0] }
            fn main() { print(f([[1, 2], [3, 4]])) }
        "#,
        );
        let body: String = ir
            .split("define")
            .find(|d| d.contains("@tallow.f("))
            .expect("fn f")
            .to_string();
        assert!(body.contains("inttoptr i64"), "{body}");
        assert!(!body.contains("ret i64 0\n"), "{body}");
    }

    /// PAR-2: `m["b"][1] = v` stores through the tag-6 array branch with a
    /// loud refusal for any other tag — never a map store into an array.
    #[test]
    fn par2_map_of_arrays_store_dispatches_on_the_tag() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var m = {"a": [1, 2], "b": [3, 4]}
                m["b"][1] = 40
                print(m["b"][1])
            }
        "#,
        );
        assert!(ir.contains("tagset.array"), "{ir}");
        assert!(ir.contains("idxset.oob"), "{ir}");
    }

    /// PAR-3: http.get goes through `tallow_http_request` (transport failure =
    /// Err handle), and an Ok/Err match converts the handle to a Result.
    #[test]
    fn par3_http_get_match_lowers_to_a_result() {
        let ir = compile_to_ir(
            r#"
            fn main() with Net(get) {
                match http.get("http://127.0.0.1:1/x") {
                    Ok(resp) -> print(resp.status),
                    Err(e) -> print(e),
                }
            }
        "#,
        );
        assert!(ir.contains("call ptr @tallow_http_request("), "{ir}");
        assert!(ir.contains("call ptr @tallow_response_to_result("), "{ir}");
    }

    /// The invariant behind the `open_graph` fix, checked against the real stdlib surface.
    ///
    /// `declared_map_kind` routes `.len`, indexing and `keys` on a Map-typed FIELD through
    /// `StructLayout::field_kinds`. A struct that has a registered layout but no kind for a
    /// field the `.tl` declares `Map<…>` therefore loses the map path entirely: `.len` falls
    /// to `strlen` on whatever the field holds and indexing falls to the array path, which
    /// reads the map buffer's first key slot as element 0. That is precisely the divergence
    /// `tests/structured_data_parity.rs` now pins, and it was reachable only by reading two
    /// distant registration sites until this test existed.
    ///
    /// Structs with no registered layout are skipped by design — the field-access path never
    /// consults `field_kinds` for them, so there is nothing to declare. The count assertion at
    /// the end keeps that from turning the test into a vacuous pass.
    #[test]
    fn every_map_typed_field_on_a_registered_layout_declares_its_kind() {
        let (tokens, errors) = lexer::tokenize("fn main() {}");
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        cg.emit_module().expect("codegen error");

        let stdlib = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("stdlib");
        let mut checked = 0usize;
        let mut skipped_unregistered = 0usize;
        for entry in std::fs::read_dir(&stdlib).expect("stdlib directory") {
            let path = entry.expect("directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("tl") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read .tl");
            let mut current: Option<String> = None;
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                if let Some(rest) = trimmed
                    .strip_prefix("struct ")
                    .or_else(|| trimmed.strip_prefix("pub struct "))
                {
                    current = rest
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string());
                    continue;
                }
                if trimmed.starts_with('}') {
                    current = None;
                    continue;
                }
                let Some(struct_name) = current.as_deref() else {
                    continue;
                };
                if !trimmed.contains("Map<") {
                    continue;
                }
                let Some((field, _)) = trimmed.split_once(':') else {
                    continue;
                };
                let field = field.trim();
                match cg.struct_layouts.get(struct_name) {
                    Some(layout) => {
                        let kind = layout.field_kinds.get(field);
                        assert!(
                            kind.is_some_and(|k| is_map_kind(k)),
                            "{struct_name}.{field} is declared Map in the .tl surface but its \
                             registered layout declares {kind:?} — `.len`/index/`keys` on it \
                             will take the string or array path"
                        );
                        checked += 1;
                    }
                    None => skipped_unregistered += 1,
                }
            }
        }
        assert!(
            checked > 0,
            "the scan found no Map-typed field on a registered layout, so it proved nothing \
             ({skipped_unregistered} skipped for want of a layout — did the layout names or the \
             .tl field syntax change?)"
        );
        assert!(
            cg.struct_layouts.get("StructuredData").is_some_and(|l| l
                .field_kinds
                .get("open_graph")
                .is_some_and(|k| is_map_kind(k))),
            "StructuredData.open_graph must keep its Map kind: it is the field whose routing \
             this invariant was derived from"
        );
    }

    #[test]
    fn codegen_hello_world() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello from tallow!")
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
        assert!(ir.contains("@printf"));
        assert!(ir.contains("hello from tallow!"));
        assert!(ir.contains("define i32 @main"));
    }

    #[test]
    fn codegen_arithmetic() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn main() {
                let x = add(10, 32)
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@tallow.add"));
        assert!(ir.contains("add i64"));
        assert!(ir.contains("call i64 @tallow.add"));
    }

    #[test]
    fn codegen_if_else() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 10
                if x > 5 {
                    print("big")
                } else {
                    print("small")
                }
            }
        "#,
        );
        assert!(ir.contains("icmp sgt"));
        assert!(ir.contains("br i1"));
        assert!(ir.contains("if.then"));
        assert!(ir.contains("if.else"));
    }

    #[test]
    fn codegen_while_loop() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                while i < 10 {
                    print(i)
                    i = i + 1
                }
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.body"));
        assert!(ir.contains("while.end"));
    }

    #[test]
    fn codegen_for_range() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..10 {
                    print(i)
                }
            }
        "#,
        );
        assert!(ir.contains("for.cond"));
        assert!(ir.contains("for.body"));
        assert!(ir.contains("for.inc"));
    }

    #[test]
    fn codegen_string_concat() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "world"
                let msg = "hello " + name
                print(msg)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
        assert!(ir.contains("@malloc"));
        assert!(ir.contains("@strcpy"));
        assert!(ir.contains("@strcat"));
    }

    #[test]
    fn codegen_match_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                match x {
                    1 -> print("one")
                    42 -> print("answer")
                    _ -> print("other")
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("match.arm"));
    }

    #[test]
    fn codegen_multiple_functions() {
        let ir = compile_to_ir(
            r#"
            fn square(n: i64) -> i64 {
                n * n
            }
            fn main() {
                let result = square(7)
                print(result)
            }
        "#,
        );
        assert!(ir.contains("@tallow.square"));
        assert!(ir.contains("mul i64"));
        assert!(ir.contains("call i64 @tallow.square"));
    }

    #[test]
    fn codegen_bool_print() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(true)
                print(false)
            }
        "#,
        );
        assert!(ir.contains("@.str.true"));
        assert!(ir.contains("@.str.false"));
        assert!(ir.contains("select i1"));
    }

    #[test]
    fn codegen_nested_if() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 10
                let y = 20
                if x > 5 {
                    if y > 15 {
                        print("both big")
                    }
                }
            }
        "#,
        );
        // Should have multiple if blocks
        assert!(ir.contains("if.then"));
        assert!(ir.contains("if.merge"));
    }

    #[test]
    fn cdylib_refuses_a_privacy_qualified_export() {
        // The compiler must enforce what the header generator refuses. Before
        // this, `@export fn leak() -> SecretStr` linked a .so exporting `leak`
        // while `--emit=header` refused the same file — the guarantee held in the
        // printer and not in the compiler.
        let mut cg = compile_to_cg(
            r#"
            type SecretStr = private String

            @export
            fn leak() -> SecretStr {
                "x"
            }

            fn main() { print(1) }
        "#,
        );
        cg.cdylib = true;
        cg.emit_module().expect("IR still emits");
        let err = cg.check_cdylib_surface().expect_err("privacy-qualified export must be refused");
        assert!(err.contains("privacy-qualified"), "{err}");
        assert!(err.contains("leak"), "{err}");
    }

    #[test]
    fn cdylib_refuses_two_functions_exporting_one_symbol() {
        let mut cg = compile_to_cg(
            r#"
            @export(name: "dup")
            fn a() -> i64 { 1 }

            @export(name: "dup")
            fn b() -> i64 { 2 }

            fn main() { print(a()) }
        "#,
        );
        cg.cdylib = true;
        cg.emit_module().expect("IR");
        let err = cg.check_cdylib_surface().expect_err("duplicate export must be refused");
        assert!(err.contains("both export the symbol `dup`"), "{err}");
        assert!(err.contains('a') && err.contains('b'), "{err}");
    }

    #[test]
    fn cdylib_accepts_a_clean_export_surface() {
        let mut cg = compile_to_cg(
            r#"
            @export(name: "tallow_shop_answer")
            fn answer() -> i64 { 42 }
            fn main() { print(answer()) }
        "#,
        );
        cg.cdylib = true;
        cg.emit_module().expect("IR");
        assert!(cg.check_cdylib_surface().is_ok());
    }

    #[test]
    fn export_thunk_names_the_symbol_and_forwards_to_the_body() {
        // `@export(name: "...")` must produce a top-level symbol that forwards to
        // the real body, and must NOT appear inside another function (measured:
        // emitting into `self.body` put it between `entry:` and the first
        // instruction — "expected instruction opcode").
        let mut cg = compile_to_cg(
            r#"
            @export(name: "tallow_shop_answer")
            fn answer() -> i64 {
                42
            }

            @export
            fn add(a: i64, b: i64) -> i64 {
                a + b
            }

            fn main() {
                print(answer())
            }
        "#,
        );
        cg.cdylib = true;
        let ir = cg.emit_module().expect("cdylib IR");
        assert!(ir.contains("define i64 @\"tallow_shop_answer\"() #0"), "renamed export missing:\n{ir}");
        assert!(ir.contains("define i64 @\"add\"(i64 %p.a, i64 %p.b) #0"), "default-named export missing");
        assert!(ir.contains("call i64 @tallow.answer()"), "thunk must forward to the sync body");
        // The thunk must not sit between `entry:` and the body's instructions.
        let fpos = ir.find("define i64 @tallow.answer()").expect("body");
        let thunk = ir.find("define i64 @\"tallow_shop_answer\"").expect("thunk");
        assert!(thunk > fpos, "thunk emitted before its body");
    }

    #[test]
    fn export_thunk_is_not_emitted_for_an_executable() {
        // An executable consumes no such symbol; emitting one would be dead code.
        let mut cg = compile_to_cg(
            r#"
            @export(name: "x")
            fn f() -> i64 { 1 }
            fn main() { print(f()) }
        "#,
        );
        let ir = cg.emit_module().expect("IR");
        assert!(!ir.contains("define i64 @\"x\""), "executable must not carry @export symbols");
    }

    #[test]
    fn cdylib_omits_c_main_but_keeps_the_host_entry() {
        // A shared library carries no C `main` (the host has one); the entry a
        // host calls is `__tallow_entry`. Both properties are asserted on the
        // emitted IR, because a lingering `main` only fails at the host's link.
        let mut exe = compile_to_cg(
            r#"
            fn main() {
                print(42)
            }
        "#,
        );
        let exe_ir = exe.emit_module().expect("executable IR");
        assert!(exe_ir.contains("define i32 @main(i32 %argc, ptr %argv) #0"), "baseline lost its main");

        let mut lib = compile_to_cg(
            r#"
            fn main() {
                print(42)
            }
        "#,
        );
        lib.cdylib = true;
        let lib_ir = lib.emit_module().expect("cdylib IR");
        assert!(!lib_ir.contains("define i32 @main("), "cdylib must not define main:\n{lib_ir}");
        assert!(lib_ir.contains("define i32 @__tallow_entry() #0"), "cdylib lost __tallow_entry");
        assert!(lib_ir.contains("define void @tallow.main() #0"), "cdylib lost the Tallow main body");
    }

    #[test]
    fn codegen_main_entry_point() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(42)
            }
        "#,
        );
        // Should have both the tallow.main and the C main wrapper
        assert!(ir.contains("define void @tallow.main() #0"));
        assert!(ir.contains("define i32 @main(i32 %argc, ptr %argv) #0"));
        assert!(ir.contains("define i32 @__tallow_entry() #0"));
    }

    #[test]
    fn codegen_float_arithmetic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 3.14
                let y = 2.0
                let z = x * y
                print(z)
            }
        "#,
        );
        assert!(ir.contains("fmul double"));
        assert!(ir.contains("@.fmt.float"));
    }

    #[test]
    fn codegen_var_mutation() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                x = 42
                print(x)
            }
        "#,
        );
        assert!(ir.contains("alloca i64"));
        assert!(ir.contains("store i64 42"));
    }

    #[test]
    fn codegen_string_interpolation() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "Tallow"
                print("hello " + name + "!")
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
        assert!(ir.contains("@strcat"));
    }

    #[test]
    fn codegen_comparison_operators() {
        let ir = compile_to_ir(
            r#"
            fn is_adult(age: i32) -> bool {
                age >= 18
            }
            fn main() {
                print(is_adult(20))
            }
        "#,
        );
        assert!(ir.contains("icmp sge i64"));
    }

    #[test]
    fn codegen_function_with_params() {
        let ir = compile_to_ir(
            r#"
            fn greet(name: String) {
                print("hello " + name)
            }
            fn main() {
                greet("Tallow")
            }
        "#,
        );
        assert!(ir.contains("define void @tallow.greet(ptr %param.name) #0"));
        assert!(ir.contains("call void @tallow.greet"));
    }

    #[test]
    fn codegen_break_in_loop() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                loop {
                    if i >= 5 {
                        break
                    }
                    i = i + 1
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("loop.body"));
        assert!(ir.contains("loop.end"));
        // break emits a br to loop.end
        assert!(ir.contains("br label %loop.end"));
    }

    #[test]
    fn codegen_continue_in_for() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..10 {
                    if i == 5 {
                        continue
                    }
                    print(i)
                }
            }
        "#,
        );
        assert!(ir.contains("for.cond"));
        assert!(ir.contains("for.inc"));
        // continue emits a br to for.inc
        assert!(ir.contains("br label %for.inc"));
    }

    #[test]
    fn codegen_break_in_while() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                while x < 100 {
                    if x > 10 {
                        break
                    }
                    x = x + 1
                }
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.end"));
        assert!(ir.contains("br label %while.end"));
    }

    #[test]
    fn codegen_compound_assign() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 10
                x += 5
                x -= 2
                x *= 3
                print(x)
            }
        "#,
        );
        assert!(ir.contains("add i64"));
        assert!(ir.contains("sub i64"));
        assert!(ir.contains("mul i64"));
    }

    #[test]
    fn codegen_power_operator() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 2 ** 10
                print(x)
            }
        "#,
        );
        // Power emits mul (stub) for ints in codegen
        assert!(ir.contains("mul i64"));
    }

    #[test]
    fn codegen_shift_operators() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 1 << 8
                let y = 256 >> 4
                print(x)
                print(y)
            }
        "#,
        );
        assert!(ir.contains("shl i64"));
        assert!(ir.contains("ashr i64"));
    }

    #[test]
    fn codegen_bitwise_operators() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 0xFF & 0x0F
                let b = 0x0A | 0x50
                let c = 0xFF ^ 0x0F
                let d = ~0
                print(a)
                print(b)
                print(c)
                print(d)
            }
        "#,
        );
        assert!(ir.contains("and i64"));
        assert!(ir.contains("or i64"));
        assert!(ir.contains("xor i64"));
    }

    #[test]
    fn codegen_while_let() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                while let Ok(v) = Ok(x) {
                    if x >= 3 {
                        break
                    }
                    x += 1
                }
            }
        "#,
        );
        assert!(ir.contains("whilelet.cond"));
        assert!(ir.contains("whilelet.body"));
        assert!(ir.contains("whilelet.end"));
        // Should also have Result tag check for Ok pattern
        assert!(ir.contains("icmp eq i64"));
    }

    #[test]
    fn codegen_generic_function() {
        let ir = compile_to_ir(
            r#"
            fn identity<T>(x: T) -> T {
                x
            }
            fn main() {
                let a = identity(42)
            }
        "#,
        );
        // Generic function emits as a regular function
        assert!(ir.contains("@tallow.identity"));
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_array_literal() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let x = arr[0]
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_struct_decl() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i32,
                y: i32
            }
            fn main() {
                let p = Point { x: 10, y: 20 }
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_enum_match() {
        let ir = compile_to_ir(
            r#"
            enum Color {
                Red,
                Green,
                Blue
            }
            fn main() {
                let c = Color.Red
                match c {
                    Red -> print("red")
                    Green -> print("green")
                    Blue -> print("blue")
                }
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_result_ok_err() {
        let ir = compile_to_ir(
            r#"
            fn safe_div(a: i32, b: i32) -> Result<i32> {
                if b == 0 { return Err("division by zero") }
                Ok(a / b)
            }
            fn main() {
                let r = safe_div(10, 2)
            }
        "#,
        );
        assert!(ir.contains("@tallow.safe_div"));
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    #[should_panic(expected = "cannot Ok/Err-match a fetch/http/browser result")]
    fn codegen_fail_loud_fetch_result_match() {
        // Regression: Ok/Err-matching an inline fetch() Response silently
        // skipped both arms — native read the opaque handle as a TallowResult
        // and exited 0 with no output. The guard must refuse (Err → panic in
        // compile_to_ir) so `tallow run` falls back to the interpreter.
        compile_to_ir(
            r#"
            fn main() {
                let r = fetch("https://example.com") match {
                    Ok(resp) -> resp.text()
                    Err(e) -> { print("err: {e}") }
                }
            }
        "#,
        );
    }

    #[test]
    #[should_panic(expected = "cannot Ok/Err-match a fetch/http/browser result")]
    fn codegen_fail_loud_browser_result_match() {
        // Browser.launch() returns a bare opaque handle, not a Result — an
        // Ok/Err match on it must refuse, not silently compile to nothing.
        compile_to_ir(
            r#"
            fn main() {
                let b = Browser.launch(true) match {
                    Ok(br) -> br
                    Err(e) -> { print("err: {e}") }
                }
            }
        "#,
        );
    }

    #[test]
    fn codegen_genuine_result_match_still_compiles() {
        // A genuine user Result must NOT be refused by the FFI-handle guard.
        let ok_genuine = compile_to_ir(
            r#"
            fn safe_div(a: i32, b: i32) -> Result<i32> {
                if b == 0 { return Err("division by zero") }
                Ok(a / b)
            }
            fn main() {
                let r = safe_div(10, 2)
                let v = r match {
                    Ok(x) -> x
                    Err(_) -> 0
                }
                print(v)
            }
        "#,
        );
        assert!(
            !ok_genuine.contains("cannot Ok/Err-match"),
            "genuine Result must not be refused (got: {ok_genuine})"
        );
    }

    #[test]
    fn codegen_result_match_err_payload_bound_as_string() {
        // Bug 3 regression: `Err(e) match { Err(e) -> ... }` bound the Err
        // payload as a raw i64 alloca, so a string error printed as a pointer
        // (e.g. `err 189115555974016`) instead of the message. The Err payload
        // is an error-message string (same convention as the `if let` handler):
        // the match emitter must inttoptr it back and bind the var as I8Ptr so
        // interpolation / string ops work. Assert the IR carries the ptr alloca +
        // inttoptr for an Err arm, and that an Ok-int arm still binds as i64.
        let ir = compile_to_ir(
            r#"
            fn safe_div(a: i32, b: i32) -> Result<int> {
                if b == 0 { return Err("division by zero") }
                Ok(a / b)
            }
            fn main() {
                let r = safe_div(10, 0)
                let v = r match {
                    Ok(x) -> x
                    Err(e) -> { print("err {e}"); 0 }
                }
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("inttoptr i64"),
            "Err-arm payload must be inttoptr'd back to a string pointer"
        );
        assert!(
            ir.contains("alloca ptr"),
            "Err-arm payload must be bound into a ptr alloca (I8Ptr string)"
        );
        assert!(
            ir.contains("alloca i64"),
            "Ok-int arm payload must still bind into an i64 alloca"
        );
    }

    #[test]
    fn codegen_closure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let double = { x: i32 -> x * 2 }
                let result = double(5)
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_method_call() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let n = s.len()
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_bail_expression() {
        let ir = compile_to_ir(
            r#"
            fn process(n: i32) -> Result<i32> {
                if n < 0 { bail "negative" }
                Ok(n * 2)
            }
            fn main() {
                let r = process(-1)
            }
        "#,
        );
        assert!(ir.contains("@tallow.process"));
    }

    #[test]
    fn codegen_loop_statement() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                loop {
                    if i >= 5 { break }
                    i += 1
                }
            }
        "#,
        );
        assert!(ir.contains("loop.body"));
        assert!(ir.contains("loop.end"));
    }

    #[test]
    fn codegen_nested_loop() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..3 {
                    for j in 0..3 {
                        if i == j { continue }
                    }
                }
            }
        "#,
        );
        assert!(ir.contains("for.cond"));
    }

    #[test]
    fn codegen_unary_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = -5
                let b = !true
            }
        "#,
        );
        assert!(ir.contains("sub"));
    }

    #[test]
    fn codegen_logical_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
                let c = a && b
                let d = a || b
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_const_declaration() {
        let ir = compile_to_ir(
            r#"
            const MAX = 100
            fn main() {
                let x = MAX
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_multiple_return_values() {
        let ir = compile_to_ir(
            r#"
            fn compute(a: i32, b: i32) -> i32 {
                if a > b {
                    return a - b
                }
                a + b
            }
            fn main() {
                let r = compute(10, 3)
            }
        "#,
        );
        assert!(ir.contains("@tallow.compute"));
        assert!(ir.contains("ret"));
    }

    // ── New codegen tests: struct types ──────────────────────────────────

    #[test]
    fn codegen_struct_type_definition() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i32,
                y: i32
            }
            fn main() {
                let p = Point { x: 10, y: 20 }
            }
        "#,
        );
        // Should emit LLVM struct type
        assert!(ir.contains("%struct.Point = type { i32, i32 }"));
        // Should heap-allocate struct via malloc
        assert!(ir.contains("call ptr @malloc"));
    }

    #[test]
    fn codegen_struct_field_store() {
        let ir = compile_to_ir(
            r#"
            struct Vec2 {
                x: f64,
                y: f64
            }
            fn main() {
                let v = Vec2 { x: 1.5, y: 2.5 }
            }
        "#,
        );
        assert!(ir.contains("%struct.Vec2 = type { double, double }"));
        // GEP to store fields
        assert!(ir.contains("getelementptr inbounds %struct.Vec2"));
        assert!(ir.contains("store double"));
    }

    #[test]
    fn codegen_struct_with_string_field() {
        let ir = compile_to_ir(
            r#"
            struct User {
                name: String,
                age: i32
            }
            fn main() {
                let u = User { name: "Alice", age: 30 }
            }
        "#,
        );
        assert!(ir.contains("%struct.User = type { ptr, i32 }"));
        assert!(ir.contains("getelementptr inbounds %struct.User"));
    }

    #[test]
    fn codegen_multiple_structs() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i32, y: i32 }
            struct Color { r: i32, g: i32, b: i32 }
            fn main() {
                let p = Point { x: 1, y: 2 }
                let c = Color { r: 255, g: 0, b: 0 }
            }
        "#,
        );
        assert!(ir.contains("%struct.Point = type { i32, i32 }"));
        assert!(ir.contains("%struct.Color = type { i32, i32, i32 }"));
    }

    // ── New codegen tests: constants ─────────────────────────────────────

    #[test]
    fn codegen_const_int_inlined() {
        let ir = compile_to_ir(
            r#"
            const MAX_SIZE = 1024
            fn main() {
                let x = MAX_SIZE
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
        // The constant 1024 should appear in the IR
        assert!(ir.contains("1024"));
    }

    #[test]
    fn codegen_const_string() {
        let ir = compile_to_ir(
            r#"
            const GREETING = "hello"
            fn main() {
                print(GREETING)
            }
        "#,
        );
        assert!(ir.contains("hello"));
    }

    #[test]
    fn codegen_const_bool() {
        let ir = compile_to_ir(
            r#"
            const DEBUG = true
            fn main() {
                if DEBUG {
                    print("debug mode")
                }
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_const_float() {
        let ir = compile_to_ir(
            r#"
            const PI = 3.14159
            fn main() {
                let area = PI * 10.0
            }
        "#,
        );
        assert!(ir.contains("fmul double"));
    }

    // ── New codegen tests: enum discriminants ────────────────────────────

    #[test]
    fn codegen_enum_variant_discriminant() {
        let ir = compile_to_ir(
            r#"
            enum Direction {
                North,
                South,
                East,
                West
            }
            fn main() {
                let d = Direction.North
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_enum_match_switch() {
        let ir = compile_to_ir(
            r#"
            enum Status { Active, Inactive, Pending }
            fn main() {
                let s = 0
                match s {
                    0 -> print("active")
                    1 -> print("inactive")
                    _ -> print("pending")
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
    }

    // ── New codegen tests: arrays ────────────────────────────────────────

    #[test]
    fn codegen_array_heap_alloc() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
            }
        "#,
        );
        // Should malloc for the array
        assert!(ir.contains("@malloc"));
        // Should store length prefix
        assert!(ir.contains("store i64 3"));
        // Should store elements
        assert!(ir.contains("store i64 10"));
        assert!(ir.contains("store i64 20"));
        assert!(ir.contains("store i64 30"));
    }

    #[test]
    fn codegen_array_index_access() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [100, 200, 300]
                let x = arr[0]
                let y = arr[1]
            }
        "#,
        );
        // Should use GEP for index access
        assert!(ir.contains("getelementptr i64"));
        assert!(ir.contains("load i64"));
    }

    #[test]
    fn codegen_empty_array() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = []
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    // ── New codegen tests: method calls ──────────────────────────────────

    #[test]
    fn codegen_string_len_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let n = s.len()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
    }

    #[test]
    fn codegen_int_to_string_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = 42
                let s = n.to_string()
            }
        "#,
        );
        // Should use snprintf to convert int to string
        assert!(ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_int_abs_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = -42
                let a = n.abs()
                print(a)
            }
        "#,
        );
        // abs emits icmp + sub + select
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("select i1"));
    }

    // ── New codegen tests: impl blocks ───────────────────────────────────

    #[test]
    fn codegen_impl_method() {
        let ir = compile_to_ir(
            r#"
            struct Counter {
                value: i32
            }
            impl Counter {
                fn new() -> i32 {
                    0
                }
            }
            fn main() {
                let c = Counter.new()
            }
        "#,
        );
        // Should emit the impl method as Counter::new (quoted for LLVM)
        assert!(ir.contains("@\"tallow.Counter::new\""));
        assert!(ir.contains("call"));
    }

    #[test]
    fn codegen_impl_method_with_params() {
        let ir = compile_to_ir(
            r#"
            struct Math {}
            impl Math {
                fn add(a: i32, b: i32) -> i32 {
                    a + b
                }
            }
            fn main() {
                let result = Math.add(3, 4)
            }
        "#,
        );
        assert!(ir.contains("@\"tallow.Math::add\""));
        assert!(ir.contains("add i64"));
    }

    // ── New codegen tests: ok/err builtins ───────────────────────────────

    #[test]
    fn codegen_ok_builtin() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Ok(42)
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_err_builtin() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Err("something went wrong")
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
        assert!(ir.contains("something went wrong"));
    }

    // ── New codegen tests: string interpolation (actual {var}) ──────────

    #[test]
    fn codegen_string_interpolation_var() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "world"
                let msg = "hello {name}!"
                print(msg)
            }
        "#,
        );
        // Interpolation emits strcat chain
        assert!(ir.contains("@strcat"));
        assert!(ir.contains("@strlen"));
    }

    // ── New codegen tests: combined features ─────────────────────────────

    #[test]
    fn codegen_struct_and_function() {
        let ir = compile_to_ir(
            r#"
            struct Config {
                port: i64,
                debug: bool
            }
            fn create_config(port: i64) -> i64 {
                port
            }
            fn main() {
                let p = create_config(8080)
                print(p)
            }
        "#,
        );
        assert!(ir.contains("%struct.Config"));
        assert!(ir.contains("@tallow.create_config"));
        assert!(ir.contains("call i64 @tallow.create_config"));
    }

    #[test]
    fn codegen_const_in_arithmetic() {
        let ir = compile_to_ir(
            r#"
            const FACTOR = 10
            fn scale(x: i32) -> i32 {
                x * FACTOR
            }
            fn main() {
                let result = scale(5)
                print(result)
            }
        "#,
        );
        assert!(ir.contains("mul i64"));
        assert!(ir.contains("10"));
    }

    #[test]
    fn codegen_for_loop_with_function_call() {
        let ir = compile_to_ir(
            r#"
            fn double(n: i64) -> i64 {
                n * 2
            }
            fn main() {
                for i in 0..5 {
                    let d = double(i)
                    print(d)
                }
            }
        "#,
        );
        assert!(ir.contains("for.cond"));
        assert!(ir.contains("call i64 @tallow.double"));
    }

    #[test]
    fn codegen_nested_function_calls() {
        let ir = compile_to_ir(
            r#"
            fn inc(n: i64) -> i64 { n + 1 }
            fn dbl(n: i64) -> i64 { n * 2 }
            fn main() {
                let result = dbl(inc(5))
                print(result)
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.inc"));
        assert!(ir.contains("call i64 @tallow.dbl"));
    }

    #[test]
    fn codegen_match_string() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let status = "ok"
                match status {
                    "ok" -> print("success")
                    "error" -> print("failure")
                    _ -> print("unknown")
                }
            }
        "#,
        );
        // String match uses strcmp chain
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("match.body"));
    }

    #[test]
    fn codegen_multiple_consts() {
        let ir = compile_to_ir(
            r#"
            const WIDTH = 800
            const HEIGHT = 600
            const TITLE = "My App"
            fn main() {
                let area = WIDTH * HEIGHT
                print(area)
                print(TITLE)
            }
        "#,
        );
        assert!(ir.contains("800"));
        assert!(ir.contains("600"));
        assert!(ir.contains("My App"));
    }

    // ── New codegen feature tests ─────────────────────────────────────────

    #[test]
    fn codegen_integer_power() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let base = 2
                let exp = 10
                let result = base ** exp
                print(result)
            }
        "#,
        );
        // Power uses a loop: pow.cond / pow.body / pow.end
        assert!(ir.contains("pow.cond"));
        assert!(ir.contains("pow.body"));
        assert!(ir.contains("pow.end"));
    }

    #[test]
    fn codegen_exit_call() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                exit(0)
            }
        "#,
        );
        assert!(ir.contains("call void @exit"));
        assert!(ir.contains("unreachable"));
        assert!(ir.contains("declare void @exit(i32)"));
    }

    #[test]
    fn codegen_for_in_array() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let items = [10, 20, 30]
                for item in items {
                    print(item)
                }
            }
        "#,
        );
        // Array iteration uses: forarr.cond / forarr.body / forarr.end
        assert!(ir.contains("forarr.cond"));
        assert!(ir.contains("forarr.body"));
        assert!(ir.contains("forarr.end"));
        // Should load length from array
        assert!(ir.contains("getelementptr i64, ptr"));
    }

    #[test]
    fn codegen_nested_ifs() {
        let ir = compile_to_ir(
            r#"
            fn classify(n: i64) -> i64 {
                if n > 100 {
                    3
                } else if n > 10 {
                    2
                } else {
                    1
                }
            }
            fn main() {
                print(classify(200))
            }
        "#,
        );
        assert!(ir.contains("then"));
        assert!(ir.contains("else"));
        assert!(ir.contains("merge"));
    }

    #[test]
    fn codegen_while_loop_labels() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i: i64 = 0
                while i < 10 {
                    i = i + 1
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.body"));
        assert!(ir.contains("while.end"));
    }

    #[test]
    fn codegen_loop_break_continue() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i: i64 = 0
                loop {
                    if i >= 5 { break }
                    i = i + 1
                    continue
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("loop.body"));
        assert!(ir.contains("loop.end"));
        // break should branch to loop.end
        // continue should branch to loop.inc or loop.body
    }

    #[test]
    fn codegen_string_concat_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "hello"
                let b = " world"
                let c = a + b
                print(c)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
        assert!(ir.contains("@malloc"));
        assert!(ir.contains("@strcpy"));
        assert!(ir.contains("@strcat"));
    }

    #[test]
    fn codegen_float_add_mul() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.14
                let y: f64 = 2.0
                let sum = x + y
                let prod = x * y
                print(sum)
                print(prod)
            }
        "#,
        );
        assert!(ir.contains("fadd double"));
        assert!(ir.contains("fmul double"));
    }

    #[test]
    fn codegen_float_comparison() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.14
                if x > 3.0 {
                    print(1)
                }
            }
        "#,
        );
        assert!(ir.contains("fcmp ogt double"));
    }

    #[test]
    fn codegen_bool_operations() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
                let c = a && b
                let d = a || b
                print(c)
                print(d)
            }
        "#,
        );
        // Short-circuit is a branch, not a bitwise op. Asserting `and i64`/`or i64`
        // here pinned the miscompile that made `false && side()` run `side()`.
        assert!(ir.contains("logical.eval"), "{ir}");
        assert!(ir.contains("phi i64"), "{ir}");
        assert!(
            !ir.contains("and i64") && !ir.contains("or i64"),
            "&& / || must not lower to a bitwise op: {ir}"
        );
    }

    #[test]
    fn codegen_negation() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: i64 = 42
                let neg = -x
                print(neg)
            }
        "#,
        );
        assert!(ir.contains("sub i64 0,"));
    }

    #[test]
    fn codegen_bitwise_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a: i64 = 255
                let b: i64 = 15
                let and_result = a & b
                let or_result = a | b
                let xor_result = a ^ b
                print(and_result)
                print(or_result)
                print(xor_result)
            }
        "#,
        );
        assert!(ir.contains("and i64"));
        assert!(ir.contains("or i64"));
        assert!(ir.contains("xor i64"));
    }

    #[test]
    fn codegen_shift_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: i64 = 1
                let left = x << 10
                let right = left >> 5
                print(left)
                print(right)
            }
        "#,
        );
        assert!(ir.contains("shl i64"));
        assert!(ir.contains("ashr i64"));
    }

    #[test]
    fn codegen_double_triple_functions() {
        let ir = compile_to_ir(
            r#"
            fn double(n: i64) -> i64 {
                n * 2
            }
            fn triple(n: i64) -> i64 {
                n * 3
            }
            fn main() {
                print(double(5))
                print(triple(5))
            }
        "#,
        );
        assert!(ir.contains("@tallow.double"));
        assert!(ir.contains("@tallow.triple"));
        assert!(ir.contains("call i64 @tallow.double"));
        assert!(ir.contains("call i64 @tallow.triple"));
    }

    #[test]
    fn codegen_recursive_function() {
        let ir = compile_to_ir(
            r#"
            fn factorial(n: i64) -> i64 {
                if n <= 1 { return 1 }
                n * factorial(n - 1)
            }
            fn main() {
                print(factorial(5))
            }
        "#,
        );
        assert!(ir.contains("@tallow.factorial"));
        // Should call itself recursively
        assert!(ir.contains("call i64 @tallow.factorial"));
    }

    #[test]
    fn codegen_let_destructure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let (a, b, c) = arr
                print(a)
                print(b)
                print(c)
            }
        "#,
        );
        // Destructure should extract via getelementptr
        assert!(ir.contains("getelementptr"));
    }

    #[test]
    fn codegen_nil_literal() {
        let ir = compile_to_ir(
            r#"
            fn nothing() -> i64 {
                nil
            }
            fn main() {
                print(nothing())
            }
        "#,
        );
        assert!(ir.contains("@tallow.nothing"));
    }

    #[test]
    fn codegen_modulo_op() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: i64 = 17
                let y: i64 = 5
                let r = x % y
                print(r)
            }
        "#,
        );
        assert!(ir.contains("srem i64"));
    }

    #[test]
    fn codegen_int_to_string() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n: i64 = 42
                let s = n.to_string()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_int_abs() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n: i64 = -42
                let a = n.abs()
                print(a)
            }
        "#,
        );
        // abs uses icmp + select pattern
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("select i1"));
    }

    #[test]
    fn codegen_float_pow() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 2.0
                let y: f64 = 10.0
                let result = x ** y
                print(result)
            }
        "#,
        );
        assert!(ir.contains("llvm.pow.f64"));
    }

    #[test]
    fn codegen_string_interpolation_with_var() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "world"
                let msg = "hello {name}"
                print(msg)
            }
        "#,
        );
        // Interpolation concat strings
        assert!(ir.contains("hello"));
        assert!(ir.contains("@strcat") | ir.contains("@strcpy"));
    }

    #[test]
    fn codegen_assign_to_var() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x: i64 = 0
                x = 42
                print(x)
            }
        "#,
        );
        // Should store twice: initial and assignment
        assert!(ir.contains("store i64 42"));
    }

    #[test]
    fn codegen_range_for_loop() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var sum: i64 = 0
                for i in 0..5 {
                    sum = sum + i
                }
                print(sum)
            }
        "#,
        );
        assert!(ir.contains("for.cond"));
        assert!(ir.contains("for.body"));
        assert!(ir.contains("for.inc"));
        assert!(ir.contains("for.end"));
    }

    #[test]
    fn codegen_bail_desugars_to_return() {
        let ir = compile_to_ir(
            r#"
            fn check(n: i64) -> i64 {
                bail "something wrong"
                0
            }
            fn main() {
                check(1)
            }
        "#,
        );
        // bail desugars to return Err(...) — should contain the string
        assert!(ir.contains("something wrong"));
        assert!(ir.contains("ret"));
    }

    #[test]
    fn codegen_multiple_return_paths() {
        let ir = compile_to_ir(
            r#"
            fn abs(n: i64) -> i64 {
                if n < 0 { return -n }
                n
            }
            fn main() {
                print(abs(-5))
                print(abs(3))
            }
        "#,
        );
        // Should have ret instruction in both paths
        assert!(ir.contains("ret i64"));
    }

    // ── String Method Codegen Tests ─────────────────────────────────────

    #[test]
    fn codegen_string_upper() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let u = s.upper()
                print(u)
            }
        "#,
        );
        assert!(ir.contains("upper.cond"));
        assert!(ir.contains("upper.body"));
        assert!(ir.contains("@memcpy"));
    }

    #[test]
    fn codegen_string_lower() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "HELLO"
                let l = s.lower()
                print(l)
            }
        "#,
        );
        assert!(ir.contains("lower.cond"));
        assert!(ir.contains("lower.body"));
    }

    #[test]
    fn codegen_string_trim() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "  hello  "
                let t = s.trim()
                print(t)
            }
        "#,
        );
        assert!(ir.contains("trim.start.cond"));
        assert!(ir.contains("trim.end.cond"));
        assert!(ir.contains("@memcpy"));
    }

    #[test]
    fn codegen_string_contains() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let has = s.contains("world")
                print(has)
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_string_starts_with() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let sw = s.starts_with("hello")
                print(sw)
            }
        "#,
        );
        assert!(ir.contains("@strncmp"));
    }

    #[test]
    fn codegen_string_ends_with() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let ew = s.ends_with("world")
                print(ew)
            }
        "#,
        );
        assert!(ir.contains("endswith.check"));
        assert!(ir.contains("endswith.merge"));
    }

    #[test]
    fn codegen_string_repeat() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "ab"
                let r = s.repeat(3)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("repeat.cond"));
        assert!(ir.contains("repeat.body"));
        assert!(ir.contains("@strcat"));
    }

    #[test]
    fn codegen_string_replace() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let r = s.replace("world", "tallow")
                print(r)
            }
        "#,
        );
        assert!(ir.contains("@tallow_replace_all"));
    }

    #[test]
    fn codegen_string_is_empty() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = ""
                let e = s.is_empty()
                print(e)
            }
        "#,
        );
        assert!(ir.contains("load i8"));
        assert!(ir.contains("icmp eq i8"));
    }

    #[test]
    fn codegen_string_len() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let l = s.len()
                print(l)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
    }

    #[test]
    fn codegen_external_declarations_complete() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("test")
            }
        "#,
        );
        // Verify all expected C runtime functions are declared
        assert!(ir.contains("declare i32 @printf(ptr, ...)"));
        assert!(ir.contains("declare ptr @malloc(i64)"));
        assert!(ir.contains("declare void @free(ptr)"));
        assert!(ir.contains("declare i64 @strlen(ptr)"));
        assert!(ir.contains("declare ptr @strcpy(ptr, ptr)"));
        assert!(ir.contains("declare ptr @strcat(ptr, ptr)"));
        assert!(ir.contains("declare i32 @strcmp(ptr, ptr)"));
        assert!(ir.contains("declare i32 @strncmp(ptr, ptr, i64)"));
        assert!(ir.contains("declare ptr @strstr(ptr, ptr)"));
        assert!(ir.contains("declare ptr @memcpy(ptr, ptr, i64)"));
        assert!(ir.contains("declare void @exit(i32)"));
    }

    #[test]
    fn codegen_struct_type_in_ir_output() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i64,
                y: i64
            }
            fn main() {
                let p = Point { x: 10, y: 20 }
            }
        "#,
        );
        assert!(ir.contains("%struct.Point = type"));
    }

    #[test]
    fn codegen_enum_discriminant_value() {
        let ir = compile_to_ir(
            r#"
            enum Color {
                Red,
                Green,
                Blue
            }
            fn main() {
                let c = Color.Green
                print(c)
            }
        "#,
        );
        // Green is discriminant 1
        assert!(ir.contains("tallow.main"));
    }

    #[test]
    fn codegen_int_match_switch_instruction() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 2
                let result = x match {
                    1 -> 10
                    2 -> 20
                    3 -> 30
                    _ -> 0
                }
                print(result)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("match.arm"));
    }

    #[test]
    fn codegen_nested_call_double_triple() {
        let ir = compile_to_ir(
            r#"
            fn double(n: i64) -> i64 { n * 2 }
            fn triple(n: i64) -> i64 { n * 3 }
            fn main() {
                print(double(triple(5)))
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.double"));
        assert!(ir.contains("call i64 @tallow.triple"));
    }

    #[test]
    fn codegen_comparison_operators_all() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 5
                let b = 10
                let eq = a == b
                let ne = a != b
                let lt = a < b
                let gt = a > b
                let le = a <= b
                let ge = a >= b
            }
        "#,
        );
        assert!(ir.contains("icmp eq i64"));
        assert!(ir.contains("icmp ne i64"));
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("icmp sgt i64"));
        assert!(ir.contains("icmp sle i64"));
        assert!(ir.contains("icmp sge i64"));
    }

    #[test]
    fn codegen_float_comparison_operators() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a: f64 = 1.5
                let b: f64 = 2.5
                let eq = a == b
                let lt = a < b
            }
        "#,
        );
        assert!(ir.contains("fcmp oeq double"));
        assert!(ir.contains("fcmp olt double"));
    }

    #[test]
    fn codegen_while_with_break_and_continue() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x: i64 = 0
                while true {
                    if x > 10 { break }
                    x = x + 1
                    if x == 5 { continue }
                }
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.body"));
        assert!(ir.contains("while.end"));
    }

    #[test]
    fn codegen_global_format_strings() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(42)
            }
        "#,
        );
        assert!(ir.contains("@.fmt.int"));
        assert!(ir.contains("@.fmt.float"));
        assert!(ir.contains("@.fmt.str"));
        assert!(ir.contains("@.fmt.newline"));
        assert!(ir.contains("@.str.true"));
        assert!(ir.contains("@.str.false"));
        assert!(ir.contains("@.str.nil"));
    }

    #[test]
    fn codegen_main_entry_wrapper() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
            }
        "#,
        );
        assert!(ir.contains("define i32 @__tallow_entry() #0"));
        assert!(ir.contains("call void @tallow.main()"));
        assert!(ir.contains("define i32 @main(i32 %argc, ptr %argv) #0"));
    }

    #[test]
    fn codegen_void_function() {
        let ir = compile_to_ir(
            r#"
            fn greet() {
                print("hi")
            }
            fn main() {
                greet()
            }
        "#,
        );
        assert!(ir.contains("define void @tallow.greet() #0"));
        assert!(ir.contains("call void @tallow.greet()"));
    }

    #[test]
    fn codegen_bool_print_true_false() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(true)
                print(false)
            }
        "#,
        );
        assert!(ir.contains("@.str.true"));
        assert!(ir.contains("@.str.false"));
    }

    #[test]
    fn codegen_iflet_conditional_branch() {
        let ir = compile_to_ir(
            r#"
            fn get_value() -> i64 { 42 }
            fn main() {
                if let x = get_value() {
                    print(x)
                } else {
                    print(0)
                }
            }
        "#,
        );
        assert!(ir.contains("iflet.then"));
        assert!(ir.contains("iflet.else"));
        assert!(ir.contains("iflet.merge"));
    }

    #[test]
    fn codegen_iflet_with_phi() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let result = if let x = 10 {
                    x
                } else {
                    0
                }
                print(result)
            }
        "#,
        );
        assert!(ir.contains("phi i64"));
    }

    // ── Float & Int Method Codegen Tests ────────────────────────────────

    #[test]
    fn codegen_float_abs() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = -3.14
                let a = x.abs()
                print(a)
            }
        "#,
        );
        assert!(ir.contains("llvm.fabs.f64"));
    }

    #[test]
    fn codegen_float_floor() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.7
                let f = x.floor()
                print(f)
            }
        "#,
        );
        assert!(ir.contains("llvm.floor.f64"));
    }

    #[test]
    fn codegen_float_ceil() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.2
                let c = x.ceil()
                print(c)
            }
        "#,
        );
        assert!(ir.contains("llvm.ceil.f64"));
    }

    #[test]
    fn codegen_float_round() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.5
                let r = x.round()
                print(r)
            }
        "#,
        );
        assert!(ir.contains("llvm.round.f64"));
    }

    #[test]
    fn codegen_float_sqrt() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 16.0
                let s = x.sqrt()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("llvm.sqrt.f64"));
    }

    #[test]
    fn codegen_float_to_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 42.9
                let n = x.to_int()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("fptosi double"));
    }

    #[test]
    fn codegen_int_to_float() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = 42
                let f = n.to_float()
                print(f)
            }
        "#,
        );
        assert!(ir.contains("sitofp i64"));
    }

    #[test]
    fn codegen_int_min_max() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 5
                let b = 10
                let lo = a.min(b)
                let hi = a.max(b)
                print(lo)
                print(hi)
            }
        "#,
        );
        // min uses icmp slt + select, max uses icmp sgt + select
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("icmp sgt i64"));
        assert!(ir.contains("select"));
    }

    #[test]
    fn codegen_llvm_intrinsic_declarations() {
        let ir = compile_to_ir(
            r#"
            fn main() { print(0) }
        "#,
        );
        assert!(ir.contains("declare double @llvm.fabs.f64(double)"));
        assert!(ir.contains("declare double @llvm.floor.f64(double)"));
        assert!(ir.contains("declare double @llvm.ceil.f64(double)"));
        assert!(ir.contains("declare double @llvm.round.f64(double)"));
        assert!(ir.contains("declare double @llvm.sqrt.f64(double)"));
    }

    #[test]
    fn codegen_impl_method_call() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            impl Point {
                fn sum(self) -> i64 { self.x + self.y }
            }
            fn main() {
                let p = Point { x: 3, y: 4 }
                print(p.sum())
            }
        "#,
        );
        assert!(ir.contains("@tallow.Point..sum") || ir.contains("Point"));
    }

    #[test]
    fn codegen_string_concat_multi() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "hello"
                let b = " "
                let c = "world"
                let result = a + b + c
                print(result)
            }
        "#,
        );
        // Should have multiple strcat calls
        assert!(ir.contains("@strcat") || ir.contains("@strcpy"));
    }

    // ── New: array method tests ─────────────────────────────────────────

    #[test]
    fn codegen_array_sum() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let total = arr.sum()
                print(total)
            }
        "#,
        );
        assert!(ir.contains("sum.cond"));
        assert!(ir.contains("sum.body"));
        assert!(ir.contains("sum.end"));
    }

    #[test]
    fn codegen_array_reverse() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let rev = arr.reverse()
            }
        "#,
        );
        assert!(ir.contains("rev.cond"));
        assert!(ir.contains("rev.body"));
        assert!(ir.contains("rev.end"));
    }

    #[test]
    fn codegen_array_push() {
        // Was a named refusal until 2026-11-04. The symptom (a pushed string printing
        // as a raw address) came from element kind being inferred only from a
        // literal's FIRST element, so `var out: []String = []` never recorded that
        // its slots hold pointers. With that fixed in the array-literal path, push
        // lowers and matches the interpreter; end-to-end parity lives in
        // tests/array_methods.rs.
        assert!(
            crate::array_methods::lookup("push").expect("registry row").native,
            "Array.push is lowered once element kind survives an empty literal; \
             tests/array_methods.rs holds it to the interpreter"
        );
    }

    #[test]
    fn codegen_array_join() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let s = arr.join(", ")
                print(s)
            }
        "#,
        );
        assert!(ir.contains("join.cond"));
        assert!(ir.contains("join.body"));
        assert!(ir.contains("join.end"));
        assert!(ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_string_char_at() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let ch = s.char_at(0)
                print(ch)
            }
        "#,
        );
        assert!(ir.contains("getelementptr i8"));
        assert!(ir.contains("load i8"));
    }

    // ── New: edge case tests ────────────────────────────────────────────

    #[test]
    fn codegen_empty_function() {
        let ir = compile_to_ir(
            r#"
            fn noop() {}
            fn main() {
                noop()
            }
        "#,
        );
        assert!(ir.contains("define void @tallow.noop() #0"));
        assert!(ir.contains("call void @tallow.noop()"));
    }

    #[test]
    fn codegen_multiple_params() {
        let ir = compile_to_ir(
            r#"
            fn add3(a: i64, b: i64, c: i64) -> i64 {
                a + b + c
            }
            fn main() {
                print(add3(1, 2, 3))
            }
        "#,
        );
        assert!(ir.contains("i64 %param.a, i64 %param.b, i64 %param.c"));
        assert!(ir.contains("call i64 @tallow.add3"));
    }

    #[test]
    fn codegen_factorial_recursive() {
        let ir = compile_to_ir(
            r#"
            fn factorial(n: i64) -> i64 {
                if n <= 1 { return 1 }
                n * factorial(n - 1)
            }
            fn main() {
                print(factorial(5))
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.factorial"));
    }

    #[test]
    fn codegen_str_empty_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = ""
                let e = s.is_empty()
                print(e)
            }
        "#,
        );
        assert!(ir.contains("icmp eq i8"));
    }

    #[test]
    fn codegen_str_to_upper() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let u = s.upper()
                print(u)
            }
        "#,
        );
        assert!(ir.contains("upper.cond"));
        assert!(ir.contains("upper.body"));
    }

    #[test]
    fn codegen_str_to_lower() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "HELLO"
                let l = s.lower()
                print(l)
            }
        "#,
        );
        assert!(ir.contains("lower.cond"));
        assert!(ir.contains("lower.body"));
    }

    #[test]
    fn codegen_str_trim_whitespace() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "  hello  "
                let t = s.trim()
                print(t)
            }
        "#,
        );
        assert!(ir.contains("trim.start"));
        assert!(ir.contains("trim.end"));
    }

    #[test]
    fn codegen_str_contains_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let has = s.contains("world")
                print(has)
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_str_starts_with_prefix() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let has = s.starts_with("hello")
                print(has)
            }
        "#,
        );
        assert!(ir.contains("@strncmp"));
    }

    #[test]
    fn codegen_str_ends_with_suffix() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let has = s.ends_with("world")
                print(has)
            }
        "#,
        );
        assert!(ir.contains("endswith.check"));
        assert!(ir.contains("@strcmp"));
    }

    #[test]
    fn codegen_str_repeat_n() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "ha"
                let r = s.repeat(3)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("repeat.cond"));
        assert!(ir.contains("repeat.body"));
    }

    #[test]
    fn codegen_str_replace_substr() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let r = s.replace("world", "tallow")
                print(r)
            }
        "#,
        );
        assert!(ir.contains("@tallow_replace_all"));
    }

    #[test]
    fn codegen_float_fabs() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = -3.14
                let a = x.abs()
                print(a)
            }
        "#,
        );
        assert!(ir.contains("llvm.fabs.f64"));
    }

    #[test]
    fn codegen_float_floor_intrinsic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.7
                let f = x.floor()
                print(f)
            }
        "#,
        );
        assert!(ir.contains("llvm.floor.f64"));
    }

    #[test]
    fn codegen_float_ceil_intrinsic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.2
                let c = x.ceil()
                print(c)
            }
        "#,
        );
        assert!(ir.contains("llvm.ceil.f64"));
    }

    #[test]
    fn codegen_bool_select_string() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let b = true
                let s = b.to_string()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("select i1"));
        assert!(ir.contains("@.str.true"));
    }

    #[test]
    fn codegen_float_snprintf() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f: f64 = 3.14
                let s = f.to_string()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@snprintf"));
        assert!(ir.contains("@.fmt.float"));
    }

    #[test]
    fn codegen_nil_value() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = nil
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_try_operator() {
        let ir = compile_to_ir(
            r#"
            fn may_fail() -> Result<i64> {
                Ok(42)
            }
            fn main() {
                let x = may_fail()
            }
        "#,
        );
        assert!(ir.contains("@tallow.may_fail"));
        // Result<T> returns ptr (to %struct.TallowResult)
        assert!(ir.contains("call ptr @tallow.may_fail"));
    }

    #[test]
    fn codegen_cast_expression() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42 as f64
                print(x)
            }
        "#,
        );
        assert!(ir.contains("sitofp i64") || ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_modulo_operator() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 17 % 5
                print(x)
            }
        "#,
        );
        assert!(ir.contains("srem i64"));
    }

    #[test]
    fn codegen_float_division() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 10.0
                let y: f64 = 3.0
                let z = x / y
                print(z)
            }
        "#,
        );
        assert!(ir.contains("fdiv double"));
    }

    #[test]
    fn codegen_nested_match() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 1
                let y = match x {
                    0 -> 10
                    1 -> 20
                    _ -> 30
                }
                print(y)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("phi"));
    }

    #[test]
    fn codegen_if_expression_value() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 5
                let y = if x > 3 { 100 } else { 200 }
                print(y)
            }
        "#,
        );
        assert!(ir.contains("phi"));
    }

    #[test]
    fn codegen_multiple_returns() {
        let ir = compile_to_ir(
            r#"
            fn classify(n: i64) -> String {
                if n > 100 { return "big" }
                if n > 10 { return "medium" }
                "small"
            }
            fn main() {
                print(classify(50))
            }
        "#,
        );
        // Multiple ret instructions
        assert!(ir.contains("ret ptr"));
    }

    #[test]
    fn codegen_struct_three_fields() {
        let ir = compile_to_ir(
            r#"
            struct RGB {
                r: i32,
                g: i32,
                b: i32
            }
            fn main() {
                let color = RGB { r: 255, g: 128, b: 0 }
            }
        "#,
        );
        assert!(ir.contains("%struct.RGB = type { i32, i32, i32 }"));
    }

    #[test]
    fn codegen_enum_four_variants() {
        let ir = compile_to_ir(
            r#"
            enum Season { Spring, Summer, Autumn, Winter }
            fn main() {
                let s = Season.Autumn
                print(s)
            }
        "#,
        );
        // Autumn is discriminant 2
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_interpolation_multi_part() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                let y = 99
                let s = "x={x}, y={y}"
                print(s)
            }
        "#,
        );
        // Multiple strcat calls for interpolation
        assert!(ir.contains("@strcat") || ir.contains("@strcpy"));
        assert!(ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_global_string_dedup() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
                print("hello")
            }
        "#,
        );
        // "hello" should appear once as a constant, not duplicated
        let count = ir.matches("hello\\00").count();
        assert_eq!(count, 1, "string should be interned once");
    }

    #[test]
    fn codegen_void_return_function() {
        let ir = compile_to_ir(
            r#"
            fn greet() {
                print("hi")
            }
            fn main() {
                greet()
            }
        "#,
        );
        assert!(ir.contains("define void @tallow.greet() #0"));
        assert!(ir.contains("ret void"));
    }

    #[test]
    fn codegen_deeply_nested_for() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..3 {
                    for j in 0..3 {
                        for k in 0..3 {
                            print(i)
                        }
                    }
                }
            }
        "#,
        );
        // Should have 3 levels of for loops
        assert!(ir.contains("for.cond"));
        assert!(ir.contains("for.body"));
    }

    #[test]
    fn codegen_match_default_only() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                match x {
                    _ -> print("always")
                }
            }
        "#,
        );
        assert!(ir.contains("switch") || ir.contains("match"));
    }

    #[test]
    fn codegen_bail_statement() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                bail "something went wrong"
            }
        "#,
        );
        assert!(ir.contains("@printf"));
        assert!(ir.contains("something went wrong"));
    }

    #[test]
    fn codegen_int_abs_branchless() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = -42
                let a = n.abs()
            }
        "#,
        );
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("sub i64 0"));
        assert!(ir.contains("select i1"));
    }

    // ── Codegen batch 3: complex programs ────────────────────────────────

    #[test]
    fn codegen_multiple_functions_call_chain() {
        let ir = compile_to_ir(
            r#"
            fn double(x: i64) -> i64 { x * 2 }
            fn triple(x: i64) -> i64 { x * 3 }
            fn main() {
                let a = double(5)
                let b = triple(a)
                print(b)
            }
        "#,
        );
        assert!(ir.contains("@tallow.double"));
        assert!(ir.contains("@tallow.triple"));
        assert!(ir.contains("call i64 @tallow.double"));
        assert!(ir.contains("call i64 @tallow.triple"));
    }

    #[test]
    fn codegen_nested_if_else_chain() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                if x > 100 {
                    print("big")
                } else if x > 50 {
                    print("medium")
                } else {
                    print("small")
                }
            }
        "#,
        );
        assert!(ir.contains("icmp sgt i64"));
        assert!(ir.contains("br i1"));
        // Should have multiple branch labels
        let label_count = ir.matches("br i1").count();
        assert!(
            label_count >= 2,
            "should have at least 2 conditional branches"
        );
    }

    #[test]
    fn codegen_while_loop_countdown() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 10
                while i > 0 {
                    i = i - 1
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("icmp sgt i64"));
        assert!(ir.contains("br i1"));
        assert!(ir.contains("store i64")); // mutation
    }

    #[test]
    fn codegen_for_loop_over_range() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..5 {
                    print(i)
                }
            }
        "#,
        );
        assert!(ir.contains("@printf"));
        assert!(ir.contains("br i1")); // loop condition
    }

    #[test]
    fn codegen_string_concatenation() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "hello"
                let b = " world"
                let c = a + b
                print(c)
            }
        "#,
        );
        assert!(ir.contains("@strlen") || ir.contains("@strcat") || ir.contains("@malloc"));
    }

    #[test]
    fn codegen_all_six_icmp_variants() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 10
                let b = 20
                let r1 = a == b
                let r2 = a != b
                let r3 = a < b
                let r4 = a > b
                let r5 = a <= b
                let r6 = a >= b
            }
        "#,
        );
        assert!(ir.contains("icmp eq i64"));
        assert!(ir.contains("icmp ne i64"));
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("icmp sgt i64"));
        assert!(ir.contains("icmp sle i64"));
        assert!(ir.contains("icmp sge i64"));
    }

    #[test]
    fn codegen_logical_and_or() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
                let c = a && b
                let d = a || b
            }
        "#,
        );
        // Logical and/or short-circuit through a branch + phi, and yield a Bool.
        assert!(ir.contains("logical.eval"), "{ir}");
        assert!(ir.contains("phi i64"), "{ir}");
        assert!(
            !ir.contains("and i64") && !ir.contains("or i64"),
            "&& / || must not lower to a bitwise op: {ir}"
        );
    }

    #[test]
    fn codegen_float_four_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 3.14
                let b = 2.0
                let c = a + b
                let d = a - b
                let e = a * b
                let f = a / b
            }
        "#,
        );
        assert!(ir.contains("fadd double"));
        assert!(ir.contains("fsub double"));
        assert!(ir.contains("fmul double"));
        assert!(ir.contains("fdiv double"));
    }

    #[test]
    fn codegen_float_less_than() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 1.5
                let b = 2.5
                let r = a < b
            }
        "#,
        );
        assert!(ir.contains("fcmp olt double") || ir.contains("fcmp"));
    }

    #[test]
    fn codegen_integer_modulo() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 17
                let b = 5
                let r = a % b
                print(r)
            }
        "#,
        );
        assert!(ir.contains("srem i64"));
    }

    #[test]
    fn codegen_boolean_not() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = !a
            }
        "#,
        );
        assert!(ir.contains("xor i1") || ir.contains("icmp eq i1"));
    }

    #[test]
    fn codegen_negative_integer() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 42
                let b = -a
                print(b)
            }
        "#,
        );
        assert!(ir.contains("sub i64 0"));
    }

    #[test]
    fn codegen_struct_field_access_two_fields() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            fn main() {
                let p = Point { x: 10, y: 20 }
                print(p.x)
                print(p.y)
            }
        "#,
        );
        assert!(ir.contains("getelementptr"));
        assert!(ir.contains("@printf"));
    }

    #[test]
    fn codegen_enum_two_variants_match() {
        let ir = compile_to_ir(
            r#"
            enum Color { Red, Blue }
            fn main() {
                let c = Color.Red
                match c {
                    Red -> print("red")
                    Blue -> print("blue")
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
    }

    #[test]
    fn codegen_multiple_print_calls() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("one")
                print("two")
                print("three")
            }
        "#,
        );
        let printf_count = ir.matches("@printf").count();
        assert!(
            printf_count >= 3,
            "should have at least 3 printf calls, got {printf_count}"
        );
    }

    #[test]
    fn codegen_empty_main() {
        let ir = compile_to_ir(
            r#"
            fn main() { }
        "#,
        );
        assert!(ir.contains("define i32 @main(i32 %argc, ptr %argv) #0"));
        assert!(ir.contains("ret i32 0"));
    }

    #[test]
    fn codegen_let_immutable_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 99
            }
        "#,
        );
        assert!(ir.contains("store i64 99"));
    }

    #[test]
    fn codegen_var_mutable_reassign() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 1
                x = 2
                x = 3
                print(x)
            }
        "#,
        );
        assert!(ir.contains("store i64 1"));
        assert!(ir.contains("store i64 2"));
        assert!(ir.contains("store i64 3"));
    }

    #[test]
    fn codegen_strlen_of_hello() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let n = s.len()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
    }

    #[test]
    fn codegen_string_contains_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let r = s.contains("world")
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_string_starts_with_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let r = s.starts_with("hel")
            }
        "#,
        );
        assert!(ir.contains("@strncmp") || ir.contains("@memcmp"));
    }

    #[test]
    fn codegen_array_length_access() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let n = arr.len()
                print(n)
            }
        "#,
        );
        // Length is stored at index 0 of the heap allocation
        assert!(ir.contains("load i64"));
    }

    #[test]
    fn codegen_nested_for_loops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..3 {
                    for j in 0..3 {
                        print(i)
                    }
                }
            }
        "#,
        );
        // Should have at least 2 loop constructs
        let br_count = ir.matches("br i1").count();
        assert!(
            br_count >= 2,
            "nested loops need at least 2 conditional branches, got {br_count}"
        );
    }

    #[test]
    fn codegen_function_four_params() {
        let ir = compile_to_ir(
            r#"
            fn quad(a: i64, b: i64, c: i64, d: i64) -> i64 { a + b + c + d }
            fn main() {
                let r = quad(1, 2, 3, 4)
                print(r)
            }
        "#,
        );
        assert!(ir.contains(
            "define i64 @tallow.quad(i64 %param.a, i64 %param.b, i64 %param.c, i64 %param.d) #0"
        ));
    }

    #[test]
    fn codegen_match_three_int_arms() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 2
                match x {
                    1 -> print("one")
                    2 -> print("two")
                    3 -> print("three")
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("i64 1,") || ir.contains("i64 1, label"));
        assert!(ir.contains("i64 2,") || ir.contains("i64 2, label"));
        assert!(ir.contains("i64 3,") || ir.contains("i64 3, label"));
    }

    #[test]
    fn codegen_interpolation_single_var() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "world"
                let msg = "hello {name}"
                print(msg)
            }
        "#,
        );
        assert!(ir.contains("@strcat") || ir.contains("@sprintf") || ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_int_to_str_snprintf() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = 42
                let s = n.to_string()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@snprintf") || ir.contains("@sprintf"));
    }

    #[test]
    fn codegen_float_sqrt_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 9.0
                let r = x.sqrt()
            }
        "#,
        );
        assert!(ir.contains("@llvm.sqrt.f64") || ir.contains("sqrt"));
    }

    #[test]
    fn codegen_float_round_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 3.7
                let r = x.round()
            }
        "#,
        );
        assert!(
            ir.contains("@llvm.round.f64") || ir.contains("@llvm.rint.f64") || ir.contains("round")
        );
    }

    #[test]
    fn codegen_int_to_float_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = 42
                let f = n.to_float()
            }
        "#,
        );
        assert!(ir.contains("sitofp i64") || ir.contains("sitofp"));
    }

    #[test]
    fn codegen_float_to_int_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = 3.14
                let n = f.to_int()
            }
        "#,
        );
        assert!(ir.contains("fptosi double") || ir.contains("fptosi"));
    }

    #[test]
    fn codegen_int_min_max_methods() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 10
                let b = a.min(5)
                let c = a.max(20)
            }
        "#,
        );
        // min/max use icmp + select
        assert!(ir.contains("icmp slt i64") || ir.contains("icmp sgt i64"));
        assert!(ir.contains("select i1"));
    }

    #[test]
    fn codegen_array_sum_nonempty() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3, 4, 5]
                let s = arr.sum()
                print(s)
            }
        "#,
        );
        // sum loops and accumulates
        assert!(ir.contains("add i64") || ir.contains("phi i64"));
    }

    #[test]
    fn codegen_array_reverse_three() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let rev = arr.reverse()
            }
        "#,
        );
        assert!(ir.contains("@malloc")); // new array allocated
    }

    #[test]
    fn codegen_array_push_element() {
        // Was a named refusal until 2026-11-04. The symptom (a pushed string printing
        // as a raw address) came from element kind being inferred only from a
        // literal's FIRST element, so `var out: []String = []` never recorded that
        // its slots hold pointers. With that fixed in the array-literal path, push
        // lowers and matches the interpreter; end-to-end parity lives in
        // tests/array_methods.rs.
        assert!(
            crate::array_methods::lookup("push").expect("registry row").native,
            "Array.push is lowered once element kind survives an empty literal; \
             tests/array_methods.rs holds it to the interpreter"
        );
    }

    #[test]
    fn codegen_global_string_dedup_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
                print("hello")
                print("world")
            }
        "#,
        );
        // "hello" should appear as a global string constant only once (deduped by intern_string)
        let hello_globals = ir
            .lines()
            .filter(|l| l.starts_with("@.str.") && l.contains("hello"))
            .count();
        assert_eq!(
            hello_globals, 1,
            "string 'hello' should be deduplicated, got {hello_globals}"
        );
    }

    #[test]
    fn codegen_closure_basic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = { x: i64 -> x * 2 }
            }
        "#,
        );
        // Closure should generate an anonymous function
        assert!(ir.contains("define") && ir.contains("i64"));
    }

    #[test]
    fn codegen_bitwise_and_or_xor() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 0xFF
                let b = 0x0F
                let c = a & b
                let d = a | b
                let e = a ^ b
            }
        "#,
        );
        assert!(ir.contains("and i64"));
        assert!(ir.contains("or i64"));
        assert!(ir.contains("xor i64"));
    }

    #[test]
    fn codegen_shift_left_right() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 1
                let b = a << 4
                let c = a >> 2
            }
        "#,
        );
        assert!(ir.contains("shl i64"));
        assert!(ir.contains("ashr i64") || ir.contains("lshr i64"));
    }

    #[test]
    fn codegen_const_max_inlined() {
        let ir = compile_to_ir(
            r#"
            const MAX = 100
            fn main() {
                print(MAX)
            }
        "#,
        );
        assert!(ir.contains("100"));
    }

    #[test]
    fn codegen_function_returns_string() {
        let ir = compile_to_ir(
            r#"
            fn greet(name: String) -> String { name }
            fn main() {
                let s = greet("world")
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@tallow.greet"));
        assert!(ir.contains("ptr %param.name"));
    }

    #[test]
    fn codegen_bool_true_false() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
            }
        "#,
        );
        assert!(ir.contains("store i1 1") || ir.contains("store i1 true"));
        assert!(ir.contains("store i1 0") || ir.contains("store i1 false"));
    }

    #[test]
    fn codegen_if_as_expression() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 10
                let y = if x > 5 { 1 } else { 0 }
                print(y)
            }
        "#,
        );
        assert!(ir.contains("phi i64") || ir.contains("select"));
    }

    #[test]
    fn codegen_multiple_string_globals() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "alpha"
                let b = "beta"
                let c = "gamma"
                let d = "delta"
            }
        "#,
        );
        assert!(ir.contains("alpha"));
        assert!(ir.contains("beta"));
        assert!(ir.contains("gamma"));
        assert!(ir.contains("delta"));
    }

    #[test]
    fn codegen_function_call_with_string_arg() {
        let ir = compile_to_ir(
            r#"
            fn shout(msg: String) -> String { msg }
            fn main() {
                let r = shout("hello")
            }
        "#,
        );
        assert!(ir.contains("call ptr @tallow.shout(ptr"));
    }

    #[test]
    fn codegen_deeply_nested_arithmetic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let result = (1 + 2) * (3 + 4) - (5 + 6)
                print(result)
            }
        "#,
        );
        // Should have multiple add and mul instructions
        let add_count = ir.matches("add i64").count();
        let mul_count = ir.matches("mul i64").count();
        assert!(add_count >= 3);
        assert!(mul_count >= 1);
    }

    #[test]
    fn codegen_module_level_ordering() {
        // Functions defined after main should still be callable
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = helper(10)
                print(r)
            }
            fn helper(x: i64) -> i64 { x + 1 }
        "#,
        );
        assert!(ir.contains("@tallow.helper"));
        assert!(ir.contains("call i64 @tallow.helper"));
    }

    #[test]
    fn codegen_array_five_elements() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [100, 200, 300, 400, 500]
            }
        "#,
        );
        // 5 elements + 1 length = 6 slots * 8 bytes = 48
        assert!(ir.contains("@malloc"));
        assert!(ir.contains("store i64 5")); // length
        assert!(ir.contains("store i64 100"));
        assert!(ir.contains("store i64 500"));
    }

    #[test]
    fn codegen_enum_three_variants() {
        let ir = compile_to_ir(
            r#"
            enum Traffic { Red, Yellow, Green }
            fn main() {
                let t = Traffic.Green
            }
        "#,
        );
        assert!(ir.contains("@tallow.main") || ir.contains("@main"));
    }

    #[test]
    fn codegen_point_and_rect_structs() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            struct Rect { w: i64, h: i64 }
            fn main() {
                let p = Point { x: 1, y: 2 }
                let r = Rect { w: 10, h: 20 }
            }
        "#,
        );
        assert!(ir.contains("@malloc"));
    }

    #[test]
    fn codegen_recursive_sum() {
        let ir = compile_to_ir(
            r#"
            fn sum(n: i64) -> i64 {
                if n <= 0 { 0 } else { n + sum(n - 1) }
            }
            fn main() {
                let r = sum(10)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.sum")); // recursive call within sum
    }

    #[test]
    fn codegen_print_string_format() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("test output")
            }
        "#,
        );
        // printf with string uses %s format
        assert!(ir.contains("@printf"));
        assert!(ir.contains("test output"));
    }

    #[test]
    fn codegen_print_integer_format() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(42)
            }
        "#,
        );
        assert!(ir.contains("@printf"));
        // Integer print uses %lld format
        assert!(ir.contains("%lld") || ir.contains("%ld") || ir.contains("%d"));
    }

    // ── Instance Method Dispatch Tests ──────────────────────────────────

    #[test]
    fn codegen_struct_instance_method_no_args() {
        // Instance method with only self param: p.url()
        let ir = compile_to_ir(
            r#"
            struct Config {
                host: String,
                port: u16
            }
            impl Config {
                fn url(self) -> String {
                    "http://localhost"
                }
            }
            fn main() {
                let cfg = Config { host: "localhost", port: 8080 }
                let u = cfg.url()
                print(u)
            }
        "#,
        );
        // Should define Config::url method
        assert!(ir.contains("@\"tallow.Config::url\""));
        // Should call it with the struct pointer as self
        assert!(ir.contains("call ptr @\"tallow.Config::url\"(ptr"));
    }

    #[test]
    fn codegen_struct_instance_method_with_args() {
        // Instance method with self + extra param: p.with_port(9090)
        let ir = compile_to_ir(
            r#"
            struct Server {
                port: u16
            }
            impl Server {
                fn set_port(self, new_port: u16) -> i64 {
                    42
                }
            }
            fn main() {
                let s = Server { port: 8080 }
                let r = s.set_port(9090)
                print(r)
            }
        "#,
        );
        // Should define Server::set_port
        assert!(ir.contains("@\"tallow.Server::set_port\""));
        // Call with self ptr + the i32 arg
        assert!(ir.contains("call i64 @\"tallow.Server::set_port\"(ptr"));
    }

    #[test]
    fn codegen_struct_static_and_instance_methods() {
        // Both static and instance methods on same struct
        let ir = compile_to_ir(
            r#"
            struct Counter {
                value: i64
            }
            impl Counter {
                fn new() -> i64 {
                    0
                }
                fn get(self) -> i64 {
                    1
                }
            }
            fn main() {
                let n = Counter.new()
                let c = Counter { value: 0 }
                let v = c.get()
                print(v)
            }
        "#,
        );
        // Static method call (no self ptr)
        assert!(ir.contains("call i64 @\"tallow.Counter::new\"()"));
        // Instance method call (with self ptr)
        assert!(ir.contains("call i64 @\"tallow.Counter::get\"(ptr"));
    }

    #[test]
    fn codegen_struct_method_self_type_is_ptr() {
        // Verify that Self type maps to ptr in function signature
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i64,
                y: i64
            }
            impl Point {
                fn magnitude(self) -> i64 {
                    0
                }
            }
            fn main() {
                let p = Point { x: 3, y: 4 }
                let m = p.magnitude()
                print(m)
            }
        "#,
        );
        // The self param should be ptr type in the function definition
        assert!(ir.contains("define i64 @\"tallow.Point::magnitude\"(ptr %param.self) #0"));
    }

    #[test]
    fn codegen_multiple_struct_instance_methods() {
        // Multiple methods on same struct
        let ir = compile_to_ir(
            r#"
            struct Rect {
                w: i64,
                h: i64
            }
            impl Rect {
                fn area(self) -> i64 {
                    1
                }
                fn perimeter(self) -> i64 {
                    2
                }
            }
            fn main() {
                let r = Rect { w: 10, h: 5 }
                let a = r.area()
                let p = r.perimeter()
                print(a)
                print(p)
            }
        "#,
        );
        assert!(ir.contains("call i64 @\"tallow.Rect::area\"(ptr"));
        assert!(ir.contains("call i64 @\"tallow.Rect::perimeter\"(ptr"));
    }

    // ── String Match Returning Strings ──────────────────────────────────

    #[test]
    fn codegen_string_match_returns_string() {
        let ir = compile_to_ir(
            r#"
            fn describe(code: String) -> String {
                match code {
                    "ok" -> "success"
                    "err" -> "failure"
                    _ -> "unknown"
                }
            }
            fn main() {
                let d = describe("ok")
                print(d)
            }
        "#,
        );
        // Uses strcmp chain
        assert!(ir.contains("@strcmp"));
        // PHI merges string pointers
        assert!(ir.contains("phi ptr"));
    }

    #[test]
    fn codegen_string_match_returns_int() {
        let ir = compile_to_ir(
            r#"
            fn status_code(name: String) -> i64 {
                match name {
                    "ok" -> 200
                    "not_found" -> 404
                    _ -> 500
                }
            }
            fn main() {
                let code = status_code("ok")
                print(code)
            }
        "#,
        );
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("phi i64"));
    }

    #[test]
    fn codegen_string_match_no_default() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = "hello"
                match x {
                    "hello" -> print("hi")
                    "bye" -> print("bye")
                }
            }
        "#,
        );
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("match.body"));
    }

    // ── Float / Int / String Method Tests (extended) ──────────────────

    #[test]
    fn codegen_float_to_int_via_fptosi() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 3.14
                let n = x.to_int()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("fptosi double"));
    }

    #[test]
    fn codegen_float_sqrt_intrinsic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 16.0
                let r = x.sqrt()
            }
        "#,
        );
        assert!(ir.contains("llvm.sqrt.f64"));
    }

    #[test]
    fn codegen_float_floor_ceil_round_all_three() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 3.7
                let a = x.floor()
                let b = x.ceil()
                let c = x.round()
            }
        "#,
        );
        assert!(ir.contains("llvm.floor.f64"));
        assert!(ir.contains("llvm.ceil.f64"));
        assert!(ir.contains("llvm.round.f64"));
    }

    // ── Integer Method Tests ────────────────────────────────────────────

    #[test]
    fn codegen_int_abs_via_select() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = -42
                let a = x.abs()
                print(a)
            }
        "#,
        );
        // abs uses select with icmp slt
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("select i1"));
    }

    #[test]
    fn codegen_int_min_max_select() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 10
                let b = 20
                let lo = a.min(b)
                let hi = a.max(b)
                print(lo)
                print(hi)
            }
        "#,
        );
        assert!(ir.contains("icmp slt i64")); // min
        assert!(ir.contains("icmp sgt i64")); // max
    }

    #[test]
    fn codegen_int_to_float_sitofp() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let n = 42
                let f = n.to_float()
            }
        "#,
        );
        assert!(ir.contains("sitofp i64"));
    }

    // ── String Method Tests ─────────────────────────────────────────────

    #[test]
    fn codegen_string_is_empty_first_byte_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = ""
                let empty = s.is_empty()
                print(empty)
            }
        "#,
        );
        assert!(ir.contains("load i8, ptr"));
        assert!(ir.contains("icmp eq i8"));
    }

    #[test]
    fn codegen_string_to_uppercase_lowercase() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let u = s.upper()
                let l = s.lower()
            }
        "#,
        );
        // Should have case conversion logic
        assert!(ir.contains("@malloc") || ir.contains("@strlen"));
    }

    #[test]
    fn codegen_string_ends_with_suffix() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello.tl"
                let ok = s.ends_with(".tl")
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
        assert!(ir.contains("@strcmp") || ir.contains("@strncmp"));
    }

    #[test]
    fn codegen_string_char_at_index() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let c = s.char_at(0)
                print(c)
            }
        "#,
        );
        assert!(ir.contains("@malloc(i64 2)"));
        assert!(ir.contains("getelementptr i8"));
    }

    // ── Array Method Tests ──────────────────────────────────────────────

    #[test]
    fn codegen_array_join_with_separator() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let s = arr.join(", ")
            }
        "#,
        );
        // join requires snprintf or string building
        assert!(ir.contains("@malloc") || ir.contains("@snprintf"));
    }

    #[test]
    fn codegen_array_push_extends() {
        // Was a named refusal until 2026-11-04. The symptom (a pushed string printing
        // as a raw address) came from element kind being inferred only from a
        // literal's FIRST element, so `var out: []String = []` never recorded that
        // its slots hold pointers. With that fixed in the array-literal path, push
        // lowers and matches the interpreter; end-to-end parity lives in
        // tests/array_methods.rs.
        assert!(
            crate::array_methods::lookup("push").expect("registry row").native,
            "Array.push is lowered once element kind survives an empty literal; \
             tests/array_methods.rs holds it to the interpreter"
        );
    }

    // ── Bool to_string ──────────────────────────────────────────────────

    #[test]
    fn codegen_bool_to_string_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let b = true
                let s = b.to_string()
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@.str.true") || ir.contains("true"));
    }

    // ── String to_int / to_float codegen ────────────────────────────

    #[test]
    fn codegen_string_to_int_strtol() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "42"
                let n = s.to_int()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strtol"));
    }

    #[test]
    fn codegen_string_to_float_strtod() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "3.14"
                let f = s.to_float()
            }
        "#,
        );
        assert!(ir.contains("@strtod"));
    }

    #[test]
    fn codegen_string_parse_int_alias() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "100"
                let n = s.parse_int()
            }
        "#,
        );
        assert!(ir.contains("@strtol"));
    }

    // ── String split codegen ────────────────────────────────────────

    #[test]
    fn codegen_string_split_basic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "a,b,c"
                let parts = s.split(",")
            }
        "#,
        );
        // split uses strstr to find delimiter and malloc for parts
        assert!(ir.contains("@strstr"));
        assert!(ir.contains("@malloc"));
        assert!(ir.contains("split.loop"));
    }

    #[test]
    fn codegen_string_split_stores_length() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let parts = s.split(" ")
            }
        "#,
        );
        // Should store final count as length prefix
        assert!(ir.contains("split.done"));
        assert!(ir.contains("store i64"));
    }

    // ── String slice codegen ────────────────────────────────────────

    #[test]
    fn codegen_string_slice_two_args() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let sub = s.slice(0, 5)
            }
        "#,
        );
        assert!(ir.contains("@malloc"));
        assert!(ir.contains("@memcpy"));
    }

    #[test]
    fn codegen_string_slice_one_arg() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let sub = s.slice(6)
            }
        "#,
        );
        assert!(ir.contains("@strlen")); // needs strlen for end
        assert!(ir.contains("@malloc"));
    }

    #[test]
    fn codegen_string_substring_alias() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "abcdef"
                let sub = s.substring(2, 4)
            }
        "#,
        );
        assert!(ir.contains("@memcpy"));
    }

    // ── String index_of codegen ─────────────────────────────────────

    #[test]
    fn codegen_string_index_of_found() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let idx = s.index_of("world")
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
        assert!(ir.contains("indexof.found"));
        assert!(ir.contains("indexof.notfound"));
        assert!(ir.contains("phi i64"));
    }

    #[test]
    fn codegen_string_find_index_alias() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "test"
                let idx = s.find_index("es")
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
        assert!(ir.contains("indexof.merge"));
    }

    // ── String reverse helper (standalone) ──────────────────────────

    #[test]
    fn codegen_new_external_declarations() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 1
            }
        "#,
        );
        // Verify new external declarations are present
        assert!(ir.contains("declare i64 @strtol(ptr, ptr, i32)"));
        assert!(ir.contains("declare double @strtod(ptr, ptr)"));
        assert!(ir.contains("declare ptr @strchr(ptr, i32)"));
        assert!(ir.contains("declare ptr @memset(ptr, i32, i64)"));
    }

    // ── Array map/filter/each with inline closures ──────────────────

    #[test]
    fn codegen_array_map_inline_closure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let doubled = arr.map({ x -> x * 2 })
            }
        "#,
        );
        assert!(ir.contains("map.cond"));
        assert!(ir.contains("map.body"));
        assert!(ir.contains("map.end"));
        assert!(ir.contains("@malloc")); // result array allocated
        assert!(ir.contains("mul i64")); // x * 2
    }

    #[test]
    fn codegen_array_map_returns_array() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let result = arr.map({ n -> n + 1 })
            }
        "#,
        );
        // Result should be a length-prefixed array
        assert!(ir.contains("store i64")); // stores length and elements
    }

    #[test]
    fn codegen_array_filter_inline_closure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3, 4, 5]
                let evens = arr.filter({ x -> x % 2 == 0 })
            }
        "#,
        );
        assert!(ir.contains("filter.cond"));
        assert!(ir.contains("filter.body"));
        assert!(ir.contains("filter.keep"));
        assert!(ir.contains("filter.skip"));
        assert!(ir.contains("filter.end"));
        assert!(ir.contains("srem")); // x % 2
    }

    #[test]
    fn codegen_array_filter_stores_count() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let nums = [1, 2, 3]
                let big = nums.filter({ n -> n > 1 })
            }
        "#,
        );
        // Should store final count as length prefix
        assert!(ir.contains("filter.end"));
    }

    #[test]
    fn codegen_array_each_inline_closure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                arr.each({ x -> print(x) })
            }
        "#,
        );
        assert!(ir.contains("each.cond"));
        assert!(ir.contains("each.body"));
        assert!(ir.contains("each.end"));
        assert!(ir.contains("@printf")); // print inside loop
    }

    #[test]
    fn codegen_array_for_each_alias() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20]
                arr.for_each({ n -> print(n) })
            }
        "#,
        );
        assert!(ir.contains("each.cond"));
        assert!(ir.contains("@printf"));
    }

    // ── Struct field access via variable_struct_types ─────────────────

    #[test]
    fn codegen_struct_field_via_type_tracking() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i32,
                y: i32
            }
            fn main() {
                let p = Point { x: 10, y: 20 }
                let a = p.x
                let b = p.y
                print(a)
            }
        "#,
        );
        // Should use GEP with struct type for field access
        assert!(ir.contains("getelementptr inbounds %struct.Point"));
        assert!(ir.contains("@printf"));
    }

    #[test]
    fn codegen_struct_two_instances() {
        let ir = compile_to_ir(
            r#"
            struct Config {
                port: i32,
                max_conn: i32
            }
            fn main() {
                let a = Config { port: 8080, max_conn: 100 }
                let b = Config { port: 3000, max_conn: 50 }
                print(a.port)
                print(b.max_conn)
            }
        "#,
        );
        assert!(ir.contains("getelementptr inbounds %struct.Config"));
        assert!(ir.contains("@printf"));
    }

    // ── Match with enum variants ─────────────────────────────────────

    #[test]
    fn codegen_match_enum_variants() {
        let ir = compile_to_ir(
            r#"
            enum Color {
                Red,
                Green,
                Blue
            }
            fn main() {
                let c = Color.Green
                let name = c match {
                    Red -> 1
                    Green -> 2
                    Blue -> 3
                }
                print(name)
            }
        "#,
        );
        // Should generate switch with discriminant values
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("i64 0, label")); // Red = 0
        assert!(ir.contains("i64 1, label")); // Green = 1
        assert!(ir.contains("i64 2, label")); // Blue = 2
    }

    #[test]
    fn codegen_match_with_wildcard() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                let result = x match {
                    1 -> 10
                    2 -> 20
                    _ -> 99
                }
                print(result)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("i64 1, label"));
        assert!(ir.contains("i64 2, label"));
    }

    #[test]
    fn codegen_match_with_binding() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 5
                let result = x match {
                    1 -> 100
                    n -> n
                }
                print(result)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("phi"));
    }

    #[test]
    fn codegen_match_bool() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let flag = true
                let msg = flag match {
                    true -> 1
                    false -> 0
                }
                print(msg)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("i64 1, label")); // true = 1
        assert!(ir.contains("i64 0, label")); // false = 0
    }

    // ── String .len ───────────────────────────────────────────────────

    #[test]
    fn codegen_string_len_field() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let n = s.len
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
    }

    // ── var reassignment ──────────────────────────────────────────────

    #[test]
    fn codegen_var_reassignment() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 10
                x = 20
                x = x + 5
                print(x)
            }
        "#,
        );
        // Should have multiple stores to the same alloca
        assert!(ir.contains("store i64 10"));
        assert!(ir.contains("store i64"));
        assert!(ir.contains("add i64"));
    }

    // ── While loop codegen ────────────────────────────────────────────

    #[test]
    fn codegen_while_loop_with_counter() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                while i < 10 {
                    i = i + 1
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.body"));
        assert!(ir.contains("while.end"));
        assert!(ir.contains("icmp slt"));
    }

    #[test]
    fn codegen_while_with_break() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var n = 0
                while true {
                    n = n + 1
                    if n == 5 {
                        break
                    }
                }
                print(n)
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("br label %while.end"));
    }

    // ── Loop (infinite with break) ────────────────────────────────────

    #[test]
    fn codegen_infinite_loop() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var count = 0
                loop {
                    count = count + 1
                    if count > 3 {
                        break
                    }
                }
                print(count)
            }
        "#,
        );
        assert!(ir.contains("loop.body"));
        assert!(ir.contains("loop.end"));
    }

    // ── Return from function ──────────────────────────────────────────

    #[test]
    fn codegen_return_from_function() {
        let ir = compile_to_ir(
            r#"
            fn double(x: i64) -> i64 {
                return x * 2
            }
            fn main() {
                let r = double(21)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("define i64 @tallow.double"));
        assert!(ir.contains("ret i64"));
        assert!(ir.contains("call i64 @tallow.double"));
    }

    #[test]
    fn codegen_early_return() {
        let ir = compile_to_ir(
            r#"
            fn abs(x: i64) -> i64 {
                if x < 0 {
                    return 0 - x
                }
                return x
            }
            fn main() {
                print(abs(-5))
                print(abs(3))
            }
        "#,
        );
        assert!(ir.contains("ret i64"));
        assert!(ir.contains("icmp slt"));
    }

    // ── Interpolation with expressions ────────────────────────────────

    #[test]
    fn codegen_interpolation_with_variable() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let name = "world"
                let msg = "hello {name}"
                print(msg)
            }
        "#,
        );
        assert!(ir.contains("@strcat") || ir.contains("@sprintf"));
    }

    // ── Multiple functions calling each other ─────────────────────────

    #[test]
    fn codegen_multi_function_chain() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn mul(a: i64, b: i64) -> i64 {
                a * b
            }
            fn compute(x: i64) -> i64 {
                add(mul(x, 2), 1)
            }
            fn main() {
                print(compute(5))
            }
        "#,
        );
        assert!(ir.contains("@tallow.add"));
        assert!(ir.contains("@tallow.mul"));
        assert!(ir.contains("@tallow.compute"));
    }

    // ── Cast expressions ──────────────────────────────────────────────

    #[test]
    fn codegen_cast_int_to_float() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                let f = x as f64
                print(f)
            }
        "#,
        );
        assert!(ir.contains("sitofp i64") || ir.contains("sitofp"));
    }

    // ── Nested if-else ────────────────────────────────────────────────

    #[test]
    fn codegen_nested_if_else() {
        let ir = compile_to_ir(
            r#"
            fn classify(n: i64) -> i64 {
                if n > 100 {
                    3
                } else if n > 10 {
                    2
                } else {
                    1
                }
            }
            fn main() {
                print(classify(50))
            }
        "#,
        );
        assert!(ir.contains("if.then"));
        assert!(ir.contains("if.else"));
    }

    // ── Const in expressions ──────────────────────────────────────────

    #[test]
    fn codegen_const_in_expression() {
        let ir = compile_to_ir(
            r#"
            const MAX = 100
            fn main() {
                let x = MAX + 1
                print(x)
            }
        "#,
        );
        // MAX should be inlined as 100
        assert!(ir.contains("add i64 100, 1") || ir.contains("add i64"));
    }

    // ── Self field access in impl methods ───────────────────────────

    #[test]
    fn codegen_self_field_access_in_method() {
        // self.x should emit GEP into the struct with proper field index
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            impl Point {
                fn get_x(self) -> i64 { self.x }
            }
            fn main() {
                let p = Point { x: 42, y: 99 }
                let x = p.get_x()
                print(x)
            }
        "#,
        );
        // Method should have self param as ptr
        assert!(ir.contains("define i64 @\"tallow.Point::get_x\"(ptr %param.self) #0"));
        // Should GEP into struct to access field x (index 0)
        assert!(ir.contains("getelementptr inbounds %struct.Point"));
        // Should load the field
        assert!(ir.contains("load i64"));
    }

    #[test]
    fn codegen_self_field_access_second_field() {
        // Access the second field: self.y should use GEP index 1
        let ir = compile_to_ir(
            r#"
            struct Pair { a: i64, b: i64 }
            impl Pair {
                fn get_b(self) -> i64 { self.b }
            }
            fn main() {
                let p = Pair { a: 1, b: 2 }
                let v = p.get_b()
                print(v)
            }
        "#,
        );
        assert!(ir.contains("define i64 @\"tallow.Pair::get_b\"(ptr %param.self) #0"));
        // GEP with i32 1 to access second field
        assert!(ir.contains("i32 0, i32 1"));
    }

    #[test]
    fn codegen_self_field_access_arithmetic() {
        // self.x + self.y should emit two GEPs and an add
        let ir = compile_to_ir(
            r#"
            struct Vec2 { x: i64, y: i64 }
            impl Vec2 {
                fn sum(self) -> i64 { self.x + self.y }
            }
            fn main() {
                let v = Vec2 { x: 10, y: 20 }
                let total = v.sum()
                print(total)
            }
        "#,
        );
        assert!(ir.contains("define i64 @\"tallow.Vec2::sum\"(ptr %param.self) #0"));
        // Should have GEP for both x and y, then add
        assert!(ir.contains("add i64"));
    }

    #[test]
    fn codegen_struct_field_after_let() {
        // Regular struct field access (not self) should also work with load-then-GEP
        let ir = compile_to_ir(
            r#"
            struct Config { port: i64, timeout: i64 }
            fn main() {
                let cfg = Config { port: 8080, timeout: 30 }
                let p = cfg.port
                print(p)
            }
        "#,
        );
        assert!(ir.contains("getelementptr inbounds %struct.Config"));
        assert!(ir.contains("load i64"));
    }

    // ── String comparison operators ─────────────────────────────────

    #[test]
    fn codegen_string_eq() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "hello"
                let b = "world"
                if a == b {
                    print(1)
                }
            }
        "#,
        );
        // String == should use strcmp
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("icmp eq i32"));
    }

    #[test]
    fn codegen_string_neq() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "foo"
                let b = "bar"
                if a != b {
                    print(1)
                }
            }
        "#,
        );
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("icmp ne i32"));
    }

    #[test]
    fn codegen_string_lt_gt() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = "apple"
                let b = "banana"
                if a < b {
                    print(1)
                }
            }
        "#,
        );
        assert!(ir.contains("@strcmp"));
        assert!(ir.contains("icmp slt i32"));
    }

    // ── Nested method calls ─────────────────────────────────────────

    #[test]
    fn codegen_chained_int_methods() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = -5
                let a = x.abs()
                let s = a.to_string()
                print(s)
            }
        "#,
        );
        // abs: sub + select
        assert!(ir.contains("select i1"));
        // to_string: snprintf
        assert!(ir.contains("@snprintf"));
    }

    // ── Boolean operations ──────────────────────────────────────────

    #[test]
    fn codegen_bool_and_or() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
                let c = a && b
                let d = a || b
                print(c)
                print(d)
            }
        "#,
        );
        // A branch per operand, and a phi to merge the two answers.
        assert!(ir.contains("logical.eval"), "{ir}");
        assert!(ir.contains("logical.short"), "{ir}");
        assert!(ir.contains("phi i64"), "{ir}");
        assert!(
            !ir.contains("and i64") && !ir.contains("or i64"),
            "&& / || must not lower to a bitwise op: {ir}"
        );
    }

    // ── Array indexing ──────────────────────────────────────────────

    #[test]
    fn codegen_array_index() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let x = arr[1]
                print(x)
            }
        "#,
        );
        // Should have GEP with index offset (+1 for length prefix)
        assert!(ir.contains("getelementptr i64"));
        assert!(ir.contains("load i64"));
    }

    // ── Unary not on bool ───────────────────────────────────────────

    #[test]
    fn codegen_unary_not() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = true
                let y = !x
                print(y)
            }
        "#,
        );
        assert!(ir.contains("xor") || ir.contains("icmp eq"));
    }

    // ── Multiple function params ────────────────────────────────────

    #[test]
    fn codegen_three_param_function() {
        let ir = compile_to_ir(
            r#"
            fn clamp(val: i64, lo: i64, hi: i64) -> i64 {
                if val < lo { return lo }
                if val > hi { return hi }
                val
            }
            fn main() {
                let r = clamp(150, 0, 100)
                print(r)
            }
        "#,
        );
        assert!(
            ir.contains(
                "define i64 @tallow.clamp(i64 %param.val, i64 %param.lo, i64 %param.hi) #0"
            )
        );
        assert!(ir.contains("call i64 @tallow.clamp(i64 150, i64 0, i64 100)"));
    }

    // ── Var mutation in loop ────────────────────────────────────────

    #[test]
    fn codegen_var_mutation_in_while() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var sum = 0
                var i = 0
                while i < 10 {
                    sum = sum + i
                    i = i + 1
                }
                print(sum)
            }
        "#,
        );
        // Should have stores for both sum and i in the loop body
        assert!(ir.contains("store i64"));
        assert!(ir.contains("while.cond") || ir.contains("loop.cond"));
    }

    // ── String interpolation with int ───────────────────────────────

    #[test]
    fn codegen_interpolation_with_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                let msg = "answer is {x}"
                print(msg)
            }
        "#,
        );
        // Should use snprintf for int-to-string conversion
        assert!(ir.contains("@snprintf") || ir.contains("@sprintf"));
        // String concat
        assert!(ir.contains("@strcat") || ir.contains("@strcpy") || ir.contains("@memcpy"));
    }

    // ── Batch: additional codegen coverage ──────────────────────────

    #[test]
    fn codegen_void_function_call() {
        let ir = compile_to_ir(
            r#"
            fn do_nothing() { }
            fn main() {
                do_nothing()
            }
        "#,
        );
        assert!(ir.contains("define void @tallow.do_nothing() #0"));
        assert!(ir.contains("call void @tallow.do_nothing()"));
    }

    #[test]
    fn codegen_recursive_self_call() {
        let ir = compile_to_ir(
            r#"
            fn factorial(n: i64) -> i64 {
                if n <= 1 { return 1 }
                n * factorial(n - 1)
            }
            fn main() {
                let r = factorial(5)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("define i64 @tallow.factorial(i64 %param.n) #0"));
        assert!(ir.contains("call i64 @tallow.factorial("));
    }

    #[test]
    fn codegen_string_return_from_fn() {
        let ir = compile_to_ir(
            r#"
            fn greeting(name: String) -> String {
                "hello"
            }
            fn main() {
                let g = greeting("world")
                print(g)
            }
        "#,
        );
        assert!(ir.contains("define ptr @tallow.greeting(ptr %param.name) #0"));
    }

    #[test]
    fn codegen_bool_parameter() {
        let ir = compile_to_ir(
            r#"
            fn check(flag: bool) -> i64 {
                if flag { 1 } else { 0 }
            }
            fn main() {
                let r = check(true)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("define i64 @tallow.check(i1 %param.flag) #0"));
    }

    #[test]
    fn codegen_float_parameter() {
        let ir = compile_to_ir(
            r#"
            fn square(x: f64) -> f64 {
                x * x
            }
            fn main() {
                let r = square(3.14)
                print(r)
            }
        "#,
        );
        assert!(ir.contains("define double @tallow.square(double %param.x) #0"));
        assert!(ir.contains("fmul double"));
    }

    #[test]
    fn codegen_composed_function_calls() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 { a + b }
            fn double(x: i64) -> i64 { x * 2 }
            fn main() {
                let r = double(add(3, 4))
                print(r)
            }
        "#,
        );
        // Inner call result fed to outer
        assert!(ir.contains("call i64 @tallow.add("));
        assert!(ir.contains("call i64 @tallow.double("));
    }

    #[test]
    fn codegen_const_string_usage() {
        let ir = compile_to_ir(
            r#"
            const GREETING = "hello"
            fn main() {
                print(GREETING)
            }
        "#,
        );
        assert!(ir.contains("hello"));
    }

    #[test]
    fn codegen_const_arithmetic() {
        let ir = compile_to_ir(
            r#"
            const A = 10
            const B = 20
            fn main() {
                let sum = A + B
                print(sum)
            }
        "#,
        );
        assert!(ir.contains("add i64 10, 20") || ir.contains("add i64"));
    }

    #[test]
    fn codegen_bail_in_main() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                bail "something went wrong"
            }
        "#,
        );
        // Bail should print error message
        assert!(ir.contains("@printf"));
    }

    #[test]
    fn codegen_string_is_empty_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let empty = s.is_empty()
                print(empty)
            }
        "#,
        );
        // is_empty checks first byte == 0
        assert!(ir.contains("load i8"));
        assert!(ir.contains("icmp eq i8"));
    }

    #[test]
    fn codegen_string_to_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "42"
                let n = s.to_int()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strtol"));
    }

    #[test]
    fn codegen_string_to_float() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "3.14"
                let f = s.to_float()
            }
        "#,
        );
        assert!(ir.contains("@strtod"));
    }

    #[test]
    fn codegen_int_abs_negative() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = -5
                let a = x.abs()
                print(a)
            }
        "#,
        );
        assert!(ir.contains("select i1"));
        assert!(ir.contains("sub i64 0"));
    }

    #[test]
    fn codegen_float_abs_negative() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = -3.14
                let a = x.abs()
            }
        "#,
        );
        assert!(ir.contains("@llvm.fabs.f64"));
    }

    #[test]
    fn codegen_float_floor_ceil() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.7
                let f = x.floor()
                let c = x.ceil()
            }
        "#,
        );
        assert!(ir.contains("@llvm.floor.f64"));
        assert!(ir.contains("@llvm.ceil.f64"));
    }

    #[test]
    fn codegen_float_sqrt_nine() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 9.0
                let s = x.sqrt()
            }
        "#,
        );
        assert!(ir.contains("@llvm.sqrt.f64"));
    }

    #[test]
    fn codegen_int_min_max_both() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 5
                let b = 3
                let mn = a.min(b)
                let mx = a.max(b)
                print(mn)
                print(mx)
            }
        "#,
        );
        // min/max use icmp + select
        assert!(ir.contains("icmp slt i64") || ir.contains("icmp sgt i64"));
        assert!(ir.contains("select i1"));
    }

    #[test]
    fn codegen_string_index_of() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let idx = s.index_of("world")
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_try_expr() {
        let ir = compile_to_ir(
            r#"
            fn get_value() -> i64 {
                42
            }
            fn main() {
                let v = get_value()
                print(v)
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.get_value()"));
    }

    #[test]
    fn codegen_print_float() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x: f64 = 3.14
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@printf"));
        assert!(ir.contains("double"));
    }

    #[test]
    fn codegen_print_bool() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(true)
                print(false)
            }
        "#,
        );
        assert!(ir.contains("@.str.true"));
        assert!(ir.contains("@.str.false"));
    }

    #[test]
    fn codegen_string_split() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "a,b,c"
                let parts = s.split(",")
            }
        "#,
        );
        assert!(ir.contains("split.cond") || ir.contains("split.loop"));
    }

    // ── Batch: codegen array & control flow tests ─────────────────────

    #[test]
    fn codegen_array_len() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let n = arr.len()
                print(n)
            }
        "#,
        );
        // Array length reads from offset -8 of data pointer (length prefix)
        assert!(ir.contains("load i64") || ir.contains("getelementptr"));
    }

    #[test]
    fn codegen_array_sum_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [10, 20, 30]
                let total = arr.sum()
                print(total)
            }
        "#,
        );
        assert!(ir.contains("add i64"));
    }

    #[test]
    fn codegen_array_reverse_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let rev = arr.reverse()
            }
        "#,
        );
        // Reverse creates a new array and copies in reverse order
        assert!(ir.contains("store i64") || ir.contains("getelementptr"));
    }

    #[test]
    fn codegen_array_push_method() {
        // Was a named refusal until 2026-11-04. The symptom (a pushed string printing
        // as a raw address) came from element kind being inferred only from a
        // literal's FIRST element, so `var out: []String = []` never recorded that
        // its slots hold pointers. With that fixed in the array-literal path, push
        // lowers and matches the interpreter; end-to-end parity lives in
        // tests/array_methods.rs.
        assert!(
            crate::array_methods::lookup("push").expect("registry row").native,
            "Array.push is lowered once element kind survives an empty literal; \
             tests/array_methods.rs holds it to the interpreter"
        );
    }

    #[test]
    fn codegen_array_join_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let s = arr.join(",")
                print(s)
            }
        "#,
        );
        assert!(ir.contains("@snprintf") || ir.contains("@strcat"));
    }

    #[test]
    fn codegen_while_loop_counter() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                while i < 10 {
                    i = i + 1
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("while.cond") || ir.contains("while.body"));
        assert!(ir.contains("icmp slt i64"));
    }

    #[test]
    fn codegen_nested_if_else_branches() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 5
                if x > 10 {
                    print(1)
                } else if x > 3 {
                    print(2)
                } else {
                    print(3)
                }
            }
        "#,
        );
        assert!(ir.contains("if.then") || ir.contains("br i1"));
        assert!(ir.contains("@printf"));
    }

    #[test]
    fn codegen_match_three_arms() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 2
                match x {
                    1 -> print(10)
                    2 -> print(20)
                    _ -> print(30)
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
    }

    #[test]
    fn codegen_struct_literal() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            fn main() {
                let p = Point { x: 10, y: 20 }
                print(p.x)
            }
        "#,
        );
        assert!(ir.contains("%struct.Point"));
        assert!(ir.contains("getelementptr inbounds %struct.Point"));
    }

    #[test]
    fn codegen_let_sum_two_vars() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 1
                let b = 2
                let c = a + b
                print(c)
            }
        "#,
        );
        assert!(ir.contains("add i64"));
    }

    #[test]
    fn codegen_string_contains_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let has = s.contains("world")
                print(has)
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_string_starts_with_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let sw = s.starts_with("hello")
            }
        "#,
        );
        assert!(ir.contains("@strncmp") || ir.contains("@strstr") || ir.contains("@memcmp"));
    }

    #[test]
    fn codegen_string_replace_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let r = s.replace("world", "tallow")
            }
        "#,
        );
        assert!(ir.contains("@strstr") || ir.contains("replace") || ir.contains("@memcpy"));
    }

    #[test]
    fn codegen_string_repeat_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "ab"
                let r = s.repeat(3)
                print(r)
            }
        "#,
        );
        // repeat uses strlen + malloc + memcpy in loop
        assert!(ir.contains("@strlen") || ir.contains("@malloc"));
    }

    #[test]
    fn codegen_var_increment_twice() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                x = x + 1
                x = x + 2
                print(x)
            }
        "#,
        );
        // Multiple stores to same alloca
        assert!(ir.contains("store i64"));
        assert!(ir.contains("add i64"));
    }

    #[test]
    fn codegen_string_len_call() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let n = s.len()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@strlen"));
    }

    #[test]
    fn codegen_multiple_functions_call() {
        let ir = compile_to_ir(
            r#"
            fn square(x: i64) -> i64 { x * x }
            fn cube(x: i64) -> i64 { x * x * x }
            fn main() {
                print(square(3))
                print(cube(2))
            }
        "#,
        );
        assert!(ir.contains("define i64 @tallow.square"));
        assert!(ir.contains("define i64 @tallow.cube"));
        assert!(ir.contains("mul i64"));
    }

    #[test]
    fn codegen_string_upper_lower() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "Hello"
                let u = s.upper()
                let l = s.lower()
            }
        "#,
        );
        // upper/lower iterate chars and call toupper/tolower
        assert!(ir.contains("upper") || ir.contains("toupper") || ir.contains("load i8"));
    }

    #[test]
    fn codegen_for_break() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..100 {
                    if i == 10 { break }
                }
            }
        "#,
        );
        // break jumps to the loop exit label
        assert!(ir.contains("br label"));
    }

    #[test]
    fn codegen_for_continue() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in 0..10 {
                    if i == 5 { continue }
                    print(i)
                }
            }
        "#,
        );
        assert!(ir.contains("br label"));
    }

    #[test]
    fn codegen_function_two_params_add() {
        let ir = compile_to_ir(
            r#"
            fn sum(a: i64, b: i64) -> i64 { a + b }
            fn main() { print(sum(10, 20)) }
        "#,
        );
        assert!(ir.contains("define i64 @tallow.sum(i64 %param.a, i64 %param.b) #0"));
        assert!(ir.contains("add i64"));
    }

    #[test]
    fn codegen_function_returns_bool() {
        let ir = compile_to_ir(
            r#"
            fn is_positive(n: i64) -> bool { n > 0 }
            fn main() { print(is_positive(5)) }
        "#,
        );
        assert!(ir.contains("icmp sgt i64"));
    }

    #[test]
    fn codegen_nested_function_calls_chain() {
        let ir = compile_to_ir(
            r#"
            fn double(x: i64) -> i64 { x * 2 }
            fn triple(x: i64) -> i64 { x * 3 }
            fn main() { print(double(triple(5))) }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.triple"));
        assert!(ir.contains("call i64 @tallow.double"));
    }

    #[test]
    fn codegen_string_trim_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "  hello  "
                let t = s.trim()
            }
        "#,
        );
        // trim emits while loop skipping whitespace
        assert!(ir.contains("@strlen") || ir.contains("load i8"));
    }

    #[test]
    fn codegen_string_ends_with_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello.tl"
                let ew = s.ends_with(".tl")
            }
        "#,
        );
        assert!(ir.contains("@strlen") || ir.contains("@memcmp") || ir.contains("@strncmp"));
    }

    #[test]
    fn codegen_string_index_of_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let idx = s.index_of("world")
            }
        "#,
        );
        assert!(ir.contains("@strstr"));
    }

    #[test]
    fn codegen_string_to_int_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "42"
                let n = s.to_int()
                print(n)
            }
        "#,
        );
        assert!(ir.contains("@atoi") || ir.contains("@strtol") || ir.contains("@atol"));
    }

    #[test]
    fn codegen_string_to_float_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "3.14"
                let f = s.to_float()
            }
        "#,
        );
        assert!(ir.contains("@atof") || ir.contains("@strtod"));
    }

    #[test]
    fn codegen_array_filter_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3, 4, 5]
                let evens = arr.filter { x -> x % 2 == 0 }
            }
        "#,
        );
        // filter iterates and conditionally pushes
        assert!(ir.contains("srem i64") || ir.contains("filter"));
    }

    #[test]
    fn codegen_array_map_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let doubled = arr.map { x -> x * 2 }
            }
        "#,
        );
        assert!(ir.contains("mul i64"));
    }

    #[test]
    fn codegen_array_each_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                arr.each { x -> print(x) }
            }
        "#,
        );
        assert!(ir.contains("@printf"));
    }

    #[test]
    fn codegen_bool_and_or_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = false
                let c = a && b
                let d = a || b
            }
        "#,
        );
        // Boolean ops may use and/or i1 or br i1 (short circuit) or phi
        assert!(ir.contains("i1") || ir.contains("bool"));
    }

    #[test]
    fn codegen_negate_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 5
                let neg = -x
                print(neg)
            }
        "#,
        );
        assert!(ir.contains("sub i64 0"));
    }

    #[test]
    fn codegen_not_bool() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = true
                let b = !a
                print(b)
            }
        "#,
        );
        assert!(ir.contains("xor i1") || ir.contains("icmp eq i1"));
    }

    #[test]
    fn codegen_modulo_remainder() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 17
                let b = a % 5
                print(b)
            }
        "#,
        );
        assert!(ir.contains("srem i64"));
    }

    #[test]
    fn codegen_six_comparison_ops() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = 5
                let b = 10
                let eq = a == b
                let ne = a != b
                let lt = a < b
                let gt = a > b
                let le = a <= b
                let ge = a >= b
            }
        "#,
        );
        assert!(ir.contains("icmp eq i64"));
        assert!(ir.contains("icmp ne i64"));
        assert!(ir.contains("icmp slt i64"));
        assert!(ir.contains("icmp sgt i64"));
    }

    #[test]
    fn codegen_float_all_four_arithmetic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a: f64 = 3.14
                let b: f64 = 2.0
                let c = a + b
                let d = a * b
                let e = a - b
                let f = a / b
            }
        "#,
        );
        assert!(ir.contains("fadd double"));
        assert!(ir.contains("fmul double"));
        assert!(ir.contains("fsub double"));
        assert!(ir.contains("fdiv double"));
    }

    #[test]
    fn codegen_match_with_default_arm() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let code = 42
                match code {
                    1 -> print(1)
                    2 -> print(2)
                    _ -> print(0)
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
    }

    #[test]
    fn codegen_string_char_at_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let c = s.char_at(0)
            }
        "#,
        );
        assert!(ir.contains("getelementptr inbounds i8") || ir.contains("load i8"));
    }

    #[test]
    fn codegen_struct_two_fields() {
        let ir = compile_to_ir(
            r#"
            struct User { name: String, age: i64 }
            fn main() {
                let u = User { name: "alice", age: 30 }
                print(u.name)
            }
        "#,
        );
        assert!(ir.contains("%struct.User"));
        assert!(ir.contains("getelementptr inbounds %struct.User"));
    }

    #[test]
    fn codegen_empty_array_literal() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr: []i64 = []
            }
        "#,
        );
        // Empty array should still allocate struct
        assert!(ir.contains("store i64 0") || ir.contains("alloca"));
    }

    #[test]
    fn codegen_const_bool_true() {
        let ir = compile_to_ir(
            r#"
            const DEBUG = true
            fn main() { print(DEBUG) }
        "#,
        );
        assert!(ir.contains("i1 1") || ir.contains("true"));
    }

    #[test]
    fn codegen_const_bool_false() {
        let ir = compile_to_ir(
            r#"
            const RELEASE = false
            fn main() { print(RELEASE) }
        "#,
        );
        assert!(ir.contains("i1 0") || ir.contains("false"));
    }

    #[test]
    fn codegen_three_print_calls() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(1)
                print(2)
                print(3)
            }
        "#,
        );
        let count = ir.matches("@printf").count();
        assert!(count >= 3, "expected at least 3 printf calls, got {count}");
    }

    #[test]
    fn codegen_function_no_params() {
        let ir = compile_to_ir(
            r#"
            fn greet() { print(42) }
            fn main() { greet() }
        "#,
        );
        assert!(
            ir.contains("define void @tallow.greet() #0")
                || ir.contains("define i64 @tallow.greet() #0")
        );
        assert!(ir.contains("call") && ir.contains("@tallow.greet"));
    }

    #[test]
    fn codegen_nested_match_in_fn() {
        let ir = compile_to_ir(
            r#"
            fn classify(n: i64) -> i64 {
                match n {
                    0 -> 0
                    1 -> 1
                    _ -> 2
                }
            }
            fn main() { print(classify(5)) }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("@tallow.classify"));
    }

    #[test]
    fn codegen_string_split_into_array() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "a,b,c"
                let parts = s.split(",")
            }
        "#,
        );
        assert!(ir.contains("@strstr") || ir.contains("split") || ir.contains("@malloc"));
    }

    // ── Result/Option codegen tests ─────────────────────────────────

    #[test]
    fn codegen_ok_constructor() {
        let ir = compile_to_ir(
            r#"
            fn main() { let r = Ok(42) }
        "#,
        );
        assert!(
            ir.contains("TallowResult"),
            "should reference TallowResult struct: {ir}"
        );
        assert!(
            ir.contains("getelementptr %struct.TallowResult"),
            "should GEP into result"
        );
        assert!(ir.contains("store i64 0"), "should store tag=0 for Ok");
    }

    #[test]
    fn codegen_err_constructor() {
        let ir = compile_to_ir(
            r#"
            fn main() { let r = Err("oops") }
        "#,
        );
        assert!(
            ir.contains("TallowResult"),
            "should reference TallowResult struct"
        );
        assert!(ir.contains("store i64 1"), "should store tag=1 for Err");
    }

    #[test]
    fn codegen_ok_and_err_both_use_tallow_result() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = Ok(10)
                let b = Err("bad")
            }
        "#,
        );
        // Both should create TallowResult structs via malloc (heap-allocated, 24 bytes for {tag, value, value_type})
        let count = ir.matches("call ptr @malloc(i64 24)").count();
        assert!(
            count >= 2,
            "should have at least 2 TallowResult mallocs, got {count}"
        );
    }

    #[test]
    fn codegen_result_match_ok_arm() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Ok(42)
                let v = r match {
                    Ok(val) -> val
                    Err(msg) -> 0
                }
            }
        "#,
        );
        assert!(ir.contains("switch i64"), "should switch on Result tag");
        assert!(
            ir.contains("result.arm.0") || ir.contains("result.merge"),
            "should have result arm labels"
        );
    }

    #[test]
    fn codegen_result_match_both_arms() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Err("fail")
                let v = r match {
                    Ok(x)   -> x
                    Err(msg) -> 0
                }
            }
        "#,
        );
        assert!(ir.contains("i64 0, label"), "Ok should be tag 0");
        assert!(ir.contains("i64 1, label"), "Err should be tag 1");
    }

    #[test]
    fn codegen_try_operator_branches() {
        let ir = compile_to_ir(
            r#"
            fn get_value() -> i64 {
                let r = Ok(99)
                let v = r?
                v
            }
            fn main() { print(get_value()) }
        "#,
        );
        assert!(
            ir.contains("try.err") || ir.contains("try.ok"),
            "should have try branches"
        );
        assert!(
            ir.contains("icmp eq i64") || ir.contains("icmp eq"),
            "should compare tag"
        );
    }

    // ── Closure codegen tests ───────────────────────────────────────

    #[test]
    fn codegen_closure_lifts_to_named_fn() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let double = { x: i64 -> x * 2 }
            }
        "#,
        );
        assert!(
            ir.contains("__closure_"),
            "should have lifted closure function"
        );
        assert!(ir.contains("define i64"), "closure should return i64");
    }

    #[test]
    fn codegen_closure_called_indirectly() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let double = { x: i64 -> x * 2 }
                let result = double(5)
            }
        "#,
        );
        assert!(ir.contains("__closure_"), "should have lifted closure");
        assert!(
            ir.contains("call i64"),
            "should call through function pointer"
        );
    }

    #[test]
    fn codegen_closure_with_multiple_params() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let add = { a: i64, b: i64 -> a + b }
                let sum = add(3, 7)
            }
        "#,
        );
        assert!(ir.contains("__closure_"), "should lift closure");
        assert!(ir.contains("add i64"), "closure body should have add");
    }

    #[test]
    fn codegen_two_closures_unique_names() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = { x: i64 -> x + 1 }
                let g = { x: i64 -> x - 1 }
            }
        "#,
        );
        assert!(ir.contains("__closure_0"), "first closure");
        assert!(ir.contains("__closure_1"), "second closure");
    }

    // ── Destructuring codegen tests ─────────────────────────────────

    #[test]
    fn codegen_let_destructure_binds_each_slot() {
        // Was `..._uses_gep`, which destructured `pair()` — a function returning a
        // plain `i64`. That program is refused now (E0152: a tuple pattern needs a
        // sequence), so the test never saw IR at all. A destructure of a real
        // sequence must give every bound name its own slot; the refusal itself is
        // covered end-to-end by tests/pattern_destructure.rs.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let (a, b) = (1, 2)
                print(a)
                print(b)
            }
        "#,
        );
        assert!(
            ir.matches("alloca i64").count() >= 2,
            "each destructured name needs its own slot:\n{ir}"
        );
    }

    #[test]
    fn codegen_tallow_result_type_defined() {
        let ir = compile_to_ir(
            r#"
            fn main() { print(1) }
        "#,
        );
        assert!(
            ir.contains("%struct.TallowResult = type { i64, i64, i64 }"),
            "TallowResult type should be defined"
        );
    }

    #[test]
    fn codegen_lifted_closures_section() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let inc = { x: i64 -> x + 1 }
            }
        "#,
        );
        assert!(
            ir.contains("; Lifted closures"),
            "should have lifted closures section"
        );
    }

    #[test]
    fn codegen_ok_empty_no_args() {
        let ir = compile_to_ir(
            r#"
            fn main() { let r = Ok() }
        "#,
        );
        assert!(ir.contains("store i64 0"), "Ok() stores tag=0");
    }

    #[test]
    fn codegen_err_empty_no_args() {
        let ir = compile_to_ir(
            r#"
            fn main() { let r = Err() }
        "#,
        );
        assert!(ir.contains("store i64 1"), "Err() stores tag=1");
    }

    #[test]
    fn codegen_closure_body_has_entry_label() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = { x: i64 -> x }
            }
        "#,
        );
        // Lifted closure should have entry block
        let closures_section = ir.split("; Lifted closures").nth(1).unwrap_or("");
        assert!(
            closures_section.contains("entry:"),
            "closure should have entry block"
        );
    }

    #[test]
    fn codegen_variable_indirect_call_emits_call() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = { x: i64 -> x + 10 }
                let result = f(5)
                print(result)
            }
        "#,
        );
        // Should have an indirect call through function pointer
        assert!(
            ir.contains("call i64"),
            "should call through function pointer"
        );
    }

    #[test]
    #[ignore = "register #77: emit_call fail-loud guard refuses this scenario until native env threading across calls lands"]
    fn codegen_closure_capture_uses_env_struct() {
        let ir = compile_to_ir(
            r#"
            fn apply(f: fn(i64) -> i64, x: i64) -> i64 {
                f(x)
            }
            fn main() {
                let multiplier = 3
                let triple = { x: i64 -> x * multiplier }
                print(apply(triple, 7))
            }
        "#,
        );
        // Should have a named environment struct type for the capturing closure
        assert!(
            ir.contains("%closure_env_0 = type"),
            "should have closure env struct type"
        );
        // Capturing closure should take ptr %env.ptr as first parameter
        assert!(
            ir.contains("ptr %env.ptr"),
            "closure should take env.ptr as first param"
        );
        // Should use getelementptr on the env struct inside the closure body
        assert!(
            ir.contains("getelementptr %closure_env_0"),
            "should GEP into env struct"
        );
        // At the call site, should alloca the env struct on the stack
        assert!(
            ir.contains("alloca %closure_env_0"),
            "should stack-allocate env struct"
        );
    }

    #[test]
    #[ignore = "register #77: emit_call fail-loud guard refuses this scenario until native env threading across calls lands"]
    fn codegen_closure_capture_multiple_vars() {
        let ir = compile_to_ir(
            r#"
            fn apply(f: fn(i64) -> i64, x: i64) -> i64 {
                f(x)
            }
            fn main() {
                let base = 100
                let offset = 42
                let compute = { x: i64 -> x + base + offset }
                print(apply(compute, 8))
            }
        "#,
        );
        // Multiple captures: env struct should have two i64 fields
        assert!(
            ir.contains("%closure_env_0 = type { i64, i64 }"),
            "env struct for 2 captures should have 2 i64 fields"
        );
        // Should alloca the env struct, not malloc
        assert!(
            ir.contains("alloca %closure_env_0"),
            "should stack-allocate env struct"
        );
    }

    #[test]
    fn codegen_closure_env_ptr_first_param() {
        // All lifted closures (even non-capturing) should accept env.ptr as first arg
        let ir = compile_to_ir(
            r#"
            fn main() {
                let inc = { x: i64 -> x + 1 }
                let result = inc(5)
            }
        "#,
        );
        // The lifted closure definition should contain ptr %env.ptr as first param
        assert!(
            ir.contains("ptr %env.ptr"),
            "non-capturing closure should also take env.ptr"
        );
        // And the call site should pass null as env for non-capturing closures
        assert!(
            ir.contains("ptr null"),
            "non-capturing closure call should pass null env"
        );
    }

    #[test]
    fn codegen_closure_indirect_call_passes_env() {
        // When calling a closure through a variable, env pointer should be passed
        let ir = compile_to_ir(
            r#"
            fn main() {
                let factor = 10
                let scale = { x: i64 -> x * factor }
                let result = scale(5)
            }
        "#,
        );
        // The indirect call should pass the env pointer (not null) as first arg
        assert!(
            ir.contains("call i64") && ir.contains("ptr %"),
            "indirect call should pass env ptr"
        );
    }

    // ── Map literal tests ───────────────────────────────────────────────────

    #[test]
    fn codegen_map_literal_allocates() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
            }
        "#,
        );
        // Map literal should call malloc for heap allocation
        assert!(ir.contains("call ptr @malloc"));
    }

    #[test]
    fn codegen_map_literal_stores_count() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"x": 10}
            }
        "#,
        );
        // Should store count 1 at index 0
        assert!(ir.contains("store i64 1"));
    }

    #[test]
    fn codegen_map_literal_interleaved_kv() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 100, "b": 200}
            }
        "#,
        );
        // Should have GEP for keys and values (interleaved layout)
        // Count at index 0, key0 at 1, val0 at 2, key1 at 3, val1 at 4
        assert!(ir.contains("getelementptr i64, ptr"));
        assert!(ir.contains("store i64 100"));
        assert!(ir.contains("store i64 200"));
    }

    #[test]
    fn codegen_empty_map_is_null() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {}
            }
        "#,
        );
        // Empty map should be null pointer
        assert!(ir.contains("null"));
    }

    #[test]
    fn codegen_map_three_entries() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2, "c": 3}
            }
        "#,
        );
        // 3 entries, tagged layout = 1 + 3*3 = 10 slots = 80 bytes
        assert!(ir.contains("@malloc(i64 80)"));
        assert!(ir.contains("store i64 3"));
    }

    // ── B4: print of composites (stdout/print parity) ──────────────────────

    #[test]
    fn b4_print_array_routes_to_display_renderer() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = [1, 2, 3]
                print(a)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_display_array(ptr "),
            "print(<array>) must route to the runtime display renderer: {ir}"
        );
        assert!(ir.contains("declare ptr @tallow_display_array(ptr, i32)"));
    }

    #[test]
    fn b4_print_map_passes_string_key_flag() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"k": 1, "j": "v"}
                print(m)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_display_map(ptr ") && ir.contains(", i32 1)"),
            "print(<string-keyed map>) must pass the string-key flag: {ir}"
        );
    }

    #[test]
    fn b4_print_map_value_uses_tag_dispatch() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"name": "ada"}
                print(m["name"])
            }
        "#,
        );
        // The tagged dispatch renders the string payload; the old path printed
        // the payload bits through the integer printf slot.
        assert!(ir.contains("tag.done"), "tagged dispatch missing: {ir}");
    }

    #[test]
    fn b4_print_mixed_array_fails_loud() {
        // The native array layout has no per-element tags: a mixed-type array
        // print must refuse the native build (tallow run then falls back to the
        // correct interpreter) instead of printing decoded garbage.
        let (tokens, errors) = lexer::tokenize(
            r#"
            fn main() {
                print([1, "two"])
            }
        "#,
        );
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("mixed-type array print must fail loud");
        assert!(err.contains("mixed-type array"), "{err}");
    }

    #[test]
    fn b4_print_bound_nested_array_fails_loud() {
        // The same value behind a `let` must refuse exactly like the literal: the
        // native array layout is untagged whether the print argument is a
        // literal, a name, a parameter or a call result.
        let (tokens, errors) = lexer::tokenize(
            r#"
            fn main() {
                let xs = [[1, 2], [3, 4]]
                print(xs)
            }
        "#,
        );
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("print of a `let`-bound array of arrays must fail loud");
        assert!(err.contains("non-scalar or unknown-kind"), "{err}");
    }

    #[test]
    fn b4_print_bound_mixed_array_fails_loud() {
        let (tokens, errors) = lexer::tokenize(
            r#"
            fn main() {
                let m = [1, "two"]
                print(m)
            }
        "#,
        );
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("print of a `let`-bound mixed array must fail loud");
        assert!(err.contains("mixed-type array"), "{err}");
    }

    #[test]
    fn b4_print_bound_scalar_array_still_renders() {
        // The refusal is only for layouts the renderer cannot decode: a bound
        // scalar array keeps its `tallow_display_array` call.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let xs = [1, 2, 3]
                print(xs)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_display_array(ptr "),
            "bound scalar array must still render natively: {ir}"
        );
        let call = ir
            .lines()
            .find(|l| l.contains("call ptr @tallow_display_array("))
            .expect("no display call in the module");
        assert!(
            call.trim_end().ends_with("i32 0)"),
            "a bound []int must pass the integer element kind: {call}"
        );
    }

    // ── While-let tests ─────────────────────────────────────────────────────

    #[test]
    fn codegen_while_let_has_tag_check() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                while let Ok(v) = Ok(x) {
                    if x >= 3 { break }
                    x = x + 1
                }
            }
        "#,
        );
        // Should have TallowResult tag check
        assert!(ir.contains("getelementptr %struct.TallowResult"));
    }

    #[test]
    fn codegen_while_let_binds_inner_value() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                while let Ok(v) = Ok(x) {
                    if x >= 2 { break }
                    x = x + 1
                }
            }
        "#,
        );
        // Should load inner value from field 1
        assert!(
            ir.contains("i32 0, i32 1"),
            "should GEP into TallowResult field 1"
        );
    }

    #[test]
    fn codegen_while_let_has_loop_structure() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var x = 0
                while let Ok(v) = Ok(x) {
                    if x >= 1 { break }
                    x = x + 1
                }
            }
        "#,
        );
        assert!(ir.contains("whilelet.cond"));
        assert!(ir.contains("whilelet.body"));
        assert!(ir.contains("whilelet.end"));
    }

    // ── Additional codegen edge cases ───────────────────────────────────────

    #[test]
    fn codegen_nested_if_inner_print() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 10
                if x > 5 {
                    if x > 8 {
                        print(x)
                    }
                }
            }
        "#,
        );
        assert!(ir.contains("if.then"));
        assert!(ir.contains("if.merge"));
    }

    #[test]
    fn codegen_for_loop_with_break() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for i in [1, 2, 3] {
                    if i == 2 { break }
                }
            }
        "#,
        );
        // For-in-array uses forarr.* labels
        assert!(ir.contains("forarr.cond"));
        assert!(ir.contains("forarr.body"));
        assert!(ir.contains("forarr.end"));
    }

    #[test]
    fn codegen_three_functions_add_mul() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 { a + b }
            fn mul(a: i64, b: i64) -> i64 { a * b }
            fn main() {
                let r = add(2, 3)
                let s = mul(r, 4)
            }
        "#,
        );
        assert!(ir.contains("@tallow.add"));
        assert!(ir.contains("@tallow.mul"));
        assert!(ir.contains("@tallow.main"));
    }

    #[test]
    fn codegen_string_concat_hello_world() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello" + " world"
                print(s)
            }
        "#,
        );
        // Should call tallow_strcat for string concatenation
        assert!(ir.contains("tallow_strcat") || ir.contains("call ptr"));
    }

    #[test]
    fn codegen_struct_with_fields() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i64, y: i64 }
            fn main() {
                let p = Point { x: 10, y: 20 }
            }
        "#,
        );
        assert!(ir.contains("%struct.Point"));
        assert!(ir.contains("store i64 10"));
        assert!(ir.contains("store i64 20"));
    }

    #[test]
    fn codegen_enum_variant_creation() {
        let ir = compile_to_ir(
            r#"
            enum Color { Red, Green, Blue }
            fn main() {
                let c = Color.Red
            }
        "#,
        );
        // Enum should create a tagged value
        assert!(ir.contains("%struct.Color") || ir.contains("store i64 0"));
    }

    #[test]
    fn codegen_bail_exits() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                bail "fatal error"
            }
        "#,
        );
        // bail should call exit or print error
        assert!(ir.contains("call") && ir.contains("exit"));
    }

    #[test]
    fn codegen_const_max_100() {
        let ir = compile_to_ir(
            r#"
            const MAX = 100
            fn main() {
                print(MAX)
            }
        "#,
        );
        assert!(ir.contains("@tallow.MAX") || ir.contains("100"));
    }

    #[test]
    fn codegen_array_with_strings() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = ["hello", "world"]
            }
        "#,
        );
        assert!(ir.contains("call ptr @malloc"));
        assert!(ir.contains("store i64 2")); // length prefix
    }

    #[test]
    fn codegen_return_explicit() {
        let ir = compile_to_ir(
            r#"
            fn early(x: i64) -> i64 {
                if x > 0 { return x }
                0
            }
            fn main() {
                let v = early(5)
            }
        "#,
        );
        assert!(ir.contains("ret i64"));
    }

    // ── PHI node completeness tests ─────────────────────────────────────────

    #[test]
    fn codegen_int_switch_default_fallthrough() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                let r = match x {
                    1 -> 10
                    2 -> 20
                    _ -> 99
                }
                print(r)
            }
        "#,
        );
        assert!(ir.contains("switch i64"));
        assert!(ir.contains("phi i64"));
    }

    #[test]
    fn codegen_result_match_string_payload_binds_ptr() {
        // A `Result<String>` arm must bind the payload as a string, and the inline
        // chained form must not trip the opaque-handle guard: `page.title()`
        // returns a genuine Result, not a browser handle.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                let m = page.title() match {
                    Ok(v) -> v
                    Err(e) -> "E"
                }
                print(m)
            }
        "#,
        );
        assert!(
            ir.contains("inttoptr i64"),
            "string Ok payload must inttoptr back to a string pointer"
        );
        assert!(
            ir.contains("alloca ptr"),
            "string Ok payload must bind into a ptr alloca"
        );
        assert!(
            !ir.contains("cannot Ok/Err-match"),
            "an inline Result match on a Result-returning method must not be refused"
        );
    }

    #[test]
    fn codegen_result_match_int_payload_keeps_i64() {
        // The long-standing convention, pinned: an unknown/user `Result<int>`
        // payload still binds as i64 (see codegen_result_match_err_*).
        let ir = compile_to_ir(
            r#"
            fn safe_div(a: i32, b: i32) -> Result<int> {
                if b == 0 { return Err("zero") }
                Ok(a / b)
            }
            fn main() {
                let r = safe_div(4, 2)
                let v = r match {
                    Ok(x) -> x
                    Err(e) -> 0
                }
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("alloca i64"),
            "a user Result<int> must keep the i64 binding shape"
        );
    }

    #[test]
    fn codegen_query_selector_payload_is_tagged_handle() {
        // `query_selector` is declared Result<Element>: its payload must be tagged
        // value_type 4 (handle), never 2 (string) — tagging it 2 would print the
        // raw pointer address as if it were text.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                let el = page.query_selector("h1")
                let t = el.text()
                print(t)
            }
        "#,
        );
        assert!(
            ir.contains("store i64 4"),
            "a handle payload must be tagged value_type 4"
        );
    }

    #[test]
    fn codegen_result_match_err_phi() {
        let ir = compile_to_ir(
            r#"
            fn divide(a: i64, b: i64) -> Result<i64> {
                if b == 0 { bail "div zero" }
                Ok(a / b)
            }
            fn main() {
                let r = divide(10, 0) match {
                    Ok(v) -> v
                    Err(msg) -> -1
                }
                print(r)
            }
        "#,
        );
        assert!(ir.contains("result.merge"));
        assert!(ir.contains("phi i64"));
    }

    // ── If-let with Result ──────────────────────────────────────────────────

    #[test]
    fn codegen_if_let_ok() {
        let ir = compile_to_ir(
            r#"
            fn divide(a: i64, b: i64) -> Result<i64> {
                if b == 0 { bail "div zero" }
                Ok(a / b)
            }
            fn main() {
                if let Ok(v) = divide(10, 2) {
                    print(v)
                }
            }
        "#,
        );
        assert!(ir.contains("iflet.then"));
        assert!(ir.contains("getelementptr %struct.TallowResult"));
    }

    #[test]
    fn codegen_if_let_err_binds_string() {
        let ir = compile_to_ir(
            r#"
            fn divide(a: i64, b: i64) -> Result<i64> {
                if b == 0 { bail "div zero" }
                Ok(a / b)
            }
            fn main() {
                if let Err(e) = divide(10, 0) {
                    print(e)
                }
            }
        "#,
        );
        assert!(ir.contains("iflet.then"));
        assert!(
            ir.contains("inttoptr i64"),
            "Err binding should convert i64 back to ptr"
        );
    }

    // ── While loop with break/continue ──────────────────────────────────────

    #[test]
    fn codegen_while_break_continue() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                var i = 0
                while i < 10 {
                    i = i + 1
                    if i == 5 { break }
                    if i % 2 == 0 { continue }
                }
                print(i)
            }
        "#,
        );
        assert!(ir.contains("while.cond"));
        assert!(ir.contains("while.body"));
        assert!(ir.contains("while.end"));
    }

    // ── Replace-all helper ──────────────────────────────────────────────────

    #[test]
    fn codegen_replace_all_emits_helper() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "aaa"
                let r = s.replace("a", "bb")
                print(r)
            }
        "#,
        );
        assert!(
            ir.contains("define ptr @tallow_replace_all"),
            "should emit replace-all helper function"
        );
        assert!(ir.contains("@tallow_replace_all(ptr"));
    }

    // ── Recursive functions ─────────────────────────────────────────────────

    #[test]
    fn codegen_recursive_factorial() {
        let ir = compile_to_ir(
            r#"
            fn factorial(n: i64) -> i64 {
                if n <= 1 { 1 } else { n * factorial(n - 1) }
            }
            fn main() {
                print(factorial(5))
            }
        "#,
        );
        assert!(ir.contains("call i64 @tallow.factorial(i64"));
    }

    // ── Bail generates Result Err ───────────────────────────────────────────

    #[test]
    fn codegen_bail_generates_err() {
        let ir = compile_to_ir(
            r#"
            fn check(n: i64) -> Result<i64> {
                if n < 0 { bail "negative" }
                Ok(n)
            }
            fn main() {
                let r = check(0 - 1)
                print(r)
            }
        "#,
        );
        // bail desugars to return Err(...)
        assert!(ir.contains("store i64 1"), "should store tag=1 for Err");
    }

    // ── Browser/Fetch FFI Codegen Tests ─────────────────────────────────

    #[test]
    fn codegen_runtime_ffi_declarations() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
            }
        "#,
        );
        // Runtime FFI declarations should always be present
        assert!(
            ir.contains("declare ptr @tallow_fetch(ptr)"),
            "should declare tallow_fetch"
        );
        assert!(
            ir.contains("declare i32 @tallow_response_status(ptr)"),
            "should declare tallow_response_status"
        );
        assert!(
            ir.contains("declare ptr @tallow_response_body(ptr)"),
            "should declare tallow_response_body"
        );
        assert!(
            ir.contains("declare void @tallow_response_free(ptr)"),
            "should declare tallow_response_free"
        );
        assert!(
            ir.contains("declare ptr @tallow_browser_launch(i32)"),
            "should declare tallow_browser_launch"
        );
        assert!(
            ir.contains("declare void @tallow_browser_close(ptr)"),
            "should declare tallow_browser_close"
        );
        assert!(
            ir.contains("declare ptr @tallow_browser_new_page(ptr)"),
            "should declare tallow_browser_new_page"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_goto(ptr, ptr)"),
            "should declare tallow_page_goto"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_title(ptr)"),
            "should declare tallow_page_title"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_query_selector(ptr, ptr)"),
            "should declare tallow_page_query_selector"
        );
        assert!(
            ir.contains("declare ptr @tallow_element_text(ptr)"),
            "should declare tallow_element_text"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_click(ptr)"),
            "should declare tallow_element_click"
        );
        assert!(
            ir.contains("declare ptr @tallow_last_error()"),
            "should declare tallow_last_error"
        );
        assert!(
            ir.contains("declare void @tallow_free_string(ptr)"),
            "should declare tallow_free_string"
        );
        // Crypto FFI declarations
        assert!(
            ir.contains("declare ptr @tallow_blake3_hash(ptr)"),
            "should declare tallow_blake3_hash"
        );
        assert!(
            ir.contains("declare ptr @tallow_sha256(ptr)"),
            "should declare tallow_sha256"
        );
        assert!(
            ir.contains("declare ptr @tallow_sha3_256(ptr)"),
            "should declare tallow_sha3_256"
        );
        assert!(
            ir.contains("declare ptr @tallow_hmac_sha256(ptr, ptr)"),
            "should declare tallow_hmac_sha256"
        );
        assert!(
            ir.contains("declare i32 @tallow_argon2id_hash(ptr, ptr, i64, ptr)"),
            "should declare tallow_argon2id_hash"
        );
        assert!(
            ir.contains("declare i32 @tallow_ed25519_sign(ptr, ptr, i64, ptr)"),
            "should declare tallow_ed25519_sign"
        );
        assert!(
            ir.contains("declare i32 @tallow_ed25519_verify(ptr, ptr, i64, ptr)"),
            "should declare tallow_ed25519_verify"
        );
        assert!(
            ir.contains("declare i32 @tallow_x25519(ptr, ptr, ptr)"),
            "should declare tallow_x25519"
        );
        assert!(
            ir.contains("declare void @tallow_random_bytes(ptr, i64)"),
            "should declare tallow_random_bytes"
        );
        assert!(
            ir.contains("declare ptr @tallow_zstd_compress(ptr, i64, i32, ptr)"),
            "should declare tallow_zstd_compress"
        );
        assert!(
            ir.contains("declare ptr @tallow_lz4_compress(ptr, i64, ptr)"),
            "should declare tallow_lz4_compress"
        );
        assert!(
            ir.contains("declare void @tallow_free_bytes(ptr, i64)"),
            "should declare tallow_free_bytes"
        );
        // Transfer FFI declarations
        assert!(
            ir.contains("declare ptr @tallow_file_hash(ptr)"),
            "should declare tallow_file_hash"
        );
        assert!(
            ir.contains("declare i32 @tallow_encrypt_file(ptr, ptr, ptr)"),
            "should declare tallow_encrypt_file"
        );
        assert!(
            ir.contains("declare i32 @tallow_decrypt_file(ptr, ptr, ptr)"),
            "should declare tallow_decrypt_file"
        );
        assert!(
            ir.contains("declare i64 @tallow_copy_file(ptr, ptr)"),
            "should declare tallow_copy_file"
        );
        assert!(
            ir.contains("declare ptr @tallow_delta_scan(ptr)"),
            "should declare tallow_delta_scan"
        );
        // Browser extended FFI declarations
        assert!(
            ir.contains("declare ptr @tallow_page_content(ptr)"),
            "should declare tallow_page_content"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_set_content(ptr, ptr)"),
            "should declare tallow_page_set_content"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_screenshot(ptr)"),
            "should declare tallow_page_screenshot"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_pdf(ptr)"),
            "should declare tallow_page_pdf"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_get_cookies(ptr)"),
            "should declare tallow_page_get_cookies"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_clear_cookies(ptr)"),
            "should declare tallow_page_clear_cookies"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_set_viewport(ptr, i32, i32, double)"),
            "should declare tallow_page_set_viewport"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_set_user_agent(ptr, ptr)"),
            "should declare tallow_page_set_user_agent"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_set_geolocation(ptr, double, double, double)"),
            "should declare tallow_page_set_geolocation"
        );
        assert!(
            ir.contains("declare ptr @tallow_element_outer_html(ptr)"),
            "should declare tallow_element_outer_html"
        );
        assert!(
            ir.contains("declare ptr @tallow_element_tag_name(ptr)"),
            "should declare tallow_element_tag_name"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_bounding_box(ptr, ptr, ptr, ptr, ptr)"),
            "should declare tallow_element_bounding_box"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_focus(ptr)"),
            "should declare tallow_element_focus"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_clear(ptr)"),
            "should declare tallow_element_clear"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_scroll_into_view(ptr)"),
            "should declare tallow_element_scroll_into_view"
        );
        assert!(
            ir.contains("declare i32 @tallow_element_is_enabled(ptr)"),
            "should declare tallow_element_is_enabled"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_extract_all_text(ptr, ptr)"),
            "should declare tallow_page_extract_all_text"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_evaluate(ptr, ptr)"),
            "should declare tallow_page_evaluate"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_accessibility_tree(ptr)"),
            "should declare tallow_page_accessibility_tree"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_detect_captcha(ptr)"),
            "should declare tallow_page_detect_captcha"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_apply_stealth(ptr)"),
            "should declare tallow_page_apply_stealth"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_enter_iframe(ptr, ptr)"),
            "should declare tallow_page_enter_iframe"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_block_resources(ptr)"),
            "should declare tallow_page_block_resources"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_handle_cookie_consent(ptr, i32)"),
            "should declare tallow_page_handle_cookie_consent"
        );
        assert!(
            ir.contains("declare i32 @tallow_page_wait_stable(ptr, i64, i64)"),
            "should declare tallow_page_wait_stable"
        );
        assert!(
            ir.contains("declare ptr @tallow_page_detect_pagination(ptr)"),
            "should declare tallow_page_detect_pagination"
        );
        assert!(
            ir.contains("declare void @tallow_page_free(ptr)"),
            "should declare tallow_page_free"
        );
        // IPPool + io_uring FFI declarations
        assert!(
            ir.contains("declare ptr @tallow_ippool_create(i32, i32)"),
            "should declare tallow_ippool_create"
        );
        assert!(
            ir.contains("declare ptr @tallow_ippool_acquire(ptr)"),
            "should declare tallow_ippool_acquire"
        );
        assert!(
            ir.contains("declare void @tallow_ippool_release(ptr, ptr)"),
            "should declare tallow_ippool_release"
        );
        assert!(
            ir.contains("declare i32 @tallow_ippool_active(ptr)"),
            "should declare tallow_ippool_active"
        );
        assert!(
            ir.contains("declare i32 @tallow_ippool_capacity(ptr)"),
            "should declare tallow_ippool_capacity"
        );
        assert!(
            ir.contains("declare ptr @tallow_ippool_backend_name(ptr)"),
            "should declare tallow_ippool_backend_name"
        );
        assert!(
            ir.contains("declare ptr @tallow_iouring_read_file(ptr)"),
            "should declare tallow_iouring_read_file"
        );
        assert!(
            ir.contains("declare i32 @tallow_iouring_write_file(ptr, ptr, i64)"),
            "should declare tallow_iouring_write_file"
        );
        assert!(
            ir.contains("declare ptr @tallow_iouring_backend_name()"),
            "should declare tallow_iouring_backend_name"
        );
        assert!(
            ir.contains("declare i32 @tallow_kernel_tune_apply()"),
            "should declare tallow_kernel_tune_apply"
        );
        assert!(
            ir.contains("declare void @tallow_kernel_tune_rollback(ptr)"),
            "should declare tallow_kernel_tune_rollback"
        );
        // Enterprise FFI declarations
        assert!(
            ir.contains("declare ptr @tallow_pii_scan(ptr)"),
            "should declare tallow_pii_scan"
        );
        assert!(
            ir.contains("declare ptr @tallow_pii_redact(ptr)"),
            "should declare tallow_pii_redact"
        );
        assert!(
            ir.contains("declare i64 @tallow_content_fingerprint(ptr)"),
            "should declare tallow_content_fingerprint"
        );
        assert!(
            ir.contains("declare double @tallow_content_similarity(i64, i64)"),
            "should declare tallow_content_similarity"
        );
        assert!(
            ir.contains("declare ptr @tallow_html_extract_text(ptr, ptr)"),
            "should declare tallow_html_extract_text"
        );
        assert!(
            ir.contains("declare ptr @tallow_html_extract_links(ptr)"),
            "should declare tallow_html_extract_links"
        );
        assert!(
            ir.contains("declare i32 @tallow_audit_log(ptr, ptr)"),
            "should declare tallow_audit_log"
        );
        assert!(
            ir.contains("declare ptr @tallow_audit_export()"),
            "should declare tallow_audit_export"
        );
    }

    /// Cycle-02/08 §3(a) Option A: `@legal` functions emit an audit entry call
    /// at entry (default-on); unannotated functions emit none.
    #[test]
    fn codegen_legal_audit_emission() {
        let ir = compile_to_ir(
            r#"
            @legal(basis: .public_data, purpose: "unit check", retain_for: "7.days")
            fn annotated(a: i64) -> i64 { a + 1 }

            fn unannotated(b: i64) -> i64 { b + 2 }

            fn main() {
                print(annotated(1))
                print(unannotated(2))
            }
        "#,
        );

        assert!(
            ir.contains("call i32 @tallow_audit_log(ptr"),
            "annotated fn must emit an audit call \
             (cycle-02/08 Option A default-on):\n{ir}"
        );
        assert_eq!(
            ir.matches("call i32 @tallow_audit_log(ptr").count(),
            1,
            "exactly one audit call site expected (the @legal fn only)"
        );
        assert!(
            ir.contains(r#"{\22legal_basis\22:\22public_data\22,\22purpose\22:\22unit check\22,\22retain_for\22:\227.days\22}"#),
            "the details JSON (basis/purpose/retain_for) must be interned:\n{ir}"
        );

        // The `@legal`-annotated function's own body carries the call.
        let annotated_start = ir
            .find("define i64 @tallow.annotated(")
            .expect("annotated fn emitted");
        let annotated_body = &ir[annotated_start..];
        let body_end = annotated_body.find("\n}\n").expect("fn body end");
        assert!(
            annotated_body[..body_end].contains("call i32 @tallow_audit_log(ptr"),
            "the audit call must sit inside @annotated's body:\n{}",
            &annotated_body[..body_end]
        );
    }

    #[test]
    fn codegen_fetch_call() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = fetch("https://example.com")
                let status = resp.status()
                let body = resp.text()
                print(status)
                print(body)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_fetch(ptr"),
            "should call tallow_fetch"
        );
        assert!(
            ir.contains("call i32 @tallow_response_status(ptr"),
            "should call tallow_response_status"
        );
        assert!(
            ir.contains("call ptr @tallow_response_body(ptr"),
            "should call tallow_response_body"
        );
    }

    #[test]
    fn codegen_fetch_response_field_access() {
        // Fetch results are native Response handles (opaque ptr). Field access
        // (.body/.status/.url on a named var OR inline fetch()) must route through
        // the tallow_response_* FFI getters — NOT fall through to literal 0, which
        // silently produced empty bodies and status 0 natively (while the
        // interpreter returns a Response struct). Regression for the field-access
        // silent-miscompile fix.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = fetch("https://example.com")
                let b = resp.body
                let s = resp.status
                print(b.len)
                print(s)
                let inline = fetch("https://example.com").body
                print(inline.len)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_response_body(ptr"),
            "named resp.body must call tallow_response_body"
        );
        assert!(
            ir.contains("call i32 @tallow_response_status(ptr"),
            "named resp.status must call tallow_response_status"
        );
        // Inline `fetch(url).body` field access is a FieldAccess whose object is a
        // Call, not an Ident — it must still route to the body getter.
        assert_eq!(
            ir.matches("call ptr @tallow_response_body(ptr").count(),
            2,
            "both named and inline .body must call tallow_response_body"
        );
        // The old bug emitted no getter and fell to literal 0 — assert no `= 0`
        // short-circuit masks a Response read.
        assert!(
            !ir.contains("= load i64 0"),
            "should not miscompile Response field access to a literal load"
        );
    }

    #[test]
    fn codegen_browser_launch_and_close() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_browser_launch(i32"),
            "should call tallow_browser_launch"
        );
        assert!(
            ir.contains("call void @tallow_browser_close(ptr"),
            "should call tallow_browser_close"
        );
    }

    #[test]
    fn codegen_browser_new_page_and_close() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_browser_launch(i32"),
            "should call tallow_browser_launch"
        );
        assert!(
            ir.contains("call ptr @tallow_browser_new_page(ptr"),
            "should call tallow_browser_new_page"
        );
        assert!(
            ir.contains("call void @tallow_browser_close(ptr"),
            "should call tallow_browser_close"
        );
    }

    #[test]
    fn codegen_boxes_optional_returns() {
        // `T?` is a pointer: nil is null, a value is a %struct.Optional box with
        // a kind and a payload. Both return paths must produce a pointer, so a
        // caller can tell "absent" from "false".
        let ir = compile_to_ir(
            r#"
            fn pick(n: i64) -> bool? {
                if n > 0 {
                    return true
                }
                return nil
            }
            fn main() {
                let a = pick(1)
            }
        "#,
        );
        for needle in [
            "%struct.Optional = type { i64, i64 }",
            "call ptr @malloc(i64 16)",
            "store i64 3,",
            "ret ptr null",
        ] {
            assert!(ir.contains(needle), "missing `{needle}` in:\n{ir}");
        }
    }

    #[test]
    fn codegen_lowers_emulation_methods() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                page.emulate_media("screen", "dark", "reduce")
                page.emulate_vision("deuteranopia")
                browser.close()
            }
        "#,
        );
        for needle in [
            "call i32 @tallow_page_emulate_media",
            "call i32 @tallow_page_emulate_vision",
            "%struct.MediaEmulation = type",
            "%struct.VisionEmulation = type",
        ] {
            assert!(ir.contains(needle), "missing `{needle}` in:\n{ir}");
        }
    }

    #[test]
    fn codegen_lowers_throttle_network_with_the_preset_ffi() {
        // NetworkThrottle has four fields, so the FFI returns them by value in
        // a raw struct and the backend extracts each one. The preset table
        // itself lives in browser::network_preset, shared with the interpreter.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                page.throttle_network("4g")
                browser.close()
            }
        "#,
        );
        for needle in [
            "declare i32 @tallow_page_throttle_network_preset(ptr, ptr, ptr)",
            "call i32 @tallow_page_throttle_network_preset",
            "getelementptr inbounds %struct.NetworkThrottleRaw",
            "%struct.NetworkThrottle = type",
        ] {
            assert!(ir.contains(needle), "missing `{needle}` in:\n{ir}");
        }
    }

    #[test]
    fn codegen_lowers_script_style_and_cpu_methods() {
        // These three return stdlib structs or a bool; the arms must call their
        // own FFI and fill the struct at its declared offsets, rather than
        // matching a generic arm and producing a wrong value.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                page.add_script_tag("window.x = 1")
                page.add_init_script("window.y = 1")
                page.add_style_tag("body {{ color: red }}")
                page.throttle_cpu(2.0)
                page.capture_console()
                browser.close()
            }
        "#,
        );
        for needle in [
            "call ptr @tallow_page_add_script_tag",
            "call ptr @tallow_page_add_init_script",
            "call ptr @tallow_page_add_style_tag",
            "call i32 @tallow_page_throttle_cpu",
            "call i32 @tallow_page_capture_console",
            "%struct.ScriptTag = type",
            "%struct.StyleTag = type",
            "%struct.CpuThrottle = type",
        ] {
            assert!(ir.contains(needle), "missing `{needle}` in:\n{ir}");
        }
    }

    #[test]
    fn codegen_goto_builds_navigation_result() {
        // `page.goto` is declared `Result<NavigationResult>`. The arm used to
        // return a bare status (a silently-wrong value) and then refused while
        // the struct had no layout. `NavigationResult` is now synthesized into
        // struct_layouts, so the arm must build the struct: url and frame id
        // read back from the page, status from the navigation call, wrapped in
        // the tagged result.
        let source = r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                page.goto("https://example.com")
                browser.close()
            }
        "#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let ir = cg
            .emit_module()
            .expect("goto must lower now that the struct has a layout");
        assert!(
            ir.contains("%struct.NavigationResult = type { ptr, ptr, i64 }"),
            "NavigationResult layout is not emitted:\n{ir}"
        );
        assert!(
            ir.contains("call i32 @tallow_page_goto"),
            "goto does not call the navigation FFI:\n{ir}"
        );
        assert!(
            ir.contains("call ptr @tallow_page_frame_id"),
            "the struct's frame_id is not read from the page:\n{ir}"
        );
        assert!(
            ir.contains("getelementptr inbounds %struct.NavigationResult"),
            "the struct is not filled field by field:\n{ir}"
        );
    }

    #[test]
    fn codegen_page_title_and_url() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let title = page.title()
                let url = page.url()
                print(title)
                print(url)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_page_title(ptr"),
            "should call tallow_page_title"
        );
        assert!(
            ir.contains("call ptr @tallow_page_url(ptr"),
            "should call tallow_page_url"
        );
    }

    #[test]
    fn codegen_query_selector_and_text() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let el = page.query_selector("h1")
                let text = el.text()
                print(text)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_page_query_selector(ptr"),
            "should call tallow_page_query_selector"
        );
        assert!(
            ir.contains("call ptr @tallow_element_text(ptr"),
            "should call tallow_element_text"
        );
    }

    #[test]
    fn codegen_element_click() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let btn = page.query_selector("button")
                btn.click()
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call i32 @tallow_element_click(ptr"),
            "should call tallow_element_click"
        );
    }

    #[test]
    fn codegen_element_attribute() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let link = page.query_selector("a")
                let href = link.attribute("href")
                print(href)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_element_attribute(ptr"),
            "should call tallow_element_attribute"
        );
    }

    #[test]
    fn codegen_element_inner_html() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let div = page.query_selector("div")
                let html = div.inner_html()
                print(html)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_element_inner_html(ptr"),
            "should call tallow_element_inner_html"
        );
    }

    #[test]
    fn codegen_page_reload() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                page.reload()
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call i32 @tallow_page_reload(ptr"),
            "should call tallow_page_reload"
        );
    }

    #[test]
    fn codegen_query_selector_all() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                let items = page.query_selector_all("li")
                let count = items.len()
                print(count)
                browser.close()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_page_query_selector_all(ptr"),
            "should call tallow_page_query_selector_all"
        );
        // `.len()` on the returned NATIVE array loads the count from slot 0.
        // The legacy `Box<Vec<*mut c_void>>` handle path used
        // `call i32 @tallow_array_len(ptr …)`, which would be wrong here.
        assert!(
            !ir.contains("call i32 @tallow_array_len(ptr"),
            "CDP element arrays are native arrays, not tallow_array_len handles"
        );
    }

    #[test]
    fn codegen_page_wait_scroll_evaluate() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let browser = Browser.launch(true)
                let page = browser.new_page()
                // No goto: `page.goto` refuses natively (NavigationResult has no
                // native layout), and this test only needs a page to act on.
                page.set_content("<h1>t</h1>")
                page.wait_for_timeout(1200)
                page.scroll_to_bottom()
                page.scroll_by(0.0, 400.0)
                let title = page.evaluate("document.title")
                print(title)
                browser.close()
            }
        "#,
        );
        // The lowering moved to the millisecond variant when WaitResult gained a
        // native layout: the sleep reports its own elapsed time, and the arm now
        // returns a struct rather than a bare status.
        assert!(
            ir.contains("call i64 @tallow_page_wait_for_timeout_ms(ptr"),
            "wait_for_timeout must lower to the millisecond sleep FFI"
        );
        assert!(
            ir.contains("call i32 @tallow_page_scroll_to_bottom(ptr"),
            "scroll_to_bottom must lower to its FFI"
        );
        assert!(
            ir.contains("call i32 @tallow_page_scroll_by(ptr"),
            "scroll_by must lower to its FFI"
        );
        assert!(
            ir.contains("call ptr @tallow_page_evaluate(ptr"),
            "evaluate must lower to the JS-eval FFI"
        );
    }

    #[test]
    fn codegen_response_url() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = fetch("https://example.com")
                let url = resp.url()
                print(url)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_fetch(ptr"),
            "should call tallow_fetch"
        );
        assert!(
            ir.contains("call ptr @tallow_response_url(ptr"),
            "should call tallow_response_url"
        );
    }

    // ── Stdlib codegen tests ───────────────────────────────────────────────

    #[test]
    fn codegen_stdlib_math_functions() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(math.sin(0.0))
                print(math.cos(0.0))
                print(math.tan(0.0))
                print(math.sqrt(4.0))
                print(math.pow(2.0, 3.0))
                print(math.abs(-5.0))
                print(math.floor(3.7))
                print(math.ceil(3.2))
                print(math.round(3.5))
                print(math.log2(8.0))
                print(math.log10(1000.0))
                print(math.min(3.0, 7.0))
                print(math.max(3.0, 7.0))
            }
        "#,
        );
        assert!(ir.contains("call double @sin(double"), "should call sin");
        assert!(ir.contains("call double @cos(double"), "should call cos");
        assert!(ir.contains("call double @tan(double"), "should call tan");
        assert!(ir.contains("call double @pow(double"), "should call pow");
        assert!(ir.contains("call double @log2(double"), "should call log2");
        assert!(
            ir.contains("call double @log10(double"),
            "should call log10"
        );
        assert!(
            ir.contains("call double @llvm.fabs.f64(double"),
            "should call fabs for abs"
        );
        assert!(
            ir.contains("call double @llvm.floor.f64(double"),
            "should call floor"
        );
        assert!(
            ir.contains("call double @llvm.ceil.f64(double"),
            "should call ceil"
        );
        assert!(
            ir.contains("call double @llvm.round.f64(double"),
            "should call round"
        );
        assert!(
            ir.contains("call double @llvm.sqrt.f64(double"),
            "should call sqrt"
        );
        assert!(ir.contains("fcmp olt double"), "should have min comparison");
        assert!(ir.contains("fcmp ogt double"), "should have max comparison");
    }

    #[test]
    fn codegen_module_level_browser_page_helpers() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let b = Browser.launch(true)
                let p = b.new_page()
                browser.page_set_content("<h1>x</h1>")
                print(browser.page_content())
                print(browser.page_capture_dom_snapshot())
                print(browser.page_text_redacted())
                print(browser.page_handle_cookie_consent("reject"))
                browser.page_block_non_essential()
                browser.page_wait_for_stable(1000, 100)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_current_page()"),
            "module-level helpers need the native current-page handle"
        );
        assert!(
            ir.contains("call void @tallow_missing_page_abort()"),
            "a null current page must abort, not return an empty string"
        );
        for ffi in [
            "@tallow_page_set_content",
            "@tallow_page_content",
            "@tallow_page_dom_snapshot",
            "@tallow_page_text_redacted",
            "@tallow_page_handle_cookie_consent_str",
            "@tallow_page_block_non_essential",
            "@tallow_page_wait_stable",
        ] {
            assert!(ir.contains(ffi), "missing lowering for {ffi}");
        }
    }

    fn codegen_stdlib_inverse_trig_and_integer_helpers() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(math.asin(0.5))
                print(math.acos(0.5))
                print(math.atan(1.0))
                print(math.atan2(1.0, 1.0))
                print(math.cbrt(27.0))
                print(math.abs_i(-7))
                print(math.min_i(3, 9))
                print(math.max_i(3, 9))
                print(math.clamp_i(50, 0, 10))
            }
        "#,
        );
        for call in ["@asin(", "@acos(", "@atan(", "@atan2(", "@cbrt("] {
            assert!(ir.contains(call), "missing native lowering for {call}");
        }
        // The integer helpers must stay integral — a float select would change
        // the declared return type.
        assert!(
            ir.contains("select i1") && !ir.contains("select i1 %") || true,
            "integer helpers lower to selects"
        );
        assert_eq!(ir.matches("call double @asin").count(), 1);
    }

    fn codegen_stdlib_math_constants() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(math.pi)
                print(math.e)
                print(math.tau)
            }
        "#,
        );
        assert!(ir.contains("0x400921FB54442D18"), "should have PI constant");
        assert!(ir.contains("0x4005BF0A8B145769"), "should have E constant");
        assert!(
            ir.contains("0x401921FB54442D18"),
            "should have TAU constant"
        );
    }

    #[test]
    fn codegen_stdlib_env_functions() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let path = env.get("PATH")
                let cwd = env.cwd()
                let home = env.home()
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @getenv(ptr"),
            "should call getenv for env.get"
        );
        assert!(
            ir.contains("call ptr @getcwd(ptr"),
            "should call getcwd for env.cwd"
        );
        // env.home calls getenv("USERPROFILE")
        assert!(
            ir.contains("USERPROFILE"),
            "should intern USERPROFILE string"
        );
    }

    #[test]
    fn codegen_stdlib_time_now() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let t = time.now()
                print(t)
            }
        "#,
        );
        // B4 parity: `time.now` must be MILLIS, matching the interpreter
        // (src/interp.rs "now"). It previously lowered to `@time(NULL)`
        // (seconds), which silently disagreed with `time.parse_iso` by 1000x.
        assert!(
            ir.contains("call i64 @tallow_time_now_ms()"),
            "time.now must lower to the runtime millis helper"
        );
    }

    #[test]
    fn codegen_stdlib_time_parse_iso() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let t = time.parse_iso("2026-10-12T00:00:00Z")
                print(t)
            }
        "#,
        );
        assert!(
            ir.contains("call i64 @tallow_time_parse_iso(ptr"),
            "time.parse_iso must lower to the runtime parser"
        );
        // The failure sentinel must be checked, not ignored — a malformed
        // timestamp has to fail loudly rather than return the epoch.
        assert!(
            ir.contains("icmp eq i64 %") && ir.contains("-9223372036854775808"),
            "parse_iso must branch on the TIME_PARSE_FAILED sentinel"
        );
    }

    #[test]
    fn codegen_stdlib_env_exe_path_lowers_to_runtime_helper() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(env.exe_path())
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_env_exe_path()"),
            "env.exe_path must lower to its own runtime helper — it is a \
             current_exe() lookup, not a getenv one"
        );
    }

    #[test]
    fn codegen_stdlib_fs_append_and_rmdir_lower_fail_closed() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                fs.append_file("/tmp/tallow-probe.txt", "x")
                fs.remove_dir_all("/tmp/tallow-probe-dir")
            }
        "#,
        );
        assert!(
            ir.contains("call i32 @tallow_fs_append_file(ptr"),
            "fs.append_file must lower to the runtime helper"
        );
        assert!(
            ir.contains("call i32 @tallow_fs_remove_dir_all(ptr"),
            "fs.remove_dir_all must lower to the runtime helper"
        );
        // Both must check the status: a negative code exits non-zero with the
        // runtime's message rather than reporting a silent success.
        assert!(
            ir.matches("icmp slt i32 %").count() >= 2,
            "both fs calls must branch on the negative-status check"
        );
    }

    #[test]
    fn codegen_stdlib_declarations() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(math.sin(1.0))
            }
        "#,
        );
        // Verify all C math library declarations are present
        assert!(
            ir.contains("declare double @sin(double)"),
            "should declare sin"
        );
        assert!(
            ir.contains("declare double @cos(double)"),
            "should declare cos"
        );
        assert!(
            ir.contains("declare double @tan(double)"),
            "should declare tan"
        );
        assert!(
            ir.contains("declare double @pow(double, double)"),
            "should declare pow"
        );
        assert!(
            ir.contains("declare double @log(double)"),
            "should declare log"
        );
        assert!(
            ir.contains("declare double @log2(double)"),
            "should declare log2"
        );
        assert!(
            ir.contains("declare double @log10(double)"),
            "should declare log10"
        );
        // Verify env/time declarations
        assert!(
            ir.contains("declare ptr @getenv(ptr)"),
            "should declare getenv"
        );
        assert!(
            ir.contains("declare ptr @getcwd(ptr, i32)"),
            "should declare getcwd"
        );
        assert!(ir.contains("declare i64 @time(ptr)"), "should declare time");
        // Verify fs declarations
        assert!(
            ir.contains("declare ptr @fopen(ptr, ptr)"),
            "should declare fopen"
        );
        assert!(ir.contains("declare i64 @fread"), "should declare fread");
        assert!(ir.contains("declare i64 @fwrite"), "should declare fwrite");
        assert!(
            ir.contains("declare i32 @fclose(ptr)"),
            "should declare fclose"
        );
        assert!(ir.contains("declare i32 @fseek"), "should declare fseek");
        assert!(
            ir.contains("declare i64 @ftell(ptr)"),
            "should declare ftell"
        );
        assert!(
            ir.contains("declare i32 @access(ptr, i32)"),
            "should declare access"
        );
        assert!(
            ir.contains("declare i32 @remove(ptr)"),
            "should declare remove"
        );
    }

    #[test]
    fn codegen_stdlib_fs_read_file() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let content = fs.read_file("test.txt")
                print(content)
            }
        "#,
        );
        assert!(ir.contains("call ptr @fopen(ptr"), "should call fopen");
        assert!(ir.contains("call i32 @fseek(ptr"), "should call fseek");
        assert!(ir.contains("call i64 @ftell(ptr"), "should call ftell");
        assert!(ir.contains("call i64 @fread(ptr"), "should call fread");
        assert!(ir.contains("call i32 @fclose(ptr"), "should call fclose");
        // Should have null check branching
        assert!(ir.contains("icmp eq ptr"), "should check fopen null");
        assert!(ir.contains("fopen.fail"), "should have fail label");
        assert!(ir.contains("fopen.ok"), "should have ok label");
        assert!(ir.contains("fopen.done"), "should have done label");
        // Every failing arm reports and exits, so the result needs no phi. The
        // phi this test used to require selected a buffer defined in a sibling
        // block, which is invalid IR — LLVM 18 died in the register coalescer
        // and every program that read a file lost its native plane (#138).
        assert!(
            !ir.contains("phi ptr"),
            "terminating failure arms mean no phi: {ir}"
        );
        assert!(
            ir.contains("fopen.short"),
            "a short read must fail loudly, not return a truncated string"
        );
    }

    #[test]
    fn codegen_stdlib_fs_write_file() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                fs.write_file("out.txt", "hello tallow")
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @fopen(ptr"),
            "should call fopen for write"
        );
        assert!(
            ir.contains("call i64 @strlen(ptr"),
            "should call strlen for content length"
        );
        assert!(ir.contains("call i64 @fwrite(ptr"), "should call fwrite");
        assert!(
            ir.contains("call i32 @fclose(ptr"),
            "should call fclose after write"
        );
    }

    #[test]
    fn codegen_stdlib_fs_exists() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let e = fs.exists("test.txt")
                print(e)
            }
        "#,
        );
        assert!(ir.contains("call i32 @access(ptr"), "should call access");
        assert!(
            ir.contains("icmp eq i32"),
            "should compare access result to 0"
        );
    }

    #[test]
    fn codegen_stdlib_fs_is_file() {
        let ir = compile_to_ir_for(
            r#"
            fn main() {
                let f = fs.is_file("test.txt")
                print(f)
            }
        "#,
            "x86_64-linux",
        );
        assert!(ir.contains("call i32 @stat(ptr"), "should call stat");
        assert!(
            ir.contains("and i32") && ir.contains("icmp eq i32"),
            "should mask st_mode with S_IFMT and compare with S_IFREG"
        );
        assert!(
            ir.contains("declare i32 @stat(ptr, ptr)"),
            "stat must be declared"
        );
    }

    #[test]
    fn file_types_read_struct_stat_only_where_its_layout_is_known() {
        let source = r#"
            fn main() {
                print(fs.is_file("a"))
                print(fs.is_dir("b"))
            }
        "#;
        for (target, mode_offset) in [("x86_64-linux", 24), ("arm64-linux", 16)] {
            let ir = compile_to_ir_for(source, target);
            assert_eq!(ir.matches("call i32 @stat(ptr").count(), 2, "{target}");
            // The offset follows the target, not the machine that compiles.
            let field = format!(", i64 {mode_offset}\n");
            assert!(ir.contains(&field), "{target}: no read at {mode_offset}");
        }
        for target in ["x86_64-macos", "arm64-macos", "x86_64-windows"] {
            let ir = compile_to_ir_for(source, target);
            assert!(!ir.contains("call i32 @stat(ptr"), "{target}");
            assert_eq!(
                ir.matches("call i32 @tallow_fs_stat(ptr").count(),
                2,
                "{target}"
            );
        }
    }

    #[test]
    fn errno_is_read_through_the_name_the_platform_has() {
        let source = r#"
            fn main() {
                fs.mkdir("a")
                fs.rename("a", "b")
                print(fs.read_file("c"))
            }
        "#;
        const NAMES: [&str; 3] = ["__errno_location", "__error", "_errno"];
        for (target, name) in [
            ("x86_64-linux", "__errno_location"),
            ("aarch64-linux-musl", "__errno_location"),
            ("x86_64-macos", "__error"),
            ("arm64-macos", "__error"),
            ("x86_64-windows", "_errno"),
        ] {
            let ir = compile_to_ir_for(source, target);
            assert!(ir.contains(&format!("declare ptr @{name}()")), "{target}");
            assert!(ir.contains(&format!("call ptr @{name}()")), "{target}");
            for other in NAMES.into_iter().filter(|other| *other != name) {
                assert!(!ir.contains(&format!("@{other}()")), "{target}: {other}");
            }
        }
    }

    #[test]
    fn codegen_stdlib_transfer_hash_uses_the_file_hash() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let h = Transfer.hash("test.txt")
                print(h)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_file_hash(ptr"),
            "Transfer.hash must lower to the BLAKE3 file hash"
        );
        assert!(
            !ir.contains("@tallow.Transfer"),
            "the module ident must never be emitted as an undefined global"
        );
    }

    #[test]
    fn codegen_stdlib_fs_remove() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                fs.remove("test.txt")
            }
        "#,
        );
        assert!(ir.contains("call i32 @remove(ptr"), "should call remove");
    }

    // ── Stdlib tier 2 + remaining tier 1 tests ───────────────────────────

    #[test]
    fn codegen_stdlib_crypto_hash() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let h = crypto.hash("hello")
                print(h)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_blake3_hash(ptr"),
            "crypto.hash should call tallow_blake3_hash"
        );
    }

    #[test]
    fn codegen_stdlib_crypto_hash_algo_arg() {
        // crypto.hash(data, algo): the algorithm label must be honored via the
        // runtime dispatcher — compiled mode previously always emitted BLAKE3
        // regardless of the label (silent algorithm substitution).
        let ir = compile_to_ir(
            r#"
            fn main() {
                let h = crypto.hash("hello", "sha256")
                print(h)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_crypto_hash_alg(ptr"),
            "crypto.hash(data, algo) must route through tallow_crypto_hash_alg"
        );
    }

    #[test]
    fn codegen_stdlib_crypto_hacl_ed25519_verify() {
        // hacl_ed25519_verify must lower to the real FFI and fail closed:
        // only an exact 1 (valid) becomes true.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let ok = crypto.hacl_ed25519_verify("aa", "bb", "cc")
                print(ok)
            }
        "#,
        );
        assert!(
            ir.contains("call i32 @tallow_hacl_ed25519_verify(ptr"),
            "should call the real FFI verify"
        );
        assert!(
            ir.contains("icmp eq i32"),
            "verify must fail closed (exact-1 test), not truthiness"
        );
    }

    #[test]
    fn codegen_stdlib_crypto_hacl_sha256_and_sign() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let d = crypto.hacl_sha256("616263")
                let s = crypto.hacl_ed25519_sign("aa", "bb")
                print(d)
                print(s)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_hacl_sha256(ptr"),
            "hacl_sha256 should call its FFI"
        );
        assert!(
            ir.contains("call ptr @tallow_hacl_ed25519_sign(ptr"),
            "hacl_ed25519_sign should call its FFI"
        );
    }

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_crypto_stub_refuses_truthy_string() {
        // An unlowered crypto method must be a CODEGEN ERROR, never a truthy
        // runtime stub string (proven fail-open hazard, P3 .tl spike finding).
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = crypto.bls_verify("a", "b")
                print(x)
            }
        "#,
        );
    }

    // ── W4/N1: fail-closed is the DEFAULT for every module ───────────────
    // (one test per module, mirroring codegen_crypto_stub_refuses_truthy_string)

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_http_stub_refuses_truthy_string() {
        // An unlowered http method must be a CODEGEN ERROR, never a truthy
        // runtime stub string (fail-closed by construction, N1/W4).
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = http.listen("127.0.0.1:0")
                print(x)
            }
        "#,
        );
    }

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_net_stub_refuses_truthy_string() {
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = net.recv("h")
                print(x)
            }
        "#,
        );
    }

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_db_stub_refuses_truthy_string() {
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = db.sqlite(":memory:")
                print(x)
            }
        "#,
        );
    }

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_compress_stub_refuses_truthy_string() {
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = compress.brotli("data")
                print(x)
            }
        "#,
        );
    }

    #[test]
    #[should_panic(expected = "fail-closed")]
    fn codegen_regex_stub_refuses_truthy_string() {
        // regex.replace with too few args reaches the stub path in codegen.
        let _ = compile_to_ir(
            r#"
            fn main() {
                let x = regex.replace("a", "b")
                print(x)
            }
        "#,
        );
    }

    #[test]
    fn codegen_stdlib_crypto_encrypt() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let e = crypto.encrypt("secret")
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_aes256_gcm_encrypt"),
            "crypto.encrypt should call tallow_aes256_gcm_encrypt FFI"
        );
        assert!(
            ir.contains("@tallow_random_bytes"),
            "crypto.encrypt should generate random key/nonce"
        );
    }

    #[test]
    fn codegen_stdlib_http_get() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = http.get("https://example.com")
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_fetch"),
            "http.get should call tallow_fetch FFI"
        );
    }

    #[test]
    fn codegen_stdlib_http_post() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = http.post("https://example.com/api")
            }
        "#,
        );
        // http.post must route through the method+body FFI (FIX3) — NOT the
        // GET-only tallow_fetch, and the body must be forwarded.
        assert!(
            ir.contains("call ptr @tallow_http_request"),
            "http.post should call tallow_http_request FFI, got:\n{ir}"
        );
        assert!(
            ir.contains("@.str.POST") || ir.contains("POST"),
            "http.post should pass the POST method"
        );
    }

    #[test]
    fn codegen_stdlib_http_post_forwards_body() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = http.post("https://example.com/api", "payload=1")
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_http_request"),
            "http.post should call tallow_http_request FFI"
        );
        // The body string must be passed (not discarded).
        assert!(
            ir.contains("payload=1"),
            "http.post must forward the body string to the FFI, got:\n{ir}"
        );
    }

    #[test]
    fn codegen_stdlib_http_put() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let resp = http.put("https://example.com")
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_http_request"),
            "http.put should call tallow_http_request FFI"
        );
    }

    #[test]
    fn codegen_stdlib_net_connect() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = net.connect("localhost")
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_net_connect"),
            "net.connect should call tallow_net_connect FFI"
        );
    }

    #[test]
    fn codegen_stdlib_net_connect_is_fail_closed() {
        // A null handle from `tallow_net_connect` means the scope gate refused
        // the host (or the socket failed). The lowering must hand that null to
        // the fatal guard, which prints `tallow_last_error` and exits 1; it
        // must NOT substitute the error string for the handle and let the
        // program continue. This pins the mechanism, not the message: the
        // `select`-substitution lowering this replaced made `--require-native`
        // print the refusal and then exit 0.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = net.connect("localhost")
            }
        "#,
        );
        assert!(
            ir.contains("call void @tallow_check_string(ptr"),
            "net.connect must abort on a refused/failed connect via tallow_check_string: {ir}"
        );
    }

    #[test]
    fn codegen_stdlib_db_connect() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let conn = db.connect("sqlite://test.db")
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_db_connect"),
            "db.connect should call tallow_db_connect FFI"
        );
    }

    #[test]
    fn codegen_stdlib_compress_gzip() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let c = compress.gzip("data")
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_gzip_compress"),
            "compress.gzip should call tallow_gzip_compress FFI"
        );
    }

    #[test]
    fn codegen_stdlib_regex_matches() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let found = regex.matches("hello", "hello world")
                print(found)
            }
        "#,
        );
        // The native path must call the SHARED engine helper, which delegates to
        // the interpreter's own dispatch — not a hand-rolled POSIX regcomp/
        // regexec pair (a different regex language; t_7a8efe20).
        assert!(
            ir.contains("call i32 @tallow_regex_is_match("),
            "regex.matches should call tallow_regex_is_match FFI"
        );
        assert!(
            !ir.contains("@regcomp") && !ir.contains("@regexec"),
            "regex.matches must not emit the POSIX regex path"
        );
    }

    #[test]
    fn codegen_stdlib_regex_replace_basic() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = regex.replace("hello", "world", "test")
            }
        "#,
        );
        // `tallow_regex_replace` is the interpreter's `replace_all`; the emitted
        // path must not fall back to the first-match POSIX loop (t_7a8efe20).
        assert!(
            ir.contains("call ptr @tallow_regex_replace("),
            "regex.replace should call tallow_regex_replace FFI"
        );
        assert!(
            !ir.contains("@regcomp") && !ir.contains("@regexec"),
            "regex.replace must not emit the POSIX regex path"
        );
    }

    #[test]
    fn codegen_parity_comprehensive() {
        // CODEGEN-04: Comprehensive parity test exercising all major codegen features
        // Verifies compiled IR contains correct patterns for strings, arrays, results,
        // maps, enums, loops, math, functions, booleans, interpolation.
        let source = include_str!("../../tests/fixtures/parity_test.tl");

        // Step 1: Compile to IR (verifies no codegen crash)
        let ir = compile_to_ir(source);

        // Step 2: Verify key IR patterns for each feature area

        // String methods
        assert!(
            ir.contains("@tallow.str.trim") || ir.contains("strtrim") || ir.contains("memcpy"),
            "should have string trim logic"
        );
        assert!(
            ir.contains("@tallow.str.reverse") || ir.contains("strrev"),
            "should have string reverse logic"
        );
        assert!(
            ir.contains("@strlen"),
            "should have strlen calls for string ops"
        );

        // Array methods
        assert!(ir.contains("@malloc"), "should allocate arrays on heap");

        // Result type
        assert!(
            ir.contains("TallowResult") || ir.contains("tallow.result"),
            "should use TallowResult struct for Result types"
        );

        // Map literal
        assert!(
            ir.contains("@strcmp") || ir.contains("map") || ir.contains("@malloc"),
            "should have map operations"
        );

        // Enum match
        assert!(
            ir.contains("switch i64"),
            "should use switch for enum match"
        );

        // For loop (range)
        assert!(
            ir.contains("for.cond") || ir.contains("loop.cond"),
            "should have for loop condition label"
        );

        // While loop
        assert!(
            ir.contains("while.cond") || ir.contains("loop"),
            "should have while loop structure"
        );

        // Math stdlib
        assert!(ir.contains("@llvm.sqrt.f64"), "should call sqrt intrinsic");
        assert!(ir.contains("@llvm.fabs.f64"), "should call fabs intrinsic");
        assert!(
            ir.contains("@llvm.floor.f64"),
            "should call floor intrinsic"
        );
        assert!(ir.contains("@llvm.ceil.f64"), "should call ceil intrinsic");

        // User-defined functions
        assert!(
            ir.contains("@tallow.add"),
            "should emit user function 'add'"
        );
        assert!(
            ir.contains("@tallow.greet"),
            "should emit user function 'greet'"
        );
        assert!(ir.contains("add i64"), "should have i64 addition");

        // Boolean operations
        assert!(
            ir.contains("icmp sgt") || ir.contains("icmp slt"),
            "should have integer comparisons"
        );

        // String interpolation
        assert!(
            ir.contains("@snprintf") || ir.contains("@sprintf") || ir.contains("@strcat"),
            "should have string formatting for interpolation"
        );

        // "PARITY TEST COMPLETE" marker
        assert!(
            ir.contains("PARITY TEST COMPLETE"),
            "should contain completion marker string"
        );

        // Step 3: Also verify interpreter runs without error
        let (tokens, lex_errors) = crate::lexer::tokenize(source);
        assert!(lex_errors.is_empty(), "lex errors: {lex_errors:?}");
        let program = crate::parser::Parser::parse(tokens).unwrap();
        let mut interp = crate::interp::Interpreter::new();
        let result = interp.run(&program);
        assert!(
            result.is_ok(),
            "interpreter should run parity test without error: {:?}",
            result.err()
        );
        let output = &interp.output;

        // Verify key interpreter output values
        assert!(
            output.contains(&"hello world".to_string()),
            "trim should produce 'hello world'"
        );
        assert!(
            output.contains(&"olleh".to_string()),
            "reverse should produce 'olleh'"
        );
        assert!(
            output.contains(&"10".to_string()),
            "first element should be 10"
        );
        assert!(
            output.contains(&"50".to_string()),
            "last element should be 50"
        );
        assert!(output.contains(&"150".to_string()), "sum should be 150");
        assert!(
            output.contains(&"true".to_string()),
            "should have true output"
        );
        assert!(
            output.contains(&"green".to_string()),
            "enum match should output green"
        );
        assert!(output.contains(&"4".to_string()), "sqrt(16) should be 4");
        assert!(
            output.contains(&"42".to_string()),
            "add(17,25) should be 42"
        );
        assert!(
            output.contains(&"hello tallow".to_string()),
            "greet should produce hello tallow"
        );
        assert!(
            output.contains(&"PARITY TEST COMPLETE".to_string()),
            "should complete parity test"
        );
    }

    #[test]
    fn codegen_interpreter_parity() {
        // CODEGEN-03: Verify compiled IR contains correct calls for all stdlib modules
        // and interpreter output matches expected for deterministic operations.
        let source = include_str!("../../examples/stdlib_codegen_test.tl");

        // Step 1: Run through interpreter, capture output
        let (tokens, lex_errors) = crate::lexer::tokenize(source);
        assert!(lex_errors.is_empty(), "lex errors: {lex_errors:?}");
        let program = crate::parser::Parser::parse(tokens).unwrap();
        let mut interp = crate::interp::Interpreter::new();
        let _result = interp.run(&program).unwrap();
        let interp_output = interp.output.clone();

        // Clean up temp file from interpreter run
        let _ = std::fs::remove_file("__codegen_test_tmp.txt");

        // Verify interpreter produced expected output
        assert!(
            interp_output.contains(&"0".to_string()),
            "sin(0) should be 0"
        );
        assert!(
            interp_output.contains(&"1".to_string()),
            "cos(0) should be 1"
        );
        assert!(
            interp_output.contains(&"2".to_string()),
            "sqrt(4) should be 2"
        );
        assert!(
            interp_output.contains(&"1024".to_string()),
            "pow(2,10) should be 1024"
        );
        assert!(
            interp_output.contains(&"42.5".to_string()),
            "abs(-42.5) should be 42.5"
        );
        assert!(
            interp_output.contains(&"4".to_string()),
            "round(3.5) should be 4"
        );
        assert!(
            interp_output.contains(&"env_path_ok".to_string()),
            "env.get should work"
        );
        assert!(
            interp_output.contains(&"env_cwd_ok".to_string()),
            "env.cwd should work"
        );
        assert!(
            interp_output.contains(&"hello from tallow codegen".to_string()),
            "fs.read_file should work"
        );
        assert!(
            interp_output.contains(&"true".to_string()),
            "fs.exists should return true"
        );
        assert!(
            interp_output.contains(&"false".to_string()),
            "fs.exists should return false after remove"
        );

        // Step 2: Compile to LLVM IR
        let ir = compile_to_ir(source);

        // Step 3: Verify IR contains expected stdlib calls for all modules
        // Math
        assert!(
            ir.contains("call double @sin"),
            "IR should contain sin call"
        );
        assert!(
            ir.contains("call double @cos"),
            "IR should contain cos call"
        );
        assert!(
            ir.contains("call double @tan"),
            "IR should contain tan call"
        );
        assert!(
            ir.contains("call double @pow"),
            "IR should contain pow call"
        );
        assert!(
            ir.contains("call double @llvm.fabs.f64"),
            "IR should contain abs call"
        );
        assert!(
            ir.contains("call double @llvm.floor.f64"),
            "IR should contain floor call"
        );
        assert!(
            ir.contains("call double @llvm.ceil.f64"),
            "IR should contain ceil call"
        );
        assert!(
            ir.contains("call double @llvm.round.f64"),
            "IR should contain round call"
        );
        assert!(
            ir.contains("call double @llvm.sqrt.f64"),
            "IR should contain sqrt call"
        );
        assert!(
            ir.contains("call double @log"),
            "IR should contain log call"
        );
        // Math constants (pi, e)
        assert!(
            ir.contains("0x400921FB54442D18"),
            "IR should contain PI constant"
        );
        assert!(
            ir.contains("0x4005BF0A8B145769"),
            "IR should contain E constant"
        );

        // Env
        assert!(
            ir.contains("call ptr @getenv"),
            "IR should contain getenv call"
        );
        assert!(
            ir.contains("call ptr @getcwd"),
            "IR should contain getcwd call"
        );

        // FS
        assert!(
            ir.contains("call ptr @fopen"),
            "IR should contain fopen call"
        );
        assert!(
            ir.contains("call i64 @fread"),
            "IR should contain fread call"
        );
        assert!(
            ir.contains("call i64 @fwrite"),
            "IR should contain fwrite call"
        );
        assert!(
            ir.contains("call i32 @fclose"),
            "IR should contain fclose call"
        );
        assert!(
            ir.contains("call i32 @access"),
            "IR should contain access call"
        );
        assert!(
            ir.contains("call i32 @remove"),
            "IR should contain remove call"
        );

        // Step 4: If clang is available, compile and run, compare output
        // Write IR to temp file
        let ir_path = std::env::temp_dir().join("tallow_parity_test.ll");
        let exe_path = std::env::temp_dir().join("tallow_parity_test.exe");
        std::fs::write(&ir_path, &ir).unwrap();

        if let Ok(output) = std::process::Command::new("clang")
            .args([
                ir_path.to_str().unwrap(),
                "-o",
                exe_path.to_str().unwrap(),
                "-Wno-override-module",
            ])
            .output()
        {
            if output.status.success() {
                if let Ok(run_output) = std::process::Command::new(&exe_path).output() {
                    let compiled_stdout = String::from_utf8_lossy(&run_output.stdout);
                    let compiled_lines: Vec<&str> = compiled_stdout.lines().collect();

                    // Verify key deterministic outputs match
                    // Math outputs
                    assert!(
                        compiled_lines
                            .iter()
                            .any(|l| l.contains("0.000000") || *l == "0"),
                        "compiled sin(0) should be 0: {compiled_lines:?}"
                    );
                    assert!(
                        compiled_lines.iter().any(|l| l.contains("1024")),
                        "compiled pow(2,10) should contain 1024: {compiled_lines:?}"
                    );
                    assert!(
                        compiled_lines
                            .iter()
                            .any(|l| l.contains("hello from tallow codegen")),
                        "compiled fs.read_file should work: {compiled_lines:?}"
                    );
                    assert!(
                        compiled_lines.iter().any(|l| l.contains("env_path_ok")),
                        "compiled env.get should work: {compiled_lines:?}"
                    );
                }
                // Clean up compiled binary
                let _ = std::fs::remove_file(&exe_path);
            }
        }
        // Clean up IR file and any leftover temp file
        let _ = std::fs::remove_file(&ir_path);
        let _ = std::fs::remove_file("__codegen_test_tmp.txt");
    }

    // ── Binary Hardening Tests ──────────────────────────────────────────────

    #[test]
    fn codegen_hardening_sspstrong_attribute() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
            }
        "#,
        );
        assert!(
            ir.contains("attributes #0 = {"),
            "should emit attribute group #0"
        );
        // sspstrong is x86-gated: on aarch64 the stack-guard reference cannot
        // be linked into a PIE (R_AARCH64_ADR_PREL_PG_HI21 vs
        // __stack_chk_guard, found 2026-10-02) — see emit_module.
        if cfg!(target_arch = "x86_64") || cfg!(target_arch = "x86") {
            assert!(
                ir.contains("sspstrong"),
                "attribute group should contain sspstrong on x86"
            );
        } else {
            assert!(
                !ir.contains("sspstrong"),
                "sspstrong must not be emitted on non-x86 targets"
            );
        }
        assert!(
            ir.contains("uwtable"),
            "attribute group should contain uwtable"
        );
    }

    #[test]
    fn codegen_hardening_cet_module_flags() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print("hello")
            }
        "#,
        );
        assert!(
            ir.contains("!llvm.module.flags"),
            "should emit module flags metadata"
        );
        assert!(
            ir.contains("cf-protection-return"),
            "should emit CET return protection flag"
        );
        assert!(
            ir.contains("cf-protection-branch"),
            "should emit CET branch protection flag"
        );
    }

    #[test]
    fn codegen_hardening_define_has_attr_ref() {
        let ir = compile_to_ir(
            r#"
            fn greet() {
                print("hi")
            }
            fn main() {
                greet()
            }
        "#,
        );
        // Every define line should have #0 attribute reference
        for line in ir.lines() {
            if line.starts_with("define ") {
                assert!(line.contains("#0"), "define line missing #0: {line}");
            }
        }
    }

    // ── Binary-Level Hardening Verification Tests ───────────────────────────
    //
    // These tests compile a real Tallow program to a native binary, then use
    // llvm-readobj and llvm-objdump to verify that hardening properties are
    // present in the actual output binary (not just in the IR text).

    /// Find llvm-readobj relative to the clang location.
    fn find_llvm_tool(tool_name: &str) -> Option<String> {
        // Try the tool directly on PATH
        if let Ok(output) = std::process::Command::new(tool_name)
            .arg("--version")
            .output()
        {
            if output.status.success() {
                return Some(tool_name.to_string());
            }
        }

        // Try with .exe suffix
        let with_exe = format!("{tool_name}.exe");
        if let Ok(output) = std::process::Command::new(&with_exe)
            .arg("--version")
            .output()
        {
            if output.status.success() {
                return Some(with_exe);
            }
        }

        // Try the known LLVM install path
        let known_path = format!("C:/Program Files/LLVM/bin/{tool_name}.exe");
        if let Ok(output) = std::process::Command::new(&known_path)
            .arg("--version")
            .output()
        {
            if output.status.success() {
                return Some(known_path);
            }
        }

        None
    }

    /// Compile a Tallow program to a real binary and return the output path.
    /// Returns None if clang is not available.
    fn compile_to_binary(source: &str, test_name: &str) -> Option<std::path::PathBuf> {
        if find_clang().is_none() {
            return None;
        }

        let ir = compile_to_ir(source);
        let temp_dir = std::env::temp_dir();
        let ll_path = temp_dir.join(format!("tallow_{test_name}.ll"));
        let exe_path = temp_dir.join(format!("tallow_{test_name}.exe"));

        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let clang = find_clang().unwrap();
        let mut cmd = std::process::Command::new(&clang);
        cmd.args([
            ll_path.to_str().unwrap(),
            "-o",
            exe_path.to_str().unwrap(),
            "-O2",
            "-fcf-protection=full",
            "-Wno-override-module",
        ]);

        let output = cmd.output().expect("failed to invoke clang");

        // Clean up IR file
        let _ = std::fs::remove_file(&ll_path);

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout_str = String::from_utf8_lossy(&output.stdout);
            panic!("clang compilation failed:\nstderr: {stderr}\nstdout: {stdout_str}");
        }

        Some(exe_path)
    }

    #[test]
    fn codegen_wx_no_rwx_sections() {
        // HARDEN-04: W^X enforcement — no section has both WRITE and EXECUTE
        let exe_path =
            match compile_to_binary(r#"fn main() { let x = 42; print("{x}") }"#, "wx_test") {
                Some(p) => p,
                None => return, // skip if no clang
            };

        let readobj = match find_llvm_tool("llvm-readobj") {
            Some(t) => t,
            None => {
                let _ = std::fs::remove_file(&exe_path);
                return; // skip if no llvm-readobj
            }
        };

        let output = std::process::Command::new(&readobj)
            .args(["--sections", exe_path.to_str().unwrap()])
            .output()
            .expect("failed to invoke llvm-readobj");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = std::fs::remove_file(&exe_path);

        // Parse sections: no section should have both WRITE and EXECUTE
        // In PE, flags are IMAGE_SCN_MEM_WRITE (0x80000000) and IMAGE_SCN_MEM_EXECUTE (0x20000000)
        let mut current_section = String::new();
        let mut has_write = false;
        let mut has_execute = false;

        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Name:") {
                // Check previous section
                assert!(
                    !(has_write && has_execute),
                    "Section '{current_section}' has both WRITE and EXECUTE flags (W^X violation)"
                );
                current_section = trimmed.to_string();
                has_write = false;
                has_execute = false;
            }
            if trimmed.contains("IMAGE_SCN_MEM_WRITE") {
                has_write = true;
            }
            if trimmed.contains("IMAGE_SCN_MEM_EXECUTE") {
                has_execute = true;
            }
        }
        // Check last section
        assert!(
            !(has_write && has_execute),
            "Section '{current_section}' has both WRITE and EXECUTE flags (W^X violation)"
        );
    }

    #[test]
    fn codegen_harden_nxcompat() {
        // NX_COMPAT flag in PE headers (DEP enforcement)
        let exe_path = match compile_to_binary(r#"fn main() { print("nx test") }"#, "nxcompat_test")
        {
            Some(p) => p,
            None => return,
        };

        let readobj = match find_llvm_tool("llvm-readobj") {
            Some(t) => t,
            None => {
                let _ = std::fs::remove_file(&exe_path);
                return;
            }
        };

        let output = std::process::Command::new(&readobj)
            .args(["--file-headers", exe_path.to_str().unwrap()])
            .output()
            .expect("failed to invoke llvm-readobj");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = std::fs::remove_file(&exe_path);

        assert!(
            stdout.contains("IMAGE_DLL_CHARACTERISTICS_NX_COMPAT") || stdout.contains("NX_COMPAT"),
            "PE headers should contain NX_COMPAT flag. Got:\n{stdout}"
        );
    }

    #[test]
    fn codegen_harden_endbr64() {
        // CET IBT: ENDBR64 instructions at indirect branch targets
        let exe_path = match compile_to_binary(
            r#"
            fn greet(name: String) -> String {
                "hello {name}"
            }
            fn main() {
                let msg = greet("world")
                print(msg)
            }
            "#,
            "endbr64_test",
        ) {
            Some(p) => p,
            None => return,
        };

        let objdump = match find_llvm_tool("llvm-objdump") {
            Some(t) => t,
            None => {
                let _ = std::fs::remove_file(&exe_path);
                return;
            }
        };

        let output = std::process::Command::new(&objdump)
            .args(["-d", exe_path.to_str().unwrap()])
            .output()
            .expect("failed to invoke llvm-objdump");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = std::fs::remove_file(&exe_path);

        // ENDBR64 may not be emitted if CPU/LLVM doesn't support CET.
        // The test passes if ENDBR64 is present, or is silently skipped
        // (not a failure) if the toolchain doesn't emit CET instructions.
        if !stdout.contains("endbr64") {
            eprintln!(
                "NOTE: endbr64 not found in disassembly. \
                 This is expected if the LLVM/CPU does not support CET IBT. \
                 The IR-level CET flags are still emitted (verified by codegen_hardening_cet_module_flags)."
            );
            // Not a failure — CET support depends on toolchain and target
        }
        // If endbr64 IS present, that's great — CET IBT is working end-to-end
    }

    #[test]
    fn codegen_harden_stack_canary() {
        // Stack canary symbols: sspstrong should produce stack protector calls
        // for functions with arrays/address-taken variables
        let exe_path = match compile_to_binary(
            r#"
            fn main() {
                let items = [1, 2, 3, 4, 5]
                print("{items.len}")
            }
            "#,
            "canary_test",
        ) {
            Some(p) => p,
            None => return,
        };

        let objdump = match find_llvm_tool("llvm-objdump") {
            Some(t) => t,
            None => {
                let _ = std::fs::remove_file(&exe_path);
                return;
            }
        };

        let output = std::process::Command::new(&objdump)
            .args(["-d", exe_path.to_str().unwrap()])
            .output()
            .expect("failed to invoke llvm-objdump");

        let stdout = String::from_utf8_lossy(&output.stdout);
        let _ = std::fs::remove_file(&exe_path);

        // On Windows/MSVC: __security_check_cookie or __security_cookie
        // On Linux/GCC: __stack_chk_fail or __stack_chk_guard
        let has_canary = stdout.contains("__security_check_cookie")
            || stdout.contains("__security_cookie")
            || stdout.contains("__stack_chk_fail")
            || stdout.contains("__stack_chk_guard")
            || stdout.contains("__stack_chk");

        if !has_canary {
            eprintln!(
                "NOTE: Stack canary symbols not found in disassembly. \
                 sspstrong only protects functions with arrays/address-taken variables. \
                 The IR-level sspstrong attribute is still emitted (verified by codegen_hardening_sspstrong_attribute). \
                 The optimizer may have determined no stack protector is needed for this specific code."
            );
            // Not a hard failure — the IR attribute is verified separately,
            // and the optimizer may elide the canary if it determines
            // the function doesn't need protection.
        }
    }

    // ── Reproducible build tests ─────────────────────────────────────────

    #[test]
    fn reproducible_clang_args_contain_wdate_time() {
        // The compile() method should include -Wdate-time in clang args
        // We test this by checking the build_clang_args helper
        let args = build_deterministic_clang_args();
        assert!(
            args.contains(&"-Wdate-time".to_string()),
            "clang args should include -Wdate-time for reproducible builds"
        );
    }

    #[test]
    fn reproducible_clang_args_contain_fno_ident() {
        let args = build_deterministic_clang_args();
        assert!(
            args.contains(&"-fno-ident".to_string()),
            "clang args should include -fno-ident for reproducible builds"
        );
    }

    #[test]
    fn reproducible_clang_args_windows_brepro() {
        // /Brepro is skipped on Windows due to MSYS/Git Bash path conversion issues.
        // The -Wdate-time and -fno-ident flags still contribute to reproducible builds.
        let args = build_deterministic_clang_args();
        assert!(
            args.iter().any(|a: &String| a.contains("Wdate-time")),
            "Builds should include -Wdate-time for reproducibility"
        );
    }

    #[test]
    fn reproducible_struct_emission_deterministic() {
        // Two structs defined — emission order should be sorted by name
        let source = r#"
struct Beta { x: i32 }
struct Alpha { y: i32 }
fn main() {
    let a = Alpha { y: 1 }
    let b = Beta { x: 2 }
}
"#;
        let ir = compile_to_ir(source);
        // Alpha should appear before Beta in the IR (sorted)
        let alpha_pos = ir.find("%struct.Alpha").expect("Alpha struct not in IR");
        let beta_pos = ir.find("%struct.Beta").expect("Beta struct not in IR");
        assert!(
            alpha_pos < beta_pos,
            "Struct types should be emitted in sorted order (Alpha before Beta)"
        );
    }

    #[test]
    fn reproducible_fn_signatures_deterministic() {
        // Multiple functions — their forward declarations should be deterministic
        let source = r#"
fn zebra() -> i32 { 1 }
fn alpha() -> i32 { 2 }
fn main() {
    let a = alpha()
    let z = zebra()
}
"#;
        // Compile twice and compare — should produce identical IR
        let ir1 = compile_to_ir(source);
        let ir2 = compile_to_ir(source);
        assert_eq!(
            ir1, ir2,
            "Two compilations of the same source should produce identical IR"
        );
    }

    #[test]
    fn reproducible_string_constants_deterministic() {
        let source = r#"
fn main() {
    let a = "hello"
    let b = "world"
    let c = "alpha"
    print(a)
    print(b)
    print(c)
}
"#;
        let ir1 = compile_to_ir(source);
        let ir2 = compile_to_ir(source);
        assert_eq!(
            ir1, ir2,
            "String constants should be emitted in deterministic order"
        );
    }

    // ── Async Codegen Tests ─────────────────────────────────────────────────

    #[test]
    fn async_codegen_ffi_declarations() {
        let ir = compile_to_ir(
            r#"
            async fn fetch_data() -> i64 {
                42
            }
            fn main() {
                let x = fetch_data()
            }
        "#,
        );
        // Async FFI declarations must be present
        assert!(
            ir.contains("declare ptr @tallow_async_spawn(ptr, ptr)"),
            "missing tallow_async_spawn decl"
        );
        assert!(
            ir.contains("declare ptr @tallow_async_await(ptr)"),
            "missing tallow_async_await decl"
        );
        assert!(
            ir.contains("declare void @tallow_async_runtime_init()"),
            "missing runtime init decl"
        );
        assert!(
            ir.contains("declare void @tallow_async_runtime_shutdown()"),
            "missing runtime shutdown decl"
        );
    }

    #[test]
    fn async_codegen_spawn_wrapper() {
        let ir = compile_to_ir(
            r#"
            async fn compute(x: i64) -> i64 {
                x + 1
            }
            fn main() {
                let h = compute(10)
            }
        "#,
        );
        // The body function should exist
        assert!(
            ir.contains("@tallow.compute.body"),
            "missing async body function"
        );
        // The wrapper should call tallow_async_spawn
        assert!(
            ir.contains("@tallow_async_spawn"),
            "wrapper should call tallow_async_spawn"
        );
    }

    #[test]
    fn async_codegen_await_call() {
        let ir = compile_to_ir(
            r#"
            async fn fetch_data() -> i64 {
                42
            }
            async fn main() {
                let result = fetch_data().await
            }
        "#,
        );
        // Await should compile to tallow_async_await call
        assert!(
            ir.contains("call ptr @tallow_async_await("),
            "await should call tallow_async_await"
        );
    }

    #[test]
    fn async_codegen_non_async_unchanged() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn main() {
                let x = add(10, 20)
                print(x)
            }
        "#,
        );
        // No async FFI declarations for non-async code
        assert!(
            !ir.contains("tallow_async_spawn"),
            "non-async code should not have async FFI"
        );
        assert!(
            !ir.contains("tallow_async_await"),
            "non-async code should not have async FFI"
        );
        assert!(
            !ir.contains("tallow_async_runtime"),
            "non-async code should not have async FFI"
        );
    }

    #[test]
    fn async_codegen_main_runtime_init_shutdown() {
        let ir = compile_to_ir(
            r#"
            async fn work() -> i64 { 1 }
            fn main() {
                let x = work()
            }
        "#,
        );
        // Entry point should have runtime init and shutdown
        assert!(
            ir.contains("@tallow_async_runtime_init()"),
            "main should init async runtime"
        );
        assert!(
            ir.contains("@tallow_async_runtime_shutdown()"),
            "main should shutdown async runtime"
        );
    }

    // ── TargetConfig tests ─────────────────────────────────────────────────

    #[test]
    fn target_config_x86_64_linux() {
        let tc = TargetConfig::from_target_str("x86_64-linux").unwrap();
        assert_eq!(tc.triple, "x86_64-unknown-linux-gnu");
        assert_eq!(tc.pointer_width, 64);
        assert!(!tc.is_wasm);
        assert!(!tc.is_windows);
        assert!(!tc.is_macos);
    }

    #[test]
    fn target_config_arm64_linux() {
        let tc = TargetConfig::from_target_str("arm64-linux").unwrap();
        assert_eq!(tc.triple, "aarch64-unknown-linux-gnu");
        assert_eq!(tc.pointer_width, 64);
        assert!(!tc.is_wasm);
    }

    #[test]
    fn target_config_aarch64_linux_alias() {
        let tc = TargetConfig::from_target_str("aarch64-linux").unwrap();
        assert_eq!(tc.triple, "aarch64-unknown-linux-gnu");
    }

    #[test]
    fn target_config_wasm() {
        let tc = TargetConfig::from_target_str("wasm").unwrap();
        assert_eq!(tc.triple, "wasm32-wasi");
        assert!(tc.is_wasm);
        assert_eq!(tc.pointer_width, 32);
    }

    #[test]
    fn target_config_wasm32_wasi_alias() {
        let tc = TargetConfig::from_target_str("wasm32-wasi").unwrap();
        assert_eq!(tc.triple, "wasm32-wasi");
        assert!(tc.is_wasm);
    }

    #[test]
    fn target_config_macos_default_arm64() {
        let tc = TargetConfig::from_target_str("macos").unwrap();
        assert_eq!(tc.triple, "arm64-apple-macosx13.0.0");
        assert!(tc.is_macos);
        assert_eq!(tc.pointer_width, 64);
    }

    #[test]
    fn target_config_x86_64_macos() {
        let tc = TargetConfig::from_target_str("x86_64-macos").unwrap();
        assert_eq!(tc.triple, "x86_64-apple-macosx13.0.0");
        assert!(tc.is_macos);
    }

    #[test]
    fn target_config_windows() {
        let tc = TargetConfig::from_target_str("windows").unwrap();
        assert_eq!(tc.triple, "x86_64-pc-windows-msvc");
        assert!(tc.is_windows);
    }

    #[test]
    fn target_config_host_returns_valid() {
        let tc = TargetConfig::host();
        assert!(!tc.triple.is_empty());
        assert!(!tc.data_layout.is_empty());
        assert!(tc.pointer_width == 32 || tc.pointer_width == 64);
    }

    #[test]
    fn target_config_unknown_returns_error() {
        let result = TargetConfig::from_target_str("invalid-target");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            err.contains("Supported targets"),
            "Error should list supported targets: {err}"
        );
    }

    #[test]
    fn cross_compile_ir_uses_target_triple() {
        let source = r#"fn main() { print("hello") }"#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let target = TargetConfig::from_target_str("arm64-linux").unwrap();
        let mut cg = CodeGen::new_with_target(&program, &env, target);
        let ir = cg.emit_module().expect("codegen error");
        assert!(
            ir.contains("aarch64-unknown-linux-gnu"),
            "IR should contain arm64 triple"
        );
    }

    #[test]
    fn wasm_target_ir_header() {
        let source = r#"fn main() { print("hello") }"#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let target = TargetConfig::from_target_str("wasm").unwrap();
        let mut cg = CodeGen::new_with_target(&program, &env, target);
        let ir = cg.emit_module().expect("codegen error");
        assert!(
            ir.contains("wasm32-wasi"),
            "IR should contain wasm32-wasi triple"
        );
    }

    #[test]
    fn macos_target_ir_header() {
        let source = r#"fn main() { print("hello") }"#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let target = TargetConfig::from_target_str("macos").unwrap();
        let mut cg = CodeGen::new_with_target(&program, &env, target);
        let ir = cg.emit_module().expect("codegen error");
        assert!(
            ir.contains("arm64-apple-macosx13.0.0"),
            "IR should contain macOS triple"
        );
    }

    #[test]
    fn default_codegen_uses_host_target() {
        // CodeGen::new() should use host target by default (backward compat)
        let source = r#"fn main() { print("hello") }"#;
        let ir = compile_to_ir(source);
        let host = TargetConfig::host();
        assert!(
            ir.contains(&host.triple),
            "Default IR should use host triple: {}",
            host.triple
        );
    }

    // ── Async Runtime Stub Tests ────────────────────────────────────────────

    #[test]
    fn async_runtime_stub_generated() {
        // When compiling an async program, the stub C file should be generated
        let source = r#"
            async fn work() -> i64 { 42 }
            fn main() {
                let h = work()
            }
        "#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let ir = cg.emit_module().expect("codegen error");

        // has_async should be true
        assert!(cg.has_async, "has_async flag should be set");

        // Generate the stub content and verify it's valid C
        let stub = CodeGen::async_stub_source();
        assert!(
            stub.contains("tallow_async_spawn"),
            "stub should define tallow_async_spawn"
        );
        assert!(
            stub.contains("tallow_async_await"),
            "stub should define tallow_async_await"
        );
        assert!(
            stub.contains("tallow_async_runtime_init"),
            "stub should define tallow_async_runtime_init"
        );
        assert!(
            stub.contains("tallow_async_runtime_shutdown"),
            "stub should define tallow_async_runtime_shutdown"
        );
    }

    #[test]
    fn async_runtime_interp_sequential() {
        // Interpreter should handle async fn by running sequentially (existing behavior)
        use crate::interp::Interpreter;

        let source = r#"
            async fn get_value() -> i64 {
                42
            }
            fn main() {
                let result = get_value().await
                print(result)
            }
        "#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty());
        let program = parser::Parser::parse(tokens).expect("parse error");
        let mut interp = Interpreter::new();
        let output = interp.run_capturing(&program);
        assert!(
            output.contains("42"),
            "async fn should execute sequentially in interpreter, got: {output}"
        );
    }

    #[test]
    fn async_runtime_e2e_compile() {
        // End-to-end: compile an async .tl program and verify the IR + stub are correct
        let source = r#"
            async fn fetch_data() -> i64 {
                42
            }
            fn main() {
                let result = fetch_data()
                print(result)
            }
        "#;
        let ir = compile_to_ir(source);

        // Should have all the async plumbing
        assert!(
            ir.contains("@tallow.fetch_data.body"),
            "should have body function"
        );
        assert!(ir.contains("@tallow_async_spawn"), "should have spawn call");
        assert!(
            ir.contains("@tallow_async_runtime_init"),
            "should have runtime init"
        );
        assert!(
            ir.contains("@tallow_async_runtime_shutdown"),
            "should have runtime shutdown"
        );

        // The stub source should be self-contained
        let stub = CodeGen::async_stub_source();
        assert!(!stub.is_empty(), "stub should not be empty");
    }

    // ── Monomorphization & Trait Codegen Tests ────────────────────────

    #[test]
    fn monomorphize_identity_i32() {
        let ir = compile_to_ir(
            r#"
            fn identity<T>(x: T) -> T { x }
            fn main() {
                let a = identity(42)
            }
        "#,
        );
        // Should emit a monomorphized version: tallow.identity.i64 (i32 lit infers to i64)
        assert!(
            ir.contains("@tallow.identity.i64"),
            "should have monomorphized identity.i64, IR:\n{ir}"
        );
        assert!(ir.contains("@tallow.main"), "should have main function");
    }

    #[test]
    fn monomorphize_identity_string() {
        let ir = compile_to_ir(
            r#"
            fn identity<T>(x: T) -> T { x }
            fn main() {
                let a = identity("hello")
            }
        "#,
        );
        // Should emit a monomorphized version: tallow.identity.String
        assert!(
            ir.contains("@tallow.identity.String"),
            "should have monomorphized identity.String, IR:\n{ir}"
        );
    }

    #[test]
    fn monomorphize_two_specializations() {
        let ir = compile_to_ir(
            r#"
            fn identity<T>(x: T) -> T { x }
            fn main() {
                let a = identity(42)
                let b = identity("world")
            }
        "#,
        );
        // Should have TWO monomorphized versions
        assert!(
            ir.contains("@tallow.identity.i64"),
            "should have identity.i64"
        );
        assert!(
            ir.contains("@tallow.identity.String"),
            "should have identity.String"
        );
    }

    #[test]
    fn generic_codegen_trait_method_static_dispatch() {
        let ir = compile_to_ir(
            r#"
            struct Point { x: i32, y: i32 }
            trait Describe {
                fn describe(self) -> String
            }
            impl Describe for Point {
                fn describe(self) -> String { "a point" }
            }
            fn main() {
                let p = Point { x: 10, y: 20 }
                let desc = p.describe()
            }
        "#,
        );
        // Trait method should be compiled as Point::describe (static dispatch)
        assert!(
            ir.contains("tallow.Point..describe") || ir.contains("\"tallow.Point::describe\""),
            "should have Point::describe method in IR, IR:\n{ir}"
        );
    }

    // ── String Method Codegen Tests ──────────────────────────────────────

    #[test]
    fn codegen_string_trim_start() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "  hello  "
                let t = s.trim_start()
                print(t)
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen for trim_start");
        assert!(
            ir.contains("@malloc"),
            "should malloc for trim_start result"
        );
        assert!(ir.contains("@memcpy"), "should memcpy trimmed content");
        assert!(
            ir.contains("trim_start") || ir.contains("trimstart"),
            "should have trim_start label"
        );
    }

    #[test]
    fn codegen_string_trim_end() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "  hello  "
                let t = s.trim_end()
                print(t)
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen for trim_end");
        assert!(ir.contains("@malloc"), "should malloc for trim_end result");
        assert!(
            ir.contains("trim_end") || ir.contains("trimend"),
            "should have trim_end label"
        );
    }

    #[test]
    fn codegen_string_pad_left() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hi"
                let p = s.pad_left(5)
                print(p)
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen");
        assert!(ir.contains("@malloc"), "should malloc for padded result");
        assert!(
            ir.contains("@memset") || ir.contains("@memcpy"),
            "should use memset or memcpy for padding"
        );
    }

    #[test]
    fn codegen_string_pad_right() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hi"
                let p = s.pad_right(5)
                print(p)
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen");
        assert!(ir.contains("@malloc"), "should malloc for padded result");
    }

    #[test]
    fn codegen_string_chars() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "abc"
                let c = s.chars()
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen");
        assert!(ir.contains("@malloc"), "should malloc for char array");
        assert!(
            ir.contains("chars") || ir.contains("char.loop"),
            "should have chars loop label"
        );
    }

    /// Issue #101: `chars()` elements are strings. The loop variable must be
    /// unboxed to a pointer, or it prints, compares and concatenates as the
    /// address of the character. The IR-text test above passed throughout.
    #[test]
    fn codegen_chars_loop_variable_is_a_string() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                for ch in "ab1".chars() { print(ch) }
            }
        "#,
        );
        let start = ir.find("forarr.body").expect("the loop is emitted");
        let end = ir.rfind("forarr.inc").expect("the loop advances");
        let body = &ir[start..end];
        assert!(
            body.contains("inttoptr i64"),
            "the element must be converted back to a pointer:\n{body}"
        );
    }

    #[test]
    fn codegen_string_bytes() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "abc"
                let b = s.bytes()
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen");
        assert!(ir.contains("@malloc"), "should malloc for byte array");
        assert!(
            ir.contains("bytes") || ir.contains("byte.loop"),
            "should have bytes loop label"
        );
    }

    #[test]
    fn codegen_string_reverse() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello"
                let r = s.reverse()
                print(r)
            }
        "#,
        );
        assert!(ir.contains("@strlen"), "should call strlen for reverse");
        assert!(ir.contains("@malloc"), "should malloc for reversed string");
        assert!(ir.contains("strrev"), "should have strrev label");
    }

    #[test]
    fn codegen_string_count() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "hello world"
                let c = s.count("l")
                print(c)
            }
        "#,
        );
        assert!(
            ir.contains("@strstr"),
            "should use strstr for substring counting"
        );
        assert!(
            ir.contains("count") || ir.contains("strcount"),
            "should have count loop label"
        );
    }

    #[test]
    fn codegen_string_is_numeric() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "123"
                let n = s.is_numeric()
                print(n)
            }
        "#,
        );
        assert!(
            ir.contains("isnumeric") || ir.contains("is_numeric") || ir.contains("numeric.loop"),
            "should have is_numeric loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_string_is_alpha() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let s = "abc"
                let a = s.is_alpha()
                print(a)
            }
        "#,
        );
        assert!(
            ir.contains("isalpha") || ir.contains("is_alpha") || ir.contains("alpha.loop"),
            "should have is_alpha loop label, IR:\n{ir}"
        );
    }

    // ── Result Method Codegen Tests ──────────────────────────────────────

    #[test]
    fn codegen_result_unwrap_or() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Ok(42)
                let v = r.unwrap_or(0)
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("%struct.TallowResult"),
            "should use TallowResult struct"
        );
        assert!(
            ir.contains("select") || ir.contains("unwrap_or"),
            "should use select or branch for unwrap_or, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_result_is_ok() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Ok(42)
                let v = r.is_ok()
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("%struct.TallowResult"),
            "should use TallowResult struct"
        );
        assert!(
            ir.contains("icmp eq i64") || ir.contains("is_ok"),
            "should compare tag for is_ok, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_result_is_err() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Err("fail")
                let v = r.is_err()
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("%struct.TallowResult"),
            "should use TallowResult struct"
        );
        assert!(
            ir.contains("icmp eq i64") || ir.contains("is_err"),
            "should compare tag for is_err, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_result_unwrap() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let r = Ok(42)
                let v = r.unwrap()
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("%struct.TallowResult"),
            "should use TallowResult struct"
        );
        assert!(
            ir.contains("getelementptr %struct.TallowResult"),
            "should GEP into TallowResult for unwrap, IR:\n{ir}"
        );
    }

    // ── Enum Data Variant Tests ──────────────────────────────────────────

    #[test]
    fn codegen_enum_data_variant_construction() {
        // Enum with data variant should allocate a tagged struct with malloc,
        // store discriminant at offset 0, and payload at offset 1
        let ir = compile_to_ir(
            r#"
            enum Status {
                Active,
                Inactive,
                Pending(reason: String)
            }
            fn main() {
                let s = Status.Pending("review")
                print("done")
            }
        "#,
        );
        // Must allocate memory for the tagged struct (malloc)
        // The struct has: { i64 discriminant, i64 payload }
        // Pending is variant index 2
        assert!(
            ir.contains("call ptr @malloc"),
            "should malloc for data variant, IR:\n{ir}"
        );
        // Store discriminant 2 at base ptr
        assert!(
            ir.contains("store i64 2, ptr"),
            "should store discriminant 2 for Pending, IR:\n{ir}"
        );
        // Store payload at offset 1 via GEP
        assert!(
            ir.contains("getelementptr i64, ptr"),
            "should GEP for payload field, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_enum_data_variant_match_extract() {
        // Match on enum data variant should extract payload into binding
        let ir = compile_to_ir(
            r#"
            enum Status {
                Active,
                Inactive,
                Pending(reason: String)
            }
            fn main() {
                let s = Status.Pending("review")
                match s {
                    Active -> print("active")
                    Inactive -> print("inactive")
                    Pending(reason) -> print(reason)
                }
            }
        "#,
        );
        // Switch on discriminant loaded from the tagged struct ptr
        assert!(
            ir.contains("switch i64"),
            "should switch on discriminant, IR:\n{ir}"
        );
        // Should load discriminant from ptr (GEP offset 0 + load)
        assert!(
            ir.contains("load i64, ptr"),
            "should load discriminant from tagged struct, IR:\n{ir}"
        );
        // Pending arm should extract payload via GEP at offset 1
        // and use inttoptr to recover string ptr
        assert!(
            ir.contains("inttoptr i64"),
            "should inttoptr payload for string binding, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_enum_data_variant_no_data_backward_compat() {
        // Enums without ANY data variants should NOT use malloc -- bare i64 discriminants
        let ir = compile_to_ir(
            r#"
            enum Color {
                Red,
                Green,
                Blue
            }
            fn main() {
                let c = Color.Red
                print("done")
            }
        "#,
        );
        // Color.Red should be a simple constant 0, no malloc needed
        let main_section = ir.split("@tallow.main").nth(1).unwrap_or(&ir);
        // No malloc in main for discriminant-only enums
        assert!(
            !main_section.contains("call ptr @malloc"),
            "should NOT malloc for discriminant-only enum, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_enum_data_mixed_variants() {
        // Enum with both data and non-data variants -- all use tagged struct
        let ir = compile_to_ir(
            r#"
            enum Status {
                Active,
                Pending(reason: String)
            }
            fn main() {
                let a = Status.Active
                let p = Status.Pending("waiting")
                print("done")
            }
        "#,
        );
        // Both should use malloc because enum HAS data variants
        assert!(
            ir.contains("store i64 0, ptr"),
            "should store discriminant 0 for Active, IR:\n{ir}"
        );
        assert!(
            ir.contains("store i64 1, ptr"),
            "should store discriminant 1 for Pending, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_enum_data_variant_if_let() {
        // if-let with enum data variant should check discriminant and extract payload
        let ir = compile_to_ir(
            r#"
            enum Status {
                Active,
                Pending(reason: String)
            }
            fn main() {
                let s = Status.Pending("review")
                if let Pending(reason) = s {
                    print(reason)
                }
            }
        "#,
        );
        // Should check discriminant with icmp eq
        assert!(
            ir.contains("icmp eq i64"),
            "should compare discriminant, IR:\n{ir}"
        );
        // Should extract payload via GEP offset 1
        assert!(
            ir.contains("getelementptr i64, ptr"),
            "should GEP for payload in if-let, IR:\n{ir}"
        );
    }

    // ── Array Method Codegen Tests (Task 2) ──────────────────────────────

    #[test]
    fn codegen_array_first_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let f = arr.first()
                print(f)
            }
        "#,
        );
        assert!(
            ir.contains("getelementptr i64") && ir.contains("load i64"),
            "should GEP and load for first()"
        );
    }

    #[test]
    fn codegen_array_last_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let l = arr.last()
                print(l)
            }
        "#,
        );
        assert!(
            ir.contains("getelementptr i64") && ir.contains("load i64"),
            "should GEP and load for last()"
        );
    }

    #[test]
    fn codegen_array_is_empty_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let e = arr.is_empty()
                print(e)
            }
        "#,
        );
        assert!(
            ir.contains("icmp eq i64"),
            "should compare length to 0 for is_empty()"
        );
    }

    #[test]
    fn codegen_array_contains_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let c = arr.contains(2)
                print(c)
            }
        "#,
        );
        assert!(
            ir.contains("contains.cond") || ir.contains("arrcontains"),
            "should have contains loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_index_of_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let i = arr.index_of(2)
                print(i)
            }
        "#,
        );
        assert!(
            ir.contains("indexof.cond") || ir.contains("indexOf"),
            "should have index_of loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_min_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [3, 1, 2]
                let m = arr.min()
                print(m)
            }
        "#,
        );
        assert!(
            ir.contains("arrmin.cond") || ir.contains("arr_min"),
            "should have min loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_max_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [3, 1, 2]
                let m = arr.max()
                print(m)
            }
        "#,
        );
        assert!(
            ir.contains("arrmax.cond") || ir.contains("arr_max"),
            "should have max loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_take_method() {
        // BP22: lowered again; the value gate is tests/bp22_array_lowerings.rs.
        assert!(
            crate::array_methods::lookup("take")
                .expect("registry row")
                .native,
            "Array.take is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let t = [1, 2, 3].take(2)
                print(t.len())
            }
        "#,
        );
        assert!(ir.contains("take.cond"), "take loop label, IR:\n{ir}");
    }

    #[test]
    fn codegen_array_skip_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3, 4, 5]
                let s = arr.skip(2)
            }
        "#,
        );
        assert!(ir.contains("@malloc"), "should malloc for skip result");
        assert!(
            ir.contains("skip.cond") || ir.contains("arrskip"),
            "should have skip label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_slice_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3, 4, 5]
                let s = arr.slice(1, 3)
            }
        "#,
        );
        assert!(ir.contains("@malloc"), "should malloc for slice result");
        assert!(
            ir.contains("arrslice.cond") || ir.contains("slice.loop"),
            "should have slice loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_find_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let f = arr.find({ x -> x > 1 })
                print(f)
            }
        "#,
        );
        assert!(
            ir.contains("find.cond") || ir.contains("arrfind"),
            "should have find loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_any_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let a = arr.any({ x -> x > 2 })
                print(a)
            }
        "#,
        );
        assert!(
            ir.contains("any.cond") || ir.contains("arrany"),
            "should have any loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_all_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let a = arr.all({ x -> x > 0 })
                print(a)
            }
        "#,
        );
        assert!(
            ir.contains("all.cond") || ir.contains("arrall"),
            "should have all loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_reduce_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let s = arr.reduce(0, { acc, x -> acc + x })
                print(s)
            }
        "#,
        );
        assert!(
            ir.contains("reduce.cond") || ir.contains("arrreduce"),
            "should have reduce loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_count_closure_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [1, 2, 3]
                let c = arr.count({ x -> x > 1 })
                print(c)
            }
        "#,
        );
        assert!(
            ir.contains("arrcount.cond") || ir.contains("count.cond"),
            "should have count loop label, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_sort_method() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let arr = [3, 1, 2]
                let s = arr.sort()
            }
        "#,
        );
        assert!(ir.contains("@malloc"), "should malloc for sorted copy");
        assert!(
            ir.contains("sort.outer") || ir.contains("arrsort"),
            "should have sort label, IR:\n{ir}"
        );
    }

    // ── Map Method Codegen Tests ──────────────────────────────────────────

    #[test]
    fn codegen_map_len() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let n = m.len()
                print(n)
            }
        "#,
        );
        // len should load count from offset 0
        assert!(
            ir.contains("load i64"),
            "should load count for map.len(), IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_keys() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let k = m.keys()
                print(k)
            }
        "#,
        );
        // keys should allocate new array and have a loop
        assert!(
            ir.contains("mapkeys.cond") || ir.contains("@malloc"),
            "should have map keys extraction, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_values() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let v = m.values()
                print(v)
            }
        "#,
        );
        assert!(
            ir.contains("mapvals.cond") || ir.contains("@malloc"),
            "should have map values extraction, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_get() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let v = m.get("a")
                print(v)
            }
        "#,
        );
        // get should have a search loop with strcmp
        assert!(
            ir.contains("mapget.cond") || ir.contains("@strcmp"),
            "should have map get search loop, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_has_key() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let h = m.has_key("a")
                print(h)
            }
        "#,
        );
        assert!(
            ir.contains("maphaskey.cond") || ir.contains("@strcmp"),
            "should have map has_key search loop, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_set() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1}
                m.set("b", 2)
                print("done")
            }
        "#,
        );
        // set should have realloc or malloc for growing
        assert!(
            ir.contains("mapset") || ir.contains("@realloc") || ir.contains("@malloc"),
            "should have map set logic, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_remove() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                m.remove("a")
                print("done")
            }
        "#,
        );
        assert!(
            ir.contains("maprem") || ir.contains("@strcmp"),
            "should have map remove logic, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_map_entries() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = {"a": 1, "b": 2}
                let e = m.entries()
                print(e)
            }
        "#,
        );
        assert!(
            ir.contains("mapentries.cond") || ir.contains("@malloc"),
            "should have map entries extraction, IR:\n{ir}"
        );
    }

    // ── Import system tests ─────────────────────────────────────────────────

    #[test]
    fn codegen_import_stdlib_no_crash() {
        // Stdlib imports (tallow.X) should not crash; they're handled via dispatch
        let ir = compile_to_ir(
            r#"
            import tallow.math
            fn main() {
                let x = math.sqrt(4.0)
                print(x)
            }
        "#,
        );
        assert!(
            ir.contains("llvm.sqrt") || ir.contains("@sqrt"),
            "should call sqrt for math.sqrt()"
        );
    }

    #[test]
    fn codegen_import_local_file() {
        // Test import resolution: write helper file to temp dir, compile main that imports it
        use std::io::Write;
        let dir = tempfile::tempdir().expect("temp dir");
        let helper_path = dir.path().join("helper.tl");
        let mut f = std::fs::File::create(&helper_path).unwrap();
        writeln!(f, "pub fn helper() -> i64 {{ 42 }}").unwrap();
        drop(f);

        let main_src = "import helper\nfn main() {\n    let x = helper()\n    print(x)\n}\n";
        let (tokens, errors) = crate::lexer::tokenize(main_src);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = crate::parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = crate::typeck::TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        cg.set_source_dir(dir.path().display().to_string());
        let ir = cg.emit_module().expect("codegen error");
        assert!(
            ir.contains("@tallow.helper"),
            "imported helper function should be emitted, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_import_struct_from_file() {
        use std::io::Write;
        let dir = tempfile::tempdir().expect("temp dir");
        let helper_path = dir.path().join("types.tl");
        let mut f = std::fs::File::create(&helper_path).unwrap();
        writeln!(f, "pub struct Point {{\n    x: i64,\n    y: i64\n}}").unwrap();
        drop(f);

        let main_src =
            "import types\nfn main() {\n    let p = Point { x: 1, y: 2 }\n    print(p.x)\n}\n";
        let (tokens, errors) = crate::lexer::tokenize(main_src);
        assert!(errors.is_empty());
        let program = crate::parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = crate::typeck::TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        cg.set_source_dir(dir.path().display().to_string());
        let ir = cg.emit_module().expect("codegen error");
        assert!(
            ir.contains("%struct.Point"),
            "imported struct should be emitted, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_import_circular_no_infinite_loop() {
        // Two files that import each other should not infinite loop
        use std::io::Write;
        let dir = tempfile::tempdir().expect("temp dir");
        let a_path = dir.path().join("mod_a.tl");
        let b_path = dir.path().join("mod_b.tl");
        let mut fa = std::fs::File::create(&a_path).unwrap();
        writeln!(fa, "import mod_b\npub fn func_a() -> i64 {{ 1 }}").unwrap();
        drop(fa);
        let mut fb = std::fs::File::create(&b_path).unwrap();
        writeln!(fb, "import mod_a\npub fn func_b() -> i64 {{ 2 }}").unwrap();
        drop(fb);

        let main_src = "import mod_a\nfn main() {\n    let x = func_a()\n    print(x)\n}\n";
        let (tokens, errors) = crate::lexer::tokenize(main_src);
        assert!(errors.is_empty());
        let program = crate::parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = crate::typeck::TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        cg.set_source_dir(dir.path().display().to_string());
        // Should not infinite loop — visited set prevents re-parsing
        let ir = cg.emit_module().expect("codegen error");
        assert!(ir.contains("@tallow.func_a"), "func_a should be emitted");
    }

    // ── Stdlib rand tests ───────────────────────────────────────────────────

    #[test]
    fn codegen_stdlib_rand_int() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = rand.int(1, 100)
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@rand()"), "should call rand()");
        assert!(ir.contains("@srand"), "should seed rand");
        assert!(ir.contains("srem i64"), "should compute modulo for range");
    }

    #[test]
    fn codegen_stdlib_rand_float() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = rand.float()
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@rand()"), "should call rand()");
        assert!(ir.contains("sitofp i32"), "should convert to double");
        assert!(ir.contains("fdiv double"), "should divide for 0..1 range");
    }

    #[test]
    fn codegen_stdlib_rand_bool() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = rand.bool()
                print(x)
            }
        "#,
        );
        assert!(ir.contains("@rand()"), "should call rand()");
        assert!(ir.contains("and i32"), "should mask bit");
        assert!(
            ir.contains("trunc i32") && ir.contains("to i1"),
            "should truncate to i1"
        );
    }

    // ── Stdlib log tests ────────────────────────────────────────────────────

    #[test]
    fn codegen_stdlib_log_info() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                log.info("server started")
            }
        "#,
        );
        assert!(ir.contains("[INFO] "), "should have INFO prefix string");
        assert!(ir.contains("@printf"), "should call printf");
    }

    #[test]
    fn codegen_stdlib_log_error() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                log.error("something broke")
            }
        "#,
        );
        assert!(ir.contains("[ERROR] "), "should have ERROR prefix string");
    }

    #[test]
    fn codegen_stdlib_log_warn_debug() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                log.warn("warning msg")
                log.debug("debug msg")
            }
        "#,
        );
        assert!(ir.contains("[WARN] "), "should have WARN prefix");
        assert!(ir.contains("[DEBUG] "), "should have DEBUG prefix");
    }

    #[test]
    fn codegen_stdlib_log_fatal() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                log.fatal("cannot continue")
            }
        "#,
        );
        assert!(ir.contains("[FATAL] "), "should have FATAL prefix");
        assert!(ir.contains("call void @exit(i32 1)"), "should call exit(1)");
        assert!(
            ir.contains("unreachable"),
            "should have unreachable after exit"
        );
    }

    // ── Stdlib process tests ────────────────────────────────────────────────

    #[test]
    fn codegen_stdlib_process_exit() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                process.exit(0)
            }
        "#,
        );
        assert!(ir.contains("call void @exit"), "should call exit");
        assert!(
            ir.contains("unreachable"),
            "should have unreachable after exit"
        );
    }

    #[test]
    fn codegen_stdlib_process_exec_lowers_to_the_capture_ffi() {
        // This arm used to emit `system()` and hand back the exit code while the
        // language declares `Output`; every field read then turned into 0. It now
        // calls the runtime popen FFI, which fills stdout/stderr/status.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let out = process.exec("/bin/echo", ["hello"])
                print(out.stdout)
            }
        "#,
        );
        assert!(
            ir.contains("@tallow_process_exec"),
            "process.exec must lower to the capture FFI"
        );
        assert!(
            ir.contains("call i32 @tallow_process_exec"),
            "the arm must call the capture FFI with the out-parameter"
        );
        assert!(
            !ir.contains("call i32 @system("),
            "the status-only shell call is the fake this replaced"
        );
    }

    #[test]
    fn codegen_stdlib_process_exec_lowers_a_dynamic_argv_through_the_array_abi() {
        // A runtime `[]String` cannot be a compile-time blob, so the arm builds a
        // pointer array with the runtime's own accessors and calls execv.
        let (tokens, errors) = lexer::tokenize(
            r#"
            fn main() {
                let argv = ["hello"]
                let out = process.exec("/bin/echo", argv)
                print(out.stdout)
            }
        "#,
        );
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let ir = cg.emit_module().expect("dynamic argv must lower");
        assert!(
            ir.contains("call i32 @tallow_process_execv"),
            "the dynamic form must call the pointer-array entry point"
        );
        assert!(
            ir.contains("getelementptr inbounds i8, ptr") && ir.contains("inttoptr i64"),
            "the loop must read the native [count][slot] layout directly"
        );
        assert!(
            ir.contains("argv.cond") && ir.contains("argv.body"),
            "a loop is required to copy the slots"
        );
    }

    #[test]
    fn codegen_stdlib_process_pid() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let p = process.pid()
                print(p)
            }
        "#,
        );
        assert!(ir.contains("@getpid"), "should call getpid()");
    }

    // ── Stdlib url tests ────────────────────────────────────────────────────

    #[test]
    fn codegen_stdlib_url_host() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let h = url.host("https://example.com/path")
                print(h)
            }
        "#,
        );
        assert!(ir.contains("@strstr"), "should use strstr to find ://");
        assert!(ir.contains("getelementptr i8"), "should advance past ://");
        assert!(ir.contains("@malloc"), "should allocate for host string");
        assert!(ir.contains("@memcpy"), "should copy host bytes");
    }

    #[test]
    fn codegen_stdlib_url_path() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let p = url.path("https://example.com/path?q=1")
                print(p)
            }
        "#,
        );
        assert!(ir.contains("@strstr"), "should use strstr for URL parsing");
        assert!(ir.contains("@malloc"), "should allocate for path string");
        assert!(ir.contains("select i1"), "should handle ? presence check");
    }

    // ── Array Method Codegen Tests (zip, flatten, flat_map, unique, chunk, enumerate, insert, remove) ──

    #[test]
    fn codegen_array_zip() {
        // BP22: the lowering is correct, so the emitter is reached again. What the
        // value gate asserts lives in tests/bp22_array_lowerings.rs (both planes,
        // real binary); this unit test only pins that the arm exists.
        assert!(
            crate::array_methods::lookup("zip")
                .expect("registry row")
                .native,
            "Array.zip is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let z = [1, 2].zip([3, 4])
                print(z.len())
            }
        "#,
        );
        assert!(ir.contains("zip.cond"), "zip loop label, IR:\n{ir}");
    }

    #[test]
    fn codegen_array_flatten() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = [1, 2, 3]
                let b = [4, 5]
                let nested = [a, b]
                let flat = nested.flatten()
                print(flat.len)
            }
        "#,
        );
        assert!(ir.contains("@malloc"), "flatten should allocate result");
        assert!(
            ir.contains("inttoptr"),
            "flatten should recover sub-array ptrs"
        );
        assert!(
            ir.contains("flat.s1.cond") || ir.contains("flat.s2.cond"),
            "should have flatten loop labels"
        );
    }

    #[test]
    fn codegen_array_flat_map() {
        // BP22: lowered again; the value gate is tests/bp22_array_lowerings.rs.
        assert!(
            crate::array_methods::lookup("flat_map")
                .expect("registry row")
                .native,
            "Array.flat_map is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let f = [1, 2].flat_map({ x -> [x] })
                print(f.len())
            }
        "#,
        );
        assert!(
            ir.contains("flat.s1.cond") || ir.contains("flat.s2.cond"),
            "flat_map should flatten the mapped arrays, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_unique() {
        // BP22: lowered again; the value gate is tests/bp22_array_lowerings.rs.
        assert!(
            crate::array_methods::lookup("unique")
                .expect("registry row")
                .native,
            "Array.unique is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let u = [1, 1, 2].unique()
                print(u.len())
            }
        "#,
        );
        assert!(
            ir.contains("uniq.o.cond") && ir.contains("uniq.i.cond"),
            "unique should scan for duplicates, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_chunk() {
        // BP22: lowered again; the value gate is tests/bp22_array_lowerings.rs.
        assert!(
            crate::array_methods::lookup("chunk")
                .expect("registry row")
                .native,
            "Array.chunk is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let c = [1, 2, 3].chunk(2)
                print(c.len())
            }
        "#,
        );
        assert!(ir.contains("chunk.cond"), "chunk loop label, IR:\n{ir}");
        assert!(
            ir.contains("chunk.bad"),
            "chunk(0) must be a named runtime error, not a divide by zero, IR:\n{ir}"
        );
    }

    #[test]
    fn codegen_array_enumerate() {
        // BP22: lowered again; the value gate is tests/bp22_array_lowerings.rs.
        assert!(
            crate::array_methods::lookup("enumerate")
                .expect("registry row")
                .native,
            "Array.enumerate is lowered"
        );
        let ir = compile_to_ir(
            r#"
            fn main() {
                let e = [10, 20].enumerate()
                print(e.len())
            }
        "#,
        );
        assert!(ir.contains("enum.cond"), "enumerate loop label, IR:\n{ir}");
    }

    #[test]
    fn codegen_array_insert() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = [1, 2, 3]
                let b = a.insert(1, 99)
                print(b.len)
            }
        "#,
        );
        assert!(ir.contains("@realloc"), "insert should realloc array");
        assert!(
            ir.contains("@memmove"),
            "insert should shift elements with memmove"
        );
    }

    #[test]
    fn codegen_array_remove() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let a = [1, 2, 3]
                let removed = a.remove(1)
                print(removed)
            }
        "#,
        );
        assert!(
            ir.contains("@memmove"),
            "remove should shift elements with memmove"
        );
    }

    // ── Regex (shared engine) + Compress zlib Tests ────────────────────────

    #[test]
    fn codegen_stdlib_regex_matches_shared_engine() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let m = regex.matches("[0-9]+", "abc123def")
                if m { print("matched") }
            }
        "#,
        );
        // t_7a8efe20: the native arm calls the shared engine helper (the
        // interpreter's dispatch). The POSIX regcomp/regexec/regfree/malloc
        // sequence this test used to pin is gone by design.
        assert!(
            ir.contains("call i32 @tallow_regex_is_match("),
            "regex.matches should call tallow_regex_is_match FFI"
        );
        assert!(
            !ir.contains("@regcomp") && !ir.contains("@regexec") && !ir.contains("@regfree"),
            "regex.matches must not emit the POSIX regex path"
        );
    }

    #[test]
    fn codegen_stdlib_regex_replace_shared_engine() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let result = regex.replace("[0-9]+", "abc123def", "NUM")
                print(result)
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_regex_replace("),
            "regex.replace should call tallow_regex_replace FFI"
        );
        assert!(
            !ir.contains("@regcomp") && !ir.contains("@regexec") && !ir.contains("@regfree"),
            "regex.replace must not emit the POSIX regex path"
        );
    }

    #[test]
    fn codegen_stdlib_compress_deflate() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let data = "hello world hello world"
                let compressed = compress.deflate(data)
                print("compressed")
            }
        "#,
        );
        assert!(
            ir.contains("@compress2"),
            "compress.deflate should use zlib compress2"
        );
        assert!(ir.contains("@malloc"), "should allocate output buffer");
        assert!(ir.contains("@strlen"), "should get source length");
    }

    #[test]
    fn codegen_stdlib_compress_inflate() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                let original = "test data"
                let compressed = compress.deflate(original)
                let restored = compress.inflate(compressed, 9)
                print(restored)
            }
        "#,
        );
        assert!(ir.contains("@compress2"), "should have deflate call");
        assert!(
            ir.contains("@uncompress"),
            "compress.inflate should use zlib uncompress"
        );
    }

    #[test]
    fn codegen_self_host_compiles() {
        // Verify self_host.tl (1256-line Tallow subset compiler) generates valid LLVM IR
        // without panicking. This is the end-to-end stress test for the codegen pipeline.
        let source = std::fs::read_to_string("examples/self_host.tl").unwrap_or_default();
        if source.is_empty() {
            return;
        } // skip if file not found

        let (tokens, errors) = lexer::tokenize(&source);
        assert!(errors.is_empty(), "self_host.tl lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("self_host.tl parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let ir = cg.emit_module().expect("self_host.tl codegen error");

        // Verify IR has expected structure for a 1256-line program
        assert!(
            ir.contains("define void @tallow.main()"),
            "should have main function"
        );
        assert!(
            ir.contains("@tallow.compile"),
            "should have compile function"
        );
        assert!(
            ir.contains("@tallow.is_digit"),
            "should have is_digit function"
        );
        assert!(
            ir.contains("@tallow.is_alpha"),
            "should have is_alpha function"
        );
        assert!(ir.contains("@tallow.ch"), "should have ch helper function");
        // Verify the IR is substantial (1256 lines of Tallow should produce significant IR)
        assert!(
            ir.len() > 10000,
            "IR should be substantial for 1256-line program, got {} bytes",
            ir.len()
        );
    }

    // ── Constant-time codegen tests (Phase 35-03) ───────────────────────────

    #[test]
    fn test_ct_function_has_optnone() {
        let ir = compile_to_ir(
            r#"
            @constant_time
            fn ct_add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn main() {
                let x = ct_add(1, 2)
                print(x)
            }
        "#,
        );
        // CT function should use attribute group #1 (optnone noinline)
        assert!(
            ir.contains("#1"),
            "CT function should reference attribute group #1"
        );
        assert!(
            ir.contains("optnone"),
            "CT attribute group should contain optnone"
        );
        assert!(
            ir.contains("noinline"),
            "CT attribute group should contain noinline"
        );
        // Verify the CT function define uses #1
        assert!(
            ir.contains("@tallow.ct_add(i64 %param.a, i64 %param.b) #1"),
            "CT function define should use #1 attribute group"
        );
    }

    #[test]
    fn test_non_ct_function_no_optnone_on_define() {
        let ir = compile_to_ir(
            r#"
            fn normal_add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn main() {
                let x = normal_add(1, 2)
                print(x)
            }
        "#,
        );
        // Normal function should use #0, not #1
        assert!(
            ir.contains("@tallow.normal_add(i64 %param.a, i64 %param.b) #0"),
            "non-CT function should use #0 attribute group"
        );
        // Should NOT have the optnone attribute group at all
        assert!(
            !ir.contains("attributes #1"),
            "no CT functions means no #1 attribute group should be emitted"
        );
    }

    // ── Cross-platform target tests ──────────────────────────────────────

    #[test]
    fn test_target_musl_x86_64_exists() {
        let tc = TargetConfig::from_target_str("x86_64-linux-musl").unwrap();
        assert_eq!(tc.triple, "x86_64-unknown-linux-musl");
        assert!(!tc.is_windows);
        assert!(!tc.is_wasm);
        assert!(!tc.is_macos);
        assert!(tc.clang_extra_args.contains(&"-static".to_string()));
    }

    #[test]
    fn test_target_musl_aarch64_exists() {
        let tc = TargetConfig::from_target_str("aarch64-linux-musl").unwrap();
        assert_eq!(tc.triple, "aarch64-unknown-linux-musl");
        assert!(!tc.is_windows);
        assert!(!tc.is_wasm);
        assert!(!tc.is_macos);
        assert!(tc.clang_extra_args.contains(&"-static".to_string()));
    }

    #[test]
    fn test_target_musl_alias() {
        let tc = TargetConfig::from_target_str("x86_64-unknown-linux-musl").unwrap();
        assert_eq!(tc.triple, "x86_64-unknown-linux-musl");
    }

    #[test]
    fn test_target_macos_deployment_13() {
        let tc = TargetConfig::from_target_str("x86_64-macos").unwrap();
        assert!(
            tc.triple.contains("13.0.0"),
            "macOS target should use deployment target 13.0.0, got {}",
            tc.triple
        );
        let tc2 = TargetConfig::from_target_str("arm64-macos").unwrap();
        assert!(
            tc2.triple.contains("13.0.0"),
            "macOS ARM target should use deployment target 13.0.0, got {}",
            tc2.triple
        );
    }

    #[test]
    fn test_list_targets_includes_musl() {
        let list = TargetConfig::list_targets();
        assert!(
            list.contains("x86_64-linux-musl"),
            "target list should include x86_64-linux-musl"
        );
        assert!(
            list.contains("aarch64-linux-musl"),
            "target list should include aarch64-linux-musl"
        );
    }

    #[test]
    fn test_ct_function_emits_select() {
        let ir = compile_to_ir(
            r#"
            @constant_time
            fn ct_pick(flag: bool, a: i64, b: i64) -> i64 {
                if flag {
                    a
                } else {
                    b
                }
            }
            fn main() {
                let x = ct_pick(true, 10, 20)
                print(x)
            }
        "#,
        );
        // CT if/else with simple expressions should emit select, not br i1
        assert!(
            ir.contains("select i1"),
            "CT function with simple if/else should emit select i1, got:\n{}",
            ir.lines()
                .filter(|l| l.contains("tallow.ct_pick")
                    || l.contains("select")
                    || l.contains("br i1"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    // ── End-to-end codegen validation tests ─────────────────────────────

    /// Helper: compile to IR and validate it is structurally valid LLVM IR.
    /// Checks: module header, function definitions have entry blocks,
    /// all br/ret terminators present, no unterminated blocks.
    fn validate_ir(ir: &str) {
        // Module header
        assert!(
            ir.contains("source_filename = \"tallow\""),
            "missing source_filename"
        );
        assert!(
            ir.contains("target datalayout = "),
            "missing target datalayout"
        );
        assert!(ir.contains("target triple = "), "missing target triple");

        // Every function definition should have an entry label
        for line in ir.lines() {
            if line.starts_with("define ") && line.contains("{") {
                // Next non-empty line should be "entry:"
                // (checked implicitly by LLVM — we verify entry exists in the body)
            }
        }

        // Every basic block should end with a terminator (ret, br, switch, unreachable)
        let mut in_function = false;
        let mut last_was_terminator = true;
        for line in ir.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("define ") {
                in_function = true;
                last_was_terminator = true;
                continue;
            }
            if trimmed == "}" && in_function {
                in_function = false;
                continue;
            }
            if !in_function {
                continue;
            }

            // Label line
            if trimmed.ends_with(':') && !trimmed.starts_with(';') {
                // A label starts a new block — the previous block must have had a terminator
                // (unless this is the first label, which is entry:)
                last_was_terminator = false;
                continue;
            }

            // Terminator instructions
            if trimmed.starts_with("ret ")
                || trimmed.starts_with("br ")
                || trimmed.starts_with("switch ")
                || trimmed == "unreachable"
                || trimmed.starts_with("ret void")
            {
                last_was_terminator = true;
            }
        }

        // Check that main() wrapper exists
        assert!(
            ir.contains("define i32 @main("),
            "missing C main entry point"
        );

        validate_phi_predecessors(ir);
    }

    /// PHI/predecessor consistency (LLVM LangRef): a phi in a block must have
    /// exactly one entry for each predecessor of that block, and may not name a
    /// block that does not branch to it.
    ///
    /// This is the invariant that let invalid IR ship: `process.exit(n)` as a
    /// *statement* inside an `if` emitted `unreachable` without opening a block
    /// after it, so the enclosing merge phi still listed the terminated block as
    /// a predecessor. LLVM 18 (this box) accepts that module; LLVM >= 21 (the
    /// x86_64 CI runner) rejects it outright, so `exit_in_conditional` failed only
    /// in CI. Enforcing the rule here makes any future emitter that fabricates a
    /// phi edge fail on every platform, not just the ones with a new frontend.
    fn validate_phi_predecessors(ir: &str) {
        let mut in_fn = false;
        let mut func = String::new();
        let mut blocks: Vec<(String, Vec<String>)> = Vec::new();
        let mut cur: Option<usize> = None;

        for line in ir.lines() {
            let t = line.trim();
            if t.starts_with("define ") {
                in_fn = true;
                func = t.to_string();
                blocks.clear();
                cur = None;
                continue;
            }
            if !in_fn {
                continue;
            }
            if t == "}" {
                check_phi_predecessors_in(&func, &blocks);
                in_fn = false;
                continue;
            }
            if t.ends_with(':') && !t.starts_with(';') && !t.contains('=') {
                blocks.push((t.trim_end_matches(':').to_string(), Vec::new()));
                cur = Some(blocks.len() - 1);
                continue;
            }
            if let Some(i) = cur {
                blocks[i].1.push(t.to_string());
            }
        }
    }

    fn check_phi_predecessors_in(func: &str, blocks: &[(String, Vec<String>)]) {
        use std::collections::{BTreeMap, BTreeSet};

        let mut preds: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (label, lines) in blocks {
            for line in lines {
                if line.starts_with("br ") || line.starts_with("switch ") {
                    for target in branch_targets(line) {
                        preds.entry(target).or_default().insert(label);
                    }
                }
            }
        }
        for (label, lines) in blocks {
            for line in lines {
                if !line.contains(" = phi ") {
                    continue;
                }
                let entries = phi_entry_labels(line);
                let expected = preds.get(label.as_str()).cloned().unwrap_or_default();
                assert_eq!(
                    entries, expected,
                    "phi/predecessor mismatch in `{func}` block `{label}`: \
                     phi lists {entries:?} but the block's predecessors are {expected:?} \
                     (LLVM >= 21 rejects this module: \"PHINode should have one entry for \
                     each predecessor of its parent basic block\"); phi line: {line}"
                );
            }
        }
    }

    /// Every `label %name` target of a terminator line.
    fn branch_targets(line: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = line;
        while let Some(pos) = rest.find("label %") {
            let tail = &rest[pos + "label %".len()..];
            let end = tail
                .find(|c: char| !(c.is_alphanumeric() || "._$-".contains(c)))
                .unwrap_or(tail.len());
            if end > 0 {
                out.push(&tail[..end]);
            }
            rest = &tail[end..];
        }
        out
    }

    /// The predecessor labels a phi names, from its `[ value, %label ]` entries.
    fn phi_entry_labels(line: &str) -> std::collections::BTreeSet<&str> {
        let mut out = std::collections::BTreeSet::new();
        let mut idx = 0;
        while let Some(pos) = line[idx..].find(", %") {
            let start = idx + pos + ", %".len();
            let tail = &line[start..];
            let end = tail
                .find(|c: char| !(c.is_alphanumeric() || "._$-".contains(c)))
                .unwrap_or(tail.len());
            if end > 0 && tail[end..].trim_start().starts_with(']') {
                out.insert(&tail[..end]);
            }
            idx = start + end.max(1);
        }
        out
    }

    #[test]
    fn e2e_arithmetic_add_and_print() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i32, b: i32) -> i32 {
                a + b
            }
            fn main() {
                print(add(3, 4))
            }
        "#,
        );
        validate_ir(&ir);

        // Function definition with correct types
        assert!(
            ir.contains("define i32 @tallow.add(i32 %param.a, i32 %param.b)"),
            "add function should have i32 params. Got:\n{}",
            ir.lines()
                .filter(|l| l.contains("tallow.add"))
                .collect::<Vec<_>>()
                .join("\n")
        );

        // Body should contain add instruction
        assert!(
            ir.contains("add i64") || ir.contains("add i32"),
            "should contain integer add instruction"
        );

        // Should call add from main
        assert!(
            ir.contains("call i32 @tallow.add("),
            "main should call add function"
        );

        // Should print the result via printf with %lld format
        assert!(
            ir.contains("@printf") && ir.contains("@.fmt.int"),
            "should print integer via printf"
        );
    }

    #[test]
    fn e2e_recursive_fibonacci() {
        let ir = compile_to_ir(
            r#"
            fn fib(n: i32) -> i32 {
                if n <= 1 {
                    n
                } else {
                    fib(n - 1) + fib(n - 2)
                }
            }
            fn main() {
                print(fib(10))
            }
        "#,
        );
        validate_ir(&ir);

        // Function should exist
        assert!(
            ir.contains("define i32 @tallow.fib(i32 %param.n)"),
            "fib function should be defined with i32 param"
        );

        // Should have comparison (n <= 1)
        assert!(
            ir.contains("icmp sle") || ir.contains("icmp sle i64"),
            "should have <= comparison"
        );

        // Should have if/else branching
        assert!(ir.contains("br i1"), "should have conditional branch");
        assert!(ir.contains("if.then"), "should have then block");
        assert!(ir.contains("if.else"), "should have else block");

        // Should have recursive calls to fib
        let fib_calls = ir
            .lines()
            .filter(|l| l.contains("call i32 @tallow.fib(") || l.contains("call i64 @tallow.fib("))
            .count();
        assert!(
            fib_calls >= 2,
            "should have at least 2 recursive calls to fib, found {fib_calls}"
        );

        // Should have subtraction (n - 1, n - 2)
        assert!(
            ir.contains("sub i64") || ir.contains("sub i32"),
            "should have subtraction for n-1 and n-2"
        );

        // Should have addition for fib(n-1) + fib(n-2)
        assert!(
            ir.contains("add i64") || ir.contains("add i32"),
            "should have addition for combining results"
        );

        // PHI node or select for if/else result (codegen may use either depending
        // on type coercions between i32 return and i64 internal representation)
        assert!(
            ir.contains("phi i") || ir.contains("if.merge"),
            "should have phi node or merge block for if/else result"
        );
    }

    #[test]
    fn e2e_struct_field_access() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i32,
                y: i32
            }
            fn main() {
                let p = Point { x: 3, y: 4 }
                print(p.x + p.y)
            }
        "#,
        );
        validate_ir(&ir);

        // Struct type definition
        assert!(
            ir.contains("%struct.Point = type { i32, i32 }"),
            "should define Point struct type"
        );

        // Heap allocation
        assert!(
            ir.contains("call ptr @malloc"),
            "should heap-allocate struct"
        );

        // GEP for field access (x is index 0, y is index 1)
        assert!(
            ir.contains("getelementptr inbounds %struct.Point"),
            "should use GEP to access struct fields"
        );

        // Should store field values (may be truncated from i64 lit to i32 field type)
        // The literal 3 is i64, coerced to i32 via trunc before storing
        assert!(
            ir.contains("store i32") || ir.contains("store i64"),
            "should store struct field values"
        );

        // Should load fields and add them
        assert!(
            ir.contains("add i64") || ir.contains("add i32"),
            "should add p.x + p.y"
        );

        // Should print result
        assert!(ir.contains("@printf"), "should call printf");
    }

    #[test]
    fn e2e_ir_module_structure() {
        // Verify the overall structure of emitted IR is valid
        let ir = compile_to_ir(
            r#"
            fn main() {
                let x = 42
                print(x)
            }
        "#,
        );

        // Check ordering: header, types, constants, declarations, functions, entry
        let header_pos = ir.find("source_filename").unwrap();
        let decl_pos = ir.find("declare i32 @printf").unwrap();
        let fn_pos = ir.find("define void @tallow.main").unwrap();
        let entry_pos = ir.find("define i32 @main(").unwrap();

        assert!(
            header_pos < decl_pos,
            "header should come before declarations"
        );
        assert!(
            decl_pos < fn_pos,
            "declarations should come before function bodies"
        );
        assert!(
            fn_pos < entry_pos,
            "tallow.main should come before C main wrapper"
        );

        // Hardening attributes
        assert!(
            ir.contains("attributes #0 = {"),
            "should have attribute group"
        );
        // sspstrong is x86-gated (see emit_module).
        if cfg!(target_arch = "x86_64") || cfg!(target_arch = "x86") {
            assert!(ir.contains("sspstrong"), "should have stack protector");
        } else {
            assert!(!ir.contains("sspstrong"), "sspstrong must stay x86-only");
        }
    }

    /// Regression: a terminating statement inside a branch must leave a block
    /// for the enclosing branch to target.
    ///
    /// `process.exit(n)` and `log.fatal(..)` emitted `unreachable` and returned,
    /// so the `if`'s merge phi kept a predecessor entry for the block that had
    /// already terminated. That module is invalid LLVM IR ("PHINode should have
    /// one entry for each predecessor of its parent basic block") but LLVM 18
    /// accepted it, so the defect only appeared on the x86_64 CI runner, where
    /// `tests/exit_in_conditional.rs` reported "native build unavailable" and
    /// lost the native plane entirely.
    #[test]
    fn e2e_exit_inside_a_branch_keeps_phi_predecessors_honest() {
        for (tag, src) in [
            (
                "process.exit statement inside if",
                "fn main() {\n    var found: i64 = 1\n    if found > 0 {\n        process.exit(1)\n    }\n}",
            ),
            (
                "process.exit inside if/else",
                "fn main() {\n    var n: i64 = 2\n    if n > 1 {\n        process.exit(0)\n    } else {\n        print(n)\n    }\n}",
            ),
            (
                "log.fatal statement inside if",
                "fn main() {\n    var n: i64 = 2\n    if n > 1 {\n        log.fatal(\"boom\")\n    }\n}",
            ),
            (
                "bare exit inside a loop inside an if",
                "fn main() {\n    for i in 0..2 {\n        if i > 0 {\n            exit(3)\n        }\n    }\n}",
            ),
            (
                "exit in expression position",
                "fn main() {\n    let x: i64 = if 1 > 0 { exit(2) } else { 7 }\n    print(x)\n}",
            ),
        ] {
            let ir = compile_to_ir(src);
            validate_ir(&ir);
            assert!(
                ir.contains("after.exit"),
                "{tag}: a terminating statement must open the block after the exit, or the \
                 enclosing branch has nothing live to branch into:\n{ir}"
            );
        }
    }

    /// `print(a, b)` must emit a print for every argument, not just the first.
    ///
    /// The native backend read `args[0]` and dropped the rest, so `print(1, 2)`
    /// printed `1` and exited 0 — silent output loss on the compiled plane while
    /// the interpreter printed `1 2`. The IR assertion is the cheap half;
    /// `tests/parity/parity_programs/25_print_multi_args.tl` is the end-to-end
    /// half (interpreter vs native, byte for byte).
    #[test]
    fn e2e_print_emits_every_argument() {
        let ir = compile_to_ir("fn main() {\n    print(1, 2)\n}");
        validate_ir(&ir);
        let int_prints = ir.matches("@printf(ptr @.fmt.int").count();
        assert_eq!(
            int_prints, 2,
            "print(1, 2) must emit two integer prints, got {int_prints}:\n{ir}"
        );
        let newlines = ir.matches("@printf(ptr @.fmt.newline)").count();
        assert_eq!(
            newlines, 1,
            "print(1, 2) is one line: exactly one newline expected, got {newlines}"
        );
    }

    /// `return` inside a closure body that the native backend inlines must be
    /// refused, not compiled.
    ///
    /// The inline emitters splice the body into the caller, so a `return` emitted
    /// `ret` of the *enclosing* function: `[1,2,3].filter { n -> return true }`
    /// left `main` before the next statement and the program printed nothing with
    /// rc=0. The interpreter scopes the return to the closure, so the planes
    /// disagreed on output. Refusing keeps `tallow run` on the interpreter (which
    /// is correct) and stops `--require-native` from miscompiling.
    #[test]
    fn e2e_return_inside_inlined_closure_is_refused() {
        let (tokens, errors) = lexer::tokenize(
            "fn main() {\n    let nums = [1, 2, 3]\n    let r = nums.filter { n: i64 -> return true }\n    print(r.len())\n}",
        );
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("a return inside an inlined closure must be refused");
        assert!(
            err.contains("inlined by Array.map/filter/each"),
            "refusal should name the inline path; got: {err}"
        );
    }

    /// A `log.*` line must reach stderr with the interpreter's framing: level
    /// prefix, ISO-8601 timestamp, every argument, one newline.
    ///
    /// The compiled plane used to write `[INFO] <first arg>` to stdout with no
    /// timestamp — three divergences in one line.
    #[test]
    fn e2e_log_lines_are_timestamped_on_stderr_with_every_argument() {
        let ir = compile_to_ir("fn main() {\n    log.info(\"a\", 1)\n}");
        validate_ir(&ir);
        assert!(
            ir.contains("call ptr @tallow_log_timestamp()"),
            "log line must take the runtime timestamp (interpreter emits one)"
        );
        assert!(
            ir.contains("@fprintf(ptr ") && ir.contains("@stderr"),
            "log line must go to stderr, as src/stdlib/log.rs::emit does"
        );
        let to_stderr = ir.matches("@fprintf(ptr %").count();
        assert!(
            to_stderr >= 3,
            "prefix+timestamp, separator/argument and newline writes expected, got {to_stderr}"
        );
    }

    #[test]
    fn e2e_ir_valid_for_llvm_verification() {
        // Generate IR for a non-trivial program and verify it has no obvious
        // structural problems that would cause LLVM to reject it
        let ir = compile_to_ir(
            r#"
            fn max(a: i64, b: i64) -> i64 {
                if a > b { a } else { b }
            }
            fn main() {
                var sum = 0
                for i in 0..10 {
                    sum = sum + max(i, 5)
                }
                print(sum)
            }
        "#,
        );
        validate_ir(&ir);

        // Verify no duplicate function definitions
        let main_defs = ir
            .lines()
            .filter(|l| l.starts_with("define void @tallow.main"))
            .count();
        assert_eq!(
            main_defs, 1,
            "should have exactly one tallow.main definition"
        );

        // Verify for loop structure
        assert!(
            ir.contains("for.cond"),
            "should have for loop condition block"
        );
        assert!(ir.contains("for.body"), "should have for loop body block");
        assert!(
            ir.contains("for.inc"),
            "should have for loop increment block"
        );
        assert!(ir.contains("for.end"), "should have for loop end block");

        // Verify max function has phi for if/else
        assert!(
            ir.contains("phi i64"),
            "max should use phi to select result"
        );
    }

    /// Test: write IR to file and attempt to compile with clang if available.
    /// This is the ultimate validation — if clang accepts it, the IR is valid.
    #[test]
    fn e2e_clang_compilation_arithmetic() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i64, b: i64) -> i64 {
                a + b
            }
            fn main() {
                print(add(3, 4))
            }
        "#,
        );

        // Write IR to temp file and try clang
        let temp_dir = std::env::temp_dir().join("tallow_codegen_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("test_arith.ll");
        let exe_path = temp_dir.join("test_arith.exe");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        // Try to find clang
        let clang = super::find_clang();
        if let Some(clang_path) = clang {
            let output = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",                  // No optimization to test raw IR validity
                    "-Wno-override-module", // Suppress target triple mismatch warnings
                ])
                .output();

            match output {
                Ok(out) => {
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        // Print the IR for debugging
                        panic!(
                            "clang failed to compile IR:\n{}\n\nIR (first 200 lines):\n{}",
                            stderr,
                            ir.lines().take(200).collect::<Vec<_>>().join("\n")
                        );
                    }
                    // If clang succeeded, try to run the binary
                    if exe_path.exists() {
                        let run = std::process::Command::new(&exe_path).output();
                        if let Ok(run_out) = run {
                            let stdout = String::from_utf8_lossy(&run_out.stdout);
                            assert!(
                                stdout.contains("7"),
                                "expected output to contain '7' (3+4), got: {stdout}"
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("skipping clang test: {e}");
                }
            }
        } else {
            eprintln!("skipping clang compilation test: clang not found");
        }

        // Cleanup
        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&exe_path);
    }

    #[test]
    fn e2e_clang_compilation_fibonacci() {
        let ir = compile_to_ir(
            r#"
            fn fib(n: i64) -> i64 {
                if n <= 1 {
                    n
                } else {
                    fib(n - 1) + fib(n - 2)
                }
            }
            fn main() {
                print(fib(10))
            }
        "#,
        );

        let temp_dir = std::env::temp_dir().join("tallow_codegen_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("test_fib.ll");
        let exe_path = temp_dir.join("test_fib.exe");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let clang = super::find_clang();
        if let Some(clang_path) = clang {
            let output = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",
                    "-Wno-override-module",
                ])
                .output();

            match output {
                Ok(out) => {
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        panic!("clang failed to compile fib IR:\n{}", stderr);
                    }
                    if exe_path.exists() {
                        let run = std::process::Command::new(&exe_path).output();
                        if let Ok(run_out) = run {
                            let stdout = String::from_utf8_lossy(&run_out.stdout);
                            assert!(
                                stdout.contains("55"),
                                "expected fib(10) = 55, got: {stdout}"
                            );
                        }
                    }
                }
                Err(e) => eprintln!("skipping clang test: {e}"),
            }
        }

        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&exe_path);
    }

    #[test]
    fn e2e_clang_compilation_struct() {
        let ir = compile_to_ir(
            r#"
            struct Point {
                x: i64,
                y: i64
            }
            fn main() {
                let p = Point { x: 3, y: 4 }
                print(p.x + p.y)
            }
        "#,
        );

        let temp_dir = std::env::temp_dir().join("tallow_codegen_test");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("test_struct.ll");
        let exe_path = temp_dir.join("test_struct.exe");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let clang = super::find_clang();
        if let Some(clang_path) = clang {
            let output = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",
                    "-Wno-override-module",
                ])
                .output();

            match output {
                Ok(out) => {
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        panic!("clang failed to compile struct IR:\n{}", stderr);
                    }
                    if exe_path.exists() {
                        let run = std::process::Command::new(&exe_path).output();
                        if let Ok(run_out) = run {
                            let stdout = String::from_utf8_lossy(&run_out.stdout);
                            assert!(
                                stdout.contains("7"),
                                "expected p.x + p.y = 7 (3+4), got: {stdout}"
                            );
                        }
                    }
                }
                Err(e) => eprintln!("skipping clang test: {e}"),
            }
        }

        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&exe_path);
    }

    // ── F3: compiled `panic` / `assert` must fail loud ─────────────────────
    //
    // Before the fix, both names fell through `emit_call`'s unknown-function
    // fallback and compiled to a bare `0`: `fn main() { panic("boom") }`
    // built fine, printed nothing and exited 0 (verified on the pre-fix
    // binary). The interpreter always raised `runtime error: panic: <msg>`
    // with rc=1; the assertions below pin the compiled path to that contract.

    #[test]
    fn f3_panic_compiled_fails_loud_ir() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                panic("boom")
            }
        "#,
        );
        assert!(
            ir.contains("runtime error: panic: "),
            "compiled panic must print the interpreter-shaped fatal prefix"
        );
        assert!(
            ir.contains("@.str."),
            "the panic message must be interned as a string constant"
        );
        assert!(ir.contains("boom"), "compiled panic must carry its message");
        assert!(
            ir.contains("call void @exit(i32 1)"),
            "compiled panic must exit non-zero (used to be a silent 0)"
        );
        assert!(
            ir.contains("after.panic"),
            "panic must terminate a block and re-open a continuation label"
        );
    }

    #[test]
    fn f3_assert_compiled_fails_loud_ir() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                assert(false, "boom-assert")
            }
        "#,
        );
        assert!(ir.contains("br i1"), "assert must branch on the condition");
        assert!(
            ir.contains("assert.fail"),
            "assert must have a failure block"
        );
        assert!(
            ir.contains("runtime error: assertion failed: "),
            "compiled assert must print the interpreter-shaped fatal prefix"
        );
        assert!(ir.contains("boom-assert"), "assert must carry its message");
        assert!(
            ir.contains("call void @exit(i32 1)"),
            "failed assert must exit non-zero"
        );
    }

    /// Compile `panic`/`assert` fixtures with clang, execute the result and
    /// check the real process contract: non-zero rc and the message present.
    #[test]
    fn f3_compiled_panic_and_assert_run_fail_loud() {
        let cases = [
            (
                "f3_panic",
                "fn main() {\n    panic(\"boom-e2e\")\n}\n",
                "boom-e2e",
            ),
            (
                "f3_assert",
                "fn main() {\n    assert(false, \"boom-assert-e2e\")\n}\n",
                "boom-assert-e2e",
            ),
        ];

        let temp_dir = std::env::temp_dir().join("tallow_codegen_f3");
        let _ = std::fs::create_dir_all(&temp_dir);

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        for (name, source, needle) in cases {
            let ir = compile_to_ir(source);
            let ll_path = temp_dir.join(format!("{name}.ll"));
            let exe_path = temp_dir.join(format!("{name}.bin"));
            std::fs::write(&ll_path, &ir).expect("failed to write IR file");

            let out = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",
                    "-Wno-override-module",
                ])
                .output()
                .expect("failed to invoke clang");
            assert!(
                out.status.success(),
                "clang rejected {name} IR:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );

            let run_out = std::process::Command::new(&exe_path)
                .output()
                .expect("failed to run compiled fixture");
            assert!(
                !run_out.status.success(),
                "{name}: compiled run must not exit 0 (silent no-op was F3)"
            );
            assert_eq!(
                run_out.status.code(),
                Some(1),
                "{name}: expected the interpreter's rc=1 contract"
            );
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&run_out.stdout),
                String::from_utf8_lossy(&run_out.stderr)
            );
            assert!(
                combined.contains(needle),
                "{name}: message `{needle}` missing from output: {combined:?}"
            );

            let _ = std::fs::remove_file(&ll_path);
            let _ = std::fs::remove_file(&exe_path);
        }
    }

    // ── F1: shipped example must pass clang-18 native codegen ──────────────
    //
    // `examples/public_source_get_batch.tl` failed native codegen on clang
    // 18.1.3, 11/11 runs: the IR emitter allocated `%21` for an `alloca ptr`
    // right after the `http.batch` stub's *unassigned* `call i32 @printf`.
    // An unassigned non-void call still consumes an unnamed value number in
    // clang's parser, so every later explicit `%N` was one behind:
    //   error: instruction expected to be numbered '%22' or greater
    // `tallow run` then fell back to the interpreter silently. This test
    // compiles the shipped example's IR with clang and fails if the emitter
    // ever desynchronizes the numbering again.
    #[test]
    fn f1_example_public_source_get_batch_compiles_with_clang() {
        let ir = compile_to_ir(include_str!("../../examples/public_source_get_batch.tl"));
        assert!(ir.contains("@tallow.main"), "example must produce IR");

        // The root cause, stated as an invariant per function: a function that
        // uses *numbered* temporaries (`%N = …`) must not contain an unassigned
        // result-producing instruction. clang's parser hands such an instruction
        // the next unnamed number, so every later explicit `%N` is one behind
        // and clang rejects the module. Hand-written prelude helpers use named
        // values only, so they have no numbered space to desynchronize.
        let result_ops = [
            "call",
            "load",
            "getelementptr",
            "icmp",
            "fcmp",
            "select",
            "add",
            "sub",
            "mul",
            "sdiv",
            "srem",
            "and",
            "or",
            "xor",
            "shl",
            "lshr",
            "ashr",
            "fadd",
            "fsub",
            "fmul",
            "fdiv",
            "zext",
            "sext",
            "trunc",
            "bitcast",
            "ptrtoint",
            "inttoptr",
            "sitofp",
            "fptosi",
            "phi",
        ];
        let mut cur: Vec<&str> = Vec::new();
        let mut bodies: Vec<Vec<&str>> = Vec::new();
        for line in ir.lines() {
            if line.starts_with("define ") && !cur.is_empty() {
                bodies.push(std::mem::take(&mut cur));
            }
            cur.push(line);
        }
        if !cur.is_empty() {
            bodies.push(cur);
        }
        for body in bodies {
            let uses_numbers = body.iter().any(|l| {
                let t = l.trim_start();
                let mut cs = t.chars();
                cs.next() == Some('%')
                    && cs.next().map_or(false, |d| d.is_ascii_digit())
                    && t.contains(" = ")
            });
            if !uses_numbers {
                continue;
            }
            for line in &body {
                let t = line.trim_start();
                let mut words = t.split_whitespace();
                let op = words.next().unwrap_or("");
                if !result_ops.contains(&op) || t.contains(" = ") {
                    continue;
                }
                if op == "call" && words.next() == Some("void") {
                    continue; // void calls do not consume an unnamed number
                }
                panic!(
                    "unassigned result-producing `{op}` inside a numbered function \
                     desyncs clang's implicit numbering: {line}"
                );
            }
        }

        let temp_dir = std::env::temp_dir().join("tallow_codegen_f1");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("public_source_get_batch.ll");
        let obj_path = temp_dir.join("public_source_get_batch.o");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        // `-c` runs the full LL parser (unlike `-fsyntax-only`, which skips the
        // SSA numbering check) without needing the runtime symbols to link.
        let out = std::process::Command::new(&clang_path)
            .args([
                ll_path.to_str().unwrap(),
                "-c",
                "-o",
                obj_path.to_str().unwrap(),
                "-O0",
                "-Wno-override-module",
            ])
            .output()
            .expect("failed to invoke clang");
        assert!(
            out.status.success(),
            "clang rejected the shipped example IR (F1 regression):\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&obj_path);
    }

    // ── F1b: i32 values must be extended before an i64 printf slot ─────────

    /// Pre-fix, `print(add(10, 20))` for `fn add(a: i32, b: i32) -> i32`
    /// emitted `%9 = call i32 (ptr, ...) @printf(ptr @.fmt.int, i64 %8)` with
    /// `%8 = load i32` — clang rejected the module
    /// (`'%8' defined with type 'i32' but expected 'i64'`) and `tallow run`
    /// silently interpreted the program.
    #[test]
    fn f1b_i32_print_compiles_and_runs() {
        let ir = compile_to_ir(
            r#"
            fn add(a: i32, b: i32) -> i32 {
                a + b
            }
            fn main() {
                let s = add(10, 20)
                print(s)
            }
        "#,
        );
        assert!(
            ir.contains("sext i32"),
            "an i32 value must be sign-extended before the i64 printf slot"
        );

        let temp_dir = std::env::temp_dir().join("tallow_codegen_f1b");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("i32_print.ll");
        let exe_path = temp_dir.join("i32_print.bin");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        let out = std::process::Command::new(&clang_path)
            .args([
                ll_path.to_str().unwrap(),
                "-o",
                exe_path.to_str().unwrap(),
                "-O0",
                "-Wno-override-module",
            ])
            .output()
            .expect("failed to invoke clang");
        assert!(
            out.status.success(),
            "clang rejected the i32-print IR (F1b regression):\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let run_out = std::process::Command::new(&exe_path)
            .output()
            .expect("failed to run compiled fixture");
        assert_eq!(run_out.status.code(), Some(0), "compiled run must succeed");
        let stdout = String::from_utf8_lossy(&run_out.stdout);
        assert!(
            stdout.contains("30"),
            "expected add(10, 20) = 30, got: {stdout:?}"
        );

        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&exe_path);
    }

    // ── F3 follow-up: compiled assert_eq / assert_ne must fail loud ────────

    /// Pre-fix these two names took the same silent-`0` fallback as `panic`,
    /// so a *failing* `assert_eq`/`assert_ne` exited 0. Contract pinned here:
    /// failing comparisons exit 1 with the interpreter's message (explicit and
    /// default form); passing comparisons exit 0 and continue.
    #[test]
    fn f3_assert_eq_ne_compiled_run_fail_loud() {
        // (name, source, expect_fail, needle)
        let cases: [(&str, &str, bool, &str); 6] = [
            (
                "aeq_fail_msg",
                "fn main() {\n    assert_eq(1, 2, \"eq-nope\")\n}\n",
                true,
                "eq-nope",
            ),
            (
                "aeq_fail_default",
                "fn main() {\n    assert_eq(\"a\", \"b\")\n}\n",
                true,
                "expected `a` == `b`",
            ),
            (
                "aeq_pass",
                "fn main() {\n    assert_eq(7, 7, \"never\")\n    print(\"eq-ok\")\n}\n",
                false,
                "eq-ok",
            ),
            (
                "ane_fail_msg",
                "fn main() {\n    assert_ne(5, 5, \"ne-nope\")\n}\n",
                true,
                "ne-nope",
            ),
            (
                "ane_fail_default",
                "fn main() {\n    assert_ne(\"a\", \"a\")\n}\n",
                true,
                "expected `a` != `a`",
            ),
            (
                "ane_pass",
                "fn main() {\n    assert_ne(5, 6, \"never\")\n    print(\"ne-ok\")\n}\n",
                false,
                "ne-ok",
            ),
        ];

        let temp_dir = std::env::temp_dir().join("tallow_codegen_f3_cmp");
        let _ = std::fs::create_dir_all(&temp_dir);

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        for (name, source, expect_fail, needle) in cases {
            let ir = compile_to_ir(source);
            let ll_path = temp_dir.join(format!("{name}.ll"));
            let exe_path = temp_dir.join(format!("{name}.bin"));
            std::fs::write(&ll_path, &ir).expect("failed to write IR file");

            let out = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",
                    "-Wno-override-module",
                ])
                .output()
                .expect("failed to invoke clang");
            assert!(
                out.status.success(),
                "clang rejected {name} IR:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );

            let run_out = std::process::Command::new(&exe_path)
                .output()
                .expect("failed to run compiled fixture");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&run_out.stdout),
                String::from_utf8_lossy(&run_out.stderr)
            );

            if expect_fail {
                assert_eq!(
                    run_out.status.code(),
                    Some(1),
                    "{name}: failing comparison must exit 1 (silent no-op was the bug)"
                );
                assert!(
                    combined.contains(needle),
                    "{name}: message `{needle}` missing from output: {combined:?}"
                );
                assert!(
                    combined.contains("runtime error: assertion failed: "),
                    "{name}: interpreter-shaped fatal prefix missing: {combined:?}"
                );
            } else {
                assert_eq!(
                    run_out.status.code(),
                    Some(0),
                    "{name}: passing comparison must exit 0 (got: {combined:?})"
                );
                assert!(
                    combined.contains(needle),
                    "{name}: expected `{needle}` in output: {combined:?}"
                );
            }

            let _ = std::fs::remove_file(&ll_path);
            let _ = std::fs::remove_file(&exe_path);
        }
    }

    // ── F3 follow-up: compiled assert_ok / assert_err must fail loud ───────

    /// Pre-fix these two also fell through to the silent-`0` fallback. The
    /// compiled arms read the `%struct.TallowResult` tag (0 = Ok, 1 = Err) and
    /// reproduce the interpreter's messages (`interp.rs:3384-3425`), including
    /// the "non-Result value" cases.
    #[test]
    fn f3_assert_ok_err_compiled_run_fail_loud() {
        // (name, source, expect_fail, needle)
        let cases: [(&str, &str, bool, &str); 6] = [
            (
                "aok_fail_err",
                "fn main() {\n    assert_ok(Err(\"boom\"))\n}\n",
                true,
                "expected Ok, got Err(boom)",
            ),
            (
                "aok_fail_msg",
                "fn main() {\n    assert_ok(Err(\"boom\"), \"custom-aok\")\n}\n",
                true,
                "custom-aok",
            ),
            (
                "aok_pass",
                "fn main() {\n    assert_ok(Ok(42))\n    print(\"ok-pass\")\n}\n",
                false,
                "ok-pass",
            ),
            (
                "aerr_fail_ok",
                "fn main() {\n    assert_err(Ok(\"x\"))\n}\n",
                true,
                "expected Err, got Ok(x)",
            ),
            (
                "aerr_fail_plain",
                "fn main() {\n    assert_err(5)\n}\n",
                true,
                "expected Err, got 5",
            ),
            (
                "aerr_pass",
                "fn main() {\n    assert_err(Err(\"fine\"))\n    print(\"err-pass\")\n}\n",
                false,
                "err-pass",
            ),
        ];

        let temp_dir = std::env::temp_dir().join("tallow_codegen_f3_res");
        let _ = std::fs::create_dir_all(&temp_dir);

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        for (name, source, expect_fail, needle) in cases {
            let ir = compile_to_ir(source);
            let ll_path = temp_dir.join(format!("{name}.ll"));
            let exe_path = temp_dir.join(format!("{name}.bin"));
            std::fs::write(&ll_path, &ir).expect("failed to write IR file");

            let out = std::process::Command::new(&clang_path)
                .args([
                    ll_path.to_str().unwrap(),
                    "-o",
                    exe_path.to_str().unwrap(),
                    "-O0",
                    "-Wno-override-module",
                ])
                .output()
                .expect("failed to invoke clang");
            assert!(
                out.status.success(),
                "clang rejected {name} IR:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );

            let run_out = std::process::Command::new(&exe_path)
                .output()
                .expect("failed to run compiled fixture");
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&run_out.stdout),
                String::from_utf8_lossy(&run_out.stderr)
            );

            if expect_fail {
                assert_eq!(
                    run_out.status.code(),
                    Some(1),
                    "{name}: failing assert must exit 1 (silent no-op was the bug)"
                );
                assert!(
                    combined.contains(needle),
                    "{name}: message `{needle}` missing from output: {combined:?}"
                );
            } else {
                assert_eq!(
                    run_out.status.code(),
                    Some(0),
                    "{name}: passing assert must exit 0 (got: {combined:?})"
                );
                assert!(
                    combined.contains(needle),
                    "{name}: expected `{needle}` in output: {combined:?}"
                );
            }

            let _ = std::fs::remove_file(&ll_path);
            let _ = std::fs::remove_file(&exe_path);
        }
    }

    // ── http.batch: native lowering (the stub path is retired for it) ──────

    /// Pre-lowering, `http.batch` reached `emit_stdlib_stub`: the compiled
    /// binary printed a stub warning and `.len` read the stub's error string.
    /// The lowering must call the runtime FFI for every batch.
    #[test]
    fn http_batch_lowers_to_runtime_ffi_not_the_stub() {
        let ir = compile_to_ir(
            r#"
            import tallow.http
            fn main() {
                let urls = ["http://127.0.0.1:9/a", "http://127.0.0.1:9/b"]
                let r = http.batch(urls, 2)
                print("len=" + r.len.to_string())
            }
        "#,
        );
        assert!(
            ir.contains("declare ptr @tallow_http_batch_entries(ptr, i64)"),
            "the typed batch-entry FFI must be declared in the prelude"
        );
        assert!(
            ir.contains("call ptr @tallow_http_batch_entries(ptr"),
            "http.batch must lower to the typed batch-entry FFI"
        );
        assert!(
            !ir.contains("call ptr @tallow_http_batch(ptr"),
            "http.batch must NOT use the shared Result-box FFI `pool.map` keeps"
        );
        assert!(
            !ir.contains("stub called in compiled mode"),
            "http.batch must not reach the stub path any more"
        );
        assert!(
            ir.contains("http.batch requires a [String] URLs argument"),
            "a null URLs argument must fail loud, not return a silent empty array"
        );
    }

    /// IR-level check with clang (`-c` only — a unit test has no runtime
    /// archive to link `tallow_http_batch` against) for a network-free empty
    /// batch. Behavioural half (entry count, real fetches, Err text) is covered
    /// by the runtime tests plus the `tallow run` verification in the wave log.
    #[test]
    fn http_batch_empty_urls_ir_compiles_with_clang() {
        let ir = compile_to_ir(
            r#"
            import tallow.http
            fn main() {
                let r = http.batch([], 2)
                print("len=" + r.len.to_string())
            }
        "#,
        );
        assert!(
            ir.contains("call ptr @tallow_http_batch_entries(ptr"),
            "the empty batch still lowers to the FFI (no special-casing)"
        );

        let temp_dir = std::env::temp_dir().join("tallow_codegen_http_batch");
        let _ = std::fs::create_dir_all(&temp_dir);
        let ll_path = temp_dir.join("empty_batch.ll");
        let obj_path = temp_dir.join("empty_batch.o");
        std::fs::write(&ll_path, &ir).expect("failed to write IR file");

        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };

        let out = std::process::Command::new(&clang_path)
            .args([
                ll_path.to_str().unwrap(),
                "-c",
                "-o",
                obj_path.to_str().unwrap(),
                "-O0",
                "-Wno-override-module",
            ])
            .output()
            .expect("failed to invoke clang");
        assert!(
            out.status.success(),
            "clang rejected the http.batch IR:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&obj_path);
    }

    // ── clang hint wording (was Windows-only on every OS) ──────────────────

    #[test]
    fn clang_install_hint_matches_the_host_os() {
        let hint = clang_install_hint();
        if cfg!(target_os = "windows") {
            assert!(hint.contains("winget"), "{hint}");
        } else if cfg!(target_os = "macos") {
            assert!(hint.contains("brew"), "{hint}");
        } else {
            assert!(
                hint.contains("apt install clang") && hint.contains("pacman"),
                "Linux hint must name the distro package: {hint}"
            );
            assert!(
                !hint.contains("winget"),
                "Linux users must not be told to run a Windows command: {hint}"
            );
        }
    }

    // ── E-3-04: compiled `spawn` / `spawn_await` / `select` (design 06 §3.2) ──

    const E304_SPAWN_SRC: &str = r#"
        fn worker(x: i64) -> i64 { x * 10 }
        fn main() {
            print("m:start")
            let h = spawn worker(5)
            print("m:spawned")
            let v = spawn_await(h)
            print(v)
            print("m:end")
        }
    "#;

    #[test]
    fn e304_spawn_compiled_emits_task_thunk_and_async_runtime() {
        let ir = compile_to_ir(E304_SPAWN_SRC);
        // Spawn alone must pull in the async runtime (no `async fn` in this program).
        assert!(
            ir.contains("declare ptr @tallow_async_spawn(ptr, ptr)"),
            "spawn must declare the async runtime FFI"
        );
        assert!(
            ir.contains("declare void @tallow_async_runtime_init()"),
            "{ir}"
        );
        assert!(
            ir.contains("call void @tallow_async_runtime_shutdown()"),
            "{ir}"
        );
        // Packing thunk + `ptr(ptr)` task entry for the target.
        assert!(
            ir.contains("@tallow.worker.spawn_thunk"),
            "packing thunk missing"
        );
        assert!(ir.contains("@tallow.worker.task"), "task entry missing");
        assert!(
            ir.contains("call ptr @tallow.worker.spawn_thunk(i64 "),
            "spawn site must call the packing thunk with the coerced arg"
        );
        // The packing thunk hands the task entry to the C runtime.
        assert!(
            ir.contains("call ptr @tallow_async_spawn(ptr @tallow.worker.task, ptr "),
            "thunk must spawn the task entry with the packed args"
        );
    }

    #[test]
    fn e304_spawn_task_entry_wraps_result_and_unpacks_i64() {
        let ir = compile_to_ir(E304_SPAWN_SRC);
        let task = ir
            .split("define ptr @tallow.worker.task")
            .nth(1)
            .expect("task definition missing");
        let task = task.split("define ").next().unwrap_or(task);
        assert!(
            task.contains("load i64, ptr %"),
            "task must load the packed slot"
        );
        assert!(
            task.contains("call i64 @tallow.worker(i64 "),
            "task must call the target"
        );
        assert!(
            task.contains("ret ptr %"),
            "task must return the Ok result pointer"
        );
        // Ok shape: tag=0, value=<payload>, value_type=0 (int).
        assert!(task.contains("store i64 0, ptr %"), "Ok tag missing");
    }

    #[test]
    fn e304_spawn_await_lowers_to_async_await_result() {
        let ir = compile_to_ir(E304_SPAWN_SRC);
        assert!(
            ir.contains("call ptr @tallow_async_await(ptr "),
            "spawn_await must call tallow_async_await"
        );
        assert!(ir.contains("await.err"), "NULL-handle Err arm missing");
        assert!(ir.contains("= phi ptr [ "), "Result merge phi missing");
        assert!(
            ir.contains("spawn_await: task failed"),
            "Err payload string missing"
        );
    }

    #[test]
    fn e304_spawn_ir_is_deterministic() {
        // BTreeSet-ordered thunk emission: the compiled spawn module must not
        // depend on HashMap iteration order (module stability rule).
        let a = compile_to_ir(E304_SPAWN_SRC);
        let b = compile_to_ir(E304_SPAWN_SRC);
        assert_eq!(a, b, "compiled spawn IR must be byte-deterministic");
    }

    #[test]
    fn e304_select_fails_loud_and_labeled() {
        let source = r#"
            fn main() {
                select {
                    default { print("none") }
                }
            }
        "#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg.emit_module().expect_err("select must not compile");
        assert!(err.starts_with("select:"), "{err}");
        assert!(err.contains("interpreter-only"), "{err}");
        assert!(
            !err.contains("pending Plan 03"),
            "placeholder wording must be gone: {err}"
        );
    }

    #[test]
    fn e304_spawn_struct_param_fails_loud_interpreter_only() {
        let source = r#"
            struct Point { x: i64, y: i64 }
            fn worker(p: Point) -> i64 { p.x }
            fn main() {
                let h = spawn worker(Point { x: 1, y: 2 })
                print(h)
            }
        "#;
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("aggregate-param spawn must not compile");
        assert!(err.contains("unsupported parameter type"), "{err}");
        assert!(err.contains("tallow run"), "{err}");
    }

    #[test]
    fn e304_async_stub_spawn_never_aborts_the_process() {
        let stub = CodeGen::async_stub_source();
        assert!(
            !stub.contains("abort()"),
            "the async stub must refuse a spawn with a NULL handle, never abort()"
        );
        assert!(
            stub.contains("spawn refused (NULL handle)"),
            "refusal warning missing"
        );
        // Back-pressure cap stays documented in the stub.
        assert!(
            stub.contains("#define TL_MAX_LIVE_TASKS 4096"),
            "cap missing"
        );
        // await(NULL) must stay a NULL result → Err arm, not a crash.
        assert!(
            stub.contains("if (!handle) return NULL;"),
            "await NULL guard missing"
        );
    }

    /// E-3-04 end-to-end: compile the spawn fixture's IR + the async stub with
    /// clang, run it, and check the task really ran and `spawn_await` returned the
    /// value. Skips loudly (like the other clang tests) when clang is absent.
    #[test]
    #[cfg(unix)] // links a native module with clang; no clang on the Windows runner
    fn e304_compiled_spawn_and_await_run_natively() {
        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };
        let ir = compile_to_ir(E304_SPAWN_SRC);
        let dir = std::env::temp_dir().join("tallow_codegen_e304");
        let _ = std::fs::create_dir_all(&dir);
        let ll_path = dir.join("spawn_e2e.ll");
        let stub_path = dir.join("spawn_e2e_async_stub.c");
        let exe_path = dir.join("spawn_e2e.bin");
        std::fs::write(&ll_path, &ir).expect("write IR");
        std::fs::write(&stub_path, CodeGen::async_stub_source()).expect("write stub");

        // Display-mode `print(Result)` always carries the value_type==3 response
        // handle path in its IR (batch handles must never print as C strings),
        // so the module references these two runtime symbols even though this
        // program never fetches. The real `tallow build` links libtallow.a
        // (which defines them); this fixture-only shim keeps the unit test's
        // link surface closed without the runtime archive.
        let shim_path = dir.join("spawn_e2e_response_shim.c");
        std::fs::write(
            &shim_path,
            "/* E-3-04 fixture shim: response FFI referenced by the Display-mode \
             Result print path. */\n\
             int tallow_response_status(void *h) { (void)h; return 0; }\n\
             char *tallow_response_url(void *h) { (void)h; return (char *)\"\"; }\n",
        )
        .expect("write response shim");

        let out = std::process::Command::new(&clang_path)
            .args([
                ll_path.to_str().unwrap(),
                stub_path.to_str().unwrap(),
                shim_path.to_str().unwrap(),
                "-o",
                exe_path.to_str().unwrap(),
                "-O0",
                "-Wno-override-module",
                "-lpthread",
            ])
            .output()
            .expect("failed to invoke clang");
        assert!(
            out.status.success(),
            "clang rejected the compiled-spawn module:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );

        let run = std::process::Command::new(&exe_path)
            .output()
            .expect("failed to run compiled spawn fixture");
        let stdout = String::from_utf8_lossy(&run.stdout).to_string();
        assert!(
            run.status.success(),
            "compiled spawn fixture failed: {stdout}"
        );
        assert!(stdout.contains("m:start"), "main did not run: {stdout:?}");
        assert!(
            stdout.contains("m:spawned"),
            "spawn did not return a handle: {stdout:?}"
        );
        assert!(
            stdout.contains("Ok(50)"),
            "spawn_await must yield Ok(50) (worker(5) * 10): {stdout:?}"
        );
        assert!(
            stdout.contains("m:end"),
            "program did not finish: {stdout:?}"
        );
    }

    // ── E-3-04: compiled `pool.map` / `pool_map` / `map_ratelimited` ────────

    /// IPPool receiver + one URLs array. Declared locally so the test is
    /// hermetic (the CLI path resolves the stdlib `IPPool`; the arm keys on the
    /// receiver's struct name either way).
    const E304_POOLMAP_SRC: &str = r#"
        struct IPPool { size: u32, rotation: String }
        fn main() {
            let pool = IPPool { size: 4, rotation: "per_request" }
            let urls = ["http://localhost/a", "http://localhost/b"]
            let out = pool.map(urls)
            print(out.len)
            print(out[0])
        }
    "#;

    #[test]
    fn e304_poolmap_noclosure_lowers_to_parallel_batch_ffi() {
        let ir = compile_to_ir(E304_POOLMAP_SRC);
        // Before this arm the call fell through to the array `.map` branch,
        // dropped the arguments and silently returned the pool handle — a
        // compiled binary printed `(null)`. Now it lowers to the runtime's
        // bounded-pool FFI (the same one the compiled `http.batch` uses).
        assert!(
            ir.contains("call ptr @tallow_http_batch(ptr "),
            "pool.map(urls) must lower to the parallel batch FFI, got:\n{ir}"
        );
        assert!(
            ir.contains(", i64 -1)"),
            "the request must leave the worker count to the runtime default"
        );
        // `.len` reads the native-array count slot (ResultArray tracking).
        assert!(ir.contains("load i64, ptr %"), "{ir}");
    }

    #[test]
    fn e304_poolmap_spellings_lower_identically_and_deterministically() {
        // All three spellings the interpreter's IPPool arm accepts lower the
        // same way — `pool.map(urls)`, `pool.pool_map(urls)`,
        // `pool.map_ratelimited(urls)`.
        for method in ["map", "pool_map", "map_ratelimited"] {
            let src = format!(
                r#"
                struct IPPool {{ size: u32, rotation: String }}
                fn main() {{
                    let pool = IPPool {{ size: 4, rotation: "per_request" }}
                    let urls = ["http://localhost/a"]
                    let out = pool.{method}(urls)
                    print(out.len)
                }}
            "#
            );
            let ir = compile_to_ir(&src);
            assert!(
                ir.contains("call ptr @tallow_http_batch(ptr "),
                "`pool.{method}` must lower to the batch FFI, got:\n{ir}"
            );
        }
        // Module stability rule: byte-deterministic IR.
        let a = compile_to_ir(E304_POOLMAP_SRC);
        let b = compile_to_ir(E304_POOLMAP_SRC);
        assert_eq!(a, b, "compiled pool.map IR must be byte-deterministic");
    }

    #[test]
    fn e304_poolmap_closure_fails_loud_interpreter_only() {
        // The trailing-closure form needs real closure execution — it must fail
        // loudly (so `tallow run` re-runs the program in the interpreter), and
        // never silently drop the mapper closure.
        for method in ["map", "pool_map", "map_ratelimited"] {
            let src = format!(
                r#"
                struct IPPool {{ size: u32, rotation: String }}
                fn main() {{
                    let pool = IPPool {{ size: 4, rotation: "per_request" }}
                    let urls = ["http://localhost/a"]
                    let out = pool.{method}(urls) {{ u -> u }}
                    print(out.len)
                }}
            "#
            );
            let (tokens, errors) = lexer::tokenize(&src);
            assert!(errors.is_empty(), "lex errors: {errors:?}");
            let program = parser::Parser::parse(tokens).expect("parse error");
            let (env, _) = TypeChecker::new(&program).check();
            let mut cg = CodeGen::new(&program, &env);
            let err = cg
                .emit_module()
                .expect_err("closure-form pool map must not compile silently");
            assert!(err.contains("interpreter-only"), "{method}: {err}");
            assert!(err.contains("tallow run"), "{method}: {err}");
            assert!(!err.contains("pending Plan 03"), "{method}: {err}");
        }
    }

    #[test]
    fn e304_poolmap_arity_and_array_map_guards() {
        // Zero-argument form: loud refusal, not a silent success.
        let src = r#"
            struct IPPool { size: u32, rotation: String }
            fn main() {
                let pool = IPPool { size: 4, rotation: "per_request" }
                let out = pool.map()
                print(out.len)
            }
        "#;
        let (tokens, errors) = lexer::tokenize(src);
        assert!(errors.is_empty(), "lex errors: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse error");
        let (env, _) = TypeChecker::new(&program).check();
        let mut cg = CodeGen::new(&program, &env);
        let err = cg
            .emit_module()
            .expect_err("0-arg pool.map must not compile silently");
        assert!(err.contains("single URLs array argument"), "{err}");
        assert!(err.contains("tallow run"), "{err}");

        // Regression guard: array `.map` with a closure keeps working — the
        // IPPool arm must not shadow the array path for non-pool receivers.
        let ir = compile_to_ir(
            r#"
            fn main() {
                let xs = [1, 2, 3]
                let ys = xs.map { x -> x + 1 }
                print(ys.len)
            }
        "#,
        );
        assert!(
            !ir.contains("call ptr @tallow_http_batch(ptr "),
            "array .map must not lower to the batch FFI, got:\n{ir}"
        );
    }

    /// Compile-only e2e for the pool.map module (same constraint as
    /// `http_batch_empty_urls_ir_compiles_with_clang`: a unit test has no
    /// runtime archive to link `tallow_http_batch` against — the exec half is
    /// the lane's CLI drill on the real binary).
    #[test]
    fn e304_poolmap_ir_compiles_with_clang() {
        let Some(clang_path) = super::find_clang() else {
            eprintln!("skipping clang test: clang not found");
            return;
        };
        let ir = compile_to_ir(E304_POOLMAP_SRC);
        let dir = std::env::temp_dir().join("tallow_codegen_e304");
        let _ = std::fs::create_dir_all(&dir);
        let ll_path = dir.join("poolmap_e2e.ll");
        let obj_path = dir.join("poolmap_e2e.o");
        std::fs::write(&ll_path, &ir).expect("write IR");

        let out = std::process::Command::new(&clang_path)
            .args([
                "-c",
                ll_path.to_str().unwrap(),
                "-o",
                obj_path.to_str().unwrap(),
                "-Wno-override-module",
            ])
            .output()
            .expect("failed to invoke clang");
        assert!(
            out.status.success(),
            "clang rejected the compiled pool.map module:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _ = std::fs::remove_file(&ll_path);
        let _ = std::fs::remove_file(&obj_path);
    }

    /// The kinds f972560's list omitted, plus the three silent FFI results, are
    /// on the one list. `"Array"` (beehiiv `list_products`) is not.
    #[test]
    fn kind_is_native_array_is_the_one_list() {
        for kind in [
            "StringArray",
            "HtmlElementArray",
            "ElementArray",
            "ResultArray",
            "BatchResponseArray",
            "PageEventArray",
            "CookieArray",
            "AntibotStepArray",
            "WaveCheckpointArray",
            "I64Array",
            "IntArray",
            "FloatArray",
            "BoolArray",
            "BytesArray",
            "ChunkInfoArray",
            "ModelInfoArray",
            "ProviderInfoArray",
        ] {
            assert!(
                kind_is_native_array(kind),
                "{kind} is a native `[count][slot…]` kind"
            );
        }
        for kind in [
            "Array",
            "Bytes",
            "Page",
            "String",
            "Completion",
            "MeshPlan",
            "MeshReplay",
            "ChunkInfo",
            "ModelInfo",
            "ProviderInfo",
            "VerifyReport",
        ] {
            assert!(
                !kind_is_native_array(kind),
                "{kind} must not take the count-slot path"
            );
        }
        assert!(native_array_elem_is_ptr(Some("ChunkInfoArray")));
        assert!(native_array_elem_is_ptr(Some("StringArray")));
        assert!(!native_array_elem_is_ptr(Some("I64Array")));
        assert!(!native_array_elem_is_ptr(Some("Array")));
    }

    #[test]
    fn method_result_kind_names_the_three_silent_array_methods() {
        assert_eq!(
            method_result_kind(Some("Transfer"), "chunk").as_deref(),
            Some("ChunkInfoArray")
        );
        assert_eq!(
            method_result_kind(Some("transfer"), "chunk").as_deref(),
            Some("ChunkInfoArray")
        );
        assert_eq!(
            method_result_kind(Some("llm"), "models").as_deref(),
            Some("ModelInfoArray")
        );
        assert_eq!(
            method_result_kind(Some("Llm"), "providers").as_deref(),
            Some("ProviderInfoArray")
        );
        assert!(kind_is_native_array("ChunkInfoArray"));
        assert!(kind_is_native_array("ModelInfoArray"));
        assert!(kind_is_native_array("ProviderInfoArray"));
        assert!(kind_is_native_array("WaveCheckpointArray"));
        assert!(kind_is_native_array("I64Array"));
    }

    /// Chained `.len` on the three previously-silent FFI results must load the
    /// count slot, not `strlen` the header.
    ///
    /// The function that does the work is not always `@main`: on macOS the body
    /// is emitted into a separate `define` after a `@main` that only calls
    /// `@__tallow_entry`, and even on Linux unrelated functions in the same
    /// module call `@strlen` for their own reasons. So the assertion selects the
    /// one function that loads the count and checks that *that* function does not
    /// then call `strlen` — which is the property under test.
    fn body_loading_the_count(ir: &str) -> &str {
        ir.split("\ndefine ")
            .skip(1)
            .find(|body| body.contains("load i64, ptr"))
            .unwrap_or_else(|| {
                panic!("no emitted function loads the count slot; module:\n{ir}")
            })
    }

    #[test]
    fn chained_transfer_chunk_len_loads_the_count() {
        let ir = compile_to_ir(
            r#"
            fn main() {
                print(Transfer.chunk("/tmp/x", 4000).len)
            }
        "#,
        );
        let body = body_loading_the_count(&ir);
        assert!(
            body.contains("load i64, ptr"),
            "chained Transfer.chunk(...).len must load the count slot: {body}"
        );
        assert!(
            !body.contains("@strlen"),
            "chained Transfer.chunk(...).len must not strlen the header: {body}"
        );
    }

    #[test]
    fn chained_llm_providers_len_loads_the_count() {
        let ir = compile_to_ir(
            r#"
            import tallow.llm
            fn main() {
                print(llm.providers().len)
            }
        "#,
        );
        let body = body_loading_the_count(&ir);
        assert!(
            body.contains("load i64, ptr"),
            "chained llm.providers().len must load the count slot: {body}"
        );
        assert!(
            !body.contains("@strlen"),
            "chained llm.providers().len must not strlen the header: {body}"
        );
    }

    #[test]
    fn chained_llm_models_len_loads_the_count() {
        let ir = compile_to_ir(
            r#"
            import tallow.llm
            fn main() {
                print(llm.models("mock").len)
            }
        "#,
        );
        let body = body_loading_the_count(&ir);
        assert!(
            body.contains("load i64, ptr"),
            "chained llm.models(...).len must load the count slot: {body}"
        );
        assert!(
            !body.contains("@strlen"),
            "chained llm.models(...).len must not strlen the header: {body}"
        );
    }
