//! `@export` annotation pass.
//!
//! `@export` only means something when the program is built as a shared library
//! (`tallow build --emit=cdylib`). In an executable the annotation is inert — no
//! thunk is emitted, no symbol appears. That is correct behaviour, but silence is
//! not: a developer who writes `@export` on a `tallow build` sees exit 0 and may
//! reasonably believe a symbol was produced.
//!
//! This pass warns at the annotation instead. It does not know the output mode
//! (the same program can be built either way), so the message names the condition
//! rather than asserting an error.
//!
//! The exportability rules themselves — which types may cross — are NOT here.
//! They are enforced where the artefact is produced (`CodeGen::check_cdylib_surface`
//! for the compiler, `tallow_bindgen::Module::refusals` for the header), and in
//! both places a violation is an ERROR, not a warning.

use crate::ast::{FnDecl, Item, Program};
use crate::error::{Diagnostic, Diagnostics};

/// Warning code for an `@export` that cannot produce a symbol in this build.
pub const W_EXPORT_NEEDS_CDYLIB: &str = "W0400";

/// Warning code for `@export` naming something that is not a C identifier.
pub const W_EXPORT_BAD_SYMBOL: &str = "W0401";

pub struct ExportPass<'a> {
    program: &'a Program,
    /// True when the build actually produces a C surface. `--emit=cdylib` sets
    /// it; every other mode leaves it false and the warning fires. Passing this
    /// in matters: the pass runs before the command is dispatched, so a pass that
    /// assumed "not cdylib" warned on the one build that does export symbols
    /// (measured on the `@export` fixtures, two false W0400s).
    emits_cdylib: bool,
    diags: Diagnostics,
}

impl<'a> ExportPass<'a> {
    pub fn new(program: &'a Program, emits_cdylib: bool) -> Self {
        Self { program, emits_cdylib, diags: Diagnostics::new() }
    }

    pub fn check(mut self) -> Diagnostics {
        for item in &self.program.items {
            if let Item::Fn(f) = item {
                self.check_function(f);
            }
        }
        self.diags
    }

    fn check_function(&mut self, f: &FnDecl) {
        let Some(ann) = f.annotations.iter().find(|a| a.name == "export") else {
            return;
        };
        // `@export(name: "sym")` — only a literal name is checked here, because a
        // non-literal is already refused where the symbol would be formed.
        let explicit = ann.args.iter().find(|a| a.name == "name").and_then(|a| match &a.value {
            crate::ast::Expr { kind: crate::ast::ExprKind::StringLit(s), .. } => Some(s.clone()),
            _ => None,
        });
        if let Some(sym) = explicit {
            if sym.is_empty()
                || !sym.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                self.diags.push(Diagnostic::warning(
                    W_EXPORT_BAD_SYMBOL,
                    format!(
                        "@export names {sym:?}, which is not a C identifier; the symbol will \
                         not be emitted"
                    ),
                    ann.span,
                ));
            }
        }
        if self.emits_cdylib {
            return;
        }
        self.diags.push(Diagnostic::warning(
            W_EXPORT_NEEDS_CDYLIB,
            format!(
                "@export on `{}` produces a C symbol only when built with \
                 `tallow build --emit=cdylib`; an executable emits none",
                f.name
            ),
            ann.span,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Severity;
    use crate::lexer;
    use crate::parser;
    use crate::typeck::TypeChecker;

    fn check(source: &str) -> Diagnostics {
        let (tokens, errors) = lexer::tokenize(source);
        assert!(errors.is_empty(), "lex: {errors:?}");
        let program = parser::Parser::parse(tokens).expect("parse");
        let (_env, _) = TypeChecker::new(&program).check();
        ExportPass::new(&program, false).check()
    }

    #[test]
    fn warns_that_export_needs_cdylib() {
        let d = check(
            r#"
            @export
            fn f() -> i64 { 1 }
            fn main() { print(f()) }
        "#,
        );
        let w: Vec<_> = d.items.iter().filter(|x| x.code == W_EXPORT_NEEDS_CDYLIB).collect();
        assert_eq!(w.len(), 1, "expected exactly one warning, got {:?}", d.items);
        assert_eq!(w[0].severity, Severity::Warning);
        assert!(w[0].msg.contains("--emit=cdylib"), "{}", w[0].msg);
    }

    #[test]
    fn a_non_c_identifier_is_flagged() {
        let d = check(
            r#"
            @export(name: "not-a-c-name")
            fn f() -> i64 { 1 }
            fn main() { print(f()) }
        "#,
        );
        assert!(
            d.items.iter().any(|x| x.code == W_EXPORT_BAD_SYMBOL),
            "expected W0401, got {:?}",
            d.items
        );
    }

    #[test]
    fn a_clean_symbol_is_not_flagged() {
        let d = check(
            r#"
            @export(name: "tallow_shop_answer")
            fn f() -> i64 { 1 }
            fn main() { print(f()) }
        "#,
        );
        assert!(!d.items.iter().any(|x| x.code == W_EXPORT_BAD_SYMBOL));
    }

    #[test]
    fn no_warning_when_the_build_emits_a_cdylib() {
        // The one build that DOES produce symbols must not be warned about.
        let (tokens, _) = lexer::tokenize("@export\nfn f() -> i64 { 1 }\nfn main() { print(f()) }");
        let program = parser::Parser::parse(tokens).expect("parse");
        let d = ExportPass::new(&program, true).check();
        assert!(
            !d.items.iter().any(|x| x.code == W_EXPORT_NEEDS_CDYLIB),
            "cdylib build must not warn: {:?}",
            d.items
        );
    }

    #[test]
    fn no_export_means_no_warnings() {
        let d = check("fn main() { print(1) }");
        assert!(d.items.iter().all(|x| x.code != W_EXPORT_NEEDS_CDYLIB));
    }
}
