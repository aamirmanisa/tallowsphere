//! Compile-time warning for CAPTCHA-solving, bot-protection-bypass and
//! paywall-bypass calls (W0960).
//!
//! These features stay in Tallow but are OFF by default: at run time every
//! gated call is refused until the program or operator opts in, and prints a
//! legal warning when it runs (`src/browser/compliance.rs`). This pass surfaces
//! the same warning at compile time, at the call site, from the same surface
//! table the runtime gate uses (`classify_stdlib_call`, `classify_page_method`), so
//! `tallow check` tells a developer about the legal exposure and the opt-in before
//! a run is refused. It is a warning, never an error: an opted-in program is
//! legitimate, and the decision (and the responsibility) is the user's.

use std::collections::HashSet;

use crate::ast::*;
use crate::browser::compliance::{
    classify_page_method, classify_stdlib_call, Circumvention, CIRCUMVENTION_ACK_PHRASE,
    CIRCUMVENTION_ENV, CIRCUMVENTION_LEGAL_WARNING,
};
use crate::error::Diagnostics;
use crate::fingerprint_policy_pass::walk_block;

/// Warning code for a call into a gated circumvention feature.
pub const W_CIRCUMVENTION: &str = "W0960";

pub struct CircumventionPass<'a> {
    program: &'a Program,
    diags: Diagnostics,
}

/// The gated surface a call expression names, if any.
fn gated_surface(e: &Expr) -> Option<(String, Circumvention)> {
    let (object, name) = match &e.kind {
        ExprKind::MethodCall { object, method, .. } => (object.as_ref(), method.as_str()),
        ExprKind::Call { callee, .. } => match &callee.kind {
            ExprKind::FieldAccess { object, field } => (object.as_ref(), field.as_str()),
            _ => return None,
        },
        _ => return None,
    };
    if let ExprKind::Ident(module) = &object.kind {
        if let Some(kind) = classify_stdlib_call(module, name) {
            return Some((format!("{module}.{name}"), kind));
        }
    }
    classify_page_method(name).map(|kind| (format!("Page.{name}"), kind))
}

impl<'a> CircumventionPass<'a> {
    pub fn new(program: &'a Program) -> Self {
        Self { program, diags: Diagnostics::new() }
    }

    pub fn check(mut self) -> Diagnostics {
        let mut seen: HashSet<String> = HashSet::new();
        let mut hits: Vec<(String, Circumvention, crate::lexer::Span)> = Vec::new();
        let mut visit = |e: &Expr| {
            if let Some((surface, kind)) = gated_surface(e) {
                // One warning per surface per program: the text is long.
                if seen.insert(surface.clone()) {
                    hits.push((surface, kind, e.span));
                }
            }
        };
        for item in &self.program.items {
            match item {
                Item::Fn(f) => walk_block(&f.body, &mut visit),
                Item::Impl(imp) => {
                    for m in &imp.methods {
                        walk_block(&m.body, &mut visit);
                    }
                }
                _ => {}
            }
        }
        for (surface, kind, span) in hits {
            self.diags.push(
                crate::error::Diagnostic::warning(
                    W_CIRCUMVENTION,
                    format!(
                        "`{surface}` is a {} feature. {CIRCUMVENTION_LEGAL_WARNING}",
                        kind.label()
                    ),
                    span,
                )
                .with_help(format!(
                    "refused at run time unless you opt in: set {CIRCUMVENTION_ENV}=1, run with \
                     `tallow run --allow-circumvention`, or call \
                     legal.allow_circumvention(\"{CIRCUMVENTION_ACK_PHRASE}\") first"
                )),
            );
        }
        self.diags
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diags(src: &str) -> Diagnostics {
        let (tokens, _) = crate::lexer::tokenize(src);
        let program = crate::parser::Parser::parse(tokens).expect("parse");
        CircumventionPass::new(&program).check()
    }

    #[test]
    fn warns_once_per_gated_surface_and_not_on_detection() {
        let d = diags(
            r#"
fn main() {
    let a = medium.get_article("https://example.org/x")
    let b = medium.get_article("https://example.org/y")
    let c = turnstile.solve_turnstile("https://example.org/")
    let d = captcha.detect("<html></html>")
}
"#,
        );
        let msgs: Vec<String> = d.items.iter().map(|x| format!("{x:?}")).collect();
        assert_eq!(d.warning_count(), 2, "{msgs:#?}");
        let all = msgs.join("\n");
        assert!(all.contains("medium.get_article") && all.contains("turnstile.solve_turnstile"), "{all}");
        assert!(all.contains("W0960") && all.contains("Reddit v. SerpApi") && all.contains("CFAA"), "{all}");
        assert!(!all.contains("captcha.detect"), "detection must not warn: {all}");
    }

    #[test]
    fn plain_read_helpers_in_bypass_modules_do_not_warn() {
        let d = diags(
            r#"
fn main() {
    let a = wordpress.get_posts("https://example.org/")
    let b = wordpress.get_sitemap("https://example.org/")
    let c = cxense.extract_jsonld("https://example.org/a")
    let m = cxense.referrer_map()
    let t = medium.get_twitter_card("https://example.org/p")
    let r = cxense.get_with_referrer("https://example.org/a", "drudge")
}
"#,
        );
        let msgs: Vec<String> = d.items.iter().map(|x| format!("{x:?}")).collect();
        assert_eq!(d.warning_count(), 1, "only the referrer-spoofing call warns: {msgs:#?}");
        assert!(msgs.join("\n").contains("cxense.get_with_referrer"), "{msgs:#?}");
    }

    #[test]
    fn warns_on_page_bypass_methods() {
        let d = diags(
            r#"
fn grab(page: Page) {
    let u = page.navigate_bypass_wordfence("https://example.org/")
    let ok = page.is_wordfence_challenge()
}
"#,
        );
        assert_eq!(d.warning_count(), 1);
    }

    #[test]
    fn a_program_without_gated_calls_is_silent() {
        let d = diags("fn main() {\n    print(\"hi\")\n}\n");
        assert_eq!(d.warning_count(), 0);
    }
}
