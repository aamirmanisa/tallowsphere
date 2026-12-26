//! STD-2: one classifier for "is this stdlib declaration implemented, and on
//! which plane", shared by `tallow doctor --stdlib-drift`, `tallow doctor
//! --capabilities` and the CI gate in `tests/stdlib_surface.rs`.
//!
//! # Why this exists
//!
//! The engine used to answer that question twice and get two answers: the
//! drift report said 1230 declarations, 0 unreachable (it counted a declaration
//! as reachable as soon as its *module* was registered), while the capability
//! report counted 805 declared functions, 565 reachable (it looked only in
//! `src/stdlib/<module>.rs`, so a module mounted with `#[path]`, such as `ip`,
//! `api` and `traffic`, looked like a facade with no source). Neither was a
//! check that failed when a declaration and its implementation drifted apart.
//!
//! # What it decides
//!
//! Declarations come from the embedded `stdlib/*.tl`, parsed by the real parser
//! (so an `impl T { ... }` method is not mistaken for a module function). Each
//! one is resolved against the Rust sources under a root directory:
//!
//! * a **module function** `m.f` is implemented in the interpreter when the
//!   router (`src/stdlib/mod.rs` `dispatch`) sends `m` to a Rust module whose
//!   `dispatch` has an arm for `f` (or `"m.f"`), or when the interpreter has an
//!   inline arm quoting `"m.f"`. Natively, a routed function is reached through
//!   the generic stdlib bridge (`tallow_stdlib_call`, the interpreter's own
//!   dispatch) or a hand-written lowering; an inline-only function is native
//!   when codegen or the runtime quotes `"m.f"`; otherwise it is reported as
//!   having no native evidence (codegen refuses it by name, or a hand-written
//!   arm lowers it under a spelling this pass does not see);
//! * a **method** `T.f` is implemented when its name is quoted by the
//!   interpreter, the browser dispatcher, the router or the declaring module's
//!   Rust source. That is name evidence, weaker than an arm, and is reported as
//!   such (`method_by_name`).
//!
//! It is static evidence, not execution: a dispatch arm that exists but
//! returns an error for every input still counts as implemented. The gate's
//! job is to make a *missing* implementation, or a missing declaration, fail
//! CI instead of surfacing as `undefined function` at a user's call site.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::ast::{FnDecl, Item};

/// A declaration is a free (module) function or a method on a type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shape {
    ModuleFn,
    Method,
}

/// What a declaration's own documentation says about its backend (STD-3).
///
/// Read from the comments directly above the declaration and from a Tallow
/// body, never guessed: `refuses` when they say NOT IMPLEMENTED, `simulated`
/// when they say simulated, `real` otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DocStatus {
    Real,
    Simulated,
    Refuses,
}

impl DocStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            DocStatus::Real => "real",
            DocStatus::Simulated => "simulated",
            DocStatus::Refuses => "refuses",
        }
    }
}

/// One declaration in `stdlib/*.tl`.
#[derive(Clone, Debug)]
pub struct Decl {
    /// File stem: `stdlib/<file>.tl`.
    pub file: &'static str,
    /// 1-based line of the declaration.
    pub line: usize,
    /// Module (for a module function) or type (for a method).
    pub owner: String,
    pub name: String,
    pub shape: Shape,
    pub has_body: bool,
    pub doc_status: DocStatus,
}

impl Decl {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.owner, self.name)
    }
}

/// Interpreter-plane resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterpRes {
    /// Routed to a Rust module whose `dispatch` has the arm.
    Dispatch,
    /// An inline interpreter arm quotes `"owner.name"`.
    Inline,
    /// A method whose name the interpreter or its module quotes.
    MethodByName,
    /// A Tallow body in the declaration file and nothing in Rust.
    TlBodyOnly,
    Unimplemented,
}

/// Native-plane resolution, for module functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeRes {
    /// Reached through the generic bridge or a hand-written arm of a routed
    /// module (same dispatch as the interpreter).
    Bridged,
    /// Codegen or the native runtime quotes `"owner.name"`.
    Lowered,
    /// No native evidence: neither the bridge (the function is not routed)
    /// nor a quoted lowering. Codegen then refuses the call by name, or the
    /// lowering lives in a hand-written arm this static pass cannot see
    /// (`Transfer`, `html`). Ratcheted, not asserted.
    NoEvidence,
    /// Methods are not classified per plane by this pass.
    NotClassified,
}

impl InterpRes {
    pub fn as_str(self) -> &'static str {
        match self {
            InterpRes::Dispatch => "dispatch",
            InterpRes::Inline => "inline",
            InterpRes::MethodByName => "method_by_name",
            InterpRes::TlBodyOnly => "tl_body_only",
            InterpRes::Unimplemented => "unimplemented",
        }
    }
}

impl NativeRes {
    pub fn as_str(self) -> &'static str {
        match self {
            NativeRes::Bridged => "bridged",
            NativeRes::Lowered => "lowered",
            NativeRes::NoEvidence => "no_native_evidence",
            NativeRes::NotClassified => "not_classified",
        }
    }
}

/// One classified declaration.
#[derive(Clone, Debug)]
pub struct Row {
    pub decl: Decl,
    pub interp: InterpRes,
    pub native: NativeRes,
}

/// The whole classification.
#[derive(Clone, Debug, Default)]
pub struct Audit {
    pub rows: Vec<Row>,
    /// `module::key` dispatch arms that no declaration names: implemented, but
    /// invisible to the checker and the spec.
    pub undeclared: Vec<String>,
}

impl Audit {
    /// Declarations with no implementation on the interpreter plane. The gate
    /// requires this to be empty.
    pub fn unimplemented(&self) -> Vec<&Row> {
        self.rows
            .iter()
            .filter(|r| r.interp == InterpRes::Unimplemented)
            .collect()
    }

    /// Module functions the interpreter runs with no native evidence.
    pub fn native_no_evidence(&self) -> Vec<&Row> {
        self.rows
            .iter()
            .filter(|r| r.native == NativeRes::NoEvidence && r.interp != InterpRes::Unimplemented)
            .collect()
    }

    /// Stable, sorted lines for the gate's baseline file:
    /// `<category>\t<qualified name>`.
    pub fn baseline_lines(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for r in self.unimplemented() {
            out.insert(format!("declared-unimplemented\t{}", r.decl.qualified()));
        }
        for r in self.native_no_evidence() {
            out.insert(format!("native-no-evidence\t{}", r.decl.qualified()));
        }
        for u in &self.undeclared {
            out.insert(format!("implemented-undeclared\t{u}"));
        }
        out
    }
}

fn doc_status(source: &str, f: &FnDecl) -> DocStatus {
    // The comment block directly above the declaration, plus the body text.
    let start = f.span.start.min(source.len());
    let end = f.span.end.min(source.len()).max(start);
    // From the start of the declaration's line: the span may begin after
    // `native fn`, and that prefix is not a comment.
    let line_start = source[..start].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let mut text = String::new();
    for line in source[..line_start].lines().rev() {
        let t = line.trim();
        if t.starts_with("//") {
            text.push_str(t);
            text.push('\n');
        } else if t.is_empty() && text.is_empty() {
            continue;
        } else {
            break;
        }
    }
    text.push_str(&source[start..end]);
    let lower = text.to_ascii_lowercase();
    if text.contains("NOT IMPLEMENTED") {
        DocStatus::Refuses
    } else if lower.contains("simulated")
        || lower.contains("simulation")
        || lower.contains("dry run")
        || lower.contains("dry-run")
    {
        DocStatus::Simulated
    } else {
        DocStatus::Real
    }
}

fn line_of(source: &str, offset: usize) -> usize {
    source[..offset.min(source.len())].matches('\n').count() + 1
}

/// Every declaration in the embedded `stdlib/*.tl`, sorted by file and line.
pub fn declarations() -> Vec<Decl> {
    let mut out = Vec::new();
    for (stem, source) in crate::stdlib::signatures::STDLIB_SOURCES {
        let (tokens, _errors) = crate::lexer::tokenize(source);
        let Ok(program) = crate::parser::Parser::parse(tokens) else {
            continue;
        };
        for item in &program.items {
            match item {
                Item::Fn(f) => {
                    let (owner, name) = match f.name.split_once('.') {
                        Some((o, n)) => (o.to_string(), n.to_string()),
                        None => (stem.to_string(), f.name.clone()),
                    };
                    out.push(Decl {
                        file: stem,
                        line: line_of(source, f.span.start),
                        owner,
                        name,
                        shape: Shape::ModuleFn,
                        has_body: !f.is_native,
                        doc_status: doc_status(source, f),
                    });
                }
                Item::Impl(block) => {
                    for m in &block.methods {
                        out.push(Decl {
                            file: stem,
                            line: line_of(source, m.span.start),
                            owner: block.target.clone(),
                            name: m.name.clone(),
                            shape: Shape::Method,
                            has_body: !m.is_native,
                            doc_status: doc_status(source, m),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    out.sort_by(|a, b| (a.file, a.line).cmp(&(b.file, b.line)));
    out
}

fn read(root: &Path, rel: &str) -> String {
    std::fs::read_to_string(root.join(rel)).unwrap_or_default()
}

fn quoted(hay: &str, needle: &str) -> bool {
    hay.contains(&format!("\"{needle}\""))
}

/// The body of `pub fn dispatch(` in `src`: from the signature to the first
/// line that closes an item in column 0.
fn dispatch_body(src: &str) -> Option<&str> {
    item_body(src, "pub fn dispatch(")
}

fn item_body<'a>(src: &'a str, signature: &str) -> Option<&'a str> {
    let start = src.find(signature)?;
    let rest = &src[start..];
    let mut end = rest.len();
    let mut offset = 0usize;
    for (i, line) in rest.split_inclusive('\n').enumerate() {
        if i > 0 && line.starts_with('}') {
            end = offset + line.len();
            break;
        }
        offset += line.len();
    }
    Some(&rest[..end])
}

/// Router: module spelling -> Rust module names it dispatches to.
fn router_table(router_src: &str) -> HashMap<String, BTreeSet<String>> {
    let mut table: HashMap<String, BTreeSet<String>> = HashMap::new();
    let Some(body) = dispatch_body(router_src) else {
        return table;
    };
    let key_re = regex::Regex::new(r#""([A-Za-z0-9_]+)""#).expect("static regex");
    let target_re =
        regex::Regex::new(r"\b([a-z][a-z0-9_]*)::dispatch(?:_method)?\(").expect("static regex");
    let lines: Vec<&str> = body.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some((pat, rhs)) = line.split_once("=>") else {
            continue;
        };
        if pat.trim_start().starts_with("//") {
            continue;
        }
        let keys: Vec<String> = key_re
            .captures_iter(pat)
            .map(|c| c[1].to_string())
            .collect();
        if keys.is_empty() {
            continue;
        }
        let mut window = rhs.to_string();
        for next in lines.iter().skip(i + 1).take(3) {
            window.push('\n');
            window.push_str(next);
        }
        if let Some(c) = target_re.captures(&window) {
            for k in keys {
                table.entry(k).or_default().insert(c[1].to_string());
            }
        }
    }
    table
}

/// Rust source files of a stdlib module, honouring `#[path = "..."]`.
fn module_sources(root: &Path, router_src: &str, module: &str) -> Vec<String> {
    let mut out = Vec::new();
    let path_re = regex::Regex::new(&format!(
        r#"#\[path\s*=\s*"([^"]+)"\]\s*pub(?:\([a-z]+\))?\s+mod\s+{}\s*;"#,
        regex::escape(module)
    ))
    .expect("module regex");
    if let Some(c) = path_re.captures(router_src) {
        out.push(read(root, &format!("src/stdlib/{}", &c[1])));
    }
    let file = format!("src/stdlib/{module}.rs");
    if root.join(&file).is_file() {
        out.push(read(root, &file));
    }
    let dir = root.join(format!("src/stdlib/{module}"));
    if dir.is_dir() {
        let mut files: Vec<_> = walkdir::WalkDir::new(&dir)
            .into_iter()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("rs"))
            .map(|e| e.path().to_path_buf())
            .collect();
        files.sort();
        for f in files {
            out.push(std::fs::read_to_string(f).unwrap_or_default());
        }
    }
    out
}

/// String keys in pattern position inside a module's `dispatch`.
fn dispatch_keys(sources: &[String]) -> BTreeSet<String> {
    let re = regex::Regex::new(r#""([A-Za-z0-9_.]+)"\s*(?:\||=>|if\b)"#).expect("static regex");
    let mut keys = BTreeSet::new();
    for src in sources {
        if let Some(body) = dispatch_body(src) {
            // A Result wrapper may delegate its match to a private dispatcher.
            // Only follow it when the public entry point actually calls it.
            let inner = if body.contains("dispatch_inner(function, args)") {
                item_body(src, "fn dispatch_inner(")
            } else {
                None
            };
            for arms in std::iter::once(body).chain(inner) {
                for c in re.captures_iter(arms) {
                    keys.insert(c[1].to_string());
                }
            }
        }
    }
    keys
}

/// Classify every declaration against the Rust sources under `root` (the
/// crate directory, `env!("CARGO_MANIFEST_DIR")` for the doctor and the gate).
pub fn audit(root: &Path) -> Audit {
    let router_src = read(root, "src/stdlib/mod.rs");
    let interp_src = format!(
        "{}\n{}",
        read(root, "src/interp.rs"),
        read(root, "src/interp_browser_dispatch.rs")
    );
    let mut native_src = read(root, "src/codegen.rs");
    if let Ok(entries) = std::fs::read_dir(root.join("src/runtime")) {
        let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if f.extension().and_then(|x| x.to_str()) == Some("rs") {
                native_src.push_str(&std::fs::read_to_string(f).unwrap_or_default());
            }
        }
    }
    let router = router_table(&router_src);
    let targets_of = |spelling: &str| -> BTreeSet<String> {
        let mut t = router.get(spelling).cloned().unwrap_or_default();
        if let Some(lower) = router.get(&spelling.to_ascii_lowercase()) {
            t.extend(lower.iter().cloned());
        }
        t
    };

    let mut src_cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut keys_cache: HashMap<String, BTreeSet<String>> = HashMap::new();
    let decls = declarations();
    let mut rows = Vec::with_capacity(decls.len());
    for d in decls {
        let full = d.qualified();
        let targets = targets_of(&d.owner);
        let mut module_text = String::new();
        let mut keys: BTreeSet<String> = BTreeSet::new();
        let mut mods: BTreeSet<String> = targets.clone();
        mods.insert(d.file.to_string());
        for m in &mods {
            let srcs = src_cache
                .entry(m.clone())
                .or_insert_with(|| module_sources(root, &router_src, m))
                .clone();
            if targets.contains(m) {
                let k = keys_cache
                    .entry(m.clone())
                    .or_insert_with(|| dispatch_keys(&srcs))
                    .clone();
                keys.extend(k);
            }
            for s in srcs {
                module_text.push_str(&s);
            }
        }
        let tuple = format!("(\"{}\", \"{}\")", d.owner, d.name);
        let by_name = quoted(&interp_src, &d.name)
            || quoted(&interp_src, &full)
            || quoted(&router_src, &d.name)
            || quoted(&module_text, &d.name)
            || quoted(&module_text, &full);
        // `fn CookieJar.add(...)` at top level is a class-style spelling of a
        // method on a value of that type (dispatched by `dispatch_method` on the
        // value), not only a module call: when no dispatch arm matches, a
        // capitalised owner is judged like a method.
        let class_style = d.owner.chars().next().is_some_and(|c| c.is_ascii_uppercase());
        let (interp, native) = match d.shape {
            Shape::ModuleFn => {
                let key = crate::stdlib::transfer_key(&d.owner, &d.name);
                let interp = if keys.contains(key) || keys.contains(&full) {
                    InterpRes::Dispatch
                } else if quoted(&interp_src, &full) || interp_src.contains(&tuple) {
                    InterpRes::Inline
                } else if class_style && by_name {
                    InterpRes::MethodByName
                } else if d.has_body {
                    InterpRes::TlBodyOnly
                } else {
                    InterpRes::Unimplemented
                };
                let native = match interp {
                    InterpRes::Dispatch => NativeRes::Bridged,
                    InterpRes::MethodByName => NativeRes::NotClassified,
                    _ if quoted(&native_src, &full)
                        || native_src.contains(&tuple)
                        || quoted(&native_src, &format!("{}.{}", d.owner.to_ascii_lowercase(), d.name)) =>
                    {
                        NativeRes::Lowered
                    }
                    _ => NativeRes::NoEvidence,
                };
                (interp, native)
            }
            Shape::Method => {
                let interp = if by_name {
                    InterpRes::MethodByName
                } else if d.has_body {
                    InterpRes::TlBodyOnly
                } else {
                    InterpRes::Unimplemented
                };
                (interp, NativeRes::NotClassified)
            }
        };
        rows.push(Row { decl: d, interp, native });
    }

    // The other way round: a dispatch arm of a routed module that no
    // declaration names, under any spelling of that module.
    let mut declared: HashMap<String, BTreeSet<String>> = HashMap::new();
    for r in &rows {
        let set = declared.entry(r.decl.file.to_string()).or_default();
        set.insert(r.decl.name.clone());
        set.insert(r.decl.qualified());
        set.insert(format!("{}_{}", r.decl.owner.to_ascii_lowercase(), r.decl.name));
    }
    let mut by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (spelling, targets) in &router {
        for m in targets {
            by_module.entry(m.clone()).or_default().insert(spelling.clone());
        }
    }
    let mut undeclared = BTreeSet::new();
    for (module, spells) in &by_module {
        // Only modules that have a declaration file are judged: a module with
        // no `stdlib/*.tl` at all is a separate, coarser gap.
        let mut names: BTreeSet<String> = BTreeSet::new();
        let mut has_file = false;
        let files = std::iter::once(module.clone())
            .chain(spells.iter().map(|s| s.to_ascii_lowercase()));
        for file in files {
            if let Some(set) = declared.get(&file) {
                has_file = true;
                names.extend(set.iter().cloned());
            }
        }
        if !has_file {
            continue;
        }
        let srcs = src_cache
            .entry(module.clone())
            .or_insert_with(|| module_sources(root, &router_src, module))
            .clone();
        for key in dispatch_keys(&srcs) {
            if !names.contains(&key) {
                undeclared.insert(format!("{module}::{key}"));
            }
        }
    }
    Audit {
        rows,
        undeclared: undeclared.into_iter().collect(),
    }
}

/// The drift report (`tallow.doctor.stdlib_drift.v2`) built from [`audit`].
pub fn drift_report(audit: &Audit) -> serde_json::Value {
    let mut by_interp: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_native: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_doc: BTreeMap<&str, usize> = BTreeMap::new();
    let mut decls = Vec::with_capacity(audit.rows.len());
    for r in &audit.rows {
        *by_interp.entry(r.interp.as_str()).or_default() += 1;
        *by_native.entry(r.native.as_str()).or_default() += 1;
        *by_doc.entry(r.decl.doc_status.as_str()).or_default() += 1;
        decls.push(serde_json::json!({
            "decl": r.decl.qualified(),
            "file": format!("stdlib/{}.tl:{}", r.decl.file, r.decl.line),
            "shape": if r.decl.shape == Shape::ModuleFn { "module_fn" } else { "method" },
            "interp": r.interp.as_str(),
            "native": r.native.as_str(),
            "doc_status": r.decl.doc_status.as_str(),
        }));
    }
    let unimplemented: Vec<String> = audit
        .unimplemented()
        .iter()
        .map(|r| format!("stdlib/{}.tl:{}: {}", r.decl.file, r.decl.line, r.decl.qualified()))
        .collect();
    serde_json::json!({
        "schema": "tallow.doctor.stdlib_drift.v2",
        "decls_total": audit.rows.len(),
        "unimplemented_count": unimplemented.len(),
        "unimplemented": unimplemented,
        "native_no_evidence_count": audit.native_no_evidence().len(),
        "implemented_undeclared_count": audit.undeclared.len(),
        "implemented_undeclared": audit.undeclared,
        "by_interp": by_interp,
        "by_native": by_native,
        "by_doc_status": by_doc,
        "declarations": decls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audit_here() -> Audit {
        audit(Path::new(env!("CARGO_MANIFEST_DIR")))
    }

    #[test]
    fn path_mounted_modules_are_not_facades() {
        // ip/api are mounted with #[path]; the capability scan used to miss
        // them and call every declaration unreachable.
        let a = audit_here();
        for name in ["ip.lookup", "api.openapi_load"] {
            let row = a
                .rows
                .iter()
                .find(|r| r.decl.qualified() == name)
                .unwrap_or_else(|| panic!("{name} is declared"));
            assert_eq!(row.interp, InterpRes::Dispatch, "{name}");
            assert_eq!(row.native, NativeRes::Bridged, "{name}");
        }
    }

    #[test]
    fn impl_methods_are_methods_not_module_functions() {
        let a = audit_here();
        let row = a
            .rows
            .iter()
            .find(|r| r.decl.qualified() == "Page.is_wordfence_challenge")
            .expect("declared on Page");
        assert_eq!(row.decl.shape, Shape::Method);
        assert_ne!(row.interp, InterpRes::Unimplemented);
    }

    #[test]
    fn doc_comments_mark_refusing_and_simulated_backends() {
        let a = audit_here();
        assert!(
            a.rows.iter().any(|r| r.decl.doc_status == DocStatus::Refuses),
            "stdlib/net.tl documents NOT IMPLEMENTED backends"
        );
        assert!(a.rows.iter().any(|r| r.decl.doc_status == DocStatus::Simulated));
    }
}
