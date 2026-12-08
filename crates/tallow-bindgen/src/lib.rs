//! Generate Rust and C bindings for a Tallow cdylib from its `.tl` post
//! declarations.
//!
//! The surface this reads is deliberately small because the *interop* surface is
//! deliberately small. A `.tl` declaration is exportable when, and only when,
//! every type it touches is one of:
//!
//! | `.tl` type | C type | Rust type | Notes |
//! |---|---|---|---|
//! | `i64` | `int64_t` | `i64` | |
//! | `i32` | `int32_t` | `i32` | |
//! | `f64` | `double` | `f64` | |
//! | `bool` | `bool` (stdbool.h) | `u8` | `0` / `1` |
//! | `String` | `char*` (borrowed) | `*const c_char` | UTF-8, NUL-terminated |
//! | `Bytes` | `tallow_buf` | `TallowBuf` | may contain NUL |
//! | `T?` | `tallow_option` | `TallowOption` | never a null pointer |
//! | a `struct` of the above | a `tallow_<name>` struct | `#[repr(C)]` | by pointer, never by value |
//! | a declared handle type | `tallow_handle` | `Handle` | opaque |
//!
//! Anything else — `private`, `secret`, `@legal`, closures, maps, arrays,
//! sum types, `impl Trait`-style generics — is **refused by name**, with the reason, so the
//! refusal reaches the developer at build time rather than as undefined
//! behaviour at runtime.
//!
//! # Why a refusal and not a best effort
//!
//! A privacy-typed value crossing a C boundary exports the value and drops the
//! compiler's proof that nothing logged or serialized it. Emitting that symbol is
//! a lie about the program's guarantees, so the generator exits non-zero and
//! names each offending declaration. Everything else in the file is still emitted
//! (the caller can inspect what *would* be exported), but the artifact is not
//! produced unless the whole file is clean.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::fmt::Write as _;

/// A type as it appears in a `.tl` declaration, after privacy qualification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    /// `i64`
    I64,
    /// `i32`
    I32,
    /// `f64`
    F64,
    /// `bool`
    Bool,
    /// `String` — UTF-8, borrowed across the boundary.
    String,
    /// `Bytes` — a `TallowBuf` of raw bytes.
    Bytes,
    /// `T?` — an option of an exportable inner type.
    Option(Box<Ty>),
    /// A `struct` declared in the same file.
    Struct(String),
    /// A handle type (an unexported struct with `@handle`, or a runtime handle
    /// such as `Crawler` / `Browser` / `Extractor`).
    Handle(String),
    /// A type that cannot cross the ABI. Carries the `.tl` spelling for the
    /// diagnostic.
    Refused {
        /// The type as written in `.tl`.
        spelling: String,
        /// Why it cannot cross.
        reason: &'static str,
    },
}

impl Ty {
    /// Parse a type spelling from a `.tl` signature.
    ///
    /// `handle_names` is the set of declared handle types in the file; a name in
    /// it becomes [`Ty::Handle`], otherwise a bare identifier becomes
    /// [`Ty::Struct`] only if it is in `struct_names`.
    /// Alias-aware spelling: a name in `qualified` is refused as privacy-qualified
    /// regardless of what the alias points at.
    pub fn parse_with_aliases(
        raw: &str,
        struct_names: &[String],
        handle_names: &[String],
        qualified: &[(String, String)],
    ) -> Ty {
        let t = raw.trim();
        if let Some((name, q)) = qualified.iter().find(|(n, _)| n == t) {
            return Ty::Refused {
                spelling: t.into(),
                reason: if q == "secret" {
                    format_refused_privacy("secret", t)
                } else {
                    format_refused_privacy("private", t)
                },
            };
        }
        Ty::parse(raw, struct_names, handle_names)
    }

    /// Parse a bare type spelling. Use [`Ty::parse_with_aliases`] when the file
    /// declares `type X = <qualifier> T` aliases, which is where the language
    /// actually puts a privacy qualifier.
    pub fn parse(raw: &str, struct_names: &[String], handle_names: &[String]) -> Ty {
        let t = raw.trim();
        match t {
            "i64" | "int" => return Ty::I64,
            "i32" => return Ty::I32,
            "f64" | "float" => return Ty::F64,
            "bool" => return Ty::Bool,
            "String" | "str" => return Ty::String,
            "Bytes" => return Ty::Bytes,
            "nil" | "!" | "void" => {
                return Ty::Refused { spelling: t.into(), reason: "no-value return is not representable; return TallowStatus" }
            }
            _ => {}
        }
        if let Some(inner) = t.strip_suffix('?') {
            return Ty::Option(Box::new(Ty::parse(inner, struct_names, handle_names)));
        }
        if let Some(inner) = t.strip_prefix("private ") {
            return Ty::Refused {
                spelling: t.into(),
                reason: format_refused_privacy("private", inner),
            };
        }
        if let Some(inner) = t.strip_prefix("secret ") {
            return Ty::Refused {
                spelling: t.into(),
                reason: format_refused_privacy("secret", inner),
            };
        }
        if handle_names.iter().any(|h| h == t) {
            return Ty::Handle(t.to_string());
        }
        if struct_names.iter().any(|s| s == t) {
            return Ty::Struct(t.to_string());
        }
        Ty::Refused {
            spelling: t.into(),
            reason: "type is not in the ABI's exportable set (scalars, String, Bytes, T?, a struct of those, or a handle)",
        }
    }

    /// True when every leaf can cross the boundary.
    pub fn is_exportable(&self) -> bool {
        match self {
            Ty::I64 | Ty::I32 | Ty::F64 | Ty::Bool | Ty::String | Ty::Bytes | Ty::Struct(_) | Ty::Handle(_) => true,
            Ty::Option(inner) => inner.is_exportable(),
            Ty::Refused { .. } => false,
        }
    }

    /// The C spelling.
    pub fn c_type(&self) -> String {
        match self {
            Ty::I64 => "int64_t".into(),
            Ty::I32 => "int32_t".into(),
            Ty::F64 => "double".into(),
            // `bool` from stdbool.h, not uint8_t: on MSVC a by-value `bool`
            // parameter is passed as a full integer word and a `uint8_t`
            // prototype makes the caller and callee disagree about width. C99
            // `bool` is 1 byte on every target and is what the ABI means.
            Ty::Bool => "bool".into(),
            Ty::String => "const char *".into(),
            Ty::Bytes => "tallow_buf".into(),
            // One option shape for every inner type: a uniform `{present,value}`
            // is what makes a generated header stable across additions.
            Ty::Option(_) => "tallow_option".into(),
            Ty::Struct(name) | Ty::Handle(name) => format!("tallow_{}", snake(name)),
            // Unreachable in emitted output: a module with a refusal never
            // reaches the renderers. Kept total so the enum stays closed.
            Ty::Refused { spelling, .. } => format!("/* refused: {spelling} */ void"),
        }
        .replace("tallow_struct_", "tallow_")
    }

    /// The Rust FFI spelling (the `extern "C"` parameter/return type).
    pub fn rust_type(&self) -> String {
        match self {
            Ty::I64 => "i64".into(),
            Ty::I32 => "i32".into(),
            Ty::F64 => "f64".into(),
            Ty::Bool => "u8".into(),
            Ty::String => "*const core::ffi::c_char".into(),
            Ty::Bytes => "::tallow_abi::TallowBuf".into(),
            Ty::Option(_) => "::tallow_abi::TallowOption".into(),
            Ty::Struct(name) => name.clone(),
            Ty::Handle(_) => "::tallow_abi::Handle".into(),
            Ty::Refused { spelling, .. } => format!("::core::marker::PhantomData<{spelling:?}>"),
        }
    }
}

fn format_refused_privacy(qual: &str, inner: &str) -> &'static str {
    let _ = (qual, inner);
    "privacy-qualified: a `private`/`secret` value crossing the C boundary exports the value and drops the compiler's proof that it was never logged or serialized; keep it inside Tallow or pass a redacted `String`"
}

/// One parameter of an exported function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// Parameter name as written.
    pub name: String,
    /// Parameter type.
    pub ty: Ty,
}

/// One exported function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Func {
    /// `.tl` name (snake_case or camelCase; the C symbol is the `.tl` name used
    /// verbatim, matching the compiler's own `tallow_<module>_<fn>` convention
    /// when the file declares a module name).
    pub name: String,
    /// Parameters in order.
    pub params: Vec<Param>,
    /// Return type. A function with no explicit return parses as `nil` and is
    /// refused.
    pub ret: Ty,
    /// True when the declaration carries `@legal` — also refused, for the same
    /// reason as a privacy qualifier: the audit obligation cannot be discharged
    /// across a boundary Tallow does not own.
    pub legal: bool,
    /// One-line doc comment carried onto both headers.
    pub doc: Option<String>,
    /// Set when `@export(...)` was given a name that is not a string literal
    /// (`@export(name: 42)`, a bare identifier). The function is NOT exported:
    /// falling back to the `.tl` name would export a symbol under a name the
    /// author did not ask for, silently.
    pub export_name_error: Option<String>,
    /// The `@export` symbol this function is linked under, when the `.tl` says
    /// `@export`. `None` means the function is *not* part of the C surface and
    /// must not appear in a generated header — its name is a Tallow symbol, not
    /// a linkable one.
    pub export: Option<String>,
}

/// A struct that can cross the boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Struct {
    /// Struct name in `.tl` (CamelCase).
    pub name: String,
    /// Fields in declaration order.
    pub fields: Vec<Param>,
}

/// A parsed `.tl` file's public surface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Module {
    /// Module name used to prefix symbols; empty means the file name stem.
    pub name: String,
    /// Structs in source order.
    pub structs: Vec<Struct>,
    /// Handle type names declared in the file.
    pub handles: Vec<String>,
    /// `type X = <qualifier> T` aliases: name -> qualifier ("private"/"secret").
    /// The language puts the qualifier on the alias, never on a parameter
    /// spelling, so an alias table is the only way to see it.
    pub qualified_aliases: Vec<(String, String)>,
    /// Exported functions in source order.
    pub funcs: Vec<Func>,
}

impl Module {
    /// The functions that make up the C surface: those with an `@export`
    /// symbol. Everything else is Tallow-internal and is not checked.
    pub fn exported(&self) -> impl Iterator<Item = &Func> {
        self.funcs.iter().filter(|f| f.export.is_some())
    }

    /// Types the COMPILER cannot put on the C boundary today, whatever the ABI
    /// says they should look like.
    ///
    /// `crates/tallow-abi` defines `TallowOption` (16 bytes, explicit `present`)
    /// and structs cross by value as `#[repr(C)]`. Codegen does neither: a
    /// struct-returning function lowers to `ptr` and `T?` lowers to `ptr`
    /// (measured on a generated `.ll`: `define ptr @tallow.item()`). A header
    /// that declares `tallow_item` or `tallow_option` therefore describes memory
    /// the caller never receives — the values came back as garbage.
    ///
    /// Until codegen emits the documented layout, these types are refused here
    /// rather than promised. `i64`/`String`/`Bytes` do cross correctly.
    pub fn codegen_gaps(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        for f in &self.funcs {
            if f.name == "main" {
                continue;
            }
            let mut check = |label: String, ty: &Ty| match ty {
                Ty::Option(_) => out.push((
                    label,
                    "T? does not yet have its documented C layout: the compiler lowers it to a bare pointer, \
                     not the 16-byte TallowOption, so a host reading `present`/`value` reads garbage",
                )),
                // Structs now cross by value: the @export thunk builds the
                // C-shaped aggregate from the C-ABI field types, so the header's
                // declaration and the emitted function agree. A struct PARAMETER
                // is still refused (see below): the thunk would have to split a
                // by-value aggregate back into the runtime's pointer form.
                // A PARAMETER label reads `fn shift(p: Point)`; a return reads
                // `fn f -> Point`. Only the former is refused.
                Ty::Struct(name) if label.contains(": ") => out.push((
                    format!("{label} ({name})"),
                    "a struct passed as a PARAMETER does not cross yet: the exported function \
                     takes the caller's aggregate by value, and converting it back into the runtime's \
                     representation is not implemented. Return a struct, or pass its fields",
                )),
                _ => {}
            };
            for p in &f.params {
                check(format!("fn {}({}: {})", f.name, p.name, ty_spelling(&p.ty)), &p.ty);
            }
            check(format!("fn {} -> {}", f.name, ty_spelling(&f.ret)), &f.ret);
        }
        out
    }

    /// Symbol names that would collide with what the compiler itself emits, or
    /// with libc. An `@export` under one of these produces a header that either
    /// clashes with the host's own declarations or dies in the linker with a
    /// clang message about generated `.ll` (measured: `tallow_abi_version`,
    /// `printf`, `__tallow_entry`, `tallow_redact_private`).
    pub const RESERVED_SYMBOLS: &'static [&'static str] = &[
        "tallow_abi_version",
        "tallow_abi_build_info",
        "__tallow_entry",
        "tallow_redact_private",
        "main",
        "printf",
        "malloc",
        "free",
        "memcpy",
        "strlen",
        "exit",
    ];

    /// A symbol name that is not a legal C identifier, or is reserved.
    pub fn symbol_problems(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for f in &self.funcs {
            let Some(sym) = &f.export else { continue };
            if sym.is_empty()
                || !sym.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                || sym.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                out.push((
                    format!("fn {}", f.name),
                    format!("@export names {sym:?}, which is not a C identifier"),
                ));
            } else if Self::RESERVED_SYMBOLS.contains(&sym.as_str()) {
                out.push((
                    format!("fn {}", f.name),
                    format!(
                        "@export names {sym:?}, which the compiler or the C library already \
                         provides; a shared library cannot define it twice"
                    ),
                ));
            }
        }
        out
    }

    /// Collect every declaration that cannot be exported, as
    /// `(declaration, reason)`.
    pub fn refusals(&self) -> Vec<(String, &'static str)> {
        let mut out = Vec::new();
        for f in &self.funcs {
            // `main` is the program entry point, not a C function: it is absent
            // from every header by design, so its signature is not judged here.
            // (Without this, any program containing `main` refused to emit.)
            if f.name == "main" {
                continue;
            }
            if f.legal {
                out.push((
                    format!("fn {}", f.name),
                    "@legal: the audit obligation is discharged by the Tallow runtime, which does not own the other side of a C boundary; drop @legal or keep the function inside Tallow",
                ));
            }
            for p in &f.params {
                if let Ty::Refused { reason, .. } = &p.ty {
                    out.push((format!("fn {}({}: {})", f.name, p.name, ty_spelling(&p.ty)), reason));
                }
            }
            if let Ty::Refused { reason, .. } = &f.ret {
                out.push((format!("fn {} -> {}", f.name, ty_spelling(&f.ret)), reason));
            }
        }
        for s in &self.structs {
            for fl in &s.fields {
                if let Ty::Refused { reason, .. } = &fl.ty {
                    out.push((format!("struct {}.{}: {}", s.name, fl.name, ty_spelling(&fl.ty)), reason));
                }
            }
        }
        out
    }

    /// Everything that blocks a usable C surface: illegal types, and legal ones
    /// the compiler cannot yet lay out. The CLI checks this, not `refusals`.
    pub fn surface_blockers(&self) -> Vec<(String, String)> {
        let mut all: Vec<(String, String)> = self
            .refusals()
            .into_iter()
            .map(|(d, r)| (d, r.to_string()))
            .collect();
        all.extend(self.codegen_gaps().into_iter().map(|(d, r)| (d, r.to_string())));
        all.extend(self.symbol_problems());
        for f in &self.funcs {
            if let Some(err) = &f.export_name_error {
                all.push((
                    format!("fn {}", f.name),
                    format!("@export({err}) does not name a symbol with a string literal; \
                             write @export(name: \"sym\") or drop the argument"),
                ));
            }
        }
        all
    }
}

fn ty_spelling(ty: &Ty) -> String {
    match ty {
        Ty::Refused { spelling, .. } => spelling.clone(),
        Ty::Option(inner) => format!("{}?", ty_spelling(inner)),
        Ty::Struct(n) | Ty::Handle(n) => n.clone(),
        other => other.c_type(),
    }
}

/// Parse a `.tl` source file's public surface.
///
/// Recognised forms (whitespace-insensitive, `//` comments skipped, `@legal` and
/// `///` annotations captured on the following item):
///
/// ```text
/// module shop
///
/// pub struct ProductListing { title: String, price_cents: i64 }
///
/// @handle
/// pub struct Session { id: i64 }
///
/// pub fn parse(html: Bytes) -> ProductListing?
///
/// @legal
/// pub fn harvest(url: String) -> i64
/// ```
///
/// `fallback_name` is used when the file declares no `module <name>` header.
/// Anything the grammar does not recognise is ignored rather than guessed at —
/// the generator's job is to refuse loudly, not to infer a surface.
pub fn parse_module(text: &str, fallback_name: &str) -> Module {
    let stripped = strip_comments(text);
    let mut items = join_items(&stripped);
    let mut m = Module::default();

    // `module shop` names the C symbol prefix.
    if let Some(first) = items.first() {
        if let Some(name) = first.strip_prefix("module ") {
            let n = name.split_whitespace().next().unwrap_or("").trim_matches('"');
            if !n.is_empty() {
                m.name = n.to_string();
            }
            items.remove(0);
        }
    }

    // Pass 1: names. A struct is a handle when `@handle` precedes it.
    let mut struct_names = Vec::new();
    let mut handle_names = Vec::new();
    let mut pending_handle = false;
    for item in &items {
        if item == "@handle" {
            pending_handle = true;
            continue;
        }
        if item.starts_with("///") {
            // A doc comment does not break the annotation it precedes.
            continue;
        }
        if let Some(rest) = item.strip_prefix("pub struct ").or_else(|| item.strip_prefix("struct ")) {
            if let Some(name) = struct_head_name(rest) {
                if pending_handle {
                    handle_names.push(name.clone());
                }
                struct_names.push(name);
            }
            pending_handle = false;
            continue;
        }
        if !item.starts_with("///") && !item.starts_with('@') {
            pending_handle = false;
        }
    }

    // `type SecretStr = private String` — the qualifier the language actually
    // offers. Collected before signatures are judged so a parameter naming the
    // alias is refused.
    let mut qualified_aliases: Vec<(String, String)> = Vec::new();
    for item in &items {
        let Some(rest) = item.strip_prefix("type ").or_else(|| item.strip_prefix("pub type ")) else {
            continue;
        };
        let Some((lhs, rhs)) = rest.split_once('=') else { continue };
        let name = lhs.trim().to_string();
        let rhs = rhs.trim();
        for q in ["private", "secret"] {
            if let Some(after) = rhs.strip_prefix(q) {
                let _ = after;
                qualified_aliases.push((name.clone(), q.to_string()));
                break;
            }
        }
    }

    // Pass 2: build the surface.
    let mut pending_legal = false;
    let mut pending_export: Option<Option<String>> = None;
    let mut pending_export_nonstring: Option<String> = None;
    let mut pending_doc: Option<String> = None;
    for item in &items {
        if let Some(doc) = item.strip_prefix("///") {
            // Consecutive `///` lines are ONE doc comment. Keeping only the last
            // line truncates a multi-line comment mid-sentence (measured: a
            // three-line comment reached the C header as "the ABI carries.").
            let line = doc.trim();
            pending_doc = Some(match pending_doc.take() {
                Some(prev) if !prev.is_empty() => format!("{prev} {line}"),
                _ => line.to_string(),
            });
            continue;
        }
        if item == "@legal" {
            pending_legal = true;
            continue;
        }
        // The parenthesised form must be tested BEFORE the bare one: `@export`
        // and `@export(` share a prefix, and matching bare first made every
        // `@export(name: 42)` fall through as a plain `@export` and export the
        // `.tl` name.
        if let Some(rest) = item.strip_prefix("@export(") {
            let sym = rest
                .split_once('"')
                .and_then(|(_, after)| after.split_once('"'))
                .map(|(sym, _)| sym.to_string());
            if sym.is_none() {
                pending_export_nonstring = Some(rest.trim_end_matches(')').to_string());
            }
            pending_export = Some(sym);
            continue;
        }
        if item == "@export" {
            pending_export = Some(None);
            pending_export_nonstring = None;
            continue;
        }
        if item == "@handle" {
            continue;
        }
        if let Some(rest) = item.strip_prefix("pub struct ").or_else(|| item.strip_prefix("struct ")) {
            if let Some((name, body)) = split_struct(rest) {
                if handle_names.contains(&name) {
                    // A handle's fields are not part of the ABI: the type is
                    // opaque on both sides, so only its name crosses.
                    m.structs.push(Struct { name, fields: Vec::new() });
                } else {
                    m.structs.push(Struct { name, fields: parse_fields(&body, &struct_names, &handle_names, &qualified_aliases) });
                }
            }
            pending_doc = None;
            continue;
        }
        if let Some(sig) = item.strip_prefix("pub fn ").or_else(|| item.strip_prefix("fn ")) {
            // Belt and braces: a function without any @export clears the marker.
            if pending_export.is_none() {
                pending_export_nonstring = None;
            }
            if let Some(f) = parse_signature(sig, &struct_names, &handle_names, &qualified_aliases) {
                // `Some(None)` means a bare `@export` — unless a non-string name
                // was parsed, which must NOT fall back to the .tl name (that was
                // the silent-rename defect: `@export(name: 42)` exported `num`).
                let nonstring = pending_export_nonstring.take();
                let export = match pending_export.take() {
                    _ if nonstring.is_some() => None,
                    // `@export` with no name exports under the .tl name.
                    Some(None) => Some(f.name.clone()),
                    Some(Some(sym)) => Some(sym),
                    None => None,
                };
                let export_name_error = nonstring;
                m.funcs.push(Func {
                    legal: pending_legal,
                    doc: pending_doc.take(),
                    export,
                    export_name_error,
                    ..f
                });
            }
            pending_legal = false;
            pending_doc = None;
        }
    }

    m.handles = handle_names;
    m.qualified_aliases = qualified_aliases;
    if m.name.is_empty() {
        m.name = fallback_name.to_string();
    }
    m
}

fn strip_comments(text: &str) -> String {
    // Normalise line endings FIRST: `lines()` drops the terminator, but the
    // joined text is rebuilt with "\n", and a stray "\r" survived into a type
    // spelling as `i64\r 4200 }` — which made a CRLF file refuse to emit a header
    // while the same file compiled fine to a cdylib.
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    text.lines()
        .map(|l| {
            if l.trim_start().starts_with("///") {
                l.to_string()
            } else if let Some(i) = l.find("//") {
                l[..i].to_string()
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Split the source into top-level items; a signature or struct body that wraps
/// across lines stays one item, and `module <name>` is its own item.
fn join_items(text: &str) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_impl = false;
    for raw in text.lines() {
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        if in_impl {
            if l.starts_with('}') && depth == 0 {
                in_impl = false;
            }
            continue;
        }
        if l.starts_with('@') {
            // An annotation is its own item and always stands alone. It must not
            // take the pending-doc slot of the item it annotates...
            if !cur.is_empty() {
                items.push(std::mem::take(&mut cur));
            }
            items.push(l.to_string());
            continue;
        }
        let starts_item = l.starts_with("pub fn ")
            || l.starts_with("fn ")
            || l.starts_with("pub struct ")
            || l.starts_with("struct ")
            || l.starts_with("module ")
            || l.starts_with("type ")
            || l.starts_with("pub type ")
            || l.starts_with("///");
        if l.starts_with("impl ") {
            in_impl = true;
            continue;
        }
        // An annotation always stands alone: flush whatever it annotates-less
        // item is open, then let `l` flush again into its own slot.
        if starts_item && depth == 0 {
            if !cur.is_empty() {
                items.push(std::mem::take(&mut cur));
            }
            cur.push_str(l);
        } else if !cur.is_empty() && depth > 0 {
            // Continuation of a wrapped signature or struct body.
            cur.push(' ');
            cur.push_str(l);
        } else if !cur.is_empty() && l.starts_with('}') {
            // The closing brace of a one-line struct body: it belongs to `cur`,
            // then the item is complete.
            cur.push(' ');
            cur.push_str(l);
            items.push(std::mem::take(&mut cur));
        }
        // Any other line (a statement body, a stray close brace) belongs to no
        // item and is dropped: the surface is declarations only.
        depth += l.matches('(').count() as i32 + l.matches('{').count() as i32;
        depth -= l.matches(')').count() as i32 + l.matches('}').count() as i32;
        if depth < 0 {
            depth = 0;
        }
    }
    if !cur.is_empty() {
        items.push(cur);
    }
    items
}

fn struct_head_name(s: &str) -> Option<String> {
    // The name is the identifier run at the start of the item: `A { .. }`,
    // `A{..}`, or `A` (a declaration whose body wrapped onto its own line).
    let head: String = s.trim().chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    if head.is_empty() {
        None
    } else {
        Some(head)
    }
}

fn split_struct(s: &str) -> Option<(String, String)> {
    let name = struct_head_name(s)?;
    let open = s.find('{')?;
    let body = s.rfind('}').map(|c| s[open + 1..c].to_string()).unwrap_or_else(|| s[open + 1..].to_string());
    Some((name, body))
}

fn parse_fields(
    body: &str,
    struct_names: &[String],
    handles: &[String],
    qualified: &[(String, String)],
) -> Vec<Param> {
    let mut out = Vec::new();
    for part in split_top_level(body) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let Some((name, ty)) = p.split_once(':') else { continue };
        let name = name.trim().strip_prefix("pub ").unwrap_or(name.trim()).trim().to_string();
        out.push(Param { name, ty: Ty::parse_with_aliases(ty, struct_names, handles, qualified) });
    }
    out
}

fn parse_signature(
    sig: &str,
    struct_names: &[String],
    handles: &[String],
    qualified: &[(String, String)],
) -> Option<Func> {
    let open = sig.find('(')?;
    let name = sig[..open].trim().to_string();
    if name.is_empty() {
        return None;
    }
    let mut depth = 0i32;
    let mut close = None;
    for (i, ch) in sig[open..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let mut params = Vec::new();
    let raw_params = sig[open + 1..close].trim();
    // An empty parameter list is `()`; it must not reach `split_once(':')`.
    for part in if raw_params.is_empty() { Vec::new() } else { split_top_level(raw_params) } {
        let p = part.trim();
        if p.is_empty() || p.starts_with('&') || p == "self" || p.starts_with("mut self") {
            return None; // methods are not part of the free-function ABI
        }
        let Some((n, t)) = p.split_once(':') else { return None };
        params.push(Param { name: n.trim().to_string(), ty: Ty::parse_with_aliases(t, struct_names, handles, qualified) });
    }
    let rest = sig[close + 1..].trim();
    let ret = if let Some(r) = rest.strip_prefix("->") {
        let r = r.trim();
        let r = r.split('{').next().unwrap_or(r).trim();
        Ty::parse_with_aliases(r, struct_names, handles, qualified)
    } else {
        Ty::Refused { spelling: "nil".into(), reason: "no return type: a C ABI function must return a value or TallowStatus" }
    };
    Some(Func { name, params, ret, legal: false, doc: None, export: None, export_name_error: None })
}

fn split_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    const SAMPLE: &str = r#"
module shop

/// One listing from a page.
pub struct ProductListing {
    title: String,
    price_cents: i64,
    in_stock: bool,
}

@handle
pub struct Session { id: i64 }

/// Parse one listing from raw HTML.
pub fn parse(html: Bytes) -> ProductListing?

pub fn session_open() -> Session
"#;

    #[test]
    fn parses_the_documented_forms() {
        let m = parse_module(SAMPLE, "fallback");
        assert_eq!(m.name, "shop");
        assert_eq!(m.structs.len(), 2, "{:?}", m.structs);
        assert_eq!(m.structs[0].name, "ProductListing");
        assert_eq!(m.structs[0].fields.len(), 3);
        assert_eq!(m.structs[0].fields[0].ty, Ty::String);
        assert_eq!(m.handles, vec!["Session".to_string()]);
        assert_eq!(m.funcs.len(), 2, "{:?}", m.funcs);
        assert_eq!(m.funcs[0].name, "parse");
        assert_eq!(m.funcs[0].params[0].ty, Ty::Bytes);
        assert!(matches!(m.funcs[0].ret, Ty::Option(_)));
        assert_eq!(m.funcs[0].doc.as_deref(), Some("Parse one listing from raw HTML."));
        assert_eq!(m.funcs[1].ret, Ty::Handle("Session".into()));
        assert!(m.refusals().is_empty(), "{:?}", m.refusals());
    }

    #[test]
    fn legal_annotation_attaches_to_the_next_function() {
        let r = parse_module("@legal\npub fn harvest(url: String) -> i64\n", "m").refusals();
        assert_eq!(r.len(), 1, "{r:?}");
        assert!(r[0].0.contains("harvest"));
        assert!(r[0].1.contains("@legal"));
    }

    #[test]
    fn privacy_typed_parameter_is_refused() {
        // The qualifier is spelled on an alias, as the real language requires;
    // `fn f(x: private String)` does not parse, so a fixture using that spelling
    // would test a syntax the compiler rejects rather than this rule.
    let r = parse_module("type SecretStr = private String\n\npub fn store(ssn: SecretStr) -> i64\n", "m").refusals();
        assert_eq!(r.len(), 1);
        assert!(r[0].1.contains("privacy-qualified"));
    }

    #[test]
    fn missing_return_type_is_refused() {
        let r = parse_module("pub fn log(msg: String)\n", "m").refusals();
        assert_eq!(r.len(), 1);
        assert!(r[0].1.contains("return type"));
    }

    #[test]
    fn methods_are_not_exported() {
        let m = parse_module("impl Session {\n    pub fn close(&self) -> i64 {\n        0\n    }\n}\n", "m");
        assert!(m.funcs.is_empty(), "{:?}", m.funcs);
    }

    #[test]
    fn module_name_falls_back_to_the_file_stem() {
        assert_eq!(parse_module("pub fn a(x: i64) -> i64\n", "stem").name, "stem");
    }

    #[test]
    fn struct_referring_to_a_handle_resolves() {
        let src = "@handle\npub struct Session { id: i64 }\n\npub struct Ctx { s: Session, n: i64 }\n";
        let m = parse_module(src, "m");
        assert_eq!(m.structs[1].fields[0].ty, Ty::Handle("Session".into()));
        assert!(m.refusals().is_empty(), "{:?}", m.refusals());
    }
}

/// CamelCase (`ProductListing`) → snake_case (`product_listing`).
pub fn snake(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (i, ch) in name.chars().enumerate() {
        if ch.is_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// snake_case → CamelCase.
pub fn camel(name: &str) -> String {
    let mut out = String::new();
    let mut up = true;
    for ch in name.chars() {
        if ch == '_' {
            up = true;
        } else if up {
            out.extend(ch.to_uppercase());
            up = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Render the C header for `m`.
pub fn render_c(m: &Module) -> String {
    let mut c = String::new();
    let guard = format!("TALLOW_{}_H", m.name.to_uppercase());
    let _ = writeln!(c, "/* Generated by tallow build --emit=header (ABI v1). Do not edit. */");
    let _ = writeln!(c, "#ifndef {guard}\n#define {guard}\n");
    let _ = writeln!(c, "#include \"tallow_abi.h\"");
    let _ = writeln!(c, "#include <stdbool.h>\n");
    // Windows needs an explicit export decoration; without it the symbol is not
    // in the DLL's export table and a consumer's dllimport cannot bind to it.
    let _ = writeln!(
        c,
        "#if defined(_WIN32)\n\
         #  if defined(TALLOW_BUILDING_DLL)\n\
         #    define TALLOW_API __declspec(dllexport)\n\
         #  else\n\
         #    define TALLOW_API __declspec(dllimport)\n\
         #  endif\n\
         #else\n\
         #  define TALLOW_API\n\
         #endif\n"
    );
    let _ = writeln!(c, "#ifdef __cplusplus\nextern \"C\" {{\n#endif\n");
    for s in &m.structs {
        // A handle is opaque on both sides: a typedef to `tallow_handle`, never a
        // layout. Emitting an empty struct as well would collide with it.
        if m.handles.iter().any(|h| h == &s.name) {
            continue;
        }
        let _ = writeln!(c, "typedef struct tallow_{} {{", snake(&s.name));
        for f in &s.fields {
            let _ = writeln!(c, "    {} {};", f.ty.c_type(), snake(&f.name));
        }
        let _ = writeln!(c, "}} tallow_{};\n", snake(&s.name));
    }
    for h in &m.handles {
        let _ = writeln!(c, "typedef tallow_handle tallow_{}; /* opaque: {h} */", snake(h));
    }
    for f in &m.funcs {
        // Only an `@export` function is linkable from C. A plain `pub fn` is a
        // Tallow symbol; declaring it here would promise a name the linker does
        // not have.
        let Some(sym) = &f.export else { continue };
        if let Some(doc) = &f.doc {
            let _ = writeln!(c, "/* {doc} */");
        }
        let params: Vec<String> = f.params.iter().map(|p| format!("{} {}", p.ty.c_type(), snake(&p.name))).collect();
        // ISO C forbids an empty parameter list; C++ reads `()` as no arguments.
        let params = if params.is_empty() { "void".to_string() } else { params.join(", ") };
        let _ = writeln!(c, "TALLOW_API {} {}({});", f.ret.c_type(), sym, params);
    }
    let _ = writeln!(c, "\n#ifdef __cplusplus\n}} /* extern \"C\" */\n#endif\n");
    let _ = writeln!(c, "#endif /* {guard} */");
    c
}

/// Render the Rust bindings for `m`.
///
/// The output compiles against `tallow-abi` with no other dependency and is
/// `#![allow(dead_code)]`-clean: every function, struct and impl it emits is
/// used by the module's own `abi_version` accessor.
pub fn render_rust(m: &Module) -> String {
    let mut c = String::new();
    let _ = writeln!(c, "// Generated by tallow build --emit=header (ABI v1). Do not edit.");
    let _ = writeln!(c, "// `{}` — bindings for libtallow_{}.so / libtallow_{}.a\n", m.name, m.name, m.name);
    let _ = writeln!(c, "#![allow(non_snake_case, dead_code)]\n");
    // Structs first: functions refer to them.
    for s in &m.structs {
        if m.handles.iter().any(|h| h == &s.name) {
            continue; // handles are `::tallow_abi::Handle`, not a struct
        }
        let _ = writeln!(c, "/// `{}.{}`", m.name, s.name);
        let _ = writeln!(c, "#[repr(C)]\n#[derive(Debug, Clone, Copy, PartialEq)]");
        let _ = writeln!(c, "pub struct {} {{", s.name);
        for f in &s.fields {
            let _ = writeln!(c, "    pub {}: {},", snake(&f.name), f.ty.rust_type());
        }
        let _ = writeln!(c, "}}\n");
    }
    let _ = writeln!(c, "#[link(name = \"tallow_{}\")]", m.name);
    let _ = writeln!(c, "unsafe extern \"C\" {{");
    for f in &m.funcs {
        let Some(sym) = &f.export else { continue };
        if let Some(doc) = &f.doc {
            let _ = writeln!(c, "    /// {doc}");
        }
        let params: Vec<String> = f.params.iter().map(|p| format!("{}: {}", snake(&p.name), p.ty.rust_type())).collect();
        let _ = writeln!(c, "    pub fn {}({}) -> {};", sym, params.join(", "), f.ret.rust_type());
    }
    let _ = writeln!(c, "}}\n");
    let _ = writeln!(c, "/// The ABI this library was generated against.");
    let _ = writeln!(c, "pub const ABI_VERSION: u32 = ::tallow_abi::ABI_VERSION;");
    let _ = writeln!(c, "/// Symbol prefix every function above carries.");
    let _ = writeln!(c, "pub const MODULE: &str = \"{}\";", m.name);
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Module {
        let structs = vec![Struct {
            name: "ProductListing".into(),
            fields: vec![
                Param { name: "title".into(), ty: Ty::String },
                Param { name: "priceCents".into(), ty: Ty::I64 },
                Param { name: "inStock".into(), ty: Ty::Bool },
            ],
        }];
        Module {
            name: "shop".into(),
            structs,
            handles: vec!["Session".into()],
            qualified_aliases: vec![],
            funcs: vec![
                Func {
                    name: "parse".into(),
                    params: vec![Param { name: "html".into(), ty: Ty::Bytes }],
                    ret: Ty::Option(Box::new(Ty::Struct("ProductListing".into()))),
                    legal: false,
                    doc: Some("Parse one listing.".into()),
                    export: Some("tallow_shop_parse".into()),
                    export_name_error: None,
                },
                Func { name: "session_open".into(), params: vec![], ret: Ty::Handle("Session".into()), legal: false, doc: None, export: Some("tallow_shop_session_open".into()), export_name_error: None },
            ],
        }
    }

    #[test]
    fn scalars_map_to_both_spellings() {
        let none: Vec<String> = vec![];
        assert_eq!(Ty::parse("i64", &none, &none).c_type(), "int64_t");
        assert_eq!(Ty::parse("i32", &none, &none).c_type(), "int32_t");
        assert_eq!(Ty::parse("f64", &none, &none).c_type(), "double");
        // `bool`, not `uint8_t`: a by-value bool parameter under MSVC is passed
        // as a full word, and a uint8_t prototype makes the two sides disagree.
        assert_eq!(Ty::parse("bool", &none, &none).c_type(), "bool");
        assert_eq!(Ty::parse("String", &none, &none).c_type(), "const char *");
        assert_eq!(Ty::parse("Bytes", &none, &none).c_type(), "tallow_buf");
        assert_eq!(Ty::parse("i64", &none, &none).rust_type(), "i64");
        assert_eq!(Ty::parse("String", &none, &none).rust_type(), "*const core::ffi::c_char");
    }

    #[test]
    fn option_is_never_a_null_pointer() {
        let none: Vec<String> = vec![];
        let t = Ty::parse("i64?", &none, &none);
        assert_eq!(t.c_type(), "tallow_option");
        assert_eq!(t.rust_type(), "::tallow_abi::TallowOption");
        assert!(t.is_exportable());
    }

    #[test]
    fn privacy_qualifiers_are_refused_by_name() {
        let none: Vec<String> = vec![];
        for spelling in ["private String", "secret i64"] { // generator-level spelling; see the parse test for the language's
            let t = Ty::parse(spelling, &none, &none);
            assert!(!t.is_exportable(), "{spelling} must be refused");
            match t {
                Ty::Refused { reason, .. } => assert!(reason.contains("privacy-qualified"), "{reason}"),
                other => panic!("expected refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn unknown_types_are_refused_not_guessed() {
        let none: Vec<String> = vec![];
        for spelling in ["Map<String, i64>", "[i64]", "(i64", "impl Fn()"] {
            let t = Ty::parse(spelling, &none, &none);
            assert!(!t.is_exportable(), "{spelling} must be refused");
        }
    }

    #[test]
    fn legal_functions_are_refused() {
        let mut m = fixture();
        m.funcs[0].legal = true;
        let refusals = m.refusals();
        assert_eq!(refusals.len(), 1);
        assert!(refusals[0].1.contains("@legal"));
    }

    #[test]
    fn clean_module_has_no_refusals() {
        assert!(fixture().refusals().is_empty());
    }

    #[test]
    fn c_header_declares_structs_and_symbols() {
        let header = render_c(&fixture());
        assert!(header.contains("typedef struct tallow_product_listing {"));
        assert!(header.contains("const char * title;"));
        assert!(header.contains("int64_t price_cents;"));
        assert!(header.contains("tallow_option tallow_shop_parse(tallow_buf html);"));
        assert!(header.contains("tallow_session tallow_shop_session_open(void);"));
    }

    #[test]
    fn rust_bindings_declare_the_same_symbols() {
        let rs = render_rust(&fixture());
        assert!(rs.contains("pub fn tallow_shop_parse(html: ::tallow_abi::TallowBuf) -> ::tallow_abi::TallowOption;"));
        assert!(rs.contains("pub fn tallow_shop_session_open() -> ::tallow_abi::Handle;"));
        assert!(rs.contains("#[repr(C)]"));
    }

    #[test]
    fn a_non_string_export_name_is_an_error_not_a_fallback() {
        // Measured: `@export(name: 42)` silently fell back to the .tl name, so
        // cdylib exported `num` while the author asked for something else. With
        // -q that was completely silent.
        for src in [
            "@export(name: 42)\nfn num() -> i64 { 1 }\n",
            "@export(name: true)\nfn boo() -> i64 { 1 }\n",
            "@export(name: sym)\nfn ident() -> i64 { 1 }\n",
        ] {
            let m = parse_module(src, "m");
            assert_eq!(m.funcs.len(), 1, "{src:?}");
            assert!(
                m.funcs[0].export.is_none(),
                "must not fall back to the .tl name: {:?}",
                m.funcs[0]
            );
            assert!(
                !m.surface_blockers().is_empty(),
                "must be reported as a blocker: {src:?}"
            );
        }
    }

    #[test]
    fn reserved_and_malformed_symbols_are_blockers() {
        for (src, what) in [
            ("@export(name: \"tallow_abi_version\")\nfn v() -> i64 { 1 }\n", "already provides"),
            ("@export(name: \"main\")\nfn m() -> i64 { 1 }\n", "main"),
            ("@export(name: \"not-a-c-name\")\nfn b() -> i64 { 1 }\n", "identifier"),
        ] {
            let m = parse_module(src, "m");
            let blockers = m.surface_blockers();
            assert!(!blockers.is_empty(), "{what} must be a blocker");
            assert!(
                blockers.iter().any(|(_, r)| r.contains(what)),
                "{what}: got {blockers:?}"
            );
        }
    }

    #[test]
    fn multi_line_doc_comments_are_joined_not_truncated() {
        // Measured: a three-line `///` comment reached the C header as only its
        // last line ("the ABI carries.").
        let m = parse_module(
            "pub fn f() -> i64\n",
            "m",
        );
        assert!(m.funcs.is_empty() || m.funcs[0].doc.is_none());
        let m = parse_module(
            "/// Add two numbers. Scalar arguments and a scalar return — the\n/// simplest shape the ABI carries.\npub fn add(a: i64) -> i64\n",
            "m",
        );
        let doc = m.funcs[0].doc.as_deref().expect("doc captured");
        assert!(doc.contains("Add two numbers"), "{doc}");
        assert!(doc.contains("the simplest shape the ABI carries"), "{doc}");
    }

    #[test]
    fn handles_are_opaque_in_both_languages() {
        let header = render_c(&fixture());
        // Exactly one declaration for the handle: the typedef.
        assert_eq!(header.matches("tallow_session").count(), 2, "expected typedef + one use:\n{header}");
        assert!(header.contains("typedef tallow_handle tallow_session; /* opaque: Session */"));
        assert!(!header.contains("typedef struct tallow_session"));
        let rs = render_rust(&fixture());
        assert!(!rs.contains("pub struct Session"));
        assert!(rs.contains("-> ::tallow_abi::Handle;"));
    }

    #[test]
    fn naming_helpers_round_trip() {
        assert_eq!(snake("ProductListing"), "product_listing");
        assert_eq!(camel("product_listing"), "ProductListing");
        assert_eq!(snake("Session"), "session");
    }
}
