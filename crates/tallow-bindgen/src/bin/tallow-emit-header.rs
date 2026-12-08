//! `tallow-emit-header` — the CLI front half of `tallow build --emit=header`.
//!
//! Reads a `.tl` source file, applies [`tallow_bindgen`]'s exportability rules,
//! and writes the `.rs` and `.h` bindings beside the given output stem.
//!
//! Exit codes: `0` written; `2` at least one declaration refused (nothing
//! written); `1` usage or I/O error.

use std::path::PathBuf;
use std::process::ExitCode;

fn usage(program: &str) -> String {
    format!(
        "usage: {program} <source.tl> --out-dir <dir>\n\
         \n\
         Writes <module>.rs and <module>.h for every exportable `pub` declaration.\n\
         Refuses privacy-qualified, @legal and non-ABI types by name (exit 2)."
    )
}

fn main() -> ExitCode {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "tallow-emit-header".into());
    let mut source: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("{}", usage(&program));
                return ExitCode::SUCCESS;
            }
            "--out-dir" => match args.next() {
                Some(d) => out_dir = Some(PathBuf::from(d)),
                None => {
                    eprintln!("{program}: --out-dir needs a value\n{}", usage(&program));
                    return ExitCode::from(1);
                }
            },
            other if other.starts_with('-') => {
                eprintln!("{program}: unknown flag {other}\n{}", usage(&program));
                return ExitCode::from(1);
            }
            other => {
                if source.replace(PathBuf::from(other)).is_some() {
                    eprintln!("{program}: more than one source file\n{}", usage(&program));
                    return ExitCode::from(1);
                }
            }
        }
    }
    let (Some(source), Some(out_dir)) = (source, out_dir) else {
        eprintln!("{program}: source and --out-dir are both required\n{}", usage(&program));
        return ExitCode::from(1);
    };
    let text = match std::fs::read_to_string(&source) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{program}: cannot read {}: {e}", source.display());
            return ExitCode::from(1);
        }
    };
    let module = tallow_bindgen::parse_module(
        &text,
        source.file_stem().and_then(|s| s.to_str()).unwrap_or("module"),
    );
    let refusals = module.refusals();
    if !refusals.is_empty() {
        for (decl, reason) in &refusals {
            eprintln!("refused  {decl}\n         {reason}");
        }
        eprintln!(
            "{program}: {} declaration(s) refused; no bindings written. \
             Narrow the signature to the ABI type set or keep the declaration inside Tallow.",
            refusals.len()
        );
        return ExitCode::from(2);
    }
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("{program}: cannot create {}: {e}", out_dir.display());
        return ExitCode::from(1);
    }
    let rs_path = out_dir.join(format!("{}.rs", module.name));
    let h_path = out_dir.join(format!("{}.h", module.name));
    for (path, body) in [(&rs_path, tallow_bindgen::render_rust(&module)), (&h_path, tallow_bindgen::render_c(&module))] {
        if let Err(e) = std::fs::write(path, body) {
            eprintln!("{program}: cannot write {}: {e}", path.display());
            return ExitCode::from(1);
        }
    }
    println!("header: {} and {}", rs_path.display(), h_path.display());
    ExitCode::SUCCESS
}
