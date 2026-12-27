//! Repository gates: checks that a healthy tree must pass, ported out of Python
//! so they run through the same toolchain as everything else.
//!
//! Each gate exposes a pure `check(&root) -> Report` plus a CLI entry point that
//! prints the report in the shape the Python original printed, so the two can be
//! diffed while a port is being adopted and the CI step never has to change
//! format mid-flight.

mod bom_cli;
pub mod capability_registry;
pub mod census_page_methods;
pub mod census_surface;
pub mod crypto_inventory;
pub mod docs_examples;
pub mod ffi_symbols;
pub mod panic_policy;
pub mod release_body;
mod release_cli;
pub mod sbom;
pub mod test_summary;

use std::path::Path;
use std::process::ExitCode;

pub fn repo_root() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// `tallow gate ffi-symbols` — exit 0 when the FFI boundary is consistent.
pub fn run_ffi_symbols() -> ExitCode {
    let report = ffi_symbols::check(&repo_root());
    for line in report.problem_lines() {
        println!("{line}");
    }
    println!("{}", report.summary_line());
    if report.problems() == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Dispatch `tallow gate <verb>`; the exit code is the verdict.
pub fn run_cli(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("ffi-symbols") => {
            let code = run_ffi_symbols();
            if code == ExitCode::SUCCESS {
                0
            } else {
                1
            }
        }
        Some("capability-registry") => {
            let code = run_capability_registry();
            if code == ExitCode::SUCCESS {
                0
            } else {
                1
            }
        }
        Some("census-page-methods") => run_census_page_methods(),
        Some("census-surface") => run_census_surface(),
        Some("panic-policy") => run_panic_policy(),
        Some("sbom") => run_sbom(&args[1..]),
        Some("release-body") => run_release_body(&args[1..]),
        Some("test-summary") => run_test_summary(&args[1..]),
        Some("docs-examples") => run_docs_examples(&args[1..]),
        Some("crypto-inventory") => run_crypto_inventory(&args[1..]),
        Some(other) => {
            eprintln!(
                "unknown gate `{other}`: known gates are `ffi-symbols`, `capability-registry`, `census-page-methods`, `census-surface`, `panic-policy`, `sbom`, `release-body`, `test-summary`, `docs-examples`, `crypto-inventory`"
            );
            2
        }
        None => {
            eprintln!("usage: tallow gate <ffi-symbols|capability-registry>");
            2
        }
    }
}

/// `tallow gate capability-registry` — exit 0 when the registry matches the code.
pub fn run_capability_registry() -> ExitCode {
    let report = capability_registry::check(&repo_root());
    for line in report.problem_lines() {
        println!("{line}");
    }
    println!("{}", report.summary_line());
    if report.problems.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `tallow gate census-page-methods` — exit 0 when every Page method is on both
/// planes (or explicitly refused), 1 on a mismatch, 2 when the parse found
/// nothing.
pub fn run_census_page_methods() -> i32 {
    let report = census_page_methods::check(&repo_root());
    if report.parse_failed {
        println!(
            "FAIL: parsed 0 Page methods from stdlib/browser.tl — the parse broke, not the surface"
        );
        return 2;
    }
    for line in &report.lines {
        println!("{line}");
    }
    println!("{}", report.summary_line());
    if report.problems == 0 {
        0
    } else {
        1
    }
}

/// `tallow gate crypto-inventory [--write PATH | --check PATH | --selftest]`
///
/// Exit codes mirror the Python: 0 ok, 1 drift, 2 generator error.
pub fn run_crypto_inventory(args: &[String]) -> i32 {
    bom_cli::run_crypto_inventory(&repo_root(), args)
}

/// `tallow gate docs-examples [--bin PATH] [--only SUBSTRING]`
pub fn run_docs_examples(args: &[String]) -> i32 {
    let mut root = repo_root();
    let mut bin: Option<&str> = None;
    let mut only: Option<&str> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--bin" => match it.next() {
                Some(path) => bin = Some(path),
                None => {
                    eprintln!("docs_examples: --bin needs a path");
                    return 2;
                }
            },
            "--only" => match it.next() {
                Some(path) => only = Some(path),
                None => {
                    eprintln!("docs_examples: --only needs a path");
                    return 2;
                }
            },
            "--root" => match it.next() {
                Some(path) => root = path.into(),
                None => {
                    eprintln!("docs_examples: --root needs a path");
                    return 2;
                }
            },
            // Accepted for CI symmetry, as in the Python: failures always exit 1.
            "--check" => {}
            other => {
                eprintln!("docs_examples: unrecognized argument `{other}`");
                return 2;
            }
        }
    }
    if !root.is_dir() {
        eprintln!("docs_examples: root is not a directory: {}", root.display());
        return 1;
    }
    let Some(binary) = docs_examples::find_binary(bin, &root) else {
        eprintln!(
            "docs_examples: no repo tallow binary — build it (cargo build --bin tallow) or set \
             TALLOW_BIN; refusing to fall back to a `tallow` on PATH, which is a different build"
        );
        return 1;
    };
    let report = docs_examples::run(&root, &binary, only);
    for line in report.lines() {
        println!("{line}");
    }
    if report.failed == 0 {
        0
    } else {
        1
    }
}

pub fn run_release_body(args: &[String]) -> i32 {
    release_cli::run_release_body(&repo_root(), args)
}

pub fn run_test_summary(args: &[String]) -> i32 {
    release_cli::run_test_summary(&repo_root(), args)
}

/// `tallow gate sbom [--write PATH | --check PATH]` — regenerate the inventory,
/// print it, or compare it against a committed snapshot.
///
/// Exit codes mirror the Python: 0 ok, 1 drift, 2 generator/snapshot error.
pub fn run_sbom(args: &[String]) -> i32 {
    bom_cli::run_sbom(&repo_root(), args)
}

/// `tallow gate panic-policy` — exit 0 when `docs/PANIC-POLICY.md` matches the
/// tree, 1 on drift, 2 when the manifest could not be evaluated.
pub fn run_panic_policy() -> i32 {
    let report = panic_policy::check(&repo_root());
    for line in report.lines() {
        println!("{line}");
    }
    if report.unevaluable {
        2
    } else if report.drift {
        1
    } else {
        0
    }
}

/// `tallow gate census-surface` — exit 0 clean, 1 an unmentioned declaration,
/// 2 the scan is broken.
pub fn run_census_surface() -> i32 {
    let report = census_surface::check(&repo_root());
    if report.parse_failed {
        println!(
            "FAIL: parsed 0 empty-bodied declarations from {} impl blocks — the body rule does not match the manifest's current form",
            report.impl_blocks
        );
        return 2;
    }
    for line in &report.lines {
        println!("{line}");
    }
    println!("{}", report.summary_line());
    if report.unmentioned == 0 {
        0
    } else {
        1
    }
}
