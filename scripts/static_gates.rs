// Fast standalone static checks, using the same implementations as tallow gate.
// Run from the repository root. No engine build or third-party dependencies.
#![allow(dead_code)]
#[path = "../src/gate/capability_registry.rs"]
mod capability_registry;
#[path = "../src/gate/census_page_methods.rs"]
mod census_page_methods;
#[path = "../src/gate/census_surface.rs"]
mod census_surface;
#[path = "../src/gate/ffi_symbols.rs"]
mod ffi_symbols;
#[path = "../src/gate/panic_policy.rs"]
mod panic_policy;

use std::path::Path;
fn run(root: &Path, gate: &str) -> i32 {
    match gate {
        "ffi-symbols" => {
            let report = ffi_symbols::check(root);
            for line in report.problem_lines() {
                println!("{line}");
            }
            println!("{}", report.summary_line());
            i32::from(report.problems() != 0)
        }
        "capability-registry" => {
            let report = capability_registry::check(root);
            for line in report.problem_lines() {
                println!("{line}");
            }
            println!("{}", report.summary_line());
            i32::from(!report.problems.is_empty())
        }
        "census-page-methods" => {
            let report = census_page_methods::check(root);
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
            i32::from(report.problems != 0)
        }
        "census-surface" => {
            let report = census_surface::check(root);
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
            i32::from(report.unmentioned != 0)
        }
        "panic-policy" => {
            let report = panic_policy::check(root);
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
        _ => {
            eprintln!(
                "usage: static-gates <ffi-symbols|capability-registry|census-page-methods|census-surface|panic-policy>"
            );
            64
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(gate) = args.next() else {
        std::process::exit(run(Path::new("."), ""));
    };
    if args.next().is_some() {
        std::process::exit(run(Path::new("."), ""));
    }
    std::process::exit(run(Path::new("."), &gate));
}
