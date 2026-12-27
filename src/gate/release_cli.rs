//! Shared command dispatch for standalone and engine release gates.
use super::{release_body, test_summary};
/// `tallow gate release-body <vX.Y.Z> [--check] [--verified PATH]`
pub fn run_release_body(root: &std::path::Path, args: &[String]) -> i32 {
    let changelog = root.join("CHANGELOG.md");
    let req = match release_body::parse(args) {
        Ok(r) => r,
        Err(release_body::Outcome::Usage(msg)) => {
            eprintln!("{msg}");
            return 64;
        }
        Err(other) => return finish_release_body(other),
    };
    finish_release_body(release_body::run(&changelog, &req))
}

fn finish_release_body(outcome: release_body::Outcome) -> i32 {
    match outcome {
        release_body::Outcome::Ok(text) => {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
            0
        }
        release_body::Outcome::Rejected(msg) => {
            eprintln!("{msg}");
            1
        }
        release_body::Outcome::Usage(msg) => {
            eprintln!("{msg}");
            64
        }
    }
}

/// `tallow gate test-summary --lib L --conformance C --sha S [--cases-dir D]`
pub fn run_test_summary(root: &std::path::Path, args: &[String]) -> i32 {
    let mut lib: Option<&str> = None;
    let mut conformance: Option<&str> = None;
    let mut sha: Option<&str> = None;
    let mut cases_dir: Option<&str> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--lib" => lib = it.next().map(String::as_str),
            "--conformance" => conformance = it.next().map(String::as_str),
            "--sha" => sha = it.next().map(String::as_str),
            "--cases-dir" => cases_dir = it.next().map(String::as_str),
            other => {
                eprintln!("test_summary: unrecognized argument `{other}`");
                return 64;
            }
        }
    }
    let (Some(lib), Some(conformance), Some(sha)) = (lib, conformance, sha) else {
        eprintln!("usage: test_summary --lib PATH --conformance PATH --sha SHA [--cases-dir DIR]");
        return 64;
    };
    let cases = cases_dir.unwrap_or("conformance/cases");
    let cases_path = {
        let p = std::path::Path::new(cases);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    };
    match test_summary::run(
        std::path::Path::new(lib),
        std::path::Path::new(conformance),
        sha,
        &cases_path,
    ) {
        test_summary::Outcome::Ok(text) => {
            print!("{text}");
            0
        }
        test_summary::Outcome::Refused(msg) => {
            eprintln!("{msg}");
            1
        }
    }
}
