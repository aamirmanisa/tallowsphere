//! With the `native` feature, compile `tallowx.tl` ahead of time and link it.
//!
//! The Tallow compiler writes LLVM IR and calls `clang`. This script asks it to
//! keep the IR, drops the C `main` it adds for standalone programs (this crate
//! has its own), and archives the object as `libtallowx_native.a`. The runtime
//! functions it calls come from the `tallow` crate this binary links anyway, so
//! one engine serves both planes.
//!
//! The compiler and the linked runtime must be the same engine: the IR calls
//! runtime functions by name with no check of their signatures.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tallowx.tl");
    println!("cargo:rerun-if-env-changed=TALLOW");
    if std::env::var_os("CARGO_FEATURE_NATIVE").is_some()
        && let Err(message) = build_native()
    {
        // Not a silent fallback: the caller asked for the native plane.
        eprintln!("tallow-copy: cannot build the native plane: {message}");
        std::process::exit(1);
    }
}

fn variable(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|error| format!("{name}: {error}"))
}

fn build_native() -> Result<(), String> {
    if variable("HOST")? != variable("TARGET")? {
        return Err("cross-compiling is not supported; build on the target".into());
    }
    if variable("CARGO_CFG_TARGET_OS")? == "windows" {
        // Compiled Tallow code hands UTF-8 paths to the C runtime, which reads
        // them in the system code page, and `rename` there refuses to replace a
        // file. The interpreter uses the wide-character API and has neither
        // problem, so a build that could mangle names is refused.
        return Err(
            "the native plane does not support Windows; build without the `native` feature".into(),
        );
    }
    let engine = std::env::var_os("TALLOW").map_or_else(|| PathBuf::from("tallow"), PathBuf::from);
    if engine.components().count() > 1 {
        println!("cargo:rerun-if-changed={}", engine.display());
    }
    check_engine(&engine)?;

    let work = PathBuf::from(variable("OUT_DIR")?).join("native");
    std::fs::create_dir_all(&work).map_err(|error| format!("{}: {error}", work.display()))?;
    let source = work.join("tallowx.tl");
    std::fs::copy("tallowx.tl", &source).map_err(|error| format!("tallowx.tl: {error}"))?;
    let ir = work.join("tallowx.ll");
    // A stale file from an earlier run must not stand in for a failed one.
    let _ = std::fs::remove_file(&ir);
    run(Command::new(&engine)
        .arg("build")
        .arg(&source)
        .arg("--release")
        .env("TALLOW_KEEP_IR", "1"))?;
    // The standalone executable is a by-product, and as large as the engine.
    let _ = std::fs::remove_file(
        work.join("tallowx")
            .with_extension(std::env::consts::EXE_EXTENSION),
    );

    let text =
        std::fs::read_to_string(&ir).map_err(|error| format!("{}: {error}", ir.display()))?;
    let library_ir = work.join("tallowx_native.ll");
    std::fs::write(&library_ir, without_c_main(&text)?)
        .map_err(|error| format!("{}: {error}", library_ir.display()))?;

    let object = work.join("tallowx_native.o");
    let clang = std::env::var_os("CLANG").unwrap_or_else(|| "clang".into());
    let mut compile = Command::new(clang);
    compile.args(["-c", "-O2", "-fPIC", "-Wno-override-module"]);
    if variable("CARGO_CFG_TARGET_ARCH")? == "x86_64" {
        compile.arg("-fcf-protection=full");
    }
    run(compile.arg(&library_ir).arg("-o").arg(&object))?;
    cc::Build::new()
        .object(&object)
        .cargo_metadata(false)
        .compile("tallowx_native");
    println!("cargo:rustc-link-search=native={}", variable("OUT_DIR")?);
    Ok(())
}

/// Refuse an engine of another version than the workspace's. Two builds of one
/// version can still differ, so say so when the commits do.
fn check_engine(engine: &Path) -> Result<(), String> {
    let output = Command::new(engine)
        .arg("--version")
        .output()
        .map_err(|error| format!("{} --version: {error} (set TALLOW)", engine.display()))?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let first = text.lines().next().unwrap_or_default();
    let manifest = std::fs::read_to_string("../../Cargo.toml")
        .map_err(|error| format!("workspace manifest: {error}"))?;
    let wanted = manifest
        .lines()
        .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
        .ok_or("no version in the workspace manifest")?;
    if !first
        .split_whitespace()
        .any(|word| word.trim_start_matches('v') == wanted)
    {
        return Err(format!(
            "{} is '{first}', but this workspace is {wanted}",
            engine.display()
        ));
    }
    let built = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("git: "));
    let head = Command::new("git")
        .args(["rev-parse", "--short=10", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned());
    if let (Some(built), Some(head)) = (built, head)
        && built != head
    {
        println!(
            "cargo:warning=the engine that compiles tallowx.tl was built from {built}, this tree is {head}; rebuild it if src/ changed in between"
        );
    }
    Ok(())
}

/// Remove the C `main` that the compiler adds around `__tallow_entry`.
fn without_c_main(ir: &str) -> Result<String, String> {
    const START: &str = "define i32 @main(";
    let start = ir
        .match_indices(START)
        .map(|(at, _)| at)
        .collect::<Vec<_>>();
    let [start] = start[..] else {
        return Err(format!(
            "expected one C main in the IR, found {}",
            start.len()
        ));
    };
    let length = ir[start..]
        .find("\n}\n")
        .ok_or("the C main in the IR has no end")?
        + 3;
    if !ir[start..start + length].contains("@__tallow_entry()") {
        return Err("the C main in the IR does not call __tallow_entry".into());
    }
    Ok(format!("{}{}", &ir[..start], &ir[start + length..]))
}

fn run(command: &mut Command) -> Result<(), String> {
    let output = command
        .output()
        .map_err(|error| format!("{}: {error}", command.get_program().to_string_lossy()))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{} failed ({})\n{}{}",
        command.get_program().to_string_lossy(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    ))
}
