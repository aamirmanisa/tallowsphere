//! Build script (N2, W4 · 2026-09-26): burn the source identity into the
//! binary. `tallow version` prints `GIT_HASH` / `BUILD_DATE` via `option_env!`,
//! so these two env vars give any binary a provable provenance:
//! commit SHA (+ explicit dirty flag) and the UTC build timestamp.
//!
//! Deliberately NOT watching .git/index: the dirty flag is computed at build
//! time (the moment the binary is produced), and watching staging state would
//! retrigger rebuilds on every `git add`.
use std::process::Command;

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn main() {
    let sha = run("git", &["rev-parse", "--short=10", "HEAD"]).unwrap_or_else(|| "unknown".into());
    // No git at all -> do not claim clean provenance.
    //
    // `--untracked-files=no`: untracked scratch (`artifacts/`, build output
    // buckets) is not a modification of the tree that was built, so counting it
    // made every binary from a working directory with one untracked folder
    // report "(dirty)" even at a clean commit — the stamp lying in the
    // direction that trains people to ignore it. Same convention as
    // `git describe --dirty`, which looks only at tracked content.
    let dirty = match run("git", &["status", "--porcelain", "--untracked-files=no"]) {
        Some(s) => !s.is_empty(),
        None => true,
    };
    let git = if dirty && sha != "unknown" {
        format!("{sha} (dirty)")
    } else {
        sha
    };
    let date = run("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"]).unwrap_or_else(|| "dev".into());

    println!("cargo:rustc-env=GIT_HASH={git}");
    println!("cargo:rustc-env=BUILD_DATE={date}");
    // Re-run when HEAD moves (checkout/branch switch) AND when the branch it points at moves (commit).
    // `.git/HEAD` alone is not enough and the earlier version of this file claimed otherwise: HEAD holds
    // a ref POINTER (`ref: refs/heads/v1`), which a commit does not modify — only the ref's own file
    // changes — so watching HEAD alone left the embedded SHA frozen at whatever commit was current when
    // the stamp was last written, which is the exact failure this stamp exists to prevent. `.git/refs` is
    // watched as a directory so any ref move retriggers.
    // Still deliberately NOT watching .git/index: the dirty flag is computed at build time (the moment
    // the binary is produced), and watching staging state would retrigger rebuilds on every `git add`.
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs");
    println!("cargo:rerun-if-changed=build.rs");
    check_rustflags_kept_target_features();
    emit_stdlib_declarations();
}

/// CPU-3: an exported `RUSTFLAGS` (even an empty one) makes cargo ignore every
/// `[target.*] rustflags` table in .cargo/config.toml — silently. On aarch64
/// that drops `+aes` / `--cfg aes_armv8`, and every AES site quietly takes the
/// bitsliced fallback (measured ~9x slower; docs/PGO.md). Fail the build
/// instead, naming the fix. `TALLOW_ALLOW_SOFTWARE_AES=1` is the explicit,
/// logged opt-out for a build that wants the baseline on purpose.
fn check_rustflags_kept_target_features() {
    println!("cargo:rerun-if-env-changed=RUSTFLAGS");
    println!("cargo:rerun-if-env-changed=TALLOW_ALLOW_SOFTWARE_AES");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if arch != "aarch64" || std::env::var_os("RUSTFLAGS").is_none() {
        return;
    }
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let has_aes = features.split(',').any(|f| f == "aes");
    let has_cfg = std::env::var_os("CARGO_CFG_AES_ARMV8").is_some();
    if has_aes && has_cfg {
        return;
    }
    if std::env::var("TALLOW_ALLOW_SOFTWARE_AES").as_deref() == Ok("1") {
        println!(
            "cargo:warning=RUSTFLAGS is set, so .cargo/config.toml's aarch64 rustflags were ignored; \
             building the software AES fallback because TALLOW_ALLOW_SOFTWARE_AES=1"
        );
        return;
    }
    panic!(
        "RUSTFLAGS is set, so cargo ignored the [target.aarch64-*] rustflags in \
         .cargo/config.toml and this build would silently use the software AES fallback \
         (missing:{}{}). Add them to RUSTFLAGS: \
         RUSTFLAGS=\"$RUSTFLAGS -C target-feature=+aes --cfg aes_armv8\", or unset RUSTFLAGS, \
         or set TALLOW_ALLOW_SOFTWARE_AES=1 to build the fallback on purpose.",
        if has_aes { "" } else { " -C target-feature=+aes" },
        if has_cfg { "" } else { " --cfg aes_armv8" }
    );
}

/// Embed every `stdlib/*.tl` source in the binary and emit the index that maps
/// a module stem to it.
///
/// Why the sources and not a parsed table: the declarations are Tallow, and the
/// only honest parser for Tallow is `crate::parser` — which a build script
/// cannot call (it compiles before the crate). A second, line-oriented parser
/// here would be a copy of the grammar that silently drifts from it (multi-line
/// `native fn` declarations are already common: `stdlib/session.tl:29`). So the
/// build script does the mechanical part only — list the files, `include_str!`
/// them — and `src/stdlib/signatures.rs` parses the declaration set once, with
/// the real parser, the first time a bridged call needs a signature.
///
/// Cost, stated: 92 files / 408 KB read by the build script, ~408 KB of `.tl`
/// text embedded in the binary, and one pass of lex+parse over that text per
/// `tallow build` that emits a bridged call (measured in
/// `src/stdlib/signatures.rs`'s own test). Reproducibility is unaffected: the
/// emitted file carries file *contents*, not a timestamp, and the list is
/// sorted so the output bytes do not depend on `readdir` order.
fn emit_stdlib_declarations() {
    use std::path::Path;

    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let stdlib = Path::new(&manifest).join("stdlib");
    println!("cargo:rerun-if-changed=stdlib");

    let mut entries: Vec<(String, String)> = Vec::new();
    if let Ok(read) = std::fs::read_dir(&stdlib) {
        for entry in read.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("tl") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let text = path.to_string_lossy().replace('\\', "/");
            entries.push((stem.to_string(), text));
        }
    }
    entries.sort();

    let mut out = String::from(
        "// Generated by build.rs from stdlib/*.tl — do not edit.\n\
         /// (file stem, file contents), sorted by stem.\n\
         pub(crate) static STDLIB_SOURCES: &[(&str, &str)] = &[\n",
    );
    for (stem, path) in &entries {
        out.push_str(&format!("    ({stem:?}, include_str!(r#\"{path}\"#)),\n"));
    }
    out.push_str("];\n");

    let dest =
        Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("stdlib_declarations.rs");
    std::fs::write(&dest, out).expect("write stdlib_declarations.rs");
}
