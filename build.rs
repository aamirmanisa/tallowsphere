//! Build script (N2, W4 · 2026-09-26): burn the source identity into the
//! binary. `tallow version` prints `GIT_HASH` / `BUILD_DATE` via `option_env!`,
//! so these two env vars give any binary a provable provenance:
//! commit SHA (+ explicit dirty flag) and the UTC build timestamp.
//!
//! Deliberately NOT watching .git/index: the dirty flag is computed at build
//! time (the moment the binary is produced), and watching staging state would
//! retrigger rebuilds on every `git add`.
use std::process::Command;

#[path = "src/engine_sources/source_set.rs"]
mod source_set;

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
    emit_engine_sources();
    guard_dalek_avx512_backend();
}

/// Refuse a nightly/dev rustc unless the dalek backend is pinned to serial.
///
/// curve25519-dalek 4.1.3 (RUSTSEC-2026-0620, still in the lockfile through
/// ed25519-dalek 2.2) compiles its AVX-512 IFMA backend only when its own
/// build script detects a nightly compiler; the backend is then picked at
/// runtime by cpuid. The pinned stable toolchain (rust-toolchain.toml) never
/// compiles it, so a nightly build is the one way to ship the affected path.
/// Fail the build instead of relying on everyone remembering that.
///
/// Escape hatches: RUSTFLAGS='--cfg curve25519_dalek_backend="serial"' (safe:
/// no SIMD backend at all), or TALLOW_ALLOW_NIGHTLY_DALEK=1 (explicit opt-in,
/// e.g. for a local experiment). Remove this guard once the workspace is on
/// curve25519-dalek >= 5.1.
fn guard_dalek_avx512_backend() {
    println!("cargo:rerun-if-env-changed=TALLOW_ALLOW_NIGHTLY_DALEK");
    if std::env::var("TALLOW_ALLOW_NIGHTLY_DALEK").as_deref() == Ok("1") {
        return;
    }
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let Some(vv) = run(&rustc, &["-vV"]) else {
        return;
    };
    if !rustc_is_unstable_channel(&vv) {
        return;
    }
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    if rustflags_pin_serial_dalek(&flags) {
        return;
    }
    panic!(
        "refusing to build tallow with a nightly/dev rustc: curve25519-dalek 4.1.3 \
         would compile its AVX-512 backend (RUSTSEC-2026-0620). Use the pinned stable \
         toolchain, or set RUSTFLAGS='--cfg curve25519_dalek_backend=\"serial\"', or \
         TALLOW_ALLOW_NIGHTLY_DALEK=1 to override."
    );
}

/// True when "rustc -vV" output names a nightly or dev compiler.
fn rustc_is_unstable_channel(vv: &str) -> bool {
    vv.lines()
        .find_map(|l| l.strip_prefix("release: "))
        .map(|r| r.contains("-nightly") || r.contains("-dev"))
        .unwrap_or(false)
}

/// True when the encoded rustflags (0x1f separated) set
/// curve25519_dalek_backend="serial".
fn rustflags_pin_serial_dalek(encoded: &str) -> bool {
    let flags: Vec<&str> = encoded.split('\x1f').collect();
    flags.iter().enumerate().any(|(i, f)| {
        let cfg = if *f == "--cfg" {
            flags.get(i + 1).copied().unwrap_or("")
        } else {
            f.strip_prefix("--cfg=").unwrap_or("")
        };
        cfg.replace(' ', "") == "curve25519_dalek_backend=\"serial\""
    })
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

/// Pack the Rust sources `tallow doctor` classifies into
/// `OUT_DIR/engine_sources.gz`, which `src/main.rs` includes.
///
/// The doctor used to open these files under `CARGO_MANIFEST_DIR` at run time,
/// so its reports worked only on the machine that built the binary (issue
/// #103). About 9 MB of source packs to about 2 MB. The archive has no
/// timestamp and the files are sorted, so the output bytes depend only on the
/// sources.
///
/// Everything watched here is already compiled into the library, so an edit
/// that reruns this script was going to rebuild the crate anyway.
fn emit_engine_sources() {
    use std::io::Write;
    use std::path::Path;

    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let dirs = source_set::DIRS.iter().map(|(dir, _)| *dir);
    for watched in source_set::FILES.iter().copied().chain(dirs) {
        println!("cargo:rerun-if-changed={watched}");
    }
    println!("cargo:rerun-if-changed=src/engine_sources/source_set.rs");

    let files = source_set::collect(Path::new(&manifest))
        .unwrap_or_else(|e| panic!("cannot read the engine sources for `tallow doctor`: {e}"));
    let dest = Path::new(&std::env::var("OUT_DIR").expect("OUT_DIR")).join("engine_sources.gz");
    let out = std::fs::File::create(&dest).expect("create engine_sources.gz");
    let mut gzip = flate2::write::GzEncoder::new(out, flate2::Compression::default());
    gzip.write_all(&source_set::pack(&files))
        .and_then(|()| gzip.finish())
        .expect("write engine_sources.gz");
}
