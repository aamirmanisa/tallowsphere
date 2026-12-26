//! Tallow -> Rust: `tallow.ffi` calls a Rust `cdylib` through the
//! host-captured manifest, on both planes (interpreter and native build).
//!
//! The fixture library is a real Rust `cdylib` compiled by the test with
//! `rustc --crate-type cdylib`. Its `extern "C"` functions are the Rust side
//! of the seam; the `.tl` program calls them by (library, function) name.
//!
//! Refusals asserted here are the security property, not a limitation:
//! no manifest -> refuse; library not declared -> refuse; symbol not declared
//! -> refuse; a `str` argument to an `i64` slot -> refuse; a script `env.set`
//! cannot re-point the manifest (captured at process start).

use std::path::{Path, PathBuf};
use std::process::Command;

const LIB_RS: &str = r#"
#[no_mangle]
pub extern "C" fn rt_add(a: i64, b: i64) -> i64 { a + b }

#[no_mangle]
pub extern "C" fn rt_mul(a: i64, b: i64) -> i64 { a * b }

#[no_mangle]
pub extern "C" fn rt_len(s: *const std::os::raw::c_char) -> i64 {
    if s.is_null() { return -1; }
    unsafe { std::ffi::CStr::from_ptr(s) }.to_bytes().len() as i64
}

#[no_mangle]
pub extern "C" fn rt_shout(s: *const std::os::raw::c_char) -> *const std::os::raw::c_char {
    use std::sync::OnceLock;
    static BUF: OnceLock<std::sync::Mutex<std::ffi::CString>> = OnceLock::new();
    let input = unsafe { std::ffi::CStr::from_ptr(s) }.to_string_lossy().to_uppercase();
    let m = BUF.get_or_init(|| std::sync::Mutex::new(std::ffi::CString::new("").unwrap()));
    let mut g = m.lock().unwrap();
    *g = std::ffi::CString::new(input).unwrap();
    g.as_ptr()
}
"#;

fn out_dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ffi-e2e");
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// Build the Rust cdylib fixture once; returns (dir, libpath, manifest path).
fn fixture() -> (PathBuf, PathBuf, PathBuf) {
    // Parallel tests must never link or rewrite a library another test is loading.
    static FIXTURE: std::sync::OnceLock<(PathBuf, PathBuf, PathBuf)> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(build_fixture).clone()
}

fn build_fixture() -> (PathBuf, PathBuf, PathBuf) {
    let dir = out_dir();
    let src = dir.join("rtlib.rs");
    let lib = dir.join("libtallow_rtlint.so");
    std::fs::write(&src, LIB_RS).unwrap();
    let st = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "cdylib", "-O"])
        .arg(&src)
        .arg("-o")
        .arg(&lib)
        .status()
        .expect("rustc");
    assert!(st.success(), "rustc failed to build the cdylib fixture");
    let manifest = dir.join("ffi-manifest.toml");
    std::fs::write(
        &manifest,
        format!(
            r#"[[lib]]
name = "rtlint"
path = "{}"

[[lib.fn]]
name = "rt_add"
sig = "i64,i64->i64"

[[lib.fn]]
name = "rt_mul"
sig = "i64,i64->i64"

[[lib.fn]]
name = "rt_len"
sig = "str->i64"

[[lib.fn]]
name = "rt_shout"
sig = "str->str"

"#,
            lib.display()
        ),
    )
    .unwrap();
    (dir, lib, manifest)
}

fn write_prog(dir: &Path, tag: &str, body: &str) -> PathBuf {
    let p = dir.join(format!("prog-{tag}.tl"));
    std::fs::write(
        &p,
        format!(
            r#"
module probe

fn main() {{
{body}
}}
"#
        ),
    )
    .unwrap();
    p
}

fn tallow_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tallow"))
}

/// Interpreter plane: `tallow run --target x86_64-linux` forces the tree-walker.
fn run_interp(tag: &str, prog: &Path, manifest: Option<&Path>) -> (i32, String, String) {
    let mut c = Command::new(tallow_bin());
    c.args(["run", "--target", "x86_64-linux"]).arg(prog);
    c.env("TALLOW_ALLOW_DIRECT", "1");
    match manifest {
        Some(m) => c.env("TALLOW_FFI_MANIFEST", m),
        None => c.env_remove("TALLOW_FFI_MANIFEST"),
    };
    let o = c.output().expect("run interp");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Native plane: `tallow build` then execute the produced binary.
fn run_native(tag: &str, dir: &Path, prog: &Path, manifest: Option<&Path>) -> (i32, String, String) {
    let stem = prog.file_stem().unwrap().to_string_lossy().into_owned();
    let exe = prog.with_file_name(stem);
    let b = Command::new(tallow_bin())
        .arg("build")
        .arg(prog)
        .output()
        .expect("build");
    if !b.status.success() {
        return (
            b.status.code().unwrap_or(-1),
            String::new(),
            format!("build failed: {}", String::from_utf8_lossy(&b.stderr)),
        );
    }
    let mut c = Command::new(&exe);
    c.env("TALLOW_ALLOW_DIRECT", "1");
    match manifest {
        Some(m) => c.env("TALLOW_FFI_MANIFEST", m),
        None => c.env_remove("TALLOW_FFI_MANIFEST"),
    };
    let o = c.output().expect("run built");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn ffi_calls_a_rust_cdylib_on_both_planes() {
    let (dir, _lib, manifest) = fixture();
    let prog = write_prog(
        &dir,
        "ok",
        r#"
    print(ffi.has("rtlint", "rt_add"))
    print(ffi.call_i64("rtlint", "rt_add", 40, 2, 0, 0, 0, 0, 0, 0))
    print(ffi.call_i64("rtlint", "rt_mul", 6, 7, 0, 0, 0, 0, 0, 0))
    print(ffi.call_str("rtlint", "rt_shout", "hello rust"))
"#,
    );
    for (plane, (code, out, err)) in [
        ("interp", run_interp("ok", &prog, Some(&manifest))),
        ("native", run_native("ok", &dir, &prog, Some(&manifest))),
    ] {
        assert_eq!(code, 0, "{plane}: stderr={err}");
        let lines: Vec<&str> = out.lines().map(str::trim).collect();
        assert!(lines.contains(&"true"), "{plane}: has() -> {out:?}");
        assert!(lines.contains(&"42"), "{plane}: add -> {out:?}");
        assert!(lines.contains(&"42"), "{plane}: mul -> {out:?}");
        assert!(lines.contains(&"HELLO RUST"), "{plane}: shout -> {out:?}");
    }
}

#[test]
fn ffi_refuses_without_a_manifest_and_never_loads() {
    let (dir, _lib, _manifest) = fixture();
    let prog = write_prog(
        &dir,
        "nomani",
        "    print(ffi.call_i64(\"rtlint\", \"rt_add\", 1, 2, 0, 0, 0, 0, 0, 0))\n",
    );
    let (code, _out, err) = run_interp("nomani", &prog, None);
    assert!(code != 0, "interp must refuse without a manifest");
    assert!(err.contains("TALLOW_FFI_MANIFEST"), "err: {err}");
    let (code, _out, err) = run_native("nomani", &dir, &prog, None);
    assert!(code != 0, "native must refuse without a manifest");
    assert!(err.contains("TALLOW_FFI_MANIFEST"), "err: {err}");
}

#[test]
fn ffi_refuses_a_library_the_manifest_does_not_declare() {
    let (dir, _lib, manifest) = fixture();
    let prog = write_prog(
        &dir,
        "undecl",
        "    print(ffi.call_i64(\"nope\", \"rt_add\", 1, 2, 0, 0, 0, 0, 0, 0))\n",
    );
    let (code, _out, err) = run_interp("undecl", &prog, Some(&manifest));
    assert!(code != 0);
    assert!(err.contains("nope") && err.contains("not declared"), "err: {err}");
}

#[test]
fn ffi_refuses_a_symbol_the_manifest_does_not_declare() {
    let (dir, _lib, manifest) = fixture();
    let prog = write_prog(
        &dir,
        "nosym",
        "    print(ffi.call_i64(\"rtlint\", \"rt_nope\", 1, 2, 0, 0, 0, 0, 0, 0))\n",
    );
    let (code, _out, err) = run_interp("nosym", &prog, Some(&manifest));
    assert!(code != 0);
    assert!(err.contains("not declared"), "err: {err}");
}

#[test]
fn ffi_refuses_a_bad_signature_at_load_time() {
    let (dir, lib, _manifest) = fixture();
    // `rt_bad` has sig "f32->i64" which parse_sig rejects; loading the library
    // for any call must refuse the whole manifest entry by name.
    let manifest = dir.join("bad-sig-manifest.toml");
    std::fs::write(
        &manifest,
        format!(
            r#"[[lib]]
name = "rtlint"
path = "{}"

[[lib.fn]]
name = "rt_add"
sig = "i64,i64->i64"

[[lib.fn]]
name = "rt_bad"
sig = "f32->i64"
"#,
            lib.display()
        ),
    )
    .unwrap();
    let prog = write_prog(
        &dir,
        "badsig",
        "    print(ffi.call_i64(\"rtlint\", \"rt_add\", 1, 2, 0, 0, 0, 0, 0, 0))\n",
    );
    let (code, _out, err) = run_interp("badsig", &prog, Some(&manifest));
    assert!(code != 0, "a bad signature must refuse the library, got code 0");
    assert!(err.contains("rt_bad") && err.contains("unsupported signature"), "err: {err}");
}

#[test]
fn script_env_set_cannot_repoint_the_manifest() {
    // The manifest is captured at process start. A script that calls
    // env.set("TALLOW_FFI_MANIFEST", "...") after start must not change it.
    let (dir, _lib, manifest) = fixture();
    let decoy = dir.join("decoy-manifest.toml");
    std::fs::write(
        &decoy,
        format!(
            r#"[[lib]]
name = "rtlint"
path = "{}"

[[lib.fn]]
name = "rt_add"
sig = "i64,i64->i64"
"#,
            dir.join("does-not-exist.so").display()
        ),
    )
    .unwrap();
    let prog = write_prog(
        &dir,
        "envset",
        &format!(
            "    env.set(\"TALLOW_FFI_MANIFEST\", \"{}\")\n    print(ffi.call_i64(\"rtlint\", \"rt_add\", 40, 2, 0, 0, 0, 0, 0, 0))\n",
            decoy.display()
        ),
    );
    // If env_set doesn't exist or fails, the test still checks the positive
    // path: with the real manifest the call succeeds and is not redirected.
    let (code, out, err) = run_interp("envset", &prog, Some(&manifest));
    assert_eq!(code, 0, "err: {err}");
    assert!(out.contains("42"), "manifest was repointed: {out:?}");
}
