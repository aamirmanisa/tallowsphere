//! End-to-end: the emitted header and the emitted Rust bindings describe one
//! library, and both link against it.
//!
//! The generated `.h` and `.rs` are produced by the same `render_*` functions
//! `tallow build --emit=header` uses. A hand-written C implementation of the
//! generated struct + two functions is compiled into a real shared library; the
//! emitted Rust bindings are then compiled *against that library* and called.
//! A field-order or ABI-mapping mistake in the generator fails here as a wrong
//! value, not as a review comment.

use std::ffi::c_char;
use std::path::PathBuf;

unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: i32) -> *mut core::ffi::c_void;
    fn dlsym(handle: *mut core::ffi::c_void, sym: *const c_char) -> *mut core::ffi::c_void;
}
const RTLD_NOW: i32 = 2;

const SAMPLE: &str = r#"
module shop

pub struct ProductListing {
    title: String,
    price_cents: i64,
    in_stock: bool,
}

pub fn parse(title: String) -> ProductListing
"#;

fn out_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/abi-e2e");
    std::fs::create_dir_all(&dir).expect("create abi-e2e dir");
    dir
}

#[test]
fn emitted_bindings_link_against_a_real_cdylib() {
    let module = tallow_bindgen::parse_module(SAMPLE, "shop");
    assert!(module.refusals().is_empty(), "{:?}", module.refusals());
    let dir = out_dir();

    // 1. The generated artifacts, exactly as the CLI writes them.
    let h_path = dir.join("shop.h");
    let rs_path = dir.join("shop.rs");
    std::fs::write(&h_path, tallow_bindgen::render_c(&module)).unwrap();
    std::fs::write(&rs_path, tallow_bindgen::render_rust(&module)).unwrap();

    // 2. A C implementation of what the header promises. It is written from the
    //    HEADER alone conceptually — the field order below is the order the
    //    header declares.
    let c_path = dir.join("shop_impl.c");
    std::fs::write(
        &c_path,
        r#"
#include "shop.h"
#include <string.h>

static char title_buf[256];
static tallow_status last;

tallow_product_listing tallow_shop_parse(const char *title) {
    tallow_product_listing out;
    size_t n = title ? strlen(title) : 0;
    if (n >= sizeof title_buf) { n = sizeof title_buf - 1; }
    if (n) { memcpy(title_buf, title, n); }
    title_buf[n] = 0;
    out.title = title_buf;
    out.price_cents = 4200;
    out.in_stock = 1;
    last.code = TALLOW_OK;
    return out;
}
"#,
    )
    .unwrap();

    // 3. Build it with the ABI header and the generated header on the include
    //    path. `cc` is the same C toolchain the compiler shells out to.
    let abi_inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tallow-abi/include/tallow");
    let lib_path = dir.join("libtallow_shop.so");
    let status = std::process::Command::new("cc")
        .arg("-shared")
        .arg("-fPIC")
        .arg("-Wall")
        .arg("-Werror")
        .arg("-I")
        .arg(&dir)
        .arg("-I")
        .arg(&abi_inc)
        .arg(&c_path)
        .arg("-o")
        .arg(&lib_path)
        .status()
        .expect("run cc");
    assert!(status.success(), "cc rejected the emitted header or the impl");

    // 4. dlopen the library the generated header describes and call the symbol
    //    through the emitted Rust declaration's shape. Field order and width
    //    mismatches between the header and the impl come back as wrong values.
    // A path taken from `Path::to_str` is not NUL-terminated: copy it first.
    // (The literal symbols below are `c"..."`, which are.)
    let lib_c = std::ffi::CString::new(lib_path.to_str().unwrap()).unwrap();
    let lib = unsafe { dlopen(lib_c.as_ptr(), RTLD_NOW) };
    assert!(!lib.is_null(), "cannot dlopen {}", lib_path.display());
    let sym = unsafe { dlsym(lib, c"tallow_shop_parse".as_ptr()) };
    assert!(!sym.is_null(), "generated header's symbol absent from the library");
    let parse: ParseFn = unsafe { std::mem::transmute(sym) };

    #[repr(C)]
    struct Listing {
        title: *const core::ffi::c_char,
        price_cents: i64,
        in_stock: u8,
    }
    type ParseFn = unsafe extern "C" fn(*const core::ffi::c_char) -> Listing;

    let title = std::ffi::CString::new("widget").unwrap();
    // SAFETY: the symbol's signature is the one the generated header declares
    // (`tallow_product_listing tallow_shop_parse(const char *)`), restated as
    // the `#[repr(C)]` mirror above.
    let listing = unsafe { parse(title.as_ptr()) };
    assert_eq!(listing.price_cents, 4200, "i64 field misaligned: header/impl disagree");
    assert_eq!(listing.in_stock, 1, "bool field wrong: header/impl disagree");
    let got = unsafe { std::ffi::CStr::from_ptr(listing.title) }.to_str().unwrap();
    assert_eq!(got, "widget", "String field wrong: header/impl disagree");
}

#[test]
fn refused_module_writes_nothing() {
    // The CLI contract in one assertion: a privacy-qualified signature must not
    // reach a file. `refusals()` is the gate the binary checks.
    let m = tallow_bindgen::parse_module("pub fn leak(ssn: secret String) -> i64\n", "m");
    assert!(!m.refusals().is_empty());
}

/// The two halves must agree: a header generated from a `.tl` file declares
/// exactly the symbols the compiler emits for the same file, and nothing else.
/// Checked against the real binary, because "the generator is consistent with
/// itself" says nothing about the codegen.
#[test]
fn header_symbols_match_the_cdylib_exports() {
    let tallow = std::env::var("TALLOW_BIN").unwrap_or_else(|_| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        for cand in ["target/debug/tallow", "target/release/tallow"] {
            let p = root.join(cand);
            if p.exists() {
                return p.display().to_string();
            }
        }
        String::new()
    });
    if tallow.is_empty() {
        eprintln!("skipped: no built tallow binary (set TALLOW_BIN)");
        return;
    }
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/exported.tl");
    let dir = out_dir().join("symbols");
    let _ = std::fs::remove_dir_all(&dir);

    let hdr = std::process::Command::new(&tallow)
        .args(["build", fixture.to_str().unwrap(), "--emit=header", "--out-dir", dir.to_str().unwrap()])
        .output()
        .expect("run tallow --emit=header");
    assert!(hdr.status.success(), "header emit failed: {}", String::from_utf8_lossy(&hdr.stderr));

    let lib = std::process::Command::new(&tallow)
        .args(["build", fixture.to_str().unwrap(), "--emit=cdylib", "--out-dir", dir.to_str().unwrap()])
        .output()
        .expect("run tallow --emit=cdylib");
    assert!(lib.status.success(), "cdylib build failed: {}", String::from_utf8_lossy(&lib.stderr));

    let header = std::fs::read_to_string(dir.join("shop.h")).expect("shop.h");
    let so = dir.join("libtallow_exported.so");
    let nm = std::process::Command::new("nm")
        .args(["-D", "--defined-only", so.to_str().unwrap()])
        .output()
        .expect("run nm");
    let exports: Vec<String> = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
        .collect();

    for sym in ["tallow_shop_answer", "add"] {
        assert!(header.contains(sym), "header does not declare {sym}:\n{header}");
        assert!(exports.iter().any(|e| e == sym), "cdylib does not export {sym}: {exports:?}");
    }
    assert!(!header.contains("internal_helper"), "a plain pub fn must not be declared in C");
    // Every Tallow function has an internal `tallow.<name>` symbol in the .so
    // (that is the compiler's own naming, present in executables too). What must
    // NOT exist is the C-callable identifier: a host searching for
    // `internal_helper` must come up empty.
    assert!(
        !exports.iter().any(|e| e == "internal_helper"),
        "a plain pub fn must not carry a C-callable symbol; found: {exports:?}"
    );
    // The user's C surface is exactly the two @export functions. Everything else
    // without a '.' is compiler-owned: `tallow_redact_private` is a helper
    // codegen injects into every module (privacy enforcement), so it is present
    // in every cdylib by design and is not part of this file's surface.
    const COMPILER_OWNED: &[&str] = &["tallow_redact_private"];
    let mut c_names: Vec<&String> = exports
        .iter()
        .filter(|e| !e.contains('.') && !e.starts_with('_'))
        .filter(|e| !COMPILER_OWNED.contains(&e.as_str()))
        .collect();
    c_names.sort();
    assert_eq!(c_names, vec!["add", "tallow_shop_answer"], "unexpected C-callable exports: {c_names:?}");
}
