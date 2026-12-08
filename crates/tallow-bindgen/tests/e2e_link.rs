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

/// Scalar/string only ON PURPOSE: a struct return is a documented codegen gap
/// (`Module::codegen_gaps`) - the compiler returns a pointer, not the
/// `#[repr(C)]` fields. An e2e test using a struct here passed while shipping a
/// broken layout, which is exactly the failure a link test must not allow.
const SAMPLE: &str = r#"
module shop

@export(name: "tallow_shop_greet")
pub fn greet(name: String) -> String

@export(name: "tallow_shop_double")
pub fn double(n: i64) -> i64
"#;

fn out_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/abi-e2e");
    std::fs::create_dir_all(&dir).expect("create abi-e2e dir");
    dir
}

#[test]
fn emitted_bindings_link_against_a_real_cdylib() {
    // What this test does NOT cover, and why: struct-by-value and `T?` are
    // documented codegen gaps (`Module::codegen_gaps`) - the compiler lowers
    // both to a bare pointer, so a header declaring the #[repr(C)] struct or the
    // 16-byte TallowOption would describe memory the caller never receives. The
    // earlier version of this test used a struct return and passed while the
    // shipped ABI was wrong. Scalars and `String` DO cross correctly, so they are
    // what a link test can honestly assert today.
    let module = tallow_bindgen::parse_module(SAMPLE, "shop");
    assert!(module.refusals().is_empty(), "{:?}", module.refusals());
    assert!(module.codegen_gaps().is_empty(), "{:?}", module.codegen_gaps());
    let dir = out_dir();

    std::fs::write(dir.join("shop.h"), tallow_bindgen::render_c(&module)).unwrap();
    std::fs::write(dir.join("shop.rs"), tallow_bindgen::render_rust(&module)).unwrap();

    // A C implementation of exactly what the header promises.
    let c_path = dir.join("shop_impl.c");
    std::fs::write(
        &c_path,
        r#"
#include "shop.h"
#include <string.h>

static char greet_buf[256];

const char *tallow_shop_greet(const char *name) {
    size_t n = name ? strlen(name) : 0;
    if (n >= sizeof greet_buf) { n = sizeof greet_buf - 1; }
    strcpy(greet_buf, "hello, ");
    memcpy(greet_buf + 7, name, n);
    greet_buf[7 + n] = 0;
    return greet_buf;
}

int64_t tallow_shop_double(int64_t n) { return n * 2; }
"#,
    )
    .unwrap();

    let abi_inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tallow-abi/include/tallow");
    let lib_path = dir.join("libtallow_shop.so");
    let status = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-Wall", "-Werror"])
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

    // `Path::to_str` is not NUL-terminated; copy before handing it to dlopen.
    let lib_c = std::ffi::CString::new(lib_path.to_str().unwrap()).unwrap();
    let lib = unsafe { dlopen(lib_c.as_ptr(), RTLD_NOW) };
    assert!(!lib.is_null(), "cannot dlopen {}", lib_path.display());

    type DoubleFn = unsafe extern "C" fn(i64) -> i64;
    type GreetFn = unsafe extern "C" fn(*const core::ffi::c_char) -> *const core::ffi::c_char;

    let d = unsafe { dlsym(lib, c"tallow_shop_double".as_ptr()) };
    assert!(!d.is_null(), "tallow_shop_double absent");
    let double: DoubleFn = unsafe { std::mem::transmute(d) };
    assert_eq!(unsafe { double(21) }, 42, "i64 round-trip wrong");

    let g = unsafe { dlsym(lib, c"tallow_shop_greet".as_ptr()) };
    assert!(!g.is_null(), "tallow_shop_greet absent");
    let greet: GreetFn = unsafe { std::mem::transmute(g) };
    let name = std::ffi::CString::new("world").unwrap();
    let got = unsafe { greet(name.as_ptr()) };
    assert!(!got.is_null());
    assert_eq!(unsafe { std::ffi::CStr::from_ptr(got) }.to_str().unwrap(), "hello, world");

    // The header must name both symbols, with the C types the ABI table gives them.
    let header = std::fs::read_to_string(dir.join("shop.h")).unwrap();
    assert!(header.contains("int64_t tallow_shop_double(int64_t n);"), "{header}");
    assert!(header.contains("const char * tallow_shop_greet(const char * name);"), "{header}");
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
    const COMPILER_OWNED: &[&str] = &[
        "tallow_redact_private", // privacy enforcement, injected by codegen
        "tallow_abi_version",    // the ABI identity every cdylib carries
    ];
    let mut c_names: Vec<&String> = exports
        .iter()
        .filter(|e| !e.contains('.') && !e.starts_with('_'))
        .filter(|e| !COMPILER_OWNED.contains(&e.as_str()))
        .collect();
    c_names.sort();
    assert_eq!(c_names, vec!["add", "tallow_shop_answer"], "unexpected C-callable exports: {c_names:?}");
}

/// The eleven-case acceptance list from the independent audit, reduced to the
/// shapes the compiler now claims to support. Each case is a real C caller
/// compiled with -Wall -Werror against the GENERATED header: a layout error
/// comes back as a wrong number, never as a green test.
///
/// Three conventions were discovered by running this, and each is pinned by a
/// case below:
///  * the C-ABI field types are the HEADER's (`uint8_t`, `const char *`), not the
///    internal value model's (`i1`, `ptr`);
///  * an aggregate larger than two eightbytes returns through an sret pointer,
///    one that fits returns in registers — the thunk decides from the size;
///  * struct PARAMETERS are still refused, because converting a by-value
///    aggregate back into the runtime's pointer form is not implemented.
#[test]
fn abi_struct_shapes_survive_a_real_c_caller() {
    let tallow = match std::env::var("TALLOW_BIN") {
        Ok(t) => t,
        Err(_) => {
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
            let p = formats_find(&[root.join("target/debug/tallow")]);
            if p.is_empty() {
                eprintln!("skipped: no tallow binary (set TALLOW_BIN)");
                return;
            }
            p
        }
    };
    let abi_inc = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tallow-abi/include/tallow");
    let base = out_dir().join("shapes");
    let _ = std::fs::remove_dir_all(&base);

    struct Case {
        name: &'static str,
        tl: &'static str,
        c: &'static str,
        module: &'static str,
    }
    let cases = [
        Case {
            name: "mixed {i64,bool,f64} > 16 bytes -> sret",
            module: "mixed",
            tl: "module mixed\npub struct Mixed { id: i64, flag: bool, score: f64 }\n\
                 @export(name: \"get_mixed\")\nfn mk() -> Mixed { Mixed { id: 7, flag: true, score: 2.5 } }\n\
                 fn main(){print(1)}\n",
            c: "#include <stdio.h>\n#include \"tallow_abi.h\"\n#include \"mixed.h\"\n\
                int main(void){ tallow_mixed x = get_mixed();\n\
                  printf(\"%.0f %.0f %.1f\\n\", (double)x.id, (double)x.flag, x.score);\n\
                  return (x.id==7 && x.flag==1 && x.score==2.5)?0:1; }\n",
        },
        Case {
            name: "16-byte {String,i64} -> registers",
            module: "person",
            tl: "module person\npub struct Person { name: String, age: i64 }\n\
                 @export(name: \"get_person\")\nfn mk() -> Person { Person { name: \"ada\", age: 36 } }\n\
                 fn main(){print(1)}\n",
            c: "#include <stdio.h>\n#include <string.h>\n#include \"tallow_abi.h\"\n#include \"person.h\"\n\
                int main(void){ tallow_person p = get_person();\n\
                  printf(\"%s %ld\\n\", p.name, p.age);\n\
                  return (p.age==36 && strcmp(p.name,\"ada\")==0)?0:1; }\n",
        },
        Case {
            name: "8-byte one-field struct",
            module: "single",
            tl: "module single\npub struct Single { only: i64 }\n\
                 @export(name: \"get_single\")\nfn mk() -> Single { Single { only: 99 } }\n\
                 fn main(){print(1)}\n",
            c: "#include <stdio.h>\n#include \"tallow_abi.h\"\n#include \"single.h\"\n\
                int main(void){ tallow_single x = get_single();\n\
                  printf(\"%ld\\n\", x.only); return x.only==99?0:1; }\n",
        },
    ];

    let mut failures = Vec::new();
    for case in &cases {
        let dir = base.join(case.module);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join(format!("{}.tl", case.module));
        std::fs::write(&src, case.tl).unwrap();
        for kind in ["header", "cdylib"] {
            let o = std::process::Command::new(&tallow)
                .args(["build", src.to_str().unwrap()])
                .arg(format!("--emit={kind}"))
                .arg("--out-dir")
                .arg(&dir)
                .output()
                .expect("run tallow");
            if !o.status.success() {
                failures.push(format!("{}: --emit={kind}: {}", case.name, String::from_utf8_lossy(&o.stderr)));
            }
        }
        let host = dir.join("host.c");
        std::fs::write(&host, case.c).unwrap();
        let exe = dir.join("host");
        let cc = std::process::Command::new("cc")
            .args(["-Wall", "-Werror"])
            .arg(&host)
            .arg("-o")
            .arg(&exe)
            .arg("-L")
            .arg(&dir)
            .arg(format!("-ltallow_{}", case.module))
            .arg("-I")
            .arg(&abi_inc)
            .arg("-I")
            .arg(&dir)
            .output()
            .expect("cc");
        if !cc.status.success() {
            failures.push(format!("{}: cc: {}", case.name, String::from_utf8_lossy(&cc.stderr)));
            continue;
        }
        let run = std::process::Command::new(&exe)
            .env("LD_LIBRARY_PATH", &dir)
            .output()
            .expect("run");
        if !run.status.success() {
            failures.push(format!(
                "{}: host exit {:?} ({} {})",
                case.name,
                run.status.code(),
                String::from_utf8_lossy(&run.stdout).trim(),
                String::from_utf8_lossy(&run.stderr).trim()
            ));
        }
    }
    assert!(failures.is_empty(), "struct ABI cases failed:\n{}", failures.join("\n"));
}

/// A struct used as a PARAMETER is still refused, and says why. Leaving it
/// un-refused was the crash: the thunk declared `ptr` where the header spells a
/// by-value struct, so it dereferenced the aggregate as a pointer (SIGSEGV).
#[test]
fn a_struct_parameter_is_refused_by_name() {
    let m = tallow_bindgen::parse_module(
        "pub struct Point { x: i64, y: i64 }\n\n@export(name: \"shift\")\nfn shift(p: Point) -> i64 { p.x }\n",
        "m",
    );
    let blockers = m.surface_blockers();
    assert!(!blockers.is_empty(), "struct parameter must be refused");
    assert!(
        blockers.iter().any(|(_, r)| r.contains("PARAMETER")),
        "reason must name the parameter case: {blockers:?}"
    );
}

/// First existing path from a candidate list, or "" when none exists.
fn formats_find(cands: &[PathBuf]) -> String {
    cands
        .iter()
        .find(|p| p.exists())
        .map(|p| p.display().to_string())
        .unwrap_or_default()
}

/// The generated header must be usable on Windows: an explicit export
/// decoration (without it the symbol never reaches the DLL export table, and a
/// consumer's dllimport cannot bind), and C99 `bool` rather than `uint8_t` for a
/// bool field or return — under MSVC a by-value bool is passed as a full word,
/// so a `uint8_t` prototype makes the two sides disagree about width.
#[test]
fn the_header_carries_the_windows_export_contract() {
    let m = tallow_bindgen::parse_module(
        "module win\n\npub struct Flag { on: bool, n: i64 }\n\n\
         @export(name: \"win_get\")\nfn get() -> Flag { Flag { on: true, n: 1 } }\n\n\
         @export(name: \"win_neg\")\nfn neg(x: i64) -> bool { x < 0 }\n",
        "win",
    );
    assert!(m.surface_blockers().is_empty(), "{:?}", m.surface_blockers());
    let h = tallow_bindgen::render_c(&m);

    // The decoration exists and is guarded so a consumer sees dllimport.
    assert!(h.contains("TALLOW_API"), "no export decoration:\n{h}");
    assert!(h.contains("__declspec(dllexport)"), "no dllexport branch");
    assert!(h.contains("__declspec(dllimport)"), "no dllimport branch");
    assert!(h.contains("TALLOW_BUILDING_DLL"), "no build-side guard");

    // Every declaration is decorated.
    for decl in ["win_get", "win_neg"] {
        let line = h
            .lines()
            .find(|l| l.contains(decl) && l.trim_end().ends_with(';'))
            .unwrap_or_else(|| panic!("no declaration for {decl}"));
        assert!(line.starts_with("TALLOW_API "), "undecorated: {line}");
    }

    // bool, not uint8_t, in both positions, and stdbool.h is included.
    assert!(h.contains("#include <stdbool.h>"), "no stdbool.h:\n{h}");
    assert!(h.contains("bool on;"), "bool field should be `bool`:\n{h}");
    assert!(h.contains("TALLOW_API bool win_neg("), "bool return should be `bool`");
    assert!(!h.contains("uint8_t"), "uint8_t must not appear for a bool anywhere:\n{h}");
}
