//! `tallow.ffi` — host-declared dynamic libraries callable from Tallow.
//!
//! This is the **Tallow -> Rust** seam: a Rust `cdylib` (or any C-ABI shared
//! library) is listed in a host-captured manifest, and a script calls the
//! declared symbols by `(library, function)` name.
//!
//! # Why a manifest and not an import syntax
//!
//! `docs/rust-tallow-interop.md` refuses a second runtime: a Tallow program's
//! runtime is the Rust runtime the compiler links. That objection is about
//! putting two allocators in one process; it is NOT about *calling* a foreign
//! shared library. The boundary here is the same C ABI the other direction
//! already uses (`crates/tallow-abi`): integers, pointers, NUL-terminated
//! strings. Nothing is loaded except what the host declared before the script
//! ran — a script can name a library, it cannot name a path.
//!
//! # Manifest
//!
//! `TALLOW_FFI_MANIFEST` names a TOML file of the form
//!
//! ```toml
//! [[lib]]
//! name = "mylib"
//! path = "/abs/path/libtallow_mylib.so"
//!
//! [[lib.fn]]
//! name = "add"
//! sig = "i64,i64->i64"     # comma-separated args, `->` return; i64 / str / void
//! ```
//!
//! The manifest path is captured **once at process start** by [`capture_manifest`],
//! before any script code runs (the same rule as `capture_hsm_env`: a
//! script-level `env.set` can never point the loader at a new file). Embedders
//! that do not call it fall back to a first-use capture, documented here and in
//! the module docs.
//!
//! # Signatures
//!
//! Only `i64`, `str` (`*const c_char` in, `*const c_char` out) and `void` are
//! accepted. A manifest entry with any other signature is refused by name at
//! load time, and a call whose argument count/types disagree with the manifest
//! is refused before any symbol is resolved. There is no `fn` passing, no
//! structs, no pointers the script can fabricate.

use std::collections::HashMap;
use std::ffi::c_void;
use std::os::raw::c_char;
use std::sync::{Mutex, OnceLock};

use crate::interp::Value;

/// The host-authoritative manifest path, captured before script execution.
static MANIFEST_ENV: Mutex<Option<Option<String>>> = Mutex::new(None);

/// Capture `TALLOW_FFI_MANIFEST` at process start. Idempotent: later calls
/// (and script `env.set`) cannot change the captured value.
pub fn capture_manifest() {
    let mut slot = match MANIFEST_ENV.lock() {
        Ok(g) => g,
        Err(_) => return, // poisoned: keep whatever was captured
    };
    if slot.is_none() {
        *slot = Some(std::env::var("TALLOW_FFI_MANIFEST").ok().filter(|s| !s.is_empty()));
    }
}

fn manifest_path() -> Option<String> {
    let mut slot = match MANIFEST_ENV.lock() {
        Ok(g) => g,
        Err(_) => return None,
    };
    if slot.is_none() {
        // First-use capture for embedders that never called `capture_manifest`.
        let val = std::env::var("TALLOW_FFI_MANIFEST").ok().filter(|s| !s.is_empty());
        if val.is_some() {
            tracing::warn!(
                "ffi: TALLOW_FFI_MANIFEST captured lazily on first use; \
                 embedders should call stdlib::ffi::capture_manifest() at startup \
                 before any script code runs"
            );
        }
        *slot = Some(val);
    }
    slot.as_ref().and_then(|o| o.clone())
}

/// One declared function.
#[derive(Debug, Clone)]
pub struct Decl {
    pub args: Vec<ArgTy>,
    pub ret: RetTy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgTy {
    I64,
    Str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetTy {
    I64,
    Str,
    Void,
}

/// A loaded library: its handle and the declared symbols.
struct Loaded {
    handle: *mut c_void,
    decls: HashMap<String, Decl>,
}

// The handle is an opaque pointer only ever passed to `dlsym` (a thread-safe
// libc call); the registry is serialised by the mutex around it.
unsafe impl Send for Loaded {}
unsafe impl Sync for Loaded {}

static LIBS: OnceLock<Mutex<HashMap<String, std::sync::Arc<Loaded>>>> = OnceLock::new();

fn libs() -> &'static Mutex<HashMap<String, std::sync::Arc<Loaded>>> {
    LIBS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(path: *const c_char, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, sym: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

#[cfg(unix)]
const RTLD_NOW: i32 = libc::RTLD_NOW;
#[cfg(unix)]
const RTLD_LOCAL: i32 = libc::RTLD_LOCAL;

fn parse_sig(sig: &str) -> Option<Decl> {
    let (args_part, ret_part) = sig.split_once("->")?;
    let mut args = Vec::new();
    for a in args_part.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        match a {
            "i64" => args.push(ArgTy::I64),
            "str" => args.push(ArgTy::Str),
            _ => return None,
        }
    }
    let ret = match ret_part.trim() {
        "i64" => RetTy::I64,
        "str" => RetTy::Str,
        "void" => RetTy::Void,
        _ => return None,
    };
    Some(Decl { args, ret })
}

/// Load (or return the cached) library named in the manifest.
///
/// Returns an error naming the missing name, never a partial load: a manifest
/// entry with a bad signature or a missing path refuses the whole library.
fn load(name: &str) -> Result<std::sync::Arc<Loaded>, String> {
    if let Some(l) = libs().lock().map_err(|_| "ffi: registry poisoned".to_string())?.get(name) {
        return Ok(l.clone());
    }
    let Some(path) = manifest_path() else {
        return Err(format!(
            "ffi: no manifest — set TALLOW_FFI_MANIFEST to a TOML file declaring library {name:?}"
        ));
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("ffi: manifest {path}: {e}"))?;
    // Minimal TOML subset: [[lib]] blocks with name/path and [[lib.fn]] with
    // name/sig. Parsed with `toml` when available, else the workspace parser.
    let doc: toml::Value = toml::from_str(&text).map_err(|e| format!("ffi: manifest {path}: {e}"))?;
    let entries = doc
        .get("lib")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("ffi: manifest {path}: no [[lib]] array"))?;
    let entry = entries
        .iter()
        .find(|e| e.get("name").and_then(|v| v.as_str()) == Some(name))
        .ok_or_else(|| format!("ffi: library {name:?} is not declared in {path}"))?;
    let lib_path = entry
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("ffi: library {name:?} has no path in {path}"))?;
    let mut decls = HashMap::new();
    for f in entry.get("fn").and_then(|v| v.as_array()).into_iter().flatten() {
        let fname = f.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let sig = f.get("sig").and_then(|v| v.as_str()).unwrap_or("");
        if fname.is_empty() || !fname.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("ffi: library {name:?}: bad function name {fname:?}"));
        }
        let decl = parse_sig(sig).ok_or_else(|| {
            format!(
                "ffi: library {name:?}: function {fname:?} has unsupported signature {sig:?} \
                 (args: i64|str, return: i64|str|void)"
            )
        })?;
        decls.insert(fname.to_string(), decl);
    }
    #[cfg(unix)]
    let handle = {
        let c_path = std::ffi::CString::new(lib_path)
            .map_err(|_| format!("ffi: library {name:?}: path contains a NUL"))?;
        let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            let e = unsafe {
                let p = dlerror();
                if p.is_null() {
                    "dlopen failed".to_string()
                } else {
                    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
                }
            };
            return Err(format!("ffi: dlopen {lib_path}: {e}"));
        }
        handle
    };
    #[cfg(not(unix))]
    let handle: *mut c_void = {
        let _ = lib_path;
        return Err(format!(
            "ffi: library {name:?}: dynamic loading (dlopen) is not supported on this platform"
        ));
    };
    let loaded = std::sync::Arc::new(Loaded { handle, decls });
    libs()
        .lock()
        .map_err(|_| "ffi: registry poisoned".to_string())?
        .insert(name.to_string(), loaded.clone());
    Ok(loaded)
}

/// `ffi.has(lib, name)` -> bool.
pub fn has(lib: &str, name: &str) -> bool {
    match load(lib) {
        Ok(l) => l.decls.contains_key(name),
        Err(_) => false,
    }
}

fn as_i64(v: &Value, name: &str) -> Result<i64, String> {
    match v {
        Value::Int(n) => i64::try_from(*n).map_err(|_| format!("ffi.{name}: integer out of i64 range")),
        Value::String(s) => s.trim().parse::<i64>().map_err(|_| format!("ffi.{name}: expected i64, got string {s:?}")),
        _ => Err(format!("ffi.{name}: expected i64")),
    }
}

fn as_str(v: &Value, name: &str) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        _ => Err(format!("ffi.{name}: expected str")),
    }
}

/// `ffi.cptr(lib, name, a0..aN) -> i64` — call a symbol that takes up to 8
/// arguments, each declared `i64` or `str` (a `*const c_char`), and returns
/// an `i64`. Mixed signatures are the common case for a Rust `cdylib`
/// (`hash(ptr, len) -> i64`, `count(ptr) -> i64`); the argument list is read
/// from the manifest, so the call site never guesses which is which.
///
/// # Fixed-arity ABI assumption
///
/// Regardless of the manifest's declared arity `N` (`0 <= N <= 8`), this
/// function transmutes the resolved symbol to the fixed-arity signature
/// `unsafe extern "C" fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64` and
/// passes zero in unused slots `N..8`. This assumes the target platform's
/// `extern "C"` calling convention tolerates extra integer-register/stack
/// arguments ignored by the callee (e.g. non-variadic SysV AMD64 / AAPCS64
/// where the caller cleans up stack slots), and that `*const c_char` has the
/// same register-passing representation as `i64`. It is **not** guaranteed
/// sound for variadic C functions, 32-bit targets where pointers and `i64`
/// differ in width, or calling conventions with callee-cleaned stacks (such as
/// `stdcall`).
pub fn call_i64(lib: &str, name: &str, args: &[Value]) -> Result<i64, String> {
    let loaded = load(lib)?;
    let decl = loaded
        .decls
        .get(name)
        .ok_or_else(|| format!("ffi: {lib}.{name} is not declared in the manifest"))?;
    if decl.ret != RetTy::I64 {
        return Err(format!("ffi: {lib}.{name} returns {:?}, not i64", decl.ret));
    }
    if decl.args.len() > 8 || args.len() != decl.args.len() {
        return Err(format!(
            "ffi: {lib}.{name} takes {} declared args, got {} (at most 8)",
            decl.args.len(),
            args.len()
        ));
    }
    // Prepare the arguments in declared order. Strings are held in `ptrs` for
    // the whole call so no pointer is freed before the callee reads it.
    let mut vals: Vec<i64> = Vec::with_capacity(args.len());
    let mut ptrs: Vec<std::ffi::CString> = Vec::with_capacity(args.len());
    for (i, (a, ty)) in args.iter().zip(decl.args.iter()).enumerate() {
        match ty {
            ArgTy::I64 => vals.push(as_i64(a, name).map_err(|_| format!("ffi: {lib}.{name} arg {i}: expected i64"))?),
            ArgTy::Str => {
                let s = as_str(a, name).map_err(|_| format!("ffi: {lib}.{name} arg {i}: expected str"))?;
                if s.as_bytes().contains(&0) {
                    return Err(format!("ffi: {lib}.{name} arg {i}: contains a NUL byte"));
                }
                let c = std::ffi::CString::new(s).map_err(|_| "ffi: bad string arg".to_string())?;
                vals.push(c.as_ptr() as i64);
                ptrs.push(c);
            }
        }
    }
    #[cfg(unix)]
    let p = {
        let sym = std::ffi::CString::new(name).map_err(|_| "ffi: bad symbol".to_string())?;
        let p = unsafe { dlsym(loaded.handle, sym.as_ptr()) };
        if p.is_null() {
            return Err(format!("ffi: symbol {name} not found in {lib}"));
        }
        p
    };
    #[cfg(not(unix))]
    let p: *mut c_void = {
        return Err(format!(
            "ffi: symbol {name} in {lib}: dynamic loading (dlsym) is not supported on this platform"
        ));
    };
    // Every arg is a register-width value: i64 in an integer register, the
    // string pointer in an integer register. Zero the unused slots so the
    // callee never sees a stale register.
    let f: unsafe extern "C" fn(
        i64, i64, i64, i64, i64, i64, i64, i64,
    ) -> i64 = unsafe { std::mem::transmute(p) };
    let mut r = [0i64; 8];
    r[..vals.len()].copy_from_slice(&vals);
    Ok(unsafe { f(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]) })
}

/// `ffi.call_str(lib, name, arg) -> str` — call a symbol declared
/// `str->str` and copy the returned C string into a Tallow `String`.
///
/// # Ownership and lifetime contract
///
/// The caller copies the bytes into a newly allocated Rust `String` and **does
/// not free** the returned pointer (there is no paired allocator/free symbol in
/// this ABI). Therefore, the foreign library must return either `NULL` (mapped
/// to an error) or a valid, NUL-terminated pointer backed by static storage, an
/// arena, or memory intentionally leaked/owned by the library that remains
/// readable and unmodified for at least the duration of the `CStr::from_ptr`
/// read. Returning a pointer to a stack local or a buffer freed before return
/// is undefined behaviour.
pub fn call_str(lib: &str, name: &str, arg: &Value) -> Result<String, String> {
    let loaded = load(lib)?;
    let decl = loaded
        .decls
        .get(name)
        .ok_or_else(|| format!("ffi: {lib}.{name} is not declared in the manifest"))?;
    if decl.ret != RetTy::Str || decl.args != [ArgTy::Str] {
        return Err(format!("ffi: {lib}.{name} is not declared str->str"));
    }
    let s = as_str(arg, name)?;
    if s.as_bytes().contains(&0) {
        return Err(format!("ffi: {lib}.{name}: argument contains a NUL byte"));
    }
    #[cfg(unix)]
    let p = {
        let sym = std::ffi::CString::new(name).map_err(|_| "ffi: bad symbol".to_string())?;
        let p = unsafe { dlsym(loaded.handle, sym.as_ptr()) };
        if p.is_null() {
            return Err(format!("ffi: symbol {name} not found in {lib}"));
        }
        p
    };
    #[cfg(not(unix))]
    let p: *mut c_void = {
        return Err(format!(
            "ffi: symbol {name} in {lib}: dynamic loading (dlsym) is not supported on this platform"
        ));
    };
    let f: unsafe extern "C" fn(*const c_char) -> *const c_char = unsafe { std::mem::transmute(p) };
    let c = std::ffi::CString::new(s).map_err(|_| "ffi: bad argument".to_string())?;
    let out = unsafe { f(c.as_ptr()) };
    if out.is_null() {
        return Err(format!("ffi: {lib}.{name} returned null"));
    }
    Ok(unsafe { std::ffi::CStr::from_ptr(out) }.to_string_lossy().into_owned())
}

/// Declared argument count of `lib.name`, or an error that names why the
/// library/function is not callable.
pub(crate) fn declare_arity(lib: &str, name: &str) -> Result<usize, String> {
    let loaded = load(lib)?;
    let decl = loaded
        .decls
        .get(name)
        .ok_or_else(|| format!("ffi: {lib}.{name} is not declared in the manifest"))?;
    Ok(decl.args.len())
}

/// Dispatch entry point, mirroring every other stdlib module.
pub fn dispatch(function: &str, args: Vec<Value>) -> Option<crate::stdlib::StdlibResult> {
    match function {
        "has" => {
            let (Some(Value::String(lib)), Some(Value::String(name))) = (args.first(), args.get(1)) else {
                return Some(Err("ffi.has: expected (lib: String, name: String)".into()));
            };
            Some(Ok(Value::Bool(has(lib, name))))
        }
        "call_i64" => {
            let (Some(Value::String(lib)), Some(Value::String(name))) = (args.first(), args.get(1)) else {
                return Some(Err("ffi.call_i64: expected (lib, name, a0..a7: i64)".into()));
            };
            // The `.tl` declaration fixes eight positional slots; the manifest
            // is the arity contract, so the declared number of leading slots is
            // what the callee receives (`call_i64(lib, name, 40, 2, 0, 0, 0, 0, 0, 0)`
            // calls a 2-arg symbol). A non-zero slot beyond the declared arity is
            // a caller error, not padding.
            let declared = match declare_arity(lib, name) {
                Ok(d) => d,
                Err(e) => return Some(Err(e)),
            };
            let supplied = &args[2..];
            if supplied.len() < declared {
                return Some(Err(format!(
                    "ffi: {lib}.{name} takes {declared} arg(s), got {}", supplied.len()
                )));
            }
            for (i, extra) in supplied.iter().enumerate().skip(declared) {
                if !matches!(extra, Value::Int(0)) {
                    return Some(Err(format!(
                        "ffi: {lib}.{name} takes {declared} arg(s); slot {i} is non-zero padding"
                    )));
                }
            }
            Some(call_i64(lib, name, &supplied[..declared]).map(|n| Value::Int(n as i128)))
        }
        "call_str" => {
            let (Some(Value::String(lib)), Some(Value::String(name)), Some(arg)) =
                (args.first(), args.get(1), args.get(2))
            else {
                return Some(Err("ffi.call_str: expected (lib, name, arg: str)".into()));
            };
            Some(call_str(lib, name, arg).map(Value::String))
        }
        other => Some(Err(format!("ffi: unknown function {other:?}"))),
    }
}
