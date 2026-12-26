//! Standard library: `tallow.fs` -- Filesystem operations.

use super::StdlibResult;
use crate::interp::Value;
use base64::Engine;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::UNIX_EPOCH;

// ══════════════════════════════════════════════════════════════════
// Global watcher registry
// ══════════════════════════════════════════════════════════════════

static WATCHER_ID_COUNTER: LazyLock<Mutex<u64>> = LazyLock::new(|| Mutex::new(0));

fn next_watcher_id() -> u64 {
    let mut counter = WATCHER_ID_COUNTER.lock().unwrap();
    *counter += 1;
    *counter
}

struct WatcherEntry {
    _watcher: notify::RecommendedWatcher,
    events: std::sync::Arc<Mutex<Vec<FsEvent>>>,
}

#[derive(Clone, Debug)]
struct FsEvent {
    kind: String,
    path: String,
}

static WATCHERS: LazyLock<Mutex<HashMap<u64, WatcherEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Dispatch a `tallow.fs.*` function call.
///
/// Functions already implemented inline in interp.rs (exists, is_file, is_dir,
/// read, write, append, copy, mkdir, delete/remove, list_dir/readdir) return
/// None to fall through. Only truly unimplemented functions return not_yet().
/// Functions declared `-> Result<...>` in stdlib/fs.tl. Their errors
/// must arrive as `Err` values a caller can match, not runtime errors
/// that abort the program (a source vanishing mid-copy killed the run).
const RESULT_FNS: &[&str] = &[
    "read_bytes", "write_file", "write_bytes", "append_file", "copy_range",
    "set_mtime", "chmod", "link", "create_file", "delete_file", "remove_dir",
    "remove_dir_all", "rename", "file_size", "stat", "read_lines",
    "temp_file", "temp_dir", "cdc_offsets",
];

pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    let result = dispatch_inner(function, args)?;
    if RESULT_FNS.contains(&function) {
        Some(Ok(match result {
            Ok(v) => Value::Ok(Box::new(v)),
            Err(e) => Value::Err(Box::new(Value::String(e))),
        }))
    } else {
        Some(result)
    }
}

fn dispatch_inner(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        // Implemented inline in interp.rs — fall through
        "exists" | "is_file" | "is_dir" | "read" | "write" | "append" | "copy" | "mkdir"
        | "delete" | "remove" | "list_dir" | "readdir" => None,

        "read_file" => Some(do_read_file(args)),
        // Declared in stdlib/fs.tl as `native fn delete_file(path)`, with no arm
        // in any dispatcher, so every call died as "undefined function".
        "delete_file" => Some(do_delete_file(args)),
        "write_file" => Some(do_write_file(args)),
        "rename" => Some(do_rename(args)),
        "stat" => Some(do_stat(args)),
        // `fs.file_size(path) -> Result<u64>` was declared in stdlib/fs.tl with
        // no arm in any dispatcher, so every call died as "undefined function"
        // in the interpreter (register #84). One `metadata` call, same source
        // of truth as `do_stat`.
        "file_size" => Some(do_file_size(args)),
        "temp_file" => Some(do_temp_file(args)),
        // Declared in stdlib/fs.tl (`create_file`, `remove_dir`, `temp_dir`) with
        // no arm in any dispatcher — every call died as "undefined function"
        // (declaration census, 2026-11-01).
        "create_file" => Some(do_create_file(args)),
        "remove_dir" => Some(do_remove_dir(args)),
        "temp_dir" => Some(Ok(Value::String(
            std::env::temp_dir().to_string_lossy().into_owned(),
        ))),

        // Filesystem watching
        "watch" => Some(do_watch(args)),
        "watch_poll" => Some(do_watch_poll(args)),
        "watch_stop" => Some(do_watch_stop(args)),

        // Async I/O (transparent fallback to sync on non-io_uring platforms)
        "read_file_async" => Some(do_read_file(args)),
        "write_file_async" => Some(do_write_file(args)),

        // Declared in stdlib/fs.tl with empty `// native:` bodies and previously
        // absent from every dispatcher — therefore uncallable. Implemented 2026-10-12.
        "append_file" => Some(do_append_file(args)),
        "copy_range" => Some(do_copy_range(args)),
        "set_mtime" => Some(do_set_mtime(args)),
        "chmod" => Some(do_chmod(args)),
        "link" => Some(do_link(args)),
        "remove_dir_all" => Some(do_remove_dir_all(args)),
        "read_lines" => Some(do_read_lines(args)),

        // Also declared with empty `// native:` bodies. `Bytes` is base64 at
        // runtime — the convention `compress` already uses — so these are the
        // binary-safe counterparts of read_file/write_file. Implemented 2026-10-12.
        "read_bytes" => Some(do_read_bytes(args)),
        "cdc_offsets" => Some(do_cdc_offsets(args)),
        "write_bytes" => Some(do_write_bytes(args)),

        _ => None,
    }
}

/// Dispatch a method call on a `tallow.fs` object (e.g., FileInfo, FsWatcher).
pub fn dispatch_method(object: &Value, method: &str, args: Vec<Value>) -> Option<StdlibResult> {
    if let Value::Struct { name, fields } = object {
        if name == "FileInfo" {
            // Look up the field by method name (field accessor pattern)
            for (field_name, field_value) in fields {
                if field_name == method {
                    return Some(Ok(field_value.clone()));
                }
            }
            return Some(Err(format!("FileInfo has no field '{method}'")));
        }
        if name == "FsWatcher" {
            // Extract watcher ID from fields
            let watcher_id = fields
                .iter()
                .find(|(k, _)| k == "id")
                .and_then(|(_, v)| match v {
                    Value::Int(n) => Some(*n as u64),
                    _ => None,
                });
            match method {
                "poll" => {
                    if let Some(id) = watcher_id {
                        return Some(do_watch_poll(vec![Value::Int(id as i128)]));
                    }
                    return Some(Err("FsWatcher.poll: missing watcher id".into()));
                }
                "stop" => {
                    if let Some(id) = watcher_id {
                        return Some(do_watch_stop(vec![Value::Int(id as i128)]));
                    }
                    return Some(Err("FsWatcher.stop: missing watcher id".into()));
                }
                _ => {
                    // Field accessor fallback
                    for (field_name, field_value) in fields {
                        if field_name == method {
                            return Some(Ok(field_value.clone()));
                        }
                    }
                    return Some(Err(format!("FsWatcher has no method '{method}'")));
                }
            }
        }
    }
    let _ = args;
    None
}

// ── Implementations ──────────────────────────────────────────────────────────

/// `fs.append_file(path: String, content: String) -> Result<()>`
///
/// Creates the file if absent, appends otherwise. Mirrors `fs.write_file`'s
/// parent-directory creation so append-to-new-path behaves like write.
fn do_append_file(args: Vec<Value>) -> StdlibResult {
    use std::io::Write;
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.append_file: expected string path as first argument".into()),
    };
    let content = match args.get(1) {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.append_file: expected string content as second argument".into()),
    };
    if let Some(parent) = std::path::Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("fs.append_file: {e}"))?;
    file.write_all(content.as_bytes())
        .map(|_| Value::Nil)
        .map_err(|e| format!("fs.append_file: {e}"))
}

/// `fs.remove_dir_all(path: String) -> Result<()>`
fn do_remove_dir_all(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.remove_dir_all: expected string path argument".into()),
    };
    std::fs::remove_dir_all(&path)
        .map(|_| Value::Nil)
        .map_err(|e| format!("fs.remove_dir_all: {e}"))
}

/// `fs.read_lines(path: String) -> Result<[]String>`
///
/// Splits on newlines. `str::lines()` already drops the trailing empty element
/// produced by a final newline, and handles CRLF, so no post-processing.
fn do_read_lines(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.read_lines: expected string path argument".into()),
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("fs.read_lines: {e}"))?;
    Ok(Value::Array(
        text.lines().map(|l| Value::String(l.to_string())).collect(),
    ))
}

/// `fs.read_bytes(path: String) -> Result<Bytes>`
///
/// Returns the file's **raw bytes** as a `Bytes` value. It is not a `String`,
/// and it is **not** base64 text: `Bytes` and `String` are distinct at the
/// interpreter boundary, so this value cannot be handed to a text function by
/// accident — `provenance.hash_body(fs.read_bytes(p))` fails loudly with
/// `expected String, got Bytes` instead of silently fingerprinting an encoded
/// form (the G-14 silent-wrong-digest defect). For a file's sha256 use
/// `provenance.hash_bytes`; for the encoded text form the compiled/FFI
/// boundary uses, call `.base64()` on the value.
///
/// T_0831EDBA — one representation on both engines: a `Bytes` value
/// *stringifies* to its base64 encoding, so `print(fs.read_bytes(p)?)` is the
/// same bytes whether the interpreter or the native lowering ran the program
/// (the native FFI hands back base64, and the interpreter's own rendering used
/// to be a `<bytes:N bytes>` summary). The value stays raw here — the base64
/// text is the rendering/wire form, not the interpreter's storage form.
fn do_read_bytes(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.read_bytes: expected string path argument".into()),
    };
    let bytes = std::fs::read(&path).map_err(|e| format!("fs.read_bytes: {e}"))?;
    Ok(Value::Bytes(bytes))
}

/// `fs.write_bytes(path: String, data: Bytes) -> Result<()>`
///
/// Writes `data` verbatim. A base64 `String` is accepted too, for callers that
/// hold the encoded form (which is how the compiled/FFI boundary carries
/// `Bytes`, and what `read_bytes` returned before it produced a real `Bytes`
/// value); invalid base64 is a failure, never a silent truncation.
fn do_write_bytes(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.write_bytes: expected string path as first argument".into()),
    };
    let bytes = match args.get(1) {
        Some(Value::Bytes(b)) => b.clone(),
        Some(Value::String(s)) => base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(|e| format!("fs.write_bytes: invalid base64: {e}"))?,
        _ => {
            return Err(
                "fs.write_bytes: expected Bytes data (or base64 String) as second argument".into(),
            );
        }
    };
    if let Some(parent) = std::path::Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(&path, &bytes)
        .map(|_| Value::Nil)
        .map_err(|e| format!("fs.write_bytes: {e}"))
}

fn do_read_file(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.read_file: expected string path argument".into()),
    };
    // Contract settled 2026-10-15: `stdlib/fs.tl` declares `read_file -> String` and both engines
    // return the bare string; a read FAILURE is a loud error, never an `Err` value and never an
    // empty string. The `.tl` declaration was flipped to match the behaviour rather than the
    // reverse, and the interpreter's builtin `read_file` was brought onto the same contract. Do not
    // re-wrap this in `Ok(..)`: that is what made `if let Ok(c) = read_file(p)` silently never fire.
    std::fs::read_to_string(&path).map(Value::String).map_err(|e| format!("fs.read_file: {e}"))
}

fn do_write_file(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.write_file: expected string path as first argument".into()),
    };
    let content = match args.get(1) {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.write_file: expected string content as second argument".into()),
    };
    // Auto-create parent directories (key difference from fs.write)
    if let Some(parent) = std::path::Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(&path, &content).map(|_| Value::Nil).map_err(|e| format!("fs.write_file: {e}"))
}

fn do_rename(args: Vec<Value>) -> StdlibResult {
    let src = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.rename: expected string source path as first argument".into()),
    };
    let dst = match args.get(1) {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.rename: expected string destination path as second argument".into()),
    };
    std::fs::rename(&src, &dst).map(|_| Value::Nil).map_err(|e| format!("fs.rename: {e}"))
}

/// `fs.create_file(path)` — create the file if absent, truncate if present.
///
/// The declaration returns `Result<()>`: the operation is "the path exists and
/// is an empty file afterwards", which is what `create` + `truncate` gives.
fn do_create_file(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.create_file: expected string path argument".into()),
    };
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .map(|_| Value::Nil)
        .map_err(|e| format!("fs.create_file: {e}"))
}

/// `fs.remove_dir(path)` — remove an EMPTY directory; the recursive variant is
/// a separate declared name (`remove_dir_all`) and stays separate.
fn do_remove_dir(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.remove_dir: expected string path argument".into()),
    };
    std::fs::remove_dir(&path).map(|_| Value::Nil).map_err(|e| format!("fs.remove_dir: {e}"))
}

fn do_delete_file(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.delete_file: expected string path argument".into()),
    };
    std::fs::remove_file(&path).map(|_| Value::Nil).map_err(|e| format!("fs.delete_file: {e}"))
}

/// `fs.set_mtime(path, epoch_secs)` — set a file's modification time.
///
/// Needed because a resumed copy writes bytes through `copy_range`, which does
/// not carry metadata the way a whole-file copy does. Without this, a resumed
/// file would be byte-correct but would claim a newer mtime than its source,
/// and the next run would re-copy it.
fn do_set_mtime(args: Vec<Value>) -> StdlibResult {
    let (path, secs) = match (args.first(), args.get(1)) {
        (Some(Value::String(p)), Some(Value::Int(s))) => (p.clone(), *s),
        _ => return Err("fs.set_mtime: expected (path, epoch_secs)".into()),
    };
    if secs < 0 {
        return Err(format!("fs.set_mtime: negative timestamp {secs}"));
    }
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64);
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| format!("fs.set_mtime: cannot open '{path}': {e}"))?;
    let times = std::fs::FileTimes::new().set_modified(t);
    f.set_times(times)
        .map_err(|e| format!("fs.set_mtime: cannot set mtime on '{path}': {e}"))?;
    Ok(Value::Nil)
}

/// `fs.chmod(path, mode)` — set a file's permission bits (Unix mode, e.g.
/// 0o600 = 384). Copy tools that write bytes through `write_bytes` or
/// `copy_range` cannot otherwise restore the source's mode: there was no
/// primitive for it, so a verified copy could silently widen permissions.
/// `fs.link(src, dst)` — create a hard link. With FileInfo.inode/nlink,
/// copy tools can preserve hardlink structure instead of duplicating data.
fn do_link(args: Vec<Value>) -> StdlibResult {
    let (src, dst) = match (args.first(), args.get(1)) {
        (Some(Value::String(s)), Some(Value::String(d))) => (s.clone(), d.clone()),
        _ => return Err("fs.link: expected (src, dst)".into()),
    };
    std::fs::hard_link(&src, &dst)
        .map(|_| Value::Nil)
        .map_err(|e| format!("fs.link: cannot link {src} -> {dst}: {e}"))
}

fn do_chmod(args: Vec<Value>) -> StdlibResult {
    let (path, mode) = match (args.first(), args.get(1)) {
        (Some(Value::String(p)), Some(Value::Int(m))) => (p.clone(), *m),
        _ => return Err("fs.chmod: expected (path, mode)".into()),
    };
    if !(0..=0o7777).contains(&mode) {
        return Err(format!("fs.chmod: mode {mode} out of range 0..=0o7777"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode as u32))
            .map_err(|e| format!("fs.chmod: cannot chmod '{path}': {e}"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = &path;
        return Err("fs.chmod: not supported on this platform".into());
    }
    Ok(Value::Nil)
}

/// `fs.copy_range(src, dst, offset, len)` — append `len` bytes of `src`,
/// starting at `offset`, to `dst` (created if absent).
///
/// This is the primitive a resumed transfer needs: the caller keeps the bytes it
/// already has and asks for the remainder only. Returns nil and fails loudly:
/// a short read (source shrank under us) is an error, not a silent partial
/// append, because the caller's next step is to claim the file is complete.
fn do_copy_range(args: Vec<Value>) -> StdlibResult {
    use std::io::{Read, Seek, SeekFrom, Write};
    let (src, dst, offset, len) = match (args.first(), args.get(1), args.get(2), args.get(3)) {
        (Some(Value::String(a)), Some(Value::String(b)), Some(Value::Int(o)), Some(Value::Int(l))) => {
            (a.clone(), b.clone(), *o, *l)
        }
        _ => return Err("fs.copy_range: expected (src, dst, offset, len)".into()),
    };
    if offset < 0 || len < 0 {
        return Err(format!("fs.copy_range: negative offset/len ({offset}, {len})"));
    }
    let mut f = std::fs::File::open(&src)
        .map_err(|e| format!("fs.copy_range: cannot open '{src}': {e}"))?;
    f.seek(SeekFrom::Start(offset as u64))
        .map_err(|e| format!("fs.copy_range: cannot seek '{src}' to {offset}: {e}"))?;
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&dst)
        .map_err(|e| format!("fs.copy_range: cannot open '{dst}' for append: {e}"))?;
    let mut remaining = len as u64;
    let mut buf = vec![0u8; 1 << 20];
    while remaining > 0 {
        let want = std::cmp::min(remaining, buf.len() as u64) as usize;
        let n = f.read(&mut buf[..want])
            .map_err(|e| format!("fs.copy_range: read error on '{src}': {e}"))?;
        if n == 0 {
            return Err(format!(
                "fs.copy_range: short read on '{src}' at offset {} (wanted {remaining} more bytes)",
                (offset + ((len as u64 - remaining) as i128))
            ));
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("fs.copy_range: write error on '{dst}': {e}"))?;
        remaining -= n as u64;
    }
    // Carry the source's mtime: a resumed file is then indistinguishable from a
    // whole-file copy, so the next run's size+mtime skip test agrees it is
    // current. Without this, resuming leaves a file that looks newer than its
    // source and gets copied again.
    if let Ok(meta) = std::fs::metadata(&src) {
        if let Ok(modified) = meta.modified() {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&dst) {
                let _ = f.set_times(std::fs::FileTimes::new().set_modified(modified));
            }
        }
    }
    Ok(Value::Nil)
}

fn do_stat(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.stat: expected string path argument".into()),
    };
    let meta = std::fs::metadata(&path).map_err(|e| format!("fs.stat: {e}"))?;
    let size = meta.len() as i128;
    let modified_at = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i128)
        .unwrap_or(0);
    let is_file = meta.is_file();
    let is_dir = meta.is_dir();
    // Permission bits, so copy paths can restore mode with fs.chmod.
    // 0 where the platform has no Unix mode.
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o7777
    };
    #[cfg(not(unix))]
    let mode = 0u32;
    // Inode + link count, so copy tools can preserve hardlinks.
    #[cfg(unix)]
    let (inode, nlink) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.nlink())
    };
    #[cfg(not(unix))]
    let (inode, nlink) = (0u64, 1u64);

    let created = meta
        .created()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i128)
        .unwrap_or(modified_at);

    // Field names here must match the declaration in stdlib/fs.tl
    // (`path, size, is_file, is_dir, modified, created`). The runtime used to
    // emit `modified_at` and no `path`/`created`, so a declared field read as
    // undefined unless the caller guessed the runtime spelling.
    // `modified_at` is kept as an alias for programs already doing that.
    Ok(Value::Struct {
        name: "FileInfo".to_string(),
        fields: vec![
            ("path".to_string(), Value::String(path.clone())),
            ("size".to_string(), Value::Int(size)),
            ("is_file".to_string(), Value::Bool(is_file)),
            ("is_dir".to_string(), Value::Bool(is_dir)),
            ("modified".to_string(), Value::Int(modified_at)),
            ("modified_at".to_string(), Value::Int(modified_at)),
            ("created".to_string(), Value::Int(created)),
            ("mode".to_string(), Value::Int(mode as i128)),
            ("inode".to_string(), Value::Int(inode as i128)),
            ("nlink".to_string(), Value::Int(nlink as i128)),
        ],
    })
}

/// `fs.file_size(path)` — byte length of a regular file. Symlinks are followed
/// (`metadata`, not `symlink_metadata`), matching `fs.stat`'s `size` field.
fn do_file_size(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.file_size: expected string path argument".into()),
    };
    let meta = std::fs::metadata(&path).map_err(|e| format!("fs.file_size: {e}"))?;
    Ok(Value::Int(meta.len() as i128))
}

fn do_temp_file(args: Vec<Value>) -> StdlibResult {
    let _ = args;
    let tmp_dir = std::env::temp_dir();
    let unique = rand::random::<u32>();
    let filename = format!("tallow_tmp_{}_{}", std::process::id(), unique);
    let path = tmp_dir.join(filename);
    std::fs::File::create(&path).map_err(|e| format!("fs.temp_file: {e}"))?;
    Ok(Value::String(path.to_string_lossy().to_string()))
}

// ══════════════════════════════════════════════════════════════════
// Filesystem Watching (STDX-01)
// ══════════════════════════════════════════════════════════════════

fn do_watch(args: Vec<Value>) -> StdlibResult {
    use notify::{RecursiveMode, Watcher};

    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.watch: expected string path argument".into()),
    };

    let events: std::sync::Arc<Mutex<Vec<FsEvent>>> =
        std::sync::Arc::new(Mutex::new(Vec::new()));
    let events_clone = events.clone();

    let mut watcher = notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
        if let Ok(event) = res {
            let kind = match event.kind {
                notify::EventKind::Create(_) => "create",
                notify::EventKind::Modify(_) => "modify",
                notify::EventKind::Remove(_) => "remove",
                _ => return, // ignore access/other events
            };
            for p in &event.paths {
                if let Ok(mut evts) = events_clone.lock() {
                    evts.push(FsEvent {
                        kind: kind.to_string(),
                        path: p.to_string_lossy().to_string(),
                    });
                }
            }
        }
    })
    .map_err(|e| format!("fs.watch: failed to create watcher: {e}"))?;

    watcher
        .watch(std::path::Path::new(&path), RecursiveMode::Recursive)
        .map_err(|e| format!("fs.watch: failed to watch path '{path}': {e}"))?;

    let id = next_watcher_id();
    WATCHERS.lock().unwrap().insert(
        id,
        WatcherEntry {
            _watcher: watcher,
            events,
        },
    );

    Ok(Value::Struct {
        name: "FsWatcher".to_string(),
        fields: vec![
            ("id".to_string(), Value::Int(id as i128)),
            ("path".to_string(), Value::String(path)),
        ],
    })
}

fn do_watch_poll(args: Vec<Value>) -> StdlibResult {
    let id = match args.first() {
        Some(Value::Int(n)) => *n as u64,
        _ => return Err("fs.watch_poll: expected watcher id (int) argument".into()),
    };

    let watchers = WATCHERS.lock().unwrap();
    let entry = match watchers.get(&id) {
        Some(e) => e,
        None => return Err(format!("fs.watch_poll: no watcher with id {id}")),
    };

    let mut events = entry.events.lock().unwrap();
    let result: Vec<Value> = events
        .drain(..)
        .map(|evt| {
            Value::Struct {
                name: "FsEvent".to_string(),
                fields: vec![
                    ("kind".to_string(), Value::String(evt.kind)),
                    ("path".to_string(), Value::String(evt.path)),
                ],
            }
        })
        .collect();

    Ok(Value::Array(result))
}

fn do_watch_stop(args: Vec<Value>) -> StdlibResult {
    let id = match args.first() {
        Some(Value::Int(n)) => *n as u64,
        _ => return Err("fs.watch_stop: expected watcher id (int) argument".into()),
    };

    let removed = WATCHERS.lock().unwrap().remove(&id);
    if removed.is_some() {
        Ok(Value::Bool(true))
    } else {
        Err(format!("fs.watch_stop: no watcher with id {id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fs_watch_create_stop() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_string_lossy().to_string();

        // Create watcher
        let result = do_watch(vec![Value::String(path.clone())]);
        assert!(result.is_ok(), "watch should succeed: {:?}", result);

        let watcher = result.unwrap();
        let id = match &watcher {
            Value::Struct { name, fields } => {
                assert_eq!(name, "FsWatcher");
                match &fields.iter().find(|(k, _)| k == "id").unwrap().1 {
                    Value::Int(n) => *n,
                    _ => panic!("expected Int id"),
                }
            }
            _ => panic!("expected Struct"),
        };

        // Stop watcher
        let stop = do_watch_stop(vec![Value::Int(id)]);
        assert!(stop.is_ok());
    }

    #[test]
    fn test_fs_watch_poll_events() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_string_lossy().to_string();

        // Create watcher
        let watcher = do_watch(vec![Value::String(path.clone())]).unwrap();
        let id = match &watcher {
            Value::Struct { fields, .. } => {
                match &fields.iter().find(|(k, _)| k == "id").unwrap().1 {
                    Value::Int(n) => *n,
                    _ => panic!("expected Int id"),
                }
            }
            _ => panic!("expected Struct"),
        };

        // Write a file to trigger events
        let test_file = tmp.path().join("test_event.txt");
        std::fs::write(&test_file, "hello").unwrap();

        // Give the watcher time to detect the event
        std::thread::sleep(std::time::Duration::from_millis(500));

        // Poll events
        let poll_result = do_watch_poll(vec![Value::Int(id)]);
        assert!(poll_result.is_ok(), "poll should succeed: {:?}", poll_result);

        let events = match poll_result.unwrap() {
            Value::Array(arr) => arr,
            _ => panic!("expected Array"),
        };

        // We should have at least one event (create or modify)
        assert!(
            !events.is_empty(),
            "should have at least one event after writing a file"
        );

        // Verify event structure
        for event in &events {
            match event {
                Value::Struct { name, fields } => {
                    assert_eq!(name, "FsEvent");
                    assert!(fields.iter().any(|(k, _)| k == "kind"));
                    assert!(fields.iter().any(|(k, _)| k == "path"));
                }
                _ => panic!("expected FsEvent struct"),
            }
        }

        // Cleanup
        do_watch_stop(vec![Value::Int(id)]).unwrap();
    }

    #[test]
    fn test_fs_watch_poll_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_string_lossy().to_string();

        let watcher = do_watch(vec![Value::String(path)]).unwrap();
        let id = match &watcher {
            Value::Struct { fields, .. } => {
                match &fields.iter().find(|(k, _)| k == "id").unwrap().1 {
                    Value::Int(n) => *n,
                    _ => panic!("expected Int id"),
                }
            }
            _ => panic!("expected Struct"),
        };

        // Poll immediately -- should be empty
        let poll_result = do_watch_poll(vec![Value::Int(id)]).unwrap();
        match poll_result {
            Value::Array(arr) => assert!(arr.is_empty(), "poll immediately should return empty"),
            _ => panic!("expected Array"),
        }

        do_watch_stop(vec![Value::Int(id)]).unwrap();
    }

    #[test]
    fn test_read_file_async_fallback() {
        // read_file_async falls back to sync read_file
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let path = tmp.path().to_string_lossy().to_string();
        std::fs::write(&path, "async fallback test").unwrap();

        let result = dispatch("read_file_async", vec![Value::String(path)]);
        assert!(result.is_some());
        let value = result.unwrap().unwrap();
        match value {
            Value::String(s) => assert_eq!(s, "async fallback test"),
            _ => panic!("expected String"),
        }
    }

    /// G-14 regression: `fs.read_bytes` must hand back a real `Bytes` value.
    /// While it returned base64 text, `provenance.hash_body(read_bytes(p))`
    /// silently produced the sha256 of the encoding at rc=0.
    #[test]
    fn test_read_bytes_returns_raw_bytes_not_base64_text() {
        const PAYLOAD: &[u8] = b"binary\x00payload\xff\xfe"; // 16 bytes, non-UTF-8
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("payload.bin");
        std::fs::write(&path, PAYLOAD).unwrap();
        let ps = path.to_string_lossy().to_string();

        let value = dispatch("read_bytes", vec![Value::String(ps)])
            .expect("read_bytes routable")
            .expect("read_bytes ok");
        let Value::Ok(payload) = value else {
            panic!("expected Ok(Bytes), got {value:?}");
        };
        match *payload {
            Value::Bytes(b) => assert_eq!(b, PAYLOAD, "raw bytes must survive verbatim"),
            other => panic!("expected Bytes, got {other:?}"),
        }
    }

    /// `fs.write_bytes` takes `Bytes` verbatim; the base64 `String` shape it
    /// accepted before is kept for the compiled/FFI callers.
    #[test]
    fn test_write_bytes_accepts_bytes_and_base64_string() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_dst = tmp.path().join("from_bytes.bin");
        let b64_dst = tmp.path().join("from_b64.bin");
        const PAYLOAD: &[u8] = b"binary\x00payload\xff\xfe";

        let written = dispatch(
            "write_bytes",
            vec![
                Value::String(raw_dst.to_string_lossy().to_string()),
                Value::Bytes(PAYLOAD.to_vec()),
            ],
        )
        .expect("routable")
        .expect("write from Bytes");
        assert!(matches!(written, Value::Ok(v) if matches!(*v, Value::Nil)));
        assert_eq!(std::fs::read(&raw_dst).unwrap(), PAYLOAD);

        let written = dispatch(
            "write_bytes",
            vec![
                Value::String(b64_dst.to_string_lossy().to_string()),
                Value::String("YmluYXJ5AHBheWxvYWT//g==".into()),
            ],
        )
        .expect("routable")
        .expect("write from base64 String");
        assert!(matches!(written, Value::Ok(v) if matches!(*v, Value::Nil)));
        assert_eq!(std::fs::read(&b64_dst).unwrap(), PAYLOAD);

        // Invalid input is a language-level Err and must leave no output.
        let invalid_dst = tmp.path().join("nope.bin");
        let result = dispatch(
            "write_bytes",
            vec![
                Value::String(invalid_dst.to_string_lossy().into_owned()),
                Value::String("!!!not-base64!!!".into()),
            ],
        )
        .expect("routable")
        .expect("dispatch returns a Tallow Result");
        let Value::Err(reason) = result else {
            panic!("expected Err for invalid base64, got {result:?}");
        };
        assert!(matches!(*reason, Value::String(ref msg) if msg.contains("invalid base64")));
        assert!(!invalid_dst.exists());
    }

    /// t_0831edba: one `Bytes` representation on both engines. A `Bytes` value
    /// prints as its **base64** encoding — the form the compiled path already
    /// carries across the FFI (`tallow_fs_read_bytes` returns it,
    /// `tallow_fs_write_bytes` accepts it) — so `print(fs.read_bytes(p)?)` no
    /// longer depends on which engine ran the program. The value itself is
    /// still a `Bytes` (see the test above): that is what keeps
    /// `provenance.hash_body` from absorbing it.
    #[test]
    fn interp_print_read_bytes_renders_the_base64_representation() {
        const PAYLOAD: &[u8] = b"binary\x00payload\xff\xfe"; // 16 bytes, non-UTF-8
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("payload.bin");
        std::fs::write(&path, PAYLOAD).unwrap();

        // Forward slashes: a Windows path inside a Tallow string literal is a
        // backslash-escape sequence (C:\Users -> invalid escape \U).
        let src = format!(
            "fn main() {{ let b = fs.read_bytes(\"{}\")?\n print(b) }}",
            path.to_string_lossy().replace('\\', "/")
        );
        let (tokens, lex_errs) = crate::lexer::tokenize(&src);
        assert!(lex_errs.is_empty(), "lex errors: {lex_errs:?}");
        let program = crate::parser::Parser::parse(tokens).expect("parse error");
        let mut interp = crate::interp::Interpreter::new();
        interp.run(&program).expect("interp run failed");
        assert_eq!(
            interp.output,
            vec!["YmluYXJ5AHBheWxvYWT//g==".to_string()],
            "a Bytes value must print as its base64 encoding, not a summary"
        );
    }

    /// The runtime must emit exactly the fields `stdlib/fs.tl` declares for
    /// FileInfo, or a declared field reads as undefined at runtime.
    #[test]
    fn stat_emits_the_declared_fileinfo_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("stat.bin");
        std::fs::write(&f, b"12345").unwrap();

        let v = do_stat(vec![Value::String(f.to_string_lossy().to_string())]).unwrap();
        let Value::Struct { name, fields } = v else { panic!("stat must return a struct") };
        assert_eq!(name, "FileInfo");
        let keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
        for declared in ["path", "size", "is_file", "is_dir", "modified", "created"] {
            assert!(keys.contains(&declared), "FileInfo is missing declared field {declared}: {keys:?}");
        }
        let get = |k: &str| fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert!(matches!(get("size"), Some(Value::Int(5))), "size must be 5: {:?}", get("size"));
        assert!(matches!(get("is_file"), Some(Value::Bool(true))), "is_file must be true");
        assert!(matches!(get("is_dir"), Some(Value::Bool(false))), "is_dir must be false");
    }

    /// `fs.delete_file` is declared in stdlib/fs.tl; it used to have no dispatch
    /// arm at all, so every call failed as an undefined function.
    #[test]
    fn delete_file_removes_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("gone.txt");
        std::fs::write(&f, b"x").unwrap();
        do_delete_file(vec![Value::String(f.to_string_lossy().to_string())]).unwrap();
        assert!(!f.exists(), "delete_file must remove the file");

        let err = do_delete_file(vec![Value::String(f.to_string_lossy().to_string())]).unwrap_err();
        assert!(err.to_string().contains("fs.delete_file"), "missing-file error must name the function: {err}");
    }
}

/// Content-defined chunk boundaries (gear hash, FastCDC-style normalized
/// chunking): offsets where chunks end, last offset = file length.
/// Boundaries depend on content, so inserting bytes shifts only nearby
/// chunks — the property fixed-size chunking lacks for delta transfer.
pub fn cdc_offsets(data: &[u8], min: usize, avg: usize, max: usize) -> Vec<usize> {
    // Gear table: splitmix64 of index, fixed across versions/platforms.
    let mut gear = [0u64; 256];
    for (i, g) in gear.iter_mut().enumerate() {
        let mut z = (i as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        *g = z ^ (z >> 31);
    }
    let bits = avg.max(2).ilog2();
    let mask_hard = (1u64 << bits) - 1;
    let mask_easy = (1u64 << bits.saturating_sub(2)) - 1;
    let mut offsets = Vec::new();
    let mut start = 0usize;
    while start < data.len() {
        let remaining = data.len() - start;
        if remaining <= min {
            offsets.push(data.len());
            break;
        }
        let limit = remaining.min(max);
        let mut hash = 0u64;
        let mut cut = limit;
        for i in min..limit {
            hash = (hash << 1).wrapping_add(gear[data[start + i] as usize]);
            let mask = if i < avg { mask_hard } else { mask_easy };
            if hash & mask == 0 {
                cut = i + 1;
                break;
            }
        }
        offsets.push(start + cut);
        start += cut;
    }
    offsets
}

fn do_cdc_offsets(args: Vec<Value>) -> StdlibResult {
    let path = match args.first() {
        Some(Value::String(s)) => s.clone(),
        _ => return Err("fs.cdc_offsets: expected (path, min, avg, max)".into()),
    };
    let num = |i: usize, default: i128| match args.get(i) {
        Some(Value::Int(n)) => *n,
        _ => default,
    };
    let min = num(1, 64 * 1024).max(1) as usize;
    let avg = num(2, 256 * 1024).max(min as i128) as usize;
    let max = num(3, 1024 * 1024).max(avg as i128) as usize;
    let data = std::fs::read(&path).map_err(|e| format!("fs.cdc_offsets: {e}"))?;
    Ok(Value::Array(
        cdc_offsets(&data, min, avg, max)
            .into_iter()
            .map(|o| Value::Int(o as i128))
            .collect(),
    ))
}
