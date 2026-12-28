//! Which Rust sources `tallow doctor` reads, and how they are packed.
//!
//! Shared by `build.rs` (which packs them into the binary) and
//! `crate::engine_sources` (which unpacks them, and reads the same set from a
//! checkout for the CI gate), so the two can never disagree about the list.
//! Standard library only: a build script cannot use the crate it builds.

use std::io;
use std::path::{Path, PathBuf};

/// Single files in the set.
pub const FILES: &[&str] = &[
    "src/codegen.rs",
    "src/interp.rs",
    "src/interp_browser_dispatch.rs",
];

/// Directories in the set: `(path, include subdirectories)`.
pub const DIRS: &[(&str, bool)] = &[("src/runtime", false), ("src/stdlib", true)];

/// Read the whole set under `root` (the crate directory), as
/// `(path with forward slashes, contents)` sorted by path.
///
/// A missing file or directory is an error: a report built from a partial set
/// would call implemented functions missing.
pub fn collect(root: &Path) -> io::Result<Vec<(String, String)>> {
    let mut paths: Vec<(String, PathBuf)> = FILES
        .iter()
        .map(|rel| ((*rel).to_string(), root.join(rel)))
        .collect();
    for (rel, recursive) in DIRS {
        rust_files(&root.join(rel), rel, *recursive, &mut paths)?;
    }
    paths.sort();
    paths
        .into_iter()
        .map(|(rel, path)| match std::fs::read_to_string(&path) {
            Ok(text) => Ok((rel, text)),
            Err(e) => Err(with_path(e, &path)),
        })
        .collect()
}

fn rust_files(
    dir: &Path,
    rel: &str,
    recursive: bool,
    out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    for entry in std::fs::read_dir(dir).map_err(|e| with_path(e, dir))? {
        let path = entry.map_err(|e| with_path(e, dir))?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let rel = format!("{rel}/{name}");
        if path.is_dir() {
            if recursive {
                rust_files(&path, &rel, recursive, out)?;
            }
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push((rel, path));
        }
    }
    Ok(())
}

fn with_path(e: io::Error, path: &Path) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Pack as `<path>\n<length in bytes>\n<contents>` records. The bytes depend
/// only on the file paths and contents, so the build stays reproducible.
#[allow(dead_code)] // the build script packs; the crate packs only in tests
pub fn pack(files: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(files.iter().map(|(p, t)| p.len() + t.len() + 16).sum());
    for (path, text) in files {
        out.extend_from_slice(format!("{path}\n{}\n", text.len()).as_bytes());
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// Inverse of [`pack`].
#[allow(dead_code)] // the crate unpacks; the build script does not
pub fn unpack(packed: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut rest = packed;
    while !rest.is_empty() {
        let (path, after) = rest
            .split_once('\n')
            .ok_or("truncated record: no path line")?;
        let (len, after) = after
            .split_once('\n')
            .ok_or_else(|| format!("{path}: truncated record: no length line"))?;
        let len: usize = len
            .parse()
            .map_err(|e| format!("{path}: bad length {len:?}: {e}"))?;
        let text = after
            .get(..len)
            .ok_or_else(|| format!("{path}: record is shorter than its length, {len}"))?;
        out.push((path.to_string(), text.to_string()));
        rest = &after[len..];
    }
    Ok(out)
}
