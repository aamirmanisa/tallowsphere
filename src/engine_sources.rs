//! The engine's own Rust sources, as evidence for `tallow doctor`.
//!
//! The doctor reports classify the standard library by reading the engine's
//! source. They used to open those files under the build machine's
//! `CARGO_MANIFEST_DIR`, a path that does not exist where a release is
//! installed, so every one of them failed, or reported a complete standard
//! library as missing, on every machine except the one that built it (issue
//! #103).
//!
//! `build.rs` now packs the files into the `tallow` binary, so a report
//! describes the engine that is running, wherever it runs. Only the binary
//! carries the archive: this crate is also the `libtallow.a` that compiled
//! Tallow programs link against, and they have no use for it.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

mod source_set;

/// A set of source files keyed by path relative to the crate directory, with
/// forward slashes (`src/stdlib/fs.rs`, `stdlib/fs.tl`).
///
/// The declarations (`stdlib/*.tl`) always come from the copies compiled into
/// the crate, the ones the type checker and native codegen use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceTree {
    files: BTreeMap<String, String>,
}

impl SourceTree {
    /// Unpack the gzip archive written by `build.rs`.
    pub fn from_archive(gzip: &[u8]) -> Result<Self, String> {
        let mut packed = String::new();
        flate2::read::GzDecoder::new(gzip)
            .read_to_string(&mut packed)
            .map_err(|e| format!("engine source archive: {e}"))?;
        let files =
            source_set::unpack(&packed).map_err(|e| format!("engine source archive: {e}"))?;
        Ok(Self::with_declarations(files))
    }

    /// Read the same set from a source checkout, for checks that run in one.
    pub fn from_dir(root: &Path) -> std::io::Result<Self> {
        source_set::collect(root).map(Self::with_declarations)
    }

    fn with_declarations(rust: Vec<(String, String)>) -> Self {
        let declarations = crate::stdlib::signatures::STDLIB_SOURCES
            .iter()
            .map(|(stem, text)| (format!("stdlib/{stem}.tl"), (*text).to_string()));
        Self {
            files: rust.into_iter().chain(declarations).collect(),
        }
    }

    /// Contents of one file, by its path relative to the crate directory.
    pub fn get(&self, path: &str) -> Option<&str> {
        self.files.get(path).map(String::as_str)
    }

    /// Every file below `dir`, sorted by path.
    pub fn under<'a>(&'a self, dir: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        self.files
            .range(prefix.clone()..)
            .take_while(move |(path, _)| path.starts_with(&prefix))
            .map(|(path, text)| (path.as_str(), text.as_str()))
    }

    /// The same tree without one file, to prove a report reads the tree it was
    /// given and nothing else.
    #[doc(hidden)]
    pub fn without(mut self, path: &str) -> Self {
        self.files.remove(path);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(bytes).expect("write to memory");
        enc.finish().expect("finish in memory")
    }

    fn files(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(p, t)| ((*p).to_string(), (*t).to_string()))
            .collect()
    }

    #[test]
    fn packing_round_trips_awkward_contents() {
        let set = files(&[
            ("src/a.rs", ""),
            ("src/b.rs", "no trailing newline"),
            ("src/c.rs", "src/d.rs\n3\nabc\n"),
            ("src/e.rs", "caf\u{e9} \u{2500}\u{2500}\r\n"),
        ]);
        let tree = SourceTree::from_archive(&gzip(&source_set::pack(&set))).expect("unpacks");
        for (path, text) in &set {
            assert_eq!(tree.get(path), Some(text.as_str()), "{path}");
        }
        assert_eq!(tree.under("src").count(), set.len());
    }

    #[test]
    fn damaged_archives_are_errors_not_empty_trees() {
        let whole = gzip(&source_set::pack(&files(&[("src/a.rs", "abcdef")])));
        assert!(SourceTree::from_archive(&whole[..whole.len() / 2]).is_err());
        assert!(SourceTree::from_archive(b"not gzip").is_err());
        for packed in ["src/a.rs", "src/a.rs\n6", "src/a.rs\nsix\nabc", "src/a.rs\n6\nabc"] {
            assert!(
                SourceTree::from_archive(&gzip(packed.as_bytes())).is_err(),
                "{packed:?}"
            );
        }
    }

    #[test]
    fn a_directory_without_the_sources_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        assert!(SourceTree::from_dir(dir.path()).is_err());
    }

    #[test]
    fn under_matches_whole_directory_names() {
        let tree = SourceTree::with_declarations(files(&[
            ("src/stdlib.rs", "x"),
            ("src/stdlib/fs.rs", "y"),
            ("src/stdlib_extra/z.rs", "z"),
        ]));
        let paths: Vec<_> = tree.under("src/stdlib").map(|(p, _)| p).collect();
        assert_eq!(paths, ["src/stdlib/fs.rs"]);
    }
}
