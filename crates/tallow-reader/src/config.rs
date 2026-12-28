//! Reader daemon configuration + its persisted secret (bearer token).
//!
//! U-219: the reader keeps the secret-file discipline established by the
//! daemon (`crates/tallow-daemon/src/config.rs`, T-120 / R-5.2A). The token is
//! written to a sibling temp file created `O_EXCL` (`create_new`) with
//! owner-only permissions at creation, fsynced, and then published under its
//! final name with a hard link, which never replaces an existing file. Of
//! several concurrent first starts exactly one publishes; the others load what
//! it published. The load half accepts only a regular, owner-only file that
//! holds a complete token, checked on the opened handle. Every surprise on
//! either half is a typed refusal — never a silent clobber or partial secret.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use rand::Rng;

/// Daemon configuration. Token + port persisted to `~/.tallow/reader/`.
/// Token is a 64-char hex bearer token generated on first run (0600 perms)
/// and written and loaded via the hardened secret-file path (U-219).
#[derive(Debug, Clone)]
pub struct Config {
    pub data_dir: PathBuf,
    pub token: String,
    pub token_path: PathBuf,
    pub port_file: PathBuf,
    pub port: u16,
    pub bind_addr: String,
    pub pool_max_size: usize,
    pub pool_tor_instances: usize,
    pub extract_timeout_secs: u64,
}

/// Typed failures of the hardened secret-write path (U-219). Every surprise is
/// a refusal: an existing temp is never clobbered or adopted, and a failed
/// write never leaves a partial secret behind. Error text carries paths and
/// OS errors only — never secret material.
#[derive(Debug, thiserror::Error)]
pub enum SecretWriteError {
    /// `O_EXCL` temp collision: the temp path already exists (stale file from a
    /// crashed run, another writer, or a pre-created path). Refused without
    /// touching either the temp or the target.
    #[error(
        "refusing secret write: temp file already exists at {path:?} \
         (O_EXCL collision); temp and target left untouched"
    )]
    TempExists { path: PathBuf },

    /// The target path has no parent directory, so no sibling temp (and thus
    /// no hard link within the same directory) is possible.
    #[error("refusing secret write: target path has no parent directory: {path:?}")]
    NoParentDir { path: PathBuf },

    /// Creating the O_EXCL temp file failed for a reason other than collision.
    #[error("failed to create secret temp file {path:?} (O_EXCL, mode 0600): {source}")]
    CreateTemp {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Setting owner-only permissions on the temp file failed.
    #[error("failed to set owner-only (0600) permissions on secret temp file {path:?}: {source}")]
    ChmodTemp {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Writing the secret bytes into the temp file failed.
    #[error("failed to write secret data to temp file {path:?}: {source}")]
    WriteTemp {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// fsync of the temp file failed — the secret is not durable, refuse.
    #[error("failed to fsync secret temp file {path:?}: {source}")]
    SyncTemp {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Something already exists under the target name: another starter
    /// published first, or the path was occupied. It is left untouched.
    #[error("refusing secret write: target already exists at {path:?}; left untouched")]
    TargetExists { path: PathBuf },

    /// Publishing the temp under the target name failed (for example on a
    /// filesystem without hard links). The temp is removed best-effort.
    #[error("failed to publish secret temp {tmp:?} as {target:?} (hard link): {source}")]
    Publish {
        tmp: PathBuf,
        target: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Typed refusals of the token load path (U-219). Error text carries paths and
/// OS errors only — never file contents.
#[derive(Debug, thiserror::Error)]
pub enum SecretReadError {
    /// Nothing exists at the path. The only outcome that lets a start create
    /// a token.
    #[error("no token file at {path:?}")]
    Missing { path: PathBuf },

    /// The path is a symlink, directory, FIFO or other non-regular file.
    #[error("token path is not a regular file (refusing symlink/dir/special file): {path:?}")]
    NotRegularFile { path: PathBuf },

    /// The file that was opened is not the file that was checked.
    #[error("token file changed while it was being opened: {path:?}")]
    Replaced { path: PathBuf },

    /// Group or other had access and it could not be taken away.
    #[error("token file {path:?} has group/other access and could not be tightened to 0600: {source}")]
    Tighten {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Inspecting, opening or reading the file failed.
    #[error("failed to read token file {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The file does not hold a complete token (empty, short, long or not hex).
    #[error(
        "token file {path:?} does not hold a 64-character hex token; refusing to start \
         with it (remove the file to have a new token generated)"
    )]
    Malformed { path: PathBuf },
}

/// Length of a token: 32 random bytes as hex.
const TOKEN_LEN: usize = 64;

/// Largest token file that is read. Leaves room for a trailing newline.
const TOKEN_FILE_MAX: u64 = 1024;

/// Derive a unique sibling temp path in the **same directory** as `target`
/// (same filesystem → the final hard link is possible). Unique per call — pid +
/// wall-clock nanos + a process-local counter — so a leftover temp from a
/// crashed run never blocks future writes; an `O_EXCL` collision therefore is
/// a path we did not create, and it is refused, never clobbered.
fn temp_sibling(target: &Path) -> Result<PathBuf, SecretWriteError> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        // A bare relative filename — the sibling lives in the current dir.
        Some(_) => PathBuf::from("."),
        None => {
            return Err(SecretWriteError::NoParentDir {
                path: target.to_path_buf(),
            });
        }
    };
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "secret".to_string());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(dir.join(format!(".{name}.tmp.{}.{nanos}.{seq}", std::process::id())))
}

/// Hardened secret write (U-219; adopted from the daemon T-120 discipline,
/// audit-04 F-5 / R-5.2A): create `tmp` with `O_EXCL` (`create_new(true)`) and
/// owner-only 0600 permissions **at creation** — no create-then-chmod window —
/// write the secret, fsync, then hard-link it to `target` and drop the temp
/// name. The target is only ever a complete, owner-only secret. A link refuses
/// an existing target — file, directory or symlink, dangling or not — so there
/// is one winner and nothing is replaced or written through. A filesystem
/// without hard links fails closed. Any failure after the temp was created
/// best-effort-removes it (we own it via O_EXCL, so cleanup cannot clobber
/// another writer's file).
///
/// The temp path is a parameter so tests can pin it to exercise the typed
/// collision/failure paths deterministically.
fn write_secret_exclusive(
    target: &Path,
    tmp: &Path,
    secret: &str,
) -> Result<(), SecretWriteError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true); // O_CREAT | O_EXCL
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(tmp) {
        Ok(file) => file,
        Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(SecretWriteError::TempExists {
                path: tmp.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(SecretWriteError::CreateTemp {
                path: tmp.to_path_buf(),
                source,
            });
        }
    };

    // From here on the temp file is ours; on any failure remove it so no
    // partial secret survives.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Belt-and-braces: the creation mode is masked by umask; fchmod on the
        // open handle makes 0600 exact — still with no path-level window.
        if let Err(source) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            return Err(discard_temp(
                SecretWriteError::ChmodTemp {
                    path: tmp.to_path_buf(),
                    source,
                },
                tmp,
            ));
        }
    }
    if let Err(source) = file.write_all(secret.as_bytes()) {
        return Err(discard_temp(
            SecretWriteError::WriteTemp {
                path: tmp.to_path_buf(),
                source,
            },
            tmp,
        ));
    }
    if let Err(source) = file.sync_all() {
        return Err(discard_temp(
            SecretWriteError::SyncTemp {
                path: tmp.to_path_buf(),
                source,
            },
            tmp,
        ));
    }
    drop(file); // close before publication (keeps the write window explicit)

    if let Err(source) = fs::hard_link(tmp, target) {
        let err = if source.kind() == std::io::ErrorKind::AlreadyExists {
            SecretWriteError::TargetExists {
                path: target.to_path_buf(),
            }
        } else {
            SecretWriteError::Publish {
                tmp: tmp.to_path_buf(),
                target: target.to_path_buf(),
                source,
            }
        };
        return Err(discard_temp(err, tmp));
    }
    // Published: the temp name is now only a second link to the same file.
    let _ = fs::remove_file(tmp);

    // Best-effort: fsync the containing directory so the publication itself is
    // durable across a crash. Not fatal — some filesystems refuse dir fsync,
    // and the secret is already complete and atomically in place.
    #[cfg(unix)]
    {
        let dir = match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => Some(parent.to_path_buf()),
            Some(_) => Some(PathBuf::from(".")),
            None => None,
        };
        if let Some(dir) = dir {
            if let Ok(handle) = fs::File::open(dir) {
                let _ = handle.sync_all();
            }
        }
    }

    Ok(())
}

/// Best-effort removal of a temp file we created, after a failure: the typed
/// error is what the caller sees; the partial secret must not survive.
fn discard_temp(err: SecretWriteError, tmp: &Path) -> SecretWriteError {
    let _ = fs::remove_file(tmp);
    err
}

impl Config {
    /// Load or create configuration on daemon startup.
    /// Generates a 64-char hex bearer token on first run and persists it to
    /// disk via the hardened secret-write path (`O_EXCL` temp → fsync →
    /// hard link, mode 0600).
    pub fn load_or_create() -> anyhow::Result<Self> {
        let data_dir = dirs::data_dir()
            .context("failed to determine user data directory")?
            .join("tallow")
            .join("reader");

        Self::load_in(data_dir)
    }

    fn load_in(data_dir: PathBuf) -> anyhow::Result<Self> {
        fs::create_dir_all(&data_dir).context("failed to create reader data directory")?;

        let token_path = data_dir.join("token");
        let port_file = data_dir.join("port");

        let token = match Self::load_token_file(&token_path) {
            Ok(token) => token,
            Err(SecretReadError::Missing { .. }) => {
                let new_token = Self::generate_token();
                match Self::write_token_file(&token_path, &new_token) {
                    Ok(()) => new_token,
                    // Lost the first-run race: another process published
                    // between the load above and our link — adopt the winner's
                    // file, checked like any other.
                    Err(SecretWriteError::TargetExists { .. }) => {
                        Self::load_token_file(&token_path)
                            .context("failed to load concurrently created token file")?
                    }
                    // U-219 hardened write: a failure here is a hard error
                    // (typed SecretWriteError inside) — never a silent fallback.
                    Err(err) => {
                        return Err(anyhow::Error::new(err)).with_context(|| {
                            format!(
                                "failed to persist reader token to {} (O_EXCL temp + hard link, mode 0600)",
                                token_path.display()
                            )
                        });
                    }
                }
            }
            Err(err) => return Err(anyhow::Error::new(err)).context("failed to load token file"),
        };

        Ok(Self {
            data_dir,
            token,
            token_path,
            port_file,
            port: 0,
            bind_addr: String::new(),
            pool_max_size: 4,
            pool_tor_instances: 1,
            extract_timeout_secs: 60,
        })
    }

    /// Generate a 64-character hex token from 32 random bytes.
    pub fn generate_token() -> String {
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }

    /// Persist `token` to `token_path` with the hardened secret-write
    /// discipline (U-219): unique sibling temp created `O_EXCL` with mode 0600
    /// at creation, secret written and fsynced, then published under the target
    /// name without replacing anything — readers of the path only ever see a
    /// complete, owner-only file.
    fn write_token_file(token_path: &Path, token: &str) -> Result<(), SecretWriteError> {
        let tmp = temp_sibling(token_path)?;
        write_secret_exclusive(token_path, &tmp, token)
    }

    /// Load the token — the read half of the discipline above (R-5.2A policy,
    /// as in the daemon). The path must name a regular file; the file that was
    /// opened must be that same file; group/other access is tightened to 0600
    /// on the handle before the contents are trusted; and the contents must be
    /// one complete token, because an empty or cut-off secret would weaken
    /// every `Authorization: Bearer` check made against it.
    fn load_token_file(token_path: &Path) -> Result<String, SecretReadError> {
        let path = || token_path.to_path_buf();
        let io_error = |source| SecretReadError::Io {
            path: path(),
            source,
        };

        // `symlink_metadata` does not follow links, so a symlink is refused
        // here, and a FIFO is refused before an open could block on it.
        let checked = match fs::symlink_metadata(token_path) {
            Ok(meta) => meta,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Err(SecretReadError::Missing { path: path() });
            }
            Err(source) => return Err(io_error(source)),
        };
        if !checked.file_type().is_file() {
            return Err(SecretReadError::NotRegularFile { path: path() });
        }

        // From here on only the handle is trusted, never the path again.
        let file = fs::File::open(token_path).map_err(io_error)?;
        let opened = file.metadata().map_err(io_error)?;
        if !opened.file_type().is_file() {
            return Err(SecretReadError::NotRegularFile { path: path() });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if (opened.dev(), opened.ino()) != (checked.dev(), checked.ino()) {
                return Err(SecretReadError::Replaced { path: path() });
            }
            let mode = opened.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                file.set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|source| SecretReadError::Tighten {
                        path: path(),
                        source,
                    })?;
                tracing::warn!(
                    path = ?token_path,
                    mode = format!("{mode:o}"),
                    "token file permissions were not owner-only; tightened to 0600 (R-5.2A)"
                );
            }
        }

        if opened.len() > TOKEN_FILE_MAX {
            return Err(SecretReadError::Malformed { path: path() });
        }
        let mut contents = Vec::new();
        file.take(TOKEN_FILE_MAX)
            .read_to_end(&mut contents)
            .map_err(io_error)?;
        let token = contents.trim_ascii();
        if token.len() != TOKEN_LEN || !token.iter().all(u8::is_ascii_hexdigit) {
            return Err(SecretReadError::Malformed { path: path() });
        }
        Ok(token.iter().copied().map(char::from).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("stat").permissions().mode() & 0o777
    }

    fn dir_entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read_dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    // ── U-219: hardened secret writes (O_EXCL temp → fsync → hard link) ──

    #[test]
    fn fresh_token_write_is_0600_and_leaves_no_temp() {
        let dir = tempdir();
        let target = dir.path().join("token");
        let token = Config::generate_token();
        assert_eq!(token.len(), 64, "token stays a 64-char hex string");
        assert!(
            token.chars().all(|c| c.is_ascii_hexdigit()),
            "token stays hex: {token}"
        );

        Config::write_token_file(&target, &token).expect("fresh write");

        assert_eq!(fs::read_to_string(&target).expect("read token"), token);
        #[cfg(unix)]
        assert_eq!(mode_of(&target), 0o600, "fresh token file must be 0600");
        assert_eq!(
            dir_entries(dir.path()),
            vec!["token".to_string()],
            "no temp leftovers after a successful write"
        );
    }

    #[test]
    fn existing_token_is_never_replaced() {
        let dir = tempdir();
        let target = dir.path().join("token");
        let first = Config::generate_token();
        Config::write_token_file(&target, &first).expect("first write");

        let err = Config::write_token_file(&target, &Config::generate_token())
            .expect_err("a second write must refuse");
        match err {
            SecretWriteError::TargetExists { path } => assert_eq!(path, target),
            other => panic!("expected typed SecretWriteError::TargetExists, got: {other:?}"),
        }

        assert_eq!(
            fs::read_to_string(&target).expect("read token"),
            first,
            "the published token is untouched"
        );
        assert_eq!(
            dir_entries(dir.path()),
            vec!["token".to_string()],
            "no temp leftovers after a refused write"
        );
    }

    #[test]
    fn temp_collision_is_typed_refusal_and_nothing_is_clobbered() {
        let dir = tempdir();
        let target = dir.path().join("token");
        fs::write(&target, "old-token-complete").expect("seed target");
        let tmp = dir.path().join(".token.tmp.pinned");
        fs::write(&tmp, "not-ours").expect("seed temp");

        let err = write_secret_exclusive(&target, &tmp, "new-secret")
            .expect_err("collision must refuse");
        match err {
            SecretWriteError::TempExists { path } => assert_eq!(path, tmp),
            other => panic!("expected typed SecretWriteError::TempExists, got: {other:?}"),
        }

        assert_eq!(
            fs::read_to_string(&target).expect("read"),
            "old-token-complete",
            "target untouched on temp collision"
        );
        assert_eq!(
            fs::read_to_string(&tmp).expect("read temp"),
            "not-ours",
            "foreign temp never clobbered or removed"
        );
    }

    #[test]
    fn failure_after_write_leaves_no_partial_secret_and_cleans_temp() {
        // Simulate a failure at the last step: the temp gets fully written +
        // fsynced, then link(2) fails because the target's directory does not
        // exist. The error must be typed and no temp left behind.
        let dir = tempdir();
        let target = dir.path().join("no-such-dir").join("token");
        let tmp = dir.path().join(".token.tmp.pinned");

        let err = write_secret_exclusive(&target, &tmp, "written-but-never-visible")
            .expect_err("publishing into a missing directory must fail");
        match err {
            SecretWriteError::Publish {
                tmp: e_tmp,
                target: e_target,
                ..
            } => {
                assert_eq!(e_tmp, tmp);
                assert_eq!(e_target, target);
            }
            other => panic!("expected typed SecretWriteError::Publish, got: {other:?}"),
        }

        assert!(
            dir_entries(dir.path()).is_empty(),
            "temp must be cleaned up — no partial secret left behind"
        );
    }

    #[test]
    fn missing_temp_directory_is_typed_create_failure_target_untouched() {
        let dir = tempdir();
        let target = dir.path().join("token");
        fs::write(&target, "old-token-complete").expect("seed");
        let tmp = dir.path().join("no-such-dir").join(".token.tmp");

        let err = write_secret_exclusive(&target, &tmp, "new-secret")
            .expect_err("missing temp directory must fail");
        match err {
            SecretWriteError::CreateTemp { path, .. } => assert_eq!(path, tmp),
            other => panic!("expected typed SecretWriteError::CreateTemp, got: {other:?}"),
        }

        assert_eq!(
            fs::read_to_string(&target).expect("read"),
            "old-token-complete",
            "target untouched on create failure"
        );
        assert_eq!(
            dir_entries(dir.path()),
            vec!["token".to_string()],
            "nothing created"
        );
    }

    #[test]
    fn parentless_target_is_typed_refusal() {
        let err = Config::write_token_file(Path::new("/"), "deadbeef")
            .expect_err("a path without a parent directory must refuse");
        match err {
            SecretWriteError::NoParentDir { path } => assert_eq!(path, PathBuf::from("/")),
            other => panic!("expected typed SecretWriteError::NoParentDir, got: {other:?}"),
        }
    }

    // ── U-219: token loading ──

    fn load_err(path: &Path) -> SecretReadError {
        Config::load_token_file(path).expect_err("must refuse")
    }

    #[test]
    fn first_start_creates_and_later_starts_reuse_the_token() {
        let dir = tempdir();
        let data_dir = dir.path().join("reader");
        let first = Config::load_in(data_dir.clone()).expect("first start");
        assert_eq!(first.token.len(), TOKEN_LEN);
        #[cfg(unix)]
        assert_eq!(mode_of(&first.token_path), 0o600);
        let second = Config::load_in(data_dir.clone()).expect("second start");
        assert_eq!(second.token, first.token);
        assert_eq!(dir_entries(&data_dir), vec!["token".to_string()]);
    }

    #[test]
    fn incomplete_or_foreign_contents_are_refused_and_kept() {
        let token = Config::generate_token();
        let cases = [
            String::new(),
            "  \n".to_string(),
            token[..8].to_string(),
            token[..TOKEN_LEN - 1].to_string(),
            format!("{token}0"),
            format!("{token}\n{token}\n"),
            format!("{}g", &token[..TOKEN_LEN - 1]),
            format!("{token}{}", " ".repeat(TOKEN_FILE_MAX as usize)),
        ];
        for contents in cases {
            let dir = tempdir();
            let path = dir.path().join("token");
            fs::write(&path, &contents).expect("seed");
            assert!(
                matches!(load_err(&path), SecretReadError::Malformed { .. }),
                "accepted {} bytes",
                contents.len()
            );
            // A start must refuse too, not quietly generate a new token.
            Config::load_in(dir.path().to_path_buf()).expect_err("start must refuse");
            assert_eq!(fs::read_to_string(&path).expect("read"), contents);
        }
    }

    #[test]
    fn trailing_newline_is_accepted() {
        let dir = tempdir();
        let path = dir.path().join("token");
        let token = Config::generate_token();
        fs::write(&path, format!("{token}\n")).expect("seed");
        assert_eq!(Config::load_token_file(&path).expect("load"), token);
    }

    #[test]
    fn directory_and_missing_paths_are_typed_refusals() {
        let dir = tempdir();
        assert!(matches!(
            load_err(&dir.path().join("absent")),
            SecretReadError::Missing { .. }
        ));
        fs::create_dir(dir.path().join("token")).expect("mkdir");
        assert!(matches!(
            load_err(&dir.path().join("token")),
            SecretReadError::NotRegularFile { .. }
        ));
        Config::load_in(dir.path().to_path_buf()).expect_err("start must refuse");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_refused_whether_or_not_they_resolve() {
        let dir = tempdir();
        let elsewhere = dir.path().join("elsewhere");
        for resolves in [false, true] {
            if resolves {
                fs::write(&elsewhere, Config::generate_token()).expect("seed");
            }
            let data_dir = dir.path().join(format!("reader-{resolves}"));
            fs::create_dir(&data_dir).expect("mkdir");
            let link = data_dir.join("token");
            std::os::unix::fs::symlink(&elsewhere, &link).expect("symlink");

            assert!(matches!(
                load_err(&link),
                SecretReadError::NotRegularFile { .. }
            ));
            Config::load_in(data_dir.clone()).expect_err("start must refuse");
            assert_eq!(elsewhere.exists(), resolves, "nothing written through");
            assert_eq!(dir_entries(&data_dir), vec!["token".to_string()]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn special_files_are_refused_without_blocking() {
        let dir = tempdir();
        let path = dir.path().join("token");
        // Opening a FIFO that nobody writes to would block forever.
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed");
        assert!(matches!(
            load_err(&path),
            SecretReadError::NotRegularFile { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn loose_permissions_are_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o644, 0o640, 0o666, 0o604] {
            let dir = tempdir();
            let path = dir.path().join("token");
            let token = Config::generate_token();
            fs::write(&path, &token).expect("seed");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("loosen");
            assert_eq!(Config::load_token_file(&path).expect("load"), token);
            assert_eq!(mode_of(&path), 0o600, "from {mode:o}");
        }
    }

    #[test]
    fn a_start_survives_leftovers_of_a_killed_start() {
        // Killed before publication: only a temp exists.
        let dir = tempdir();
        let leftover = dir.path().join(".token.tmp.1.1.0");
        fs::write(&leftover, "partial").expect("seed");
        let config = Config::load_in(dir.path().to_path_buf()).expect("start");
        assert_eq!(config.token.len(), TOKEN_LEN);
        assert_eq!(fs::read_to_string(&leftover).expect("read"), "partial");

        // Killed after publication: the temp is a second link to the token.
        let dir = tempdir();
        let token = Config::generate_token();
        let leftover = dir.path().join(".token.tmp.1.1.0");
        fs::write(&leftover, &token).expect("seed");
        fs::hard_link(&leftover, dir.path().join("token")).expect("link");
        let config = Config::load_in(dir.path().to_path_buf()).expect("start");
        assert_eq!(config.token, token);
    }

    // Concurrent first starts, as real processes: the parent test runs this
    // test binary eight times, each child selecting `token_start_child`.

    const CHILD_DIR_ENV: &str = "TALLOW_READER_TEST_TOKEN_DIR";
    const CHILD_ID_ENV: &str = "TALLOW_READER_TEST_CHILD_ID";

    fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !done() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Does nothing unless started by `eight_concurrent_processes_share_one_token`.
    #[test]
    fn token_start_child() {
        let (Some(root), Ok(id)) = (std::env::var_os(CHILD_DIR_ENV), std::env::var(CHILD_ID_ENV))
        else {
            return;
        };
        let root = PathBuf::from(root);
        fs::write(root.join(format!("ready-{id}")), "").expect("ready");
        wait_until("start signal", || root.join("go").exists());
        let config = Config::load_in(root.join("reader")).expect("start");
        fs::write(root.join(format!("token-{id}")), config.token).expect("report");
    }

    #[test]
    fn eight_concurrent_processes_share_one_token() {
        const STARTERS: usize = 8;
        let root = tempdir();
        let children: Vec<_> = (0..STARTERS)
            .map(|id| {
                std::process::Command::new(std::env::current_exe().expect("test binary"))
                    .args(["config::tests::token_start_child", "--exact"])
                    .env(CHILD_DIR_ENV, root.path())
                    .env(CHILD_ID_ENV, id.to_string())
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .expect("spawn starter")
            })
            .collect();
        wait_until("all starters ready", || {
            (0..STARTERS).all(|id| root.path().join(format!("ready-{id}")).exists())
        });
        fs::write(root.path().join("go"), "").expect("go");
        for mut child in children {
            assert!(child.wait().expect("wait").success(), "starter failed");
        }

        let data_dir = root.path().join("reader");
        let saved = Config::load_token_file(&data_dir.join("token")).expect("saved token");
        for id in 0..STARTERS {
            let seen = fs::read_to_string(root.path().join(format!("token-{id}"))).expect("report");
            assert_eq!(seen, saved, "starter {id} kept a different token");
        }
        assert_eq!(
            dir_entries(&data_dir),
            vec!["token".to_string()],
            "no temp leftovers"
        );
    }
}
