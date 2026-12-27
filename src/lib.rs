//! Ultra-light offline double-entry ledger and SHA-256 content-addressed receipt vault.

pub mod core_verify;
pub mod journal;
pub mod link;
pub mod money;

use std::path::PathBuf;

/// Crate name as defined in `Cargo.toml`.
pub const NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version as defined in `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the formatted version string (`tallow-ledger X.Y.Z`).
#[must_use]
pub fn version_string() -> String {
    format!("{NAME} {VERSION}")
}

/// Returns concise CLI usage text.
#[must_use]
pub fn help_text() -> String {
    format!(
        "{NAME} {VERSION}\nOffline double-entry ledger and SHA-256 content-addressed receipt vault.\n\nUSAGE:\n    {NAME} [OPTIONS]\n\nOPTIONS:\n    --core-selftest <PATH>    Run parity vectors TSV and print canonical outputs\n    -h, --help                Print help information\n    -V, --version             Print version information\n"
    )
}

/// Parsed top-level CLI action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    /// Print version string and exit 0.
    Version,
    /// Print help text and exit 0.
    Help,
    /// Run built-in parity selftest vectors and print canonical outputs.
    CoreSelftest(PathBuf),
    /// Unknown argument supplied; print error and exit non-zero.
    Unknown(String),
}

/// Parses command-line arguments (excluding `argv[0]`) with zero external parser crates.
#[must_use]
pub fn parse_args<I, S>(args: I) -> CliAction
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into);
    match iter.next() {
        None => CliAction::Help,
        Some(flag) => match flag.as_str() {
            "-V" | "--version" => CliAction::Version,
            "-h" | "--help" => CliAction::Help,
            "--core-selftest" => match iter.next() {
                Some(path) if !path.is_empty() => CliAction::CoreSelftest(PathBuf::from(path)),
                _ => CliAction::Unknown("--core-selftest (missing path)".to_owned()),
            },
            _ => CliAction::Unknown(flag),
        },
    }
}

/// Disables OS core dumps on supported 64-bit Unix targets (`RLIMIT_CORE = 0`).
///
/// Reducing the core-dump limit at startup prevents sensitive ledger data or
/// receipt text from being written to disk if the process aborts unexpectedly.
/// Returns `Ok(())` on success (or as a no-op on non-Unix / unsupported targets),
/// or `Err(rc)` with the raw return code if `setrlimit` fails.
#[cfg(all(
    unix,
    target_pointer_width = "64",
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
))]
pub fn disable_core_dumps() -> Result<(), i32> {
    #[repr(C)]
    struct Rlimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    const RLIMIT_CORE: i32 = 4;

    unsafe extern "C" {
        fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
    }

    let zero = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };

    // SAFETY: `zero` is a valid, properly aligned `#[repr(C)]` `rlimit` matching
    // the 64-bit ABI (`rlim_t = u64`, `RLIMIT_CORE = 4`) on Linux, macOS, and BSDs,
    // and remains live for the duration of the synchronous `setrlimit` call.
    let rc = unsafe { setrlimit(RLIMIT_CORE, &zero) };
    if rc == 0 { Ok(()) } else { Err(rc) }
}

/// No-op fallback on platforms without a verified `setrlimit` ABI mapping.
#[cfg(not(all(
    unix,
    target_pointer_width = "64",
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )
)))]
pub fn disable_core_dumps() -> Result<(), i32> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_string_includes_package_name_and_version() {
        let s = version_string();
        assert!(s.contains("tallow-ledger"), "got: {s}");
        assert!(s.contains(env!("CARGO_PKG_VERSION")), "got: {s}");
    }

    #[test]
    fn parse_args_handles_help_version_and_unknown() {
        assert_eq!(parse_args(Vec::<String>::new()), CliAction::Help);
        assert_eq!(parse_args(["--help"]), CliAction::Help);
        assert_eq!(parse_args(["-h"]), CliAction::Help);
        assert_eq!(parse_args(["--version"]), CliAction::Version);
        assert_eq!(parse_args(["-V"]), CliAction::Version);
        assert_eq!(
            parse_args(["--bogus"]),
            CliAction::Unknown("--bogus".to_owned())
        );
    }

    #[test]
    fn disable_core_dumps_succeeds() {
        assert_eq!(disable_core_dumps(), Ok(()));
    }
}
