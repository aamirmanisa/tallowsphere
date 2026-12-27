//! Ultra-light offline double-entry ledger and SHA-256 content-addressed receipt vault.

pub mod budget;
pub mod core_verify;
pub mod extract;
pub mod journal;
pub mod link;
pub mod mcp;
pub use tallow_money as money;
#[cfg(feature = "pq-vault")]
pub mod pq_vault;
pub mod rules;
pub mod tui;
pub mod vault;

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
        "\
{NAME} {VERSION}
Offline double-entry ledger and SHA-256 content-addressed receipt vault.

USAGE:
    {NAME} [OPTIONS]
    {NAME} <COMMAND> [ARGS]

COMMANDS:
    init [dir] [--json]                         Initialize a new vault (default: .)
    ingest <file> [--vault <dir>] [--json]      Store receipt in vault & stage metadata
    add --date <YYYY-MM-DD> --desc <text>
        --debit <acct> --credit <acct>
        --amount <amt> [--commodity <code>]
        [--receipt <sha256>] [--vault <dir>]
        [--json]                                Append a balanced transaction
    import <file.csv> --account <acct>
        [--map <profile.toml>] [--vault <dir>]
        [--auto-attach-exact] [--dry-run]
        [--json]                                Import bank CSV rows with dedup & rules
    check [--vault <dir>] [--verify-core <bin>]
          [--json]                              Verify balances, blob hashes, and perms
    bal [--vault <dir>] [--json]                Show account balances
    reg [--vault <dir>] [--json]                Show transaction register
    networth [--vault <dir>] [--json]           Show per-commodity net worth
    budget [--month YYYY-MM] [--vault <dir>]
           [--json]                             Show monthly budget status with rollover
    goals [--vault <dir>] [--json]              Show virtual savings goal progress
    recurring [--vault <dir>]
              [--confirm <id:YYYY-MM>]
              [--skip <id:YYYY-MM>]
              [--today YYYY-MM-DD] [--json]     List, confirm, or skip recurring items
    tui [--vault <dir>]                         Launch interactive 6-tab split-pane TUI
    mcp [--vault <dir>]                         Run read-only MCP stdio JSON-RPC 2.0 server{pq_help}

OPTIONS:
    --core-selftest <PATH>                      Run parity vectors TSV and print outputs
    -h, --help                                  Print help information
    -V, --version                               Print version information
",
        pq_help = if cfg!(feature = "pq-vault") {
            "\n    vault-seal <in> <out>                       Encrypt file (TALLOW_LEDGER_PASSPHRASE env)\n    vault-open <in> <out>                       Decrypt file (TALLOW_LEDGER_PASSPHRASE env)\n    blind-id <hex-key-64> <digest>              Compute keyed BLAKE3 blind identifier"
        } else {
            ""
        }
    )
}

/// Parsed arguments for the `add` CLI subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddArgs {
    /// Vault root directory (defaults to `.`).
    pub vault: PathBuf,
    /// Transaction date (`YYYY-MM-DD`).
    pub date: String,
    /// Transaction payee/description.
    pub desc: String,
    /// Debit account name.
    pub debit: String,
    /// Credit account name.
    pub credit: String,
    /// Positive or signed decimal amount string.
    pub amount: String,
    /// Optional explicit commodity code (defaults to vault `default_commodity`).
    pub commodity: Option<String>,
    /// Optional SHA-256 receipt digest to link.
    pub receipt: Option<String>,
    /// Emit machine-readable JSON envelope on stdout.
    pub json: bool,
}

/// Parsed arguments for the `import` CLI subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportArgs {
    /// Path to the bank CSV file to import.
    pub file: PathBuf,
    /// Target bank/card account receiving the signed CSV row amounts.
    pub account: String,
    /// Optional path to a TOML [`rules::CsvProfile`] mapping file.
    pub map: Option<PathBuf>,
    /// Vault root directory (defaults to `.`).
    pub vault: PathBuf,
    /// Automatically attach exact receipt matches within 3 days (`vendor >= 9000 bp`).
    pub auto_attach_exact: bool,
    /// Preview import plan without appending to `ledger.journal`.
    pub dry_run: bool,
    /// Emit machine-readable JSON envelope on stdout.
    pub json: bool,
}

/// Parsed arguments for the `recurring` CLI subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecurringArgs {
    /// Vault root directory (defaults to `.`).
    pub vault: PathBuf,
    /// Optional `<id>:<YYYY-MM>` period to confirm and post to `ledger.journal`.
    pub confirm: Option<String>,
    /// Optional `<id>:<YYYY-MM>` period to record as skipped in `recurring.toml`.
    pub skip: Option<String>,
    /// Optional override for today's date (`YYYY-MM-DD`).
    pub today: Option<String>,
    /// Emit machine-readable JSON envelope on stdout.
    pub json: bool,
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
    /// Initialize a vault directory tree.
    Init { dir: PathBuf, json: bool },
    /// Ingest a file into the content-addressed vault.
    Ingest {
        file: PathBuf,
        vault: PathBuf,
        json: bool,
    },
    /// Append a balanced double-entry transaction.
    Add(AddArgs),
    /// Import bank CSV rows using merchant rules, dedup fingerprints, and receipt matching.
    Import(ImportArgs),
    /// Run vault & journal integrity checks (optionally cross-checking via `tallow-core`).
    Check {
        vault: PathBuf,
        verify_core: Option<PathBuf>,
        json: bool,
    },
    /// Print per-account, per-commodity balances.
    Bal { vault: PathBuf, json: bool },
    /// Print transaction register.
    Reg { vault: PathBuf, json: bool },
    /// Print per-commodity net worth.
    NetWorth { vault: PathBuf, json: bool },
    /// Print monthly budget status with rollover.
    Budget {
        vault: PathBuf,
        month: Option<String>,
        json: bool,
    },
    /// Print derived virtual savings goals progress.
    Goals { vault: PathBuf, json: bool },
    /// List pending recurring items, confirm one into the journal, or skip one.
    Recurring(RecurringArgs),
    /// Launch interactive 6-tab split-pane TUI.
    Tui { vault: PathBuf },
    /// Run strictly read-only MCP stdio JSON-RPC 2.0 server.
    Mcp { vault: PathBuf },
    /// Encrypt a file into a `TLVQ1\0` envelope using `TALLOW_LEDGER_PASSPHRASE`.
    #[cfg(feature = "pq-vault")]
    VaultSeal { input: PathBuf, output: PathBuf },
    /// Decrypt a `TLVQ1\0` envelope using `TALLOW_LEDGER_PASSPHRASE`.
    #[cfg(feature = "pq-vault")]
    VaultOpen { input: PathBuf, output: PathBuf },
    /// Compute a keyed BLAKE3 blind identifier from a 64-hex-char key and digest.
    #[cfg(feature = "pq-vault")]
    BlindId { key_hex: String, digest: String },
    /// Unknown or malformed argument supplied; print error and exit 2.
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
    let Some(first) = iter.next() else {
        return CliAction::Help;
    };
    let rest: Vec<String> = iter.collect();

    match first.as_str() {
        "-V" | "--version" => CliAction::Version,
        "-h" | "--help" => CliAction::Help,
        "--core-selftest" => match rest.as_slice() {
            [path] if !path.is_empty() => CliAction::CoreSelftest(PathBuf::from(path)),
            _ => CliAction::Unknown("--core-selftest (missing path)".to_owned()),
        },
        "init" => parse_init(&rest),
        "ingest" => parse_ingest(&rest),
        "add" => parse_add(&rest),
        "import" => parse_import(&rest),
        "check" => parse_check(&rest),
        "bal" => parse_vault_only(&rest, |vault, json| CliAction::Bal { vault, json }),
        "reg" => parse_vault_only(&rest, |vault, json| CliAction::Reg { vault, json }),
        "networth" => parse_vault_only(&rest, |vault, json| CliAction::NetWorth { vault, json }),
        "budget" => parse_budget(&rest),
        "goals" => parse_vault_only(&rest, |vault, json| CliAction::Goals { vault, json }),
        "recurring" => parse_recurring(&rest),
        "tui" => parse_vault_path_only(&rest, |vault| CliAction::Tui { vault }),
        "mcp" => parse_vault_path_only(&rest, |vault| CliAction::Mcp { vault }),
        #[cfg(feature = "pq-vault")]
        "vault-seal" => match rest.as_slice() {
            [input, output] if !input.is_empty() && !output.is_empty() => CliAction::VaultSeal {
                input: PathBuf::from(input),
                output: PathBuf::from(output),
            },
            _ => CliAction::Unknown("vault-seal (expected <in> <out>)".to_owned()),
        },
        #[cfg(feature = "pq-vault")]
        "vault-open" => match rest.as_slice() {
            [input, output] if !input.is_empty() && !output.is_empty() => CliAction::VaultOpen {
                input: PathBuf::from(input),
                output: PathBuf::from(output),
            },
            _ => CliAction::Unknown("vault-open (expected <in> <out>)".to_owned()),
        },
        #[cfg(feature = "pq-vault")]
        "blind-id" => match rest.as_slice() {
            [key_hex, digest] if !key_hex.is_empty() && !digest.is_empty() => CliAction::BlindId {
                key_hex: key_hex.clone(),
                digest: digest.clone(),
            },
            _ => CliAction::Unknown("blind-id (expected <hex-key-64> <digest>)".to_owned()),
        },
        _ => CliAction::Unknown(first),
    }
}

fn parse_vault_path_only<F>(args: &[String], build: F) -> CliAction
where
    F: FnOnce(PathBuf) -> CliAction,
{
    let mut vault = PathBuf::from(".");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 1;
    }
    build(vault)
}

fn parse_init(args: &[String]) -> CliAction {
    let mut dir: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            flag if flag.starts_with('-') => return CliAction::Unknown(flag.to_owned()),
            val if dir.is_none() => dir = Some(PathBuf::from(val)),
            extra => return CliAction::Unknown(extra.to_owned()),
        }
        i += 1;
    }
    CliAction::Init {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        json,
    }
}

fn parse_ingest(args: &[String]) -> CliAction {
    let mut file: Option<PathBuf> = None;
    let mut vault = PathBuf::from(".");
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            flag if flag.starts_with('-') => return CliAction::Unknown(flag.to_owned()),
            val if file.is_none() => file = Some(PathBuf::from(val)),
            extra => return CliAction::Unknown(extra.to_owned()),
        }
        i += 1;
    }
    let Some(file) = file else {
        return CliAction::Unknown("ingest (missing file path)".to_owned());
    };
    CliAction::Ingest { file, vault, json }
}

fn parse_add(args: &[String]) -> CliAction {
    let mut vault = PathBuf::from(".");
    let mut date: Option<String> = None;
    let mut desc: Option<String> = None;
    let mut debit: Option<String> = None;
    let mut credit: Option<String> = None;
    let mut amount: Option<String> = None;
    let mut commodity: Option<String> = None;
    let mut receipt: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--json" {
            json = true;
            i += 1;
            continue;
        }
        let next_val = || -> Option<String> {
            let v = args.get(i + 1)?;
            if v.is_empty() { None } else { Some(v.clone()) }
        };
        match flag {
            "--vault" => match next_val() {
                Some(v) => vault = PathBuf::from(v),
                None => return CliAction::Unknown("--vault (missing value)".to_owned()),
            },
            "--date" => match next_val() {
                Some(v) => date = Some(v),
                None => return CliAction::Unknown("--date (missing value)".to_owned()),
            },
            "--desc" => match next_val() {
                Some(v) => desc = Some(v),
                None => return CliAction::Unknown("--desc (missing value)".to_owned()),
            },
            "--debit" => match next_val() {
                Some(v) => debit = Some(v),
                None => return CliAction::Unknown("--debit (missing value)".to_owned()),
            },
            "--credit" => match next_val() {
                Some(v) => credit = Some(v),
                None => return CliAction::Unknown("--credit (missing value)".to_owned()),
            },
            "--amount" => match next_val() {
                Some(v) => amount = Some(v),
                None => return CliAction::Unknown("--amount (missing value)".to_owned()),
            },
            "--commodity" => match next_val() {
                Some(v) => commodity = Some(v),
                None => return CliAction::Unknown("--commodity (missing value)".to_owned()),
            },
            "--receipt" => match next_val() {
                Some(v) => receipt = Some(v),
                None => return CliAction::Unknown("--receipt (missing value)".to_owned()),
            },
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 2;
    }

    let Some(date) = date else {
        return CliAction::Unknown("add (missing --date)".to_owned());
    };
    let Some(desc) = desc else {
        return CliAction::Unknown("add (missing --desc)".to_owned());
    };
    let Some(debit) = debit else {
        return CliAction::Unknown("add (missing --debit)".to_owned());
    };
    let Some(credit) = credit else {
        return CliAction::Unknown("add (missing --credit)".to_owned());
    };
    let Some(amount) = amount else {
        return CliAction::Unknown("add (missing --amount)".to_owned());
    };

    CliAction::Add(AddArgs {
        vault,
        date,
        desc,
        debit,
        credit,
        amount,
        commodity,
        receipt,
        json,
    })
}

fn parse_import(args: &[String]) -> CliAction {
    let mut file: Option<PathBuf> = None;
    let mut account: Option<String> = None;
    let mut map: Option<PathBuf> = None;
    let mut vault = PathBuf::from(".");
    let mut auto_attach_exact = false;
    let mut dry_run = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--auto-attach-exact" => {
                auto_attach_exact = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--account" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--account (missing value)".to_owned());
                };
                account = Some(v.clone());
                i += 1;
            }
            "--map" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--map (missing path)".to_owned());
                };
                map = Some(PathBuf::from(v));
                i += 1;
            }
            "--vault" => {
                i += 1;
                let Some(v) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(v);
                i += 1;
            }
            other if other.starts_with('-') => return CliAction::Unknown(other.to_owned()),
            val if file.is_none() => {
                file = Some(PathBuf::from(val));
                i += 1;
            }
            extra => return CliAction::Unknown(extra.to_owned()),
        }
    }

    let Some(file) = file else {
        return CliAction::Unknown("import (missing CSV file path)".to_owned());
    };
    let Some(account) = account else {
        return CliAction::Unknown("import (missing --account)".to_owned());
    };

    CliAction::Import(ImportArgs {
        file,
        account,
        map,
        vault,
        auto_attach_exact,
        dry_run,
        json,
    })
}

fn parse_check(args: &[String]) -> CliAction {
    let mut vault = PathBuf::from(".");
    let mut verify_core: Option<PathBuf> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            "--verify-core" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--verify-core (missing path)".to_owned());
                };
                verify_core = Some(PathBuf::from(val));
            }
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 1;
    }
    CliAction::Check {
        vault,
        verify_core,
        json,
    }
}

fn parse_vault_only<F>(args: &[String], build: F) -> CliAction
where
    F: FnOnce(PathBuf, bool) -> CliAction,
{
    let mut vault = PathBuf::from(".");
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 1;
    }
    build(vault, json)
}

fn parse_budget(args: &[String]) -> CliAction {
    let mut vault = PathBuf::from(".");
    let mut month: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            "--month" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--month (missing YYYY-MM)".to_owned());
                };
                month = Some(val.clone());
            }
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 1;
    }
    CliAction::Budget { vault, month, json }
}

fn parse_recurring(args: &[String]) -> CliAction {
    let mut vault = PathBuf::from(".");
    let mut confirm: Option<String> = None;
    let mut skip: Option<String> = None;
    let mut today: Option<String> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--vault" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--vault (missing path)".to_owned());
                };
                vault = PathBuf::from(val);
            }
            "--confirm" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--confirm (missing id:YYYY-MM)".to_owned());
                };
                confirm = Some(val.clone());
            }
            "--skip" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--skip (missing id:YYYY-MM)".to_owned());
                };
                skip = Some(val.clone());
            }
            "--today" => {
                i += 1;
                let Some(val) = args.get(i).filter(|s| !s.is_empty()) else {
                    return CliAction::Unknown("--today (missing YYYY-MM-DD)".to_owned());
                };
                today = Some(val.clone());
            }
            other => return CliAction::Unknown(other.to_owned()),
        }
        i += 1;
    }
    if confirm.is_some() && skip.is_some() {
        return CliAction::Unknown(
            "recurring (--confirm and --skip are mutually exclusive)".to_owned(),
        );
    }
    CliAction::Recurring(RecurringArgs {
        vault,
        confirm,
        skip,
        today,
        json,
    })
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

    #[test]
    fn parse_args_handles_tui_subcommand() {
        assert_eq!(
            parse_args(["tui"]),
            CliAction::Tui {
                vault: PathBuf::from(".")
            }
        );
        assert_eq!(
            parse_args(["tui", "--vault", "/tmp/my-vault"]),
            CliAction::Tui {
                vault: PathBuf::from("/tmp/my-vault")
            }
        );
        assert_eq!(
            parse_args(["tui", "--vault"]),
            CliAction::Unknown("--vault (missing path)".to_owned())
        );
    }

    #[test]
    fn parse_args_handles_mcp_subcommand() {
        assert_eq!(
            parse_args(["mcp"]),
            CliAction::Mcp {
                vault: PathBuf::from(".")
            }
        );
        assert_eq!(
            parse_args(["mcp", "--vault", "/tmp/my-vault"]),
            CliAction::Mcp {
                vault: PathBuf::from("/tmp/my-vault")
            }
        );
        assert_eq!(
            parse_args(["mcp", "--vault"]),
            CliAction::Unknown("--vault (missing path)".to_owned())
        );
    }

    #[cfg(feature = "pq-vault")]
    #[test]
    fn parse_args_handles_pq_vault_subcommands() {
        assert_eq!(
            parse_args(["vault-seal", "in.bin", "out.enc"]),
            CliAction::VaultSeal {
                input: PathBuf::from("in.bin"),
                output: PathBuf::from("out.enc"),
            }
        );
        assert_eq!(
            parse_args(["vault-open", "in.enc", "out.bin"]),
            CliAction::VaultOpen {
                input: PathBuf::from("in.enc"),
                output: PathBuf::from("out.bin"),
            }
        );
        let key = "a".repeat(64);
        assert_eq!(
            parse_args(["blind-id", key.as_str(), "deadbeef"]),
            CliAction::BlindId {
                key_hex: key,
                digest: "deadbeef".to_owned(),
            }
        );
    }
}
