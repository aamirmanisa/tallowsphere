//! `tallowx`: verified copy, move, pack and device-to-device transfer.
//!
//! The tool is a Tallow program. This crate embeds its source and the engine
//! that runs it in one executable, replacing the shell launcher that had to
//! find an engine on `PATH` and probe what it could do. The behaviour lives in
//! `tallowx.tl`; this file only chooses how to run it.
//!
//! Two planes run the same source:
//!
//! * **interpreter** is always present, and is the only plane that can run
//!   `send`, `receive` and `discover` (`process.spawn` and `QuicSession` have no
//!   native lowering).
//! * **native** is present with the `native` feature: `build.rs` compiles
//!   `tallowx.tl` ahead of time and links it here.
//!
//! `TALLOWX_PLANE=auto|native|interpret` picks one; `auto` prefers native.

mod interpreter;
#[cfg(feature = "native")]
mod native;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

/// The engine's own allocator, for the interpreter's many small allocations.
///
/// Not used with `native`: compiled Tallow code grows arrays with the C
/// `realloc`, including arrays the runtime allocated through Rust. That is only
/// sound while Rust allocates with the C allocator too, so a `native` build
/// keeps the system allocator.
#[cfg(not(feature = "native"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Exit status for a usage error, matching `tallowx.tl`.
const USAGE: u8 = 2;

/// Stack for the thread that runs the program, and the default for threads the
/// program starts. Both match `tallow run`: the evaluator recurses on the
/// native stack, and std's 2 MiB default overflows at realistic depths.
const MAIN_STACK: usize = 64 * 1024 * 1024;
const TASK_STACK: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Plane {
    Native,
    Interpreter,
}

impl Plane {
    /// The value `tallowx.tl` reads to pick its small-file fast path.
    fn name(self) -> &'static str {
        match self {
            Plane::Native => "native",
            Plane::Interpreter => "interpret",
        }
    }
}

/// `send`, `receive` and `discover` live in a separate program.
fn is_network_command(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("send" | "receive" | "discover")
    )
}

fn choose_plane(requested: Option<&str>, network: bool) -> Result<Plane, String> {
    let has_native = cfg!(feature = "native");
    match requested {
        // A network command has only one plane, whatever was asked for.
        None | Some("" | "auto" | "native" | "interpret") if network => Ok(Plane::Interpreter),
        None | Some("" | "auto") if has_native => Ok(Plane::Native),
        None | Some("" | "auto" | "interpret") => Ok(Plane::Interpreter),
        Some("native") if has_native => Ok(Plane::Native),
        Some("native") => Err(
            "TALLOWX_PLANE=native, but this binary was built without the `native` feature".into(),
        ),
        Some(other) => Err(format!(
            "unknown TALLOWX_PLANE='{other}' (auto|native|interpret)"
        )),
    }
}

/// Program arguments as text. Tallow strings are UTF-8, so a name that is not
/// is refused here instead of being copied under a mangled name.
fn utf8_args(args: impl Iterator<Item = OsString>) -> Result<Vec<String>, String> {
    args.map(|arg| {
        arg.into_string().map_err(|raw| {
            format!(
                "argument is not valid UTF-8: {}",
                PathBuf::from(raw).display()
            )
        })
    })
    .collect()
}

/// What `tallowx.tl` may use from the engine. The shell launcher probed these
/// because the engine on `PATH` could be any version. Here the engine is linked
/// in, so they are facts about this build; `interpreter::tests` runs the
/// launcher's probes and fails if one stops being true.
fn capabilities() -> [(&'static str, bool); 4] {
    [
        ("TALLOWX_CHMOD", cfg!(unix)),
        ("TALLOWX_LINK", cfg!(unix)),
        ("TALLOWX_CDC", true),
        ("TALLOWX_QUIC", true),
    ]
}

/// Path of the `tallowx-net` helper installed beside this executable.
fn wire_helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let name = format!("tallowx-net{}", std::env::consts::EXE_SUFFIX);
    let helper = exe.parent()?.join(name);
    helper.is_file().then_some(helper)
}

/// Publish the launcher-to-program contract in the environment. Every variable
/// is set or removed, so a value inherited from the caller cannot claim a
/// capability or name a helper.
///
/// # Safety
///
/// No other thread may exist yet.
unsafe fn publish_environment(plane: Plane) {
    // SAFETY: the caller guarantees this is the only thread.
    unsafe {
        std::env::set_var("TALLOWX_PLANE", plane.name());
        for (name, present) in capabilities() {
            std::env::set_var(name, if present { "1" } else { "0" });
        }
        match wire_helper() {
            Some(path) => std::env::set_var("TALLOWX_NET_HELPER", path),
            None => std::env::remove_var("TALLOWX_NET_HELPER"),
        }
        std::env::remove_var("TALLOWX_HOME");
        if std::env::var_os("RUST_MIN_STACK").is_none() {
            std::env::set_var("RUST_MIN_STACK", TASK_STACK.to_string());
        }
    }
}

fn run(plane: Plane, network: bool, args: Vec<String>) -> ExitCode {
    match plane {
        #[cfg(feature = "native")]
        Plane::Native => native::run(),
        #[cfg(not(feature = "native"))]
        Plane::Native => unreachable!("choose_plane never picks a plane that is not built in"),
        Plane::Interpreter => interpreter::run(network, args),
    }
}

/// Die quietly on a closed pipe, like other Unix tools.
///
/// Rust ignores SIGPIPE, which turns `tallowx ... | head` into a panic on the
/// next write, so this restores the default. That is enough on Linux, where the
/// signal goes to the thread that wrote. macOS may give it to another thread,
/// and then the failed write returns first and `print!` panics after all. The
/// hook ends the process with the same signal instead of a report.
#[cfg(unix)]
fn end_quietly_on_closed_pipe() {
    // SAFETY: restoring the default disposition is always valid.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let closed_pipe = panic
            .payload_as_str()
            .is_some_and(|text| text.starts_with("failed printing to std") && is_epipe(text));
        if closed_pipe {
            // SAFETY: the default action of SIGPIPE ends the process here.
            unsafe {
                libc::raise(libc::SIGPIPE);
            }
        }
        report(panic);
    }));
}

/// Whether an `io::Error` rendered into `text` is EPIPE.
#[cfg(unix)]
fn is_epipe(text: &str) -> bool {
    text.ends_with(&format!("(os error {})", libc::EPIPE))
}

fn main() -> ExitCode {
    #[cfg(unix)]
    end_quietly_on_closed_pipe();

    let requested = std::env::var("TALLOWX_PLANE").ok();
    let args = match utf8_args(std::env::args_os().skip(1)) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("tallowx: {message}");
            return ExitCode::from(USAGE);
        }
    };
    let network = is_network_command(&args);
    let plane = match choose_plane(requested.as_deref(), network) {
        Ok(plane) => plane,
        Err(message) => {
            eprintln!("tallowx: {message}");
            return ExitCode::from(USAGE);
        }
    };

    // SAFETY: no thread has been started.
    unsafe { publish_environment(plane) };

    // No core dumps (they would hold file contents), and room for many open files.
    if let Err(error) = tallow::runtime::hardening::apply_process_hardening() {
        eprintln!("tallowx: process hardening partially applied: {error}");
    }

    let worker = std::thread::Builder::new()
        .name("tallowx".into())
        .stack_size(MAIN_STACK)
        .spawn(move || run(plane, network, args));
    match worker {
        // A panic aborts in release builds and is already reported otherwise.
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        Err(error) => {
            eprintln!("tallowx: cannot start: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn only_a_closed_pipe_ends_quietly() {
        let text = |code| {
            format!(
                "failed printing to stdout: {}",
                std::io::Error::from_raw_os_error(code)
            )
        };
        assert!(is_epipe(&text(libc::EPIPE)));
        assert!(!is_epipe(&text(libc::ENOSPC)));
    }

    #[test]
    fn network_commands_always_run_on_the_interpreter() {
        for requested in [
            None,
            Some(""),
            Some("auto"),
            Some("native"),
            Some("interpret"),
        ] {
            assert_eq!(choose_plane(requested, true), Ok(Plane::Interpreter));
        }
    }

    #[test]
    fn local_commands_prefer_native_when_it_is_built_in() {
        let best = if cfg!(feature = "native") {
            Plane::Native
        } else {
            Plane::Interpreter
        };
        assert_eq!(choose_plane(None, false), Ok(best));
        assert_eq!(choose_plane(Some("auto"), false), Ok(best));
        assert_eq!(
            choose_plane(Some("interpret"), false),
            Ok(Plane::Interpreter)
        );
        assert_eq!(
            choose_plane(Some("native"), false).is_ok(),
            cfg!(feature = "native")
        );
    }

    #[test]
    fn unknown_plane_is_refused_for_every_command() {
        assert!(choose_plane(Some("jit"), false).is_err());
        assert!(choose_plane(Some("jit"), true).is_err());
    }

    #[test]
    fn network_commands_are_recognised_by_the_first_argument_only() {
        let args = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_network_command(&args(&["send", "a", "b"])));
        assert!(!is_network_command(&args(&["copy", "send", "b"])));
        assert!(!is_network_command(&[]));
    }
}
