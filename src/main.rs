use std::process::ExitCode;

use tallow_ledger::{CliAction, disable_core_dumps, help_text, parse_args, version_string};

fn main() -> ExitCode {
    let _ = disable_core_dumps();

    match parse_args(std::env::args().skip(1)) {
        CliAction::Version => {
            println!("{}", version_string());
            ExitCode::SUCCESS
        }
        CliAction::Help => {
            print!("{}", help_text());
            ExitCode::SUCCESS
        }
        CliAction::Unknown(arg) => {
            eprintln!("error: unknown argument `{arg}`");
            eprint!("{}", help_text());
            ExitCode::from(2)
        }
    }
}
