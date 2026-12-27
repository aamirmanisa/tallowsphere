use std::process::ExitCode;

use tallow_ledger::core_verify::run_selftest_outputs;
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
        CliAction::CoreSelftest(path) => {
            let tsv = match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {err}", path.display());
                    return ExitCode::from(1);
                }
            };
            match run_selftest_outputs(&tsv) {
                Ok(lines) => {
                    for line in lines {
                        println!("{line}");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::from(1)
                }
            }
        }
        CliAction::Unknown(arg) => {
            eprintln!("error: unknown argument `{arg}`");
            eprint!("{}", help_text());
            ExitCode::from(2)
        }
    }
}
