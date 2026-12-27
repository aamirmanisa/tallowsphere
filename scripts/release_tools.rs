// Standalone release gates: no engine build, Python runtime, or network.
#[path = "../src/gate/release_body.rs"]
mod release_body;
#[path = "../src/gate/release_cli.rs"]
mod release_cli;
#[path = "../src/gate/test_summary.rs"]
mod test_summary;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = match std::env::current_dir() {
        Ok(root) => root,
        Err(error) => {
            eprintln!("release-tools: {error}");
            std::process::exit(1);
        }
    };
    let code = match args.first().map(String::as_str) {
        Some("release-body") => release_cli::run_release_body(&root, &args[1..]),
        Some("test-summary") => release_cli::run_test_summary(&root, &args[1..]),
        _ => {
            eprintln!("usage: release-tools <release-body|test-summary> [args]");
            64
        }
    };
    std::process::exit(code);
}
