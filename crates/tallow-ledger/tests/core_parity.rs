use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tallow_ledger::core_verify::{
    BalanceCheckItem, CoreError, eval_vector_line, run_selftest, verify_balances_via_core,
};

const VECTORS_PATH: &str = "tallow-core/vectors.tsv";
const CORE_TL_PATH: &str = "tallow-core/core.tl";

fn split_vectors(tsv: &str) -> (String, String) {
    let mut expected = Vec::new();
    let mut inputs = Vec::new();
    for line in tsv.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (exp, rest) = line
            .split_once('\t')
            .expect("each vector line must contain at least one tab");
        expected.push(exp);
        inputs.push(rest);
    }
    let exp_out = if expected.is_empty() {
        String::new()
    } else {
        format!("{}\n", expected.join("\n"))
    };
    let in_out = if inputs.is_empty() {
        String::new()
    } else {
        format!("{}\n", inputs.join("\n"))
    };
    (exp_out, in_out)
}

fn find_tallow_bin() -> Option<PathBuf> {
    if let Ok(output) = Command::new("which").arg("tallow").output()
        && output.status.success()
    {
        let p = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let fallback = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|h| h.join(".local/bin/tallow"));
    fallback.filter(|p| p.is_file())
}

fn run_tallow_batch(tallow: &Path, mode_flag: &str, input_tsv: &str) -> String {
    let mut child = Command::new(tallow)
        .args(["run", mode_flag, CORE_TL_PATH, "--", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tallow");

    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(input_tsv.as_bytes())
        .expect("write stdin");

    let output = child.wait_with_output().expect("wait tallow");
    assert!(
        output.status.success(),
        "tallow {mode_flag} failed ({}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("utf8 stdout")
}

#[test]
fn selftest_library_passes_golden_vectors() {
    let tsv = std::fs::read_to_string(VECTORS_PATH).expect("read vectors.tsv");
    let count = run_selftest(&tsv).expect("all golden vectors must pass");
    assert!(count >= 40, "expected >= 40 vectors, got {count}");
}

#[test]
fn cli_core_selftest_matches_expected_outputs() {
    let tsv = std::fs::read_to_string(VECTORS_PATH).expect("read vectors.tsv");
    let (expected_stdout, _) = split_vectors(&tsv);

    let bin = env!("CARGO_BIN_EXE_tallow-ledger");
    let output = Command::new(bin)
        .args(["--core-selftest", VECTORS_PATH])
        .output()
        .expect("run tallow-ledger --core-selftest");

    assert!(
        output.status.success(),
        "tallow-ledger --core-selftest failed ({}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let actual_stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert_eq!(actual_stdout, expected_stdout);
}

#[test]
fn cli_core_selftest_missing_path_exits_2() {
    let bin = env!("CARGO_BIN_EXE_tallow-ledger");
    let output = Command::new(bin)
        .arg("--core-selftest")
        .output()
        .expect("run tallow-ledger --core-selftest without path");
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn three_way_parity_interpret_native_rust() {
    let Some(tallow) = find_tallow_bin() else {
        eprintln!("skipping 3-way parity test: tallow binary not found");
        return;
    };

    let tsv = std::fs::read_to_string(VECTORS_PATH).expect("read vectors.tsv");
    let (expected_stdout, input_tsv) = split_vectors(&tsv);

    let bin = env!("CARGO_BIN_EXE_tallow-ledger");
    let rust_out = Command::new(bin)
        .args(["--core-selftest", VECTORS_PATH])
        .output()
        .expect("run rust selftest");
    assert!(
        rust_out.status.success(),
        "rust selftest failed: {}",
        String::from_utf8_lossy(&rust_out.stderr)
    );
    let rust_stdout = String::from_utf8(rust_out.stdout).expect("utf8 rust stdout");

    let interp_stdout = run_tallow_batch(&tallow, "--interpret", &input_tsv);
    let native_stdout = run_tallow_batch(&tallow, "--require-native", &input_tsv);

    assert_eq!(rust_stdout, expected_stdout, "rust != expected");
    assert_eq!(interp_stdout, rust_stdout, "tallow --interpret != rust");
    assert_eq!(
        native_stdout, rust_stdout,
        "tallow --require-native != rust"
    );
}

#[test]
fn verify_balances_via_compiled_core_binary() {
    let Some(tallow) = find_tallow_bin() else {
        eprintln!("skipping verify_balances_via_core test: tallow binary not found");
        return;
    };

    let status = Command::new(&tallow)
        .args(["build", CORE_TL_PATH])
        .status()
        .expect("tallow build core.tl");
    assert!(status.success(), "tallow build failed: {status}");

    let core_bin = Path::new("tallow-core/core");
    assert!(
        core_bin.is_file(),
        "expected compiled binary at tallow-core/core"
    );

    let balanced = vec![
        BalanceCheckItem {
            scale: 2,
            postings: vec![
                ("USD".to_owned(), "10.00".to_owned()),
                ("USD".to_owned(), "-10.00".to_owned()),
            ],
        },
        BalanceCheckItem {
            scale: 2,
            postings: vec![
                ("EUR".to_owned(), "5.00".to_owned()),
                ("USD".to_owned(), "12.50".to_owned()),
                ("EUR".to_owned(), "-5.00".to_owned()),
                ("USD".to_owned(), "-12.50".to_owned()),
            ],
        },
    ];
    verify_balances_via_core(core_bin, &balanced).expect("balanced items must verify");

    let unbalanced = vec![BalanceCheckItem {
        scale: 2,
        postings: vec![
            ("USD".to_owned(), "10.00".to_owned()),
            ("USD".to_owned(), "-9.99".to_owned()),
        ],
    }];
    let err =
        verify_balances_via_core(core_bin, &unbalanced).expect_err("unbalanced items must fail");
    assert!(
        err.to_string().contains("err:unbalanced:USD:0.01"),
        "unexpected error: {err}"
    );

    let extra_arg = Command::new(core_bin)
        .args(["--batch", "tallow-core/vectors.tsv"])
        .output()
        .expect("run core --batch extra-arg");
    assert!(
        !extra_arg.status.success(),
        "core --batch with extra arg must fail"
    );
    assert!(
        String::from_utf8_lossy(&extra_arg.stdout).contains("err:batch_rejects_extra_args"),
        "unexpected stdout: {}",
        String::from_utf8_lossy(&extra_arg.stdout)
    );
}

#[test]
fn check_balance_malformed_input_parity() {
    assert_eq!(
        eval_vector_line("check-balance").unwrap(),
        "err:invalid_args"
    );
    assert_eq!(
        eval_vector_line("check-balance\t2").unwrap(),
        "err:invalid_args"
    );
    assert_eq!(
        eval_vector_line("check-balance\t2\tUSD=A=10.00").unwrap(),
        "err:invalid_args"
    );
}

#[test]
fn verify_balances_rejects_empty_and_forbidden_delimiters() {
    let dummy = Path::new("nonexistent-core-bin");

    let empty = [BalanceCheckItem {
        scale: 2,
        postings: vec![],
    }];
    assert!(matches!(
        verify_balances_via_core(dummy, &empty),
        Err(CoreError::InvalidVector { .. })
    ));

    for bad_comm in ["US\tD", "US\nD", "US\rD", "US=D"] {
        let items = [BalanceCheckItem {
            scale: 2,
            postings: vec![(bad_comm.to_owned(), "1.00".to_owned())],
        }];
        assert!(
            matches!(
                verify_balances_via_core(dummy, &items),
                Err(CoreError::InvalidVector { .. })
            ),
            "expected InvalidVector for commodity {bad_comm:?}"
        );
    }

    for bad_amt in ["1\t00", "1\n00", "1\r00"] {
        let items = [BalanceCheckItem {
            scale: 2,
            postings: vec![("USD".to_owned(), bad_amt.to_owned())],
        }];
        assert!(
            matches!(
                verify_balances_via_core(dummy, &items),
                Err(CoreError::InvalidVector { .. })
            ),
            "expected InvalidVector for amount {bad_amt:?}"
        );
    }
}

#[test]
fn core_batch_rejects_extra_args_on_both_planes() {
    let Some(tallow) = find_tallow_bin() else {
        eprintln!("skipping --batch extra-arg test: tallow binary not found");
        return;
    };

    for mode in ["--interpret", "--require-native"] {
        let out = Command::new(&tallow)
            .args([
                "run",
                mode,
                CORE_TL_PATH,
                "--",
                "--batch",
                "tallow-core/vectors.tsv",
            ])
            .output()
            .expect("spawn tallow");
        assert!(
            !out.status.success(),
            "tallow {mode} --batch extra-arg must exit non-zero"
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("err:batch_rejects_extra_args"),
            "tallow {mode} unexpected stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
