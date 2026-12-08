//! The C-ABI return convention, checked against clang's own frontend.
//!
//! `abi_returns_via_sret` decides whether an exported aggregate comes back in
//! registers or through a hidden pointer. Getting it wrong is a segfault at the
//! caller, and it cannot be caught by building on one machine: aarch64 and
//! x86_64 disagree.
//!
//! Rather than encode a table I read from a spec, this test asks clang to lower
//! the same C struct for each target and reads its answer. If the compiler's rule
//! and clang's ever diverge, this fails on any host that has clang.

use std::process::Command;

/// The compiler's own decision. Not a copy: a copied rule would only re-state
/// the bug this test exists to catch.
fn via_sret(triple: &str, size: usize, all_f64: bool, n_fields: usize) -> bool {
    tallow::codegen::abi_returns_via_sret_for(triple, size, all_f64, n_fields)
}

/// What clang says for `typedef struct { <fields> } S; S f(void);`
fn clang_uses_sret(triple: &str, fields: &str) -> Option<bool> {
    // A DEFINITION, not a declaration: clang emits nothing for `S f(void);`,
    // so the earlier version found no line and skipped every case. Positional
    // initialisation avoids depending on the field names.
    let vals: Vec<String> = fields
        .split(';')
        .filter(|f| !f.trim().is_empty())
        .enumerate()
        .map(|(i, f)| {
            if f.split_whitespace().next() == Some("double") {
                format!("{}.0", i + 1)
            } else {
                format!("{}", i + 1)
            }
        })
        .collect();
    let src = format!(
        "typedef struct {{ {fields} }} S;\nS f(void) {{ return (S){{ {} }}; }}\n",
        vals.join(", ")
    );
    let path = std::env::temp_dir().join(format!("abi_class_{}.c", std::process::id()));
    std::fs::write(&path, &src).ok()?;
    let out = Command::new("clang")
        // `--target=X`, not `--target X`: clang treats the space form as an
        // unknown argument and exits 1, which looked exactly like "no clang for
        // that target" — the diagnostic in this file is what caught it.
        .arg(format!("--target={triple}"))
        .args(["-O0", "-S", "-emit-llvm", "-x", "c"])
        .arg(&path)
        .arg("-o")
        .arg("-")
        .output()
        .ok()?;
    let _ = std::fs::remove_file(&path);
    let ir = String::from_utf8_lossy(&out.stdout);
    if ir.is_empty() || !out.status.success() {
        eprintln!(
            "clang {triple} failed or emitted nothing: status={:?} stderr={} src={src:?}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let decl = ir
        .lines()
        .find(|l| (l.starts_with("declare") || l.starts_with("define")) && l.contains("@f("))?;
    Some(decl.contains("sret"))
}

#[test]
fn the_sret_rule_matches_clang_on_both_architectures() {
    // (fields, bytes, all f64, field count)
    let cases: &[(&str, usize, bool, usize)] = &[
        ("long a; long b;", 16, false, 2),
        ("long a; double b;", 16, false, 2),
        ("double a; double b;", 16, true, 2),
        ("double a; double b; double c;", 24, true, 3),
        ("double a; double b; long c;", 24, false, 3),
        ("long a; long b; long c;", 24, false, 3),
    ];
    let targets = ["aarch64-linux-gnu", "x86_64-linux-gnu"];
    let mut checked = 0;
    for triple in targets {
        for (fields, size, all_f64, n) in cases {
            let Some(expected) = clang_uses_sret(triple, fields) else {
                eprintln!("skipped {triple} {fields:?}: no clang for that target");
                continue;
            };
            let ours = via_sret(triple, *size, *all_f64, *n);
            assert_eq!(
                ours, expected,
                "{triple} struct {{ {fields} }}: compiler says sret={ours}, clang says sret={expected}"
            );
            checked += 1;
        }
    }
    assert!(checked >= 8, "expected at least 8 checks, ran {checked}");
}
