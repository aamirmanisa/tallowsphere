//! Shared native software and cryptographic inventory command handlers.
use super::{crypto_inventory, sbom};
use std::path::Path;

pub fn run_crypto_inventory(root: &Path, args: &[String]) -> i32 {
    let reg = match crypto_inventory::Registry::load() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("crypto-inventory: {e}");
            return 2;
        }
    };

    let mut write: Option<&str> = None;
    let mut check: Option<Option<&str>> = None;
    let mut roots: Vec<String> = reg.default_roots.clone();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--write" => match it.next() {
                Some(v) if !v.starts_with("--") => write = Some(v),
                _ => {
                    eprintln!("--write requires a path");
                    return 2;
                }
            },
            // `--check` takes an OPTIONAL path: bare `--check` is the registry
            // conformance gate, `--check PATH` adds the artifact byte gate.
            "--check" => {
                check = Some(match it.peek() {
                    Some(v) if !v.starts_with("--") => it.next().map(String::as_str),
                    _ => None,
                })
            }
            "--roots" => {
                if let Some(v) = it.next() {
                    roots = v.split(',').map(str::to_string).collect();
                }
            }
            "--self-test" => {
                return crypto_inventory::self_test(root);
            }
            // Python's `--root` is repeatable and overrides the default roots
            // entirely; used by the drift drills.
            "--root" => match it.next() {
                Some(v) => {
                    if roots == reg.default_roots {
                        roots.clear();
                    }
                    roots.push(v.to_string());
                }
                None => {
                    eprintln!("crypto-inventory: --root requires a value");
                    return 2;
                }
            },
            other => {
                eprintln!("crypto-inventory: unrecognized argument `{other}`");
                return 2;
            }
        }
    }

    let inv = match crypto_inventory::scan(root, &reg, &roots) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("crypto-inventory: {e}");
            return 2;
        }
    };
    let text = crypto_inventory::render(&inv, &reg.policy);

    if let Some(path) = write {
        let out = std::path::Path::new(path);
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Err(e) = std::fs::write(out, &text) {
            eprintln!("crypto-inventory: cannot write {}: {e}", out.display());
            return 2;
        }
        println!(
            "crypto-inventory: wrote {} ({} registered, {} present, {} occurrences)",
            out.display(),
            inv.registry_entry_count,
            inv.algorithm_count,
            inv.total_occurrences
        );
        if !inv.unregistered.is_empty() {
            eprintln!(
                "crypto-inventory: note: {} unregistered candidate(s) recorded — \
                 --check will fail until they are registered: {}",
                inv.unregistered.len(),
                inv.unregistered.join(", ")
            );
        }
        if !inv.rejected_found.is_empty() {
            let names: Vec<String> = inv
                .rejected_found
                .iter()
                .map(|(n, _, _)| n.clone())
                .collect();
            eprintln!(
                "crypto-inventory: note: REJECTED primitive(s) present — fix the use site(s), \
                 they cannot be registered: {}",
                names.join(", ")
            );
        }
        if !inv.novel_aeads.is_empty() {
            eprintln!(
                "crypto-inventory: note: {} novel AEAD token(s) recorded — --check will fail \
                 until consciously registered or removed: {}",
                inv.novel_aeads.len(),
                inv.novel_aeads.join(", ")
            );
        }
        if !inv.aegis_outside.is_empty() {
            eprintln!(
                "crypto-inventory: note: AEGIS (optional at most) used outside \
                 crates/tallow-crypto/: {}",
                inv.aegis_outside.join(", ")
            );
        }
        return 0;
    }

    if let Some(path) = check {
        // Problems are reported first and do not short-circuit the artifact
        // comparison: the Python accumulates `drift` across both and reports
        // everything in one run.
        let mut drift = false;
        for problem in crypto_inventory::conformance_problems(&inv, &reg) {
            drift = true;
            eprintln!("crypto-inventory: REGISTRY DRIFT — {problem}");
        }
        let Some(path) = path else {
            // Registry-conformance-only mode: no artifact to compare, and the
            // OK line is the whole stdout contract.
            if drift {
                return 1;
            }
            println!(
                "crypto-inventory: registry OK — {} registered, {} present, {} occurrences, \
                 no unregistered tokens; guardrail enforced (no rejected primitives, \
                 no novel AEADs, AEGIS inside tallow-crypto or the single annotated \
                 occurrence-ceilinged allowance)",
                inv.registry_entry_count, inv.algorithm_count, inv.total_occurrences
            );
            return 0;
        };
        let snapshot = std::path::Path::new(path);
        if !snapshot.is_file() {
            eprintln!(
                "crypto-inventory: artifact {} not found",
                snapshot.display()
            );
            return 2;
        }
        let expected = std::fs::read_to_string(snapshot).unwrap_or_default();
        if expected == text {
            println!(
                "crypto-inventory: CBOM drift gate OK — regenerated artifact matches {}",
                snapshot.display()
            );
        } else {
            drift = true;
            let from = format!("{} (committed)", snapshot.display());
            eprint!(
                "{}",
                sbom::unified_diff(&expected, &text, &from, "regenerated")
            );
            eprintln!(
                "crypto-inventory: CBOM DRIFT — {} does not match the regenerated artifact; \
                 update it in the same change:\n  cargo forge crypto-inventory --write {}",
                snapshot.display(),
                snapshot.display()
            );
        }
        return if drift { 1 } else { 0 };
    }

    // No --write and no --check: emit the artifact itself, as the Python does.
    print!("{text}");
    0
}

pub fn run_sbom(root: &Path, args: &[String]) -> i32 {
    let sbom = match sbom::build(root) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sbom-gen: {e}");
            return 2;
        }
    };
    let text = sbom::render(&sbom);

    let mut write: Option<&str> = None;
    let mut check: Option<&str> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--write" => match it.next() {
                Some(v) if !v.starts_with("--") => write = Some(v),
                _ => {
                    eprintln!("--write requires a path");
                    return 2;
                }
            },
            "--check" => match it.next() {
                Some(v) if !v.starts_with("--") => check = Some(v),
                _ => {
                    eprintln!("--check requires a path");
                    return 2;
                }
            },
            "-h" | "--help" => {
                println!("usage: tallow gate sbom [--write PATH] [--check PATH]");
                return 0;
            }
            other => {
                eprintln!("sbom-gen: unrecognized argument `{other}`");
                return 2;
            }
        }
    }

    if let Some(path) = write {
        let out = std::path::Path::new(path);
        if let Some(parent) = out.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Err(e) = std::fs::write(out, &text) {
            eprintln!("sbom-gen: cannot write {}: {e}", out.display());
            return 2;
        }
        println!(
            "sbom-gen: wrote {} ({} packages)",
            out.display(),
            sbom.packages.len()
        );
        return 0;
    }

    if let Some(path) = check {
        let snapshot = std::path::Path::new(path);
        if !snapshot.is_file() {
            eprintln!("sbom-gen: snapshot {} not found", snapshot.display());
            return 2;
        }
        let expected = match std::fs::read_to_string(snapshot) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("sbom-gen: cannot read {}: {e}", snapshot.display());
                return 2;
            }
        };
        if expected == text {
            println!(
                "sbom-gen: SBOM drift gate OK — regenerated artifact matches {}",
                snapshot.display()
            );
            return 0;
        }
        let from = format!("{} (committed)", snapshot.display());
        eprint!(
            "{}",
            sbom::unified_diff(&expected, &text, &from, "regenerated")
        );
        eprintln!(
            "sbom-gen: SBOM DRIFT — {} does not match the regenerated artifact; \
             update the snapshot in the same change:\n  cargo forge sbom --write {}",
            snapshot.display(),
            snapshot.display()
        );
        return 1;
    }

    print!("{text}");
    0
}
