//! B7 compile-time CPU floor and hardware instruction evidence audit.
use super::Res;
use regex::Regex;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
type Config = BTreeMap<String, Vec<String>>;
type Row = (&'static str, &'static str, String);
const GAP: &str = "GAP";
const UNKNOWN: &str = "could-not-evaluate";
const NEED: &str = "target-feature=+aes";
const FLOOR: [&str; 3] = ["+avx2", "+aes", "+pclmulqdq"];
fn arch(triple: &str) -> &str {
    for a in ["aarch64", "x86_64", "x86", "i686", "arm", "wasm32"] {
        if triple.starts_with(a) {
            return if a == "i686" { "x86_64" } else { a };
        }
    }
    "unknown"
}
fn load_config(path: &Path) -> Res<Config> {
    let data: toml::Value = toml::from_str(&fs::read_to_string(path)?)?;
    let mut out = Config::new();
    if let Some(targets) = data.get("target") {
        for (name, table) in targets.as_table().ok_or("target must be a table")? {
            let flags = match table.get("rustflags") {
                Some(toml::Value::Array(a)) => a
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or("rustflags must contain strings")
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Some(toml::Value::String(s)) => vec![s.clone()],
                Some(_) => return Err("invalid rustflags".into()),
                None => Vec::new(),
            };
            out.insert(name.clone(), flags);
        }
    }
    Ok(out)
}
fn policy(check: &'static str, triple: &str, flags: &[String]) -> Row {
    let a = arch(triple);
    let joined = flags.join(" ");
    if matches!(a, "x86_64" | "x86") {
        let floor = FLOOR
            .iter()
            .filter(|f| joined.contains(**f))
            .map(|f| format!("'{f}'"))
            .collect::<Vec<_>>();
        if !floor.is_empty() {
            return (
                check,
                GAP,
                format!(
                    "{triple}: unneeded CPU floor [{}] -> SIGILL on CPUs without it",
                    floor.join(", ")
                ),
            );
        }
        return (
            check,
            "pass",
            format!("{triple}: no compile-time floor required"),
        );
    }
    if a == "aarch64" {
        if joined.contains(NEED) {
            return (
                check,
                "pass",
                if check == "config-flags" {
                    format!("{triple}: carries {NEED}")
                } else {
                    format!("{triple}: {NEED}")
                },
            );
        }
        return (
            check,
            GAP,
            if check == "config-flags" {
                format!(
                    "{triple}: no '{NEED}' in rustflags {}",
                    if flags.is_empty() {
                        "(none declared)".into()
                    } else {
                        format!("{flags:?}")
                    }
                )
            } else {
                format!("{triple} SHIPS without '{NEED}' -> silent slow path on that platform")
            },
        );
    }
    (check, "n-a", format!("{triple}: arch {a} not audited"))
}
fn shipping(path: &Path, cfg: &Config) -> Res<Vec<Row>> {
    let contents = fs::read_to_string(path)?;
    let pattern = Regex::new(r"(?m)^\s*target:\s*([A-Za-z0-9_.-]+)\s*$")?;
    let targets = pattern
        .captures_iter(&contents)
        .map(|m| m[1].to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    if targets.is_empty() {
        return Err("no shipping targets found".into());
    }
    Ok(targets
        .iter()
        .map(|t| {
            policy(
                "shipping-coverage",
                t,
                cfg.get(t).map(Vec::as_slice).unwrap_or(&[]),
            )
        })
        .collect())
}
fn hazard(root: &Path) -> Res<Row> {
    let mut paths = fs::read_dir(root.join(".github/workflows"))?
        .map(|e| e.map(|x| x.path()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    let re = Regex::new(r"^(export\s+)?RUSTFLAGS\s*[:=]")?;
    let mut hits = Vec::new();
    for p in paths {
        if !matches!(p.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")) {
            continue;
        }
        for (i, line) in fs::read_to_string(&p)?.lines().enumerate() {
            let s = line.trim();
            if !s.starts_with('#') && re.is_match(s) {
                hits.push(format!(
                    "{}:{}: {s}",
                    p.strip_prefix(root)?.display(),
                    i + 1
                ));
            }
        }
    }
    if hits.is_empty() {
        Ok((
            "rustflags-hazard",
            "pass",
            "no workflow sets RUSTFLAGS".into(),
        ))
    } else {
        Ok((
            "rustflags-hazard",
            GAP,
            format!(
                "RUSTFLAGS is set -- the [target.*] tables are IGNORED: {}",
                hits.join("; ")
            ),
        ))
    }
}
fn counts(reader: impl BufRead) -> Res<[u64; 3]> {
    let regex = [
        Regex::new(
            r"\b(?:aeskeygenassist|aesenclast|aesdeclast|vaeseq_u8|vaesmcq_u8|aesenc|aesdec|aesimc|aesmc|aese|aesd)\b",
        )?,
        Regex::new(
            r"\b(?:sha256rnds2|sha256msg1|sha256msg2|sha256h|sha256h2|sha256su0|sha256su1)\b",
        )?,
        Regex::new(r"\b(?:pmull|pmull2|v?pclmul[a-z]*)\b")?,
    ];
    let mut n = [0; 3];
    for line in reader.lines() {
        let line = line?;
        // Only count the actual mnemonic, not a matching symbol or operand.
        // --no-show-raw-insn suppresses the machine-code bytes.
        let Some((addr, insn)) = line.trim().split_once(':') else {
            continue;
        };
        if addr.is_empty() || !addr.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Some(mnemonic) = insn.split_whitespace().next() else {
            continue;
        };
        for (i, r) in regex.iter().enumerate() {
            n[i] += u64::from(r.is_match(mnemonic));
        }
    }
    Ok(n)
}
fn disassemble(path: &Path) -> Res<[u64; 3]> {
    if !path.is_file() {
        return Err(format!("not a file: {}", path.display()).into());
    }
    let path = path.canonicalize()?;
    let mut child = Command::new("objdump")
        .args(["-d", "--no-show-raw-insn"])
        .arg(path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("objdump stdout unavailable")?;
    let reader = thread::spawn(move || counts(BufReader::new(stdout)).map_err(|e| e.to_string()));
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let result = reader.join().map_err(|_| "objdump reader failed")??;
            if !status.success() {
                return Err(format!("objdump failed: {status}").into());
            }
            return Ok(result);
        }
        if start.elapsed() > Duration::from_secs(600) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err("objdump exceeded 600 seconds".into());
        }
        thread::sleep(Duration::from_millis(25));
    }
}
fn binary_row(binary: Option<&Path>) -> Row {
    let check = "binary-evidence";
    let Some(p) = binary else {
        return (check, UNKNOWN, "no --binary given".into());
    };
    match disassemble(p) {
        Err(e) => (check, UNKNOWN, e.to_string()),
        Ok(n) => {
            let names = ["AES", "SHA256", "PMULL-GHASH"];
            let detail = names
                .iter()
                .zip(n)
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            let missing = names
                .iter()
                .zip(n)
                .filter(|(_, v)| *v == 0)
                .map(|(k, _)| *k)
                .collect::<Vec<_>>();
            let name = p.file_name().unwrap_or(p.as_os_str()).to_string_lossy();
            if missing.is_empty() {
                (check, "pass", format!("{name}: {detail}"))
            } else {
                (check,GAP,format!("{name}: no {} instructions present ({detail}) -- that primitive can only be on a fallback",missing.join("/")))
            }
        }
    }
}
fn verdict(rows: &[Row]) -> i32 {
    if rows.iter().any(|r| r.1 == GAP) {
        1
    } else if rows.iter().any(|r| r.1 == UNKNOWN) {
        2
    } else {
        0
    }
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let root = std::env::current_dir()?;
    let (mut cfg, mut release, mut binary) = (
        root.join(".cargo/config.toml"),
        PathBuf::from("/nonexistent"),
        None,
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--config" => cfg = it.next().ok_or("--config requires path")?.into(),
            "--release-workflow" => {
                release = it.next().ok_or("--release-workflow requires path")?.into()
            }
            "--binary" => binary = Some(PathBuf::from(it.next().ok_or("--binary requires path")?)),
            "--help" | "-h" => {
                println!("cargo forge fastpath-audit [--config PATH] [--release-workflow PATH] [--binary PATH]");
                return Ok(0);
            }
            _ => return Err(format!("unknown argument {a}").into()),
        }
    }
    let mut rows = Vec::new();
    let config = match load_config(&cfg) {
        Ok(c) => {
            if c.is_empty() {
                rows.push(("config-flags", UNKNOWN, "no target tables found".into()));
            }
            for (t, f) in &c {
                rows.push(policy("config-flags", t, f));
            }
            c
        }
        Err(e) => {
            rows.push((
                "config-flags",
                UNKNOWN,
                format!("cannot load {}: {e}", cfg.display()),
            ));
            Config::new()
        }
    };
    match shipping(&release, &config) {
        Ok(r) => rows.extend(r),
        Err(e) => rows.push((
            "shipping-coverage",
            UNKNOWN,
            format!("release workflow {}: {e}", release.display()),
        )),
    }
    rows.push(hazard(&root).unwrap_or_else(|e| ("rustflags-hazard", UNKNOWN, e.to_string())));
    rows.push(binary_row(binary.as_deref()));
    let rc = verdict(&rows);
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
    for (check, status, msg) in &rows {
        println!("  {check:width$}  {status:4}  {msg}");
    }
    let gaps = rows.iter().filter(|r| r.1 == GAP).count();
    let unknown = rows.iter().filter(|r| r.1 == UNKNOWN).count();
    println!(
        "\nFASTPATH AUDIT: {}  ({gaps} gap(s), {unknown} unevaluable)",
        ["PASS", "FAIL", "INCOMPLETE"][rc as usize]
    );
    Ok(rc)
}
pub fn run(args: &[&str]) -> i32 {
    run_inner(args).unwrap_or_else(|e| {
        eprintln!("{e}");
        2
    })
}
#[test]
fn policy_and_evidence_fail_closed() {
    assert_eq!(
        policy("config-flags", "aarch64-unknown-linux-gnu", &[]).1,
        GAP
    );
    assert_eq!(
        policy("config-flags", "aarch64-unknown-linux-gnu", &[NEED.into()]).1,
        "pass"
    );
    assert_eq!(
        policy(
            "shipping-coverage",
            "x86_64-unknown-linux-gnu",
            &["-C target-feature=+avx2".into()]
        )
        .1,
        GAP
    );
    assert_eq!(
        policy("config-flags", "x86_64-unknown-linux-gnu", &[]).1,
        "pass"
    );
    let example=b"0000 <aesenc>:\n   12:\taesenc %xmm1,%xmm0\n   18:\tsha256h q0,q1,v2.4s\n   20:\tpmull v0.1q,v1.1d,v2.1d\n   24:\tcall aesenc\n";
    assert_eq!(counts(&example[..]).unwrap(), [1, 1, 1]);
    assert_eq!(verdict(&[("check", UNKNOWN, "missing".into())]), 2);
    assert_eq!(
        verdict(&[
            ("check", UNKNOWN, "missing".into()),
            ("check", GAP, "bad".into())
        ]),
        1
    );
    assert_eq!(binary_row(Some(Path::new("/no/such/binary"))).1, UNKNOWN);
}
#[test]
fn live_configuration_and_shipping_targets_parse() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cfg = load_config(&root.join(".cargo/config.toml")).unwrap();
    assert!(cfg.contains_key("aarch64-unknown-linux-gnu"));
    assert!(cfg
        .iter()
        .all(|(t, f)| policy("config-flags", t, f).1 != GAP));
    let rows = shipping(&root.join(".github/workflows/release.yml"), &cfg).unwrap();
    assert!(rows.len() >= 5);
    assert!(rows.iter().all(|r| r.1 != GAP));
}
