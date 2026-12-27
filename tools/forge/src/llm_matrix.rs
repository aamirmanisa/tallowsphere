//! Operator-run provider verification. Only bounded structured success fields
//! are retained; endpoint/engine error text is never persisted or printed.
use super::{observability, Res};
use regex::Regex;
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const PROTOCOLS: [&str; 6] = [
    "openai",
    "anthropic",
    "google",
    "azure-openai",
    "cohere",
    "unavailable",
];
struct Provider {
    id: String,
    protocol: String,
}
fn home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}
fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn preflight(path: &Path) -> Res<Vec<Provider>> {
    // Do not expose TOML parse errors, since they may include inline secrets.
    let data: toml::Value = toml::from_str(&fs::read_to_string(path)?)
        .map_err(|_| "invalid provider TOML (content withheld)")?;
    let table = data
        .get("providers")
        .and_then(toml::Value::as_table)
        .ok_or("no providers configured")?;
    if table.is_empty() {
        return Err("no providers configured".into());
    }
    let mut providers = Vec::new();
    for (id, cfg) in table {
        if !safe_id(id) {
            return Err("invalid provider identifier".into());
        }
        let cfg = cfg.as_table().ok_or("provider config must be a table")?;
        if cfg.contains_key("key") {
            return Err(format!("{id}: inline credentials are prohibited").into());
        }
        let protocol = match cfg.get("protocol") {
            Some(v) => v
                .as_str()
                .filter(|p| PROTOCOLS.contains(p))
                .ok_or("unknown provider protocol")?,
            None => "openai",
        };
        if let Some(key) = cfg.get("key_file") {
            let key = key.as_str().ok_or("key_file must be a string")?;
            if !key.is_empty() {
                // Match engine path handling: the engine does not expand a tilde.
                let meta = fs::metadata(key)
                    .map_err(|_| format!("{id}: key_file does not exist or is inaccessible"))?;
                if !meta.is_file() {
                    return Err(format!("{id}: key_file must be a regular file").into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode() & 0o777;
                    if mode & 0o077 != 0 {
                        return Err(format!("{id}: key_file is mode {mode:o}; it must be 0600 before any verification runs").into());
                    }
                }
                #[cfg(not(unix))]
                return Err(format!("{id}: cannot verify private key file permissions on this platform; use key_env").into());
            }
        }
        providers.push(Provider {
            id: id.clone(),
            protocol: protocol.into(),
        });
    }
    Ok(providers)
}
#[derive(Debug, PartialEq, Eq)]
struct ResultRow {
    status: &'static str,
    models: u64,
    latency: String,
    detail: String,
    protocol: String,
}
fn failed(protocol: &str, detail: &str) -> ResultRow {
    ResultRow {
        status: "failed",
        models: 0,
        latency: "—".into(),
        detail: detail.into(),
        protocol: protocol.into(),
    }
}
fn parse_output(p: &Provider, status: bool, bytes: &[u8]) -> ResultRow {
    // Only the documented canonical success line is accepted; do not persist
    // arbitrary child stderr, which can include untrusted remote error bodies.
    if !status {
        return failed(&p.protocol, "engine verification failed (details withheld)");
    }
    let pattern =
        Regex::new(r"^ok: ([A-Za-z0-9_.-]+) \(([a-z-]+)\) — ([0-9]+) models? in ([0-9]+) ms$")
            .unwrap();
    let text = String::from_utf8_lossy(bytes);
    let Some(m) = pattern.captures(text.lines().next().unwrap_or("")) else {
        return failed(
            &p.protocol,
            "unexpected verification response (details withheld)",
        );
    };
    if m[1] != p.id || !PROTOCOLS.contains(&&m[2]) {
        return failed(
            &p.protocol,
            "unexpected provider/protocol in verification response",
        );
    }
    let (Ok(models), Ok(ms)) = (m[3].parse::<u64>(), m[4].parse::<u64>()) else {
        return failed(&p.protocol, "invalid numeric verification response");
    };
    ResultRow {
        status: "ok",
        models,
        latency: format!("{ms} ms"),
        detail: format!("{} ({}) — {models} models in {ms} ms", p.id, &m[2]),
        protocol: m[2].into(),
    }
}
fn verify_one(engine: &Path, config: &Path, p: &Provider, timeout: Duration) -> ResultRow {
    let mut child = match Command::new(engine)
        .args(["llm", "verify", &p.id])
        .env("TALLOW_LLM_CONFIG", config)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return failed(&p.protocol, "engine could not be started"),
    };
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return failed(&p.protocol, "engine stdout unavailable");
    };
    // Keep at most the first 4 KiB while continuously draining the pipe.
    let reader = thread::spawn(move || {
        let mut keep = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let take = n.min(4096usize.saturating_sub(keep.len()));
            keep.extend_from_slice(&buf[..take]);
        }
        Ok::<_, std::io::Error>(keep)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                // Avoid an indefinite join if a grandchild inherited stdout.
                while !reader.is_finished() && start.elapsed() < timeout {
                    thread::sleep(Duration::from_millis(10));
                }
                if !reader.is_finished() {
                    return failed(&p.protocol, "engine output timed out");
                }
                return match reader.join() {
                    Ok(Ok(b)) => parse_output(p, s.success(), &b),
                    _ => failed(&p.protocol, "engine output could not be read"),
                };
            }
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return failed(
                    &p.protocol,
                    "engine verification timed out or could not be evaluated",
                );
            }
        }
    }
}
fn run_inner(args: &[&str]) -> Res<i32> {
    let (mut engine, mut config, mut stdout) = (
        PathBuf::from("target/debug/tallow"),
        std::env::var_os("TALLOW_LLM_CONFIG")
            .map(PathBuf::from)
            .unwrap_or_else(|| home().join(".config/tallow/llm.toml")),
        false,
    );
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a {
            "--tallow" => engine = it.next().ok_or("--tallow requires a path")?.into(),
            "--config" => config = it.next().ok_or("--config requires a path")?.into(),
            "--stdout" => stdout = true,
            "--help" | "-h" => {
                println!("cargo forge llm-verify-matrix [--tallow PATH] [--config PATH] [--stdout] (operator-run: contacts configured endpoints)");
                return Ok(0);
            }
            _ => return Err("unexpected argument".into()),
        }
    }
    let config = config
        .canonicalize()
        .map_err(|_| "provider config unavailable")?;
    let providers = preflight(&config)?; // all providers must pass before any child runs
    let date = observability::now()?[..10].to_owned();
    let mut report=format!("# LLM provider verification — {date}\n\nGenerated by `cargo forge llm-verify-matrix` from configured providers.\nNo key material is read by the matrix wrapper, printed or stored. Remote error\nbodies are withheld; the table records the engine's structured verification result.\n\n| provider | protocol | models | latency | status | detail |\n|---|---|---|---|---|---|\n");
    let mut live = 0;
    for p in &providers {
        let r = verify_one(&engine, &config, p, Duration::from_secs(120));
        live += usize::from(r.status == "ok");
        report.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} |\n",
            p.id, r.protocol, r.models, r.latency, r.status, r.detail
        ));
    }
    report.push_str(&format!(
        "\n**{live} of {} configured providers answered.**\n",
        providers.len()
    ));
    if stdout {
        println!("{report}");
    } else {
        let out = PathBuf::from(format!("docs/operations/llm-verify-{date}.md"));
        fs::create_dir_all(out.parent().unwrap())?;
        fs::write(&out, report)?;
        println!(
            "llm_verify_matrix: wrote {} ({live}/{} live)",
            out.display(),
            providers.len()
        );
    }
    Ok(if live > 0 { 0 } else { 1 })
}
pub fn run(args: &[&str]) -> i32 {
    run_inner(args).unwrap_or_else(|e| {
        eprintln!("llm_verify_matrix: {e}");
        1
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn temp() -> PathBuf {
        let mut b = [0; 8];
        getrandom::getrandom(&mut b).unwrap();
        let d = std::env::temp_dir().join(format!("llm-matrix-{}", u64::from_le_bytes(b)));
        fs::create_dir(&d).unwrap();
        d
    }
    #[test]
    fn structured_report_never_passes_raw_output() {
        let p = Provider {
            id: "test".into(),
            protocol: "openai".into(),
        };
        let good = parse_output(
            &p,
            true,
            "ok: test (anthropic) — 3 models in 14 ms\nsecret leakage".as_bytes(),
        );
        assert_eq!(good.status, "ok");
        assert_eq!(good.models, 3);
        assert_eq!(good.latency, "14 ms");
        assert_eq!(good.protocol, "anthropic");
        assert!(!good.detail.contains("secret"));
        let bad = parse_output(&p, false, b"key=secret-token");
        assert_eq!(bad.status, "failed");
        assert!(!bad.detail.contains("secret"));
        assert_eq!(parse_output(&p, true, b"garbage").status, "failed");
    }
    #[test]
    fn all_configs_validated_before_execution() {
        let d = temp();
        let cfg = d.join("llm.toml");
        fs::write(&cfg, "[providers.test]\nprotocol=\"openai\"\n").unwrap();
        assert_eq!(preflight(&cfg).unwrap().len(), 1);
        fs::write(&cfg, "[providers.test]\nkey=\"secret-never-print\"\n").unwrap();
        let e = preflight(&cfg).err().unwrap().to_string();
        assert!(!e.contains("secret-never-print"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key = d.join("key");
            fs::write(&key, b"dummy").unwrap();
            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
            fs::write(
                &cfg,
                format!("[providers.test]\nkey_file={:?}\n", key.to_str().unwrap()),
            )
            .unwrap();
            assert!(preflight(&cfg).is_err());
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(preflight(&cfg).is_ok());
        }
        fs::remove_dir_all(d).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn subprocess_uses_exact_config_and_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp();
        let cfg = d.join("llm.toml");
        fs::write(&cfg, "[providers.test]\n").unwrap();
        let shell = d.join("fake-tallow");
        fs::write(&shell,"#!/bin/sh\n[ \"$1 $2 $3\" = 'llm verify test' ] && [ -f \"$TALLOW_LLM_CONFIG\" ] || exit 1\nprintf 'ok: test (openai) — 2 models in 5 ms\\n'\n").unwrap();
        fs::set_permissions(&shell, fs::Permissions::from_mode(0o700)).unwrap();
        let p = preflight(&cfg).unwrap().remove(0);
        assert_eq!(
            verify_one(&shell, &cfg, &p, Duration::from_secs(2)).models,
            2
        );
        fs::write(&shell, "#!/bin/sh\nexec sleep 10\n").unwrap();
        assert_eq!(
            verify_one(&shell, &cfg, &p, Duration::from_millis(50)).status,
            "failed"
        );
        fs::remove_dir_all(d).unwrap();
    }
}
