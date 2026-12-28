use super::{capture, Res};
use regex::Regex;
use std::{collections::BTreeSet, fmt::Write, fs, path::Path};
use toml::Value;

fn manifest(path: &str) -> Res<Value> {
    Ok(toml::from_str(&fs::read_to_string(path)?)?)
}
fn package_rows() -> Res<String> {
    let root = manifest("Cargo.toml")?;
    let mut members = BTreeSet::from(["".to_owned()]);
    for v in root["workspace"]["members"]
        .as_array()
        .ok_or("missing workspace members")?
    {
        members.insert(v.as_str().ok_or("invalid member")?.to_owned());
    }
    let mut rows = Vec::new();
    let paths = capture("git", &["ls-files", "-z", "Cargo.toml", "*/Cargo.toml"])?;
    let ordered: BTreeSet<_> = paths.split_terminator('\0').collect();
    for path in ordered {
        let data = manifest(path)?;
        let Some(pkg) = data.get("package") else {
            continue;
        };
        let field = |key: &str| {
            pkg.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing {key} in {path}"))
        };
        let name = field("name")?;
        let version = field("version")?;
        let parent = Path::new(path)
            .parent()
            .ok_or("manifest path missing parent")?
            .to_str()
            .ok_or("non-UTF8 path")?;
        let kind = if members.remove(parent) {
            "Workspace"
        } else {
            "Separate"
        };
        let desc = pkg
            .get("description")
            .and_then(Value::as_str)
            .or(match name {
                "tallow-fuzz" => Some("Workspace fuzz targets"),
                "tallow-crypto-fuzz" => Some("Crypto fuzz targets"),
                "cliff-probe" => Some("Performance benchmark"),
                _ => None,
            })
            .ok_or_else(|| format!("add package description in {path}"))?;
        let mut deps = BTreeSet::new();
        let sections = std::iter::once(&data).chain(
            data.get("target")
                .and_then(Value::as_table)
                .into_iter()
                .flat_map(|t| t.values()),
        );
        for section in sections {
            for group in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(table) = section.get(group).and_then(Value::as_table) {
                    for (key, val) in table {
                        if val.get("path").is_some() {
                            deps.insert(val.get("package").and_then(Value::as_str).unwrap_or(key));
                        }
                    }
                }
            }
        }
        let deps = if deps.is_empty() {
            "—".into()
        } else {
            deps.into_iter().collect::<Vec<_>>().join(", ")
        };
        rows.push(format!(
            "| [{name}]({path}) | {version} | {kind} | {desc} | {deps} |"
        ));
    }
    if !members.is_empty() {
        return Err(format!("missing tracked workspace manifests: {members:?}").into());
    }
    Ok(format!("# Rust packages\n\n{} tracked Cargo packages. Each row links to the manifest with its complete dependency list.\nLocal dependencies include optional, build, development and platform-specific path entries.\n\n| Package | Version | Build | Responsibility | Direct local dependencies |\n| --- | --- | --- | --- | --- |\n{}\n\nStage new manifests before running `cargo forge inventory --write`.\nSee [architecture](ARCHITECTURE.md) and [protocols](PROTOCOLS.md).\n",rows.len(),rows.join("\n")))
}
const REGISTRY: &[(&str, &str, &str, &str)] = &[
    (
        "Core messages",
        "crates/tallow-protocol/src/wire/version.rs",
        "PROTOCOL_VERSION MIN_PROTOCOL_VERSION",
        "Peer messaging, chat, rooms and file transfer",
    ),
    (
        "Signaling",
        "crates/tallow-net/src/signaling/protocol.rs",
        "@SignalingMessage",
        "Room membership and peer coordination",
    ),
    (
        "Relay",
        "crates/tallow-net/src/relay/client.rs",
        "RELAY_PASS_V2_VERSION",
        "Relay admission and forwarding. Version applies to the pass",
    ),
    (
        "Daemon IPC",
        "crates/tallow-daemon/src/ipc_auth.rs",
        "PROTOCOL_LABEL",
        "Local client and daemon authentication",
    ),
    (
        "Mesh",
        "src/mesh/wire.rs",
        "WIRE_VERSION",
        "Coordinator and worker frames",
    ),
    (
        "SVID",
        "crates/tallow-svid/src/wire.rs",
        "WIRE_VERSION KT_BINDING_VERSION",
        "Identity metadata and transparency binding",
    ),
    (
        "Ledger MCP",
        "crates/tallow-ledger/src/mcp.rs",
        "MCP_PROTOCOL_VERSION",
        "Read-only stdio server for a local ledger vault. Versioned by MCP",
    ),
    (
        "Transfer commands",
        "src/stdlib/transfer_net.rs",
        "@TALLOW-SEND @TALLOW-RECV",
        "Standard library sender and receiver commands",
    ),
    (
        "Tallow Copy v1",
        "crates/tallow-copy/scripts/tallowx-net.rs",
        "@MAX_MANIFEST",
        "Pack transfer over unencrypted TCP. Runs only when `--tcp` asks for it",
    ),
    (
        "Tallow Copy v2",
        "crates/tallow-copy/scripts/protocol-v2.tl.inc",
        "@manifest-begin @round-done",
        "Chunk transfer over pinned QUIC. Its hello line carries the version",
    ),
];
fn value(source: &str, key: &str) -> Res<String> {
    if let Some(marker) = key.strip_prefix('@') {
        if source.contains(marker) {
            return Ok(marker.into());
        } else {
            return Err(format!("missing marker {marker}").into());
        }
    }
    let re = Regex::new(&format!(
        r"(?m)^pub const {}:[^=]+=[ ]*([^;]+);",
        regex::escape(key)
    ))?;
    let val = re.captures(source).ok_or_else(|| format!("review {key}"))?;
    Ok(format!("{key} = {}", &val[1]))
}
fn protocols() -> Res<String> {
    let mut out=format!("# Protocol inventory\n\n{} registered Tallowsphere families. Markers identify exchanges without a single version constant.\nExternal transports and file formats are excluded.\n\n| Family | Versions or markers | Scope |\n| --- | --- | --- |\n",REGISTRY.len());
    for (family, path, keys, purpose) in REGISTRY {
        let source = fs::read_to_string(path)?;
        let versions = keys
            .split_whitespace()
            .map(|k| value(&source, k))
            .collect::<Res<Vec<_>>>()?;
        writeln!(
            out,
            "| [{family}]({path}) | {} | {purpose} |",
            versions.join("<br>")
        )?;
    }
    out+= "\nTallow Copy's two families do not talk to each other or to the transfer commands. See its [protocol notes](crates/tallow-copy/docs/PROTOCOL-V2.md).\n\nRegister new families in `tools/forge/src/inventory.rs` and regenerate both tables with `cargo forge inventory --write`.\nSee [architecture](ARCHITECTURE.md) for review rules.\n";
    Ok(out)
}
fn review(base: &str) -> Res<()> {
    let commit = capture(
        "git",
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ],
    )?;
    let base = commit.trim();
    let changed = capture("git", &["diff", "--name-only", "-z", base, "HEAD", "--"])?;
    if changed.split_terminator('\0').any(|p| p == "PROTOCOLS.md") {
        return Ok(());
    }
    let added = capture(
        "git",
        &[
            "diff",
            "--name-only",
            "--diff-filter=A",
            "-z",
            base,
            "HEAD",
            "--",
        ],
    )?;
    let candidate = Regex::new(r"(^|/)(wire|protocol)([._/]|$)")?;
    let diff = capture("git", &["diff", "-U0", base, "HEAD", "--", "*.rs", "*.tl"])?;
    let new = Regex::new(
        r"(?m)^\+.*\b(const (?:\w+_)?(?:WIRE|PROTOCOL)_VERSION|enum \w*ProtocolMessage)\b",
    )?;
    if added
        .split_terminator('\0')
        .any(|p| candidate.is_match(p) && (p.ends_with(".rs") || p.ends_with(".tl")))
        || new.is_match(&diff)
    {
        return Err("review protocol inventory for new definitions".into());
    }
    Ok(())
}
pub fn run(args: &[&str]) -> Res<()> {
    let (mut write, mut base) = (false, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "--write" => write = true,
            "--base" => base = Some(*args.next().ok_or("missing base")?),
            _ => return Err("expected inventory [--write] [--base REF]".into()),
        }
    }
    let tables = [
        ("CRATES.md", package_rows()?),
        ("PROTOCOLS.md", protocols()?),
    ];
    for (file, contents) in tables {
        if write {
            fs::write(file, contents)?
        } else if fs::read_to_string(file)? != contents {
            return Err(format!("stale {file}. Run cargo forge inventory --write").into());
        }
    }
    if let Some(base) = base {
        review(base)?
    }
    println!("Package and protocol inventories match.");
    Ok(())
}
#[test]
fn markers() {
    assert_eq!(
        value("pub const WIRE_VERSION: u8 = 4;", "WIRE_VERSION").unwrap(),
        "WIRE_VERSION = 4"
    );
    assert!(value("// const WIRE_VERSION: u8 = 4;", "WIRE_VERSION").is_err());
    assert!(value("something", "@missing").is_err());
    assert_eq!(value("some TOKEN", "@TOKEN").unwrap(), "TOKEN");
}
