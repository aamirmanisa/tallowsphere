"""Run from the repository root with Python 3.11 or newer."""
import argparse
import re
import subprocess
import tomllib
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def manifest(path):
    return tomllib.loads(Path(path).read_text(encoding="utf8"))


def packages():
    members = {Path(p) for p in manifest("Cargo.toml")["workspace"]["members"]}
    members.add(Path("."))
    rows = []
    fallback = {"tallow-fuzz": "Workspace fuzz targets",
                "tallow-crypto-fuzz": "Crypto fuzz targets",
                "cliff-probe": "Performance benchmark"}
    for path in sorted(git("ls-files", "-z", "Cargo.toml", "*/Cargo.toml").strip("\0").split("\0")):
        data = manifest(path)
        if "package" not in data:
            continue
        pkg = data["package"]
        name = pkg["name"]
        kind = "Workspace" if Path(path).parent in members else "Separate"
        members.discard(Path(path).parent)
        sections = [data, *data.get("target", {}).values()]
        deps = sorted({dep.get("package", key) for section in sections
                       for group in ("dependencies", "dev-dependencies", "build-dependencies")
                       for key, dep in section.get(group, {}).items()
                       if isinstance(dep, dict) and "path" in dep})
        desc = pkg.get("description") or fallback.get(name)
        if not desc:
            raise SystemExit(f"Add a package description in {path}")
        rows.append(f"| [{name}]({path}) | {pkg['version']} | {kind} | {desc} | {', '.join(deps) or '—'} |")
    if members:
        raise SystemExit(f"Missing tracked workspace manifests: {members}")
    return f"""# Rust packages

{len(rows)} tracked Cargo packages. Each row links to the manifest with its complete dependency list.
Local dependencies include optional, build, development and platform-specific path entries.

| Package | Version | Build | Responsibility | Direct local dependencies |
| --- | --- | --- | --- | --- |
""" + "\n".join(rows) + """

Stage new manifests before running `python3 scripts/check_inventory.py --write`.
See [architecture](ARCHITECTURE.md) and [protocols](PROTOCOLS.md).
"""


# Family, source, version constants or message markers, compatibility boundary
registry = [
    ("Core messages", "crates/tallow-protocol/src/wire/version.rs", "PROTOCOL_VERSION MIN_PROTOCOL_VERSION", "Peer messaging, chat, rooms and file transfer"),
    ("Signaling", "crates/tallow-net/src/signaling/protocol.rs", "@SignalingMessage", "Room membership and peer coordination"),
    ("Relay", "crates/tallow-net/src/relay/client.rs", "RELAY_PASS_V2_VERSION", "Relay admission and forwarding. Version applies to the pass"),
    ("Daemon IPC", "crates/tallow-daemon/src/ipc_auth.rs", "PROTOCOL_LABEL", "Local client and daemon authentication"),
    ("Mesh", "src/mesh/wire.rs", "WIRE_VERSION", "Coordinator and worker frames"),
    ("SVID", "crates/tallow-svid/src/wire.rs", "WIRE_VERSION KT_BINDING_VERSION", "Identity metadata and transparency binding"),
    ("Ledger MCP", "crates/tallow-ledger/src/mcp.rs", "MCP_PROTOCOL_VERSION", "Read-only stdio server for a local ledger vault. Versioned by MCP"),
    ("Transfer commands", "src/stdlib/transfer_net.rs", "@TALLOW-SEND @TALLOW-RECV", "Standard library sender and receiver commands"),
]


def protocols():
    rows = []
    for family, path, keys, purpose in registry:
        source = Path(path).read_text(encoding="utf8")
        values = []
        for key in keys.split():
            if key.startswith("@") and key[1:] in source:
                values.append(key[1:])
                continue
            match = re.search(rf"^pub const {key}:[^=]+=[ ]*([^;]+);", source, re.M)
            if not match:
                raise SystemExit(f"Review {key} in {path}")
            values.append(f"{key} = {match[1]}")
        rows.append(f"| [{family}]({path}) | {'<br>'.join(values)} | {purpose} |")
    return f"""# Protocol inventory

{len(rows)} registered Tallowsphere families. Markers identify exchanges without a single version constant.
External transports and file formats are excluded.

| Family | Versions or markers | Scope |
| --- | --- | --- |
""" + "\n".join(rows) + """

## Tallow-Copy

One separate transfer family has [v1 over TCP](https://github.com/aamirmanisa/Tallow-Copy/blob/a75117c/scripts/tallowx-net.rs)
and [v2 over QUIC](https://github.com/aamirmanisa/Tallow-Copy/blob/a75117c/docs/PROTOCOL-V2.md).
These links are a pinned snapshot. Verify both endpoints before assuming interoperability.

Register new families in `scripts/check_inventory.py` and regenerate both tables with `--write`.
See [architecture](ARCHITECTURE.md) for review rules.
"""


def review(base):
    changed = git("diff", "--name-only", "-z", base, "HEAD").split("\0")
    if "PROTOCOLS.md" in changed:
        return
    added = git("diff", "--name-only", "--diff-filter=A", "-z", base, "HEAD").split("\0")
    candidates = [p for p in added if re.search(r"(^|/)(wire|protocol)([._/]|$).*", p)
                  and p.endswith((".rs", ".tl"))]
    diff = git("diff", "-U0", base, "HEAD", "--", "*.rs", "*.tl")
    if candidates or re.search(r"^\+.*\b(const (?:\w+_)?(?:WIRE|PROTOCOL)_VERSION|enum \w*ProtocolMessage)\b", diff, re.M):
        raise SystemExit(f"Review protocol inventory for new definitions {candidates}. Update PROTOCOLS.md via its generator.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--base")
    args = parser.parse_args()
    for filename, contents in [("CRATES.md", packages()), ("PROTOCOLS.md", protocols())]:
        target = Path(filename)
        if args.write:
            target.write_text(contents, encoding="utf8")
        elif not target.exists() or target.read_text(encoding="utf8") != contents:
            raise SystemExit(f"Stale {filename}. Run python3 scripts/check_inventory.py --write")
    if args.base:
        review(args.base)
