# recon/ — Tallow 1.5.8 deep recon

## Build

```sh
cd /mnt/Personal/tallowsphere
cargo build --release --features packet-capture   # pcap is NOT in a default build
./target/release/tallow --version                 # -> tallow 1.5.8
```

## Run

```sh
export TALLOW_PROXY=socks5h://127.0.0.1:9150      # this box's Tor SOCKS is 9150, not 9050
./target/release/tallow run recon/deep_recon.tl -- <target-url> <outdir>
```

## Scope

`deep_recon.tl` caps at depth 4 (`infra`). Depth 5 (`network`, TCP connect port
scan) is guarded off — it requires `opts.authorized_cidr` and we hold no owner
authorization for a third party's netblock. The script refuses to run if the
depth is raised above 4.

`tallow scope check <url>` is the register gate (deny-by-default,
`configs/tallow/scope/authorized-hosts.toml`). Note: as of 1.5.8 the register
gates the CLI, **not** the `sitescan` path — the scan will run for a host the
register refuses. Check the register yourself before scanning.

## Stages

| # | Stage | Output |
|---|-------|--------|
| 1 | `sitescan` D1–D4 | `scan.json`, `report.md` |
| 2 | inventory extraction | stdout summary |
| 3 | infrastructure map | `infra_map.md` |
| 4 | packet-capture probe | `BLOCKED` or `OPEN` — never assumed |

## Packet capture

`net.capture_start(iface)` needs `CAP_NET_RAW`. Without it the call *raises*
(not `Err`), so the script pre-flights `id -u` and `getcap` instead of
matching a Result.

To unblock, once, as root:

```sh
sudo setcap cap_net_raw,cap_net_admin+eip /mnt/Personal/tallowsphere/target/release/tallow
```

Even then it records **this host's own egress** to the target hosts — never a
third party's internal network. Note that `sitescan` egresses through Tor, so a
capture during a scan sees Tor circuits; a direct-egress run is needed for the
packets to be meaningful.

Tallow's `PacketCapture` also has no pcap *writer*: `.next()` returns raw bytes
into the script and there is no `save`. A pcap file needs `tcpdump`/`dumpcap`
(or a hand-rolled writer), neither of which is installed here.

## Known defects (1.5.8)

- `net.capture_start` raises on permission failure rather than returning `Err`.
- `match` on `Result<()>` is non-exhaustive at runtime — `fs.write_file` cannot be matched.
- `sitescan` ignores the outbound authorization register.
- DoH TXT values render with doubled quotes; `certs.issuers` is always `{}`.
- `time.now().to_iso()` and `StringArray.at()` lack native lowering (silent interpreter fallback).
