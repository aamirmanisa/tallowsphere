//! Standard library: `tallow.topology` — host and port discovery.
//!
//! The first slice of the blueprint's topology lane (`docs/plans/2026-10-tallow-2.0-feature-backlog.md`
//! §A1): a plan-before-run estimator (N11), a per-target and per-prefix rate
//! governor (N10), and two port scanners — a real half-open SYN scan (N01) and
//! a connect scan that works without privileges.
//!
//! Three rules govern everything here:
//!
//! 1. **The scope register is consulted before a packet is built.** A target
//!    absent from `authorized-hosts.toml` is refused with the register's own
//!    refusal, exactly as `tallow scope check` would report it. The scanner is
//!    not a second, weaker door.
//! 2. **The governor is the only thing that paces traffic.** No fixed sleep, no
//!    global rps: a token bucket per target and per prefix (/24 for IPv4, /64
//!    for IPv6), so one host cannot be hammered because another host in the
//!    same run is idle.
//! 3. **Every result says how it was obtained.** A port is `open`, `closed` or
//!    `filtered`, and the technique that produced the verdict travels with the
//!    result — a SYN verdict and a connect verdict are not interchangeable, and
//!    the reconciliation step (N12) will need that distinction.
//!
//! IPv4 supports every technique here. IPv6 (N09) supports the unprivileged
//! paths — `v6_connect_scan` and `v6_discover` (ICMPv6 echo) — and refuses the
//! raw ones by name: a raw TCP SYN over IPv6 needs `IPV6_HDRINCL`, which this
//! build does not set, so `syn_scan` on a literal says so and points at
//! `v6_connect_scan` instead of returning an empty scan.

use super::StdlibResult;
use crate::interp::Value;

use std::collections::HashMap;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpStream, ToSocketAddrs,
};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

// ══════════════════════════════════════════════════════════════════
// Port specification
// ══════════════════════════════════════════════════════════════════

/// Parse a port specification: `22`, `22,80,443`, `1-1024`, or a mix.
///
/// Returns the ports in ascending order, de-duplicated. An empty list is an
/// error, not "scan nothing": a scan with no ports is a typo.
/// A port argument, validated rather than truncated.
///
/// `arg_u64(..) as u16` silently wraps 70000 into 4464, which turns a typo
/// into a probe of a port nobody asked for. Out-of-range is a refusal.
fn arg_port(args: &[Value], idx: usize, default: u16) -> Result<u16, String> {
    let raw = arg_u64(args, idx, default as u64);
    if raw == 0 || raw > u16::MAX as u64 {
        return Err(format!(
            "topology: port {raw} is out of range (expected 1-65535)"
        ));
    }
    Ok(raw as u16)
}

pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    if spec.trim().is_empty() {
        return Err("topology: empty port specification".to_string());
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            // "1,,2" is a typo, and silently scanning 1 and 2 is a scan of
            // ports nobody named. An empty element is an error like any other
            // malformed token; only the empty *spec* has its own message.
            return Err(format!(
                "topology: empty element in port specification '{spec}'"
            ));
        }
        if let Some((a, b)) = part.split_once('-') {
            let lo: u16 = a
                .trim()
                .parse()
                .map_err(|e| format!("topology: bad port range '{part}': {e}"))?;
            let hi: u16 = b
                .trim()
                .parse()
                .map_err(|e| format!("topology: bad port range '{part}': {e}"))?;
            if lo == 0 || hi == 0 {
                return Err(format!("topology: port 0 is not scannable ('{part}')"));
            }
            if lo > hi {
                return Err(format!("topology: reversed port range '{part}'"));
            }
            out.extend(lo..=hi);
        } else {
            let p: u16 = part
                .parse()
                .map_err(|e| format!("topology: bad port '{part}': {e}"))?;
            if p == 0 {
                return Err(format!("topology: port 0 is not scannable ('{part}')"));
            }
            out.push(p);
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        return Err("topology: empty port specification".to_string());
    }
    Ok(out)
}

fn parse_technique(spec: &str) -> Result<Technique, String> {
    match spec.to_ascii_lowercase().as_str() {
        "" | "syn" | "half-open" => Ok(Technique::Syn),
        "connect" | "full" => Ok(Technique::Connect),
        "fin" => Ok(Technique::Evasion(EvasionFlags::Fin)),
        "null" => Ok(Technique::Evasion(EvasionFlags::Null)),
        "xmas" => Ok(Technique::Evasion(EvasionFlags::Xmas)),
        other => Err(format!(
            "topology: unknown technique '{other}' (expected syn, connect, fin, null or xmas)"
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Technique {
    Syn,
    Connect,
    /// FIN / NULL / Xmas (N03). They share one property: the probe carries no
    /// SYN, so an RFC 793 host ignores it on an open port and answers RST on a
    /// closed one. That makes silence "open|filtered", never "open".
    Evasion(EvasionFlags),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EvasionFlags {
    /// Only FIN set.
    Fin,
    /// No flags at all.
    Null,
    /// FIN|PSH|URG.
    Xmas,
}

impl EvasionFlags {
    fn tcp_flags(self) -> u8 {
        match self {
            EvasionFlags::Fin => 0x01,
            EvasionFlags::Null => 0x00,
            EvasionFlags::Xmas => 0x01 | 0x08 | 0x20,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            EvasionFlags::Fin => "fin",
            EvasionFlags::Null => "null",
            EvasionFlags::Xmas => "xmas",
        }
    }
}

impl Technique {
    fn as_str(self) -> &'static str {
        match self {
            Technique::Syn => "syn",
            Technique::Connect => "connect",
            Technique::Evasion(f) => f.as_str(),
        }
    }

    fn is_evasion(self) -> bool {
        matches!(self, Technique::Evasion(_))
    }
}

// ══════════════════════════════════════════════════════════════════
// Scope gate
// ══════════════════════════════════════════════════════════════════

/// Refuse a target the authorization register does not list.
///
/// The register is the same file `net.connect` is documented to consult and
/// `tallow scope check` reads; a scanner that skipped it would be a new
/// un-gated egress path, which is the exact class of defect the capability
/// work closed.
///
/// This delegates to [`crate::scope::require`] rather than open-coding
/// `ScopeRegister::load_default()` + `authorize(..)` as it used to. The two are
/// the same decision — same register, same verb, same date — but the duplicate
/// implementation was invisible to `tests/egress_gate_coverage.rs`, whose
/// gating needle is the literal `scope::require`; that is why
/// `reports/egress-surface-inventory.md` listed this file's five connect sites
/// as ungated while every one of them sits behind a register call. One gate
/// implementation, one spelling, one needle.
///
/// What is *not* gated here, and why (stated rather than silently skipped):
/// `udp_source_v6` (`:683`), `RawSyn::open` (`:696`) and `RawSyn::source_for`
/// (`:725`) put **zero bytes** on the wire — a UDP `connect()` with no `send`
/// is a routing-table lookup for the source address, and a raw `socket()` call
/// names no destination. Gating them would be a decorative gate on traffic that
/// never leaves the process; their callers are all entry points that gate the
/// literal target above, before resolution.
fn require_authorized(target: &str) -> Result<(), String> {
    // `scope::require` hands back the granting entry; this helper only needs to
    // know that a grant exists.
    crate::scope::require(target, "GET")
        .map(|_| ())
        .map_err(|refusal| {
            format!(
                "topology: target '{target}' is not authorized ({}): {}",
                refusal.code(),
                refusal.explain()
            )
        })
}

// ══════════════════════════════════════════════════════════════════
// Rate governor (N10)
// ══════════════════════════════════════════════════════════════════

/// Token bucket, refilled at `rps` tokens per second up to `rps` (one second of
/// burst). A bucket is keyed per target *and* per IPv4 /24, so a single host
/// and a single prefix each have their own ceiling.
struct Bucket {
    tokens: f64,
    last: Instant,
}

/// Per-run governor state. Scoped to the process: a scan run is one call, and
/// carrying state between runs would make the second run's pacing depend on the
/// first run's shape.
struct Governor {
    rps: f64,
    buckets: HashMap<String, Bucket>,
}

/// The two governor keys for an IPv4 target: the host itself, and its /24.
fn v4_keys(target: Ipv4Addr) -> [String; 2] {
    let o = target.octets();
    [
        format!("host:{target}"),
        format!("prefix:{}.{}.{}", o[0], o[1], o[2]),
    ]
}

/// The two governor keys for an IPv6 target: the host itself, and its /64.
///
/// A /64, not a /24: IPv6 has no /24 worth speaking of (a single subnet is a
/// /64, and one host is routinely delegated 2^64 addresses), so keying on a
/// prefix that narrow would give every host its own prefix bucket and let a
/// whole /64 be swept at full rate. The /64 is the smallest unit that is
/// actually an operator's allotment.
fn v6_keys(target: Ipv6Addr) -> [String; 2] {
    let s = target.segments();
    [
        format!("host:{target}"),
        format!(
            "prefix:{}/64",
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)
        ),
    ]
}

impl Governor {
    fn new(rps: f64) -> Self {
        Self {
            rps: rps.max(0.1),
            buckets: HashMap::new(),
        }
    }

    /// Block until one token is available for both `target` and its /24.
    fn acquire(&mut self, target: Ipv4Addr) {
        self.acquire_keys(v4_keys(target));
    }

    /// Block until one token is available for both `target` and its /64.
    fn acquire_v6(&mut self, target: Ipv6Addr) {
        self.acquire_keys(v6_keys(target));
    }

    /// Block until one token is available on every key.
    fn acquire_keys(&mut self, keys: [String; 2]) {
        loop {
            let now = Instant::now();
            let mut ok = true;
            for key in &keys {
                let bucket = self.buckets.entry(key.clone()).or_insert_with(|| Bucket {
                    tokens: self.rps,
                    last: now,
                });
                let elapsed = now.duration_since(bucket.last).as_secs_f64();
                bucket.tokens = (bucket.tokens + elapsed * self.rps).min(self.rps);
                bucket.last = now;
                if bucket.tokens < 1.0 {
                    ok = false;
                }
            }
            if ok {
                for key in &keys {
                    if let Some(b) = self.buckets.get_mut(key) {
                        b.tokens -= 1.0;
                    }
                }
                return;
            }
            // Sleep only as long as the emptiest bucket needs for one token.
            let wait = self
                .buckets
                .values()
                .map(|b| (1.0 - b.tokens).max(0.0) / self.rps)
                .fold(0.0_f64, f64::max);
            std::thread::sleep(Duration::from_secs_f64(wait.min(0.25).max(0.001)));
        }
    }
}

static GOVERNOR: LazyLock<Mutex<Option<Governor>>> = LazyLock::new(|| Mutex::new(None));

fn governor_acquire(target: Ipv4Addr, rps: f64) {
    let mut guard = GOVERNOR.lock().unwrap();
    let gov = guard.get_or_insert_with(|| Governor::new(rps));
    gov.acquire(target);
}

fn governor_acquire_v6(target: Ipv6Addr, rps: f64) {
    let mut guard = GOVERNOR.lock().unwrap();
    let gov = guard.get_or_insert_with(|| Governor::new(rps));
    gov.acquire_v6(target);
}

// ══════════════════════════════════════════════════════════════════
// Planner (N11)
// ══════════════════════════════════════════════════════════════════

/// What a run would cost, computed before anything is sent.
struct Plan {
    ports_per_target: usize,
    technique: Technique,
    rps: f64,
    packets: usize,
    estimated_ms: u128,
    max_rtt_ms: u64,
}

fn make_plan(targets: usize, ports: usize, technique: Technique, rps: f64, timeout_ms: u64) -> Plan {
    let probes = targets.saturating_mul(ports);
    let packets = match technique {
        // One SYN out; one SYN-ACK or RST back. A closed port and an open port
        // cost the same on the wire.
        Technique::Syn => probes,
        Technique::Connect => probes * 2, // SYN, then FIN/ACK
        // One probe out; an open port says nothing back. The cost on the wire
        // is identical to SYN.
        Technique::Evasion(_) => probes,
    };
    // The governor paces probes at `rps`; the wall time is the larger of that
    // and the timeout of the last probe still waiting.
    let paced_ms = (probes as f64 / rps.max(0.1) * 1000.0) as u128;
    Plan {
        ports_per_target: ports,
        technique,
        rps,
        packets,
        estimated_ms: paced_ms + timeout_ms as u128,
        max_rtt_ms: timeout_ms,
    }
}

// ══════════════════════════════════════════════════════════════════
// Scanners
// ══════════════════════════════════════════════════════════════════

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PortState {
    Open,
    Closed,
    Filtered,
    /// No RST came back to a non-SYN probe. The port is either open or
    /// something in the path dropped the probe: RFC 793 requires silence from
    /// an open port, but a firewall that drops and an open port look the same.
    /// Non-RFC-compliant hosts may answer RST on open ports, so a `closed`
    /// verdict from FIN/NULL/Xmas is the only one this technique can trust.
    OpenOrFiltered,
}

fn resolve_v4(target: &str) -> Result<Ipv4Addr, String> {
    let with_port = if target.contains(':') {
        target.to_string()
    } else {
        format!("{target}:0")
    };
    let addrs: Vec<SocketAddr> = with_port
        .to_socket_addrs()
        .map_err(|e| format!("topology: cannot resolve '{target}': {e}"))?
        .collect();
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(format!(
        "topology: '{target}' has no IPv4 address; this build scans IPv4 only (IPv6 has its own unprivileged paths: topology.v6_connect_scan and topology.v6_discover)"
    ))
}

fn connect_probe(target: Ipv4Addr, port: u16, timeout: Duration) -> PortState {
    match TcpStream::connect_timeout(&SocketAddr::from((target, port)), timeout) {
        Ok(_) => PortState::Open,
        Err(e) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused => PortState::Closed,
            _ => PortState::Filtered,
        },
    }
}

// ── IPv6 targets (N09) ────────────────────────────────────────────

/// A resolved IPv6 destination, with the link-local scope id kept separate.
///
/// `SocketAddrV6` needs a numeric scope id, so `fe80::1%eth0` has to have its
/// zone resolved to an interface index before a socket can be addressed. The
/// literal is kept for reporting: two targets that differ only by zone are
/// different destinations, and the result must not collapse them.
struct V6Target {
    addr: Ipv6Addr,
    scope_id: u32,
    display: String,
}

/// Parse `::1`, `2001:db8::1`, `[::1]`, or `fe80::1%eth0`.
///
/// Brackets are accepted because that is how a literal appears in a URL and in
/// a `SocketAddr` rendering; the zone is returned separately rather than
/// dropped, because dropping it would silently retarget a link-local probe.
fn parse_v6_literal(target: &str) -> Option<(Ipv6Addr, Option<String>)> {
    let t = target.trim();
    let t = match t.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']').unwrap_or(rest),
        None => t,
    };
    let (addr, zone) = match t.split_once('%') {
        Some((a, z)) => (a, Some(z.to_string())),
        None => (t, None),
    };
    addr.parse::<Ipv6Addr>().ok().map(|a| (a, zone))
}

/// Resolve a zone name (`eth0`) or numeric scope id to an interface index.
///
/// The numeric form needs nothing but the string. The name form needs
/// `if_nametoindex(3)`, which `libc` exposes on Unix only; on any other target
/// the index cannot be resolved, so a name is refused by name rather than
/// silently becoming scope 0 (which would retarget a link-local probe).
fn scope_id_for(zone: &str) -> Result<u32, String> {
    if let Ok(n) = zone.parse::<u32>() {
        return Ok(n);
    }
    #[cfg(unix)]
    {
        let name = std::ffi::CString::new(zone.to_string())
            .map_err(|_| format!("topology: invalid IPv6 scope id '{zone}'"))?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(format!(
                "topology: IPv6 scope id '{zone}' names no interface on this host"
            ));
        }
        Ok(index)
    }
    // `if_nametoindex` is a libc entry point that Windows does not export. A
    // numeric scope id above still works; a *named* zone cannot be resolved
    // here, and pretending otherwise (returning 0) would silently address the
    // wrong interface.
    #[cfg(not(unix))]
    {
        Err(format!(
            "topology: IPv6 scope id '{zone}' is an interface name, and resolving a name to a scope id needs if_nametoindex, which this build does not implement on this platform (unix only); pass the numeric interface index instead"
        ))
    }
}

fn resolve_v6(target: &str) -> Result<V6Target, String> {
    if let Some((addr, zone)) = parse_v6_literal(target) {
        let scope_id = match zone.as_deref() {
            Some(z) => scope_id_for(z)?,
            None => 0,
        };
        let display = match &zone {
            Some(z) => format!("{addr}%{z}"),
            None => addr.to_string(),
        };
        return Ok(V6Target {
            addr,
            scope_id,
            display,
        });
    }
    // A name: keep its first AAAA record, and carry the kernel's scope id so a
    // link-local name resolves to the interface that owns it.
    let addrs = (target, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("topology: cannot resolve '{target}': {e}"))?;
    for addr in addrs {
        if let SocketAddr::V6(v6) = addr {
            return Ok(V6Target {
                addr: *v6.ip(),
                scope_id: v6.scope_id(),
                display: v6.ip().to_string(),
            });
        }
    }
    Err(format!("topology: '{target}' has no IPv6 address"))
}

fn connect_probe_v6(target: &V6Target, port: u16, timeout: Duration) -> PortState {
    let sock = SocketAddr::V6(SocketAddrV6::new(target.addr, port, 0, target.scope_id));
    match TcpStream::connect_timeout(&sock, timeout) {
        Ok(_) => PortState::Open,
        Err(e) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused => PortState::Closed,
            _ => PortState::Filtered,
        },
    }
}

/// The refusal a raw-socket technique owes an IPv6 caller.
///
/// A raw TCP segment over IPv6 needs `IPV6_HDRINCL` (and CAP_NET_RAW), which
/// this build does not set: there is no IPv6 equivalent of the IPv4
/// `IP_HDRINCL` path below. Returning an empty scan would claim "nothing is
/// open", which is a measurement that was never taken, so the request is
/// refused and the working alternative is named.
fn v6_raw_refusal(technique: Technique, target: &str) -> String {
    format!(
        "topology.{}: '{target}' is an IPv6 target and a raw {} probe over IPv6 needs IPV6_HDRINCL, which this build does not set; use topology.v6_connect_scan(target, ports, timeout_ms, rps) — the unprivileged connect path works over IPv6",
        match technique {
            Technique::Syn => "syn_scan".to_string(),
            Technique::Evasion(f) => format!("{}_scan", f.as_str()),
            Technique::Connect => "connect_scan".to_string(),
        },
        match technique {
            Technique::Syn => "TCP SYN",
            Technique::Evasion(f) => match f {
                EvasionFlags::Fin => "FIN",
                EvasionFlags::Null => "NULL",
                EvasionFlags::Xmas => "Xmas",
            },
            Technique::Connect => "connect",
        }
    )
}

// ── Raw SYN probe (Linux) ─────────────────────────────────────────

#[cfg(target_os = "linux")]
mod raw {
    use super::PortState;
    use std::io;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::unix::io::RawFd;
    use std::time::{Duration, Instant};

    /// A raw TCP socket with `IP_HDRINCL`: the caller builds the IPv4 header.
    pub struct RawSyn {
        fd: RawFd,
    }

    impl Drop for RawSyn {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// One ICMPv6 echo request (type 128), returning the round-trip time when
    /// the matching echo reply (type 129) comes back (N09).
    ///
    /// The checksum is computed over the IPv6 pseudo-header (RFC 8200 §8.1)
    /// from the source address the route selects, because a raw ICMPv6 packet
    /// with a zero or wrong checksum is dropped by the peer silently — which is
    /// indistinguishable from a filtered host. The kernel also computes it for
    /// ICMPv6 sockets; writing the same value is harmless, and writing it means
    /// the probe is correct on a stack that expects the sender to.
    ///
    /// The reply is matched on our id, sequence and payload marker, so a
    /// concurrent ping from another process is not credited to this one.
    pub fn icmpv6_echo(
        dst: Ipv6Addr,
        scope_id: u32,
        timeout: Duration,
    ) -> io::Result<Option<u128>> {
        unsafe {
            let fd = libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let tv = libc::timeval {
                tv_sec: timeout.as_secs() as libc::time_t,
                tv_usec: timeout.subsec_micros() as libc::suseconds_t,
            };
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            );

            // The source address for the pseudo-header: a connected UDP socket
            // makes the routing decision without putting a packet on the wire.
            let src = match udp_source_v6(dst, scope_id) {
                Ok(a) => a,
                Err(e) => {
                    libc::close(fd);
                    return Err(e);
                }
            };

            let id = (std::process::id() & 0xffff) as u16;
            let seq: u16 = 1;
            let payload = b"tallow-n09";
            let mut packet = vec![0u8; 8 + payload.len()];
            packet[0] = 128; // ICMPv6 echo request
            packet[1] = 0;
            packet[4..6].copy_from_slice(&id.to_be_bytes());
            packet[6..8].copy_from_slice(&seq.to_be_bytes());
            packet[8..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(40 + packet.len());
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(packet.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, libc::IPPROTO_ICMPV6 as u8]);
            pseudo.extend_from_slice(&packet);
            let ck = checksum(&pseudo);
            packet[2..4].copy_from_slice(&ck.to_be_bytes());

            let sa = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr {
                    s6_addr: dst.octets(),
                },
                sin6_scope_id: scope_id,
            };
            let started = Instant::now();
            let sent = libc::sendto(
                fd,
                packet.as_ptr() as *const libc::c_void,
                packet.len(),
                0,
                &sa as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            );
            if sent < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(err);
            }

            // Linux hands a raw ICMPv6 socket the ICMPv6 message without the
            // IPv6 header, so the buffer starts at the type byte.
            let deadline = Instant::now() + timeout;
            let mut buf = [0u8; 2048];
            while Instant::now() < deadline {
                let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut
                    {
                        break;
                    }
                    libc::close(fd);
                    return Err(err);
                }
                let n = n as usize;
                if n < 8 + payload.len() {
                    continue;
                }
                if buf[0] == 129
                    && u16::from_be_bytes([buf[4], buf[5]]) == id
                    && u16::from_be_bytes([buf[6], buf[7]]) == seq
                    && &buf[8..8 + payload.len()] == payload
                {
                    let rtt = started.elapsed().as_millis();
                    libc::close(fd);
                    return Ok(Some(rtt));
                }
                // Some other ICMPv6 message (a neighbour solicitation, another
                // process's ping): not ours, keep listening until the deadline.
            }
            libc::close(fd);
            Ok(None)
        }
    }

    /// The IPv6 source address a datagram to `dst` would leave from.
    fn udp_source_v6(dst: Ipv6Addr, scope_id: u32) -> io::Result<Ipv6Addr> {
        let sock = std::net::UdpSocket::bind("[::]:0")?;
        sock.connect(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            dst, 53, 0, scope_id,
        )))?;
        match sock.local_addr()?.ip() {
            IpAddr::V6(v6) => Ok(v6),
            _ => Err(io::Error::new(io::ErrorKind::Other, "no IPv6 source")),
        }
    }

    impl RawSyn {
        pub fn open() -> io::Result<Self> {
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let one: libc::c_int = 1;
                if libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_HDRINCL,
                    &one as *const _ as *const libc::c_void,
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) < 0
                {
                    let err = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }
                Ok(Self { fd })
            }
        }

        /// Build and send one SYN for `dst:port` from `src_port`.
        /// The address a SYN to `dst` would leave from.
        ///
        /// A connect() on a UDP socket sends nothing and lets the routing
        /// table answer; the TCP checksum needs this address in its
        /// pseudo-header, and a zero there makes every probe fail validation
        /// at the peer (silently — which looks exactly like a filtered port).
        pub fn source_for(dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
            let sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
            sock.connect(std::net::SocketAddr::from((dst, 53)))?;
            match sock.local_addr()?.ip() {
                std::net::IpAddr::V4(v4) => Ok(v4),
                _ => Err(io::Error::new(io::ErrorKind::Other, "no IPv4 source")),
            }
        }

        /// Send one TCP probe with `flags` in the TCP header.
        ///
        /// SYN uses the same builder with `0x02`; FIN/NULL/Xmas (N03) use it
        /// with their own flag sets, which is why the flag byte is a parameter
        /// rather than a constant.
        pub fn send_probe(
            &self,
            src: Ipv4Addr,
            dst: Ipv4Addr,
            src_port: u16,
            dst_port: u16,
            seq: u32,
            flags: u8,
        ) -> io::Result<()> {
            let mut packet = [0u8; 40];
            // IPv4 header
            packet[0] = 0x45;
            packet[1] = 0;
            packet[2..4].copy_from_slice(&(40u16).to_be_bytes());
            packet[4..6].copy_from_slice(&0u16.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            packet[8] = 64; // TTL
            packet[9] = libc::IPPROTO_TCP as u8;
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            // TCP header
            packet[20..22].copy_from_slice(&src_port.to_be_bytes());
            packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
            packet[24..28].copy_from_slice(&seq.to_be_bytes());
            packet[28..32].copy_from_slice(&0u32.to_be_bytes()); // ack
            packet[32] = 5 << 4; // data offset
            packet[33] = flags;
            packet[34..36].copy_from_slice(&64240u16.to_be_bytes()); // window
            packet[36..38].copy_from_slice(&0u16.to_be_bytes()); // checksum, filled below
            packet[38..40].copy_from_slice(&0u16.to_be_bytes());

            // TCP checksum over the pseudo-header + TCP segment.
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&src.octets());
            pseudo[4..8].copy_from_slice(&dst.octets());
            pseudo[8] = 0;
            pseudo[9] = libc::IPPROTO_TCP as u8;
            pseudo[10..12].copy_from_slice(&(20u16).to_be_bytes());
            let mut sum_data = Vec::with_capacity(32);
            sum_data.extend_from_slice(&pseudo);
            sum_data.extend_from_slice(&packet[20..40]);
            let ck = checksum(&sum_data);
            packet[36..38].copy_from_slice(&ck.to_be_bytes());

            let sa = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: dst_port.to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(dst.octets()),
                },
                sin_zero: [0; 8],
            };
            let sent = unsafe {
                libc::sendto(
                    self.fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &sa as *const _ as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// One ICMP echo request, returning the round-trip time when a reply
        /// for *this* id/sequence comes back (N04).
        ///
        /// The reply is matched on the payload marker as well as the id, so a
        /// concurrent ping from another process on the same host is not
        /// credited to this one.
        pub fn icmp_echo(dst: Ipv4Addr, timeout: Duration) -> io::Result<Option<u128>> {
            unsafe {
                let fd = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let tv = libc::timeval {
                    tv_sec: timeout.as_secs() as libc::time_t,
                    tv_usec: timeout.subsec_micros() as libc::suseconds_t,
                };
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    &tv as *const _ as *const libc::c_void,
                    mem::size_of::<libc::timeval>() as libc::socklen_t,
                );

                let id = (std::process::id() & 0xffff) as u16;
                let seq: u16 = 1;
                let payload = b"tallow-n04";
                let mut packet = vec![0u8; 8 + payload.len()];
                packet[0] = 8; // echo request
                packet[1] = 0;
                packet[4..6].copy_from_slice(&id.to_be_bytes());
                packet[6..8].copy_from_slice(&seq.to_be_bytes());
                packet[8..].copy_from_slice(payload);
                let ck = checksum(&packet);
                packet[2..4].copy_from_slice(&ck.to_be_bytes());

                let sa = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(dst.octets()),
                    },
                    sin_zero: [0; 8],
                };
                let started = Instant::now();
                let sent = libc::sendto(
                    fd,
                    packet.as_ptr() as *const libc::c_void,
                    packet.len(),
                    0,
                    &sa as *const _ as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
                if sent < 0 {
                    let err = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(err);
                }

                let deadline = Instant::now() + timeout;
                let mut buf = [0u8; 2048];
                while Instant::now() < deadline {
                    let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock
                            || err.kind() == io::ErrorKind::TimedOut
                        {
                            break;
                        }
                        libc::close(fd);
                        return Err(err);
                    }
                    let n = n as usize;
                    if n < 28 {
                        continue;
                    }
                    let ihl = ((buf[0] & 0x0f) as usize) * 4;
                    let icmp = &buf[ihl..n];
                    if icmp.len() < 8 + payload.len() {
                        continue;
                    }
                    // Echo reply, our id/seq, our marker.
                    if icmp[0] == 0
                        && u16::from_be_bytes([icmp[4], icmp[5]]) == id
                        && u16::from_be_bytes([icmp[6], icmp[7]]) == seq
                        && &icmp[8..8 + payload.len()] == payload
                    {
                        let rtt = started.elapsed().as_millis();
                        libc::close(fd);
                        return Ok(Some(rtt));
                    }
                }
                libc::close(fd);
                Ok(None)
            }
        }

        /// Collect replies for `timeout`, returning (port, open?) per probe.
        ///
        /// A SYN-ACK means open; a RST means closed; silence means filtered.
        /// Every other packet on the wire is somebody else's traffic and is
        /// dropped rather than interpreted.
        pub fn collect(
            &self,
            dst: Ipv4Addr,
            src_port: u16,
            probes: &[u16],
            timeout: Duration,
        ) -> io::Result<Vec<(u16, PortState)>> {
            let deadline = Instant::now() + timeout;
            let mut state: Vec<(u16, PortState)> =
                probes.iter().map(|p| (*p, PortState::Filtered)).collect();
            let mut seen = 0usize;
            let mut buf = [0u8; 2048];

            // Non-blocking reads with a short poll, so one late reply cannot
            // stall the whole window.
            let flags = unsafe { libc::fcntl(self.fd, libc::F_GETFL) };
            unsafe {
                libc::fcntl(self.fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }

            while Instant::now() < deadline && seen < probes.len() {
                let n = unsafe {
                    libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        _ => return Err(err),
                    }
                }
                let n = n as usize;
                if n < 40 {
                    continue;
                }
                let ihl = ((buf[0] & 0x0f) as usize) * 4;
                if n < ihl + 20 || buf[9] != libc::IPPROTO_TCP as u8 {
                    continue;
                }
                let src_ip = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                if src_ip != dst {
                    continue;
                }
                let tcp = &buf[ihl..];
                let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
                let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
                if dport != src_port {
                    continue;
                }
                let flags = tcp[13];
                let is_open = flags & 0x12 == 0x12; // SYN|ACK
                let is_closed = flags & 0x04 != 0; // RST
                if !is_open && !is_closed {
                    continue;
                }
                if let Some(slot) = state.iter_mut().find(|(p, _)| *p == sport) {
                    if slot.1 == PortState::Filtered {
                        slot.1 = if is_open {
                            PortState::Open
                        } else {
                            PortState::Closed
                        };
                        seen += 1;
                    }
                }
            }
            Ok(state)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod raw {
    use super::PortState;
    use std::io;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    pub struct RawSyn;

    pub fn icmpv6_echo(
        _dst: std::net::Ipv6Addr,
        _scope_id: u32,
        _timeout: std::time::Duration,
    ) -> io::Result<Option<u128>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IPv6 host discovery over ICMPv6 needs raw sockets, which this build does not implement on this platform (Linux only)",
        ))
    }

    impl RawSyn {
        pub fn icmp_echo(
            _dst: std::net::Ipv4Addr,
            _timeout: std::time::Duration,
        ) -> io::Result<Option<u128>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "host discovery over ICMP needs raw sockets (Linux only)",
            ))
        }

        pub fn open() -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "topology.syn_scan needs raw sockets, which this build does not implement on this platform (Linux only); use technique: 'connect'",
            ))
        }

        pub fn source_for(_dst: Ipv4Addr) -> io::Result<Ipv4Addr> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "topology.syn_scan: choosing a source address needs a routing lookup through a raw socket, which this build does not implement on this platform (Linux only)",
            ))
        }

        pub fn send_probe(
            &self,
            _src: Ipv4Addr,
            _dst: Ipv4Addr,
            _src_port: u16,
            _dst_port: u16,
            _seq: u32,
            _flags: u8,
        ) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "topology.syn_scan: sending a hand-built TCP segment needs a raw socket (IP_HDRINCL), which this build does not implement on this platform (Linux only)",
            ))
        }

        pub fn collect(
            &self,
            _dst: Ipv4Addr,
            _src_port: u16,
            _probes: &[u16],
            _timeout: Duration,
        ) -> io::Result<Vec<(u16, PortState)>> {
            // A raw SYN probe never opened (see `open()`), so there is nothing
            // to collect. Returning an empty vector would be indistinguishable
            // from "every port was probed and none answered", so it is an
            // error naming the missing capability instead.
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "topology: reading raw SYN replies needs raw sockets, which this build does not implement on this platform (Linux only)",
            ))
        }
    }
}

// ══════════════════════════════════════════════════════════════════
// Host discovery (N04)
// ══════════════════════════════════════════════════════════════════

/// One discovery method's verdict, with the confidence it earns.
///
/// The union is deliberately not a boolean: ICMP is widely filtered, so
/// "no reply to ping" is weak evidence of absence while "reply to ping" is
/// strong evidence of presence. Each method carries its own weight and the
/// result reports which ones spoke.
struct MethodResult {
    name: &'static str,
    alive: bool,
    rtt_ms: Option<u128>,
    confidence: f64,
}

fn discover_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    let methods = arg_str(&args, 1, "methods").unwrap_or_else(|_| "icmp_echo,tcp_syn".to_string());
    let ports = parse_ports(&arg_str(&args, 2, "ports").unwrap_or_else(|_| "80,443,22".to_string()))?;
    let timeout_ms = arg_u64(&args, 3, 500);
    let rps = arg_u64(&args, 4, 20).max(1) as f64;

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;

    // An IPv6 literal has its own discovery path; pointing at it is more use
    // than the generic "no IPv4 address" refusal.
    if parse_v6_literal(&target).is_some() {
        return Err(format!(
            "topology.discover: '{target}' is an IPv6 target; the ICMPv4/TCP-SYN union here is IPv4-only — use topology.v6_discover(target, timeout_ms), which sends an ICMPv6 echo request"
        ));
    }

    require_authorized(&target)?;
    let dst = resolve_v4(&target)?;
    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();

    let wanted: Vec<String> = methods
        .split(',')
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect();
    if wanted.is_empty() {
        return Err("topology.discover: no discovery methods requested".to_string());
    }

    let mut results: Vec<MethodResult> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();

    for method in &wanted {
        match method.as_str() {
            "icmp_echo" | "icmp" => {
                governor_acquire(dst, rps);
                match raw::RawSyn::icmp_echo(dst, timeout) {
                    Ok(rtt) => results.push(MethodResult {
                        name: "icmp_echo",
                        alive: rtt.is_some(),
                        rtt_ms: rtt,
                        // A reply proves presence; silence proves little,
                        // because many hosts and paths drop ICMP.
                        confidence: if rtt.is_some() { 0.9 } else { 0.2 },
                    }),
                    Err(e) => unsupported.push(format!("icmp_echo: {e}")),
                }
            }
            "tcp_syn" | "tcp" => {
                let sock = match raw::RawSyn::open() {
                    Ok(s) => s,
                    Err(e) => {
                        unsupported.push(format!("tcp_syn: {e}"));
                        continue;
                    }
                };
                let src = match raw::RawSyn::source_for(dst) {
                    Ok(s) => s,
                    Err(e) => {
                        unsupported.push(format!("tcp_syn: {e}"));
                        continue;
                    }
                };
                let src_port = 40000 + (std::process::id() % 20000) as u16;
                let mut seq: u32 = 0x0dd5_0000 ^ (std::process::id() as u32) << 8;
                for port in &ports {
                    governor_acquire(dst, rps);
                    seq = seq.wrapping_add(1);
                    if let Err(e) = sock.send_probe(src, dst, src_port, *port, seq, 0x02) {
                        unsupported.push(format!("tcp_syn send {port}: {e}"));
                        break;
                    }
                }
                match sock.collect(dst, src_port, &ports, timeout) {
                    Ok(states) => {
                        // Any RST or SYN-ACK is a host that answered. Silence
                        // on all three probes is the weak case.
                        let answered = states.iter().any(|(_, s)| *s != PortState::Filtered);
                        results.push(MethodResult {
                            name: "tcp_syn",
                            alive: answered,
                            rtt_ms: None,
                            confidence: if answered { 0.8 } else { 0.3 },
                        });
                    }
                    Err(e) => unsupported.push(format!("tcp_syn: {e}")),
                }
            }
            // ARP is the only method that sees a host which blocks IP. It
            // needs an AF_PACKET socket bound to the interface, so it is not
            // implemented yet; saying so is better than silently reporting
            // "down" for an on-link host.
            "arp" => unsupported.push(
                "arp: not implemented in this build (AF_PACKET link-layer discovery)".to_string(),
            ),
            other => unsupported.push(format!("{other}: unknown discovery method")),
        }
    }

    let alive = results.iter().any(|r| r.alive);
    let confidence = if alive {
        results
            .iter()
            .filter(|r| r.alive)
            .map(|r| r.confidence)
            .fold(0.0_f64, f64::max)
    } else if results.is_empty() {
        0.0
    } else {
        // No method spoke: the host may be down, or every probe may have been
        // filtered. That is not the same claim, and the number says so.
        0.6
    };

    let method_values: Vec<Value> = results
        .iter()
        .map(|r| Value::Struct {
            name: "DiscoveryMethod".to_string(),
            fields: vec![
                ("name".to_string(), Value::String(r.name.to_string())),
                ("alive".to_string(), Value::Bool(r.alive)),
                (
                    "rtt_ms".to_string(),
                    match r.rtt_ms {
                        Some(ms) => Value::Int(ms as i128),
                        None => Value::Nil,
                    },
                ),
                ("confidence".to_string(), Value::Float(r.confidence)),
            ],
        })
        .collect();

    Ok(Value::Struct {
        name: "DiscoveryResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(dst.to_string())),
            ("alive".to_string(), Value::Bool(alive)),
            ("confidence".to_string(), Value::Float(confidence)),
            ("methods".to_string(), Value::Array(method_values)),
            (
                "unsupported".to_string(),
                Value::Array(
                    unsupported
                        .iter()
                        .map(|m| Value::String(m.clone()))
                        .collect(),
                ),
            ),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// IPv6 scanning (N09)
// ══════════════════════════════════════════════════════════════════

/// Unprivileged IPv6 connect scan.
///
/// `connect()` needs no raw socket, so it is the one port-scan technique that
/// works over IPv6 on an unprivileged process. The verdicts are the same three
/// a v4 connect scan produces, from the same evidence: the kernel's connect
/// either completed, was refused, or did not.
fn v6_connect_scan_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    let ports = parse_ports(&arg_str(&args, 1, "ports")?)?;
    let timeout_ms = arg_u64(&args, 2, 1000);
    let rps = arg_u64(&args, 3, 20).max(1) as f64;

    // The gate comes before resolution as well as before the first probe: a
    // name target would otherwise put a DNS query on the wire first.
    require_authorized(&target)?;
    let dst = resolve_v6(&target)?;

    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let mut open = Vec::new();
    let mut closed = Vec::new();
    let mut filtered = Vec::new();
    let mut sent = 0usize;

    for port in &ports {
        governor_acquire_v6(dst.addr, rps);
        sent += 1;
        match connect_probe_v6(&dst, *port, timeout) {
            PortState::Open => open.push(*port),
            PortState::Closed => closed.push(*port),
            // A connect probe cannot be undecided; anything other than a
            // completed or refused connect is a filtered path.
            PortState::Filtered | PortState::OpenOrFiltered => filtered.push(*port),
        }
    }

    open.sort_unstable();
    closed.sort_unstable();
    filtered.sort_unstable();

    Ok(Value::Struct {
        name: "ScanResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(dst.display)),
            (
                "technique".to_string(),
                Value::String(Technique::Connect.as_str().to_string()),
            ),
            (
                "open".to_string(),
                Value::Array(open.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "closed".to_string(),
                Value::Array(closed.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "filtered".to_string(),
                Value::Array(filtered.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            ("open_or_filtered".to_string(), Value::Array(Vec::new())),
            // A connect scan cannot be undecided, so it carries no caveat; the
            // evidence field is what distinguishes it from a SYN verdict.
            ("caveat".to_string(), Value::String(String::new())),
            // The link-local scope id actually used (0 when the target needed
            // none): evidence that the zone was resolved rather than dropped.
            ("scope_id".to_string(), Value::Int(dst.scope_id as i128)),
            ("sent".to_string(), Value::Int(sent as i128)),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

/// IPv6 host discovery over ICMPv6 echo (type 128 / reply 129).
///
/// Confidence is reported the way v4 discovery reports it: a reply proves
/// presence (0.9), silence proves little (0.2) because a host or a path that
/// drops ICMPv6 is indistinguishable from an absent one. NDP is stronger on
/// link but only sees an on-link host, so it is not claimed here.
fn v6_discover_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    let timeout_ms = arg_u64(&args, 1, 500);

    require_authorized(&target)?;
    let dst = resolve_v6(&target)?;

    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let mut results: Vec<MethodResult> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();

    governor_acquire_v6(dst.addr, 20.0);
    match raw::icmpv6_echo(dst.addr, dst.scope_id, timeout) {
        Ok(rtt) => results.push(MethodResult {
            name: "icmpv6_echo",
            alive: rtt.is_some(),
            rtt_ms: rtt,
            confidence: if rtt.is_some() { 0.9 } else { 0.2 },
        }),
        // A raw socket may be denied (CAP_NET_RAW): say so rather than
        // reporting the host down on the strength of a probe never sent.
        Err(e) => unsupported.push(format!("icmpv6_echo: {e}")),
    }

    let alive = results.iter().any(|r| r.alive);
    let rtt_ms = results.iter().find_map(|r| r.rtt_ms);
    let confidence = if alive {
        results
            .iter()
            .filter(|r| r.alive)
            .map(|r| r.confidence)
            .fold(0.0_f64, f64::max)
    } else if results.is_empty() {
        0.0
    } else {
        0.6
    };

    let method_values: Vec<Value> = results
        .iter()
        .map(|r| Value::Struct {
            name: "DiscoveryMethod".to_string(),
            fields: vec![
                ("name".to_string(), Value::String(r.name.to_string())),
                ("alive".to_string(), Value::Bool(r.alive)),
                (
                    "rtt_ms".to_string(),
                    match r.rtt_ms {
                        Some(ms) => Value::Int(ms as i128),
                        None => Value::Nil,
                    },
                ),
                ("confidence".to_string(), Value::Float(r.confidence)),
            ],
        })
        .collect();

    Ok(Value::Struct {
        name: "DiscoveryResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(dst.display)),
            ("alive".to_string(), Value::Bool(alive)),
            ("confidence".to_string(), Value::Float(confidence)),
            (
                "rtt_ms".to_string(),
                match rtt_ms {
                    Some(ms) => Value::Int(ms as i128),
                    None => Value::Nil,
                },
            ),
            ("methods".to_string(), Value::Array(method_values)),
            (
                "unsupported".to_string(),
                Value::Array(
                    unsupported
                        .iter()
                        .map(|m| Value::String(m.clone()))
                        .collect(),
                ),
            ),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// TLS posture (N06)
// ══════════════════════════════════════════════════════════════════

/// Records the certificate chain the server presents while accepting it, so
/// the report can be produced even for an untrusted or expired certificate.
///
/// Verification is deliberately split: the handshake must complete to observe
/// the negotiated version and cipher, and a host with a bad certificate still
/// has a posture worth reporting. The trust decision is made afterwards
/// against the same root store, and its failure is reported as data
/// (`trusted=false`, `trust_error=…`) rather than aborting the probe.
#[derive(Debug)]
struct CapturingVerifier {
    certs: Mutex<Vec<Vec<u8>>>,
    inner: std::sync::Arc<rustls::client::WebPkiServerVerifier>,
}

impl rustls::client::danger::ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut recorded = self.certs.lock().unwrap();
        recorded.clear();
        recorded.push(end_entity.as_ref().to_vec());
        for cert in intermediates {
            recorded.push(cert.as_ref().to_vec());
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Read a DER length at `i`, returning (length, index of first content byte).
fn der_length(der: &[u8], i: usize) -> Option<(usize, usize)> {
    let first = *der.get(i)? as usize;
    if first & 0x80 == 0 {
        return Some((first, i + 1));
    }
    let n = first & 0x7f;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for k in 0..n {
        len = (len << 8) | *der.get(i + 1 + k)? as usize;
    }
    Some((len, i + 1 + n))
}

/// Extract the dNSName entries from a certificate's subjectAltName extension.
///
/// A dependency-free walk for the one extension the posture report needs:
/// OID 2.5.29.17 (06 03 55 1D 11), wrapped in an OCTET STRING, containing a
/// SEQUENCE of GeneralNames where a dNSName is context tag 2 (0x82). IP
/// addresses (0x87) and other name forms are deliberately not returned here —
/// they are a different kind of answer to "which names does this certificate
/// cover".
fn san_dns_names(der: &[u8]) -> Vec<String> {
    let oid = [0x06u8, 0x03, 0x55, 0x1D, 0x11];
    let mut names = Vec::new();
    let pos = match der.windows(oid.len()).position(|w| w == oid) {
        Some(p) => p + oid.len(),
        None => return names,
    };
    let mut i = pos;
    if der.get(i) != Some(&0x04) {
        return names;
    }
    i += 1;
    let (outer_len, next) = match der_length(der, i) {
        Some(v) => v,
        None => return names,
    };
    i = next;
    if der.get(i) != Some(&0x30) {
        return names;
    }
    i += 1;
    let (_seq_len, next) = match der_length(der, i) {
        Some(v) => v,
        None => return names,
    };
    i = next;
    let end = (i + outer_len).min(der.len());
    while i < end {
        let tag = der[i];
        i += 1;
        let (len, next) = match der_length(der, i) {
            Some(v) => v,
            None => break,
        };
        i = next;
        if i + len > der.len() {
            break;
        }
        if tag == 0x82 {
            names.push(String::from_utf8_lossy(&der[i..i + len]).to_string());
        }
        i += len;
    }
    names
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tls_posture_fn(args: Vec<Value>) -> StdlibResult {
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use sha2::Digest;
    use std::sync::Arc;

    let target = arg_str(&args, 0, "target")?;
    let port = arg_port(&args, 1, 443)?;
    let timeout_ms = arg_u64(&args, 2, 3000);
    let sni = match args.get(3) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => target.clone(),
    };

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let addr = resolve_v4(&target)?;

    // rustls refuses to guess when more than one provider is linked, and the
    // panic happens deep inside the verifier rather than at the call site, so
    // the provider is installed once here before any rustls type is built.
    // Process-wide provider selection lives in one place so the provider
    // report stays truthful; the probe pins the same choice per-config below
    // (post-quantum hybrid by default, like Chrome).
    let _ = crate::net::tls_provider::install();

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots.clone()))
        .build()
        .map_err(|e| format!("topology.tls_posture: cannot build the verifier: {e}"))?;
    let capturing = Arc::new(CapturingVerifier {
        certs: Mutex::new(Vec::new()),
        inner,
    });

    // The custom verifier replaces the built-in chain walk, so the root store
    // is not installed on the client config: it is held by the verifier, which
    // applies it after the handshake to produce the trust verdict.
    // Pin the provider: a second provider in the dependency graph makes the
    // implicit default ambiguous, and rustls panics rather than guessing. The
    // probe offers the post-quantum hybrid (X25519MLKEM768 first, X25519 key
    // share beside it) like Chrome does; TALLOW_TLS_CLASSICAL=1 makes it classical.
    let provider = crate::net::tls_provider::probe_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("topology.tls_posture: cannot configure TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(capturing.clone())
        .with_no_client_auth();
    // Offering both makes the server's choice observable; with no ALPN offered
    // a server that only speaks h2 would still answer, and the report would
    // silently lose a protocol fact.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| format!("topology.tls_posture: '{sni}' is not a valid server name"))?;

    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut sock = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(addr), port), timeout)
        .map_err(|e| format!("topology.tls_posture: connect {addr}:{port} failed: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();

    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name.clone())
        .map_err(|e| format!("topology.tls_posture: cannot start a TLS session: {e}"))?;

    let deadline = Instant::now() + timeout;
    while conn.is_handshaking() {
        if Instant::now() > deadline {
            return Err(format!(
                "topology.tls_posture: handshake with {addr}:{port} did not complete within {timeout_ms} ms"
            ));
        }
        match conn.complete_io(&mut sock) {
            Ok(_) => {}
            Err(e) => {
                return Err(format!(
                    "topology.tls_posture: handshake with {addr}:{port} failed: {e}"
                ))
            }
        }
    }

    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        Some(other) => return Err(format!("topology.tls_posture: unexpected version {other:?}")),
        None => "none",
    }
    .to_string();
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "none".to_string());
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string())
        .unwrap_or_default();
    // The key exchange the server picked: X25519MLKEM768 when it speaks the
    // hybrid, X25519 (or another classical group) when it doesn't.
    let kx_group = conn
        .negotiated_key_exchange_group()
        .map(|g| group_name(u16::from(g.name())))
        .unwrap_or_else(|| "none".to_string());

    let chain = capturing.certs.lock().unwrap().clone();
    let leaf = chain.first().cloned().unwrap_or_default();
    let trust = if leaf.is_empty() {
        Err("no certificate presented".to_string())
    } else {
        let end = CertificateDer::from(leaf.clone());
        let intermediates: Vec<CertificateDer<'static>> = chain
            .iter()
            .skip(1)
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        capturing
            .inner
            .verify_server_cert(
                &end,
                &intermediates,
                &server_name,
                &[],
                UnixTime::now(),
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    };

    let mut hasher = sha2::Sha256::new();
    hasher.update(&leaf);
    let fingerprint = hex_lower(&hasher.finalize());

    Ok(Value::Struct {
        name: "TLSReport".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(addr.to_string())),
            ("port".to_string(), Value::Int(port as i128)),
            ("server_name".to_string(), Value::String(sni)),
            ("version".to_string(), Value::String(version)),
            ("cipher".to_string(), Value::String(cipher)),
            ("alpn".to_string(), Value::String(alpn)),
            ("kx_group".to_string(), Value::String(kx_group.clone())),
            ("pq_hybrid".to_string(), Value::Bool(kx_group.contains("MLKEM"))),
            (
                "trusted".to_string(),
                Value::Bool(trust.is_ok()),
            ),
            (
                "trust_error".to_string(),
                Value::String(trust.err().unwrap_or_default()),
            ),
            ("chain_len".to_string(), Value::Int(chain.len() as i128)),
            ("leaf_sha256".to_string(), Value::String(fingerprint)),
            (
                "sans".to_string(),
                Value::Array(
                    san_dns_names(&leaf)
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            ),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// Service banner (N05)
// ══════════════════════════════════════════════════════════════════

/// Split `product/version` or `product version` into its two halves.
///
/// Returns (product, version) only when a separator exists; a banner that is
/// just a word yields (word, "") rather than inventing a version.
fn split_product_version(token: &str) -> (String, String) {
    let cleaned = token.trim().trim_end_matches([';', ',', ')']);
    if let Some((product, version)) = cleaned.split_once('/') {
        return (product.trim().to_string(), version.trim().to_string());
    }
    if let Some((product, version)) = cleaned.split_once(' ') {
        return (product.trim().to_string(), version.trim().to_string());
    }
    (cleaned.to_string(), String::new())
}

/// Pull (product, version) out of a banner, or nothing.
///
/// Only shapes that are actually defined are matched: an SSH identification
/// string (RFC 4253) and an HTTP `Server` header. A banner that matches
/// neither returns empty fields, because guessing a product from arbitrary
/// greeting text would produce confident nonsense.
fn identify_banner(first_line: &str, headers: &[String]) -> (String, String) {
    if let Some(rest) = first_line.strip_prefix("SSH-") {
        // SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
        if let Some((_proto, software)) = rest.split_once('-') {
            let software = software.split_whitespace().next().unwrap_or(software);
            if let Some((product, version)) = software.split_once('_') {
                return (product.to_string(), version.to_string());
            }
            return (software.to_string(), String::new());
        }
    }
    for line in headers {
        if let Some(value) = line
            .strip_prefix("Server:")
            .or_else(|| line.strip_prefix("server:"))
        {
            let value = value.trim();
            let first = value.split_whitespace().next().unwrap_or(value);
            return split_product_version(first);
        }
    }
    (String::new(), String::new())
}

fn banner_fn(args: Vec<Value>) -> StdlibResult {
    use std::io::{Read, Write};

    let target = arg_str(&args, 0, "target")?;
    let port = arg_port(&args, 1, 80)?;
    let timeout_ms = arg_u64(&args, 2, 800);
    let probe = arg_str(&args, 3, "probe").unwrap_or_else(|_| "auto".to_string());

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let addr = resolve_v4(&target)?;

    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let mut sock = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(addr), port), timeout)
        .map_err(|e| format!("topology.banner: connect {addr}:{port} failed: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();

    // "auto" means: speak HTTP on the ports that almost always expect it, and
    // stay silent elsewhere — a probe sent to an SSH or SMTP port can make the
    // daemon log a protocol error and close, losing the greeting it would have
    // offered unprompted.
    let effective = match probe.as_str() {
        "auto" => {
            if matches!(port, 80 | 8080 | 8000 | 8888) {
                "http"
            } else {
                "none"
            }
        }
        other => other,
    };

    match effective {
        "http" => {
            let host = target.clone();
            let req = format!("HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: TallowTopology/1.0\r\n\r\n");
            sock.write_all(req.as_bytes())
                .map_err(|e| format!("topology.banner: send to {addr}:{port} failed: {e}"))?;
        }
        "crlf" => {
            sock.write_all(b"\r\n").ok();
        }
        "none" => {}
        other => {
            return Err(format!(
                "topology.banner: unknown probe '{other}' (expected auto, none, http or crlf)"
            ))
        }
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        if raw.len() >= 4096 {
            break;
        }
        match sock.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                // A greeting is one line; an HTTP response ends at the blank
                // line. Either way there is no point waiting out the timeout.
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
                if raw.len() > 2 && raw.windows(2).any(|w| w == b"\r\n") && effective != "http" {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break
            }
            Err(e) => {
                // A reset after the greeting is normal for banner grabbing;
                // what was already read is still the answer.
                if raw.is_empty() {
                    return Err(format!("topology.banner: read from {addr}:{port} failed: {e}"));
                }
                break;
            }
        }
    }

    let tls_detected = raw.first() == Some(&0x16);
    let text = String::from_utf8_lossy(&raw).to_string();
    let mut lines: Vec<String> = text
        .split("\r\n")
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    let first_line = lines.first().cloned().unwrap_or_default();
    let headers: Vec<String> = lines.drain(1..).collect();
    let (product, version) = if tls_detected {
        (String::new(), String::new())
    } else {
        identify_banner(&first_line, &headers)
    };

    Ok(Value::Struct {
        name: "BannerResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(addr.to_string())),
            ("port".to_string(), Value::Int(port as i128)),
            ("probe".to_string(), Value::String(effective.to_string())),
            ("tls_detected".to_string(), Value::Bool(tls_detected)),
            (
                "banner".to_string(),
                Value::String(first_line.chars().take(200).collect()),
            ),
            ("product".to_string(), Value::String(product)),
            ("version".to_string(), Value::String(version)),
            (
                "bytes".to_string(),
                Value::Int(raw.len() as i128),
            ),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// JA4 client fingerprint (N07)
// ══════════════════════════════════════════════════════════════════

/// A TCP stream that records everything written through it.
///
/// The fingerprint must describe the ClientHello that actually went on the
/// wire, not the configuration that was supposed to produce it; recording at
/// the socket is the only way to be sure the two match.
struct RecordingStream<'a> {
    inner: &'a mut TcpStream,
    written: Vec<u8>,
}

impl std::io::Write for RecordingStream<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        if self.written.len() < 16 * 1024 {
            self.written.extend_from_slice(&buf[..n]);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl std::io::Read for RecordingStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

#[derive(Debug, Default)]
struct ClientHelloInfo {
    legacy_version: u16,
    supported_versions: Vec<u16>,
    ciphers: Vec<u16>,
    extensions: Vec<u16>,
    alpn: Vec<String>,
    has_sni: bool,
    /// supported_groups (0x000a), in offered order.
    groups: Vec<u16>,
    /// Groups that carry a key share (0x0033), in offered order.
    key_shares: Vec<u16>,
}

/// The IANA code point of the X25519MLKEM768 hybrid (what Chrome 131+ sends).
const GROUP_X25519MLKEM768: u16 = 0x11ec;

/// Readable name for a TLS named group.
fn group_name(g: u16) -> String {
    match g {
        0x11ec => "X25519MLKEM768".into(),
        0x11eb => "SecP256r1MLKEM768".into(),
        0x11ed => "SecP384r1MLKEM1024".into(),
        0x001d => "X25519".into(),
        0x001e => "X448".into(),
        0x0017 => "secp256r1".into(),
        0x0018 => "secp384r1".into(),
        0x0019 => "secp521r1".into(),
        0x0100..=0x0104 => format!("ffdhe{}", [2048, 3072, 4096, 6144, 8192][(g - 0x0100) as usize]),
        g if g & 0x0f0f == 0x0a0a && (g >> 8) == (g & 0xff) => "GREASE".into(),
        g => format!("0x{g:04x}"),
    }
}

/// Parse the first ClientHello out of a recorded TLS stream.
fn parse_client_hello(bytes: &[u8]) -> Option<ClientHelloInfo> {
    if bytes.len() < 5 || bytes[0] != 0x16 || bytes[1] != 0x03 {
        return None;
    }
    let mut i = 5; // record header
    if *bytes.get(i)? != 0x01 {
        return None; // handshake type: ClientHello
    }
    i += 1;
    // handshake length (3 bytes) — not needed for parsing, the record bound is.
    i += 3;
    let mut info = ClientHelloInfo {
        legacy_version: u16::from_be_bytes([*bytes.get(i)?, *bytes.get(i + 1)?]),
        ..Default::default()
    };
    i += 2;
    i += 32; // random
    let sid_len = *bytes.get(i)? as usize;
    i += 1 + sid_len;
    let cipher_len = u16::from_be_bytes([*bytes.get(i)?, *bytes.get(i + 1)?]) as usize;
    i += 2;
    if i + cipher_len > bytes.len() {
        return None;
    }
    for c in bytes[i..i + cipher_len].chunks_exact(2) {
        info.ciphers.push(u16::from_be_bytes([c[0], c[1]]));
    }
    i += cipher_len;
    let comp_len = *bytes.get(i)? as usize;
    i += 1 + comp_len;
    if i + 2 > bytes.len() {
        return Some(info); // no extensions block
    }
    let ext_total = u16::from_be_bytes([*bytes.get(i)?, *bytes.get(i + 1)?]) as usize;
    i += 2;
    let ext_end = (i + ext_total).min(bytes.len());
    while i + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        let ext_len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize;
        i += 4;
        if i + ext_len > ext_end {
            break;
        }
        info.extensions.push(ext_type);
        match ext_type {
            0x0000 => info.has_sni = true,
            0x0010 => {
                // ALPN: 2-byte list length, then 1-byte-len entries.
                let data = &bytes[i..i + ext_len];
                if data.len() >= 2 {
                    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let mut j = 2;
                    let end = (2 + list_len).min(data.len());
                    while j < end {
                        let l = data[j] as usize;
                        j += 1;
                        if j + l > end {
                            break;
                        }
                        info.alpn
                            .push(String::from_utf8_lossy(&data[j..j + l]).to_string());
                        j += l;
                    }
                }
            }
            0x000a => {
                // supported_groups: 2-byte list length, then 2-byte groups.
                let data = &bytes[i..i + ext_len];
                if data.len() >= 2 {
                    let l = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let end = (2 + l).min(data.len());
                    for g in data[2..end].chunks_exact(2) {
                        info.groups.push(u16::from_be_bytes([g[0], g[1]]));
                    }
                }
            }
            0x0033 => {
                // key_share (ClientHello): 2-byte list length, then entries of
                // group(2) + key_exchange length(2) + key_exchange.
                let data = &bytes[i..i + ext_len];
                if data.len() >= 2 {
                    let l = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let end = (2 + l).min(data.len());
                    let mut j = 2;
                    while j + 4 <= end {
                        let g = u16::from_be_bytes([data[j], data[j + 1]]);
                        let kl = u16::from_be_bytes([data[j + 2], data[j + 3]]) as usize;
                        info.key_shares.push(g);
                        j += 4 + kl;
                    }
                }
            }
            0x002b => {
                // supported_versions: 1-byte length, then 2-byte versions.
                let data = &bytes[i..i + ext_len];
                if !data.is_empty() {
                    let l = data[0] as usize;
                    let mut j = 1;
                    while j + 1 < data.len() && j < 1 + l {
                        info.supported_versions
                            .push(u16::from_be_bytes([data[j], data[j + 1]]));
                        j += 2;
                    }
                }
            }
            _ => {}
        }
        i += ext_len;
    }
    Some(info)
}

fn sha256_12(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())[..12].to_string()
}

/// Compute JA4 (FoxIO spec) from a parsed ClientHello.
///
/// `a` is protocol/version/SNI, `b` counts ciphers and extensions and carries
/// the first ALPN token, `c` is the cipher-list hash. JA4H (the HTTP header
/// fingerprint) is a different fingerprint and is not computed here.
fn ja4_from(info: &ClientHelloInfo) -> (String, String, String) {
    let version = if info.supported_versions.contains(&0x0304) {
        "13"
    } else if info.legacy_version >= 0x0303 {
        "12"
    } else {
        "11"
    };
    let sni = if info.has_sni { "d" } else { "i" };
    let alpn = match info.alpn.first() {
        Some(a) if a.len() >= 2 => format!("{}{}", &a[..1], &a[a.len() - 1..]),
        Some(a) => format!("{a}0"),
        None => "00".to_string(),
    };
    let a = format!("t{version}{sni}");
    let b = format!("{:02}{:02}{}", info.ciphers.len(), info.extensions.len(), alpn);

    let cipher_spec = info
        .ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let c = sha256_12(cipher_spec.as_bytes());

    // The extension hash excludes SNI (0x0000) and ALPN (0x0010), which are
    // already represented in the `a` and `b` fields, and is computed over the
    // sorted extension list.
    let mut exts: Vec<String> = info
        .extensions
        .iter()
        .filter(|e| **e != 0x0000 && **e != 0x0010)
        .map(|e| format!("{e:04x}"))
        .collect();
    exts.sort();
    let d = sha256_12(exts.join(",").as_bytes());

    (format!("{a}_{b}_{c}"), c, d)
}

fn ja4_fn(args: Vec<Value>) -> StdlibResult {
    use rustls::pki_types::ServerName;
    use std::sync::Arc;

    let target = arg_str(&args, 0, "target")?;
    let port = arg_port(&args, 1, 443)?;
    let timeout_ms = arg_u64(&args, 2, 3000);
    let sni = match args.get(3) {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => target.clone(),
    };

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let addr = resolve_v4(&target)?;
    // Process-wide provider selection lives in one place so the provider
    // report stays truthful; the probe pins the same choice per-config below
    // (post-quantum hybrid by default, like Chrome).
    let _ = crate::net::tls_provider::install();

    let provider = crate::net::tls_provider::probe_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("topology.ja4: cannot configure TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let server_name = ServerName::try_from(sni.clone())
        .map_err(|_| format!("topology.ja4: '{sni}' is not a valid server name"))?;
    let timeout = Duration::from_millis(timeout_ms);
    let mut sock = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(addr), port), timeout)
        .map_err(|e| format!("topology.ja4: connect {addr}:{port} failed: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok();
    sock.set_write_timeout(Some(timeout)).ok();

    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("topology.ja4: cannot start a TLS session: {e}"))?;

    let started = Instant::now();
    let hello = {
        let mut recorder = RecordingStream {
            inner: &mut sock,
            written: Vec::new(),
        };
        // Only the first flight matters. complete_io writes the ClientHello and
        // then blocks for the reply; if the server is slow the timeout bounds
        // it, and the bytes already recorded are still the fingerprint.
        let _ = conn.complete_io(&mut recorder);
        parse_client_hello(&recorder.written)
    };

    let hello = hello.ok_or_else(|| {
        format!("topology.ja4: no ClientHello was captured for {addr}:{port}")
    })?;
    let (ja4, cipher_hash, ext_hash) = ja4_from(&hello);

    Ok(Value::Struct {
        name: "JA4Result".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(addr.to_string())),
            ("port".to_string(), Value::Int(port as i128)),
            ("ja4".to_string(), Value::String(ja4)),
            (
                "legacy_version".to_string(),
                Value::Int(hello.legacy_version as i128),
            ),
            (
                "ciphers".to_string(),
                Value::Int(hello.ciphers.len() as i128),
            ),
            (
                "extensions".to_string(),
                Value::Int(hello.extensions.len() as i128),
            ),
            (
                "alpn".to_string(),
                Value::Array(hello.alpn.iter().cloned().map(Value::String).collect()),
            ),
            ("sni".to_string(), Value::Bool(hello.has_sni)),
            (
                "groups".to_string(),
                Value::Array(hello.groups.iter().map(|g| Value::String(group_name(*g))).collect()),
            ),
            (
                "key_shares".to_string(),
                Value::Array(hello.key_shares.iter().map(|g| Value::String(group_name(*g))).collect()),
            ),
            (
                "pq_hybrid".to_string(),
                Value::Bool(hello.key_shares.contains(&GROUP_X25519MLKEM768)),
            ),
            ("cipher_hash".to_string(), Value::String(cipher_hash)),
            ("extension_hash".to_string(), Value::String(ext_hash)),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

/// The fingerprint describes the hello we sent; the peer's certificate is not
/// the subject of the measurement, so verification is not attempted here (use
/// `tls_posture` for trust).
#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
        ]
    }
}

// ══════════════════════════════════════════════════════════════════
// UDP scanning (N02)
// ══════════════════════════════════════════════════════════════════

/// The payload a UDP service is most likely to answer.
///
/// An empty datagram gets a reply from almost nothing: most UDP daemons parse
/// the first bytes and drop what they cannot understand, so a scanner that
/// sends nothing learns nothing and reports every live service as filtered.
/// These are the smallest well-formed requests that elicit a response.
fn udp_probe(port: u16) -> Vec<u8> {
    match port {
        // DNS: standard query, RD set, one question for example.com A.
        53 => vec![
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ],
        // NTP: client request, version 4, mode 3.
        123 => {
            let mut p = vec![0u8; 48];
            p[0] = 0x23; // LI 0, VN 4, mode 3
            p
        }
        // SNMP v1 GetRequest for 1.3.6.1.2.1.1.1.0 with community "public".
        161 => vec![
            0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x19, 0x02, 0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30,
            0x0b, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
        ],
        // IKE: 8-byte ISAKMP header, SA init, no payloads. Enough for a
        // responder to answer with NO_PROPOSAL_CHOSEN rather than silence.
        500 | 4500 => vec![0u8; 28],
        _ => Vec::new(),
    }
}

fn udp_scan_fn(args: Vec<Value>) -> StdlibResult {
    use std::net::UdpSocket;

    let target = arg_str(&args, 0, "target")?;
    let ports = parse_ports(&arg_str(&args, 1, "ports")?)?;
    let timeout_ms = arg_u64(&args, 2, 800);
    let rps = arg_u64(&args, 3, 50).max(1) as f64;

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let addr = resolve_v4(&target)?;
    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();

    let mut open = Vec::new();
    let mut closed = Vec::new();
    let mut undecided = Vec::new();
    let mut details: Vec<Value> = Vec::new();

    for port in &ports {
        governor_acquire(addr, rps);

        // A *connected* UDP socket is what makes ICMP interpretation possible:
        // an ICMP port-unreachable is reported to the next recv() as
        // ECONNREFUSED, which is the only reliable way for an unprivileged
        // process to tell "closed" from "nothing answered".
        let sock = match UdpSocket::bind("0.0.0.0:0") {
            Ok(s) => s,
            Err(e) => return Err(format!("topology.udp_scan: cannot bind a UDP socket: {e}")),
        };
        if let Err(e) = sock.connect(SocketAddr::new(IpAddr::V4(addr), *port)) {
            return Err(format!(
                "topology.udp_scan: cannot connect to {addr}:{port}: {e}"
            ));
        }
        sock.set_read_timeout(Some(timeout)).ok();

        let payload = udp_probe(*port);
        if let Err(e) = sock.send(&payload) {
            return Err(format!(
                "topology.udp_scan: send to {addr}:{port} failed: {e}"
            ));
        }

        let mut buf = [0u8; 2048];
        match sock.recv(&mut buf) {
            Ok(n) => {
                open.push(*port);
                details.push(Value::Struct {
                    name: "UDPResponse".to_string(),
                    fields: vec![
                        ("port".to_string(), Value::Int(*port as i128)),
                        ("bytes".to_string(), Value::Int(n as i128)),
                        (
                            "probe_bytes".to_string(),
                            Value::Int(payload.len() as i128),
                        ),
                    ],
                });
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                closed.push(*port);
                continue;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Silence: either the service is open and ignores malformed
                // input, or a firewall dropped the probe. UDP cannot tell
                // these apart without a reply, and the verdict says so.
                undecided.push(*port);
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "topology.udp_scan: read from {addr}:{port} failed: {e}"
                ))
            }
        }
    }

    open.sort_unstable();
    closed.sort_unstable();
    undecided.sort_unstable();

    Ok(Value::Struct {
        name: "UDPScanResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(addr.to_string())),
            ("open".to_string(), Value::Array(open.iter().map(|p| Value::Int(*p as i128)).collect())),
            (
                "closed".to_string(),
                Value::Array(closed.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "open_or_filtered".to_string(),
                Value::Array(
                    undecided
                        .iter()
                        .map(|p| Value::Int(*p as i128))
                        .collect(),
                ),
            ),
            ("responses".to_string(), Value::Array(details)),
            (
                "caveat".to_string(),
                Value::String(
                    "UDP silence is open|filtered: no reply means either a live service that ignored the probe or a firewall that dropped it; only an ICMP port-unreachable proves closed"
                        .to_string(),
                ),
            ),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// TTL walk (N08)
// ══════════════════════════════════════════════════════════════════

/// Windows has no libc `socket`/`recv`/`setsockopt`, so the TTL walk is a
/// unix-only path: the ASN table it uses exists only to annotate hops, and the
/// non-unix build refuses `traceroute` by name below rather than returning an
/// empty hop list.
#[cfg(unix)]
/// Optional offline ASN database (ip2asn-v4.tsv: start, end, asn, cc, org).
///
/// No lookup is invented when the file is absent: a hop with no database says
/// `asn = 0` and the result carries a note saying why, because "ASN 0" and
/// "ASN unknown" must not look the same to a reader.
///
/// Only `traceroute_fn` reads this table, and that function is Unix-only (it
/// needs a raw ICMP socket), so the table is compiled with it.
#[cfg(unix)]
struct AsnTable {
    rows: Vec<(u32, u32, u32, String)>,
}

#[cfg(unix)]
impl AsnTable {
    fn load() -> Option<Self> {
        let path = std::env::var("TALLOW_IP2ASN")
            .unwrap_or_else(|_| "/usr/share/ip2asn/ip2asn-v4.tsv".to_string());
        let text = std::fs::read_to_string(&path).ok()?;
        let mut rows = Vec::new();
        for line in text.lines().skip(1) {
            let mut parts = line.split('\t');
            let (Some(start), Some(end), Some(asn), Some(_cc), Some(org)) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                continue;
            };
            let (Ok(start), Ok(end), Ok(asn)) = (
                start.parse::<u32>(),
                end.parse::<u32>(),
                asn.parse::<u32>(),
            ) else {
                continue;
            };
            rows.push((start, end, asn, org.trim().to_string()));
        }
        rows.sort_by_key(|r| r.0);
        Some(AsnTable { rows })
    }

    fn lookup(&self, ip: Ipv4Addr) -> Option<(u32, String)> {
        let key = u32::from(ip);
        let idx = match self.rows.binary_search_by(|r| {
            if key < r.0 {
                std::cmp::Ordering::Greater
            } else if key > r.1 {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            Ok(i) => i,
            Err(_) => return None,
        };
        let row = &self.rows[idx];
        Some((row.2, row.3.clone()))
    }
}

/// Read one ICMP error and, when it quotes a probe we sent to `port`, return
/// (responder, is_destination_unreachable).
///
/// Unix-only: `recv(2)` on a raw `IPPROTO_ICMP` descriptor takes a `c_int` fd
/// and `c_void` buffer that the Windows `libc` crate does not declare.
#[cfg(unix)]
fn icmp_for_port(fd: libc::c_int, port: u16, deadline: Instant) -> Option<(Ipv4Addr, bool)> {
    let mut buf = [0u8; 1500];
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let n = unsafe {
            libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0)
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut
            {
                return None;
            }
            return None;
        }
        let n = n as usize;
        if n < 28 {
            continue;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if n < ihl + 8 {
            continue;
        }
        let responder = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let icmp_type = buf[ihl];
        if icmp_type != 11 && icmp_type != 3 {
            continue;
        }
        // The quoted datagram: IP header + at least 8 bytes of UDP header.
        let quoted = ihl + 8;
        if n < quoted + 20 {
            continue;
        }
        let qihl = ((buf[quoted] & 0x0f) as usize) * 4;
        if n < quoted + qihl + 4 {
            continue;
        }
        let udp = quoted + qihl;
        let dst_port = u16::from_be_bytes([buf[udp + 2], buf[udp + 3]]);
        if dst_port == port {
            return Some((responder, icmp_type == 3));
        }
    }
}

/// IPv4 traceroute: emit a UDP probe per hop, read the ICMP error the router
/// returns, and set IP_TTL per probe so the hop is observable.
///
/// Unix-only by mechanism, not by choice: the socket is `AF_INET`/`SOCK_RAW`/
/// `IPPROTO_ICMP`, the receive timeout is `SO_RCVTIMEO` with a `suseconds_t`
/// `timeval`, and the TTL knob is `setsockopt(IPPROTO_IP, IP_TTL)` on the UDP
/// socket's raw descriptor. The Windows `libc` crate declares none of those
/// (`recv`, `AF_INET`, `SOCK_RAW`, `IPPROTO_ICMP`, `suseconds_t`, `SOL_SOCKET`,
/// `SO_RCVTIMEO`, `socklen_t`, `IPPROTO_IP`, `IP_TTL`), so the function is
/// compiled for Unix and the non-Unix build gets the refusing stub below.
#[cfg(unix)]
fn traceroute_fn(args: Vec<Value>) -> StdlibResult {
    use std::net::UdpSocket;

    let target = arg_str(&args, 0, "target")?;
    let max_hops = arg_u64(&args, 1, 20).clamp(1, 64) as u8;
    let timeout_ms = arg_u64(&args, 2, 700);
    let probes = arg_u64(&args, 3, 2).clamp(1, 3) as u16;

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let dst = resolve_v4(&target)?;

    let started = Instant::now();
    let asn_table = AsnTable::load();
    let mut asn_note = String::new();
    if asn_table.is_none() {
        asn_note = "no offline ASN database found (set TALLOW_IP2ASN to an ip2asn-v4.tsv); asn fields are 0 because they are unknown, not because they are slot 0".to_string();
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return Err(format!(
            "topology.traceroute: raw ICMP socket refused ({}); traceroute needs CAP_NET_RAW",
            std::io::Error::last_os_error()
        ));
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: (timeout_ms * 1000) as libc::suseconds_t,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut hops: Vec<Value> = Vec::new();
    let mut reached = false;
    let mut previous_asn: Option<u32> = None;

    for ttl in 1..=max_hops {
        let mut responders: Vec<(Ipv4Addr, u128)> = Vec::new();
        let mut hop_reached = false;

        for probe in 0..probes {
            // Different destination ports per probe so the quoted datagram in
            // an ICMP error identifies which probe it belongs to.
            let port: u16 = 33434 + (ttl as u16) * 8 + probe;
            let sock = match UdpSocket::bind("0.0.0.0:0") {
                Ok(s) => s,
                Err(e) => {
                    unsafe { libc::close(fd) };
                    return Err(format!("topology.traceroute: cannot bind a UDP socket: {e}"));
                }
            };
            sock.connect(SocketAddr::new(IpAddr::V4(dst), port)).ok();
            // IP_TTL is what makes the hop observable at all.
            let ttl_val = ttl as libc::c_int;
            let raw = std::os::unix::io::AsRawFd::as_raw_fd(&sock);
            unsafe {
                libc::setsockopt(
                    raw,
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    &ttl_val as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let sent_at = Instant::now();
            if sock.send(&[0u8]).is_err() {
                continue;
            }
            let deadline = sent_at + Duration::from_millis(timeout_ms);
            if let Some((resp, unreachable)) = icmp_for_port(fd, port, deadline) {
                let rtt = sent_at.elapsed().as_millis();
                if !responders.iter().any(|(a, _)| *a == resp) {
                    responders.push((resp, rtt));
                }
                if unreachable {
                    hop_reached = true;
                }
            }
        }

        if responders.is_empty() {
            // A silent hop is a real result: some routers do not rate-limit
            // but simply do not answer, and moving on is the only option.
            hops.push(Value::Struct {
                name: "Hop".to_string(),
                fields: vec![
                    ("ttl".to_string(), Value::Int(ttl as i128)),
                    ("responders".to_string(), Value::Array(Vec::new())),
                    ("multipath".to_string(), Value::Bool(false)),
                    ("asn".to_string(), Value::Int(0)),
                    ("asn_org".to_string(), Value::String(String::new())),
                    ("asn_change".to_string(), Value::Bool(false)),
                ],
            });
        } else {
            let best = responders
                .iter()
                .min_by_key(|(_, rtt)| *rtt)
                .copied()
                .expect("non-empty");
            let (asn, org) = asn_table
                .as_ref()
                .and_then(|t| t.lookup(best.0))
                .unwrap_or((0, String::new()));
            let asn_change = previous_asn.map(|p| p != asn).unwrap_or(false);
            previous_asn = Some(asn);
            hops.push(Value::Struct {
                name: "Hop".to_string(),
                fields: vec![
                    ("ttl".to_string(), Value::Int(ttl as i128)),
                    (
                        "responders".to_string(),
                        Value::Array(
                            responders
                                .iter()
                                .map(|(addr, rtt)| {
                                    Value::String(format!("{addr} {rtt}ms"))
                                })
                                .collect(),
                        ),
                    ),
                    // More than one address for a single TTL is per-flow load
                    // balancing (ECMP), not proof of anycast: anycast cannot
                    // be inferred from one vantage point at all.
                    ("multipath".to_string(), Value::Bool(responders.len() > 1)),
                    ("asn".to_string(), Value::Int(asn as i128)),
                    ("asn_org".to_string(), Value::String(org)),
                    ("asn_change".to_string(), Value::Bool(asn_change)),
                ],
            });
        }

        if hop_reached {
            reached = true;
            break;
        }
    }

    unsafe { libc::close(fd) };

    Ok(Value::Struct {
        name: "TracerouteResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(dst.to_string())),
            ("hops".to_string(), Value::Array(hops)),
            ("reached".to_string(), Value::Bool(reached)),
            ("asn_note".to_string(), Value::String(asn_note)),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

/// Refusing stub for targets where the raw ICMP probe cannot exist.
///
/// The register is still consulted *first*: an unauthorized target must be
/// refused for authorization on every platform, or a Windows build would answer
/// "unsupported" where the register says "not listed", which tells the caller
/// the wrong reason and skips the gate. Only after the target is authorized
/// does the platform refusal stand.
#[cfg(not(unix))]
fn traceroute_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    require_authorized(&target)?;
    Err(format!(
        "topology.traceroute: '{target}' is authorized, but ICMP error reception needs a raw \
         AF_INET/SOCK_RAW/IPPROTO_ICMP socket with SO_RCVTIMEO and IP_TTL, which this build \
         implements on Unix only; no probe was sent"
    ))
}

// ══════════════════════════════════════════════════════════════════
// Dispatch
// ══════════════════════════════════════════════════════════════════

pub fn dispatch(function: &str, args: Vec<Value>) -> Option<StdlibResult> {
    match function {
        "plan" => Some(plan_fn(args)),
        "syn_scan" => Some(scan(args, Technique::Syn)),
        "connect_scan" => Some(scan(args, Technique::Connect)),
        "fin_scan" => Some(scan(args, Technique::Evasion(EvasionFlags::Fin))),
        "null_scan" => Some(scan(args, Technique::Evasion(EvasionFlags::Null))),
        "xmas_scan" => Some(scan(args, Technique::Evasion(EvasionFlags::Xmas))),
        "v6_connect_scan" => Some(v6_connect_scan_fn(args)),
        "discover" => Some(discover_fn(args)),
        "v6_discover" => Some(v6_discover_fn(args)),
        "tls_posture" => Some(tls_posture_fn(args)),
        "banner" => Some(banner_fn(args)),
        "ja4" => Some(ja4_fn(args)),
        "udp_scan" => Some(udp_scan_fn(args)),
        "reconcile" => Some(reconcile_fn(args)),
        "parse_ports" => Some(parse_ports_fn(args)),
        "traceroute" => Some(traceroute_fn(args)),
        _ => None,
    }
}

fn arg_str(args: &[Value], i: usize, name: &str) -> Result<String, String> {
    args.get(i)
        .map(|v| v.as_string())
        .ok_or_else(|| format!("topology: expected {name} as argument {}", i + 1))
}

fn arg_u64(args: &[Value], i: usize, default: u64) -> u64 {
    match args.get(i) {
        Some(Value::Int(n)) if *n >= 0 => *n as u64,
        Some(Value::Float(f)) if *f >= 0.0 => *f as u64,
        _ => default,
    }
}

fn plan_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    let ports = parse_ports(&arg_str(&args, 1, "ports")?)?;
    let technique = parse_technique(&arg_str(&args, 2, "technique").unwrap_or_default())?;
    let rps = arg_u64(&args, 3, 20).max(1) as f64;
    let timeout_ms = arg_u64(&args, 4, 1000);

    let host = match parse_v6_literal(&target) {
        Some((addr, zone)) => {
            // Authorize the literal target first, as at every other entry
            // point: a plan is not a packet, but an unlisted target is refused
            // the same way here as it would be at the scan site.
            require_authorized(&target)?;
            // A plan for a raw IPv6 technique would promise packets this build
            // cannot send; refusing names the alternative once, here, rather
            // than at the scan site.
            if technique != Technique::Connect {
                return Err(v6_raw_refusal(technique, &target));
            }
            match zone {
                Some(z) => format!("{addr}%{z}"),
                None => addr.to_string(),
            }
        }
        None => {
            // The register is consulted on the literal target before the
            // resolver runs: a DNS query is a packet, and an unauthorized name
            // must not be looked up at all.
            require_authorized(&target)?;
            let host = resolve_v4(&target)?;
            host.to_string()
        }
    };
    let plan = make_plan(1, ports.len(), technique, rps, timeout_ms);

    Ok(Value::Struct {
        name: "ScanPlan".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(host)),
            ("technique".to_string(), Value::String(plan.technique.as_str().to_string())),
            (
                "ports".to_string(),
                Value::Array(ports.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "ports_count".to_string(),
                Value::Int(plan.ports_per_target.min(i128::MAX as usize) as i128),
            ),
            ("packets".to_string(), Value::Int(plan.packets as i128)),
            (
                "estimated_ms".to_string(),
                Value::Int(plan.estimated_ms.min(i128::MAX as u128) as i128),
            ),
            ("rps".to_string(), Value::Float(plan.rps)),
            // A plan is honest about what it cannot see: a filtered port costs
            // the full timeout, and that is the dominant term on a firewalled
            // host.
            (
                "worst_case_ms".to_string(),
                Value::Int((plan.packets as u128 * plan.max_rtt_ms as u128).min(i128::MAX as u128) as i128),
            ),
        ],
    })
}

// ══════════════════════════════════════════════════════════════════
// Cross-technique reconciliation (N12)
// ══════════════════════════════════════════════════════════════════

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Open,
    Closed,
    Filtered,
    OpenOrFiltered,
}

impl Verdict {
    fn rank(self) -> u8 {
        match self {
            // A positive answer outranks every absence of answer: a SYN-ACK or
            // a UDP reply is evidence of a listener, while "no reply" is
            // evidence of nothing.
            Verdict::Open => 3,
            Verdict::Closed => 2,
            Verdict::OpenOrFiltered => 1,
            Verdict::Filtered => 0,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Verdict::Open => "open",
            Verdict::Closed => "closed",
            Verdict::Filtered => "filtered",
            Verdict::OpenOrFiltered => "open|filtered",
        }
    }
}

struct Observation {
    technique: &'static str,
    port: u16,
    verdict: Verdict,
    confidence: f64,
}

struct MergedPort {
    port: u16,
    verdict: Verdict,
    confidence: f64,
    disagreement: bool,
    by: Vec<(String, Verdict, f64)>,
    notes: Vec<String>,
}

/// Merge per-technique observations into one verdict per port.
///
/// The rule is precedence, not averaging. Averaging would let two silent
/// techniques outvote one that saw a SYN-ACK, which is exactly backwards: an
/// open port is a positive observation and silence is not. Where techniques
/// disagree the disagreement is recorded and the confidence is reduced — a
/// host that answers a connect scan but not a SYN scan is a real finding about
/// the path (a middlebox answering on the host's behalf, or a stateful filter).
fn merge_observations(observations: Vec<Observation>) -> Vec<MergedPort> {
    let mut by_port: HashMap<u16, Vec<Observation>> = HashMap::new();
    for obs in observations {
        by_port.entry(obs.port).or_default().push(obs);
    }

    let mut merged: Vec<MergedPort> = by_port
        .into_iter()
        .map(|(port, obs)| {
            // Best evidence wins; ties break toward the higher confidence.
            let winner = obs
                .iter()
                .max_by(|a, b| {
                    a.verdict
                        .rank()
                        .cmp(&b.verdict.rank())
                        .then(a.confidence.total_cmp(&b.confidence))
                })
                .expect("a port has at least one observation");

            let conflicting: Vec<&Observation> = obs
                .iter()
                .filter(|o| o.verdict != winner.verdict)
                .collect();
            let decisive_conflict = obs
                .iter()
                .any(|o| o.verdict == Verdict::Open)
                && obs.iter().any(|o| o.verdict == Verdict::Closed);

            let mut notes = Vec::new();
            if decisive_conflict {
                notes.push(
                    "one technique saw the port open and another saw it closed: the path is rewriting the answer, or a middlebox is speaking for the host"
                        .to_string(),
                );
            }
            for c in &conflicting {
                notes.push(format!(
                    "{} reported {} against the winning {}",
                    c.technique,
                    c.verdict.as_str(),
                    winner.verdict.as_str()
                ));
            }

            // Each disagreeing technique costs confidence, but never below a
            // floor: the record stays usable, it just stops claiming certainty.
            let penalty = 0.15 * conflicting.len() as f64;
            let confidence = (winner.confidence - penalty).max(0.3);

            MergedPort {
                port,
                verdict: winner.verdict,
                confidence,
                disagreement: !conflicting.is_empty(),
                by: obs
                    .iter()
                    .map(|o| (o.technique.to_string(), o.verdict, o.confidence))
                    .collect(),
                notes,
            }
        })
        .collect();

    merged.sort_by_key(|m| m.port);
    merged
}

fn parse_ports_fn(args: Vec<Value>) -> StdlibResult {
    let spec = arg_str(&args, 0, "spec")?;
    let ports = parse_ports(&spec)?;
    Ok(Value::Array(
        ports.iter().map(|p| Value::Int(*p as i128)).collect(),
    ))
}

fn struct_port_list(value: &Value, field: &str) -> Vec<u16> {
    match value {
        Value::Struct { fields, .. } => fields
            .iter()
            .find(|(k, _)| k == field)
            .and_then(|(_, v)| match v {
                Value::Array(items) => Some(
                    items
                        .iter()
                        .filter_map(|i| match i {
                            Value::Int(n) => Some(*n as u16),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn reconcile_fn(args: Vec<Value>) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    let ports = arg_str(&args, 1, "ports")?;
    let techniques = arg_str(&args, 2, "techniques").unwrap_or_else(|_| "syn,connect".to_string());
    let timeout_ms = arg_u64(&args, 3, 1000);
    let rps = arg_u64(&args, 4, 20).max(1);
    let started = Instant::now();

    let mut observations: Vec<Observation> = Vec::new();
    let mut ran: Vec<String> = Vec::new();

    for tech in techniques.split(',').map(|t| t.trim()).filter(|t| !t.is_empty()) {
        let scan_args = vec![
            Value::String(target.clone()),
            Value::String(ports.clone()),
            Value::Int(timeout_ms as i128),
            Value::Int(rps as i128),
        ];
        if tech == "udp" {
            let result = udp_scan_fn(scan_args)?;
            for port in struct_port_list(&result, "open") {
                observations.push(Observation {
                    technique: "udp",
                    port,
                    verdict: Verdict::Open,
                    confidence: 0.7,
                });
            }
            for port in struct_port_list(&result, "closed") {
                observations.push(Observation {
                    technique: "udp",
                    port,
                    verdict: Verdict::Closed,
                    confidence: 0.7,
                });
            }
            for port in struct_port_list(&result, "open_or_filtered") {
                observations.push(Observation {
                    technique: "udp",
                    port,
                    verdict: Verdict::OpenOrFiltered,
                    confidence: 0.5,
                });
            }
            ran.push("udp".to_string());
            continue;
        }

        let technique = parse_technique(tech)?;
        let result = scan(scan_args, technique)?;
        let confidence = match technique {
            // A SYN-ACK or a RST is a packet-level fact from the host itself.
            Technique::Syn => 0.95,
            Technique::Connect => 0.9,
            Technique::Evasion(_) => 0.5,
        };
        for port in struct_port_list(&result, "open") {
            observations.push(Observation {
                technique: technique.as_str(),
                port,
                verdict: Verdict::Open,
                confidence,
            });
        }
        for port in struct_port_list(&result, "closed") {
            observations.push(Observation {
                technique: technique.as_str(),
                port,
                verdict: Verdict::Closed,
                confidence,
            });
        }
        for port in struct_port_list(&result, "filtered") {
            observations.push(Observation {
                technique: technique.as_str(),
                port,
                verdict: Verdict::Filtered,
                confidence: confidence * 0.6,
            });
        }
        for port in struct_port_list(&result, "open_or_filtered") {
            observations.push(Observation {
                technique: technique.as_str(),
                port,
                verdict: Verdict::OpenOrFiltered,
                confidence: 0.5,
            });
        }
        ran.push(technique.as_str().to_string());
    }

    let merged = merge_observations(observations);
    let disagreements = merged.iter().filter(|m| m.disagreement).count();

    let port_values: Vec<Value> = merged
        .iter()
        .map(|m| Value::Struct {
            name: "PortVerdict".to_string(),
            fields: vec![
                ("port".to_string(), Value::Int(m.port as i128)),
                ("verdict".to_string(), Value::String(m.verdict.as_str().to_string())),
                ("confidence".to_string(), Value::Float(m.confidence)),
                ("disagreement".to_string(), Value::Bool(m.disagreement)),
                (
                    "by".to_string(),
                    Value::Array(
                        m.by
                            .iter()
                            .map(|(t, v, c)| {
                                Value::String(format!("{t}:{}@{c:.2}", v.as_str()))
                            })
                            .collect(),
                    ),
                ),
                (
                    "notes".to_string(),
                    Value::Array(m.notes.iter().cloned().map(Value::String).collect()),
                ),
            ],
        })
        .collect();

    Ok(Value::Struct {
        name: "HostRecord".to_string(),
        fields: vec![
            ("host".to_string(), Value::String(target)),
            ("techniques".to_string(), Value::Array(ran.into_iter().map(Value::String).collect())),
            ("ports".to_string(), Value::Array(port_values)),
            ("open".to_string(), Value::Int(merged.iter().filter(|m| m.verdict == Verdict::Open).count() as i128)),
            (
                "closed".to_string(),
                Value::Int(merged.iter().filter(|m| m.verdict == Verdict::Closed).count() as i128),
            ),
            ("disagreements".to_string(), Value::Int(disagreements as i128)),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

fn scan(args: Vec<Value>, technique: Technique) -> StdlibResult {
    let target = arg_str(&args, 0, "target")?;
    // An IPv6 target: connect has a working unprivileged path, and every raw
    // technique is refused by name — an empty ScanResult would read as "nothing
    // is open", which is a claim no packet here supports.
    if parse_v6_literal(&target).is_some() {
        return match technique {
            Technique::Connect => v6_connect_scan_fn(args),
            other => Err(v6_raw_refusal(other, &target)),
        };
    }
    let ports = parse_ports(&arg_str(&args, 1, "ports")?)?;
    let timeout_ms = arg_u64(&args, 2, 1000);
    let rps = arg_u64(&args, 3, 20).max(1) as f64;

    // The register is consulted on the literal target before the resolver
    // runs: a DNS query is a packet, and an unauthorized name must not be
    // looked up at all.
    require_authorized(&target)?;
    let dst = resolve_v4(&target)?;

    let timeout = Duration::from_millis(timeout_ms);
    let started = Instant::now();
    let mut open = Vec::new();
    let mut closed = Vec::new();
    let mut filtered = Vec::new();
    let mut open_or_filtered = Vec::new();
    let mut sent = 0usize;

    match technique {
        Technique::Connect => {
            for port in &ports {
                governor_acquire(dst, rps);
                sent += 1;
                match connect_probe(dst, *port, timeout) {
                    PortState::Open => open.push(*port),
                    PortState::Closed => closed.push(*port),
                    PortState::Filtered => filtered.push(*port),
                    // A connect probe cannot be undecided: connect() either
                    // completed, was refused, or did not.
                    PortState::OpenOrFiltered => filtered.push(*port),
                }
            }
        }
        Technique::Syn | Technique::Evasion(_) => {
            let sock = raw::RawSyn::open().map_err(|e| {
                format!("topology: technique '{}' needs a raw socket ({e}); use 'connect' when unprivileged", technique.as_str())
            })?;
            let tcp_flags = match technique {
                Technique::Syn => 0x02,
                Technique::Evasion(f) => f.tcp_flags(),
                Technique::Connect => unreachable!(),
            };
            // Pace the send window the same way the connect path paces
            // connects: one token per probe.
            let src = raw::RawSyn::source_for(dst)
                .map_err(|e| format!("topology.syn_scan: cannot determine source address for {dst}: {e}"))?;
            let src_port = 40000 + (std::process::id() % 20000) as u16;
            let mut seq: u32 = 0x5eed_0000 ^ (std::process::id() as u32) << 8;
            for port in &ports {
                governor_acquire(dst, rps);
                seq = seq.wrapping_add(1);
                sock.send_probe(src, dst, src_port, *port, seq, tcp_flags)
                    .map_err(|e| format!("topology: send to {dst}:{port} failed: {e}"))?;
                sent += 1;
            }
            let states = sock
                .collect(dst, src_port, &ports, timeout)
                .map_err(|e| format!("topology.syn_scan: receive failed: {e}"))?;
            for (port, state) in states {
                // A non-SYN probe that drew no reply is open|filtered, never
                // open: RFC 793 requires silence from an open port, but a
                // dropping firewall is silent too. Only a RST is decisive.
                let state = if technique.is_evasion() && state == PortState::Filtered {
                    PortState::OpenOrFiltered
                } else {
                    state
                };
                match state {
                    PortState::Open => open.push(port),
                    PortState::Closed => closed.push(port),
                    PortState::Filtered => filtered.push(port),
                    PortState::OpenOrFiltered => open_or_filtered.push(port),
                }
            }
        }
    }

    open.sort_unstable();
    closed.sort_unstable();
    filtered.sort_unstable();
    open_or_filtered.sort_unstable();

    Ok(Value::Struct {
        name: "ScanResult".to_string(),
        fields: vec![
            ("target".to_string(), Value::String(dst.to_string())),
            (
                "technique".to_string(),
                Value::String(technique.as_str().to_string()),
            ),
            (
                "open".to_string(),
                Value::Array(open.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "closed".to_string(),
                Value::Array(closed.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "filtered".to_string(),
                Value::Array(filtered.iter().map(|p| Value::Int(*p as i128)).collect()),
            ),
            (
                "open_or_filtered".to_string(),
                Value::Array(
                    open_or_filtered
                        .iter()
                        .map(|p| Value::Int(*p as i128))
                        .collect(),
                ),
            ),
            // The caveat travels with the result: a reader must not mistake
            // "no RST" for "open", and non-RFC hosts can RST an open port.
            (
                "caveat".to_string(),
                Value::String(if technique.is_evasion() {
                    "FIN/NULL/Xmas: silence means open|filtered, not open; some non-RFC-compliant hosts RST an open port, so a closed verdict is the only decisive one".to_string()
                } else {
                    String::new()
                }),
            ),
            ("sent".to_string(), Value::Int(sent as i128)),
            (
                "duration_ms".to_string(),
                Value::Int(started.elapsed().as_millis() as i128),
            ),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_specs_parse_and_normalise() {
        assert_eq!(parse_ports("22,80,443").unwrap(), vec![22, 80, 443]);
        assert_eq!(parse_ports("443,22,22").unwrap(), vec![22, 443]);
        assert_eq!(parse_ports("1000-1003").unwrap(), vec![1000, 1001, 1002, 1003]);
        assert_eq!(parse_ports("80, 100-102").unwrap(), vec![80, 100, 101, 102]);
        assert!(parse_ports("").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("9-2").is_err());
        assert!(parse_ports("abc").is_err());
    }

    #[test]
    fn a_plan_counts_probes_and_budgets_the_timeout() {
        let p = make_plan(1, 100, Technique::Syn, 20.0, 1000);
        assert_eq!(p.packets, 100);
        assert_eq!(p.estimated_ms, 5000 + 1000);
        let c = make_plan(1, 100, Technique::Connect, 20.0, 1000);
        assert_eq!(c.packets, 200);
    }

    #[test]
    fn the_governor_paces_a_single_target() {
        let mut g = Governor::new(50.0);
        let target = Ipv4Addr::new(127, 0, 0, 1);
        let start = Instant::now();
        for _ in 0..10 {
            g.acquire(target);
        }
        // 10 tokens at 50 rps: the first ~50 are free (burst), so this must
        // complete quickly but the bucket must have been consulted each time.
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_governor_key_separates_hosts_and_prefixes() {
        let mut g = Governor::new(20.0);
        g.acquire(Ipv4Addr::new(10, 0, 0, 1));
        g.acquire(Ipv4Addr::new(10, 0, 0, 2));
        assert!(g.buckets.contains_key("host:10.0.0.1"));
        assert!(g.buckets.contains_key("prefix:10.0.0"));
    }

    #[test]
    fn a_positive_observation_outvotes_silence() {
        // N12: averaging would let two silent techniques outvote one SYN-ACK.
        // Precedence is the rule: an open port is evidence, silence is not.
        let merged = merge_observations(vec![
            Observation {
                technique: "syn",
                port: 443,
                verdict: Verdict::Open,
                confidence: 0.95,
            },
            Observation {
                technique: "connect",
                port: 443,
                verdict: Verdict::Filtered,
                confidence: 0.54,
            },
        ]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].verdict, Verdict::Open);
        assert!(merged[0].disagreement, "the conflict must be recorded");
        assert!(merged[0].confidence < 0.95, "a conflict must cost confidence");
    }

    #[test]
    fn a_technique_that_saw_the_port_closed_against_an_open_verdict_is_flagged() {
        let merged = merge_observations(vec![
            Observation {
                technique: "connect",
                port: 22,
                verdict: Verdict::Open,
                confidence: 0.9,
            },
            Observation {
                technique: "syn",
                port: 22,
                verdict: Verdict::Closed,
                confidence: 0.95,
            },
        ]);
        assert_eq!(merged[0].verdict, Verdict::Open);
        assert!(merged[0].disagreement);
        assert!(
            merged[0].notes.iter().any(|n| n.contains("rewriting the answer")),
            "an open/closed conflict must name the middlebox hypothesis: {:?}",
            merged[0].notes
        );
    }

    #[test]
    fn agreeing_techniques_keep_full_confidence() {
        let merged = merge_observations(vec![
            Observation {
                technique: "syn",
                port: 80,
                verdict: Verdict::Open,
                confidence: 0.95,
            },
            Observation {
                technique: "connect",
                port: 80,
                verdict: Verdict::Open,
                confidence: 0.9,
            },
        ]);
        assert!(!merged[0].disagreement);
        assert!((merged[0].confidence - 0.95).abs() < 1e-9);
    }

    // ── N09: IPv6 ────────────────────────────────────────────────

    #[test]
    fn ipv6_literals_parse_with_and_without_a_zone() {
        assert_eq!(parse_v6_literal("::1").unwrap().0, Ipv6Addr::LOCALHOST);
        assert_eq!(parse_v6_literal("[::1]").unwrap().0, Ipv6Addr::LOCALHOST);
        let (addr, zone) = parse_v6_literal("fe80::1%eth0").unwrap();
        assert_eq!(addr, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(zone.as_deref(), Some("eth0"));
        let (addr, zone) = parse_v6_literal("2001:db8::1").unwrap();
        assert_eq!(addr, "2001:db8::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(zone, None);
        // Not literals: an IPv4 address and a name must not be mistaken for one.
        assert!(parse_v6_literal("203.0.113.7").is_none());
        assert!(parse_v6_literal("example.com").is_none());
    }

    #[test]
    fn v4_governor_keys_are_unchanged_by_the_ipv6_work() {
        assert_eq!(
            v4_keys(Ipv4Addr::new(10, 0, 0, 1)),
            ["host:10.0.0.1".to_string(), "prefix:10.0.0".to_string()]
        );
    }

    #[test]
    fn the_governor_keys_ipv6_on_the_64() {
        let mut g = Governor::new(20.0);
        let a: Ipv6Addr = "2001:db8:1:2::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:1:2::2".parse().unwrap();
        let other: Ipv6Addr = "2001:db8:1:3::1".parse().unwrap();
        g.acquire_v6(a);
        g.acquire_v6(b);
        g.acquire_v6(other);
        assert!(g.buckets.contains_key("host:2001:db8:1:2::1"));
        // Two hosts in one /64 share a single prefix bucket: the ceiling is the
        // subnet, which is what stops a sweep of that subnet outrunning it.
        assert!(g.buckets.contains_key("prefix:2001:db8:1:2::/64"));
        // A different /64 is a different bucket.
        assert!(g.buckets.contains_key("prefix:2001:db8:1:3::/64"));
        // No /24-style key was invented for IPv6.
        assert!(!g.buckets.keys().any(|k| k == "prefix:2001:db8:1"));
    }

    #[test]
    fn a_raw_ipv6_technique_is_refused_by_name_not_left_empty() {
        let msg = v6_raw_refusal(Technique::Syn, "::1");
        assert!(msg.contains("syn_scan"), "{msg}");
        assert!(msg.contains("IPV6_HDRINCL"), "{msg}");
        assert!(msg.contains("v6_connect_scan"), "{msg}");
        let fin = v6_raw_refusal(Technique::Evasion(EvasionFlags::Fin), "::1");
        assert!(fin.contains("fin_scan") && fin.contains("v6_connect_scan"), "{fin}");
    }

    /// The bytes of the first ClientHello a probe-style config would send.
    fn probe_hello(provider: std::sync::Arc<rustls::crypto::CryptoProvider>) -> ClientHelloInfo {
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(NoVerify))
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let name = rustls::pki_types::ServerName::try_from("example.org").unwrap();
        let mut conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        parse_client_hello(&out).expect("a ClientHello")
    }

    #[test]
    fn probes_offer_the_post_quantum_hybrid_like_chrome() {
        use crate::net::tls_provider::{selected, Choice};
        let hello = probe_hello(crate::net::tls_provider::probe_provider());
        if selected() != Choice::PqHybrid {
            // TALLOW_TLS_CLASSICAL=1 or a tls-ring build: classical by request.
            assert!(!hello.key_shares.contains(&GROUP_X25519MLKEM768), "{:?}", hello.key_shares);
            return;
        }
        assert_eq!(hello.groups.first(), Some(&GROUP_X25519MLKEM768), "groups: {:?}", hello.groups);
        assert_eq!(hello.key_shares.first(), Some(&GROUP_X25519MLKEM768), "shares: {:?}", hello.key_shares);
        // Chrome sends an X25519 share beside the hybrid so a classical-only
        // server can answer without a HelloRetryRequest.
        assert!(hello.key_shares.contains(&0x001d), "shares: {:?}", hello.key_shares);
        assert!(hello.groups.contains(&0x001d), "classical groups stay as fallback: {:?}", hello.groups);
    }

    #[test]
    fn ja4_does_not_encode_groups_so_the_pq_switch_keeps_the_fingerprint() {
        // JA4 = version/SNI/counts/ALPN + cipher hash + extension hash; the
        // group list and key shares are not in it. Switching the probes to the
        // hybrid therefore changes the groups/key_shares fields, not the JA4.
        let pq = probe_hello(std::sync::Arc::new(crate::net::tls_provider::pq_provider()));
        let classical = probe_hello(std::sync::Arc::new(crate::net::tls_provider::classical_aws_lc_provider()));
        assert!(pq.key_shares.contains(&GROUP_X25519MLKEM768));
        assert!(!classical.key_shares.contains(&GROUP_X25519MLKEM768));
        assert_eq!(ja4_from(&pq).0, ja4_from(&classical).0);
        assert!(ja4_from(&pq).0.starts_with("t13d"), "{}", ja4_from(&pq).0);
    }

    #[test]
    fn group_names_cover_the_hybrids_and_grease() {
        assert_eq!(group_name(0x11ec), "X25519MLKEM768");
        assert_eq!(group_name(0x001d), "X25519");
        assert_eq!(group_name(0x0101), "ffdhe3072");
        assert_eq!(group_name(0x3a3a), "GREASE");
        assert_eq!(group_name(0x1234), "0x1234");
    }
}
