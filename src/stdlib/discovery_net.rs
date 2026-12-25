//! `Mdns.*` and `Stun.discover` — real LAN discovery and NAT probing for
//! Tallow programs, backed by `tallow-net` (mdns-sd + RFC 5389 STUN).
//!
//! Honesty rules, matching the rest of the transfer surface:
//! - `Mdns.browse` returns only peers that actually resolved; an empty
//!   array means nobody answered, and a daemon that cannot start is an
//!   error, not an empty array.
//! - `Stun.discover` returns the mapped address a STUN server reported,
//!   or an error. It never reports the local address as the public one
//!   (the previous implementation did exactly that).

use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use tallow_net::discovery::mdns::{DiscoveredPeer, MdnsDiscovery, SERVICE_TYPE};
use tallow_net::nat::detection::{classify, NatType};
use tallow_net::nat::stun::{StunClient, ALT_STUN, DEFAULT_STUN};

use super::StdlibResult;
use crate::interp::Value;

// ── Mdns ──

/// The process-wide mDNS session. One daemon serves both advertise and
/// browse; `Mdns.stop()` tears it down and the next call starts fresh.
static MDNS: LazyLock<Mutex<Option<MdnsDiscovery>>> = LazyLock::new(|| Mutex::new(None));

fn mdns_lock() -> std::sync::MutexGuard<'static, Option<MdnsDiscovery>> {
    MDNS.lock().unwrap_or_else(|e| e.into_inner())
}

fn validate_instance_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Mdns.advertise: name must not be empty".to_string());
    }
    if name.len() > 63 {
        return Err(format!(
            "Mdns.advertise: name is {} bytes; mDNS instance names are at most 63",
            name.len()
        ));
    }
    if name.contains('.') || name.chars().any(|c| c.is_control()) {
        return Err(
            "Mdns.advertise: name must not contain '.' or control characters".to_string(),
        );
    }
    Ok(name.to_string())
}

fn parse_capabilities(arg: Option<&Value>) -> Result<Vec<String>, String> {
    let mut caps: Vec<String> = Vec::new();
    let mut push = |raw: &str, caps: &mut Vec<String>| -> Result<(), String> {
        for token in raw.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.contains('=') || token.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!(
                    "Mdns.advertise: capability {token:?} must be a single token without '=' or whitespace"
                ));
            }
            if !caps.iter().any(|c| c == token) {
                caps.push(token.to_string());
            }
        }
        Ok(())
    };
    match arg {
        None | Some(Value::Nil) => {}
        Some(Value::String(s)) => push(s, &mut caps)?,
        Some(Value::Array(items)) => {
            for item in items {
                match item {
                    Value::String(s) => push(s, &mut caps)?,
                    other => {
                        return Err(format!(
                            "Mdns.advertise: capabilities must be strings, got {}",
                            other.as_string()
                        ));
                    }
                }
            }
        }
        Some(other) => {
            return Err(format!(
                "Mdns.advertise: capabilities must be []String, got {}",
                other.as_string()
            ));
        }
    }
    Ok(caps)
}

fn peer_value(peer: &DiscoveredPeer) -> Value {
    Value::Struct {
        name: "MdnsPeer".to_string(),
        fields: vec![
            ("name".to_string(), Value::String(peer.name.clone())),
            ("ip".to_string(), Value::String(peer.addr.ip().to_string())),
            ("port".to_string(), Value::Int(peer.addr.port() as i128)),
            (
                "fingerprint".to_string(),
                Value::String(peer.fingerprint.clone().unwrap_or_default()),
            ),
            (
                "capabilities".to_string(),
                Value::Array(
                    peer.capabilities
                        .iter()
                        .map(|c| Value::String(c.clone()))
                        .collect(),
                ),
            ),
            (
                "hostname".to_string(),
                Value::String(peer.hostname.clone()),
            ),
        ],
    }
}

/// `Mdns.advertise(name, port, fingerprint, capabilities = [])`
///
/// Publishes `_tallow._tcp.local.` with `fp`/`caps` TXT records until
/// `Mdns.stop()`. Re-advertising replaces the previous announcement
/// (a changed name starts a fresh session). Returns the advertisement
/// actually registered; a daemon/registration failure is an error.
pub fn mdns_advertise(args: &[Value]) -> StdlibResult {
    let name = match args.first() {
        Some(Value::String(s)) => validate_instance_name(s)?,
        _ => return Err("Mdns.advertise: name (String) required".to_string()),
    };
    let port = match args.get(1) {
        Some(Value::Int(n)) if (1..=65535).contains(n) => *n as u16,
        Some(Value::Int(n)) => {
            return Err(format!("Mdns.advertise: port {n} out of range 1..=65535"));
        }
        _ => return Err("Mdns.advertise: port (i64) required".to_string()),
    };
    let fingerprint = match args.get(2) {
        Some(Value::String(s)) => s.trim().to_string(),
        None => String::new(),
        _ => return Err("Mdns.advertise: fingerprint must be a String".to_string()),
    };
    let capabilities = parse_capabilities(args.get(3))?;

    let mut guard = mdns_lock();
    // Renaming a live advertisement would leave the old registration
    // behind, so that case starts a fresh session (unregistering the
    // old identity). Renaming a browse-only session is in place, and
    // re-advertising under the same name replaces the announcement.
    let rename_live = guard
        .as_ref()
        .map(|d| d.is_advertising() && d.service_name() != name)
        .unwrap_or(false);
    if rename_live {
        *guard = None;
    }
    let discovery = guard.get_or_insert_with(|| MdnsDiscovery::new(name.clone()));
    if discovery.service_name() != name {
        discovery.set_service_name(name.clone());
    }
    discovery
        .advertise_with_capabilities(port, &fingerprint, &capabilities)
        .map_err(|e| format!("Mdns.advertise: {e}"))?;

    Ok(Value::Struct {
        name: "MdnsAdvertisement".to_string(),
        fields: vec![
            ("name".to_string(), Value::String(name)),
            ("port".to_string(), Value::Int(port as i128)),
            ("fingerprint".to_string(), Value::String(fingerprint)),
            (
                "capabilities".to_string(),
                Value::Array(capabilities.into_iter().map(Value::String).collect()),
            ),
            (
                "service_type".to_string(),
                Value::String(SERVICE_TYPE.to_string()),
            ),
            ("active".to_string(), Value::Bool(true)),
        ],
    })
}

fn parse_timeout_ms(
    args: &[Value],
    idx: usize,
    default: u64,
    what: &str,
) -> Result<Duration, String> {
    match args.get(idx) {
        None | Some(Value::Nil) => Ok(Duration::from_millis(default)),
        Some(Value::Int(n)) if *n > 0 && *n <= 60_000 => {
            Ok(Duration::from_millis(*n as u64))
        }
        Some(Value::Int(n)) => Err(format!(
            "{what}: timeout_ms {n} out of range 1..=60000"
        )),
        Some(_) => Err(format!("{what}: timeout_ms must be an i64")),
    }
}

/// `Mdns.browse(timeout_ms = 2000) -> []MdnsPeer`
///
/// Starts browsing (if not already), waits the full window collecting
/// resolutions, and returns every peer known at the end of it. Browsing
/// continues in the background afterwards, so a later `Mdns.peers()` (or
/// another browse) sees peers that arrive late; `Mdns.stop()` ends it.
pub fn mdns_browse(args: &[Value]) -> StdlibResult {
    let timeout = parse_timeout_ms(args, 0, 2000, "Mdns.browse")?;
    {
        let mut guard = mdns_lock();
        let discovery = guard
            .get_or_insert_with(|| MdnsDiscovery::new("tallow-browser".to_string()));
        discovery
            .start()
            .map_err(|e| format!("Mdns.browse: {e}"))?;
    }
    // Do not hold the lock while waiting: advertise/stop stay responsive,
    // and the background browse thread only needs the peers mutex.
    std::thread::sleep(timeout);
    mdns_peers(&[])
}

/// `Mdns.peers() -> []MdnsPeer` — snapshot of peers resolved so far
/// (empty if browsing was never started).
pub fn mdns_peers(_args: &[Value]) -> StdlibResult {
    let guard = mdns_lock();
    let peers = guard
        .as_ref()
        .map(|d| d.discovered_peers())
        .unwrap_or_default();
    Ok(Value::Array(peers.iter().map(peer_value).collect()))
}

/// `Mdns.stop() -> bool` — unregister + stop browsing. `true` if a
/// session was active, `false` if there was nothing to stop.
pub fn mdns_stop(_args: &[Value]) -> StdlibResult {
    let mut guard = mdns_lock();
    match guard.take() {
        Some(mut discovery) => {
            let was_active = discovery.is_advertising() || discovery.is_browsing();
            discovery
                .stop()
                .map_err(|e| format!("Mdns.stop: {e}"))?;
            Ok(Value::Bool(was_active))
        }
        None => Ok(Value::Bool(false)),
    }
}

// ── Stun ──

struct StunArgs {
    timeout: Duration,
    /// Explicit server (`host:port`); `None` = DEFAULT_STUN, then ALT_STUN.
    server: Option<String>,
}

fn parse_stun_args(args: &[Value]) -> Result<StunArgs, String> {
    let mut timeout = Duration::from_millis(3000);
    let mut server = None;
    for arg in args {
        match arg {
            Value::Nil => {}
            Value::Int(n) if *n > 0 && *n <= 60_000 => {
                timeout = Duration::from_millis(*n as u64);
            }
            Value::Int(n) => {
                return Err(format!(
                    "Stun.discover: timeout_ms {n} out of range 1..=60000"
                ));
            }
            Value::String(s) if !s.trim().is_empty() => {
                server = Some(s.trim().to_string());
            }
            Value::String(_) => {}
            other => {
                return Err(format!(
                    "Stun.discover: unexpected argument {} (want timeout_ms, server)",
                    other.as_string()
                ));
            }
        }
    }
    Ok(StunArgs { timeout, server })
}

fn stun_result_value(
    local: std::net::SocketAddr,
    mapped: std::net::SocketAddr,
    nat_type: NatType,
) -> Value {
    Value::Struct {
        name: "StunResult".to_string(),
        fields: vec![
            (
                "local_ip".to_string(),
                Value::String(local.ip().to_string()),
            ),
            (
                "public_ip".to_string(),
                Value::String(mapped.ip().to_string()),
            ),
            (
                "nat_type".to_string(),
                Value::String(nat_type.as_str().to_string()),
            ),
            ("port".to_string(), Value::Int(mapped.port() as i128)),
            ("reachable".to_string(), Value::Bool(true)),
        ],
    }
}

async fn stun_discover_async(args: StunArgs) -> Result<Value, String> {
    // (server, is_explicit) — an explicit server is queried alone; the
    // defaults fall back DEFAULT -> ALT, and whichever answered first is
    // then cross-checked against the other for NAT classification.
    let servers: Vec<&str> = match &args.server {
        Some(s) => vec![s.as_str()],
        None => vec![DEFAULT_STUN, ALT_STUN],
    };
    let mut errors: Vec<String> = Vec::new();
    for (i, server) in servers.iter().enumerate() {
        // Bound DNS too: a hung resolver must not outlive timeout_ms.
        let resolved =
            tokio::time::timeout(args.timeout, StunClient::from_hostname(server)).await;
        let client = match resolved {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                errors.push(format!("{server}: {e}"));
                continue;
            }
            Err(_) => {
                errors.push(format!("{server}: DNS resolution timed out"));
                continue;
            }
        };
        let result = match client
            .discover_public_address_with_timeout(args.timeout)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("{server}: {e}"));
                continue;
            }
        };
        // Classify: no-NAT is provable from one answer. Cone vs symmetric
        // needs the other default server, queried from the same local
        // port; if it does not answer, nat_type stays "unknown".
        let mut nat_type = classify(result.local_addr, result.mapped_addr, None);
        if nat_type != NatType::None && args.server.is_none() {
            let other = servers[1 - i];
            let other_client = tokio::time::timeout(
                args.timeout,
                StunClient::from_hostname(other),
            )
            .await;
            if let Ok(Ok(other_client)) = other_client {
                if let Ok(second) = other_client
                    .discover_from_port_with_timeout(
                        result.local_addr.port(),
                        args.timeout,
                    )
                    .await
                {
                    nat_type = classify(
                        result.local_addr,
                        result.mapped_addr,
                        Some(second.mapped_addr),
                    );
                }
            }
        }
        return Ok(stun_result_value(
            result.local_addr,
            result.mapped_addr,
            nat_type,
        ));
    }
    Err(format!(
        "Stun.discover: no STUN server answered within {}ms ({})",
        args.timeout.as_millis(),
        errors.join("; ")
    ))
}

/// `Stun.discover(timeout_ms = 3000, server = "") -> StunResult`
///
/// Real RFC 5389 binding request to `relay.sendtallow.com:3478`
/// (falling back to `relay-us.sendtallow.com:3478`), or to `server`
/// when given. `timeout_ms` bounds each server attempt. On failure this
/// is an error — `public_ip` is never filled with the local address.
pub fn stun_discover(args: &[Value]) -> StdlibResult {
    let parsed = parse_stun_args(args)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Stun.discover: runtime: {e}"))?;
    runtime.block_on(stun_discover_async(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
        match v {
            Value::Struct { fields, .. } => {
                fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
            }
            _ => None,
        }
    }

    #[test]
    fn advertise_rejects_bad_args_without_touching_network() {
        assert!(mdns_advertise(&[]).is_err());
        assert!(mdns_advertise(&[Value::String("".into()), Value::Int(6881)]).is_err());
        assert!(mdns_advertise(&[Value::String("a.b".into()), Value::Int(6881)]).is_err());
        assert!(mdns_advertise(&[Value::String("alice".into()), Value::Int(0)]).is_err());
        assert!(mdns_advertise(&[Value::String("alice".into()), Value::Int(70000)]).is_err());
        assert!(mdns_advertise(&[
            Value::String("alice".into()),
            Value::Int(6881),
            Value::String("fp".into()),
            Value::Array(vec![Value::String("bad cap".into())]),
        ])
        .is_err());
    }

    #[test]
    fn capabilities_parse_array_and_comma_string() {
        let caps = parse_capabilities(Some(&Value::Array(vec![
            Value::String("quic".into()),
            Value::String("delta,relay".into()),
            Value::String("quic".into()),
        ])))
        .unwrap();
        assert_eq!(caps, vec!["quic", "delta", "relay"]);
        assert!(parse_capabilities(None).unwrap().is_empty());
        assert!(parse_capabilities(Some(&Value::Int(3))).is_err());
    }

    #[test]
    fn browse_rejects_bad_timeout_without_touching_network() {
        assert!(mdns_browse(&[Value::Int(0)]).is_err());
        assert!(mdns_browse(&[Value::Int(-5)]).is_err());
        assert!(mdns_browse(&[Value::String("soon".into())]).is_err());
    }

    #[test]
    fn stop_is_idempotent_and_peers_snapshot_is_array() {
        // Order-independent: stop may find a session another test left,
        // but a second stop must report nothing active, and peers after
        // stop is an empty array (never stale peers).
        let _ = mdns_stop(&[]).unwrap();
        assert!(matches!(mdns_stop(&[]).unwrap(), Value::Bool(false)));
        assert!(matches!(mdns_peers(&[]).unwrap(), Value::Array(ref a) if a.is_empty()));
    }

    #[test]
    fn peer_value_shape() {
        let peer = DiscoveredPeer {
            id: "alice._tallow._tcp.local.".into(),
            addr: "192.168.1.20:6881".parse().unwrap(),
            name: "alice".into(),
            hostname: "alice.local.".into(),
            fingerprint: Some("ab12".into()),
            capabilities: vec!["quic".into()],
        };
        let v = peer_value(&peer);
        assert_eq!(field(&v, "name").map(|x| x.as_string()).as_deref(), Some("alice"));
        assert_eq!(field(&v, "ip").map(|x| x.as_string()).as_deref(), Some("192.168.1.20"));
        assert!(matches!(field(&v, "port"), Some(Value::Int(6881))));
        assert_eq!(
            field(&v, "fingerprint").map(|x| x.as_string()).as_deref(),
            Some("ab12")
        );
        assert!(matches!(
            field(&v, "capabilities"),
            Some(Value::Array(items)) if items.len() == 1 && items[0].as_string() == "quic"
        ));
    }

    #[test]
    fn stun_args_parse_both_orders_and_reject_bad() {
        let a = parse_stun_args(&[]).unwrap();
        assert_eq!(a.timeout, Duration::from_millis(3000));
        assert!(a.server.is_none());
        let b = parse_stun_args(&[Value::Int(500), Value::String("stun.example:3478".into())])
            .unwrap();
        assert_eq!(b.timeout, Duration::from_millis(500));
        assert_eq!(b.server.as_deref(), Some("stun.example:3478"));
        let c = parse_stun_args(&[Value::String("127.0.0.1:3478".into())]).unwrap();
        assert_eq!(c.server.as_deref(), Some("127.0.0.1:3478"));
        assert!(parse_stun_args(&[Value::Int(0)]).is_err());
        assert!(parse_stun_args(&[Value::Bool(true)]).is_err());
    }

    #[test]
    fn stun_result_value_shape_and_nat_label() {
        let v = stun_result_value(
            "192.168.1.10:5000".parse().unwrap(),
            "203.0.113.5:61000".parse().unwrap(),
            NatType::Cone,
        );
        assert_eq!(
            field(&v, "local_ip").map(|x| x.as_string()).as_deref(),
            Some("192.168.1.10")
        );
        assert_eq!(
            field(&v, "public_ip").map(|x| x.as_string()).as_deref(),
            Some("203.0.113.5")
        );
        assert_eq!(
            field(&v, "nat_type").map(|x| x.as_string()).as_deref(),
            Some("cone")
        );
        assert!(matches!(field(&v, "port"), Some(Value::Int(61000))));
        assert!(matches!(field(&v, "reachable"), Some(Value::Bool(true))));
    }

    #[test]
    fn stun_discover_unreachable_server_is_honest_error() {
        // Nothing listens on 127.0.0.1:9 (discard): the old fake returned
        // Ok with public_ip == local_ip; the real one must error, fast.
        let result = stun_discover(&[Value::Int(300), Value::String("127.0.0.1:9".into())]);
        let err = result.expect_err("unreachable STUN must not fake success");
        assert!(err.contains("Stun.discover"), "{err}");
    }
}
