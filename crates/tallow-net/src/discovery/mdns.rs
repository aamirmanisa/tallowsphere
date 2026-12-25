//! mDNS-based local network discovery
//!
//! Uses mdns-sd to advertise and discover Tallow peers on the local network.
//! Service type: _tallow._tcp.local.
//!
//! TXT records carry the peer identity a receiver needs before dialing:
//! `v=1`, `fp=<fingerprint>`, and `caps=<capability>,<capability>,...`.
//! A single TXT string is capped at 255 bytes (RFC 6763 §6.1), so a long
//! capability list is split across `caps`, `caps2`, `caps3`, ... on
//! capability boundaries; [`decode_txt_properties`] reassembles them in
//! order. Capability tokens therefore must not contain `,` or `=`.

use crate::error::NetworkError;
use crate::Result;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Tallow mDNS service type
pub const SERVICE_TYPE: &str = "_tallow._tcp.local.";

/// Longest `key=value` TXT string we emit (RFC 6763 caps one string at 255).
const MAX_TXT_STRING: usize = 255;

/// mDNS peer discovery
pub struct MdnsDiscovery {
    service_name: String,
    peers: Arc<Mutex<Vec<DiscoveredPeer>>>,
    daemon: Option<ServiceDaemon>,
    shutdown_tx: Option<mpsc::Sender<()>>,
    browsing: bool,
    advertised_fullname: Option<String>,
}

impl std::fmt::Debug for MdnsDiscovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdnsDiscovery")
            .field("service_name", &self.service_name)
            .field("peers", &self.peers)
            .field("daemon", &self.daemon.as_ref().map(|_| "ServiceDaemon"))
            .field("shutdown_tx", &self.shutdown_tx)
            .field("browsing", &self.browsing)
            .field("advertised_fullname", &self.advertised_fullname)
            .finish()
    }
}

/// Discovered peer information
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPeer {
    /// Full mDNS instance name, e.g. `alice._tallow._tcp.local.`
    pub id: String,
    /// Peer address (first resolved address; IPv4 preferred when both exist)
    pub addr: SocketAddr,
    /// Instance name without the service-type suffix, e.g. `alice`
    pub name: String,
    /// SRV target hostname, e.g. `alice-laptop.local.`
    pub hostname: String,
    /// Peer fingerprint from the `fp` TXT record (if advertised)
    pub fingerprint: Option<String>,
    /// Capabilities from the `caps` TXT records (empty if not advertised)
    pub capabilities: Vec<String>,
}

/// Encode fingerprint + capabilities as TXT properties.
///
/// Errors instead of truncating when a value cannot fit: a fingerprint
/// longer than one TXT string, or a capability token containing `,`/`=`
/// (which would not round-trip) or longer than one TXT string.
pub fn encode_txt_properties(
    fingerprint: &str,
    capabilities: &[String],
) -> Result<HashMap<String, String>> {
    if fingerprint.len() + "fp=".len() > MAX_TXT_STRING {
        return Err(NetworkError::DiscoveryError(format!(
            "fingerprint is {} bytes; TXT record limit is {}",
            fingerprint.len(),
            MAX_TXT_STRING - "fp=".len()
        )));
    }
    let mut properties = HashMap::new();
    properties.insert("v".to_string(), "1".to_string());
    if !fingerprint.is_empty() {
        properties.insert("fp".to_string(), fingerprint.to_string());
    }

    // Chunk capabilities into caps, caps2, ... so each key=value string
    // stays within the 255-byte TXT limit, splitting only between tokens.
    let mut chunk: Vec<&str> = Vec::new();
    let mut chunk_idx = 1usize;
    fn flush(
        chunk: &mut Vec<&str>,
        idx: usize,
        props: &mut HashMap<String, String>,
    ) {
        if !chunk.is_empty() {
            let key = if idx == 1 {
                "caps".to_string()
            } else {
                format!("caps{idx}")
            };
            props.insert(key, chunk.join(","));
            chunk.clear();
        }
    }
    for cap in capabilities {
        let cap = cap.trim();
        if cap.is_empty() {
            continue;
        }
        if cap.contains(',') || cap.contains('=') {
            return Err(NetworkError::DiscoveryError(format!(
                "capability {cap:?} must not contain ',' or '='"
            )));
        }
        // Worst case key is caps<idx>; reserve room for a few digits.
        if cap.len() + "caps999=".len() > MAX_TXT_STRING {
            return Err(NetworkError::DiscoveryError(format!(
                "capability {cap:?} is {} bytes; TXT record limit is {}",
                cap.len(),
                MAX_TXT_STRING - "caps999=".len()
            )));
        }
        let key_len = if chunk_idx == 1 {
            "caps=".len()
        } else {
            format!("caps{chunk_idx}=").len()
        };
        let joined_len: usize =
            chunk.iter().map(|c| c.len()).sum::<usize>() + chunk.len().saturating_sub(1);
        let extra = if chunk.is_empty() {
            cap.len()
        } else {
            cap.len() + 1
        };
        if !chunk.is_empty() && key_len + joined_len + extra > MAX_TXT_STRING {
            flush(&mut chunk, chunk_idx, &mut properties);
            chunk_idx += 1;
        }
        chunk.push(cap);
    }
    flush(&mut chunk, chunk_idx, &mut properties);
    Ok(properties)
}

/// Decode TXT properties (as key/value pairs) into fingerprint + capabilities.
///
/// Unknown keys are ignored, so newer advertisers stay readable. `caps2`,
/// `caps3`, ... are reassembled after `caps` in numeric order regardless of
/// the order the pairs arrive in.
pub fn decode_txt_properties<'a, I>(pairs: I) -> (Option<String>, Vec<String>)
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut fingerprint = None;
    let mut cap_chunks: Vec<(usize, String)> = Vec::new();
    for (key, value) in pairs {
        let key = key.to_ascii_lowercase();
        if key == "fp" {
            if !value.is_empty() {
                fingerprint = Some(value.to_string());
            }
        } else if key == "caps" {
            cap_chunks.push((1, value.to_string()));
        } else if let Some(rest) = key.strip_prefix("caps") {
            if let Ok(n) = rest.parse::<usize>() {
                if n >= 2 {
                    cap_chunks.push((n, value.to_string()));
                }
            }
        }
    }
    cap_chunks.sort_by_key(|(n, _)| *n);
    let mut capabilities = Vec::new();
    for (_, chunk) in cap_chunks {
        for cap in chunk.split(',') {
            let cap = cap.trim();
            if !cap.is_empty() && !capabilities.iter().any(|c: &String| c == cap) {
                capabilities.push(cap.to_string());
            }
        }
    }
    (fingerprint, capabilities)
}

/// Instance name from a full mDNS name: strip the service-type suffix.
pub(crate) fn instance_name(fullname: &str) -> String {
    fullname
        .strip_suffix(SERVICE_TYPE)
        .map(|s| s.trim_end_matches('.').to_string())
        .unwrap_or_else(|| fullname.trim_end_matches('.').to_string())
}

/// Hostname safe for an mDNS SRV target (`<label>.local.`), derived from
/// the caller-chosen instance name.
///
/// Deliberately not the OS hostname: that would leak the device name on
/// the LAN beyond what the caller chose to advertise (cf. M-77 in
/// `lan.rs`), and mdns-sd rejects hostnames not ending in `.local.`
/// anyway — the previous `format!("{hostname}.")` never registered.
fn local_hostname(instance: &str) -> String {
    let label: String = instance
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let label = label.trim_matches('-');
    let label = if label.is_empty() {
        "tallow-peer"
    } else {
        &label[..label.len().min(63)]
    };
    format!("{label}.local.")
}

impl MdnsDiscovery {
    /// Create a new mDNS discovery instance. `service_name` is the instance
    /// name peers see (e.g. a device or user-chosen name), not the type.
    pub fn new(service_name: String) -> Self {
        Self {
            service_name,
            peers: Arc::new(Mutex::new(Vec::new())),
            daemon: None,
            shutdown_tx: None,
            browsing: false,
            advertised_fullname: None,
        }
    }

    /// Instance name this session advertises under.
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Rename for the next [`Self::advertise_with_capabilities`] call.
    /// Does not move a live advertisement; re-advertise after renaming
    /// (the old registration is replaced only if the name is unchanged,
    /// so callers renaming a live advertisement should `stop()` first).
    pub fn set_service_name(&mut self, name: String) {
        self.service_name = name;
    }

    fn daemon(&mut self) -> Result<ServiceDaemon> {
        if let Some(d) = &self.daemon {
            return Ok(d.clone());
        }
        let d = ServiceDaemon::new().map_err(|e| {
            NetworkError::DiscoveryError(format!("Failed to create mDNS daemon: {e}"))
        })?;
        self.daemon = Some(d.clone());
        Ok(d)
    }

    /// Register this device as a Tallow peer on the local network.
    pub fn advertise(&mut self, port: u16, fingerprint: &str) -> Result<()> {
        self.advertise_with_capabilities(port, fingerprint, &[])
    }

    /// Register with capabilities in the TXT records. Calling again
    /// re-announces with the new values (mdns-sd replaces the service).
    pub fn advertise_with_capabilities(
        &mut self,
        port: u16,
        fingerprint: &str,
        capabilities: &[String],
    ) -> Result<()> {
        if port == 0 {
            return Err(NetworkError::DiscoveryError(
                "advertise port must not be 0".to_string(),
            ));
        }
        let properties = encode_txt_properties(fingerprint, capabilities)?;
        let daemon = self.daemon()?;
        // enable_addr_auto: without it (and with no explicit IPs) the
        // service is announced with no A/AAAA records, so browsers resolve
        // a name they can never dial.
        let service = ServiceInfo::new(
            SERVICE_TYPE,
            &self.service_name,
            &local_hostname(&self.service_name),
            "",
            port,
            properties,
        )
        .map_err(|e| {
            NetworkError::DiscoveryError(format!("Failed to create service info: {e}"))
        })?
        .enable_addr_auto();
        let fullname = service.get_fullname().to_string();
        daemon.register(service).map_err(|e| {
            NetworkError::DiscoveryError(format!("Failed to register service: {e}"))
        })?;
        self.advertised_fullname = Some(fullname);
        Ok(())
    }

    /// Start browsing for Tallow peers on the local network.
    /// Idempotent: a second call while browsing is a no-op.
    pub fn start(&mut self) -> Result<()> {
        if self.browsing {
            return Ok(());
        }
        let daemon = self.daemon()?;
        let receiver = daemon
            .browse(SERVICE_TYPE)
            .map_err(|e| NetworkError::DiscoveryError(format!("Failed to start browse: {e}")))?;

        let peers = Arc::clone(&self.peers);
        let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
        self.shutdown_tx = Some(shutdown_tx);
        self.browsing = true;

        // Spawn background thread to process mDNS events
        std::thread::spawn(move || {
            loop {
                if shutdown_rx.try_recv().is_ok() {
                    break;
                }

                std::thread::sleep(std::time::Duration::from_millis(200));
                while let Ok(event) = receiver.try_recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            // Prefer IPv4: it is what the QUIC/TCP dial
                            // paths and LAN tooling handle uniformly.
                            let addresses = info.get_addresses();
                            let addr = addresses
                                .iter()
                                .find(|a| a.is_ipv4())
                                .or_else(|| addresses.iter().next());
                            if let Some(addr) = addr {
                                let (fingerprint, capabilities) = decode_txt_properties(
                                    info.get_properties()
                                        .iter()
                                        .map(|p| (p.key(), p.val_str())),
                                );
                                let peer = DiscoveredPeer {
                                    id: info.get_fullname().to_string(),
                                    addr: SocketAddr::new(*addr, info.get_port()),
                                    name: instance_name(info.get_fullname()),
                                    hostname: info.get_hostname().to_string(),
                                    fingerprint,
                                    capabilities,
                                };
                                let mut guard =
                                    peers.lock().unwrap_or_else(|e| e.into_inner());
                                // Replace, don't just insert: a peer that
                                // re-announces (new port/fingerprint/caps)
                                // must not leave a stale entry behind.
                                if let Some(existing) =
                                    guard.iter_mut().find(|p| p.id == peer.id)
                                {
                                    *existing = peer;
                                } else {
                                    guard.push(peer);
                                }
                            }
                        }
                        ServiceEvent::ServiceRemoved(_, fullname) => {
                            let mut guard = peers.lock().unwrap_or_else(|e| e.into_inner());
                            guard.retain(|p| p.id != fullname);
                        }
                        _ => {}
                    }
                }
            }
        });

        Ok(())
    }

    /// Stop browsing and unregister the advertisement (graceful goodbye).
    pub fn stop(&mut self) -> Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.try_send(());
        }
        self.browsing = false;
        if let Some(daemon) = self.daemon.take() {
            if let Some(fullname) = self.advertised_fullname.take() {
                let _ = daemon.unregister(&fullname);
            }
            let _ = daemon.shutdown();
        }
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Ok(())
    }

    /// Whether this instance is currently browsing / advertising.
    pub fn is_browsing(&self) -> bool {
        self.browsing
    }

    pub fn is_advertising(&self) -> bool {
        self.advertised_fullname.is_some()
    }

    /// Get discovered peers
    pub fn discovered_peers(&self) -> Vec<DiscoveredPeer> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for MdnsDiscovery {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(props: &HashMap<String, String>) -> Vec<(&str, &str)> {
        props.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }

    #[test]
    fn txt_round_trip_fingerprint_and_caps() {
        let caps = vec![
            "quic".to_string(),
            "relay".to_string(),
            "delta-v2".to_string(),
        ];
        let props = encode_txt_properties("ab12cd", &caps).unwrap();
        assert_eq!(props.get("v").map(String::as_str), Some("1"));
        assert_eq!(props.get("fp").map(String::as_str), Some("ab12cd"));
        assert_eq!(
            props.get("caps").map(String::as_str),
            Some("quic,relay,delta-v2")
        );
        let (fp, decoded) = decode_txt_properties(pairs(&props));
        assert_eq!(fp.as_deref(), Some("ab12cd"));
        assert_eq!(decoded, caps);
    }

    #[test]
    fn txt_empty_fingerprint_and_caps() {
        let props = encode_txt_properties("", &[]).unwrap();
        assert!(!props.contains_key("fp"));
        assert!(!props.contains_key("caps"));
        let (fp, caps) = decode_txt_properties(pairs(&props));
        assert_eq!(fp, None);
        assert!(caps.is_empty());
    }

    #[test]
    fn txt_long_caps_chunk_under_255_and_reassemble() {
        let caps: Vec<String> = (0..40).map(|i| format!("capability-{i:02}")).collect();
        let props = encode_txt_properties("fp", &caps).unwrap();
        assert!(props.contains_key("caps2"), "expected chunking: {props:?}");
        for (k, v) in &props {
            assert!(
                k.len() + 1 + v.len() <= MAX_TXT_STRING,
                "{k}={v} exceeds TXT limit"
            );
        }
        // Arrival order must not matter.
        let mut shuffled = pairs(&props);
        shuffled.reverse();
        let (_, decoded) = decode_txt_properties(shuffled);
        assert_eq!(decoded, caps);
    }

    #[test]
    fn txt_rejects_unroundtrippable_caps() {
        assert!(encode_txt_properties("fp", &["a,b".to_string()]).is_err());
        assert!(encode_txt_properties("fp", &["a=b".to_string()]).is_err());
        assert!(encode_txt_properties("fp", &["x".repeat(300)]).is_err());
        assert!(encode_txt_properties(&"f".repeat(300), &[]).is_err());
    }

    #[test]
    fn txt_decode_ignores_unknown_and_dedups() {
        let (fp, caps) = decode_txt_properties([
            ("v", "2"),
            ("fp", "deadbeef"),
            ("future-key", "whatever"),
            ("caps", "quic, relay,,quic"),
            ("caps2", "delta"),
        ]);
        assert_eq!(fp.as_deref(), Some("deadbeef"));
        assert_eq!(caps, vec!["quic", "relay", "delta"]);
    }

    #[test]
    fn instance_name_strips_service_type() {
        assert_eq!(instance_name("alice._tallow._tcp.local."), "alice");
        assert_eq!(instance_name("My Laptop._tallow._tcp.local."), "My Laptop");
    }

    #[test]
    fn local_hostname_ends_with_local() {
        assert_eq!(local_hostname("Alice Laptop"), "Alice-Laptop.local.");
        assert_eq!(local_hostname(""), "tallow-peer.local.");
        assert_eq!(local_hostname("!!!"), "tallow-peer.local.");
    }
}
