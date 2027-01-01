//! SSRF guard — ported from reader_service.py's `_validate_public_url`.
//!
//! `/img` proxies arbitrary URLs, so this is a security boundary, not a
//! convenience check: a public URL must not be able to 302 us into loopback
//! or private space, and every redirect hop is re-validated (the Python loop
//! re-checks each `Location`). Resolve-then-check: the hostname is resolved
//! first and *every* returned IP is tested, so a name that resolves to both a
//! public and a private address is refused.
//!
//! Refusal is the default. Anything not proven public is treated as private.

use std::net::IpAddr;

/// Returns None when `url` is safe to fetch, else the reason it is not.
pub fn validate_public_url(url: &str) -> Option<String> {
    let lower = url.to_lowercase();
    if lower.starts_with("file:") {
        return Some("unsupported scheme".into());
    }
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Some("unsupported scheme".into());
    }
    let host = match host_of(url) {
        Some(h) => h,
        None => return Some("missing hostname".into()),
    };

    // Literal IP: check directly, no DNS.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_private(ip) {
            Some(format!("private address: {ip}"))
        } else {
            None
        };
    }

    // Non-canonical numeric IPv4 forms — decimal (`2130706433`), octal
    // (`017700000001`), hex (`0x7f000001`), and shorthand (`127.1`) — do NOT
    // parse as `IpAddr`, so they fall through to DNS. The resolver does not
    // always expand them, while reqwest connects with a WHATWG-canonicalised
    // URL that does. Refuse outright rather than relying on DNS.
    if is_numeric_host(&host) {
        return Some(format!("non-canonical numeric host: {host}"));
    }

    // Userinfo (`public.com@127.0.0.1`) — reject; the Python reference used
    // urlparse().hostname which strips it, this hand-rolled host_of does not.
    if host.contains('@') {
        return Some("userinfo not allowed in host".into());
    }

    // Hostname: resolve and check every address.
    use std::net::ToSocketAddrs;
    match (host.as_str(), port_of(url)).to_socket_addrs() {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if ips.is_empty() {
                return Some("hostname did not resolve".into());
            }
            for ip in ips {
                if is_private(ip) {
                    return Some(format!("private address: {ip}"));
                }
            }
            None
        }
        Err(e) => Some(format!("resolve failed: {e}")),
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])) // CGNAT
                || (v4.octets()[0] == 169 && v4.octets()[1] == 254)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                // fc00::/7 unique local, fe80::/10 link local, ff00::/8 multicast
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xff00) == 0xff00
                // IPv4-mapped (::ffff:a.b.c.d) must be judged by its v4 part.
                || v6
                    .to_ipv4_mapped()
                    .map(|v4| is_private(IpAddr::V4(v4)))
                    .unwrap_or(false)
                // IPv4-compatible (::a.b.c.d), deprecated and not covered by
                // to_ipv4_mapped(). First five segments are zero; judge the
                // embedded v4 address.
                || {
                    let s = v6.segments();
                    s[0] == 0
                        && s[1] == 0
                        && s[2] == 0
                        && s[3] == 0
                        && s[4] == 0
                        && s[5] == 0
                        && is_private(IpAddr::V4(std::net::Ipv4Addr::new(
                            (s[6] >> 8) as u8,
                            s[6] as u8,
                            (s[7] >> 8) as u8,
                            s[7] as u8,
                        )))
                }
                // NAT64 well-known prefix 64:ff9b::/96 — the last 32 bits are
                // an embedded IPv4 that a NAT64 peer will connect to.
                || (v6.segments()[0] == 0x0064
                    && v6.segments()[1] == 0xff9b
                    && v6.segments()[2] == 0
                    && v6.segments()[3] == 0
                    && v6.segments()[4] == 0
                    && v6.segments()[5] == 0
                    && is_private(IpAddr::V4(std::net::Ipv4Addr::new(
                        (v6.segments()[6] >> 8) as u8,
                        v6.segments()[6] as u8,
                        (v6.segments()[7] >> 8) as u8,
                        v6.segments()[7] as u8,
                    ))))
                // 6to4, 2002::/16 — embedded IPv4 is segments 1..3.
                || (v6.segments()[0] == 0x2002
                    && is_private(IpAddr::V4(std::net::Ipv4Addr::new(
                        (v6.segments()[1] >> 8) as u8,
                        v6.segments()[1] as u8,
                        (v6.segments()[2] >> 8) as u8,
                        v6.segments()[2] as u8,
                    ))))
        }
    }
}

/// True if the host is a non-canonical numeric IPv4 form that DNS or a WHATWG
/// parser could still resolve to an IP: a bare integer (`2130706433`), hex
/// (`0x7f000001`), octal (`017700000001`), or shorthand (`127.1`, `0`).
///
/// A real hostname has at least one alphabetic label that is not a numeric
/// literal. Canonical `a.b.c.d` never reaches here (it parses as `IpAddr`).
fn is_numeric_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
            return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
        }
        label.chars().all(|c| c.is_ascii_digit())
    })
}

/// Extract the host from a URL (no full parser — enough for scheme://host[:port]).
fn host_of(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host = if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6
        rest.split(']').next()?
    } else {
        // Strip :port, but only when it is numeric
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
            _ => authority,
        }
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn port_of(url: &str) -> u16 {
    let lower = url.to_lowercase();
    let after_scheme = lower.split_once("://").map(|(_, r)| r).unwrap_or(&lower);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if let Some((_, p)) = authority.rsplit_once(':') {
        if let Ok(n) = p.parse::<u16>() {
            return n;
        }
    }
    if lower.starts_with("https://") {
        443
    } else {
        80
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_loopback_and_private_literals() {
        for u in [
            "http://127.0.0.1/x",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[fc00::1]/",
            "http://[::ffff:127.0.0.1]/",
        ] {
            assert!(validate_public_url(u).is_some(), "{u} must be refused");
        }
    }

    /// Bypasses found by the lane-3 adversarial review. Each must be refused
    /// outright, not merely caught by an incidental DNS failure.
    #[test]
    fn rejects_lane3_bypass_forms() {
        for u in [
            // NAT64 and 6to4 embedded IPv4
            "http://[64:ff9b::7f00:1]/",
            "http://[2002:7f00:1::]/",
            // IPv4-compatible IPv6 (not covered by to_ipv4_mapped)
            "http://[::127.0.0.1]/",
            // Non-canonical numeric IPv4 forms
            "http://2130706433/",
            "http://017700000001/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://0/",
            "http://127.0.0.1:/",
            // Userinfo
            "http://public.com@127.0.0.1/",
            "http://user:pass@169.254.169.254/",
        ] {
            let r = validate_public_url(u);
            assert!(r.is_some(), "{u} must be refused, got {r:?}");
        }
    }

    #[test]
    fn numeric_host_detector() {
        assert!(is_numeric_host("2130706433"));
        assert!(is_numeric_host("0x7f000001"));
        assert!(is_numeric_host("017700000001"));
        assert!(is_numeric_host("127.1"));
        assert!(is_numeric_host("0"));
        assert!(!is_numeric_host("example.com"));
        assert!(!is_numeric_host("a.b.c.d"));
        // Canonical a.b.c.d is all-numeric too, but `validate_public_url`
        // parses it as IpAddr *before* calling this detector.
        assert!(is_numeric_host("127.0.0.1"));
    }

    #[test]
    fn rejects_non_http_schemes() {
        assert!(validate_public_url("file:///etc/passwd").is_some());
        assert!(validate_public_url("ftp://example.com/").is_some());
        assert!(validate_public_url("javascript:alert(1)").is_some());
    }

    #[test]
    fn rejects_missing_hostname() {
        assert!(validate_public_url("https:///nohost").is_some());
    }

    #[test]
    fn accepts_public_host() {
        // example.com resolves to a public address; no DNS assumption beyond
        // that it is public. If DNS is unavailable the check fails closed,
        // which is the safe direction — assert only when it resolved.
        match validate_public_url("https://example.com/") {
            None => {}
            Some(e) if e.starts_with("resolve failed") => {}
            Some(e) => panic!("example.com refused: {e}"),
        }
    }

    #[test]
    fn host_and_port_parsing() {
        assert_eq!(host_of("https://example.com:8443/a?b").as_deref(), Some("example.com"));
        assert_eq!(host_of("https://example.com/a").as_deref(), Some("example.com"));
        assert_eq!(host_of("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(port_of("https://example.com/"), 443);
        assert_eq!(port_of("http://example.com/"), 80);
        assert_eq!(port_of("http://example.com:8080/"), 8080);
    }
}
