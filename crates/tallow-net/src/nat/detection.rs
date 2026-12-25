//! NAT type detection via STUN
//!
//! Uses two STUN servers to classify the NAT mapping behaviour by comparing
//! the mapped address seen by each, queried from the *same* local port.
//! Two binding requests can only prove endpoint-independent mapping
//! ("cone") vs endpoint-dependent mapping ("symmetric"); distinguishing
//! full/restricted/port-restricted cone needs filtering tests this module
//! does not run, so it never claims them.

use super::stun::{StunClient, ALT_STUN, DEFAULT_STUN};
use crate::Result;
use std::net::SocketAddr;

/// NAT type classification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    /// No NAT: mapped address is the local address.
    None,
    /// Endpoint-independent mapping (some form of cone NAT). The exact
    /// filtering behaviour was not tested.
    Cone,
    /// Full cone NAT (easiest to traverse). Only returned by callers that
    /// ran filtering tests; [`detect`] never claims it.
    FullCone,
    /// Restricted cone NAT
    RestrictedCone,
    /// Port-restricted cone NAT
    PortRestricted,
    /// Symmetric NAT (hardest to traverse)
    Symmetric,
    /// Unknown or detection failed
    Unknown,
}

impl NatType {
    /// Stable machine-readable label (the `nat_type` string Tallow
    /// programs see).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cone => "cone",
            Self::FullCone => "full_cone",
            Self::RestrictedCone => "restricted_cone",
            Self::PortRestricted => "port_restricted",
            Self::Symmetric => "symmetric",
            Self::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for NatType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "No NAT (public IP)"),
            Self::Cone => write!(f, "Cone NAT (endpoint-independent mapping)"),
            Self::FullCone => write!(f, "Full Cone NAT"),
            Self::RestrictedCone => write!(f, "Restricted Cone NAT"),
            Self::PortRestricted => write!(f, "Port-Restricted Cone NAT"),
            Self::Symmetric => write!(f, "Symmetric NAT"),
            Self::Unknown => write!(f, "Unknown"),
        }
    }
}

/// Classify from one or two STUN observations made from the same local
/// socket/port. `mapped_second` is the mapped address a *different* STUN
/// server reported; `None` means the second probe did not answer, which
/// proves nothing beyond the first mapping — hence `Unknown`, not a guess.
pub fn classify(
    local: SocketAddr,
    mapped_first: SocketAddr,
    mapped_second: Option<SocketAddr>,
) -> NatType {
    if mapped_first == local
        && !mapped_first.ip().is_unspecified()
        && !mapped_first.ip().is_loopback()
    {
        return NatType::None;
    }
    match mapped_second {
        Some(second) if second == mapped_first => NatType::Cone,
        Some(_) => NatType::Symmetric,
        None => NatType::Unknown,
    }
}

/// Detect NAT type using two STUN servers, from the same local port.
pub async fn detect() -> Result<NatType> {
    let client1 = match StunClient::from_hostname(DEFAULT_STUN).await {
        Ok(c) => c,
        Err(_) => return Ok(NatType::Unknown),
    };
    let result1 = match client1.discover_public_address().await {
        Ok(r) => r,
        Err(_) => return Ok(NatType::Unknown),
    };
    if classify(result1.local_addr, result1.mapped_addr, None) == NatType::None {
        return Ok(NatType::None);
    }
    // Second server, same local port: a different mapped address from the
    // same socket is the definition of endpoint-dependent (symmetric)
    // mapping. A fresh ephemeral port would differ even behind cone NAT.
    let mapped_second = match StunClient::from_hostname(ALT_STUN).await {
        Ok(client2) => client2
            .discover_from_port(result1.local_addr.port())
            .await
            .ok()
            .map(|r| r.mapped_addr),
        Err(_) => None,
    };
    Ok(classify(
        result1.local_addr,
        result1.mapped_addr,
        mapped_second,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classify_none_cone_symmetric_unknown() {
        let local = addr("192.168.1.10:5000");
        // Mapped == local (public interface): no NAT.
        assert_eq!(
            classify(addr("203.0.113.5:5000"), addr("203.0.113.5:5000"), None),
            NatType::None
        );
        // Same mapping from both servers: cone.
        assert_eq!(
            classify(
                local,
                addr("203.0.113.5:61000"),
                Some(addr("203.0.113.5:61000"))
            ),
            NatType::Cone
        );
        // Different mapping per destination: symmetric.
        assert_eq!(
            classify(
                local,
                addr("203.0.113.5:61000"),
                Some(addr("203.0.113.5:61001"))
            ),
            NatType::Symmetric
        );
        // One observation only: honestly unknown, never assumed cone.
        assert_eq!(
            classify(local, addr("203.0.113.5:61000"), None),
            NatType::Unknown
        );
        // Loopback "mapped" is not proof of no NAT.
        assert_eq!(
            classify(addr("127.0.0.1:5000"), addr("127.0.0.1:5000"), None),
            NatType::Unknown
        );
    }

    #[test]
    fn nat_type_labels_are_stable() {
        assert_eq!(NatType::None.as_str(), "none");
        assert_eq!(NatType::Cone.as_str(), "cone");
        assert_eq!(NatType::Symmetric.as_str(), "symmetric");
        assert_eq!(NatType::Unknown.as_str(), "unknown");
    }
}
