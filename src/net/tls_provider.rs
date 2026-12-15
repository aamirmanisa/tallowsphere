//! TLS crypto-provider selection, including the post-quantum hybrid group.
//!
//! # Why this exists
//!
//! Until now every TLS entry point installed `rustls::crypto::ring` locally and
//! independently (`net.rs`, `transfer_net.rs`, `relay.rs`). Ring does not
//! implement ML-KEM, so no connection in this tree could negotiate a
//! post-quantum hybrid group — a passive recorder could keep the handshake and
//! open it later with a quantum computer ("harvest now, decrypt later").
//!
//! `aws-lc-rs` (already in the dependency graph through rustls' default
//! features) does implement `X25519MLKEM768`, and rustls 0.23 prefers it by
//! default when that provider is installed.
//!
//! # Why it is opt-in
//!
//! An ML-KEM key share adds ~1.2 KB to the ClientHello. That changes the TLS
//! fingerprint (JA3/JA4 size and ordering) that the browser-impersonation
//! profiles in `tls_profile.rs` reproduce. Modern Chrome does offer
//! `X25519MLKEM768`, so matching it is defensible — but a silent, fleet-wide
//! change to every handshake's fingerprint is not something a library should do
//! on its own. Hence:
//!
//! * default: ring provider, classical groups only — today's bytes, unchanged;
//! * `TALLOW_TLS_PQ=1`: aws-lc-rs provider, PQ hybrid preferred, classical
//!   fallback still enabled (a peer without the group still connects);
//! * whichever runs, [`info`] reports what was actually installed so a caller
//!   can log or assert it instead of assuming.

use std::sync::OnceLock;

/// The IANA name of the hybrid group (TLS codepoint 0x11EC).
pub const PQ_GROUP: &str = "X25519MLKEM768";

#[derive(Clone, Debug)]
pub struct ProviderInfo {
    /// Which provider is installed: `ring` or `aws-lc-rs`.
    pub provider: &'static str,
    /// Whether the post-quantum hybrid group is offered.
    pub pq_offered: bool,
    /// Group names in preference order, as rustls reports them.
    pub groups: Vec<String>,
    /// `false` when another provider was already installed process-wide
    /// before [`install`] ran (e.g. by a dependency or an embedding host).
    /// In that case `provider` is `"pre-installed"` and `groups` /
    /// `pq_offered` describe that provider, not the one we asked for.
    pub installed_by_tallow: bool,
}

fn group_names(provider: &rustls::crypto::CryptoProvider) -> Vec<String> {
    provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect()
}

/// Build the report for the provider that is actually in force.
///
/// `requested` is the provider we tried to install; `ours` says whether that
/// install won. When it lost, the report is taken from `active` — the
/// process default rustls will really use — so a caller asserting
/// `pq_offered` cannot be told "yes" while a classical provider is live.
fn report(
    requested: &'static str,
    ours: bool,
    active: &rustls::crypto::CryptoProvider,
) -> ProviderInfo {
    let groups = group_names(active);
    ProviderInfo {
        provider: if ours { requested } else { "pre-installed" },
        pq_offered: groups.iter().any(|g| g.contains("MLKEM")),
        groups,
        installed_by_tallow: ours,
    }
}

static INSTALLED: OnceLock<ProviderInfo> = OnceLock::new();

/// Is the PQ hybrid requested by the environment?
///
/// Accepts `1`, `true`, `yes`, `on` — anything else is off. Read once, at
/// install time, so a later `set_var` cannot produce a provider/report mismatch.
pub fn pq_requested() -> bool {
    match std::env::var("TALLOW_TLS_PQ") {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// Install the process-wide provider (idempotent) and report what is in force.
///
/// Calling this twice is safe: the first call wins and every caller sees the
/// same [`ProviderInfo`]. If installation fails because another provider is
/// already installed, the report describes the provider rustls actually uses —
/// which is the only thing worth telling a caller.
pub fn install() -> &'static ProviderInfo {
    INSTALLED.get_or_init(|| {
        let want_pq = pq_requested();
        let provider: rustls::crypto::CryptoProvider = if want_pq {
            rustls::crypto::aws_lc_rs::default_provider()
        } else {
            rustls::crypto::ring::default_provider()
        };

        let name: &'static str = if want_pq { "aws-lc-rs" } else { "ring" };

        // `install_default` returns Err if a provider is already installed —
        // by an earlier direct `install_default` elsewhere in the process, a
        // dependency, or an embedding host. Report what rustls will actually
        // use, not what was requested: previously this branch returned the
        // requested provider's groups, so `TALLOW_TLS_PQ=1` could report
        // `pq_offered: true` while ring (no ML-KEM) was in force.
        let ours = provider.clone().install_default().is_ok();
        match rustls::crypto::CryptoProvider::get_default() {
            Some(active) => report(name, ours, active),
            None => report(name, ours, &provider),
        }
    })
}

/// The provider report, installing on first use.
pub fn info() -> &'static ProviderInfo {
    install()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_install_reports_the_active_provider_not_the_requested_one() {
        // Simulates install() losing the race to a classical provider that
        // was installed first: asked for aws-lc-rs, ring is live.
        let ring = rustls::crypto::ring::default_provider();
        let r = report("aws-lc-rs", false, &ring);
        assert_eq!(r.provider, "pre-installed");
        assert!(!r.installed_by_tallow);
        assert!(
            !r.pq_offered,
            "a live ring provider must never be reported as offering ML-KEM: {:?}",
            r.groups
        );

        let aws = rustls::crypto::aws_lc_rs::default_provider();
        let r = report("aws-lc-rs", true, &aws);
        assert_eq!(r.provider, "aws-lc-rs");
        assert!(r.installed_by_tallow && r.pq_offered);
    }

    /// Drive a real TLS 1.3 handshake in memory, both sides on aws-lc-rs, and
    /// assert the negotiated group is the hybrid — not merely that the
    /// provider lists it. Catches a config that offers ML-KEM but never
    /// sends the key share (e.g. a group-order or feature regression).
    #[test]
    fn aws_lc_rs_actually_negotiates_x25519mlkem768() {
        use std::sync::Arc;

        let ck = rcgen::generate_simple_self_signed(vec!["pq.test".to_string()])
            .expect("self-signed cert");
        let cert_der = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der())
            .expect("key der");

        let aws = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(aws.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server cert");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("root");
        let client_cfg = rustls::ClientConfig::builder_with_provider(aws)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_root_certificates(roots)
            .with_no_client_auth();

        let name = rustls::pki_types::ServerName::try_from("pq.test").expect("name");
        let mut client =
            rustls::ClientConnection::new(Arc::new(client_cfg), name).expect("client");
        let mut server = rustls::ServerConnection::new(Arc::new(server_cfg)).expect("server");

        for _ in 0..16 {
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).expect("client write");
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).expect("server read");
            }
            server.process_new_packets().expect("server process");
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write");
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).expect("client read");
            }
            client.process_new_packets().expect("client process");
        }
        assert!(!client.is_handshaking(), "handshake did not complete");

        let group = client
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .expect("a key-exchange group was negotiated");
        assert_eq!(group, PQ_GROUP, "expected the hybrid group to be negotiated");
    }

    #[test]
    fn the_default_provider_is_classical_and_the_opt_in_is_reported() {
        // This test asserts the *reporting* contract without touching env vars
        // (which are process-global and racy under a parallel test runner): a
        // ring provider must not claim a PQ group, and an aws-lc-rs provider
        // must offer ML-KEM.
        let ring = rustls::crypto::ring::default_provider();
        let ring_groups: Vec<String> = ring
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        assert!(
            !ring_groups.iter().any(|g| g.contains("MLKEM")),
            "ring unexpectedly offers a PQ group: {ring_groups:?}"
        );

        let aws = rustls::crypto::aws_lc_rs::default_provider();
        let aws_groups: Vec<String> = aws
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        assert!(
            aws_groups.iter().any(|g| g.contains("MLKEM")),
            "aws-lc-rs must offer X25519MLKEM768, got {aws_groups:?}"
        );
        assert!(
            aws_groups.iter().any(|g| g == PQ_GROUP),
            "the group must carry the IANA name {PQ_GROUP}, got {aws_groups:?}"
        );
    }
}
