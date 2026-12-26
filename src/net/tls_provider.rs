//! TLS crypto-provider selection, including the post-quantum hybrid group.
//!
//! # Why this exists
//!
//! Every TLS entry point used to install `rustls::crypto::ring` locally and
//! independently (`net.rs`, `transfer_net.rs`, `relay.rs`). Ring does not implement
//! ML-KEM, so no connection in this tree could negotiate a post-quantum hybrid
//! group, and a passive recorder could keep the handshake and open it later
//! with a quantum computer ("harvest now, decrypt later"). This module is now
//! the single place a provider is chosen.
//!
//! # Post-quantum by default
//!
//! The default build runs rustls on **aws-lc-rs** and puts the hybrid group
//! `X25519MLKEM768` (IANA 0x11EC) **first** in the key-exchange preference
//! list. Classical groups stay enabled after it, so a peer without ML-KEM still
//! connects (it answers with a HelloRetryRequest or picks X25519).
//!
//! The old reason for keeping this opt-in was fingerprinting: the ML-KEM key
//! share adds ~1.2 KB to the ClientHello. That argument has flipped. Chrome has
//! sent `X25519MLKEM768` by default since Chrome 131 (Nov 2024), so today a
//! classical-only ClientHello is the less browser-like one. rustls itself is
//! deprecating the ring provider (0.23.48+).
//!
//! # Opting out
//!
//! * `TALLOW_TLS_CLASSICAL=1` (runtime): aws-lc-rs with the ML-KEM groups
//!   removed. For a peer or middlebox that breaks on large ClientHellos.
//!
//! # No ring
//!
//! ring is not in the dependency tree (`cargo tree -i ring` finds nothing).
//! reqwest and ureq are built with their `*-no-provider` features, so they
//! use the process default provider instead of falling back to ring. That
//! makes an installed provider a precondition, which this module guarantees:
//! `main` calls [`install`], every reqwest client is built after
//! [`ensure_installed`], and every ureq agent carries the provider explicitly
//! ([`ureq_tls_config`]). Library embedders that build their own reqwest
//! clients should call [`install`] once at start-up. The old `tls-ring`
//! build feature is gone; `TALLOW_TLS_CLASSICAL=1` is the classical opt-out.
//!
//! Whichever runs, [`info`] reports what is *actually* in force, read back
//! from rustls after the install attempt, so a caller can log or assert it
//! instead of assuming.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// The IANA name of the hybrid group (TLS codepoint 0x11EC).
pub const PQ_GROUP: &str = "X25519MLKEM768";

#[derive(Clone, Debug)]
pub struct ProviderInfo {
    /// Which provider is installed: `aws-lc-rs`, `aws-lc-rs (classical)`, or `pre-installed` (see [`ProviderInfo::installed_by_tallow`]).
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

/// What [`install`] will select, given the build and the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// aws-lc-rs, `X25519MLKEM768` preferred, classical fallback. The default.
    PqHybrid,
    /// aws-lc-rs with the ML-KEM groups removed (`TALLOW_TLS_CLASSICAL=1`).
    ClassicalAwsLc,
}

impl Choice {
    pub fn name(self) -> &'static str {
        match self {
            Choice::PqHybrid => "aws-lc-rs",
            Choice::ClassicalAwsLc => "aws-lc-rs (classical)",
        }
    }
}

fn env_truthy(key: &str) -> bool {
    match std::env::var(key) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => false,
    }
}

/// The selection rule, kept pure so it is testable without touching the
/// (process-global, test-racy) environment.
///
/// `classical` (`TALLOW_TLS_CLASSICAL`) selects aws-lc-rs without ML-KEM;
/// otherwise the PQ hybrid. (`TALLOW_TLS_PQ` is accepted and ignored: PQ is
/// already the default.)
pub fn choose(classical: bool) -> Choice {
    if classical { Choice::ClassicalAwsLc } else { Choice::PqHybrid }
}

/// The choice for this environment. Read once by [`install`].
pub fn selected() -> Choice {
    choose(env_truthy("TALLOW_TLS_CLASSICAL"))
}

/// Is the PQ hybrid what this process will use? `true` by default; `false`
/// with `TALLOW_TLS_CLASSICAL=1`.
pub fn pq_requested() -> bool {
    selected() == Choice::PqHybrid
}

fn is_pq(g: &&'static dyn rustls::crypto::SupportedKxGroup) -> bool {
    format!("{:?}", g.name()).contains("MLKEM")
}

/// aws-lc-rs with `X25519MLKEM768` first in the preference list.
///
/// rustls' `prefer-post-quantum` feature already orders it first, but feature
/// unification across the dependency graph decides whether that feature is on,
/// so the order is enforced here rather than inherited.
pub fn pq_provider() -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups
        .retain(|g| g.name() != rustls::NamedGroup::X25519MLKEM768);
    p.kx_groups
        .insert(0, rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
    p
}

/// Opt-in key exchange for TLS 1.3 endpoints with upgraded peers.
/// Pair with TLS13-only protocol versions. This does not change the
/// certificate signature algorithm or the process-wide default.
pub fn hybrid_only_provider() -> CryptoProvider {
    let mut provider = pq_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

/// aws-lc-rs with every ML-KEM group removed (the `TALLOW_TLS_CLASSICAL` opt-out).
pub fn classical_aws_lc_provider() -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups.retain(|g| !is_pq(g));
    p
}

/// The classical provider: aws-lc-rs without ML-KEM (ring is no longer built).
pub fn classical_provider() -> CryptoProvider {
    classical_aws_lc_provider()
}

/// The provider for a given choice.
pub fn provider_for(choice: Choice) -> CryptoProvider {
    match choice {
        Choice::PqHybrid => pq_provider(),
        Choice::ClassicalAwsLc => classical_aws_lc_provider(),
    }
}

/// Provider for the measurement probes in `stdlib/topology.rs` (JA4, TLS
/// posture). They pin it on their own `ClientConfig` (so a second provider in
/// the graph can't make the default ambiguous), and it follows the same rule as
/// the process default: by default the post-quantum hybrid, offering
/// `X25519MLKEM768` first with an `X25519` key share beside it, as Chrome has
/// since 131. `TALLOW_TLS_CLASSICAL=1` makes the probes classical again.
pub fn probe_provider() -> Arc<CryptoProvider> {
    Arc::new(provider_for(selected()))
}

fn group_names(provider: &CryptoProvider) -> Vec<String> {
    provider
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect()
}

/// Build the report for the provider that is actually in force.
///
/// `requested` is the provider we tried to install; `ours` says whether that
/// install won. When it lost, the report is taken from `active` (the
/// process default rustls will really use), so a caller asserting
/// `pq_offered` cannot be told "yes" while a classical provider is live.
fn report(requested: &'static str, ours: bool, active: &CryptoProvider) -> ProviderInfo {
    let groups = group_names(active);
    ProviderInfo {
        provider: if ours { requested } else { "pre-installed" },
        pq_offered: groups.iter().any(|g| g.contains("MLKEM")),
        groups,
        installed_by_tallow: ours,
    }
}

static INSTALLED: OnceLock<ProviderInfo> = OnceLock::new();

/// Install the process-wide provider (idempotent) and report what is in force.
///
/// Calling this twice is safe: the first call wins and every caller sees the
/// same [`ProviderInfo`]. `main` calls it before any command runs, so every
/// rustls consumer in the process (reqwest, ureq, tungstenite, quinn, the
/// transfer and relay paths) picks this provider up via
/// `CryptoProvider::get_default()`. Library embedders should call it once at
/// start-up for the same effect.
///
/// If another provider is already installed, the report describes the
/// provider rustls actually uses, which is the only thing worth telling a
/// caller.
pub fn install() -> &'static ProviderInfo {
    INSTALLED.get_or_init(|| {
        let choice = selected();
        let provider = provider_for(choice);
        // `install_default` returns Err if a provider is already installed by
        // an earlier direct `install_default` elsewhere in the process, a
        // dependency, or an embedding host. Report what rustls will actually
        // use, not what was requested.
        let ours = provider.clone().install_default().is_ok();
        match CryptoProvider::get_default() {
            Some(active) => report(choice.name(), ours, active),
            None => report(choice.name(), ours, &provider),
        }
    })
}

/// The provider report, installing on first use.
pub fn info() -> &'static ProviderInfo {
    install()
}

/// Make sure a process default provider exists before building a reqwest
/// client. reqwest is compiled without its ring fallback, so without a default
/// it panics ("No provider set"). Cheap after the first call.
pub fn ensure_installed() {
    let _ = install();
}

/// The provider in force (installing ours first if nothing is), as an `Arc`.
pub fn active_provider() -> Arc<CryptoProvider> {
    ensure_installed();
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(provider_for(selected())))
}

/// A ureq TLS config builder that carries the active provider explicitly, so
/// a ureq agent never depends on a process default (ureq is compiled without
/// its ring fallback and would panic at the first HTTPS request).
pub fn ureq_tls_builder() -> ureq::tls::TlsConfigBuilder {
    ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(active_provider())
}

/// [`ureq_tls_builder`] with ureq's defaults otherwise.
pub fn ureq_tls_config() -> ureq::tls::TlsConfig {
    ureq_tls_builder().build()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run one in-memory TLS 1.3 handshake and return the negotiated group.
    fn handshake(client: CryptoProvider, server: CryptoProvider) -> String {
        try_handshake(client, server).expect("TLS handshake")
    }

    fn try_handshake(
        client: CryptoProvider,
        server: CryptoProvider,
    ) -> Result<String, rustls::Error> {
        let ck = rcgen::generate_simple_self_signed(vec!["pq.test".to_string()])
            .expect("self-signed cert");
        let cert_der = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der())
            .expect("key der");

        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(server))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls13")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server cert");
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).expect("root");
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(client))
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
            server.process_new_packets()?;
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write");
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).expect("client read");
            }
            client.process_new_packets()?;
        }
        assert!(!client.is_handshaking(), "handshake did not complete");
        assert!(!server.is_handshaking());
        let group = client.negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .expect("a key-exchange group was negotiated");
        assert_eq!(group, format!("{:?}", server.negotiated_key_exchange_group().unwrap().name()));
        Ok(group)
    }

    #[test]
    fn hybrid_only_requires_a_shared_hybrid_in_both_roles() {
        assert_eq!(handshake(hybrid_only_provider(), pq_provider()), PQ_GROUP);
        assert_eq!(handshake(pq_provider(), hybrid_only_provider()), PQ_GROUP);
        for (client, server) in [
            (hybrid_only_provider(), classical_aws_lc_provider()),
            (classical_aws_lc_provider(), hybrid_only_provider()),
        ] {
            let err = try_handshake(client, server).expect_err("no common group");
            assert!(matches!(err, rustls::Error::PeerIncompatible(_)), "{err:?}");
        }
    }

    #[test]
    fn the_default_choice_is_the_pq_hybrid() {
        assert_eq!(choose(false), Choice::PqHybrid);
        assert_eq!(choose(true), Choice::ClassicalAwsLc);
    }

    #[test]
    fn ureq_agents_carry_the_active_provider() {
        // The agent's TLS config names a provider, so ureq never reaches for
        // a process default (or a ring fallback, which is no longer built).
        let cfg = ureq_tls_config();
        let p = cfg.unversioned_rustls_crypto_provider().as_ref().expect("provider set");
        assert!(!p.kx_groups.is_empty());
        assert!(CryptoProvider::get_default().is_some(), "active_provider() installs a default");
    }

    #[test]
    fn the_pq_provider_prefers_the_hybrid_and_keeps_a_classical_fallback() {
        let groups = group_names(&pq_provider());
        assert_eq!(groups.first().map(String::as_str), Some(PQ_GROUP), "{groups:?}");
        assert_eq!(groups.iter().filter(|g| g.as_str() == PQ_GROUP).count(), 1);
        assert!(groups.iter().any(|g| g == "X25519"), "classical fallback missing: {groups:?}");

        let classical = group_names(&classical_aws_lc_provider());
        assert!(!classical.iter().any(|g| g.contains("MLKEM")), "{classical:?}");
        assert!(classical.iter().any(|g| g == "X25519"));
    }

    #[test]
    fn a_lost_install_reports_the_active_provider_not_the_requested_one() {
        // Simulates install() losing the race to a classical provider that
        // was installed first: asked for the PQ hybrid, a classical one is live.
        let r = report("aws-lc-rs", false, &classical_provider());
        assert_eq!(r.provider, "pre-installed");
        assert!(!r.installed_by_tallow);
        assert!(
            !r.pq_offered,
            "a live classical provider must never be reported as offering ML-KEM: {:?}",
            r.groups
        );

        let r = report("aws-lc-rs", true, &pq_provider());
        assert_eq!(r.provider, "aws-lc-rs");
        assert!(r.installed_by_tallow && r.pq_offered);
    }

    /// The provider install() selects by default, talking to a stock
    /// aws-lc-rs server, negotiates the hybrid. Asserts the group the two
    /// stacks agreed on, not merely that the provider lists it.
    #[test]
    fn the_default_provider_actually_negotiates_x25519mlkem768() {
        let client = provider_for(choose(false));
        let group = handshake(client, rustls::crypto::aws_lc_rs::default_provider());
        assert_eq!(group, PQ_GROUP, "expected the hybrid group to be negotiated");
    }

    /// A peer without ML-KEM still connects (classical fallback), and the
    /// classical opt-out never negotiates a PQ group.
    #[test]
    fn the_fallback_and_the_opt_out_negotiate_classical_groups() {
        let group = handshake(pq_provider(), classical_aws_lc_provider());
        assert!(!group.contains("MLKEM"), "server has no ML-KEM, got {group}");
        let group = handshake(classical_provider(), pq_provider());
        assert!(!group.contains("MLKEM"), "classical client negotiated {group}");
    }
}
