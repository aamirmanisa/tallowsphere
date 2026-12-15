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
//! * `TALLOW_TLS_CLASSICAL=1` (runtime, any build): aws-lc-rs with the ML-KEM
//!   groups removed. For a peer or middlebox that breaks on large ClientHellos.
//! * `--features tls-ring` (build time): compiles Tallow's ring code paths
//!   back in, and the process provider defaults to **ring**, classical only,
//!   which is the pre-1.8 behaviour. In that build `TALLOW_TLS_PQ=1` still selects
//!   aws-lc-rs + PQ, exactly as it used to.
//!
//! Whichever runs, [`info`] reports what is *actually* in force, read back
//! from rustls after the install attempt, so a caller can log or assert it
//! instead of assuming.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

/// The IANA name of the hybrid group (TLS codepoint 0x11EC).
pub const PQ_GROUP: &str = "X25519MLKEM768";

/// Whether this build compiled Tallow's ring code paths (`--features tls-ring`).
pub const RING_COMPILED: bool = cfg!(feature = "tls-ring");

#[derive(Clone, Debug)]
pub struct ProviderInfo {
    /// Which provider is installed: `aws-lc-rs`, `aws-lc-rs (classical)`, `ring`,
    /// or `pre-installed` (see [`ProviderInfo::installed_by_tallow`]).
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
    /// ring, classical only. Only reachable in a `tls-ring` build.
    Ring,
}

impl Choice {
    pub fn name(self) -> &'static str {
        match self {
            Choice::PqHybrid => "aws-lc-rs",
            Choice::ClassicalAwsLc => "aws-lc-rs (classical)",
            Choice::Ring => "ring",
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
/// * `classical` (`TALLOW_TLS_CLASSICAL`) always wins;
/// * a `tls-ring` build defaults to ring unless `pq_env` (`TALLOW_TLS_PQ`) is set;
/// * otherwise: the PQ hybrid.
pub fn choose(ring_compiled: bool, classical: bool, pq_env: bool) -> Choice {
    if classical {
        if ring_compiled { Choice::Ring } else { Choice::ClassicalAwsLc }
    } else if ring_compiled && !pq_env {
        Choice::Ring
    } else {
        Choice::PqHybrid
    }
}

/// The choice for this build and environment. Read once by [`install`].
pub fn selected() -> Choice {
    choose(
        RING_COMPILED,
        env_truthy("TALLOW_TLS_CLASSICAL"),
        env_truthy("TALLOW_TLS_PQ"),
    )
}

/// Is the PQ hybrid what this process will use? `true` by default; `false`
/// with `TALLOW_TLS_CLASSICAL=1`, or in a `tls-ring` build without
/// `TALLOW_TLS_PQ=1`.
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

/// aws-lc-rs with every ML-KEM group removed (the `TALLOW_TLS_CLASSICAL` opt-out).
pub fn classical_aws_lc_provider() -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups.retain(|g| !is_pq(g));
    p
}

/// The classical provider for this build: ring when compiled in, otherwise
/// aws-lc-rs without ML-KEM.
pub fn classical_provider() -> CryptoProvider {
    #[cfg(feature = "tls-ring")]
    {
        rustls::crypto::ring::default_provider()
    }
    #[cfg(not(feature = "tls-ring"))]
    {
        classical_aws_lc_provider()
    }
}

/// The provider for a given choice.
pub fn provider_for(choice: Choice) -> CryptoProvider {
    match choice {
        Choice::PqHybrid => pq_provider(),
        Choice::ClassicalAwsLc => classical_aws_lc_provider(),
        Choice::Ring => classical_provider(),
    }
}

/// Provider for the measurement probes in `stdlib/topology.rs` (JA4, TLS
/// posture). They pin it on their own `ClientConfig` (so a second provider in
/// the graph can't make the default ambiguous), and it follows the same rule as
/// the process default: by default the post-quantum hybrid, offering
/// `X25519MLKEM768` first with an `X25519` key share beside it, as Chrome has
/// since 131. `TALLOW_TLS_CLASSICAL=1` (or a `tls-ring` build without
/// `TALLOW_TLS_PQ`) makes the probes classical again.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Run one in-memory TLS 1.3 handshake and return the negotiated group.
    fn handshake(client: CryptoProvider, server: CryptoProvider) -> String {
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
        client
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .expect("a key-exchange group was negotiated")
    }

    #[test]
    fn the_default_choice_is_the_pq_hybrid() {
        // Default build, no env: PQ.
        assert_eq!(choose(false, false, false), Choice::PqHybrid);
        assert_eq!(choose(false, false, true), Choice::PqHybrid);
        // Runtime opt-out without ring compiled: aws-lc-rs, classical.
        assert_eq!(choose(false, true, false), Choice::ClassicalAwsLc);
        assert_eq!(choose(false, true, true), Choice::ClassicalAwsLc);
        // The tls-ring build keeps the old contract: ring unless TALLOW_TLS_PQ.
        assert_eq!(choose(true, false, false), Choice::Ring);
        assert_eq!(choose(true, false, true), Choice::PqHybrid);
        assert_eq!(choose(true, true, true), Choice::Ring);
        // And this build, as compiled, agrees with the rule.
        if !RING_COMPILED {
            assert_eq!(choose(RING_COMPILED, false, false), Choice::PqHybrid);
        }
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
        let client = provider_for(choose(false, false, false));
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

    /// ring has no ML-KEM; only built in the tls-ring opt-out.
    #[cfg(feature = "tls-ring")]
    #[test]
    fn ring_is_classical_and_is_the_tls_ring_default() {
        let ring = rustls::crypto::ring::default_provider();
        assert!(!group_names(&ring).iter().any(|g| g.contains("MLKEM")));
        assert_eq!(choose(RING_COMPILED, false, false), Choice::Ring);
    }
}
