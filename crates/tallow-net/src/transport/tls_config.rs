//! TLS configuration helpers for QUIC and TCP+TLS transports
//!
//! Generates self-signed certificates via rcgen for relay connections.
//! Tallow's relay is untrusted — the TLS layer is for transport encryption,
//! not identity verification (that's handled by the E2E crypto layer).
//!
//! Client-side server-certificate verification is gated by the
//! `dangerous_skip_verify` feature (explicit opt-in; NOT a default since the
//! fix-wave flip, 2026-09-28): enabled → self-signed relay/dev certs are
//! accepted via SkipServerVerification; disabled (default) → clients require
//! CA-validated certificates (webpki roots).
//!
//! ECH (RFC 9849, U-105): client-side ECH is supported by rustls 0.23 with
//! the aws_lc_rs provider (already used here) and is unconditional — no
//! cargo feature. [`super::ech`] provides the policy surface, ECHConfigList
//! supply (DoH or configured) and the no-ECH metadata-leak warning. Enabling
//! ECH forces TLS 1.3 only. rustls 0.23 has no server-side ECH.

use crate::{NetworkError, Result};
use std::sync::Arc;

/// Generated TLS certificate and key pair
pub struct TlsIdentity {
    /// DER-encoded leaf certificate
    pub cert_der: rustls::pki_types::CertificateDer<'static>,
    /// Additional DER-encoded certificates (intermediates), leaf-first order
    /// preserved as loaded. Empty for self-signed identities.
    pub extra_certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    /// DER-encoded private key
    pub key_der: rustls::pki_types::PrivatePkcs8KeyDer<'static>,
}

impl TlsIdentity {
    /// Full certificate chain: leaf first, then any intermediates.
    pub fn chain(&self) -> Vec<rustls::pki_types::CertificateDer<'static>> {
        let mut chain = Vec::with_capacity(1 + self.extra_certs.len());
        chain.push(self.cert_der.clone());
        chain.extend(self.extra_certs.iter().cloned());
        chain
    }
}

/// Generate a self-signed TLS certificate for localhost
///
/// Used for QUIC and TCP+TLS connections. The relay is untrusted,
/// so we don't need CA-signed certs — transport-layer encryption
/// is complemented by E2E encryption at the crypto layer.
pub fn generate_self_signed() -> Result<TlsIdentity> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| NetworkError::TlsError(format!("cert generation failed: {}", e)))?;

    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    Ok(TlsIdentity {
        cert_der,
        extra_certs: Vec::new(),
        key_der,
    })
}

/// Build a quinn ServerConfig from a TLS identity
///
/// Configures a 5-minute idle timeout to keep connections alive while
/// peers wait for each other in relay rooms.
///
/// # Security — 0-RTT is disabled
///
/// The rustls server config is built here (not via quinn's
/// `ServerConfig::with_single_cert`) so that `max_early_data_size` stays **0**:
/// quinn's convenience constructor sets it to `u32::MAX`
/// (quinn-proto 0.11 `crypto/rustls.rs`, `QuicServerConfig::inner`), which makes
/// every session ticket 0-RTT-capable and lets the server accept replayable,
/// non-forward-secret early data without the application ever opting in.
/// With 0 here, tickets carry no early-data permission and a resuming client
/// cannot send 0-RTT at all (regression test:
/// `quinn_server_refuses_0rtt_resumption`).
///
/// **NEVER** set `max_early_data_size` to a non-zero value here.
#[cfg(feature = "quic")]
pub fn quinn_server_config(identity: &TlsIdentity) -> Result<quinn::ServerConfig> {
    let mut transport_config = quinn::TransportConfig::default();
    transport_config.max_idle_timeout(Some(
        std::time::Duration::from_secs(300)
            .try_into()
            .expect("300s fits in IdleTimeout"),
    ));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetworkError::TlsError(format!("TLS protocol versions: {}", e)))?
        .with_no_client_auth()
        .with_single_cert(identity.chain(), identity.key_der.clone_key().into())
        .map_err(|e| NetworkError::TlsError(format!("quinn server config failed: {}", e)))?;
    // Explicit, even though 0 is the rustls default: this is the whole point.
    tls.max_early_data_size = 0;
    let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| NetworkError::TlsError(format!("quinn server config failed: {}", e)))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));

    server_config.transport_config(Arc::new(transport_config));

    Ok(server_config)
}

/// Load a TLS identity from PEM files (certificate chain + private key).
///
/// The certificate file may contain the full chain (leaf first, then
/// intermediates — e.g. a Let's Encrypt `fullchain.pem`); every certificate is
/// kept. The private key must be PKCS#8 (`-----BEGIN PRIVATE KEY-----`).
pub fn load_pem_identity(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<TlsIdentity> {
    use rustls::pki_types::pem::PemObject;

    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(key_path).map_err(|e| {
        NetworkError::TlsError(format!(
            "private key load failed ({}): {}",
            key_path.display(),
            e
        ))
    })?;
    let key_der = match key {
        rustls::pki_types::PrivateKeyDer::Pkcs8(k) => k,
        _ => {
            return Err(NetworkError::TlsError(format!(
                "unsupported private key format in {} (PKCS#8 required; convert with \
                 `openssl pkcs8 -topk8 -nocrypt`)",
                key_path.display()
            )));
        }
    };

    let mut certs = rustls::pki_types::CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| {
            NetworkError::TlsError(format!(
                "certificate load failed ({}): {}",
                cert_path.display(),
                e
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| {
            NetworkError::TlsError(format!(
                "certificate parse failed ({}): {}",
                cert_path.display(),
                e
            ))
        })?;
    if certs.is_empty() {
        return Err(NetworkError::TlsError(format!(
            "no certificates found in {}",
            cert_path.display()
        )));
    }
    let cert_der = certs.remove(0);

    Ok(TlsIdentity {
        cert_der,
        extra_certs: certs,
        key_der,
    })
}

/// Pinned QUIC idle timeout for the relay client (auditable constant; U-102).
#[cfg(feature = "quic")]
pub const QUINN_CLIENT_MAX_IDLE_TIMEOUT_SECS: u64 = 300;

/// Pinned QUIC keep-alive interval for the relay client (auditable constant; U-102).
#[cfg(feature = "quic")]
pub const QUINN_CLIENT_KEEP_ALIVE_INTERVAL_SECS: u64 = 15;

/// Plain-data mirror of the auditable subset of `quinn::TransportConfig`
/// applied by [`quinn_client_config`] (ag03 R-2 / U-102).
#[cfg(feature = "quic")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicClientTransportParams {
    pub max_idle_timeout_secs: Option<u64>,
    pub keep_alive_interval_secs: Option<u64>,
}

/// Audit view of the QUIC transport parameters the client actually applies.
/// quinn 0.11.x exposes no public getters for these fields, so the values are
/// returned from the same constants the builder applies (single source).
#[cfg(feature = "quic")]
pub fn quinn_client_transport_params() -> QuicClientTransportParams {
    QuicClientTransportParams {
        max_idle_timeout_secs: Some(QUINN_CLIENT_MAX_IDLE_TIMEOUT_SECS),
        keep_alive_interval_secs: Some(QUINN_CLIENT_KEEP_ALIVE_INTERVAL_SECS),
    }
}

/// Build a quinn ClientConfig that accepts any server certificate
///
/// Safe for Tallow because the relay is untrusted anyway — we rely on
/// E2E encryption, not TLS, for confidentiality. TLS provides transport
/// encryption against passive observers only.
///
/// Configures a 5-minute idle timeout and 15-second keep-alive interval
/// so connections survive while waiting for peers.
///
/// Verification behavior is gated by `dangerous_skip_verify` (see module doc):
/// disabled → webpki-root CA verification instead of SkipServerVerification.
#[cfg(feature = "quic")]
pub fn quinn_client_config() -> Result<quinn::ClientConfig> {
    quinn_client_config_from_rustls(client_config(&[])?)
}

/// Build a quinn ClientConfig with pinned-SPKI verification (same D3 semantics
/// as [`client_config_pinned`]; QUIC transport).
#[cfg(feature = "quic")]
pub fn quinn_client_config_pinned(spki_sha256: [u8; 32]) -> Result<quinn::ClientConfig> {
    quinn_client_config_from_rustls(client_config_pinned(&[], spki_sha256)?)
}

/// Operator-facing env var carrying the relay's SPKI pin as 64 hex chars.
///
/// A `sha256:` prefix and `:` separators are accepted so a pin printed by
/// `spki_pin_probe --hash-cert` can be pasted verbatim.
pub const RELAY_SPKI_PIN_ENV: &str = "TALLOW_RELAY_SPKI_PIN";

/// Parse a SHA-256 SPKI pin: exactly 32 bytes of hex.
pub fn parse_spki_pin(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let compact: String = without_prefix
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    let bytes = hex::decode(&compact)
        .map_err(|e| NetworkError::TlsError(format!("SPKI pin is not hex: {e}")))?;
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        NetworkError::TlsError(format!(
            "SPKI pin must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ))
    })
}

/// The SPKI pin configured for this process, if any.
///
/// `None` means unset or blank — the caller keeps CA validation. A pin that is
/// set but malformed is an `Err`: callers must fail closed rather than quietly
/// falling back to unpinned validation.
pub fn configured_spki_pin() -> Result<Option<[u8; 32]>> {
    match std::env::var(RELAY_SPKI_PIN_ENV) {
        Ok(value) if !value.trim().is_empty() => parse_spki_pin(&value).map(Some),
        Ok(_) => Ok(None),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(NetworkError::TlsError(format!(
            "{RELAY_SPKI_PIN_ENV}: {e}"
        ))),
    }
}

/// Shared quinn wrapper: transport parameters + rustls crypto config.
#[cfg(feature = "quic")]
fn quinn_client_config_from_rustls(crypto: rustls::ClientConfig) -> Result<quinn::ClientConfig> {
    let mut transport_config = quinn::TransportConfig::default();
    transport_config.max_idle_timeout(Some(
        std::time::Duration::from_secs(QUINN_CLIENT_MAX_IDLE_TIMEOUT_SECS)
            .try_into()
            .expect("300s fits in IdleTimeout"),
    ));
    transport_config.keep_alive_interval(Some(std::time::Duration::from_secs(
        QUINN_CLIENT_KEEP_ALIVE_INTERVAL_SECS,
    )));

    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|e| NetworkError::TlsError(format!("quinn client config failed: {}", e)))?,
    ));

    client_config.transport_config(Arc::new(transport_config));

    Ok(client_config)
}

/// Build a rustls ServerConfig from a TLS identity (for TCP+TLS)
pub fn rustls_server_config(identity: &TlsIdentity) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NetworkError::TlsError(format!("TLS protocol versions: {}", e)))?
        .with_no_client_auth()
        .with_single_cert(identity.chain(), identity.key_der.clone_key().into())
        .map_err(|e| NetworkError::TlsError(format!("rustls server config failed: {}", e)))?;

    Ok(Arc::new(config))
}

/// Build a rustls ClientConfig that accepts any server certificate (for TCP+TLS)
///
/// Verification behavior is gated by `dangerous_skip_verify`: disabled →
/// webpki-root CA verification instead of SkipServerVerification.
pub fn rustls_client_config() -> Result<Arc<rustls::ClientConfig>> {
    Ok(Arc::new(client_config(&[])?))
}

/// Build a rustls ClientConfig that verifies the server against a pinned SPKI
/// (`sha256` of the SubjectPublicKeyInfo DER) for the TCP+TLS transport. No
/// chain or name checks — the pin is the trust root. See
/// [`client_config_pinned`].
pub fn rustls_client_config_pinned(spki_sha256: [u8; 32]) -> Result<Arc<rustls::ClientConfig>> {
    Ok(Arc::new(client_config_pinned(&[], spki_sha256)?))
}

/// Build the client-side rustls config shared by the QUIC (quinn) and TCP+TLS clients.
///
/// This is the single place that defines Tallow's client TLS cohort: the
/// `aws_lc_rs` provider's cipher suites / key-exchange groups / signature
/// algorithms / extensions exactly as rustls builds them. The pinned, versioned
/// snapshot of that cohort lives in [`super::tls_cohort`] (`JA4_COHORT_V1`,
/// T-126 evidence) — change cohort-affecting settings ONLY together with that
/// snapshot, and re-pin it deliberately.
///
/// PQ-first ordering: the `prefer-post-quantum` rustls feature (Cargo.toml)
/// places X25519MLKEM768 first in `DEFAULT_KX_GROUPS` — this is itself a
/// cohort-affecting setting; keep it pinned together with
/// [`super::tls_cohort`]. (The SendTallow product reaches the same preference
/// with a custom CryptoProvider; the feature-based approach avoids a second
/// provider here.)
///
/// `alpn` is applied verbatim after the base config is built; pass `&[]` to
/// offer no ALPN (the pre-T-126 behavior for both clients).
pub fn client_config(alpn: &[&[u8]]) -> Result<rustls::ClientConfig> {
    client_config_with_ech(alpn, None)
}

/// Build a rustls ClientConfig with an optional ECH mode (RFC 9849).
///
/// ECH is client-side-only in rustls 0.23 (no server API) and requires the
/// `aws_lc_rs` HPKE provider — already used here. Passing `Some(mode)` routes
/// the builder through `ConfigBuilder::with_ech`, which implicitly narrows
/// the config to TLS 1.3 only (an ECH requirement).
pub fn client_config_with_ech(
    alpn: &[&[u8]],
    ech: Option<rustls::client::EchMode>,
) -> Result<rustls::ClientConfig> {
    client_config_inner(alpn, ech, None)
}

/// Build a rustls ClientConfig in the **pinned-SPKI** mode (D3 of the pin +
/// registry-verify arc): the server is accepted iff the sha256 of its
/// end-entity SubjectPublicKeyInfo DER equals `spki_sha256` (compute pins with
/// [`super::spki_pin::spki_sha256`]; record them in `tallow-registry::pins`).
/// Any mismatch or parse failure aborts the handshake. Chain/name checks are
/// bypassed by design (the pin *is* the trust root — self-signed peers are the
/// case this exists for); the handshake signature is still fully verified
/// against the presented certificate.
///
/// Takes precedence over `dangerous_skip_verify` when both could apply: an
/// explicit pin is a stronger statement than "accept anything".
pub fn client_config_pinned(alpn: &[&[u8]], spki_sha256: [u8; 32]) -> Result<rustls::ClientConfig> {
    client_config_inner(alpn, None, Some(spki_sha256))
}

/// Shared client-config builder: `pin = Some(..)` selects pinned-SPKI
/// verification; `None` keeps the existing behavior (skip-verify under the
/// gated feature, webpki roots otherwise).
fn client_config_inner(
    alpn: &[&[u8]],
    ech: Option<rustls::client::EchMode>,
    pin: Option<[u8; 32]>,
) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider);

    let stage = match ech {
        Some(mode) => builder
            .with_ech(mode)
            .map_err(|e| NetworkError::TlsError(format!("TLS ECH config: {}", e)))?,
        None => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| NetworkError::TlsError(format!("TLS protocol versions: {}", e)))?,
    };

    let mut config = if let Some(pin) = pin {
        stage
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(super::spki_pin::PinnedSpkiVerifier::new(
                pin,
            )))
            .with_no_client_auth()
    } else {
        #[cfg(feature = "dangerous_skip_verify")]
        let config = stage
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();

        #[cfg(not(feature = "dangerous_skip_verify"))]
        let config = {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            stage.with_root_certificates(roots).with_no_client_auth()
        };

        config
    };

    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    }

    Ok(config)
}

/// Build a client config for a specific server name under an ECH policy,
/// emitting the no-ECH metadata-leak warning when ECH ends up inactive.
///
/// Only the synchronous policy variants resolve here; for [`super::ech::EchPolicy::Doh`]
/// callers must fetch first (`ech::fetch_ech_config_list_doh(..).await` +
/// `ech::mode_from_config_list(..)`, or `ech::resolve_ech_mode(..).await`)
/// and then call [`client_config_with_ech`].
pub fn client_config_for_host(
    server_name: &str,
    alpn: &[&[u8]],
    policy: &super::ech::EchPolicy,
) -> Result<rustls::ClientConfig> {
    let mode = super::ech::static_mode(policy)?;
    super::ech::warn_if_ech_absent(server_name, mode.is_some());
    client_config_with_ech(alpn, mode)
}

/// Certificate verifier that accepts any certificate
///
/// # Security rationale
///
/// This is an intentional design decision, NOT a vulnerability:
/// - The relay is **fully untrusted** by design (see threat model)
/// - E2E encryption (ML-KEM + X25519 + AES-256-GCM) handles confidentiality
/// - E2E authentication (PAKE + safety numbers) handles identity verification
/// - TLS provides defense-in-depth against passive observers only
/// - The relay uses self-signed certificates (no CA infrastructure)
/// - Even if an attacker MITMs the TLS layer, they only see E2E ciphertext
///
/// Only compiled when the `dangerous_skip_verify` feature is enabled (T-113);
/// without the feature, hardened builds use CA-validated certs instead.
#[cfg(feature = "dangerous_skip_verify")]
#[derive(Debug)]
struct SkipServerVerification;

#[cfg(feature = "dangerous_skip_verify")]
impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_pem_identity_roundtrip() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("tls-id-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

        let id = load_pem_identity(&cert_path, &key_path).unwrap();
        assert_eq!(id.cert_der.as_ref(), cert.cert.der().as_ref());
        assert!(id.extra_certs.is_empty());
        assert_eq!(id.chain().len(), 1);
        assert!(!id.key_der.secret_pkcs8_der().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_load_pem_identity_missing_file() {
        let missing = std::path::Path::new("/nonexistent/cert.pem");
        let err = load_pem_identity(missing, missing)
            .err()
            .expect("expected missing-file error");
        let msg = format!("{}", err);
        assert!(msg.contains("private key load failed"), "{}", msg);
    }

    #[test]
    fn test_generate_self_signed() {
        let identity = generate_self_signed().unwrap();
        assert!(!identity.cert_der.is_empty());
    }

    #[cfg(feature = "quic")]
    #[test]
    fn test_quinn_server_config() {
        let identity = generate_self_signed().unwrap();
        let config = quinn_server_config(&identity);
        assert!(config.is_ok());
    }

    /// Two connections to `server_config` from one resuming, 0-RTT-willing
    /// client. Returns whether the second connection could start in 0-RTT.
    #[cfg(feature = "quic")]
    async fn second_connection_offers_0rtt(server_config: quinn::ServerConfig, pin: [u8; 32]) -> bool {
        let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        // Hold the connection open until the client closes it
                        // so the NewSessionTicket is delivered.
                        let _ = conn.closed().await;
                    }
                });
            }
        });

        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            crate::transport::spki_pin::PinnedSpkiVerifier::new(pin),
        ))
        .with_no_client_auth();
        tls.enable_early_data = true; // shared resumption store across both dials
        let client_cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(client_cfg);

        // First dial: full handshake, wait for the ticket to arrive.
        let c1 = client.connect(server_addr, "localhost").unwrap().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        c1.close(0u32.into(), b"");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Second dial: can it start in 0-RTT?
        let connecting = client.connect(server_addr, "localhost").unwrap();
        let offered = match connecting.into_0rtt() {
            Ok((conn, _accepted)) => {
                conn.close(0u32.into(), b"");
                true
            }
            Err(connecting) => {
                if let Ok(conn) = connecting.await {
                    conn.close(0u32.into(), b"");
                }
                false
            }
        };
        client.close(0u32.into(), b"");
        srv.abort();
        offered
    }

    /// Regression (round-2 audit R2-4): the relay QUIC server must not issue
    /// 0-RTT-capable tickets. The control case proves the harness can see
    /// 0-RTT: quinn's `with_single_cert` (the previous construction) does.
    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn quinn_server_refuses_0rtt_resumption() {
        let identity = generate_self_signed().unwrap();
        let pin = crate::transport::spki_pin::spki_sha256(&identity.cert_der).unwrap();

        let ours = quinn_server_config(&identity).unwrap();
        assert!(
            !second_connection_offers_0rtt(ours, pin).await,
            "quinn_server_config must not allow 0-RTT resumption"
        );

        let quinn_default = quinn::ServerConfig::with_single_cert(
            identity.chain(),
            identity.key_der.clone_key().into(),
        )
        .unwrap();
        assert!(
            second_connection_offers_0rtt(quinn_default, pin).await,
            "control: quinn's with_single_cert enables 0-RTT (harness sanity)"
        );
    }

    #[cfg(feature = "quic")]
    #[test]
    fn test_quinn_client_config() {
        let config = quinn_client_config();
        assert!(config.is_ok());
    }

    #[test]
    fn test_client_config_with_ech_grease() {
        let config = client_config_with_ech(&[], Some(crate::transport::ech::grease_mode()));
        assert!(config.is_ok());
    }

    #[test]
    fn test_client_config_with_ech_configured() {
        let mode = crate::transport::ech::mode_from_config_list(
            &crate::transport::ech::test_vectors::ech_config_list(),
        )
        .unwrap();
        assert!(client_config_with_ech(&[b"h2"], Some(mode)).is_ok());
    }

    #[test]
    fn test_client_config_default_remains_ech_free() {
        // Plain path unchanged: no ECH, same builder entry point.
        assert!(client_config(&[]).is_ok());
    }

    #[test]
    fn test_client_config_for_host_localhost() {
        // localhost: no metadata-leak warning, config still builds.
        let config = client_config_for_host(
            "localhost",
            &[],
            &crate::transport::ech::EchPolicy::default(),
        );
        assert!(config.is_ok());
    }

    #[test]
    fn test_client_config_for_host_public_name() {
        // Public name with ECH Off still builds (warning emitted inside).
        let config = client_config_for_host(
            "relay.example.com",
            &[],
            &crate::transport::ech::EchPolicy::default(),
        );
        assert!(config.is_ok());
    }

    #[test]
    fn test_client_config_for_host_invalid_configured_list_errors() {
        let policy = crate::transport::ech::EchPolicy::Configured {
            config_list: vec![9, 9, 9],
        };
        assert!(client_config_for_host("relay.example.com", &[], &policy).is_err());
    }

    #[test]
    fn parse_spki_pin_accepts_plain_prefixed_upper_and_colon_forms() {
        let pin_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let expected: [u8; 32] = hex::decode(pin_hex).unwrap().try_into().unwrap();
        assert_eq!(parse_spki_pin(pin_hex).unwrap(), expected);
        assert_eq!(
            parse_spki_pin(&format!("sha256:{pin_hex}")).unwrap(),
            expected
        );
        assert_eq!(parse_spki_pin(&pin_hex.to_uppercase()).unwrap(), expected);
        let coloned = pin_hex
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_spki_pin(&coloned).unwrap(), expected);
    }

    #[test]
    fn parse_spki_pin_rejects_wrong_length_and_non_hex() {
        assert!(parse_spki_pin("").is_err());
        assert!(parse_spki_pin("0011").is_err());
        assert!(parse_spki_pin(&"zz".repeat(32)).is_err());
        // 31 bytes of valid hex is still a refusal: a pin is all or nothing.
        assert!(parse_spki_pin(&"11".repeat(31)).is_err());
    }

    #[test]
    fn configured_spki_pin_reads_the_env_and_fails_closed() {
        std::env::remove_var(RELAY_SPKI_PIN_ENV);
        assert_eq!(configured_spki_pin().unwrap(), None);

        std::env::set_var(RELAY_SPKI_PIN_ENV, "   ");
        assert_eq!(configured_spki_pin().unwrap(), None);

        std::env::set_var(
            RELAY_SPKI_PIN_ENV,
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        );
        assert!(configured_spki_pin().unwrap().is_some());

        std::env::set_var(RELAY_SPKI_PIN_ENV, "not-a-pin");
        assert!(
            configured_spki_pin().is_err(),
            "a malformed pin must be an error, never a silent fallback to unpinned"
        );
        std::env::remove_var(RELAY_SPKI_PIN_ENV);
    }
}
