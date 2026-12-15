//! Conformance: the TLS stack can actually negotiate the post-quantum hybrid
//! group, and does not pretend to when it cannot.
//!
//! These run a real TLS 1.3 handshake over a loopback socket — no external
//! network, no mocks. The assertion is on `negotiated_key_exchange_group()`,
//! i.e. the group the two stacks agreed on, not on the list they advertise.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

struct Cert {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn self_signed() -> Cert {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate self-signed certificate");
    Cert {
        cert: ck.cert.der().clone(),
        key: PrivateKeyDer::try_from(ck.key_pair.serialize_der()).expect("private key"),
    }
}

/// Run one handshake and return the negotiated group name as rustls reports it.
///
/// `pq` picks Tallow's default provider (aws-lc-rs, X25519MLKEM768 first);
/// otherwise the build's classical provider (ring with `tls-ring`, else
/// aws-lc-rs without ML-KEM).
fn negotiated_group(pq: bool) -> String {
    let cert = self_signed();
    let provider: Arc<rustls::crypto::CryptoProvider> = if pq {
        Arc::new(tallow::net::tls_provider::pq_provider())
    } else {
        Arc::new(tallow::net::tls_provider::classical_provider())
    };

    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls1.3")
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.clone()], cert.key)
        .expect("server config");

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(cert.cert.clone())
        .expect("trust the self-signed certificate");
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("addr");

    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");
        let mut stream = rustls::StreamOwned::new(conn, sock);
        // Complete the handshake by writing a byte.
        let _ = stream.write_all(b"x");
        stream
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "<none>".to_string())
    });

    let sock = TcpStream::connect(addr).expect("connect");
    let conn = rustls::ClientConnection::new(
        Arc::new(client_config),
        ServerName::try_from("localhost").unwrap(),
    )
    .expect("client conn");
    let mut stream = rustls::StreamOwned::new(conn, sock);
    let mut buf = [0u8; 1];
    let _ = stream.read(&mut buf);
    // Drive the handshake to completion if the read did not.
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .expect("handshake io");
    }
    let group = stream
        .conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "<none>".to_string());

    let server_group = server.join().expect("server thread");
    assert_eq!(
        server_group, group,
        "both ends must report the same group (server={server_group}, client={group})"
    );
    group
}

#[test]
fn the_pq_provider_negotiates_x25519mlkem768() {
    let group = negotiated_group(true);
    assert!(
        group.contains("MLKEM"),
        "aws-lc-rs must negotiate a post-quantum hybrid group, got {group}"
    );
    assert_eq!(
        group, "X25519MLKEM768",
        "the standard codepoint name is what a peer will report"
    );
}

#[test]
fn the_classical_provider_does_not_claim_a_pq_group() {
    let group = negotiated_group(false);
    assert!(
        !group.contains("MLKEM"),
        "the classical opt-out must stay classical, got {group}"
    );
    assert!(
        group.contains("X25519") || group.contains("P256") || group.contains("P384"),
        "expected a named classical group, got {group}"
    );
}

/// The default build, end to end: `tls_provider::install()` (what `main`
/// runs first) makes the process default PQ, and the HTTP client Tallow uses
/// for `http.*` (reqwest, which builds on `CryptoProvider::get_default()`)
/// negotiates X25519MLKEM768 against a stock aws-lc-rs server over loopback.
#[test]
fn the_default_build_negotiates_x25519mlkem768_through_reqwest() {
    if std::env::var_os("TALLOW_TLS_CLASSICAL").is_some() {
        eprintln!("TALLOW_TLS_CLASSICAL is set; the default-build assertion does not apply");
        return;
    }
    if tallow::net::tls_provider::RING_COMPILED
        && std::env::var_os("TALLOW_TLS_PQ").is_none()
    {
        eprintln!("tls-ring build without TALLOW_TLS_PQ: ring is the default by design");
        return;
    }
    let info = tallow::net::tls_provider::install();
    assert!(info.installed_by_tallow, "something installed a provider first: {info:?}");
    assert!(info.pq_offered, "default provider must offer ML-KEM: {info:?}");
    assert_eq!(info.groups.first().map(String::as_str), Some("X25519MLKEM768"), "{info:?}");

    let cert = self_signed();
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls1.3")
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.clone()], cert.key)
    .expect("server config");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).expect("server conn");
        let mut stream = rustls::StreamOwned::new(conn, sock);
        let mut req = [0u8; 2048];
        let _ = stream.read(&mut req);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
        );
        let _ = stream.flush();
        let group = stream
            .conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "<none>".to_string());
        stream.conn.send_close_notify();
        let _ = stream.flush();
        group
    });

    let client = reqwest::blocking::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(
            reqwest::Certificate::from_der(cert.cert.as_ref()).expect("cert"),
        )
        .no_proxy()
        .build()
        .expect("reqwest client");
    let body = client
        .get(format!("https://localhost:{}/", addr.port()))
        .send()
        .expect("request")
        .text()
        .expect("body");
    assert_eq!(body, "ok");
    let group = server.join().expect("server thread");
    assert_eq!(group, "X25519MLKEM768", "reqwest on the default provider negotiated {group}");
}
