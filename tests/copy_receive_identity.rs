//! `tallowx receive` names, trusts and records a sender by its device
//! certificate. A sender that presents none, but claims a fingerprint in its
//! first line, must be refused and leave no trace. Transfers between two real
//! devices are covered by `crates/tallow-copy/tests/cli.rs`.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

const PROGRAM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/crates/tallow-copy/tallowx-net.tl"
);
const PATIENCE: Duration = Duration::from_secs(60);

/// The test connects to the receiver it started, on loopback.
#[derive(Debug)]
struct AnyServer(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("QUIC uses TLS 1.3".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Connect without a client certificate, send `line`, return the answer.
async fn say_without_certificate(port: u16, line: &str) -> String {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"tallow-transfer".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).expect("quic tls");
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("endpoint");
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));

    let address = format!("127.0.0.1:{port}").parse().unwrap();
    let connection = endpoint
        .connect(address, "localhost")
        .expect("connect")
        .await
        .expect("handshake");
    // From here on the receiver may close the connection at any moment, which
    // drops what it said: no answer is an answer.
    let Ok((mut send, mut receive)) = connection.open_bi().await else {
        return String::new();
    };
    if send.write_all(line.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut answer = Vec::new();
    let mut buffer = [0u8; 256];
    while !answer.contains(&b'\n') {
        match receive.read(&mut buffer).await {
            Ok(Some(n)) => answer.extend_from_slice(&buffer[..n]),
            Ok(None) | Err(_) => break,
        }
    }
    String::from_utf8_lossy(&answer).into_owned()
}

fn free_udp_port() -> u16 {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.local_addr().expect("address").port()
}

fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .map(|found| {
            found
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_sender_without_a_certificate_is_refused() {
    let home = tempfile::tempdir().expect("tempdir");
    let inbox = home.path().join("inbox");
    let port = free_udp_port();
    let claimed = "ab".repeat(32);
    // The claimed device is one this receiver already trusts, and `--yes`
    // accepts new ones: neither may stand in for the certificate.
    let peers = home.path().join(".tallowx");
    std::fs::create_dir_all(&peers).unwrap();
    let known = format!("laptop {claimed}\n");
    std::fs::write(peers.join("peers"), &known).unwrap();

    let mut receiver = Command::new(env!("CARGO_BIN_EXE_tallow"))
        .args(["run", PROGRAM, "--interpret", "--", "receive"])
        .arg(&inbox)
        .args([&port.to_string(), "--yes"])
        .env("HOME", home.path())
        .env("TALLOWX_QUIC", "1")
        .env("TALLOWX_CDC", "1")
        .env("TALLOWX_NO_MDNS", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start receiver");
    let mut stdout = BufReader::new(receiver.stdout.take().unwrap());
    let mut log = String::new();
    while !log.contains("listening on port") {
        assert_ne!(stdout.read_line(&mut log).unwrap(), 0, "receiver ended: {log}");
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let hello = format!("hello 2 {claimed} laptop\n");
    let answer = runtime.block_on(async {
        tokio::time::timeout(PATIENCE, say_without_certificate(port, &hello))
            .await
            .expect("the receiver neither answered nor closed")
    });

    // A receiver that accepted the sender would wait for its file list.
    let deadline = std::time::Instant::now() + PATIENCE;
    let status = loop {
        if let Some(status) = receiver.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            receiver.kill().unwrap();
            break receiver.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    stdout.read_to_string(&mut log).unwrap();
    receiver.stderr.take().unwrap().read_to_string(&mut log).unwrap();

    assert!(!answer.starts_with("hello"), "answered {answer:?}\n{log}");
    assert_eq!(status.code(), Some(1), "{log}");
    assert!(log.contains("certificate"), "{log}");
    assert_eq!(std::fs::read_to_string(peers.join("peers")).unwrap(), known);
    let left = entries(&inbox);
    assert!(left.iter().all(|e| e == ".tallowx-parts"), "{left:?}");
}
