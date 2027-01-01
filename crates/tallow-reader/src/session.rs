//! Session tokens — ported from reader_service.py's `_issue_session` /
//! `_verify_session` / `_session_signer_key` (stage 7).
//!
//! Format is the Python one verbatim: `<expiry_epoch>:<16 hex nonce>.<hmac>`
//! where the HMAC-SHA256 covers the payload and the key is derived the same
//! three ways (env secret → sha256 of the master token → a persisted random
//! per-install secret). The format has to match because during the strangler
//! a session minted by one process is presented to the other, and the
//! existing browser session must keep working across the cutover.
//!
//! The master token itself never becomes a session; a session is an HMAC the
//! server can check without storing per-session state.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Default session lifetime (24h), matching SESSION_TTL.
pub const SESSION_TTL: i64 = 24 * 3600;

/// Signer key: env secret → sha256("nixreader-session-v1" + master) →
/// a persisted random per-install secret (never a hardcoded constant).
pub fn signer_key(master_token: &str, data_dir: &std::path::Path) -> Vec<u8> {
    if let Ok(s) = std::env::var("NIXREADER_SECRET") {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return s.into_bytes();
        }
    }
    if !master_token.trim().is_empty() {
        let mut h = Sha256::new();
        h.update(b"nixreader-session-v1");
        h.update(master_token.as_bytes());
        return h.finalize().to_vec();
    }
    // No token and no env secret: persist a random secret, 0600.
    let path = data_dir.join("session.secret");
    if let Ok(data) = std::fs::read(&path) {
        let trimmed: Vec<u8> = data.into_iter().filter(|b| !b.is_ascii_whitespace()).collect();
        if trimmed.len() >= 32 {
            return trimmed;
        }
    }
    let secret = random_bytes(32);
    let tmp = path.with_extension("secret.tmp");
    // Born 0600, not chmodded after — same fix as the fernet keyfile.
    let written = {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .and_then(|mut f| f.write_all(&secret))
                .is_ok()
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&tmp, &secret).is_ok()
        }
    };
    if written {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        let _ = std::fs::rename(&tmp, &path);
    }
    secret
}

fn random_bytes(n: usize) -> Vec<u8> {
    // /dev/urandom, std only — the OS CSPRNG.
    use std::io::Read;
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    } else {
        // Fallback: time-seeded (should never happen on Linux). Still not a
        // constant, but this path is not expected to be reachable.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((t >> (i % 16 * 8)) as u8).wrapping_add(i as u8);
        }
    }
    buf
}

fn hex_nonce() -> String {
    hex::encode(random_bytes(8))
}

fn sign(key: &[u8], payload: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// `_issue_session`: `<expiry>:<nonce>.<hmac>`.
pub fn issue_session(key: &[u8], now: i64, ttl: i64) -> String {
    let payload = format!("{}:{}", now + ttl, hex_nonce());
    let sig = sign(key, &payload);
    format!("{payload}.{sig}")
}

/// `_verify_session`: signature + not expired. Constant-time signature check.
pub fn verify_session(key: &[u8], token: &str, now: i64) -> bool {
    let Some((payload, sig)) = token.rsplit_once('.') else {
        return false;
    };
    let expect = sign(key, payload);
    // Constant-time compare (the Python uses hmac.compare_digest).
    let a = sig.as_bytes();
    let b = expect.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    if diff != 0 {
        return false;
    }
    let Some((exp, _nonce)) = payload.split_once(':') else {
        return false;
    };
    exp.parse::<i64>().map(|e| e > now).unwrap_or(false)
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_session_verifies() {
        let key = b"test-key";
        let tok = issue_session(key, 1_000_000, 3600);
        assert!(verify_session(key, &tok, 1_000_000));
        // Still valid just before expiry.
        assert!(verify_session(key, &tok, 1_003_599));
        // Expired.
        assert!(!verify_session(key, &tok, 1_003_601));
    }

    #[test]
    fn tampered_payload_or_signature_is_rejected() {
        let key = b"test-key";
        let tok = issue_session(key, 1_000_000, 3600);
        let (payload, sig) = tok.rsplit_once('.').unwrap();
        // Forged expiry with the original signature.
        let forged = format!("9999999999:{}", payload.split_once(':').unwrap().1);
        assert!(!verify_session(key, &format!("{forged}.{sig}"), 1_000_000));
        // Wrong key.
        assert!(!verify_session(b"other-key", &tok, 1_000_000));
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        let key = b"k";
        for t in ["", "no-dot", "a.b.c", ":x.sig", "notanumber:1.sig"] {
            assert!(!verify_session(key, t, 0), "{t} must be rejected");
        }
    }

    #[test]
    fn master_token_is_not_a_session() {
        // A bare master token must never pass session verification.
        let key = signer_key("master-token", std::path::Path::new("/nonexistent-dir-xyz"));
        assert!(!verify_session(&key, "master-token", 0));
    }

    #[test]
    fn signer_key_prefers_env_secret_else_derives_from_token() {
        // Env var absent → derived from token, stable and not the token itself.
        let k = signer_key("master-token", std::path::Path::new("/nonexistent-dir-xyz"));
        assert_ne!(k, b"master-token");
        assert_eq!(k.len(), 32, "sha256 digest");
        // Same token → same key (sessions survive a restart).
        let k2 = signer_key("master-token", std::path::Path::new("/nonexistent-dir-xyz"));
        assert_eq!(k, k2);
    }
}
