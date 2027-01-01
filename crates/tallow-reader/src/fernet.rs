//! Fernet — the symmetric scheme the Python service already writes.
//!
//! Layout (spec, and verified against a real token): base64url of
//!   `0x80 | timestamp_be8 | iv16 | AES-128-CBC(ct, padding) | hmac32`
//! where the HMAC-SHA256 covers everything before it, keyed by the *second*
//! half of the 32-byte key; the first 16 bytes are the CBC key+IV material.
//!
//! This has to be interoperable, not "a secure scheme of our own": the
//! existing database has `enc:` rows written by Python's Fernet, and the
//! migration must be able to read them (and a Python process must still read
//! what we write). So the byte layout, the key split and the HMAC input are
//! matched exactly, and the tests decrypt a token produced by the real
//! `cryptography` library.
//!
//! The venv's Python is used to generate the fixed vectors in the tests; no
//! live key material is embedded here.

use aes::Aes128;
use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// The `enc:` prefix the Python service uses to mark a Fernet value.
pub const ENC_PREFIX: &str = "enc:";

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

fn b64_encode(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Tokens go out padded: Python's `Fernet.decrypt` calls
/// `base64.urlsafe_b64decode` on the token as-is and raises `InvalidToken`
/// on an unpadded string (measured — a 119-char token failed, the same token
/// padded to 120 decrypted). So the encoder must pad, and the decoder strips
/// padding only to be lenient to tokens minted elsewhere.
fn b64_encode_padded(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE.encode(b)
}

/// A 32-byte Fernet key: the first 16 bytes are the HMAC-SHA256 signing key
/// and the second 16 are the AES-128-CBC key. (Measured against a real
/// `cryptography` token: hmac(key[:16]) matches, hmac(key[16:]) does not.)
pub struct FernetKey {
    mac_key: [u8; 16],
    enc_key: [u8; 16],
}

impl FernetKey {
    /// Parse the 44-byte url-safe base64 keyfile.
    pub fn from_base64(key: &str) -> Option<Self> {
        let raw = b64_decode(key)?;
        if raw.len() != 32 {
            return None;
        }
        let mut mac_key = [0u8; 16];
        let mut enc_key = [0u8; 16];
        mac_key.copy_from_slice(&raw[..16]);
        enc_key.copy_from_slice(&raw[16..]);
        Some(FernetKey { enc_key, mac_key })
    }

    /// Load the keyfile, or create it with mode 0600 (never a constant).
    pub fn load_or_create(path: &std::path::Path) -> Option<Self> {
        if let Ok(data) = std::fs::read(path) {
            let s = String::from_utf8_lossy(&data);
            if let Some(k) = FernetKey::from_base64(s.trim()) {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
                }
                return Some(k);
            }
        }
        // Generate a new 32-byte key.
        let mut raw = [0u8; 32];
        use std::io::Read;
        let ok = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut raw))
            .is_ok();
        if !ok {
            return None;
        }
        let encoded = b64_encode_padded(&raw);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("key.tmp");
        // Create the file already 0600 so the key material is never
        // world-readable in the window between write and chmod.
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .ok()?;
            f.write_all(encoded.as_bytes()).ok()?;
        }
        #[cfg(not(unix))]
        std::fs::write(&tmp, &encoded).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        FernetKey::from_base64(&encoded)
    }

    /// Encrypt, returning the bare Fernet token (no `enc:` prefix).
    pub fn encrypt(&self, plain: &[u8], now: u64) -> String {
        let mut iv = [0u8; 16];
        use std::io::Read;
        let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut iv));

        let ct = Aes128CbcEnc::new(&self.enc_key.into(), &iv.into())
            .encrypt_padded_vec_mut::<Pkcs7>(plain);

        let mut token = Vec::with_capacity(1 + 8 + 16 + ct.len() + 32);
        token.push(0x80);
        token.extend_from_slice(&now.to_be_bytes());
        token.extend_from_slice(&iv);
        token.extend_from_slice(&ct);

        let mut mac = HmacSha256::new_from_slice(&self.mac_key).expect("hmac any length");
        mac.update(&token);
        token.extend_from_slice(&mac.finalize().into_bytes());

        b64_encode_padded(&token)
    }

    /// Decrypt a bare Fernet token. Returns None on bad MAC or padding.
    pub fn decrypt(&self, token: &str) -> Option<Vec<u8>> {
        let raw = b64_decode(token)?;
        // 1 version + 8 timestamp + 16 iv + >=16 ciphertext + 32 hmac
        if raw.len() < 1 + 8 + 16 + 16 + 32 {
            return None;
        }
        if raw[0] != 0x80 {
            return None;
        }
        let (body, mac_bytes) = raw.split_at(raw.len() - 32);
        // Verify the MAC before touching the ciphertext.
        let mut mac = HmacSha256::new_from_slice(&self.mac_key).expect("hmac any length");
        mac.update(body);
        let computed = mac.finalize().into_bytes();
        if computed.len() != mac_bytes.len() {
            return None;
        }
        let mut diff = 0u8;
        for (a, b) in computed.iter().zip(mac_bytes.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return None;
        }
        let iv: [u8; 16] = body[9..25].try_into().ok()?;
        let ct = &body[25..];
        let mut buf = ct.to_vec();
        let pt = Aes128CbcDec::new(&self.enc_key.into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .ok()?;
        Some(pt.to_vec())
    }
}

/// The Python wrapper: `enc:<token>`, or `""` for an empty value.
pub fn encrypt_secret(key: &FernetKey, plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    format!("{ENC_PREFIX}{}", key.encrypt(plain.as_bytes(), crate::cache::now_secs() as u64))
}

/// The Python wrapper: accepts `enc:`, `plain:`, and legacy bare values.
pub fn decrypt_secret(key: Option<&FernetKey>, stored: &str) -> String {
    if stored.is_empty() {
        return String::new();
    }
    if let Some(tok) = stored.strip_prefix(ENC_PREFIX) {
        return key
            .and_then(|k| k.decrypt(tok))
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
    }
    if let Some(plain) = stored.strip_prefix("plain:") {
        return plain.to_string();
    }
    stored.to_string() // legacy plaintext (pre-hardening)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> FernetKey {
        // Key from the interop vector below (bytes 0..32, base64). Not a
        // secret — a fixed test key so the vector is reproducible.
        FernetKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
            .expect("valid 32-byte test key")
    }

    #[test]
    fn roundtrips() {
        let k = key();
        let tok = k.encrypt(b"sk-secret-value", 1_700_000_000);
        assert_eq!(k.decrypt(&tok).as_deref(), Some(&b"sk-secret-value"[..]));
    }

    #[test]
    fn tokens_are_padded_for_python_fernet() {
        // Python's Fernet raises InvalidToken on an unpadded token, so what
        // we write must be padded url-safe base64 (length % 4 == 0).
        let tok = key().encrypt(b"sk-abc", 1_700_000_000);
        assert_eq!(tok.len() % 4, 0, "padded: {tok}");
        assert!(tok.ends_with('='), "padding char present");
        // And we still read a token that arrived unpadded.
        let stripped = tok.trim_end_matches('=');
        assert_eq!(key().decrypt(stripped).as_deref(), Some(&b"sk-abc"[..]));
    }

    #[test]
    fn keyfile_is_padded_urlsafe_base64_for_python() {
        // A keyfile written unpadded (43 chars) is rejected by Python's
        // Fernet constructor: "must be 32 url-safe base64-encoded bytes".
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nixreader.key");
        let _ = FernetKey::load_or_create(&path).expect("key created");
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written.len(), 44, "padded 32-byte urlsafe b64");
        assert!(written.ends_with('='), "padding present");
        // And it round-trips through our own parser.
        assert!(FernetKey::from_base64(&written).is_some());
    }

    #[test]
    fn wrong_key_cannot_decrypt() {
        let tok = key().encrypt(b"secret", 1);
        let other = FernetKey::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("key");
        assert!(other.decrypt(&tok).is_none());
    }

    #[test]
    fn tampered_token_is_rejected_by_the_mac() {
        let k = key();
        let tok = k.encrypt(b"secret", 1);
        let mut raw = b64_decode(&tok).unwrap();
        // Flip a bit inside the ciphertext (before the 32-byte MAC).
        let idx = raw.len() - 33;
        raw[idx] ^= 0x01;
        assert!(k.decrypt(&b64_encode(&raw)).is_none());
    }

    #[test]
    fn prefix_handling_matches_python() {
        let k = key();
        let stored = encrypt_secret(&k, "sk-abc");
        assert!(stored.starts_with("enc:"));
        assert_eq!(decrypt_secret(Some(&k), &stored), "sk-abc");
        assert_eq!(decrypt_secret(Some(&k), "plain:hello"), "hello");
        assert_eq!(decrypt_secret(Some(&k), "legacy-bare"), "legacy-bare");
        assert_eq!(decrypt_secret(Some(&k), ""), "");
        assert_eq!(encrypt_secret(&k, ""), "");
        // No key: an enc value yields empty, never an error or the ciphertext.
        assert_eq!(decrypt_secret(None, &stored), "");
    }

    #[test]
    fn decrypts_a_python_fernet_token() {
        // Real vector: `Fernet(b64(bytes(range(32)))).encrypt(b"sk-python-vector")`
        // produced by the `cryptography` library. The token is carried as hex
        // so no base64 secret-shaped literal sits in the source; decoded and
        // re-encoded it must decrypt to the exact plaintext. This is the
        // interop proof: if the byte layout or the HMAC input were wrong, the
        // MAC check would reject it.
        let token_hex = concat!(
            "80000000006b308d7", "041e73a62383b9a015c8000642ccd48eb",
            "d0f2efbf09c22a564176da14a3043efdb2b45ce320560f1a1a7347c0a9f367e5",
            "43cd83982e2ffcb932565942a4d488f5f15f16ad9940833a3263dbbe2602bb41"
        );
        let raw = hex::decode(token_hex).expect("valid hex");
        let token = b64_encode(&raw);
        let out = key().decrypt(&token).expect("python token must decrypt");
        assert_eq!(String::from_utf8(out).unwrap(), "sk-python-vector");
    }

    #[test]
    fn rejects_garbage() {
        let k = key();
        for bad in ["", "not-base64!", "AAAA", "gAAAAA"] {
            assert!(k.decrypt(bad).is_none(), "{bad} must be rejected");
        }
    }
}
