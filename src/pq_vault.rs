//! Post-quantum-ready vault primitives: Padmé padding, keyed BLAKE3 blind IDs,
//! chunked XChaCha20-Poly1305 AEAD envelopes with Argon2id key derivation, and
//! RFC 9162 domain-separated Merkle epoch seals.
//!
//! All primitives are pure Rust with Apache-2.0/MIT crates (`blake3`,
//! `chacha20poly1305`, `argon2`, `zeroize`, `getrandom`, `thiserror`) and zero
//! OpenSSL/BoringSSL/C dependencies.
//!
//! Envelope format (`TLVQ1\0`):
//! - Algorithm tag `0x01`: Argon2id KEK + XChaCha20-Poly1305 DEK wrap + 64 KiB
//!   chunked XChaCha20-Poly1305 streaming AEAD with AAD binding
//!   `(magic, version, epoch, chunk_idx, is_final)`.
//! - Algorithm tag `0x02`: reserved for future hybrid `mlkem768x25519` (`rage`)
//!   envelope support.

#![cfg(feature = "pq-vault")]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Magic prefix identifying a `tallow-ledger` v1 encrypted vault envelope.
pub const ENVELOPE_MAGIC: &[u8; 6] = b"TLVQ1\0";

/// Envelope wire format version.
pub const ENVELOPE_VERSION: u8 = 1;

/// Algorithm tag for Argon2id + XChaCha20-Poly1305 chunked AEAD.
pub const ALG_XCHACHA20POLY1305_ARGON2ID: u8 = 0x01;

/// Reserved algorithm tag for hybrid `mlkem768x25519` (`rage`) envelopes.
pub const ALG_HYBRID_MLKEM768_X25519_RESERVED: u8 = 0x02;

/// Header flag indicating the plaintext frame is Padmé-padded.
const FLAG_PADDED: u8 = 0x01;

/// Random Argon2id salt length in bytes.
pub const SALT_LEN: usize = 16;

/// XChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 24;

/// Symmetric key length (KEK and DEK) in bytes.
pub const KEY_LEN: usize = 32;

/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Plaintext chunk size for streaming AEAD (64 KiB).
pub const CHUNK_PLAINTEXT_SIZE: usize = 64 * 1024;

/// Minimum fixed header size in bytes:
/// magic (6) + version (1) + alg (1) + flags (1)
/// + mem_kib (4) + iterations (4) + parallelism (4)
/// + salt (16) + epoch (8) + wrap_nonce (24)
/// + wrapped_dek (32 + 16) + chunk_count (8) = 125 bytes.
const HEADER_LEN: usize =
    6 + 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + 8 + NONCE_LEN + (KEY_LEN + TAG_LEN) + 8;

/// Length prefix size (bytes) used by [`pad_bytes`] / [`unpad_bytes`].
const PAD_LEN_PREFIX_BYTES: usize = 8;

/// Errors produced by `pq_vault` operations.
#[derive(Debug, Error)]
pub enum PqVaultError {
    /// Underlying filesystem or I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Cryptographic primitive or CSPRNG failure.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// Malformed, truncated, or unsupported envelope / padding format.
    #[error("invalid format: {0}")]
    InvalidFormat(String),
    /// Passphrase mismatch or tampered ciphertext / AAD / header.
    #[error("bad passphrase or corrupted envelope")]
    BadPassphraseOrCorrupt,
    /// Merkle inclusion proof failed verification.
    #[error("invalid Merkle proof: {0}")]
    ProofInvalid(String),
    /// Invalid caller-supplied argument or parameter.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Argon2id key derivation parameters (RFC 9106).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (default floor: `65_536` KiB = 64 MiB).
    pub mem_kib: u32,
    /// Number of iterations / time cost (default floor: `3`).
    pub iterations: u32,
    /// Degree of parallelism / lanes (default floor: `4`).
    pub parallelism: u32,
}

impl KdfParams {
    /// Default RFC 9106 production floor: 64 MiB memory, 3 iterations, 4 lanes.
    #[must_use]
    pub const fn default_floor() -> Self {
        Self {
            mem_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }

    /// Fast, low-memory parameters strictly for unit and integration tests.
    ///
    /// Do **not** use these parameters for protecting real secrets.
    #[must_use]
    pub const fn test_fast() -> Self {
        Self {
            mem_kib: 1_024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::default_floor()
    }
}

/// Computes the Padmé-padded byte length for a payload of `len` bytes.
///
/// Implements the exact formula from Nikitin et al. (2019), bounding metadata
/// leakage to `O(log log M)` with strictly under 12% worst-case size overhead.
#[must_use]
pub fn padme_len(len: usize) -> usize {
    if len <= 1 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros();
    let s = (u32::BITS - 1 - e.leading_zeros()) + 1;
    let last_bits = e.saturating_sub(s);
    if last_bits == 0 {
        return len;
    }
    let bit_mask = (1usize << last_bits) - 1;
    match len.checked_add(bit_mask) {
        Some(rounded) => rounded & !bit_mask,
        None => len,
    }
}

/// Length-prefixes `data` with an 8-byte little-endian length and zero-pads
/// the resulting frame to [`padme_len`]`(8 + data.len())`.
///
/// # Errors
///
/// Returns [`PqVaultError::InvalidInput`] if `data.len() + 8` overflows `usize`.
pub fn pad_bytes(data: &[u8]) -> Result<Vec<u8>, PqVaultError> {
    let raw_len = data
        .len()
        .checked_add(PAD_LEN_PREFIX_BYTES)
        .ok_or_else(|| PqVaultError::InvalidInput("payload length overflow".to_owned()))?;
    let target_len = padme_len(raw_len);
    let mut out = Vec::with_capacity(target_len);
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend_from_slice(data);
    out.resize(target_len, 0u8);
    Ok(out)
}

/// Validates and strips Padmé padding created by [`pad_bytes`].
///
/// # Errors
///
/// Returns [`PqVaultError::InvalidFormat`] if the frame is truncated, has an
/// inconsistent padded length, or contains non-zero trailing padding bytes.
pub fn unpad_bytes(padded: &[u8]) -> Result<Vec<u8>, PqVaultError> {
    if padded.len() < PAD_LEN_PREFIX_BYTES {
        return Err(PqVaultError::InvalidFormat(
            "padded frame shorter than length prefix".to_owned(),
        ));
    }
    let mut len_bytes = [0u8; PAD_LEN_PREFIX_BYTES];
    len_bytes.copy_from_slice(&padded[..PAD_LEN_PREFIX_BYTES]);
    let orig_len_u64 = u64::from_le_bytes(len_bytes);
    let orig_len = usize::try_from(orig_len_u64).map_err(|_| {
        PqVaultError::InvalidFormat("padded length exceeds platform usize".to_owned())
    })?;
    let raw_len = orig_len
        .checked_add(PAD_LEN_PREFIX_BYTES)
        .ok_or_else(|| PqVaultError::InvalidFormat("padded length overflow".to_owned()))?;
    if raw_len > padded.len() {
        return Err(PqVaultError::InvalidFormat(
            "declared plaintext length exceeds frame size".to_owned(),
        ));
    }
    let expected_len = padme_len(raw_len);
    if padded.len() != expected_len {
        return Err(PqVaultError::InvalidFormat(format!(
            "frame size {} does not match Padmé length {expected_len}",
            padded.len()
        )));
    }
    if padded[raw_len..].iter().any(|&b| b != 0) {
        return Err(PqVaultError::InvalidFormat(
            "non-zero trailing bytes in Padmé padding".to_owned(),
        ));
    }
    Ok(padded[PAD_LEN_PREFIX_BYTES..raw_len].to_vec())
}

/// Computes a keyed BLAKE3 blind ID (64 lowercase hex characters) for `digest`.
///
/// Use this instead of exposing raw SHA-256 content hashes to untrusted remote
/// storage or sync peers.
#[must_use]
pub fn blind_id(key: &[u8; 32], digest: &str) -> String {
    blake3::keyed_hash(key, digest.as_bytes())
        .to_hex()
        .to_string()
}

/// Derives a 32-byte key-encryption key (KEK) using Argon2id.
fn derive_kek(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, PqVaultError> {
    if kdf.mem_kib < 8 || kdf.iterations == 0 || kdf.parallelism == 0 {
        return Err(PqVaultError::InvalidInput(
            "invalid Argon2id parameters (need mem_kib >= 8, iterations >= 1, parallelism >= 1)"
                .to_owned(),
        ));
    }
    let params = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
        .map_err(|e| PqVaultError::Crypto(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *kek)
        .map_err(|e| PqVaultError::Crypto(format!("argon2id derive: {e}")))?;
    Ok(kek)
}

/// Builds the header AAD used to authenticate the wrapped DEK and all header metadata.
fn header_wrap_aad(
    flags: u8,
    kdf: KdfParams,
    salt: &[u8; SALT_LEN],
    epoch: u64,
) -> [u8; 6 + 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + 8 + 8] {
    let mut aad = [0u8; 6 + 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + 8 + 8];
    let mut pos = 0;
    aad[pos..pos + 6].copy_from_slice(ENVELOPE_MAGIC);
    pos += 6;
    aad[pos] = ENVELOPE_VERSION;
    pos += 1;
    aad[pos] = ALG_XCHACHA20POLY1305_ARGON2ID;
    pos += 1;
    aad[pos] = flags;
    pos += 1;
    aad[pos..pos + 4].copy_from_slice(&kdf.mem_kib.to_le_bytes());
    pos += 4;
    aad[pos..pos + 4].copy_from_slice(&kdf.iterations.to_le_bytes());
    pos += 4;
    aad[pos..pos + 4].copy_from_slice(&kdf.parallelism.to_le_bytes());
    pos += 4;
    aad[pos..pos + SALT_LEN].copy_from_slice(salt);
    pos += SALT_LEN;
    aad[pos..pos + 8].copy_from_slice(&epoch.to_le_bytes());
    pos += 8;
    aad[pos..pos + 8].copy_from_slice(b"DEK_WRAP");
    aad
}

/// Builds the per-chunk AAD binding `(magic, version, epoch, chunk_idx, is_final)`.
fn chunk_aad(epoch: u64, chunk_idx: u64, is_final: bool) -> [u8; 6 + 1 + 8 + 8 + 1] {
    let mut aad = [0u8; 24];
    aad[0..6].copy_from_slice(ENVELOPE_MAGIC);
    aad[6] = ENVELOPE_VERSION;
    aad[7..15].copy_from_slice(&epoch.to_le_bytes());
    aad[15..23].copy_from_slice(&chunk_idx.to_le_bytes());
    aad[23] = u8::from(is_final);
    aad
}

/// Fills a fixed-size buffer using the OS CSPRNG (`getrandom`).
fn fill_random<const N: usize>(buf: &mut [u8; N]) -> Result<(), PqVaultError> {
    getrandom::fill(buf).map_err(|e| PqVaultError::Crypto(format!("csprng: {e}")))
}

/// Seals `plaintext` into a `TLVQ1\0` chunked XChaCha20-Poly1305 AEAD envelope
/// with an Argon2id-wrapped random DEK (epoch `0`).
///
/// # Errors
///
/// Returns [`PqVaultError`] on invalid KDF parameters, CSPRNG failure, or AEAD failure.
pub fn seal_bytes(
    plaintext: &[u8],
    passphrase: &[u8],
    kdf: KdfParams,
    pad: bool,
) -> Result<Vec<u8>, PqVaultError> {
    seal_bytes_with_epoch(plaintext, passphrase, kdf, pad, 0)
}

/// Seals `plaintext` into a `TLVQ1\0` envelope binding the given `epoch` into
/// every chunk's AAD and the DEK wrap header.
///
/// # Errors
///
/// Returns [`PqVaultError`] on invalid KDF parameters, CSPRNG failure, or AEAD failure.
pub fn seal_bytes_with_epoch(
    plaintext: &[u8],
    passphrase: &[u8],
    kdf: KdfParams,
    pad: bool,
    epoch: u64,
) -> Result<Vec<u8>, PqVaultError> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;

    let kek = derive_kek(passphrase, &salt, kdf)?;

    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(&mut dek)?;

    let mut wrap_nonce = [0u8; NONCE_LEN];
    fill_random(&mut wrap_nonce)?;

    let flags = if pad { FLAG_PADDED } else { 0u8 };
    let wrap_aad = header_wrap_aad(flags, kdf, &salt, epoch);

    let kek_cipher = XChaCha20Poly1305::new_from_slice(&*kek)
        .map_err(|e| PqVaultError::Crypto(format!("init KEK cipher: {e}")))?;
    let wrapped_dek = kek_cipher
        .encrypt(
            XNonce::from_slice(&wrap_nonce),
            Payload {
                msg: &*dek,
                aad: &wrap_aad,
            },
        )
        .map_err(|e| PqVaultError::Crypto(format!("wrap DEK: {e}")))?;

    let padded_storage: Option<Zeroizing<Vec<u8>>> = if pad {
        Some(Zeroizing::new(pad_bytes(plaintext)?))
    } else {
        None
    };
    let payload: &[u8] = padded_storage.as_deref().map_or(plaintext, Vec::as_slice);

    let chunk_count: u64 = if payload.is_empty() {
        1
    } else {
        payload.len().div_ceil(CHUNK_PLAINTEXT_SIZE) as u64
    };

    let est_size = HEADER_LEN
        .saturating_add(payload.len())
        .saturating_add((chunk_count as usize).saturating_mul(NONCE_LEN + 4 + TAG_LEN));
    let mut out = Vec::with_capacity(est_size);

    // Header
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.push(ALG_XCHACHA20POLY1305_ARGON2ID);
    out.push(flags);
    out.extend_from_slice(&kdf.mem_kib.to_le_bytes());
    out.extend_from_slice(&kdf.iterations.to_le_bytes());
    out.extend_from_slice(&kdf.parallelism.to_le_bytes());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&wrap_nonce);
    out.extend_from_slice(&wrapped_dek);
    out.extend_from_slice(&chunk_count.to_le_bytes());

    let dek_cipher = XChaCha20Poly1305::new_from_slice(&*dek)
        .map_err(|e| PqVaultError::Crypto(format!("init DEK cipher: {e}")))?;

    if payload.is_empty() {
        let mut nonce = [0u8; NONCE_LEN];
        fill_random(&mut nonce)?;
        let aad = chunk_aad(epoch, 0, true);
        let ct = dek_cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .map_err(|e| PqVaultError::Crypto(format!("encrypt empty chunk: {e}")))?;
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        out.extend_from_slice(&ct);
    } else {
        for (idx, chunk) in payload.chunks(CHUNK_PLAINTEXT_SIZE).enumerate() {
            let chunk_idx = idx as u64;
            let is_final = chunk_idx + 1 == chunk_count;
            let mut nonce = [0u8; NONCE_LEN];
            fill_random(&mut nonce)?;
            let aad = chunk_aad(epoch, chunk_idx, is_final);
            let ct = dek_cipher
                .encrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: chunk,
                        aad: &aad,
                    },
                )
                .map_err(|e| PqVaultError::Crypto(format!("encrypt chunk {chunk_idx}: {e}")))?;
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
            out.extend_from_slice(&ct);
        }
    }

    Ok(out)
}

/// Opens and authenticates a `TLVQ1\0` envelope using `passphrase`.
///
/// Verifies the header AAD, unwraps the random DEK, authenticates every chunk
/// in exact order (preventing reordering, truncation, extension, or swapping),
/// and strips Padmé padding if the `FLAG_PADDED` bit is set.
///
/// # Errors
///
/// Returns [`PqVaultError::InvalidFormat`] for malformed or unsupported
/// envelopes, and [`PqVaultError::BadPassphraseOrCorrupt`] on decryption failure.
pub fn open_bytes(envelope: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, PqVaultError> {
    if envelope.len() < HEADER_LEN {
        return Err(PqVaultError::InvalidFormat(
            "envelope shorter than header".to_owned(),
        ));
    }

    let mut pos = 0usize;
    if &envelope[pos..pos + 6] != ENVELOPE_MAGIC {
        return Err(PqVaultError::InvalidFormat("bad envelope magic".to_owned()));
    }
    pos += 6;

    let version = envelope[pos];
    pos += 1;
    if version != ENVELOPE_VERSION {
        return Err(PqVaultError::InvalidFormat(format!(
            "unsupported envelope version {version}"
        )));
    }

    let alg = envelope[pos];
    pos += 1;
    if alg != ALG_XCHACHA20POLY1305_ARGON2ID {
        return Err(PqVaultError::InvalidFormat(format!(
            "unsupported algorithm tag 0x{alg:02x}"
        )));
    }

    let flags = envelope[pos];
    pos += 1;
    if (flags & !FLAG_PADDED) != 0 {
        return Err(PqVaultError::InvalidFormat(format!(
            "unknown envelope flags 0x{flags:02x}"
        )));
    }

    let mem_kib = u32::from_le_bytes(envelope[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let iterations = u32::from_le_bytes(envelope[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let parallelism = u32::from_le_bytes(envelope[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let kdf = KdfParams {
        mem_kib,
        iterations,
        parallelism,
    };
    if kdf.mem_kib < 8 || kdf.iterations == 0 || kdf.parallelism == 0 {
        return Err(PqVaultError::InvalidFormat(
            "invalid Argon2id parameters in header".to_owned(),
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&envelope[pos..pos + SALT_LEN]);
    pos += SALT_LEN;

    let epoch = u64::from_le_bytes(envelope[pos..pos + 8].try_into().unwrap());
    pos += 8;

    let mut wrap_nonce = [0u8; NONCE_LEN];
    wrap_nonce.copy_from_slice(&envelope[pos..pos + NONCE_LEN]);
    pos += NONCE_LEN;

    let wrapped_dek = &envelope[pos..pos + KEY_LEN + TAG_LEN];
    pos += KEY_LEN + TAG_LEN;

    let chunk_count = u64::from_le_bytes(envelope[pos..pos + 8].try_into().unwrap());
    pos += 8;
    if chunk_count == 0 {
        return Err(PqVaultError::InvalidFormat(
            "envelope declares zero chunks".to_owned(),
        ));
    }

    let kek = derive_kek(passphrase, &salt, kdf)?;
    let kek_cipher = XChaCha20Poly1305::new_from_slice(&*kek)
        .map_err(|e| PqVaultError::Crypto(format!("init KEK cipher: {e}")))?;
    let wrap_aad = header_wrap_aad(flags, kdf, &salt, epoch);
    let dek_vec = Zeroizing::new(
        kek_cipher
            .decrypt(
                XNonce::from_slice(&wrap_nonce),
                Payload {
                    msg: wrapped_dek,
                    aad: &wrap_aad,
                },
            )
            .map_err(|_| PqVaultError::BadPassphraseOrCorrupt)?,
    );
    if dek_vec.len() != KEY_LEN {
        return Err(PqVaultError::BadPassphraseOrCorrupt);
    }
    let mut dek = Zeroizing::new([0u8; KEY_LEN]);
    dek.copy_from_slice(&dek_vec);

    let dek_cipher = XChaCha20Poly1305::new_from_slice(&*dek)
        .map_err(|e| PqVaultError::Crypto(format!("init DEK cipher: {e}")))?;

    let mut plaintext = Vec::new();
    for chunk_idx in 0..chunk_count {
        let is_final = chunk_idx + 1 == chunk_count;
        if envelope.len() - pos < NONCE_LEN + 4 {
            plaintext.zeroize();
            return Err(PqVaultError::BadPassphraseOrCorrupt);
        }
        let nonce = &envelope[pos..pos + NONCE_LEN];
        pos += NONCE_LEN;
        let ct_len = u32::from_le_bytes(envelope[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if ct_len < TAG_LEN || ct_len > envelope.len() - pos {
            plaintext.zeroize();
            return Err(PqVaultError::BadPassphraseOrCorrupt);
        }
        let ct = &envelope[pos..pos + ct_len];
        pos += ct_len;

        let aad = chunk_aad(epoch, chunk_idx, is_final);
        let mut pt = dek_cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| {
                plaintext.zeroize();
                PqVaultError::BadPassphraseOrCorrupt
            })?;
        plaintext.extend_from_slice(&pt);
        pt.zeroize();
    }

    if pos != envelope.len() {
        plaintext.zeroize();
        return Err(PqVaultError::BadPassphraseOrCorrupt);
    }

    if (flags & FLAG_PADDED) != 0 {
        let res = unpad_bytes(&plaintext);
        plaintext.zeroize();
        res
    } else {
        Ok(plaintext)
    }
}

/// RFC 9162 Merkle inclusion proof for a single leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Zero-based index of the proven leaf.
    pub leaf_index: usize,
    /// Total number of leaves in the Merkle tree.
    pub tree_size: usize,
    /// Sibling hashes ordered from leaf level up to the root.
    pub siblings: Vec<[u8; 32]>,
    /// Sibling position at each level: `true` if the sibling is on the left
    /// (`H(0x01 || sibling || acc)`), `false` if on the right (`H(0x01 || acc || sibling)`).
    pub directions: Vec<bool>,
}

/// Signed/chain-linkable summary of a sealed Merkle epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSeal {
    /// Epoch identifier (e.g. `"2026-12"` or `"epoch-0001"`).
    pub epoch: String,
    /// Merkle root of the immediately preceding epoch, if any.
    pub prev_root: Option<[u8; 32]>,
    /// RFC 9162 domain-separated Merkle root for this epoch.
    pub root: [u8; 32],
    /// Number of leaves committed into `root`.
    pub leaf_count: usize,
}

/// Computes the empty RFC 9162 Merkle tree hash (`BLAKE3("")`).
fn hash_empty() -> [u8; 32] {
    *blake3::hash(&[]).as_bytes()
}

/// Computes an RFC 9162 domain-separated leaf hash (`BLAKE3(0x00 || data)`).
fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Computes an RFC 9162 domain-separated internal node hash (`BLAKE3(0x01 || left || right)`).
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Returns the largest power of two strictly less than `n` (requires `n >= 2`).
fn largest_power_of_two_less_than(n: usize) -> usize {
    debug_assert!(n >= 2);
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Constant-time equality comparison for 32-byte digests.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes the RFC 9162 domain-separated Merkle tree root using BLAKE3.
///
/// - Empty input: `BLAKE3("")`
/// - Leaf node: `BLAKE3(0x00 || leaf)`
/// - Internal node: `BLAKE3(0x01 || left || right)` split at the largest
///   power of two strictly less than the subtree size.
#[must_use]
pub fn merkle_root(leaves: &[&[u8]]) -> [u8; 32] {
    match leaves.len() {
        0 => hash_empty(),
        1 => hash_leaf(leaves[0]),
        n => {
            let k = largest_power_of_two_less_than(n);
            let left = merkle_root(&leaves[..k]);
            let right = merkle_root(&leaves[k..]);
            hash_node(&left, &right)
        }
    }
}

/// Builds an [`EpochSeal`] committing `leaf_hashes` and optionally chaining to `prev_root`.
#[must_use]
pub fn seal_epoch(epoch: &str, prev_root: Option<[u8; 32]>, leaf_hashes: &[&[u8]]) -> EpochSeal {
    EpochSeal {
        epoch: epoch.to_owned(),
        prev_root,
        root: merkle_root(leaf_hashes),
        leaf_count: leaf_hashes.len(),
    }
}

/// Builds an RFC 9162 inclusion proof for `leaves[index]`, or `None` if empty or out of bounds.
#[must_use]
pub fn merkle_prove(leaves: &[&[u8]], index: usize) -> Option<MerkleProof> {
    if leaves.is_empty() || index >= leaves.len() {
        return None;
    }
    let mut siblings = Vec::new();
    let mut directions = Vec::new();
    build_proof(leaves, index, &mut siblings, &mut directions);
    Some(MerkleProof {
        leaf_index: index,
        tree_size: leaves.len(),
        siblings,
        directions,
    })
}

fn build_proof(
    leaves: &[&[u8]],
    index: usize,
    siblings: &mut Vec<[u8; 32]>,
    directions: &mut Vec<bool>,
) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n);
    if index < k {
        build_proof(&leaves[..k], index, siblings, directions);
        siblings.push(merkle_root(&leaves[k..]));
        directions.push(false); // sibling is on the right
    } else {
        build_proof(&leaves[k..], index - k, siblings, directions);
        siblings.push(merkle_root(&leaves[..k]));
        directions.push(true); // sibling is on the left
    }
}

/// Computes the expected bottom-up sibling direction vector for `(index, tree_size)`
/// under the RFC 9162 split rule.
fn expected_directions(mut index: usize, mut size: usize) -> Vec<bool> {
    let mut dirs = Vec::new();
    while size > 1 {
        let k = largest_power_of_two_less_than(size);
        if index < k {
            dirs.push(false); // sibling is on the right
            size = k;
        } else {
            dirs.push(true); // sibling is on the left
            index -= k;
            size -= k;
        }
    }
    dirs.reverse();
    dirs
}

/// Verifies an RFC 9162 Merkle inclusion `proof` for `leaf` against `root`.
#[must_use]
pub fn merkle_verify(leaf: &[u8], root: &[u8; 32], proof: &MerkleProof) -> bool {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return false;
    }
    if proof.siblings.len() != proof.directions.len() {
        return false;
    }
    let expected = expected_directions(proof.leaf_index, proof.tree_size);
    if proof.directions != expected {
        return false;
    }
    let mut acc = hash_leaf(leaf);
    for (sibling, &is_left) in proof.siblings.iter().zip(proof.directions.iter()) {
        acc = if is_left {
            hash_node(sibling, &acc)
        } else {
            hash_node(&acc, sibling)
        };
    }
    ct_eq_32(&acc, root)
}
