#![cfg(feature = "pq-vault")]

use tallow_ledger::pq_vault::{
    ALG_HYBRID_MLKEM768_X25519_RESERVED, CHUNK_PLAINTEXT_SIZE, ENVELOPE_MAGIC, ENVELOPE_VERSION,
    KdfParams, PqVaultError, blind_id, merkle_prove, merkle_root, merkle_verify, open_bytes,
    pad_bytes, padme_len, seal_bytes, seal_bytes_with_epoch, seal_epoch, unpad_bytes,
};

#[test]
fn padme_len_properties_and_overhead_bound() {
    assert_eq!(padme_len(0), 0);
    assert_eq!(padme_len(1), 1);

    // Powers of two should incur zero overhead.
    for exp in 0..20u32 {
        let p = 1usize << exp;
        assert_eq!(padme_len(p), p, "power of two {p} should map to itself");
    }

    let mut prev = 0usize;
    for len in 1..=100_000usize {
        let padded = padme_len(len);
        assert!(padded >= len, "padme_len({len}) = {padded} < {len}");
        assert!(
            padded >= prev,
            "padme_len not monotonic at {len}: {padded} < {prev}"
        );
        prev = padded;

        let overhead = (padded - len) as f64 / len as f64;
        assert!(
            overhead < 0.12,
            "padme_len({len}) = {padded} exceeded 12% overhead: {:.4}",
            overhead * 100.0
        );
    }
}

#[test]
fn pad_and_unpad_round_trip_and_tamper_rejection() {
    let cases = [
        vec![],
        vec![0x42],
        b"hello tallow-ledger".to_vec(),
        vec![0xAB; 1024],
        vec![0xCD; 65_537],
    ];

    for payload in &cases {
        let padded = pad_bytes(payload).expect("pad_bytes should succeed");
        assert_eq!(padded.len(), padme_len(8 + payload.len()));
        let recovered = unpad_bytes(&padded).expect("unpad_bytes should succeed");
        assert_eq!(&recovered, payload);
    }

    // Truncated frame (shorter than 8-byte length prefix).
    assert!(matches!(
        unpad_bytes(&[0u8; 7]),
        Err(PqVaultError::InvalidFormat(_))
    ));

    // Non-zero trailing padding byte must be rejected.
    let mut padded = pad_bytes(&[1u8; 25]).expect("pad_bytes");
    assert!(padded.len() > 8 + 25, "expected non-empty padding bytes");
    *padded.last_mut().unwrap() = 0x01;
    assert!(matches!(
        unpad_bytes(&padded),
        Err(PqVaultError::InvalidFormat(_))
    ));

    // Declared length larger than frame must be rejected.
    let mut bogus = vec![0u8; 16];
    bogus[..8].copy_from_slice(&999u64.to_le_bytes());
    assert!(matches!(
        unpad_bytes(&bogus),
        Err(PqVaultError::InvalidFormat(_))
    ));

    // Wrong total length (extra trailing zero byte) must be rejected.
    let mut extended = pad_bytes(&[2u8; 17]).expect("pad_bytes");
    extended.push(0u8);
    assert!(matches!(
        unpad_bytes(&extended),
        Err(PqVaultError::InvalidFormat(_))
    ));
}

#[test]
fn blind_id_is_keyed_hex_and_domain_separated() {
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let id_a1 = blind_id(&key_a, digest);
    let id_a2 = blind_id(&key_a, digest);
    let id_b = blind_id(&key_b, digest);
    let id_other_digest = blind_id(
        &key_a,
        "0000000000000000000000000000000000000000000000000000000000000000",
    );

    assert_eq!(id_a1.len(), 64);
    assert!(
        id_a1
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(id_a1, id_a2);
    assert_ne!(id_a1, digest);
    assert_ne!(id_a1, id_b);
    assert_ne!(id_a1, id_other_digest);
}

#[test]
fn default_kdf_floor_matches_rfc9106_profile() {
    let kdf = KdfParams::default_floor();
    assert_eq!(kdf.mem_kib, 65_536);
    assert_eq!(kdf.iterations, 3);
    assert_eq!(kdf.parallelism, 4);
}

#[test]
fn seal_and_open_round_trip_single_empty_and_multichunk() {
    let kdf = KdfParams::test_fast();
    let pass = b"correct-horse-battery-staple";

    let multi_len = CHUNK_PLAINTEXT_SIZE * 2 + 137;
    let multi: Vec<u8> = (0..multi_len).map(|i| (i % 251) as u8).collect();

    let payloads: [&[u8]; 3] = [&[], b"tallow-ledger receipt bytes", &multi];

    for payload in payloads {
        for pad in [false, true] {
            let env = seal_bytes(payload, pass, kdf, pad).expect("seal_bytes");
            assert_eq!(&env[..ENVELOPE_MAGIC.len()], ENVELOPE_MAGIC);
            assert_eq!(env[ENVELOPE_MAGIC.len()], ENVELOPE_VERSION);

            let opened = open_bytes(&env, pass).expect("open_bytes");
            assert_eq!(opened, payload);
        }
    }

    // Two seals of the same plaintext must differ due to fresh salt & nonces.
    let e1 = seal_bytes(b"same", pass, kdf, false).expect("seal 1");
    let e2 = seal_bytes(b"same", pass, kdf, false).expect("seal 2");
    assert_ne!(e1, e2);

    // Wrong passphrase must fail cleanly.
    assert!(matches!(
        open_bytes(&e1, b"wrong-passphrase"),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));
}

#[test]
fn envelope_rejects_tampering_reordering_truncation_and_reserved_alg() {
    let kdf = KdfParams::test_fast();
    let pass = b"vault-passphrase";

    // Reserved algorithm tag 0x02 must fail with InvalidFormat.
    let mut bad_alg = seal_bytes(b"hello", pass, kdf, false).expect("seal");
    bad_alg[7] = ALG_HYBRID_MLKEM768_X25519_RESERVED;
    assert!(matches!(
        open_bytes(&bad_alg, pass),
        Err(PqVaultError::InvalidFormat(_))
    ));

    // Bad magic / version.
    let mut bad_magic = seal_bytes(b"hello", pass, kdf, false).expect("seal");
    bad_magic[0] = b'X';
    assert!(matches!(
        open_bytes(&bad_magic, pass),
        Err(PqVaultError::InvalidFormat(_))
    ));
    let mut bad_ver = seal_bytes(b"hello", pass, kdf, false).expect("seal");
    bad_ver[6] = 99;
    assert!(matches!(
        open_bytes(&bad_ver, pass),
        Err(PqVaultError::InvalidFormat(_))
    ));

    // Multi-chunk envelope for reordering/truncation/extension/epoch tampering.
    let pt: Vec<u8> = (0..(CHUNK_PLAINTEXT_SIZE + 100))
        .map(|i| (i % 256) as u8)
        .collect();
    let env = seal_bytes_with_epoch(&pt, pass, kdf, false, 42).expect("seal multi");
    assert_eq!(open_bytes(&env, pass).expect("open valid"), pt);

    // Flipping a byte in the epoch header field must fail AAD check.
    let mut bad_epoch = env.clone();
    bad_epoch[37] ^= 0x01;
    assert!(matches!(
        open_bytes(&bad_epoch, pass),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));

    // Truncating the final byte must fail.
    let truncated = &env[..env.len() - 1];
    assert!(matches!(
        open_bytes(truncated, pass),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));

    // Appending trailing garbage must fail.
    let mut extended = env.clone();
    extended.push(0x00);
    assert!(matches!(
        open_bytes(&extended, pass),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));

    // Flipping a ciphertext byte must fail.
    let mut flipped = env.clone();
    *flipped.last_mut().unwrap() ^= 0x80;
    assert!(matches!(
        open_bytes(&flipped, pass),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));

    // Swapping chunk 0 and chunk 1 must fail chunk_idx / is_final AAD check.
    let header_len = 125usize;
    let c0_ct_len =
        u32::from_le_bytes(env[header_len + 24..header_len + 28].try_into().unwrap()) as usize;
    let c0_end = header_len + 24 + 4 + c0_ct_len;
    let mut swapped = Vec::with_capacity(env.len());
    swapped.extend_from_slice(&env[..header_len]);
    swapped.extend_from_slice(&env[c0_end..]);
    swapped.extend_from_slice(&env[header_len..c0_end]);
    assert!(matches!(
        open_bytes(&swapped, pass),
        Err(PqVaultError::BadPassphraseOrCorrupt)
    ));
}

#[test]
fn merkle_rfc9162_prove_verify_and_epoch_seal() {
    // Empty tree.
    let empty_root = merkle_root(&[]);
    assert_ne!(empty_root, [0u8; 32]);
    assert!(merkle_prove(&[], 0).is_none());

    // Verify all leaves across power-of-two and non-power-of-two tree sizes.
    for size in [1usize, 2, 3, 4, 5, 7, 8, 9, 13, 16] {
        let storage: Vec<String> = (0..size).map(|i| format!("leaf-{i}")).collect();
        let leaves: Vec<&[u8]> = storage.iter().map(String::as_bytes).collect();
        let root = merkle_root(&leaves);

        assert!(merkle_prove(&leaves, size).is_none());

        for idx in 0..size {
            let proof = merkle_prove(&leaves, idx).expect("proof should exist");
            assert!(
                merkle_verify(leaves[idx], &root, &proof),
                "valid proof failed for size={size}, idx={idx}"
            );

            // Tampered leaf must fail.
            assert!(!merkle_verify(b"tampered-leaf", &root, &proof));

            // Wrong root must fail.
            let mut bad_root = root;
            bad_root[0] ^= 0xFF;
            assert!(!merkle_verify(leaves[idx], &bad_root, &proof));

            // Flipped direction must fail.
            if !proof.directions.is_empty() {
                let mut bad_proof = proof.clone();
                bad_proof.directions[0] = !bad_proof.directions[0];
                assert!(!merkle_verify(leaves[idx], &root, &bad_proof));
            }
        }
    }

    // Domain separation: a leaf containing 0x01 || H(0x00 || a) || H(0x00 || b)
    // must NOT equal the internal node hash of [a, b].
    let a = b"alpha";
    let b = b"beta";
    let node_root = merkle_root(&[a, b]);
    let hash_a = merkle_root(&[a]);
    let hash_b = merkle_root(&[b]);
    let mut forged = Vec::with_capacity(65);
    forged.push(0x01);
    forged.extend_from_slice(&hash_a);
    forged.extend_from_slice(&hash_b);
    let leaf_of_forged = merkle_root(&[&forged]);
    assert_ne!(node_root, leaf_of_forged);

    // Epoch chain linking.
    let e1 = seal_epoch("2026-11", None, &[b"doc-1", b"doc-2"]);
    let e2 = seal_epoch("2026-12", Some(e1.root), &[b"doc-3", b"doc-4", b"doc-5"]);
    assert_eq!(e1.epoch, "2026-11");
    assert_eq!(e1.prev_root, None);
    assert_eq!(e1.leaf_count, 2);
    assert_eq!(e2.prev_root, Some(e1.root));
    assert_eq!(e2.leaf_count, 3);
    assert_ne!(e1.root, e2.root);
}
