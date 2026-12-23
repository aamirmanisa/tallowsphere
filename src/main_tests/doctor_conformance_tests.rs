// Moved verbatim from src/main.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    #[test]
    fn doctor_tvx1_header_parse_and_floor() {
        let mut hdr = vec![0u8; TVX1_HEADER_SIZE];
        hdr[..4].copy_from_slice(&TVX1_MAGIC);
        hdr[4] = 1;
        hdr[5..9].copy_from_slice(&65536u32.to_le_bytes());
        hdr[9..13].copy_from_slice(&3u32.to_le_bytes());
        hdr[13..17].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(parse_tvx1_header(&hdr), Some((1, 65536, 3, 4)));
        assert!(kdf_meets_floor(65536, 3, 4));
        // A weaker header still parses but must not meet the floor.
        hdr[5..9].copy_from_slice(&8u32.to_le_bytes());
        assert_eq!(parse_tvx1_header(&hdr), Some((1, 8, 3, 4)));
        assert!(!kdf_meets_floor(8, 3, 4));
        // Short buffer / wrong magic never parse as a container.
        assert_eq!(parse_tvx1_header(&hdr[..TVX1_HEADER_SIZE - 1]), None);
        let mut bad_magic = hdr.clone();
        bad_magic[..4].copy_from_slice(b"TVX0");
        assert_eq!(parse_tvx1_header(&bad_magic), None);
    }

    #[test]
    fn doctor_perms_owner_only_pins() {
        assert!(perms_owner_only(0o600));
        assert!(perms_owner_only(0o400));
        assert!(!perms_owner_only(0o640));
        assert!(!perms_owner_only(0o644));
        assert!(!perms_owner_only(0o606));
    }

    #[test]
    fn doctor_daemon_state_classification_pins() {
        // Secret-/identity-bearing daemon state → owner-only required (FAIL class).
        for name in [
            "token",
            "device_id",
            "daemon.db",
            "daemon.db-wal",
            "daemon.db-shm",
        ] {
            assert_eq!(
                classify_daemon_state(name),
                DaemonStateClass::OwnerOnly,
                "{name}"
            );
        }
        // The localhost port file is the single non-secret Discovery class:
        // its 0644 default is advisory-only, while the same bits on a
        // secret-bearing file still fail the owner-only predicate.
        assert_eq!(classify_daemon_state("port"), DaemonStateClass::Discovery);
        assert!(!perms_owner_only(0o644));
        assert!(perms_owner_only(0o600));
        // Default-deny: an unclassified daemon state file is treated as
        // secret-bearing until explicitly exempted.
        assert_eq!(
            classify_daemon_state("future_state"),
            DaemonStateClass::OwnerOnly
        );
    }

    #[test]
    fn doctor_malformed_proxy_canary_is_rejected() {
        assert!(
            malformed_proxy_rejected(MALFORMED_PROXY_CANARY),
            "canary {MALFORMED_PROXY_CANARY:?} unexpectedly parsed as a proxy URL"
        );
        // The production Tor default must stay parseable or every request refuses.
        assert!(ureq::Proxy::new(tallow::runtime::fetch::TOR_SOCKS_URL).is_ok());
    }
