// Moved verbatim from src/codegen.rs by tools/split_monoliths.py (MON-1/MON-2).

    use super::*;

    /// `--build-id` is a GNU ld/LLD option. ld64 rejects it with "unknown
    /// options", which broke every native macOS build until this was gated.
    #[test]
    fn macos_targets_never_receive_gnu_ld_flags() {
        for name in ["arm64-macos", "x86_64-macos"] {
            let target = TargetConfig::from_target_str(name).expect("target parses");
            let args = build_deterministic_clang_args_for_target(&target);
            assert!(
                args.iter().all(|a| !a.contains("--build-id")),
                "{name} must not pass a GNU-only linker flag: {args:?}"
            );
            assert!(args.iter().any(|a| a == "-Wdate-time"), "{name}: {args:?}");
        }
    }

    #[test]
    fn linux_targets_keep_the_deterministic_build_id() {
        let target = TargetConfig::from_target_str("aarch64-linux").expect("target parses");
        let args = build_deterministic_clang_args_for_target(&target);
        assert!(args.iter().any(|a| a == "-Wl,--build-id=sha1"), "{args:?}");
    }
