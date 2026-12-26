# Tallow post-quantum migration and verification

## Evidence and scope

The [package log](https://github.com/aamirmanisa/tallowsphere/actions/runs/51954764761/job/160634477591) records successful ML-KEM, ML-DSA, hybrid vault, TLS group and fallback tests. The same job failed daemon first-start token publication. [PR 82](https://github.com/aamirmanisa/tallowsphere/pull/82) carries a regression and fix. [PR 83](https://github.com/aamirmanisa/tallowsphere/actions/runs/51954814463/job/160636067323) passed ten engine boundary tests, including certificate expiry and confirmation replay under a different challenge. This establishes neither general replay prevention nor a PQ identity chain.

Record negotiated key exchange, peer authentication, data-at-rest protection and update signatures separately. An offered group is insufficient evidence of negotiation. Report unknown when backend metadata is unavailable. Never log raw credentials, peer addresses, names, paths, file contents or challenge values for these measurements.

## Acceptance tests by package

Each row describes a remaining acceptance test. Keep vendor pins and use external fixtures for canonical packages.

| Package | Required observation |
|---|---|
| tallow | Run the same positive, classical-only and untrusted-peer cases in interpreter and native builds. Require identical transport decisions. |
| tallow-abi | Check size queries and insufficient output buffers for larger keys and signatures. Verify ownership and cleanup on errors. |
| tallow-bindgen | Compile generated C headers on 32- and 64-bit targets. Compare length types with Rust. |
| tallow-rt-core | Exercise cancellation and allocation failures with larger certificate chains. Check secret-bearing buffers are released correctly. |
| tallow-crypto | Cross-check approved provider vectors and serialization with independent implementations. Track exact algorithm identifiers and provider versions. |
| tallow-net | Exercise TLS and QUIC separately. Record negotiated groups, trust outcome, time to first byte and packet counts on IPv4 and IPv6. |
| tallow-protocol | Check mixed-version offers and unsupported suites. A strict session must stop before application bytes if its policy cannot be satisfied. |
| tallow-daemon | Race first startup, restart and revoke a session. Preserve the same owner-only token until rotation. |
| tallow-svid | Rotate issuer and leaf keys with bounded overlap. Check old-chain expiry, revocation and challenge isolation. |
| tallow-admission | Measure memory and fairness at saturation including shared overflow, then confirm recovery. |
| tallow-egress | Test direct and proxy TLS with a controlled endpoint and verify certificate validation stays active. |
| tallow-reader | Record browser TLS behavior independently of rustls. Check profile cleanup and no cross-session trust persistence. |
| tallow-registry | Verify old receipts after signing-key rotation. Fail on unknown algorithm identifiers and incomplete writes. |
| tallow-jobs | Restart during re-encryption. Require idempotent completion and no duplicate receipts. |
| tallow-locator | Reject stale signed catalogs and avoid emitting identifying discovery data before consent. |
| tallow-advisory | Ensure advisory text cannot lower a trust policy or authorize a new key. |
| tallow-fuzz | Run time-bounded parser campaigns with synthetic version and length fixtures. Preserve reproducible reductions. |
| tallow-crypto-fuzz | Exercise library wrapper decoding and error propagation with standard vectors. Record execution separately from compilation. |
| cliff-probe | Compare classical, preferred hybrid and required hybrid on fixed hardware. Record median, p95, CPU, peak RSS and wire bytes. |

## Protocol rollout

1. Core v4–v9 and mesh v1. Keep application versions independent of TLS policy. Test old peers in compatibility mode and reject them when strict requirements cannot be met.
2. Signaling and relay. Check both hops independently of end-to-end payload protection. Test stale passes, oversized signaling fields and log redaction.
3. Daemon IPC v1 and SVID v1. Keep local credential checks independent of transport. Inventory every verifier before changing signature formats. Preserve read support for historical records with explicit retirement dates.
4. Transfer commands and Copy. Treat TCP v1 as plaintext. A failed QUIC handshake must never cause a plaintext retry. Refuse unsupported strict mode before sending a manifest. Apply separate sender and receiver limits.
5. Two UDP hosts. Use synthetic nested folders and empty files. Pin the receiver independently, interrupt midway, restart and require refusal of changed identity before fresh authorization. Compare exact bytes and completed ranges after resume. Repeat with blocked UDP and record timeouts and absence of published partial output. Discovery alone cannot pass this test.

## Research basis

- [NIST](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization), [NSA](https://www.nsa.gov/Resources/CNSA-Suite/) and [Canada](https://www.cyber.gc.ca/sites/default/files/itsm.40.001-migration-post-quantum-cryptography-government-canada-e.pdf) inform separate migration tracks for confidentiality and signatures. No certification claim.
- [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/) illustrates why authentication needs separate accounting. [Go TLS tests](https://go.dev/src/crypto/tls/tls_test.go) offer an independent peer reference. [QUIC research](https://arxiv.org/abs/2612.18118) motivates measuring handshake size in Tallow's own workload.
- [Citizen Lab](https://citizenlab.ca/research/thai-opposition-leader-hacked-with-paragon-spyware-during-2026-elections/), [Recon Village](https://reconvillage.org/about) and [Black Hat](https://blackhat.com/asia/quantum-security-summit.html) inform endpoint and metadata review. Endpoint compromise remains outside transport guarantees.
- [Syncthing](https://docs.syncthing.net/users/syncing), [ShareDrop](https://www.producthunt.com/products/sharedrop?launch=sharedrop), [HN](https://news.ycombinator.com/item?id=39665132) and [Reddit](https://www.reddit.com/r/FlutterDev/comments/1ytig8q/we_built_an_open_source_localsend_alternative_in/) motivate interruption recovery and directory tests. Community throughput numbers are unverified.
