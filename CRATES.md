# Rust packages

23 tracked Cargo packages. Each row links to the manifest with its complete dependency list.
Local dependencies include optional, build, development and platform-specific path entries.

| Package | Version | Build | Responsibility | Direct local dependencies |
| --- | --- | --- | --- | --- |
| [tallow](Cargo.toml) | 1.8.0 | Workspace | The Tallow programming language — privacy-first systems language | tallow-abi, tallow-bindgen, tallow-crypto, tallow-money, tallow-net, tallow-protocol, tallow-registry, tallow-svid |
| [cliff-probe](benchmarks/cliff-probe/Cargo.toml) | 0.1.0 | Separate | Performance benchmark | — |
| [tallow-abi](crates/tallow-abi/Cargo.toml) | 0.1.2 | Workspace | Stable C ABI for Tallow-produced libraries: version symbol, handle discipline, buffer/status/option layouts, and the C shims a generated header declares | — |
| [tallow-admission](crates/tallow-admission/Cargo.toml) | 0.1.0 | Workspace | Tallow mesh-door admission core — authenticated device admission with probe-indistinguishable cover (Rust port of the veil v0 reference core) | — |
| [tallow-advisory](crates/tallow-advisory/Cargo.toml) | 0.1.0 | Workspace | Tallow advisory v1 — read-only, human-gated anomaly detection over jobs/mesh (checklist 3.6) | tallow-registry |
| [tallow-bindgen](crates/tallow-bindgen/Cargo.toml) | 0.1.1 | Workspace | Generate Rust and C bindings for a Tallow library from its .tl pub declarations (tallow build --emit=header) | tallow-abi |
| [tallow-copy](crates/tallow-copy/Cargo.toml) | 0.9.0 | Workspace | Verified copy, move, pack and device-to-device transfer: the tallowx Tallow program, embedded with the engine that runs it | tallow |
| [tallow-crypto](crates/tallow-crypto/Cargo.toml) | 0.1.0 | Workspace | Cryptographic primitives for Tallow — PQC, symmetric, hashing, PAKE, ratchets | — |
| [tallow-crypto-fuzz](crates/tallow-crypto/fuzz/Cargo.toml) | 0.0.0 | Separate | Crypto fuzz targets | tallow-crypto, tallow-protocol |
| [tallow-daemon](crates/tallow-daemon/Cargo.toml) | 0.1.0 | Workspace | Tallow daemon — background sync service with HTTP REST API for CLI and GUI clients | tallow-crypto, tallow-svid |
| [tallow-egress](crates/tallow-egress/Cargo.toml) | 0.1.0 | Workspace | Egress throughput: parallel range streams, exit-node fan-out, and path capability probes | — |
| [tallow-jobs](crates/tallow-jobs/Cargo.toml) | 0.1.0 | Workspace | Tallow jobs v1 — `.tl` recipe scheduler: priority queue, bounded retries, dead-letter, Ed25519-signed run receipts (local) | tallow-registry |
| [tallow-ledger](crates/tallow-ledger/Cargo.toml) | 0.2.1 | Workspace | Ultra-light offline double-entry ledger and SHA-256 content-addressed receipt vault compatible with hledger 2.0 | tallow-money |
| [tallow-locator](crates/tallow-locator/Cargo.toml) | 0.1.0 | Workspace | Tallow locator v1 — lawful catalog watchers + scorer + fail-close selector (local; SPEC-v2 §11, checklist 3.4) | tallow-registry |
| [tallow-money](crates/tallow-money/Cargo.toml) | 0.1.0 | Workspace | Exact i128 fixed-point decimal arithmetic with half-even rounding, commodity amounts and ISO dates | — |
| [tallow-net](crates/tallow-net/Cargo.toml) | 0.1.0 | Workspace | Networking layer for Tallow — QUIC, TCP+TLS, mDNS, NAT traversal, relay | tallow-crypto, tallow-svid |
| [tallow-protocol](crates/tallow-protocol/Cargo.toml) | 0.1.0 | Workspace | Wire protocol, file transfer, compression, chat, rooms for Tallow | tallow-crypto, tallow-net |
| [tallow-reader](crates/tallow-reader/Cargo.toml) | 0.1.0 | Workspace | Protected Tallow extraction daemon — BrowserPool with one browser per job + stealth article extraction over an authenticated HTTP API | tallow |
| [tallow-registry](crates/tallow-registry/Cargo.toml) | 0.1.0 | Workspace | Tallow fleet registry skeleton + receipt format v1 — file-backed device registry and an append-only, hash-chained, Ed25519-signed receipts ledger (local) | tallow-admission |
| [tallow-rt-core](crates/tallow-rt-core/Cargo.toml) | 0.1.1 | Workspace | Minimal pure-std/libc runtime staticlib for compiled Tallow programs | — |
| [tallow-svid](crates/tallow-svid/Cargo.toml) | 0.1.0 | Workspace | SPIFFE-style SVID workload identity for Tallow (W3 identity wave) | tallow-crypto |
| [tallow-fuzz](fuzz/Cargo.toml) | 0.0.0 | Separate | Workspace fuzz targets | tallow-crypto |
| [tallow-forge](tools/forge/Cargo.toml) | 0.1.0 | Separate | Rust development and verification CLI | — |

Stage new manifests before running `cargo forge inventory --write`.
See [architecture](ARCHITECTURE.md) and [protocols](PROTOCOLS.md).
