# Security Policy

## Supported Versions

Security fixes land on the latest minor release line only. The current release is
**v1.7.3** (2026-11-25); upgrade to the newest 1.7.x before reporting a problem against an
older build.

| Version | Supported          |
| ------- | ------------------ |
| 1.7.x   | :white_check_mark: |
| < 1.7   | :x:                |

When a new minor line ships (1.8.0), 1.7.x stops receiving fixes and this table moves with it
in the same release commit.

## Cryptographic Validation (FIPS)

**No Tallow component is FIPS 140-validated, and Tallow makes no CMVP claim.** State which is which:

- The post-quantum and classical primitives are implemented *from* published algorithm standards —
  FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), plus AES-GCM / Ed25519 / X25519 — and
  are inventoried in the CBOM registry (`scripts/crypto-inventory.json`).
- The KAT suites `crates/tallow-crypto/tests/fips203_kat.rs` and `fips204_kat.rs` are **known-answer
  tests**: they show an implementation matches published test vectors. They are **not** CMVP validation.
- `crates/tallow-crypto` deliberately ships **no `fips` feature** — see the comment in its `Cargo.toml`.
- Compile-time policy passes (crypto policy, algorithm agility, `zk`/`he`/`mpc`) enforce *policy*.
  Policy enforcement is **not** the same as executing inside a validated cryptographic module.

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues.**

### How to Report

Use GitHub's private vulnerability reporting — it is the only reporting channel:

https://github.com/aamirmanisa/tallowsphere/security/advisories/new

1. Go to the Security tab of this repository
2. Click "Report a vulnerability"
3. Fill in the details

### What to Include

- Description of the vulnerability
- Steps to reproduce
- Impact assessment
- Suggested fix (if any)

### Response Timeline

- **Acknowledgment**: Within 72 hours
- **Initial Assessment**: Within 7 days
- **Fix Timeline**:
  - Critical: 7 days
  - High: 30 days
  - Medium: 90 days
  - Low: Next release

### Disclosure Policy

We follow coordinated disclosure with a 90-day embargo period. After 90 days, or after a fix is released (whichever comes first), the vulnerability details will be published.

### Scope

In scope:
- Tallow compiler (lexer, parser, type checker, codegen, interpreter)
- All compiler passes (legal, privacy, agent, safety, etc.)
- Package manager (resolver, registry client, archive handling)
- Browser automation module (CDP client, session management)
- TallowTransfer (QUIC, encryption, erasure coding)
- Cryptographic implementations
- LSP server

Out of scope:
- Third-party dependencies (report to upstream maintainers)
- Social engineering
- Denial of service via resource exhaustion (compile-time bombs)

### Recognition

Security researchers who responsibly disclose vulnerabilities will be credited in the advisory and release notes (unless they prefer anonymity).

## Cryptography Notice

Tallow includes cryptographic software:
- AES-256-GCM (via aes-gcm crate)
- ChaCha20-Poly1305 (via chacha20poly1305 crate)
- BLAKE3 (via blake3 crate)
- Argon2id (via argon2 crate)
- Ed25519 (via ed25519-dalek crate)
- X25519 (via x25519-dalek crate)
- ML-KEM (via ml-kem crate)
- ML-DSA (via ml-dsa crate)

## Transport & Fingerprinting Feature Defaults

- **Default build (`stealth-http` enabled):** stock builds enable the `stealth-http` Cargo feature, which pulls in `wreq`/`wreq-util` and BoringSSL-backed TLS ClientHello impersonation. Building with `--no-default-features` drops BoringSSL TLS impersonation and falls back to the `ureq`/`rustls` transport path.
- **`http2-fingerprint` is OFF by default:** the optional `h2` HTTP/2 fingerprinting client (`src/browser/http2_fingerprint.rs`) is not compiled into default builds and is only enabled when explicitly requested via `--features http2-fingerprint`.

## Export Control Notice

Tallow is publicly available open-source software that includes cryptographic functionality. The project makes **no formal ECCN classification, CCATS determination, or legal export-control representation** — users and redistributors are responsible for determining their own compliance obligations under US Export Administration Regulations (EAR) and any other applicable export or import laws before exporting, re-exporting, or importing this software.
