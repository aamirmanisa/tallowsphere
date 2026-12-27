# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately via GitHub Security Advisories on [`aamirmanisa/tallow-ledger`](https://github.com/aamirmanisa/tallow-ledger/security/advisories/new). Do **not** post real financial records, receipts, account numbers, or reproducible exploit details in public issues.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Security Model & Hardening (v0.1)

`tallow-ledger` is designed as a minimal, offline-only single binary for personal and small-ledger accounting:

- **Offline by design:** Zero async runtime (`tokio`), zero HTTP/TLS stack, and zero outbound network calls. No telemetry is collected or transmitted.
- **Process dump hardening:** On Unix startup, `tallow-ledger` sets `RLIMIT_CORE = 0` to reduce the risk of sensitive ledger amounts or receipt text being written to OS core dumps on crash.
- **Owner-only vault permissions (Unix):** Vault directories are created with mode `0700` and vault files (`.journal`, sidecar `.toml`, archived receipt blobs, quarantine entries) with mode `0600`.
- **Strictly inert receipts:** `tallow-ledger` never auto-renders PDFs, HTML, or embedded images, and never bundles Ghostscript or ImageMagick. Untrusted receipt filenames and extensions are sanitized, and resolved storage paths are checked to stay strictly inside `docs/sha256/`.
- **Atomic writes & integrity verification:** Journal appends write to a temporary file in the same directory, call `sync_all`, and atomically rename. Receipt blobs are content-addressed by SHA-256 and re-verified on `check`.
- **Data/instruction isolation:** `tallow-core/core.tl` operates purely on tabular stdin values and performs no shell, filesystem, or network side effects from receipt content.
- **Supply-chain checks:** CI pins GitHub Actions to commit SHAs, runs `cargo-deny` (licenses, bans, sources, RustSec advisories), `cargo-audit`, and enforces the stripped release binary size budget (`< 8 MB`).

## Honest Limitations

Users should understand what `tallow-ledger` **cannot** protect against:

- **Endpoint / spyware & compromised hosts:** `tallow-ledger` cannot defend against rootkits, OS-level spyware, keyloggers, screen scrapers, compromised terminals, or malicious processes running under the same user account while your vault is readable.
- **SSD / NVMe & copy-on-write filesystem residue:** Because `tallow-ledger` stores plain-text `.journal` and sidecar files on normal filesystems, deleting or overwriting a file (or staging/removing files in `inbox/` or `quarantine/`) does **not** guarantee forensic erasure. SSD/NVMe wear-leveling, TRIM scheduling, journaled or copy-on-write filesystems (e.g., Btrfs, ZFS, APFS), snapshots, backups, and OS swap/hibernation files may retain prior copies.
- **Not FIPS 140-3 / CMVP validated:** `tallow-ledger` does **not** use FIPS-validated or CMVP-certified cryptographic modules and is not intended for compliance regimes requiring them. `sha2` is used for content addressing and integrity checks only, not encryption.
- **No built-in encryption at rest in `v0.1`:** Plain-text files are directly readable on disk by your user account (and anyone with raw disk/backup access). Use OS full-disk encryption (LUKS, FileVault, BitLocker) or an encrypted filesystem/container for data-at-rest protection.
- **Optional external tools:** If you install optional extractors (`tallow extract`, `pdftotext`, `tesseract`), those external binaries have their own security boundaries and vulnerabilities when parsing untrusted PDFs or images.

## v1+ Feature-Gated Security Roadmap

Planned opt-in features (kept behind Cargo features so the default binary stays minimal and offline):

- Optional encrypted vault envelope / passphrase-protected storage backend
- Optional OS keyring integration for vault unlock workflows
- Optional signed audit-trail checkpoints for tamper-evident archival exports
- Optional `sqlite-index` feature for users needing local FTS5 search over very large archives
- Release artifact provenance (Sigstore / SLSA v1.2 attestations) and `cargo-auditable` SBOM metadata
